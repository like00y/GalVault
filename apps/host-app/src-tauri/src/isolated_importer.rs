//! 宿主机两阶段全隔离压缩包拆解与安装向导入库管理器（`isolated_importer.rs`）。
//!
//! ## 隔离导入的安全边界与源文件保护
//! 1. **宿主机零执行与零直接解压**：宿主机端严禁直接运行任何 `setup.exe` 安装包，也严禁在宿主机直接解压外部导入的
//!    游戏压缩包（`.zip` / `.7z` / `.rar` / 分卷包），彻底阻断压缩包解析器漏洞与恶意自解压木马；
//! 2. **受保护目录零暴露（防 `ForbiddenMount`）**：即使用户拖入的压缩包或安装包位于 `C:\Users\...\Downloads` 或桌面，
//!    宿主机也**绝不挂载用户个人目录**，而是先以纯字节流只读拷贝该归档文件（及同目录同名分卷序列）至
//!    `<Vault>\Profiles\_import_<staging_id>\input\`，再将该平级隔离输入目录以 `read_only = true` 挂载至沙盒 `C:\GalVault\Input`；
//!    同时将 `<Vault>\Profiles\_import_<staging_id>\profile\` 挂载至 `C:\GalVault\Profile`（避免输入仓成为可写 Profile 的子目录）；
//! 3. **强制物理断网**：拆包与安装沙盒一律强制 `NetworkMode::Disabled`，禁用剪贴板、麦克风与摄像头重定向；
//! 4. **源文件安全策略**：两阶段转正入库默认 `delete_original_source = false`（原封不动保留原压缩包/分卷包/安装包），
//!    仅当用户显式勾选且入库事务完全成功后，才清理用户选中的源文件；取消导入时清理 `_staging_<staging_id>` 零残留。

mod finalize;
pub(crate) mod guest_agent;
pub(crate) mod password;
mod patch;
mod source_args;
mod staging;

pub(crate) use finalize::sanitize_tags;
pub use finalize::{FinalizeIsolatedImportRequest, FinalizeIsolatedImportResult};
pub use patch::{ApplyGamePatchRequest, ApplyGamePatchResult};
pub(crate) use source_args::reject_reparse_points_in_tree;
pub use source_args::{
    ClassifiedImportSource, ContinueIsolatedImportRequest, NestedImportCandidate,
    NestedRelayActionKind, StageIsolatedImportRequest, StagingFileCandidate,
    classify_import_source,
};
pub(crate) use staging::SANDBOX_PATCH_STATUS_DIR;
pub use staging::{
    IsolatedImportStagingResult, IsolatedImportTuning, MAX_ISOLATED_IMPORT_RELAY_DEPTH,
    SevenZipPrepareHook, is_seven_zip_installed_in_vault, validate_staging_id,
};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use galvault_core::{RuntimeModuleId, SandboxProvider, VaultLayout};

use crate::db::VaultDb;
use crate::runtime_pack::RuntimePackManager;
use crate::sandbox_lifecycle::{SandboxCoordinator, SandboxLease};
use crate::{SystemTimeSource, TimeSource};
use staging::PersistedStageMetadata;

fn seven_zip_preparer(
    runtime_pack: &RuntimePackManager,
) -> impl Fn(&VaultLayout, &dyn SandboxProvider) -> Result<(), String> + '_ {
    move |vault, provider| {
        runtime_pack
            .download_and_install_module(vault, provider, RuntimeModuleId::SevenZipCli)
            .map(|_| ())
    }
}

/// 宿主机两阶段全隔离导入管理器。
pub struct IsolatedImportManager {
    coordinator: Arc<SandboxCoordinator>,
    time_source: Arc<dyn TimeSource>,
    tuning: IsolatedImportTuning,
    guest_agent_override: Option<PathBuf>,
    allow_missing_guest_agent_for_mock: bool,
    staged_records: Mutex<HashMap<String, PersistedStageMetadata>>,
    busy_stages: Mutex<HashSet<String>>,
}

struct StageReservation<'a> {
    manager: &'a IsolatedImportManager,
    id: String,
}

impl Drop for StageReservation<'_> {
    fn drop(&mut self) {
        self.manager
            .busy_stages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

impl std::fmt::Debug for IsolatedImportManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IsolatedImportManager")
            .field("tuning", &self.tuning)
            .finish()
    }
}

impl Default for IsolatedImportManager {
    fn default() -> Self {
        Self::new()
    }
}

impl IsolatedImportManager {
    /// 创建标准生产环境两阶段隔离导入管理器。
    pub fn new() -> Self {
        Self {
            coordinator: Arc::default(),
            time_source: Arc::new(SystemTimeSource),
            tuning: IsolatedImportTuning::default(),
            guest_agent_override: None,
            allow_missing_guest_agent_for_mock: false,
            staged_records: Mutex::new(HashMap::new()),
            busy_stages: Mutex::new(HashSet::new()),
        }
    }

    pub(crate) fn active_staging_ids(&self) -> Vec<String> {
        self.staged_records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    pub(crate) fn with_coordinator(mut self, coordinator: Arc<SandboxCoordinator>) -> Self {
        self.coordinator = coordinator;
        self
    }

    /// 配置测试专用的超时参数、受控时钟源与 `guest-agent` 覆盖路径。
    pub fn with_test_options(
        mut self,
        tuning: IsolatedImportTuning,
        time_source: Arc<dyn TimeSource>,
        guest_agent_override: Option<PathBuf>,
        allow_missing_guest_agent_for_mock: bool,
    ) -> Self {
        self.tuning = tuning;
        self.time_source = time_source;
        self.guest_agent_override = guest_agent_override;
        self.allow_missing_guest_agent_for_mock = allow_missing_guest_agent_for_mock;
        self
    }

    /// 执行第一阶段断网沙盒全隔离拆包/安装暂存（不自动下载 `7-Zip`，缺失时返回引导提示）。
    pub fn stage_import(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        req: StageIsolatedImportRequest,
    ) -> Result<IsolatedImportStagingResult, String> {
        self.stage_import_with_hook(vault, provider, req, None)
    }

    /// 结合 `RuntimePackManager` 执行第一阶段暂存：使用 7-Zip 前通过 `verify_module` 门禁核验完整性
    /// （拒绝 `Corrupted` 状态），若缺失且 `auto_prepare_seven_zip == true` 则自动通过官方白名单准备 `SevenZipCli`。
    pub fn stage_import_with_runtime_pack(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: &RuntimePackManager,
        auto_prepare_seven_zip: bool,
        req: StageIsolatedImportRequest,
    ) -> Result<IsolatedImportStagingResult, String> {
        let prepare = seven_zip_preparer(runtime_pack);
        self.stage_import_internal(
            vault,
            provider,
            Some(runtime_pack),
            req,
            auto_prepare_seven_zip.then_some(&prepare),
        )
    }

    /// 执行第一阶段断网沙盒全隔离拆包/安装暂存（支持注入可选的 `SevenZipCli` 准备回调）：
    /// 1. 静态识别归档/分卷包或安装程序（严禁触碰符号链接/重解析点，严禁宿主机执行或直接解压）；
    /// 2. 解压前通过 `RuntimePackManager::verify_module` 核验 `7-Zip` 状态，拒绝 `Corrupted` 损坏组件；
    /// 3. 将源文件（及同组分卷）以纯字节流只读拷贝至 `<Vault>\Profiles\_import_<staging_id>\input\`，
    ///    将 `launch_spec.json` 写入独立只读目录 `<Vault>\Profiles\_import_<staging_id>\spec\`（挂载至 `C:\GalVault\Spec`）；
    /// 4. 构造强制断网（`NetworkMode::Disabled`、禁剪贴板/麦克风/摄像头）的沙盒配置并执行两阶段代理流程；
    /// 5. 限量读取（`<= 256 KiB`）并核验 `agent_status.json` 的 `session_nonce`，清理临时目录后返回候选结果。
    pub fn stage_import_with_hook(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        req: StageIsolatedImportRequest,
        prepare_seven_zip: Option<SevenZipPrepareHook<'_>>,
    ) -> Result<IsolatedImportStagingResult, String> {
        self.stage_import_internal(vault, provider, None, req, prepare_seven_zip)
    }

    /// 只互斥同一暂存的接力、转正和取消。服务层已受理的操作在退出期间仍须完成。
    fn reserve_stage(&self, staging_id: &str) -> Result<StageReservation<'_>, String> {
        let id = staging_id.to_ascii_lowercase();
        let mut busy = self.busy_stages.lock().unwrap_or_else(|e| e.into_inner());
        if !busy.insert(id.clone()) {
            return Err("该暂存正在接力、转正或取消，请稍后重试".into());
        }
        Ok(StageReservation { manager: self, id })
    }

    /// 继续隔离导入指定的内层文件，不自动下载运行库。
    pub fn continue_import(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        req: ContinueIsolatedImportRequest,
    ) -> Result<IsolatedImportStagingResult, String> {
        self.continue_import_with_hook(vault, provider, req, None)
    }

    /// 使用当前保险库的运行库管理器，按需在接力前准备 7-Zip。
    pub fn continue_import_with_runtime_pack(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: &RuntimePackManager,
        auto_prepare_seven_zip: bool,
        req: ContinueIsolatedImportRequest,
    ) -> Result<IsolatedImportStagingResult, String> {
        let prepare = seven_zip_preparer(runtime_pack);
        self.continue_import_internal(
            vault,
            provider,
            Some(runtime_pack),
            req,
            auto_prepare_seven_zip.then_some(&prepare),
        )
    }

    /// 允许注入槽外准备回调，接力失败时保留上一层暂存。
    pub fn continue_import_with_hook(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        req: ContinueIsolatedImportRequest,
        prepare_seven_zip: Option<SevenZipPrepareHook<'_>>,
    ) -> Result<IsolatedImportStagingResult, String> {
        self.continue_import_internal(vault, provider, None, req, prepare_seven_zip)
    }

    /// 执行第二阶段确认入库：
    /// 1. 校验用户选定的 `exe_relative_path` 真实位于 `<Vault>\Games\_staging_<staging_id>` 内部；
    /// 2. 将 `_staging_<staging_id>` 原子 `rename` 为正式 `<Vault>\Games\<GameID>`；
    /// 3. 初始化 `<Vault>\Profiles\<GameID>`、零执行提取高清图标与主题色并写入 SQLite 数据库；
    /// 4. 默认 `delete_original_source == false` 原封不动保留原压缩包/安装包；仅当为 `true` 且入库成功后仅尝试删除选中的源文件。
    pub fn finalize_import(
        &self,
        vault: &VaultLayout,
        db: &mut VaultDb,
        req: FinalizeIsolatedImportRequest,
    ) -> Result<FinalizeIsolatedImportResult, String> {
        self.finalize_import_internal(vault, db, req)
    }

    /// 取消隔离导入并彻底清理 `<Vault>\Games\_staging_<staging_id>` 与 `<Vault>\Profiles\_import_<staging_id>` 零残留。
    pub fn cancel_import(&self, vault: &VaultLayout, staging_id: &str) -> Result<(), String> {
        self.cancel_import_internal(vault, staging_id)
    }

    pub(crate) fn run_game_patch(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: &RuntimePackManager,
        game_dir: &Path,
        req: ApplyGamePatchRequest,
        lease: &SandboxLease,
    ) -> Result<patch::PatchExecution, String> {
        self.run_game_patch_internal(vault, provider, runtime_pack, game_dir, req, lease)
    }
}
