//! 断网隔离拆包与安装、暂存发布和临时目录生命周期管理。

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use galvault_core::engine_detect::{EngineDetectionResult, detect_game_engine_for_exe};
use galvault_core::protocol::installer_exit_succeeded;
use galvault_core::{
    AGENT_STATUS_FILENAME, AgentLifecycleState, AgentPhase, AgentStatusReceipt, CoreError,
    GUEST_SPEC_DIR, GpuMode, LAUNCH_SPEC_FILENAME, LaunchAction, LaunchSpec,
    MAX_AGENT_STATUS_BYTES, MappedFolderSpec, NetworkMode, RtpKind, RuntimeModuleId,
    SANDBOX_GAME_DIR, SANDBOX_GUEST_AGENT_EXE, SANDBOX_INPUT_DIR, SANDBOX_LAUNCH_SPEC_PATH,
    SANDBOX_PROFILE_DIR, SANDBOX_RUNTIME_DIR, SandboxExecRequest, SandboxPolicy, SandboxProvider,
    SandboxRunAs, SandboxStartConfig, VaultLayout, ensure_child_path,
    ensure_no_reparse_points_in_path, ensure_no_reparse_points_under_root,
    ensure_not_reparse_point, is_reparse_point_meta, is_reparse_point_path, normalize_host_path,
    read_json_limited,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::IsolatedImportManager;
use super::guest_agent::{
    locate_guest_agent_source, sync_validated_guest_agent, validate_existing_guest_agent,
};
use super::source_args::{
    ClassifiedImportSource, ContinueIsolatedImportRequest, FileSnapshot, NestedImportCandidate,
    NestedRelayActionKind, ProbedSource, StageIsolatedImportRequest, StagingFileCandidate,
    classify_source, extract_safe_single_filename, open_import_file, reject_reparse_points_in_tree,
    scan_and_merge_staging_exe_candidates, scan_staging_files, scan_staging_nested_candidates,
};
use crate::copied_file::CopiedFile;
use crate::pe_icon::detect_rpg_maker_rtp_in_dir;
use crate::runtime_pack::{RuntimePackManager, RuntimeVerificationState};
use crate::sandbox_lifecycle::{SandboxLease, SandboxTaskKind};

/// 暂存元数据落盘文件名（入库提交成功后自动移除）。
pub(super) const STAGE_META_FILE_NAME: &str = ".galvault_stage_meta.json";

/// 接力切换受保护旧层备份目录前缀（不纳入孤立暂存自动清理，防止回迁失败后唯一副本丢失）。
const RELAY_BACKUP_PREFIX: &str = "_relay_backup_";

/// 暂存发布和重启读取使用相同的字节上限。
pub(super) const MAX_STAGE_METADATA_BYTES: u64 = MAX_AGENT_STATUS_BYTES;

/// 首次暂存为第零层，之后每次成功接力才计入层数。
pub const MAX_ISOLATED_IMPORT_RELAY_DEPTH: u8 = 5;

fn default_max_relay_depth() -> u8 {
    MAX_ISOLATED_IMPORT_RELAY_DEPTH
}

/// 纯字节流只读拷贝缓冲区大小（128 KiB）。
const COPY_STREAM_BUF_SIZE: usize = 128 * 1024;

/// 对齐 guest-agent 补丁动作的独立回执目录。
pub(crate) const SANDBOX_PATCH_STATUS_DIR: &str = r"C:\GalVault\Status";

/// 第一阶段：断网沙盒拆包/安装完成后的候选扫描结果 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsolatedImportStagingResult {
    pub staging_id: String,
    pub source_path: String,
    /// `"archive"` | `"installer"`
    pub source_kind: String,
    pub suggested_title: String,
    pub exe_candidates: Vec<String>,
    pub detected_rtp: Option<RtpKind>,
    pub engine_detection: Option<EngineDetectionResult>,
    #[serde(default)]
    pub nested_archive_candidates: Vec<NestedImportCandidate>,
    #[serde(default)]
    pub nested_installer_candidates: Vec<NestedImportCandidate>,
    #[serde(default)]
    pub staging_files: Vec<StagingFileCandidate>,
    #[serde(default)]
    pub relay_depth: u8,
    #[serde(default = "default_max_relay_depth")]
    pub max_relay_depth: u8,
}

/// 按需自动准备 `SevenZipCli` 运行库组件的外部回调函数签名。
pub type SevenZipPrepareHook<'a> =
    &'a dyn Fn(&VaultLayout, &dyn SandboxProvider) -> Result<(), String>;

/// 隔离拆包会话轮询参数配置。
#[derive(Debug, Clone)]
pub struct IsolatedImportTuning {
    pub existing_login_poll_interval: Duration,
    pub existing_login_timeout: Duration,
}

impl Default for IsolatedImportTuning {
    fn default() -> Self {
        Self {
            existing_login_poll_interval: Duration::from_millis(300),
            existing_login_timeout: Duration::from_secs(15),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PersistedStageMetadata {
    pub(super) staging_id: String,
    pub(super) source_path: String,
    source_kind: String,
    #[serde(default)]
    pub(super) copied_source_files: Vec<CopiedFile>,
    /// 旧版暂存没有删除授权，缺失时保留全部原件。
    #[serde(default)]
    pub(super) deletable_source_files: Vec<CopiedFile>,
    pub(super) detected_rtp: Option<RtpKind>,
    #[serde(default)]
    pub(super) relay_depth: u8,
    #[serde(default)]
    pub(super) suggested_title: String,
}

struct ImportInput {
    classified: ProbedSource,
    password: Option<String>,
    installer_args: Vec<String>,
    is_relay: bool,
}

/// 沙盒停止后仍由清理守卫持有输出，直至宿主机完成检查和发布。
struct ImportOutput<'a> {
    cleanup: DirCleanupGuard<'a>,
    source_kind: String,
    suggested_title: String,
    copied_source_files: Vec<CopiedFile>,
    receipt_candidates: Vec<String>,
}

impl IsolatedImportManager {
    pub(super) fn stage_import_internal(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: Option<&RuntimePackManager>,
        req: StageIsolatedImportRequest,
        prepare_seven_zip: Option<SevenZipPrepareHook<'_>>,
    ) -> Result<IsolatedImportStagingResult, String> {
        req.validate_args()?;
        self.coordinator.check_sandbox_available()?;
        let trimmed_src = req.source_path.trim();
        if trimmed_src.is_empty() {
            return Err("待导入的压缩包或安装程序路径不能为空".to_string());
        }

        let classified = classify_source(Path::new(trimmed_src), false)?;
        if matches!(
            classified.kind,
            ClassifiedImportSource::ExtractedFolder { .. }
        ) {
            return Err(
                "所选路径是已解压的文件夹，请使用常规文件夹扫描入库通道直接导入".to_string(),
            );
        }
        let source_path = normalize_host_path(Path::new(trimmed_src))
            .map_err(|e| format!("规范化导入源路径失败：{e}"))?
            .to_string_lossy()
            .into_owned();

        let input = ImportInput {
            classified,
            password: req.password.filter(|s| !s.is_empty()),
            installer_args: req.installer_args,
            is_relay: false,
        };
        let (lease, seven_zip_usable) =
            self.prepare_import(vault, provider, runtime_pack, prepare_seven_zip, &input)?;
        let staging_id = generate_staging_id();
        let staging_dir = resolve_staging_game_dir(vault, &staging_id)?;
        let output = self.run_import_sandbox(
            vault,
            provider,
            &lease,
            seven_zip_usable,
            &staging_id,
            input,
        )?;

        // 只有最外层用户选中的文件能取得删除授权，归组只授权复制。
        let deletable_source_files = output
            .copied_source_files
            .iter()
            .find(|file| file.path == Path::new(&source_path))
            .cloned()
            .into_iter()
            .collect();
        let stage_meta = PersistedStageMetadata {
            staging_id,
            source_path,
            source_kind: output.source_kind,
            suggested_title: output.suggested_title,
            copied_source_files: output.copied_source_files,
            deletable_source_files,
            detected_rtp: None,
            relay_depth: 0,
        };
        self.finish_stage(
            &staging_dir,
            output.cleanup,
            &output.receipt_candidates,
            stage_meta,
            None,
        )
    }

    pub(super) fn continue_import_internal(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: Option<&RuntimePackManager>,
        req: ContinueIsolatedImportRequest,
        prepare_seven_zip: Option<SevenZipPrepareHook<'_>>,
    ) -> Result<IsolatedImportStagingResult, String> {
        let relative = req.validate_args()?;
        self.coordinator.check_sandbox_available()?;
        let _stage = self.reserve_stage(&req.staging_id)?;
        let inspect =
            || self.inspect_relay_source(vault, &req.staging_id, &relative, req.action_kind);
        let (staging_dir, stage_meta, classified) = inspect()?;
        let input = ImportInput {
            classified,
            password: req.password.filter(|s| !s.is_empty()),
            installer_args: req.installer_args,
            is_relay: true,
        };
        let (lease, seven_zip_usable) =
            self.prepare_import(vault, provider, runtime_pack, prepare_seven_zip, &input)?;

        // 槽外准备期间暂存或归组可能变化，不能沿用旧的格式和组件判断。
        let (dir, current, source) = inspect()?;
        if dir != staging_dir || current != stage_meta || source != input.classified {
            return Err("接力准备期间暂存内容发生变化，请重新选择内层文件".into());
        }
        let relay_run_id = generate_staging_id();
        let output = self.run_import_sandbox(
            vault,
            provider,
            &lease,
            seven_zip_usable,
            &relay_run_id,
            input,
        )?;

        // 内层复制记录随本次执行丢弃，绝不加入原件的复制清单或删除授权。
        let mut next = stage_meta.clone();
        next.relay_depth += 1;
        next.source_kind = output.source_kind;
        if next.suggested_title.is_empty() {
            next.suggested_title = output.suggested_title;
        }
        self.finish_stage(
            &staging_dir,
            output.cleanup,
            &output.receipt_candidates,
            next,
            Some(&stage_meta),
        )
    }

    fn inspect_relay_source(
        &self,
        vault: &VaultLayout,
        staging_id: &str,
        relative: &Path,
        kind: NestedRelayActionKind,
    ) -> Result<(PathBuf, PersistedStageMetadata, ProbedSource), String> {
        let dir = resolve_staging_game_dir(vault, staging_id)?;
        Self::restore_relay_backup_if_needed(vault, staging_id, &dir)?;
        if !dir.is_dir() {
            return Err(format!("未找到待接力的隔离暂存目录：{staging_id}"));
        }
        reject_reparse_points_in_tree(&dir)?;
        let meta = self.load_stage_metadata(&dir, staging_id)?;
        if meta.relay_depth >= MAX_ISOLATED_IMPORT_RELAY_DEPTH {
            return Err(format!(
                "已达隔离接力 {MAX_ISOLATED_IMPORT_RELAY_DEPTH} 层上限，请确认当前文件入库或取消导入"
            ));
        }

        let target = checked_relay_file(&dir, &dir.join(relative))?;
        let classified = classify_source(&target, kind == NestedRelayActionKind::ExtractArchive)?;
        let files = match (kind, &classified.kind) {
            (
                NestedRelayActionKind::ExtractArchive,
                ClassifiedImportSource::Archive { volume_files, .. },
            ) => volume_files,
            (
                NestedRelayActionKind::RunInstaller,
                ClassifiedImportSource::Installer {
                    companion_files, ..
                },
            ) => companion_files,
            _ => return Err("接力操作与所选文件类型不匹配，请重新选择压缩包或安装程序".into()),
        };
        for file in files {
            checked_relay_file(&dir, file)?;
        }
        Ok((dir, meta, classified))
    }

    fn prepare_import(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: Option<&RuntimePackManager>,
        prepare_seven_zip: Option<SevenZipPrepareHook<'_>>,
        input: &ImportInput,
    ) -> Result<(SandboxLease, bool), String> {
        vault.ensure_vault_dirs().map_err(|e| e.to_string())?;
        let classified = &input.classified.kind;

        // 解压前通过 RuntimePackManager::verify_module 严格核验 7-Zip 组件完整性，拒绝 Corrupted 状态
        let is_archive_import = matches!(classified, ClassifiedImportSource::Archive { .. });
        let needs_seven_zip = match classified {
            ClassifiedImportSource::Archive {
                requires_seven_zip_format,
                ..
            } => *requires_seven_zip_format || input.password.is_some(),
            ClassifiedImportSource::Installer { .. }
            | ClassifiedImportSource::ExtractedFolder { .. } => false,
        };

        let seven_zip_status = verify_seven_zip_module_status(vault, runtime_pack)?;
        if is_archive_import
            && seven_zip_status.verification_state == RuntimeVerificationState::Corrupted
        {
            return Err(
                "安全拦截：检测到 7-Zip 运行库组件校验异常（Corrupted），已拒绝继续执行隔离解压，请前往左侧「运行库配件箱」重新获取或修复"
                    .to_string(),
            );
        }

        // 自动准备 7-Zip 可能独占沙盒，准备完毕后再申请导入槽位。
        if needs_seven_zip
            && !seven_zip_status.installed
            && let Some(prepare) = prepare_seven_zip
        {
            prepare(vault, provider)?;
        }

        self.reserve_import(vault, runtime_pack, is_archive_import, needs_seven_zip)
    }

    /// 首次暂存和接力共用独立输入、只读指令、断网沙盒及回执校验。
    fn run_import_sandbox<'a>(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        lease: &'a SandboxLease,
        seven_zip_usable: bool,
        run_id: &str,
        input: ImportInput,
    ) -> Result<ImportOutput<'a>, String> {
        self.ensure_guest_agent_ready(vault)?;

        let raw_import_work_root = vault.profiles_dir().join(format!("_import_{run_id}"));
        ensure_no_reparse_points_under_root(vault.root(), &raw_import_work_root)
            .map_err(|e| format!("校验隔离导入工作目录重解析点失败：{e}"))?;
        let import_work_root = ensure_child_path(&vault.profiles_dir(), &raw_import_work_root)
            .map_err(|e| format!("构造隔离导入暂存工作目录失败：{e}"))?;

        let raw_host_input_dir = import_work_root.join("input");
        let raw_host_spec_dir = import_work_root.join("spec");
        let raw_host_profile_dir = import_work_root.join("profile");
        for raw_dir in [
            &raw_host_input_dir,
            &raw_host_spec_dir,
            &raw_host_profile_dir,
        ] {
            ensure_no_reparse_points_under_root(vault.root(), raw_dir)
                .map_err(|e| format!("校验隔离导入子目录重解析点失败：{e}"))?;
        }

        let host_input_dir = ensure_child_path(&import_work_root, &raw_host_input_dir)
            .map_err(|e| format!("构造隔离输入暂存目录失败：{e}"))?;
        let host_spec_dir = ensure_child_path(&import_work_root, &raw_host_spec_dir)
            .map_err(|e| format!("构造隔离只读规格目录失败：{e}"))?;
        let host_profile_dir = ensure_child_path(&import_work_root, &raw_host_profile_dir)
            .map_err(|e| format!("构造隔离会话档案目录失败：{e}"))?;

        // 沙盒只能写未确认目录。该路径无法通过第二阶段解析为可转正的暂存目录。
        let host_staging_game_dir = import_output_dir(&vault.games_dir(), run_id)?;

        let import_work_cleanup = create_import_work_dirs(
            &import_work_root,
            [&host_input_dir, &host_spec_dir, &host_profile_dir],
            lease,
        )?;
        fs::create_dir(&host_staging_game_dir)
            .map_err(|e| format!("创建隔离输出暂存目录 {:?} 失败：{e}", host_staging_game_dir))?;
        let output_cleanup = DirCleanupGuard::new(host_staging_game_dir.clone(), lease);

        let ProbedSource { kind, primary } = input.classified;
        let (source_kind, suggested_title, copied_source_files, launch_action) = match kind {
            ClassifiedImportSource::Archive {
                primary_archive,
                volume_files,
                format_hint,
                payload_offset,
                payload_length,
                suggested_title,
                ..
            } => {
                let copied = copy_files_readonly_stream_to_input(
                    &volume_files,
                    &host_input_dir,
                    primary.as_ref(),
                )?;
                let primary_name = extract_safe_single_filename(&primary_archive)?;
                let sandbox_archive_path = format!(r"{}\{}", SANDBOX_INPUT_DIR, primary_name);
                let action = LaunchAction::ExtractArchive {
                    archive_sandbox_path: sandbox_archive_path,
                    password: None,
                    password_file: input
                        .password
                        .as_ref()
                        .map(|_| galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME.into()),
                    output_sandbox_dir: SANDBOX_GAME_DIR.to_string(),
                    is_multi_part: volume_files.len() > 1,
                    format_hint,
                    payload_offset: (payload_offset > 0).then_some(payload_offset),
                    payload_length,
                };
                ("archive".to_string(), suggested_title, copied, action)
            }
            ClassifiedImportSource::Installer {
                installer_path,
                companion_files,
                suggested_title,
            } => {
                let mut all_files = Vec::with_capacity(1 + companion_files.len());
                all_files.push(installer_path.clone());
                all_files.extend(companion_files);
                let copied =
                    copy_files_readonly_stream_to_input(&all_files, &host_input_dir, None)?;
                let installer_name = extract_safe_single_filename(&installer_path)?;
                let sandbox_installer_path = format!(r"{}\{}", SANDBOX_INPUT_DIR, installer_name);
                let action = LaunchAction::RunInstaller {
                    installer_sandbox_path: sandbox_installer_path,
                    args: input.installer_args,
                    target_sandbox_dir: SANDBOX_GAME_DIR.to_string(),
                };
                ("installer".to_string(), suggested_title, copied, action)
            }
            ClassifiedImportSource::ExtractedFolder { .. } => unreachable!(),
        };

        let mut runtime_modules = Vec::new();
        if seven_zip_usable {
            runtime_modules.push(RuntimeModuleId::SevenZipCli);
        }

        let session_nonce = Uuid::new_v4().to_string();
        let spec_game_id = format!("import_{run_id}");
        let launch_spec = LaunchSpec::new(
            &session_nonce,
            &spec_game_id,
            launch_action,
            runtime_modules.clone(),
        );
        launch_spec
            .validate()
            .map_err(|e| format!("隔离导入启动指令校验失败：{e}"))?;

        let host_spec_path = host_spec_dir.join(LAUNCH_SPEC_FILENAME);
        let spec_json = serde_json::to_string_pretty(&launch_spec)
            .map_err(|e| format!("序列化隔离导入 launch_spec.json 失败：{e}"))?;
        fs::write(&host_spec_path, spec_json.as_bytes())
            .map_err(|e| format!("写入隔离导入只读 launch_spec.json 失败：{e}"))?;

        // 构造强制断网、禁剪贴板、禁麦克风/摄像头的零信任沙盒启动配置
        let isolated_policy = SandboxPolicy {
            gpu_mode: GpuMode::SoftwareOnly,
            network_mode: NetworkMode::Disabled,
            allow_clipboard: false,
            allow_audio_input: false,
            allow_video_input: false,
            game_dir_read_only: false,
            use_locale_emulator: false,
            auto_snapshot_on_exit: false,
            enabled_runtime_modules: runtime_modules,
            ..SandboxPolicy::default()
        };

        let start_config = SandboxStartConfig {
            policy: isolated_policy,
            memory_mb: None,
            mapped_folders: vec![
                MappedFolderSpec {
                    host_folder: vault.runtime_pack_dir(),
                    sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
                    read_only: true,
                },
                MappedFolderSpec {
                    host_folder: host_input_dir.clone(),
                    sandbox_folder: SANDBOX_INPUT_DIR.to_string(),
                    read_only: true,
                },
                MappedFolderSpec {
                    host_folder: host_spec_dir.clone(),
                    sandbox_folder: GUEST_SPEC_DIR.to_string(),
                    read_only: true,
                },
                MappedFolderSpec {
                    host_folder: host_staging_game_dir.clone(),
                    sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                    read_only: false,
                },
                MappedFolderSpec {
                    host_folder: host_profile_dir.clone(),
                    sandbox_folder: SANDBOX_PROFILE_DIR.to_string(),
                    read_only: false,
                },
            ],
        };
        // 严格经过 galvault_core::validate_mapped_folder 安全红线校验
        start_config
            .validate()
            .map_err(|e| format!("隔离拆包沙盒挂载安全校验未通过：{e}"))?;

        let password_file = super::password::PasswordFile::create(
            &host_spec_dir,
            if source_kind == "archive" {
                input.password.as_deref()
            } else {
                None
            },
            lease,
        )?;
        drop(input.password);
        let sandbox_guard = lease
            .start(provider, &start_config)
            .map_err(|e| format!("启动断网拆包隔离沙盒失败：{e}"))?;
        let sandbox_id = sandbox_guard.id();

        // 并行执行 connect 与 System 阶段预装配（严格遵循 ADR-0002）
        let sys_cmd = format!(
            r#"{} --phase {} --spec {}"#,
            SANDBOX_GUEST_AGENT_EXE,
            AgentPhase::SystemSetup.as_cli_arg(),
            SANDBOX_LAUNCH_SPEC_PATH
        );
        let sys_req = SandboxExecRequest {
            run_as: SandboxRunAs::System,
            command: sys_cmd,
            working_directory: None,
        };

        let (conn_res, sys_res) = std::thread::scope(|s| {
            let h_conn = s.spawn(|| provider.connect(sandbox_id));
            let h_sys = s.spawn(|| provider.exec_system_setup(sandbox_id, &sys_req));
            let c = h_conn.join().unwrap_or_else(|_| {
                Err(CoreError::SandboxProvider {
                    operation: "connect",
                    exit_code: None,
                    message: "连接隔离拆包沙盒会话线程异常终止".to_string(),
                })
            });
            let x = h_sys.join().unwrap_or_else(|_| {
                Err(CoreError::SandboxProvider {
                    operation: "exec",
                    exit_code: None,
                    message: "隔离拆包沙盒 system-setup 线程异常终止".to_string(),
                })
            });
            (c, x)
        });

        conn_res.map_err(|e| format!("连接隔离拆包沙盒桌面失败：{e}"))?;
        let sys_exit = sys_res.map_err(|e| format!("执行隔离拆包沙盒系统预装配失败：{e}"))?;
        if sys_exit != 0 {
            return Err(format!(
                "隔离拆包沙盒系统预装配（system-setup）返回非零退出码：{sys_exit}"
            ));
        }

        // 退避轮询等待 ExistingLogin 就绪并阻塞运行 guest-agent --phase launch-game
        let launch_cmd = format!(
            r#"{} --phase {} --spec {}"#,
            SANDBOX_GUEST_AGENT_EXE,
            AgentPhase::LaunchGame.as_cli_arg(),
            SANDBOX_LAUNCH_SPEC_PATH
        );
        let launch_req = SandboxExecRequest {
            run_as: SandboxRunAs::ExistingLogin,
            command: launch_cmd,
            working_directory: None,
        };

        lease.running();
        let deadline = Instant::now() + self.tuning.existing_login_timeout;
        let is_installer = source_kind == "installer";
        let launch_result = loop {
            match sandbox_guard.exec(&launch_req) {
                Ok(code) => break Ok(code),
                Err(err) if err.is_session_not_ready() => {
                    if Instant::now() >= deadline {
                        return Err(
                            "等待断网隔离沙盒交互桌面登录会话就绪超时，请稍后重试".to_string()
                        );
                    }
                    std::thread::sleep(self.tuning.existing_login_poll_interval);
                }
                Err(err) => {
                    let detail = format!("在断网隔离沙盒内执行拆包或安装守护失败：{err}");
                    if is_installer {
                        return Err(detail);
                    }
                    break Err(detail);
                }
            }
        };

        drop(password_file);
        // 显式停止并回收沙盒实例，确保所有文件句柄释放后再清理输入副本与扫描输出仓
        lease.settling();
        sandbox_guard
            .stop(false)
            .map_err(|e| format!("隔离导入已中止，无法确认沙盒停止，保留原压缩包或安装包：{e}"))?;

        // 普通安装与接力安装统一沿用协议层的 0 / 3010 成功语义（1602 取消、1603 失败与 1641 补丁码均拒绝）。
        if is_installer
            && let Ok(code) = launch_result.as_ref()
            && !installer_exit_succeeded(*code)
        {
            return Err(format!("隔离安装执行失败（退出码 {code}）"));
        }

        let status_file_path = host_profile_dir.join(AGENT_STATUS_FILENAME);
        let parsed_receipt: Option<AgentStatusReceipt> = match fs::symlink_metadata(
            &status_file_path,
        ) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(format!(
                    "检查隔离导入状态回执 agent_status.json 元数据失败：{e}"
                ));
            }
            Ok(_) => {
                let receipt: AgentStatusReceipt = read_json_limited(
                    &status_file_path,
                    MAX_AGENT_STATUS_BYTES,
                    "解析隔离导入 agent_status.json",
                )
                .map_err(|e| format!("读取或校验隔离导入状态回执 agent_status.json 失败：{e}"))?;
                if !receipt.matches_session(&session_nonce) {
                    return Err(format!(
                        "安全拦截：隔离导入状态回执 agent_status.json 的 session_nonce 不匹配（期望 {}，实际 {}）",
                        session_nonce, receipt.session_nonce
                    ));
                }
                Some(receipt)
            }
        };

        let receipt = if is_installer {
            let receipt = parsed_receipt
                .ok_or_else(|| "隔离安装缺少 guest-agent 状态回执，无法转正".to_string())?;
            if receipt.phase != AgentPhase::LaunchGame
                || receipt.state != AgentLifecycleState::Completed
                || !receipt.exit_code.is_some_and(installer_exit_succeeded)
            {
                let code = receipt
                    .exit_code
                    .map_or_else(|| "缺失".to_string(), |c| c.to_string());
                let detail = receipt.message.as_deref().unwrap_or("安装未正常完成");
                return Err(format!("隔离安装失败（回执退出码 {code}）：{detail}"));
            }
            receipt
        } else {
            let failed = parsed_receipt
                .as_ref()
                .filter(|r| r.state == AgentLifecycleState::Failed);
            if let Some(detail) = failed
                .filter(|r| r.phase == AgentPhase::LaunchGame)
                .and_then(|r| r.message.as_ref())
            {
                return Err(detail.clone());
            }
            let code = launch_result?;
            if code != 0 || failed.is_some() {
                return Err(format!("隔离解压未正常完成（沙盒守护程序退出码 {code}）"));
            }
            let (action, outcome) = if input.is_relay {
                ("接力解压", "已保留原暂存")
            } else {
                ("首层解压", "已中止导入")
            };
            let receipt =
                parsed_receipt.ok_or_else(|| format!("{action}缺少本次沙盒状态回执，{outcome}"))?;
            if receipt.phase != AgentPhase::LaunchGame
                || receipt.state != AgentLifecycleState::Completed
                || receipt.exit_code != Some(0)
            {
                return Err(format!("{action}回执未确认成功，{outcome}"));
            }
            receipt
        };

        // 沙盒已停止，立即清理本次只读输入副本、启动指令与临时档案。
        drop(import_work_cleanup);
        Ok(ImportOutput {
            cleanup: output_cleanup,
            source_kind,
            suggested_title,
            copied_source_files,
            receipt_candidates: receipt.candidate_executables,
        })
    }

    fn finish_stage(
        &self,
        staging_dir: &Path,
        output: DirCleanupGuard<'_>,
        receipt_candidates: &[String],
        mut meta: PersistedStageMetadata,
        previous: Option<&PersistedStageMetadata>,
    ) -> Result<IsolatedImportStagingResult, String> {
        // 宿主机侧零执行纯静态扫描未确认输出（剔除任何符号链接并合并候选 .exe 与 RTP 特征）
        reject_reparse_points_in_tree(&output.path)?;
        if !has_any_regular_files(&output.path) {
            return Err(
                "隔离拆包或安装向导结束后未检测到任何有效游戏文件（可能已取消安装向导）"
                    .to_string(),
            );
        }

        let exe_candidates = scan_and_merge_staging_exe_candidates(
            &output.path,
            &meta.suggested_title,
            receipt_candidates,
        )?;
        let nested = scan_staging_nested_candidates(&output.path)?;
        let staging_files = if exe_candidates.is_empty()
            && nested.archives.is_empty()
            && nested.installers.is_empty()
        {
            scan_staging_files(&output.path)?
        } else {
            Vec::new()
        };
        if previous.is_some()
            && meta.source_kind == "installer"
            && !has_meaningful_installer_payload(&output.path)
        {
            return Err(
                "接力安装未检测到有效非空游戏文件（仅发现空占位、零字节文件或安装日志，可能已取消安装），已保留上一层暂存供重试"
                    .to_string(),
            );
        }
        meta.detected_rtp = detect_rpg_maker_rtp_in_dir(&output.path, 3);
        let engine_detection =
            detect_game_engine_for_exe(&output.path, exe_candidates.first().map(String::as_str))
                .map_err(|e| format!("静态识别暂存游戏引擎失败：{e}"))?;

        let result = IsolatedImportStagingResult {
            staging_id: meta.staging_id.clone(),
            source_path: meta.source_path.clone(),
            source_kind: meta.source_kind.clone(),
            suggested_title: meta.suggested_title.clone(),
            exe_candidates,
            detected_rtp: meta.detected_rtp,
            engine_detection,
            nested_archive_candidates: nested.archives,
            nested_installer_candidates: nested.installers,
            staging_files,
            relay_depth: meta.relay_depth,
            max_relay_depth: MAX_ISOLATED_IMPORT_RELAY_DEPTH,
        };
        self.publish_stage(output, staging_dir, meta, previous)?;
        Ok(result)
    }

    fn reserve_import(
        &self,
        vault: &VaultLayout,
        runtime_pack: Option<&RuntimePackManager>,
        is_archive_import: bool,
        needs_seven_zip: bool,
    ) -> Result<(SandboxLease, bool), String> {
        let lease = self
            .coordinator
            .reserve(SandboxTaskKind::IsolatedImport, None)?;
        if !is_archive_import {
            return Ok((lease, false));
        }
        // 初检后组件可能已被卸载或替换。仅以持槽复核结果构造启动清单，失败时自动释放槽位。
        let status = verify_seven_zip_module_status(vault, runtime_pack)?;
        if status.verification_state == RuntimeVerificationState::Corrupted {
            return Err("7-Zip 组件复核异常（Corrupted），已中止隔离解压，请先修复组件".into());
        }
        if needs_seven_zip && !status.installed {
            return Err(
                "隔离解压所需的 7-Zip 组件未安装或已被卸载，请在「运行库配件箱」重新获取后重试"
                    .into(),
            );
        }
        Ok((lease, status.installed))
    }

    fn publish_stage(
        &self,
        mut output: DirCleanupGuard<'_>,
        staging_dir: &Path,
        stage_meta: PersistedStageMetadata,
        previous: Option<&PersistedStageMetadata>,
    ) -> Result<(), String> {
        let meta_json = serde_json::to_vec_pretty(&stage_meta)
            .map_err(|e| format!("序列化暂存元数据失败：{e}"))?;
        if meta_json.len() as u64 > MAX_STAGE_METADATA_BYTES {
            return Err(format!(
                "暂存元数据大小为 {} 字节，超过上限 {MAX_STAGE_METADATA_BYTES} 字节，已中止发布",
                meta_json.len()
            ));
        }
        // 元数据路径由宿主机独占创建，拒绝覆写输出中预置的同名文件或硬链接。
        File::create_new(output.path.join(STAGE_META_FILE_NAME))
            .and_then(|mut file| file.write_all(&meta_json))
            .map_err(|e| format!("写入暂存元数据文件失败：{e}"))?;
        let backup = if let Some(old) = previous {
            let games = staging_dir.parent().ok_or("暂存目录缺少父目录")?;
            let backup = relay_backup_dir(games, &stage_meta.staging_id, &generate_staging_id())?;
            ensure_no_reparse_points_in_path(staging_dir)
                .map_err(|e| format!("切换前暂存目录路径不安全：{e}"))?;
            if Self::verify_stage_identity(staging_dir, &stage_meta.staging_id)? != *old {
                return Err("接力期间原暂存元数据发生变化，已中止切换".into());
            }
            replace_stage(staging_dir, &output.path, &backup)?;
            Some(backup)
        } else {
            fs::rename(&output.path, staging_dir)
                .map_err(|e| format!("发布待确认的隔离输出目录失败：{e}"))?;
            None
        };
        // 发布后原路径不再归本次任务所有，不能清理后来同名的目录。
        output.path.clear();
        self.staged_records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(stage_meta.staging_id.clone(), stage_meta);
        if let Some(backup) = backup
            && let Err(err) = remove_dir_force(&backup)
        {
            eprintln!("隔离接力已成功，清理上一层暂存目录 {backup:?} 失败：{err}");
        }
        Ok(())
    }

    pub(super) fn ensure_guest_agent_ready(&self, vault: &VaultLayout) -> Result<(), String> {
        let target_path = vault.guest_agent_exe_path();
        if let Some(src) = locate_guest_agent_source(self.guest_agent_override.as_deref()) {
            return sync_validated_guest_agent(&src, &target_path);
        }

        if target_path.is_file() {
            return validate_existing_guest_agent(&target_path);
        }

        if self.allow_missing_guest_agent_for_mock {
            return Ok(());
        }

        Err(super::guest_agent::missing_agent_message())
    }

    /// 当上次接力发生双重改名失败而留下受保护备份、且原 `_staging_<id>` 仍空缺时，验证磁盘身份后自动恢复。
    pub(super) fn restore_relay_backup_if_needed(
        vault: &VaultLayout,
        staging_id: &str,
        staging_dir: &Path,
    ) -> Result<(), String> {
        if staging_dir
            .try_exists()
            .map_err(|e| format!("检查隔离暂存目录 {staging_dir:?} 失败：{e}"))?
        {
            return Ok(());
        }
        let games_dir = vault.games_dir();
        if !games_dir
            .try_exists()
            .map_err(|e| format!("检查游戏目录 {games_dir:?} 失败：{e}"))?
        {
            return Ok(());
        }
        let prefix = format!("{RELAY_BACKUP_PREFIX}{}_", staging_id.to_ascii_lowercase());
        let mut matched = Vec::new();
        for entry in
            fs::read_dir(&games_dir).map_err(|e| format!("扫描受保护接力备份目录失败：{e}"))?
        {
            let entry = entry.map_err(|e| format!("读取游戏目录项失败：{e}"))?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let lower = name_str.to_ascii_lowercase();
            let Some(suffix) = lower.strip_prefix(&prefix) else {
                continue;
            };
            if suffix.len() != 12 || !suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let cand = entry.path();
            let Ok(meta) = fs::symlink_metadata(&cand) else {
                continue;
            };
            if is_reparse_point_meta(&meta) || !meta.is_dir() {
                continue;
            }
            if Self::verify_stage_identity(&cand, staging_id).is_ok() {
                matched.push(cand);
            }
        }
        match matched.len() {
            0 => Ok(()),
            1 => fs::rename(&matched[0], staging_dir)
                .map_err(|e| format!("从受保护接力备份 {:?} 恢复暂存目录失败：{e}", matched[0])),
            _ => Err(format!(
                "检测到多个同会话受保护接力备份（stagingId={staging_id}），请人工核查 Games 目录后重试"
            )),
        }
    }
}

pub(super) fn verify_seven_zip_module_status(
    vault: &VaultLayout,
    runtime_pack: Option<&RuntimePackManager>,
) -> Result<crate::runtime_pack::RuntimeModuleStatus, String> {
    if let Some(mgr) = runtime_pack {
        mgr.verify_module(vault, RuntimeModuleId::SevenZipCli)
    } else {
        RuntimePackManager::new().verify_module(vault, RuntimeModuleId::SevenZipCli)
    }
}

/// 通过 `RuntimePackManager::verify_module` 检查 `<Vault>\RuntimePack\7zip` 是否已就绪且未处于 `Corrupted` 异常态。
pub fn is_seven_zip_installed_in_vault(vault: &VaultLayout) -> bool {
    RuntimePackManager::new()
        .verify_module(vault, RuntimeModuleId::SevenZipCli)
        .map(|st| st.installed && st.verification_state != RuntimeVerificationState::Corrupted)
        .unwrap_or(false)
}

/// 校验 `staging_id` 合法性（仅允许 4~32 位小写字母、数字、下划线或连字符，彻底拦截路径穿越）。
pub fn validate_staging_id(staging_id: &str) -> Result<(), String> {
    let trimmed = staging_id.trim();
    if trimmed.len() < 4 || trimmed.len() > 32 || trimmed != staging_id {
        return Err(format!("非法的暂存会话标识符：{staging_id:?}"));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("暂存会话标识符包含非法字符：{staging_id:?}"));
    }
    Ok(())
}

fn generate_staging_id() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    hex[..12].to_string()
}

fn checked_relay_file(root: &Path, path: &Path) -> Result<PathBuf, String> {
    ensure_no_reparse_points_under_root(root, path)
        .map_err(|e| format!("接力文件路径包含重解析点或越界：{e}"))?;
    let file =
        ensure_child_path(root, path).map_err(|e| format!("接力文件越出暂存目录边界：{e}"))?;
    if file
        .file_name()
        .is_some_and(|name| name.eq_ignore_ascii_case(STAGE_META_FILE_NAME))
    {
        return Err("禁止将暂存元数据文件作为接力目标".into());
    }
    let meta = fs::symlink_metadata(&file)
        .map_err(|e| format!("无法读取接力文件 {file:?} 的属性：{e}"))?;
    if !meta.is_file() || is_reparse_point_meta(&meta) {
        return Err(format!("接力目标必须是非重解析点的常规文件：{file:?}"));
    }
    Ok(file)
}

fn import_output_dir(games: &Path, run_id: &str) -> Result<PathBuf, String> {
    let raw = games.join(format!("_import_output_{run_id}"));
    ensure_no_reparse_points_in_path(&raw)
        .map_err(|e| format!("校验隔离暂存输出目录重解析点失败：{e}"))?;
    ensure_child_path(games, &raw).map_err(|e| format!("构造隔离游戏暂存输出目录失败：{e}"))
}

fn relay_backup_dir(games: &Path, staging_id: &str, run_id: &str) -> Result<PathBuf, String> {
    validate_staging_id(staging_id)?;
    let raw = games.join(format!("{RELAY_BACKUP_PREFIX}{staging_id}_{run_id}"));
    ensure_no_reparse_points_in_path(&raw)
        .map_err(|e| format!("校验受保护接力备份目录重解析点失败：{e}"))?;
    ensure_child_path(games, &raw).map_err(|e| format!("构造受保护接力备份目录失败：{e}"))
}

/// 两次改名都在同一父目录内完成。旧层不交给清理守卫，以免回迁失败后丢失唯一副本。
fn replace_stage(staging: &Path, output: &Path, backup: &Path) -> Result<(), String> {
    fs::rename(staging, backup).map_err(|e| format!("暂移上一层隔离暂存目录失败：{e}"))?;
    if let Err(err) = fs::rename(output, staging) {
        return Err(match fs::rename(backup, staging) {
            Ok(()) => format!("切换接力输出失败：{err}，原暂存目录已回迁，可重试"),
            Err(restore) => format!(
                "切换接力输出失败：{err}，原暂存目录回迁失败：{restore}，原文件保留在 {backup:?}"
            ),
        });
    }
    Ok(())
}

pub(super) fn resolve_staging_game_dir(
    vault: &VaultLayout,
    staging_id: &str,
) -> Result<PathBuf, String> {
    validate_staging_id(staging_id)?;
    let dir_name = format!("_staging_{staging_id}");
    let raw_dir = vault.games_dir().join(dir_name);
    ensure_no_reparse_points_under_root(vault.root(), &raw_dir)
        .map_err(|e| format!("安全拦截：隔离拆包暂存目录包含重解析点：{e}"))?;
    ensure_child_path(&vault.games_dir(), &raw_dir)
        .map_err(|e| format!("校验隔离拆包暂存目录路径失败：{e}"))
}

/// 将外部文件列表以纯字节流只读打开并拷贝至隔离暂存输入目录 `<Vault>\Profiles\_import_<id>\input\`。
///
/// 即使源文件位于 `C:\Users\...\Downloads` 或桌面，也只以普通只读文件流读取字节，绝不挂载外部目录或跟随符号链接/重解析点。
pub(super) fn copy_files_readonly_stream_to_input(
    source_files: &[PathBuf],
    host_input_dir: &Path,
    primary: Option<&FileSnapshot>,
) -> Result<Vec<CopiedFile>, String> {
    copy_input_with_space_check(
        source_files,
        host_input_dir,
        primary,
        galvault_core::protocol::ensure_copy_space,
    )
}

fn copy_input_with_space_check(
    source_files: &[PathBuf],
    host_input_dir: &Path,
    primary: Option<&FileSnapshot>,
    check_space: impl FnOnce(&Path, u64) -> Result<(), String>,
) -> Result<Vec<CopiedFile>, String> {
    ensure_not_reparse_point(host_input_dir).map_err(|e| {
        format!(
            "安全拦截：隔离输入目标目录 {:?} 包含重解析点：{e}",
            host_input_dir
        )
    })?;

    // 先汇总整组分卷和伴随文件，空间不足时连首卷也不创建。
    let mut required = 0u64;
    let mut seen_dest_names = HashSet::with_capacity(source_files.len());
    let mut plan = Vec::with_capacity(source_files.len());

    for src in source_files {
        let safe_name = extract_safe_single_filename(src)?;
        if !seen_dest_names.insert(safe_name.to_ascii_lowercase()) {
            continue;
        }

        let dst_path = ensure_child_path(host_input_dir, &host_input_dir.join(&safe_name))
            .map_err(|e| format!("目标暂存输入路径越界：{e}"))?;

        let (_, meta) = open_import_file(src)?;
        required = required
            .checked_add(meta.len())
            .ok_or("隔离输入暂存总大小溢出")?;
        plan.push((src, dst_path, meta.len()));
    }
    check_space(host_input_dir, required)?;

    let mut buf = vec![0u8; COPY_STREAM_BUF_SIZE];
    let mut copied = Vec::with_capacity(plan.len());
    for (src, dst_path, size) in plan {
        let (mut reader, before_copy) = open_import_file(src)?;
        if size != before_copy.len()
            || primary.is_some_and(|probe| probe.path == *src && !probe.matches(&before_copy))
        {
            return Err("探测后、复制前源文件发生变化，请重新导入".into());
        }
        let absolute_source = std::path::absolute(src)
            .map_err(|e| format!("解析源文件 {src:?} 的绝对路径失败：{e}"))?;
        let mut writer = File::create_new(&dst_path)
            .map_err(|e| format!("创建隔离输入暂存文件 {:?} 失败：{e}", dst_path))?;

        let mut copied_bytes = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("流式读取源文件 {:?} 失败：{e}", src))?;
            if n == 0 {
                break;
            }
            if n as u64 > size - copied_bytes {
                return Err(format!("复制时源文件 {src:?} 超出预检大小，请重新导入"));
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("写入隔离输入暂存文件 {:?} 失败：{e}", dst_path))?;
            copied_bytes += n as u64;
        }
        writer
            .flush()
            .map_err(|e| format!("刷盘隔离输入暂存文件 {:?} 失败：{e}", dst_path))?;
        let after_copy = reader
            .metadata()
            .map_err(|e| format!("复核源文件 {src:?} 失败：{e}"))?;
        if before_copy.len() != after_copy.len()
            || before_copy.modified().ok() != after_copy.modified().ok()
        {
            return Err(format!("复制时源文件 {src:?} 发生变化，请重新导入"));
        }
        copied.push(
            CopiedFile::record(absolute_source, &before_copy, copied_bytes)
                .ok_or_else(|| format!("复制时源文件 {src:?} 大小发生变化，请重新导入"))?,
        );
    }

    Ok(copied)
}

fn has_meaningful_installer_payload(root: &Path) -> bool {
    if is_reparse_point_path(root).unwrap_or(true) {
        return false;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name
            .to_string_lossy()
            .eq_ignore_ascii_case(STAGE_META_FILE_NAME)
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_file() {
            if meta.len() == 0 {
                continue;
            }
            let is_insignificant_log_or_temp = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "log" | "tmp" | "temp" | "lock" | "dmp"
                    )
                });
            if !is_insignificant_log_or_temp {
                return true;
            }
        } else if meta.is_dir() && has_meaningful_installer_payload(&path) {
            return true;
        }
    }
    false
}

fn has_any_regular_files(root: &Path) -> bool {
    if is_reparse_point_path(root).unwrap_or(true) {
        return false;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name
            .to_string_lossy()
            .eq_ignore_ascii_case(STAGE_META_FILE_NAME)
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_file() {
            return true;
        }
        if meta.is_dir() && has_any_regular_files(&path) {
            return true;
        }
    }
    false
}

/// 递归清除只读文件属性并彻底删除目标临时目录（若目标自身为重解析点仅移除链接自身，绝不跟随）。
pub(super) fn remove_dir_force(dir: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if is_reparse_point_meta(&meta) {
        return fs::remove_dir(dir).or_else(|_| fs::remove_file(dir));
    }
    clear_readonly_recursive(dir);
    fs::remove_dir_all(dir)
}

fn clear_readonly_recursive(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if is_reparse_point_meta(&meta) {
        return;
    }
    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                clear_readonly_recursive(&entry.path());
            }
        }
    } else {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn create_import_work_dirs<'a>(
    import_work_root: &Path,
    children: [&Path; 3],
    lease: &'a SandboxLease,
) -> Result<DirCleanupGuard<'a>, String> {
    fs::create_dir(import_work_root)
        .map_err(|e| format!("创建隔离导入工作目录 {import_work_root:?} 失败：{e}"))?;
    let guard = DirCleanupGuard::new(import_work_root.to_owned(), lease);
    for dir in children {
        fs::create_dir(dir).map_err(|e| format!("创建隔离导入子目录 {dir:?} 失败：{e}"))?;
    }
    Ok(guard)
}

pub(super) struct DirCleanupGuard<'a> {
    path: PathBuf,
    lease: &'a SandboxLease,
}

impl<'a> DirCleanupGuard<'a> {
    pub(super) fn new(path: PathBuf, lease: &'a SandboxLease) -> Self {
        Self { path, lease }
    }

    /// 仅用于确认停止后的显式清理，失败时由 Drop 再试一次。
    pub(super) fn finish(mut self) -> std::io::Result<()> {
        debug_assert!(self.lease.mounts_released());
        remove_dir_force(&self.path)?;
        self.path.clear();
        Ok(())
    }
}

impl Drop for DirCleanupGuard<'_> {
    fn drop(&mut self) {
        let path = std::mem::take(&mut self.path);
        if path.as_os_str().is_empty() {
            return;
        }
        self.lease.cleanup_after_stop(move || {
            if let Err(err) = remove_dir_force(&path) {
                eprintln!("清理隔离任务暂存目录 {path:?} 失败：{err}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root(lease: &SandboxLease) -> DirCleanupGuard<'_> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .canonicalize()
            .unwrap()
            .join(format!("stage-test-{}", Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        DirCleanupGuard::new(root, lease)
    }

    #[test]
    fn legacy_stage_metadata_and_result_default_to_initial_depth() {
        let mut raw = serde_json::json!({
            "stagingId": "old-stage", "sourcePath": "旧包.zip", "sourceKind": "archive",
            "detectedRtp": null
        });
        let meta: PersistedStageMetadata = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(meta.relay_depth, 0);
        assert!(meta.suggested_title.is_empty());
        assert!(meta.deletable_source_files.is_empty());

        raw["suggestedTitle"] = "旧包".into();
        raw["exeCandidates"] = serde_json::json!([]);
        let result: IsolatedImportStagingResult = serde_json::from_value(raw).unwrap();
        assert_eq!((result.relay_depth, result.max_relay_depth), (0, 5));
        assert!(result.nested_archive_candidates.is_empty());
        assert!(result.nested_installer_candidates.is_empty());
        assert!(result.staging_files.is_empty());
    }

    #[test]
    fn input_space_is_checked_for_all_distinct_volumes_before_writing() {
        let lease = IsolatedImportManager::new()
            .coordinator
            .reserve(SandboxTaskKind::IsolatedImport, None)
            .unwrap();
        let root = test_root(&lease);
        let input = root.path.join("input");
        fs::create_dir(&input).unwrap();
        let first = root.path.join("game.001");
        let second = root.path.join("game.002");
        fs::write(&first, b"abc").unwrap();
        fs::write(&second, b"de").unwrap();
        let files = [first.clone(), second, first];
        let err = copy_input_with_space_check(&files, &input, None, |dir, bytes| {
            assert_eq!(dir, input);
            assert_eq!(bytes, 5);
            Err("模拟空间不足".into())
        })
        .unwrap_err();
        assert!(err.contains("空间不足"));
        assert_eq!(fs::read_dir(&input).unwrap().count(), 0);
        assert_eq!(
            copy_files_readonly_stream_to_input(&files, &input, None)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn relay_restores_previous_stage_when_second_rename_fails() {
        let manager = IsolatedImportManager::new();
        let lease = manager
            .coordinator
            .reserve(SandboxTaskKind::IsolatedImport, None)
            .unwrap();
        let root = test_root(&lease);
        let stage = root.path.join("_staging_123456789abc");
        let backup = root.path.join("_import_output_0123456789ab");
        fs::create_dir(&stage).unwrap();
        fs::write(stage.join(STAGE_META_FILE_NAME), b"original").unwrap();
        fs::write(stage.join("inner.zip"), b"archive").unwrap();
        // 输出消失时第一次改名成功，第二次必然失败，必须当场回迁。
        let error = replace_stage(&stage, &root.path.join("missing"), &backup).unwrap_err();
        assert!(error.contains("已回迁"), "{error}");
        assert!(!backup.exists());
        assert_eq!(
            fs::read(stage.join(STAGE_META_FILE_NAME)).unwrap(),
            b"original"
        );
        assert_eq!(fs::read(stage.join("inner.zip")).unwrap(), b"archive");
    }

    #[test]
    fn import_rechecks_seven_zip_after_reservation_and_releases_slot_on_failure() {
        let setup = IsolatedImportManager::new()
            .coordinator
            .reserve(SandboxTaskKind::RuntimeExtraction, None)
            .unwrap();
        let root = test_root(&setup);
        let manager = IsolatedImportManager::new();
        let vault = VaultLayout::new(&root.path).unwrap();
        vault.ensure_vault_dirs().unwrap();
        let module = vault.runtime_pack_dir().join("7zip");
        fs::create_dir_all(&module).unwrap();
        fs::write(module.join("7z.exe"), b"MZ-stub-7z").unwrap();
        assert!(is_seven_zip_installed_in_vault(&vault));
        // 模拟初检通过后、导入取得槽位前组件被卸载。
        fs::remove_file(module.join("7z.exe")).unwrap();
        fs::remove_dir(&module).unwrap();
        let err = manager
            .reserve_import(&vault, None, true, true)
            .err()
            .unwrap();
        assert!(err.contains("7-Zip") && err.contains("卸载"), "{err}");
        manager.coordinator.check_sandbox_available().unwrap();
        let (_lease, usable) = manager.reserve_import(&vault, None, true, false).unwrap();
        assert!(!usable);
    }

    #[test]
    fn work_guard_cleans_partial_creation_and_never_claims_existing_root() {
        let manager = IsolatedImportManager::new();
        let lease = manager
            .coordinator
            .reserve(SandboxTaskKind::IsolatedImport, None)
            .unwrap();
        let root = test_root(&lease);
        let work = root.path.join("_import_test");
        let input = work.join("input");
        let profile = work.join("profile");
        // 第二次创建同名子目录必定失败，第一步创建的目录也必须随根清理。
        let create = || create_import_work_dirs(&work, [&input, &input, &profile], &lease);
        assert!(create().err().unwrap().contains("创建隔离导入子目录"));
        assert!(!work.try_exists().unwrap());

        fs::create_dir(&work).unwrap();
        fs::write(work.join("keep"), b"keep").unwrap();
        assert!(create().err().unwrap().contains("创建隔离导入工作目录"));
        assert_eq!(fs::read(work.join("keep")).unwrap(), b"keep");
    }

    #[test]
    fn stage_metadata_limits_match_before_publication_and_after_restart() {
        let manager = IsolatedImportManager::new();
        let lease = manager
            .coordinator
            .reserve(SandboxTaskKind::IsolatedImport, None)
            .unwrap();
        let root = test_root(&lease);
        let output = root.path.join("output");
        let stage = root.path.join("stage");
        let create_output = || {
            fs::create_dir(&output).unwrap();
            DirCleanupGuard::new(output.clone(), &lease)
        };
        let id = "test-stage";
        let mut meta = PersistedStageMetadata {
            staging_id: id.into(),
            source_path: "中文归档.zip".into(),
            source_kind: "archive".into(),
            copied_source_files: vec![],
            deletable_source_files: vec![],
            detected_rtp: None,
            relay_depth: 0,
            suggested_title: "中文归档".into(),
        };
        let size = serde_json::to_vec_pretty(&meta).unwrap().len();
        meta.source_path
            .push_str(&"x".repeat(MAX_STAGE_METADATA_BYTES as usize - size));
        let mut oversized = meta.clone();
        oversized.source_path.push('x');
        let err = manager
            .publish_stage(create_output(), &stage, oversized, None)
            .unwrap_err();
        assert!(err.contains("超过上限"), "{err}");
        assert!(!output.exists());
        assert!(!stage.exists());
        assert!(manager.active_staging_ids().is_empty());

        manager
            .publish_stage(create_output(), &stage, meta.clone(), None)
            .unwrap();
        let path = stage.join(STAGE_META_FILE_NAME);
        assert_eq!(fs::metadata(&path).unwrap().len(), MAX_STAGE_METADATA_BYTES);
        let restarted = IsolatedImportManager::new();
        let load = || restarted.load_stage_metadata(&stage, id);
        assert_eq!(load().unwrap().source_path, meta.source_path);
        let err = restarted
            .load_stage_metadata(&stage, "other-stage")
            .unwrap_err();
        assert!(err.contains("会话标识不匹配"), "{err}");

        // 接力执行期间磁盘上的层数发生变化，即使标识相同也不能覆写现场或更新缓存。
        let mut changed = meta.clone();
        changed.relay_depth = 2;
        let disk = serde_json::to_vec(&changed).unwrap();
        fs::write(&path, &disk).unwrap();
        let mut next = meta.clone();
        next.relay_depth = 1;
        let err = manager
            .publish_stage(create_output(), &stage, next, Some(&meta))
            .unwrap_err();
        assert!(err.contains("原暂存元数据发生变化"), "{err}");
        assert!(!output.exists());
        assert_eq!(fs::read(&path).unwrap(), disk);
        // 磁盘元数据变化后，转正加载也必须拒绝继续使用失效缓存。
        let load_err = manager.load_stage_metadata(&stage, id).unwrap_err();
        assert!(load_err.contains("与当前会话记录不符"), "{load_err}");

        fs::write(&path, vec![b' '; MAX_STAGE_METADATA_BYTES as usize + 1]).unwrap();
        assert!(load().unwrap_err().contains("超过上限"));
        fs::write(&path, b"{").unwrap();
        assert!(load().unwrap_err().contains("JSON 损坏"));
        fs::remove_file(&path).unwrap();
        assert!(load().unwrap_err().contains("文件不存在"));
        fs::create_dir(&path).unwrap();
        assert!(load().unwrap_err().contains("读取暂存元数据失败"));
    }
}
