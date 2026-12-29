//! `SandboxProvider` 引擎解耦接口、`wsb.exe --raw` JSON 契约与安全 `.wsb` XML 构建器。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::model::{
    GameProfile, GameStorageMode, GpuMode, NetworkMode, SandboxPolicy, validate_memory_mb,
};
use crate::path_guard::{
    contains_parent_dir_component, ensure_child_sandbox_path, ensure_no_reparse_points_in_path,
    is_windows_or_platform_absolute, path_comparison_tokens, paths_overlap, resolve_hybrid_path,
    strip_verbatim_prefix_str, tokens_overlap_case_insensitive, validate_no_nul_or_ads_in_path,
};
use crate::protocol::{
    GUEST_SPEC_DIR, SANDBOX_GAME_DIR, SANDBOX_PROFILE_DIR, SANDBOX_ROOT, SANDBOX_RUNTIME_DIR,
};
use crate::vault::VaultLayout;

/// 标记当前编译视图是否启用了测试专用隔离路径豁免（生产构建恒为 `false`）。
pub const ISOLATED_TEST_PATH_EXEMPTION_ENABLED: bool =
    cfg!(any(test, feature = "test-isolation-paths"));

/// `wsb exec -r ExistingLogin` 在远程桌面尚未完成用户登录时返回的退出码（`0x80070520` / `ERROR_NO_SUCH_LOGON_SESSION`）。
pub const WSB_ERR_NO_SUCH_LOGON_SESSION: i32 = -2147023584;

/// 单个宿主机目录映射至沙盒内部的挂载声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MappedFolderSpec {
    pub host_folder: PathBuf,
    pub sandbox_folder: String,
    pub read_only: bool,
}

/// 沙盒实例启动配置（聚合隔离策略与目录挂载列表）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxStartConfig {
    pub policy: SandboxPolicy,
    pub mapped_folders: Vec<MappedFolderSpec>,
    #[serde(default)]
    pub memory_mb: Option<u32>,
}

#[derive(Debug, Clone)]
struct ResolvedMappedFolder {
    host_folder: PathBuf,
    host_tokens: Vec<String>,
    sandbox_folder: PathBuf,
    sandbox_tokens: Vec<String>,
    read_only: bool,
}

impl SandboxStartConfig {
    /// 为标准单游戏运行会话构建严格符合「一游一仓」隔离规范的启动配置（4 项最小挂载，绝不挂载 `Snapshots`）：
    /// 1. `<Vault>\RuntimePack` -> `C:\GalVault\RuntimePack`（强制只读）；
    /// 2. `<Vault>\Specs\<GameID>` -> `C:\GalVault\Spec`（强制只读，承载 `launch_spec.json`）；
    /// 3. 当前游戏本体目录 -> `C:\GalVault\Game`（读写权限遵循 `policy.game_dir_read_only`）；
    /// 4. `<Vault>\Profiles\<GameID>` -> `C:\GalVault\Profile`（独占读写）。
    pub fn for_game_session(vault: &VaultLayout, profile: &GameProfile) -> CoreResult<Self> {
        // 先在 canonicalize 之前对 Vault 固定根和单游戏托管目录逐级拒绝重解析点
        vault.ensure_game_paths_no_reparse_points(&profile.game_id)?;

        if let GameStorageMode::ExternalReference { root_dir } = &profile.storage_mode {
            ensure_no_reparse_points_in_path(root_dir).map_err(|_| CoreError::ForbiddenMount {
                host_folder: root_dir.clone(),
                sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                reason: "外部引用游戏目录或其祖先包含重解析点（符号链接/目录联接），严禁挂载",
            })?;
        }

        let host_game_dir = profile.resolve_host_game_dir(vault)?;
        if matches!(
            profile.storage_mode,
            GameStorageMode::ExternalReference { .. }
        ) && paths_overlap(&host_game_dir, vault.root())?
        {
            return Err(CoreError::ForbiddenMount {
                host_folder: host_game_dir,
                sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                reason: "外部引用游戏目录不能与 Vault 保险库根目录存在任何包含或祖先重叠",
            });
        }

        let host_spec_dir = vault.game_spec_dir(&profile.game_id)?;
        let host_profile_dir = vault.profile_dir(&profile.game_id)?;
        let config = Self {
            policy: profile.policy.clone(),
            memory_mb: profile.policy.memory_mb,
            mapped_folders: vec![
                MappedFolderSpec {
                    host_folder: vault.runtime_pack_dir(),
                    sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
                    read_only: true,
                },
                MappedFolderSpec {
                    host_folder: host_spec_dir,
                    sandbox_folder: GUEST_SPEC_DIR.to_string(),
                    read_only: true,
                },
                MappedFolderSpec {
                    host_folder: host_game_dir,
                    sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                    read_only: profile.policy.game_dir_read_only,
                },
                MappedFolderSpec {
                    host_folder: host_profile_dir,
                    sandbox_folder: SANDBOX_PROFILE_DIR.to_string(),
                    read_only: false,
                },
            ],
        };
        config.validate()?;
        Ok(config)
    }

    /// 严格校验整个沙盒启动配置及所有挂载项安全性（防越界、防用户目录泄露、防重解析点、防宿主机及沙盒双向重叠）。
    pub fn validate(&self) -> CoreResult<()> {
        self.validate_and_resolve().map(|_| ())
    }

    fn validate_and_resolve(&self) -> CoreResult<Vec<ResolvedMappedFolder>> {
        validate_memory_mb(self.memory_mb)?;
        let mut resolved: Vec<ResolvedMappedFolder> = Vec::with_capacity(self.mapped_folders.len());

        for folder in &self.mapped_folders {
            let item = validate_mapped_folder_resolved(folder)?;

            for existing in &resolved {
                if tokens_overlap_case_insensitive(&existing.sandbox_tokens, &item.sandbox_tokens) {
                    return Err(CoreError::ForbiddenMount {
                        host_folder: folder.host_folder.clone(),
                        sandbox_folder: folder.sandbox_folder.clone(),
                        reason: "沙盒内挂载目标路径存在重复或嵌套覆盖冲突",
                    });
                }
                if tokens_overlap_case_insensitive(&existing.host_tokens, &item.host_tokens) {
                    return Err(CoreError::ForbiddenMount {
                        host_folder: folder.host_folder.clone(),
                        sandbox_folder: folder.sandbox_folder.clone(),
                        reason: "多个宿主机挂载目录之间存在重复或祖先/后代重叠冲突",
                    });
                }
            }
            resolved.push(item);
        }

        Ok(resolved)
    }
}

/// 校验单个目录挂载项是否满足 GalVault 安全红线，返回规范化后的沙盒内挂载路径。
pub fn validate_mapped_folder(folder: &MappedFolderSpec) -> CoreResult<PathBuf> {
    validate_mapped_folder_resolved(folder).map(|item| item.sandbox_folder)
}

fn validate_mapped_folder_resolved(folder: &MappedFolderSpec) -> CoreResult<ResolvedMappedFolder> {
    validate_no_nul_or_ads_in_path(&folder.host_folder).map_err(|_| CoreError::ForbiddenMount {
        host_folder: folder.host_folder.clone(),
        sandbox_folder: folder.sandbox_folder.clone(),
        reason: "宿主机挂载路径为空、含 NUL 字节或包含 NTFS 备用数据流",
    })?;

    if !is_windows_or_platform_absolute(&folder.host_folder) {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "宿主机挂载目录必须为绝对路径",
        });
    }

    if contains_parent_dir_component(&folder.host_folder) {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "宿主机挂载目录不允许包含 '..' 穿越组件",
        });
    }

    let norm_sandbox = ensure_child_sandbox_path(&folder.sandbox_folder).map_err(|_| {
        CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: r"沙盒挂载目标必须是 C:\GalVault\ 下的合法子路径，不得含穿越、备用数据流或保留设备名",
        }
    })?;
    let root_tokens = path_comparison_tokens(Path::new(SANDBOX_ROOT));
    let sb_tokens = path_comparison_tokens(&norm_sandbox);

    // 在 canonicalize 之前先逐级拒绝宿主机挂载路径上的任何重解析点（防止 Junction 指向他仓或敏感目录）
    ensure_no_reparse_points_in_path(&folder.host_folder).map_err(|err| match err {
        CoreError::ReparsePointDetected { .. } => CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "宿主机挂载路径或其祖先目录包含重解析点（符号链接/目录联接），严禁挂载",
        },
        other => other,
    })?;

    // 解析宿主机目录（若已存在则含 canonicalize 规范真实物理路径）
    let norm_host = resolve_hybrid_path(&folder.host_folder)?;
    let host_tokens = path_comparison_tokens(&norm_host);

    // 1. 严禁直接挂载磁盘驱动器根目录（如 C:\ 或 D:\）
    if host_tokens.len() <= 2 {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "严禁将宿主机磁盘根目录直接挂载进沙盒",
        });
    }

    // 2. 严禁挂载 Windows 操作系统核心目录与系统程序目录
    let top_dir = &host_tokens[2];
    if matches!(
        top_dir.to_ascii_lowercase().as_str(),
        "windows"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "$recycle.bin"
            | "system volume information"
    ) {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "严禁挂载宿主机系统核心目录或程序安装目录",
        });
    }

    // 3. 严禁挂载宿主机用户目录（<Drive>:\Users）；生产构建彻底关闭任何测试路径豁免
    if top_dir.eq_ignore_ascii_case("users") && !is_allowed_isolated_test_subdir(&host_tokens) {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: r"严禁将宿主机系统用户目录（C:\Users）或其个人数据目录挂载进沙盒",
        });
    }

    let last_host_seg = host_tokens.last().map(|s| s.as_str()).unwrap_or("");

    // 4. 严禁把整个 Games / Profiles / Snapshots / Specs 父目录直接挂载（违反「一游一仓」物理隔离）
    if last_host_seg.eq_ignore_ascii_case("games")
        || last_host_seg.eq_ignore_ascii_case("profiles")
        || last_host_seg.eq_ignore_ascii_case("snapshots")
        || last_host_seg.eq_ignore_ascii_case("specs")
    {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "违反一游一仓隔离原则：严禁将整个 Games、Profiles、Snapshots 或 Specs 父目录直接挂载进沙盒",
        });
    }

    // 4b. 严禁将宿主机独占快照仓（<Vault>\Snapshots\<GameID> 或旧 Profiles\<GameID>\Snapshots）的任何子目录挂载进沙盒
    if is_host_vault_store_path(&norm_host, &host_tokens, "Snapshots") {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "严禁将宿主机独占快照仓（Snapshots）或其子目录挂载进沙盒",
        });
    }
    if is_host_vault_store_path(&norm_host, &host_tokens, "Screenshots") {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "严禁将宿主机独占截图仓（Screenshots）或其子目录挂载进沙盒",
        });
    }

    // 5. 严禁将整个 Vault 保险库根目录直接挂载进沙盒
    if looks_like_vault_root(&norm_host) {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "严禁将整个 Vault 保险库根目录直接挂载进沙盒",
        });
    }

    // 6. RuntimePack 与 Spec 必须强制只读（read_only == true）
    // 注意：sb_tokens 为 ["C:", "\\", "GalVault", "<Slot>", ...]，一级挂载槽位位于索引 root_tokens.len()（即 3）
    let sandbox_slot = sb_tokens
        .get(root_tokens.len())
        .map(|s| s.as_str())
        .unwrap_or("");
    let is_runtime_pack_target = sandbox_slot.eq_ignore_ascii_case("runtimepack");
    let is_runtime_pack_host = last_host_seg.eq_ignore_ascii_case("runtimepack");
    if (is_runtime_pack_target || is_runtime_pack_host) && !folder.read_only {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: "共享 RuntimePack 目录必须强制设为只读挂载（read_only = true）",
        });
    }
    let is_spec_target = sandbox_slot.eq_ignore_ascii_case("spec");
    if is_spec_target && !folder.read_only {
        return Err(CoreError::ForbiddenMount {
            host_folder: folder.host_folder.clone(),
            sandbox_folder: folder.sandbox_folder.clone(),
            reason: r"启动清单目录 C:\GalVault\Spec 必须强制设为只读挂载（read_only = true）",
        });
    }

    Ok(ResolvedMappedFolder {
        host_folder: norm_host,
        host_tokens,
        sandbox_folder: norm_sandbox,
        sandbox_tokens: sb_tokens,
        read_only: folder.read_only,
    })
}

/// 严格转义 XML 文本节点中的 5 个特殊实体字符（`&`, `<`, `>`, `"`, `'`），
/// 防止路径含 `&` 或 `'` 导致 `wsb start --config` XML 解析崩溃或标签注入。
pub fn escape_xml_text(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// 校验配置并生成供 `wsb start --config <xml> --raw` 使用的标准内联 `.wsb` XML 字符串。
///
/// 直接复用 [`SandboxStartConfig::validate_and_resolve`] 的单次规范化解析结果，杜绝“校验一次、拼 XML 再另行解析一次”的分歧。
pub fn build_wsb_inline_xml(config: &SandboxStartConfig) -> CoreResult<String> {
    let resolved_folders = config.validate_and_resolve()?;

    let vgpu = match config.policy.gpu_mode {
        GpuMode::AutoVgpu => "Enable",
        GpuMode::SoftwareOnly => "Disable",
    };
    let networking = match config.policy.network_mode {
        NetworkMode::Disabled => "Disable",
        NetworkMode::Enabled => "Enable",
    };
    let clipboard = if config.policy.allow_clipboard {
        "Enable"
    } else {
        "Disable"
    };
    let audio_input = if config.policy.allow_audio_input {
        "Enable"
    } else {
        "Disable"
    };
    let video_input = if config.policy.allow_video_input {
        "Enable"
    } else {
        "Disable"
    };

    let mut xml = String::with_capacity(512 + resolved_folders.len() * 192);
    xml.push_str("<Configuration>\n");
    xml.push_str(&format!("  <vGPU>{}</vGPU>\n", vgpu));
    xml.push_str(&format!("  <Networking>{}</Networking>\n", networking));
    xml.push_str(&format!(
        "  <ClipboardRedirection>{}</ClipboardRedirection>\n",
        clipboard
    ));
    xml.push_str(&format!("  <AudioInput>{}</AudioInput>\n", audio_input));
    xml.push_str(&format!("  <VideoInput>{}</VideoInput>\n", video_input));
    xml.push_str("  <PrinterRedirection>Disable</PrinterRedirection>\n");
    xml.push_str("  <ProtectedClient>Enable</ProtectedClient>\n");
    if let Some(mb) = config.memory_mb {
        xml.push_str(&format!("  <MemoryInMB>{mb}</MemoryInMB>\n"));
    }

    if !resolved_folders.is_empty() {
        xml.push_str("  <MappedFolders>\n");
        for folder in &resolved_folders {
            let norm_host_lossy = folder.host_folder.to_string_lossy();
            let host_clean = strip_verbatim_prefix_str(&norm_host_lossy);
            let read_only = if folder.read_only { "true" } else { "false" };

            xml.push_str("    <MappedFolder>\n");
            xml.push_str(&format!(
                "      <HostFolder>{}</HostFolder>\n",
                escape_xml_text(&host_clean)
            ));
            xml.push_str(&format!(
                "      <SandboxFolder>{}</SandboxFolder>\n",
                escape_xml_text(&folder.sandbox_folder.to_string_lossy())
            ));
            xml.push_str(&format!("      <ReadOnly>{}</ReadOnly>\n", read_only));
            xml.push_str("    </MappedFolder>\n");
        }
        xml.push_str("  </MappedFolders>\n");
    }

    xml.push_str("</Configuration>");
    Ok(xml)
}

/// `wsb exec -r <RunAs>` 执行上下文身份。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SandboxRunAs {
    /// 系统级会话（`wsb start` 返回后零等待立即可用）。
    System,
    /// 当前登录的交互式桌面会话（需先触发 `wsb connect` 并等待登录初始化就绪）。
    ExistingLogin,
}

impl SandboxRunAs {
    /// 返回传给 `wsb exec -r` 的精确参数名。
    pub fn as_wsb_arg(&self) -> &'static str {
        match self {
            Self::System => "System",
            Self::ExistingLogin => "ExistingLogin",
        }
    }
}

/// 在沙盒内执行命令的请求描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxExecRequest {
    pub run_as: SandboxRunAs,
    pub command: String,
    pub working_directory: Option<String>,
}

/// `wsb start --config <xml> --raw` 标准 JSON 输出（帕斯卡命名，对齐 `ADR-0002`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsbRawStartOutput {
    #[serde(rename = "Id")]
    pub id: String,
}

/// `wsb list --raw` 中的单个沙盒实例条目（帕斯卡命名）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsbEnvironmentEntry {
    #[serde(rename = "Id")]
    pub id: String,
}

/// `wsb list --raw` 标准 JSON 输出（帕斯卡命名，对齐 `ADR-0002`）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WsbRawListOutput {
    #[serde(rename = "WindowsSandboxEnvironments")]
    pub windows_sandbox_environments: Vec<WsbEnvironmentEntry>,
}

/// `wsb exec ... --raw` 标准 JSON 输出（帕斯卡命名，携带沙盒内真实退出码）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsbRawExecOutput {
    #[serde(rename = "ExitCode")]
    pub exit_code: i32,
}

/// 沙盒隔离引擎统一抽象接口（与异步运行时无关，支持生产 `WsbProvider` 与单测 `MockSandboxProvider`）。
///
/// 架构铁律：UI 层与业务逻辑层严禁直接拼接 `wsb.exe` 命令行，所有沙盒控制必须经由此 Trait 调用。
pub trait SandboxProvider: Send + Sync {
    /// 校验配置并拉起新的隔离沙盒实例，返回沙盒实例唯一 ID。
    // 启动后无法确认实例状态时，返回 CoreError::SandboxStartUnconfirmed。
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String>;

    /// 建立沙盒远程桌面会话连接（实现层须将 `stdin/stdout/stderr` 设为 `Stdio::null()` 防句柄继承死锁）。
    fn connect(&self, sandbox_id: &str) -> CoreResult<()>;

    /// 在运行中的沙盒内以指定身份执行命令，返回沙盒内目标进程真实 `ExitCode`。
    fn exec(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32>;

    /// 隔离导入与补丁本身不限时。确认实例已销毁后，外部命令须有界退出。
    fn exec_until_gone(
        &self,
        sandbox_id: &str,
        request: &SandboxExecRequest,
        _confirmed_gone: &mut dyn FnMut() -> bool,
    ) -> CoreResult<i32> {
        self.exec(sandbox_id, request)
    }

    /// 在运行中的沙盒内以指定身份执行命令，支持超时强制终止（默认回退 `exec` 以保持向后兼容）。
    fn exec_with_timeout(
        &self,
        sandbox_id: &str,
        request: &SandboxExecRequest,
        _timeout: std::time::Duration,
    ) -> CoreResult<i32> {
        self.exec(sandbox_id, request)
    }

    /// 执行启动阶段的系统预装配。会等待外部命令的引擎须为该阶段设置独立截止时间。
    fn exec_system_setup(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.exec(sandbox_id, request)
    }

    /// 向运行中的沙盒动态共享宿主机目录（实现层须先调用 [`validate_mapped_folder`]）。
    fn share(&self, sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()>;

    /// 列举当前正在运行的所有沙盒实例 ID。
    fn list(&self) -> CoreResult<Vec<String>>;

    /// 停止并销毁指定的沙盒实例。仅在确认目标已停止后返回 `Ok(())`。
    fn stop(&self, sandbox_id: &str) -> CoreResult<()>;
}

fn looks_like_vault_root(dir: &Path) -> bool {
    dir.join("galvault.db").exists()
        || (dir.join("Games").is_dir() && dir.join("Profiles").is_dir())
        || (dir.join("Snapshots").is_dir() && dir.join("Specs").is_dir())
}

fn is_host_vault_store_path(norm_host: &Path, host_tokens: &[String], store_name: &str) -> bool {
    for (idx, seg) in host_tokens.iter().enumerate() {
        if !seg.eq_ignore_ascii_case(store_name) {
            continue;
        }
        // 1. 识别旧版 `<Vault>\Profiles\<GameID>\Snapshots\...`
        if store_name == "Snapshots"
            && idx >= 2
            && host_tokens[idx - 2].eq_ignore_ascii_case("profiles")
        {
            return true;
        }
        // 2. 识别 Vault 顶层独占仓（其父目录有 Vault 特征，或名称为 GalVaultData）。
        if idx >= 1 {
            let parent_name = &host_tokens[idx - 1];
            if parent_name.eq_ignore_ascii_case("galvaultdata") {
                return true;
            }
            // 回溯到独占仓的父目录检查磁盘特征。
            let depth_from_end = host_tokens.len().saturating_sub(idx);
            let mut cur = Some(norm_host);
            for _ in 0..depth_from_end {
                cur = cur.and_then(|p| p.parent());
            }
            if let Some(parent_dir) = cur
                && looks_like_vault_root(parent_dir)
            {
                return true;
            }
        }
    }
    false
}

/// 判断是否属于允许在自动化集成测试中使用的深层隔离测试仓子目录（仅在单元测试或显式启用
/// `test-isolation-paths` 特性时生效；生产构建彻底禁用）。
#[cfg(any(test, feature = "test-isolation-paths"))]
fn is_allowed_isolated_test_subdir(tokens: &[String]) -> bool {
    // 情况 1：<Drive>: \ Users \ <User> \ AppData \ Local \ Temp \ <TestVault> \ <SubMount...>
    if tokens.len() >= 9
        && tokens[4].eq_ignore_ascii_case("appdata")
        && tokens[5].eq_ignore_ascii_case("local")
        && tokens[6].eq_ignore_ascii_case("temp")
    {
        return true;
    }

    // 情况 2：路径中包含 ...\target\test-vault* 且挂载的是其内部子目录
    for idx in 0..tokens.len() {
        if tokens[idx].eq_ignore_ascii_case("target")
            && let Some(next_seg) = tokens.get(idx + 1)
            && next_seg.to_ascii_lowercase().starts_with("test-vault")
            && tokens.len() > idx + 2
        {
            return true;
        }
    }

    false
}

#[cfg(not(any(test, feature = "test-isolation-paths")))]
#[inline]
fn is_allowed_isolated_test_subdir(_tokens: &[String]) -> bool {
    false
}
