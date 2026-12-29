//! 宿主机与沙盒内 `galvault-guest-agent` 交互协议及固定路径契约（严格对齐 `ADR-0002`）。

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::model::{RuntimeModuleId, validate_launch_args, validate_launch_args_with};
use crate::path_guard::{
    ensure_child_sandbox_path, ensure_no_reparse_points_in_path, ensure_not_reparse_point,
    is_reparse_point_meta, validate_game_id, validate_safe_relative_path,
};

#[cfg(any(windows, test))]
fn check_copy_space(bytes: u64, available: u64) -> Result<(), String> {
    const RESERVE: u64 = 64 * 1024 * 1024;
    let required = bytes.checked_add(RESERVE).ok_or("暂存所需空间计算溢出")?;
    if available < required {
        return Err(format!(
            "目标卷可用磁盘空间不足，需写入 {bytes} 字节并预留 64 MiB，当前仅剩 {available} 字节"
        ));
    }
    Ok(())
}

/// 对已校验的目标目录查询当前用户可用的卷空间，计入磁盘配额。
#[cfg(windows)]
pub fn ensure_copy_space(dir: &Path, bytes: u64) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut available = 0;
    // 路径以空字符结尾，输出指针在调用期间有效，不读取卷总容量。
    #[allow(unsafe_code)]
    let ok = unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut available, null_mut(), null_mut()) };
    if ok == 0 {
        return Err(format!(
            "查询目标目录 {dir:?} 可用空间失败：{}",
            std::io::Error::last_os_error()
        ));
    }
    check_copy_space(bytes, available).map_err(|err| format!("{dir:?}：{err}"))
}

#[test]
fn copy_space_reserves_64_mib_and_rejects_overflow() {
    let available = 64 * 1024 * 1024 + 42;
    check_copy_space(42, available).unwrap();
    assert!(
        check_copy_space(43, available)
            .unwrap_err()
            .contains("空间不足")
    );
    assert!(
        check_copy_space(u64::MAX, u64::MAX)
            .unwrap_err()
            .contains("溢出")
    );
}

/// 沙盒内 GalVault 专用挂载根命名空间。
pub const SANDBOX_ROOT: &str = r"C:\GalVault";

/// 沙盒内只读共享运行库目录。
pub const SANDBOX_RUNTIME_DIR: &str = r"C:\GalVault\RuntimePack";

/// 沙盒内强制只读挂载的本次会话启动清单目录（宿主机对应 `<Vault>\Specs\<GameID>\`）。
pub const GUEST_SPEC_DIR: &str = r"C:\GalVault\Spec";

/// [`GUEST_SPEC_DIR`] 的 `SANDBOX_*` 命名风格别名。
pub const SANDBOX_SPEC_DIR: &str = GUEST_SPEC_DIR;

/// 沙盒守护程序可执行文件名（与 `apps/guest-agent` 编译产物严格一致）。
pub const GUEST_AGENT_EXE_NAME: &str = "galvault-guest-agent.exe";

/// 沙盒内守护程序完整可执行文件路径。
pub const SANDBOX_GUEST_AGENT_EXE: &str = r"C:\GalVault\RuntimePack\galvault-guest-agent.exe";

/// 沙盒内当前游戏本体挂载目录。
pub const SANDBOX_GAME_DIR: &str = r"C:\GalVault\Game";

/// 沙盒内当前游戏独占档案仓挂载目录。
pub const SANDBOX_PROFILE_DIR: &str = r"C:\GalVault\Profile";

/// 沙盒内只读挂载外部待解压压缩包或安装程序的隔离输入目录。
pub const SANDBOX_INPUT_DIR: &str = r"C:\GalVault\Input";

/// 沙盒内持久化存档根目录（含 5 个标准子目录）。
pub const SANDBOX_SAVES_DIR: &str = r"C:\GalVault\Profile\Saves";

/// 沙盒内注册表持久化目录。
pub const SANDBOX_REGISTRY_DIR: &str = r"C:\GalVault\Profile\Registry";

/// 沙盒内 `HKCU\Software` 增量注册表持久化文件。
pub const SANDBOX_REGISTRY_FILE: &str = r"C:\GalVault\Profile\Registry\game_hkcu.reg";

/// 启动指令清单文件名。
pub const LAUNCH_SPEC_FILENAME: &str = "launch_spec.json";

/// 仅允许读取本次只读 Spec 目录下的固定文件，不接受清单提供的任意路径。
pub const ARCHIVE_PASSWORD_FILENAME: &str = "archive.pwd";

/// 主代理独占写入的状态回执文件名。
pub const AGENT_STATUS_FILENAME: &str = "agent_status.json";

/// 宿主机通知沙盒立即刷盘的信号文件名。
pub const FLUSH_SIGNAL_FILENAME: &str = "flush_now.signal";

/// 双路刷盘独立确认回执文件名（与 `agent_status.json` 严格分离，避免覆写终态回执）。
pub const FLUSH_ACK_FILENAME: &str = "flush_ack.json";
/// 主代理已完成注册表刷盘与 AppData 归档的回执来源。
pub const FLUSH_SOURCE_MAIN_AGENT: &str = "main-agent";

/// 宿主机生成的启动指令清单在沙盒内的固定只读路径（`C:\GalVault\Spec\launch_spec.json`）。
pub const SANDBOX_LAUNCH_SPEC_PATH: &str = r"C:\GalVault\Spec\launch_spec.json";

/// `guest-agent` 主代理独占写入运行状态与退出回执的固定路径。
pub const SANDBOX_AGENT_STATUS_PATH: &str = r"C:\GalVault\Profile\agent_status.json";

/// 宿主机通知沙盒立即执行增量注册表刷盘的信号文件路径。
pub const SANDBOX_FLUSH_SIGNAL_PATH: &str = r"C:\GalVault\Profile\flush_now.signal";

/// 双路刷盘（信号与兜底 `flush-now`）写入独立确认回执的固定路径。
pub const SANDBOX_FLUSH_ACK_PATH: &str = r"C:\GalVault\Profile\flush_ack.json";

/// 宿主机读取沙盒回执文件（`agent_status.json`、`flush_ack.json` 等）允许的最大字节数（256 KiB）。
pub const MAX_AGENT_STATUS_BYTES: u64 = 256 * 1024;

/// 宿主机快照打包/回滚与运行库 ZIP 解压允许的最大条目总数上限（防 ZIP 条目泛洪）。
pub const MAX_ZIP_ENTRIES: usize = 20_000;

/// 当前 `LaunchSpec` 协议结构版本号。
pub const CURRENT_LAUNCH_SPEC_VERSION: u32 = 1;

/// 默认运行期注册表增量同步周期（秒）。
pub const DEFAULT_REGISTRY_SYNC_INTERVAL_SECS: u64 = 30;

/// 干净沙盒 `HKCU\Software` 顶层系统内置忽略键名列表（全部小写，比较时须大小写不敏感）。
pub const SYSTEM_HKCU_SOFTWARE_IGNORE_KEYS: [&str; 7] = [
    "appdatalow",
    "changetracker",
    "classes",
    "google",
    "microsoft",
    "policies",
    "registeredapplications",
];

/// `HKCU\Software\Wow6432Node` 下系统内置忽略键名列表（全部小写，比较时须大小写不敏感）。
pub const SYSTEM_WOW6432_IGNORE_KEYS: [&str; 3] = ["classes", "microsoft", "policies"];

/// 判断给定键名是否属于 `HKCU\Software` 顶层系统内置噪音键（大小写不敏感）。
pub fn is_ignored_hkcu_software_key(key_name: &str) -> bool {
    let lower = key_name.to_ascii_lowercase();
    SYSTEM_HKCU_SOFTWARE_IGNORE_KEYS.contains(&lower.as_str())
}

/// 判断给定键名是否属于 `HKCU\Software\Wow6432Node` 二级系统内置噪音键（大小写不敏感）。
pub fn is_ignored_wow6432_key(key_name: &str) -> bool {
    let lower = key_name.to_ascii_lowercase();
    SYSTEM_WOW6432_IGNORE_KEYS.contains(&lower.as_str())
}

const fn default_spec_version() -> u32 {
    CURRENT_LAUNCH_SPEC_VERSION
}

const fn default_registry_sync_interval_secs() -> u64 {
    DEFAULT_REGISTRY_SYNC_INTERVAL_SECS
}

/// `galvault-guest-agent` 执行阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AgentPhase {
    /// 系统身份（`-r System`）阶段：并行预装配 DLL、LAV 解码器、字体与 RTP。
    SystemSetup,
    /// 交互登录会话（`-r ExistingLogin`）阶段：建立混合存档桥接、导入注册表、启动并守护目标任务。
    LaunchGame,
    /// 紧急刷盘阶段：响应宿主机休眠/关机前通知，立即做一次注册表增量刷盘。
    FlushNow,
}

impl AgentPhase {
    /// 返回 `--phase <arg>` 命令行参数字符串。
    pub fn as_cli_arg(&self) -> &'static str {
        match self {
            Self::SystemSetup => "system-setup",
            Self::LaunchGame => "launch-game",
            Self::FlushNow => "flush-now",
        }
    }

    /// 解析 `--phase <arg>` 命令行参数。
    pub fn from_cli_arg(arg: &str) -> CoreResult<Self> {
        match arg {
            "system-setup" => Ok(Self::SystemSetup),
            "launch-game" => Ok(Self::LaunchGame),
            "flush-now" => Ok(Self::FlushNow),
            other => Err(CoreError::InvalidArgument {
                field: "phase",
                reason: format!("未知的守护程序阶段参数：{:?}", other),
            }),
        }
    }
}

/// 沙盒会话内的游戏启动、隔离导入或隔离补丁动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum LaunchAction {
    /// 启动已就绪游戏（通过 `use_locale_emulator` 区分普通直启与 Locale Emulator 转区注入启动）。
    RunGame {
        exe_relative_path: String,
        #[serde(default)]
        args: Vec<String>,
        working_dir_relative: Option<String>,
        #[serde(default)]
        use_locale_emulator: bool,
    },
    /// 在断网沙盒内调用官方 7-Zip CLI 拆解压缩包（支持可选密码与分卷包）。
    ExtractArchive {
        archive_sandbox_path: String,
        /// 仅供旧清单反序列化，永不写回。
        #[serde(default, skip_serializing)]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password_file: Option<String>,
        output_sandbox_dir: String,
        /// 宿主已识别出多卷归档。旧清单未写入时默认为单卷。
        #[serde(default)]
        is_multi_part: bool,
        /// 单卷改后缀、拼接归档或 TAR 指定 7-Zip 解析格式。
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_optional_format_hint"
        )]
        format_hint: Option<String>,
        /// 单卷载荷起点。ZIP 保留前缀以兼容中央目录中的绝对偏移。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_offset: Option<u64>,
        /// 从载荷起点算起的字节数。省略时读取到文件末尾。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        payload_length: Option<u64>,
    },
    /// 在断网沙盒内运行 `setup.exe` 等安装向导并扫描安装产物候选主程序。
    RunInstaller {
        installer_sandbox_path: String,
        #[serde(default)]
        args: Vec<String>,
        target_sandbox_dir: String,
    },
    /// 从只读 `Input` 挂载读取补丁包，固定解包到 `C:\GalVault\Game`。
    PatchArchive {
        #[serde(default)]
        archive_relative_path: String,
        /// 仅供旧清单反序列化，永不写回。
        #[serde(default, skip_serializing)]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password_file: Option<String>,
    },
    /// 从只读 `Input` 挂载运行补丁安装器，目标为 `C:\GalVault\Game`。
    PatchInstaller {
        #[serde(default)]
        installer_relative_path: String,
        #[serde(default)]
        installer_args: Vec<String>,
    },
}

impl LaunchAction {
    /// 构造普通直启或转区启动游戏动作。
    pub fn run_game(exe_relative_path: impl Into<String>, use_locale_emulator: bool) -> Self {
        Self::RunGame {
            exe_relative_path: exe_relative_path.into(),
            args: Vec::new(),
            working_dir_relative: None,
            use_locale_emulator,
        }
    }
}

/// Windows 安装器成功退出，含已完成安装但需要重启的 3010。
pub fn installer_exit_succeeded(exit_code: i32) -> bool {
    matches!(exit_code, 0 | 3010)
}

/// 允许作为 7-Zip 格式参数的完整取值，禁止拼接额外选项。
pub const ALLOWED_ARCHIVE_FORMAT_HINTS: [&str; 5] = ["7z", "zip", "rar", "iso", "tar"];

pub fn validate_archive_format_hint(hint: &str) -> CoreResult<()> {
    if !ALLOWED_ARCHIVE_FORMAT_HINTS.contains(&hint) {
        return Err(CoreError::InvalidArgument {
            field: "format_hint",
            reason: "归档格式提示仅允许 7z、zip、rar、iso 或 tar".to_string(),
        });
    }
    Ok(())
}

fn deserialize_optional_format_hint<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    use serde::de::Error;
    let hint = String::deserialize(deserializer)
        .map_err(|_| D::Error::custom("归档格式提示 formatHint 必须是字符串"))?;
    validate_archive_format_hint(&hint).map_err(D::Error::custom)?;
    Ok(Some(hint))
}

/// 7-Zip 的 Windows 命令行解析器不支持转义双引号，宿主机和沙盒共用此校验。
pub fn validate_seven_zip_password(password: &str) -> Result<(), String> {
    if password.len() as u64 > MAX_AGENT_STATUS_BYTES {
        return Err("解压密码超过启动指令的长度限制".into());
    }
    if password.chars().any(|c| c == '"' || c.is_control()) {
        return Err(
            "7-Zip 解压密码不能包含双引号或控制字符（例如换行、制表符或空字符）".to_string(),
        );
    }
    Ok(())
}

/// 新清单只传文件名，旧清单的密码也必须经过相同校验。
pub fn validate_password_source(legacy: Option<&str>, file: Option<&str>) -> CoreResult<()> {
    if file.is_some_and(|name| name != ARCHIVE_PASSWORD_FILENAME || legacy.is_some()) {
        return Err(CoreError::InvalidArgument {
            field: "password_file",
            reason: "仅允许使用本次只读指令目录内的独立密码文件，不能同时提供旧密码".into(),
        });
    }
    if let Some(password) = legacy {
        validate_seven_zip_password(password).map_err(|reason| CoreError::InvalidArgument {
            field: "password",
            reason,
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn seven_zip_password_rejects_quotes_and_controls_without_echoing_password() {
    for ch in (0..=31).map(char::from).chain(['\u{7f}', '\u{85}', '"']) {
        let password = format!("不应回显的密码{ch}");
        let error = validate_seven_zip_password(&password).unwrap_err();
        assert!(error.contains("双引号或控制字符"));
        assert!(!error.contains("不应回显的密码"));
    }
    for password in ["", "  ", "密码 é &%'", r"含 空格\"] {
        assert!(validate_seven_zip_password(password).is_ok());
    }
}

/// 宿主机写入 `launch_spec.json` 供沙盒内 `guest-agent` 读取的完整启动指令契约。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchSpec {
    #[serde(default = "default_spec_version")]
    pub spec_version: u32,
    pub session_nonce: String,
    pub game_id: String,
    pub action: LaunchAction,
    #[serde(default)]
    pub runtime_modules: Vec<RuntimeModuleId>,
    #[serde(default = "default_registry_sync_interval_secs")]
    pub registry_sync_interval_secs: u64,
    #[serde(default)]
    pub launch_args: Vec<String>,
    #[serde(default)]
    pub override_exe_relative_path: Option<String>,
    #[serde(default)]
    pub capture_screenshots: bool,
    #[serde(default)]
    pub auto_hide_taskbar: bool,
}

/// 仅校验临时启动目标的扩展名，旧档案主入口仍允许其他扩展名。
pub fn validate_override_exe_relative_path(relative_path: &str) -> CoreResult<()> {
    let path = validate_safe_relative_path(relative_path)?;
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(CoreError::InvalidArgument {
            field: "override_exe_relative_path",
            reason: "临时启动程序必须使用 .exe 扩展名".to_string(),
        });
    }
    Ok(())
}

/// 识别 Windows Installer 属性名及其原始值。
pub fn split_msi_property(arg: &str) -> Option<(&str, &str)> {
    let (name, value) = arg.split_once('=')?;
    let (first, rest) = name.as_bytes().split_first()?;
    if !(first.is_ascii_alphabetic() || *first == b'_')
        || !rest
            .iter()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'_' | b'.'))
    {
        return None;
    }
    Some((name, value))
}

/// 保留启动参数预算，仅允许 MSI 属性值使用制表符。
pub fn validate_installer_args(installer: &Path, args: &[String]) -> CoreResult<()> {
    let is_msi = installer
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"));
    validate_launch_args_with(args, |arg, ch| {
        is_msi && ch == '\t' && split_msi_property(arg).is_some()
    })
}

pub use validate_installer_args as validate_patch_installer_args;

impl LaunchSpec {
    /// 创建带默认协议版本与默认 30 秒注册表同步间隔的启动指令。
    pub fn new(
        session_nonce: impl Into<String>,
        game_id: impl Into<String>,
        action: LaunchAction,
        runtime_modules: Vec<RuntimeModuleId>,
    ) -> Self {
        Self {
            spec_version: CURRENT_LAUNCH_SPEC_VERSION,
            session_nonce: session_nonce.into(),
            game_id: game_id.into(),
            action,
            runtime_modules,
            registry_sync_interval_secs: DEFAULT_REGISTRY_SYNC_INTERVAL_SECS,
            launch_args: Vec::new(),
            override_exe_relative_path: None,
            capture_screenshots: false,
            auto_hide_taskbar: false,
        }
    }

    /// 校验启动指令清单的版本号、会话随机数、`game_id` 及内部所有路径安全性。
    pub fn validate(&self) -> CoreResult<()> {
        if self.spec_version != CURRENT_LAUNCH_SPEC_VERSION {
            return Err(CoreError::InvalidArgument {
                field: "spec_version",
                reason: format!(
                    "不支持的 LaunchSpec 版本 {}（当前期望 {}）",
                    self.spec_version, CURRENT_LAUNCH_SPEC_VERSION
                ),
            });
        }
        if self.session_nonce.trim().is_empty() {
            return Err(CoreError::InvalidArgument {
                field: "session_nonce",
                reason: "会话随机数 session_nonce 不能为空".to_string(),
            });
        }
        validate_game_id(&self.game_id)?;
        if self.registry_sync_interval_secs == 0 {
            return Err(CoreError::InvalidArgument {
                field: "registry_sync_interval_secs",
                reason: "注册表同步间隔必须大于 0 秒".to_string(),
            });
        }
        validate_launch_args(&self.launch_args)?;
        if let Some(relative_path) = &self.override_exe_relative_path {
            validate_override_exe_relative_path(relative_path)?;
        }

        match &self.action {
            LaunchAction::RunGame {
                exe_relative_path,
                working_dir_relative,
                ..
            } => {
                validate_safe_relative_path(exe_relative_path)?;
                if let Some(wd) = working_dir_relative {
                    validate_safe_relative_path(wd)?;
                }
            }
            LaunchAction::ExtractArchive {
                archive_sandbox_path,
                output_sandbox_dir,
                is_multi_part,
                format_hint,
                payload_offset,
                payload_length,
                password,
                password_file,
            } => {
                validate_password_source(password.as_deref(), password_file.as_deref())?;
                ensure_child_sandbox_path(archive_sandbox_path)?;
                ensure_child_sandbox_path(output_sandbox_dir)?;
                let supports_payload =
                    !*is_multi_part && matches!(format_hint.as_deref(), Some("7z" | "zip" | "rar"));
                let offset = payload_offset.unwrap_or(0);
                if offset > 0 && !supports_payload {
                    return Err(CoreError::InvalidArgument {
                        field: "payload_offset",
                        reason: "非零载荷偏移仅适用于明确指定 7z、zip 或 rar 的单卷归档".into(),
                    });
                }
                if let Some(len) = *payload_length
                    && (!supports_payload || len == 0 || offset.checked_add(len).is_none())
                {
                    return Err(CoreError::InvalidArgument {
                        field: "payload_length",
                        reason: "载荷长度仅适用于明确指定 7z、zip 或 rar 的单卷归档，须为正数且终点不能溢出".into(),
                    });
                }
                if let Some(hint) = format_hint {
                    validate_archive_format_hint(hint)?;
                }
            }
            LaunchAction::RunInstaller {
                installer_sandbox_path,
                target_sandbox_dir,
                args,
            } => {
                let installer = Path::new(installer_sandbox_path);
                ensure_child_sandbox_path(installer_sandbox_path)?;
                ensure_child_sandbox_path(target_sandbox_dir)?;
                validate_installer_args(installer, args)?;
            }
            LaunchAction::PatchArchive {
                archive_relative_path,
                password,
                password_file,
            } => {
                validate_safe_relative_path(archive_relative_path)?;
                validate_password_source(password.as_deref(), password_file.as_deref())?;
            }
            LaunchAction::PatchInstaller {
                installer_relative_path,
                installer_args,
            } => {
                let installer = validate_safe_relative_path(installer_relative_path)?;
                validate_patch_installer_args(&installer, installer_args)?;
            }
        }
        Ok(())
    }
}

/// `guest-agent` 生命周期运行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AgentLifecycleState {
    Initializing,
    SystemReady,
    GameRunning,
    Completed,
    Failed,
}

/// 单项运行库装配的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuntimeSetupStatus {
    Installed,
    Skipped,
    Failed,
}

/// 每个运行库组件至多记录一项。详情供简短说明，完整输出留在日志中。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSetupDiagnostic {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<RuntimeModuleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<RuntimeSetupStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default)]
    pub elapsed_ms: u64,
}

/// 各运行阶段耗时（毫秒）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunPhaseTimingsMs {
    #[serde(default)]
    pub runtime_setup_ms: u64,
    #[serde(default)]
    pub bridge_setup_ms: u64,
    #[serde(default)]
    pub registry_import_ms: u64,
    #[serde(default)]
    pub game_run_ms: u64,
    #[serde(default)]
    pub flush_archive_ms: u64,
    #[serde(default)]
    pub total_ms: u64,
}

/// 单次运行的简要诊断，随状态回执交付。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDiagnosticsSummary {
    /// 最近一次归档不完整的具体原因，后续成功归档时清除。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_error: Option<String>,
    /// 由宿主根据本次强停令牌的完整回执判定。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_flush_unconfirmed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runtime_results: Vec<RuntimeSetupDiagnostic>,
    #[serde(default)]
    pub fonts_loaded_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub le_status: Option<String>,
    #[serde(default)]
    pub registry_keys_captured: u32,
    #[serde(default)]
    pub screenshots_synced_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub phase_timings_ms: RunPhaseTimingsMs,
}

/// 沙盒内 `guest-agent` 主代理独占写入 `agent_status.json` 供宿主机读取的状态回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatusReceipt {
    pub session_nonce: String,
    pub phase: AgentPhase,
    pub state: AgentLifecycleState,
    #[serde(default)]
    pub game_pid: Option<u32>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default)]
    pub finished_at_ms: Option<u64>,
    #[serde(default)]
    pub synced_registry_keys: Vec<String>,
    #[serde(default)]
    pub migrated_appdata_dirs: Vec<String>,
    #[serde(default)]
    pub candidate_executables: Vec<String>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<RunDiagnosticsSummary>,
}

impl AgentStatusReceipt {
    /// 旧客体可能同时上报包装器的 PID、退出码和完成状态，以转区诊断为准。
    pub fn le_target_unconfirmed(&self) -> bool {
        self.diagnostics
            .as_ref()
            .and_then(|summary| summary.le_status.as_deref())
            == Some("unconfirmed")
    }

    /// 核对状态回执是否严格属于当前指定会话（防旧会话残留回执误判）。
    pub fn matches_session(&self, expected_nonce: &str) -> bool {
        !expected_nonce.trim().is_empty() && self.session_nonce == expected_nonce
    }
}

/// 双路注册表紧急刷盘的独立确认回执（写入 `flush_ack.json`，严禁与主代理独占的 `agent_status.json` 混写）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlushAck {
    /// 当前会话随机数（必须与只读 `launch_spec.json` 一致）。
    pub session_nonce: String,
    /// 本次刷盘请求令牌（与宿主机写入 `flush_now.signal` 或紧急刷盘调用的令牌一一对应）。
    pub token: String,
    /// 刷盘完成时间戳（RFC3339 或单调可读时间戳字符串）。
    pub flushed_at: String,
    /// 本次是否成功完成注册表差异导出与落盘。
    pub registry_exported: bool,
    /// 本次导出的增量注册表键数量（可选诊断字段）。
    #[serde(default)]
    pub synced_key_count: usize,
    /// 触发来源标识（如 `"signal"` 或 `"flush-now"`）。
    #[serde(default)]
    pub source: Option<String>,
    /// 若刷盘失败或被拒绝（如历史注册表尚未导入完成），记录可读原因。
    #[serde(default)]
    pub error: Option<String>,
}

impl FlushAck {
    /// 校验刷盘确认回执基础字段完整性。
    pub fn validate(&self) -> CoreResult<()> {
        if self.session_nonce.trim().is_empty() {
            return Err(CoreError::InvalidArgument {
                field: "session_nonce",
                reason: "FlushAck 的 session_nonce 不能为空".to_string(),
            });
        }
        if self.token.trim().is_empty() {
            return Err(CoreError::InvalidArgument {
                field: "token",
                reason: "FlushAck 的 token 不能为空".to_string(),
            });
        }
        if self.flushed_at.trim().is_empty() {
            return Err(CoreError::InvalidArgument {
                field: "flushed_at",
                reason: "FlushAck 的 flushed_at 不能为空".to_string(),
            });
        }
        Ok(())
    }

    /// 校验该刷盘确认是否严格匹配当前会话随机数与期望令牌（可选）。
    pub fn matches_session(&self, expected_nonce: &str, expected_token: Option<&str>) -> bool {
        if expected_nonce.trim().is_empty() || self.session_nonce != expected_nonce {
            return false;
        }
        if let Some(tok) = expected_token
            && (tok.trim().is_empty() || self.token != tok)
        {
            return false;
        }
        true
    }
}

/// 清除中断写入留下的 `game_hkcu.<pid>.<nonce>.reg.tmp`。
/// 客体须持有注册表互斥锁，宿主须先确认沙盒已停止。
pub fn clean_registry_export_staging(registry_dir: &Path) {
    if ensure_no_reparse_points_in_path(registry_dir).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(registry_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some((pid, nonce)) = name.to_str().and_then(|name| {
            name.strip_prefix("game_hkcu.")?
                .strip_suffix(".reg.tmp")?
                .split_once('.')
        }) else {
            continue;
        };
        if pid.parse::<u32>().is_ok()
            && let Some((sequence, time)) = nonce.split_once('-')
            && u64::from_str_radix(sequence, 16).is_ok()
            && time.len() == 8
            && u32::from_str_radix(time, 16).is_ok()
            && entry
                .metadata()
                .is_ok_and(|meta| meta.is_file() && !is_reparse_point_meta(&meta))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// 以严格字节上限读取普通文件（拒绝重解析点，底层采用 `File::take(max_bytes + 1)`，
/// 杜绝先 `read_to_string` 撑爆宿主机内存）。
pub fn read_file_limited(path: &Path, max_bytes: u64) -> CoreResult<Vec<u8>> {
    ensure_not_reparse_point(path)?;
    let file =
        File::open(path).map_err(|e| CoreError::io(format!("打开受限读取文件 {:?}", path), e))?;
    let meta = file
        .metadata()
        .map_err(|e| CoreError::io(format!("读取文件元数据 {:?}", path), e))?;
    if !meta.is_file() {
        return Err(CoreError::io(
            format!("目标路径不是普通文件 {:?}", path),
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "target is not a regular file",
            ),
        ));
    }

    let initial_cap = max_bytes.min(64 * 1024) as usize;
    let mut buf = Vec::with_capacity(initial_cap);
    let read_limit = max_bytes.saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut buf)
        .map_err(|e| CoreError::io(format!("限量读取文件 {:?}", path), e))?;

    if buf.len() as u64 > max_bytes {
        return Err(CoreError::FileTooLarge {
            path: path.to_path_buf(),
            limit_bytes: max_bytes,
        });
    }
    Ok(buf)
}

/// 以严格字节上限读取 UTF-8 文本文件（拒绝重解析点，超过 `max_bytes` 立即返回 [`CoreError::FileTooLarge`]）。
pub fn read_string_limited(path: &Path, max_bytes: u64) -> CoreResult<String> {
    let bytes = read_file_limited(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| {
        CoreError::io(
            format!("解析 UTF-8 文本文件 {:?}", path),
            std::io::Error::new(std::io::ErrorKind::InvalidData, e),
        )
    })
}

/// 以严格字节上限读取并反序列化 JSON 文件（常用于宿主机限量读取 `agent_status.json` 与 `flush_ack.json`）。
pub fn read_json_limited<T: DeserializeOwned>(
    path: &Path,
    max_bytes: u64,
    context: &'static str,
) -> CoreResult<T> {
    let raw = read_string_limited(path, max_bytes)?;
    serde_json::from_str(&raw).map_err(|e| CoreError::serialization(context, e))
}
