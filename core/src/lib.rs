//! `galvault-core`: 宿主机端与沙盒内 `galvault-guest-agent` 共享的核心领域模型、协议契约、
//! 安全路径防线与 `SandboxProvider` 引擎抽象。
//!
//! ## 模块总览
//! - [`engine_detect`]：离线游戏引擎识别与运行环境推荐；
//! - [`error`]：统一错误枚举 [`CoreError`] 与结果别名 [`CoreResult`]；
//! - [`path_guard`]：`game_id` 校验、防路径穿越、保留设备名与 NTFS ADS 拦截、父子边界守卫；
//! - [`vault`]：宿主机 `Vault` 保险库物理目录布局（默认推荐 `D:\GalVaultData`）；
//! - [`model`]：游戏档案、最严默认隔离策略、运行库白名单、快照元数据与异常文件哨兵识别；
//! - [`protocol`]：宿主 ↔ 沙盒固定路径常量、注册表过滤键表、`LaunchSpec` 与 `AgentStatusReceipt`；
//! - [`provider`]：`SandboxProvider` Trait、挂载红线校验、XML 实体转义生成及 `wsb.exe --raw` JSON 模型。

pub mod engine_detect;
pub mod error;
pub mod model;
pub mod path_guard;
pub mod pe;
pub mod protocol;
pub mod provider;
pub mod runtime_layout;
pub mod vault;
pub mod zip_guard;

pub use engine_detect::{EngineDetectionResult, detect_game_engine, detect_game_engine_for_exe};
pub use error::{CoreError, CoreResult};
pub use model::{
    ALLOWED_PROFILE_REGISTRY_REL_PATH, GameEngineKind, GameProfile, GameStorageMode, GpuMode,
    MAX_AUTO_SNAPSHOTS_PER_GAME, MAX_GAME_NOTES_CHARS, MAX_LAUNCH_ARG_CHARS, MAX_LAUNCH_ARGS,
    MAX_LAUNCH_ARGS_TOTAL_CHARS, MAX_LOCAL_SAVE_SUBDIRS, MAX_SANDBOX_MEMORY_MB,
    MIN_SANDBOX_MEMORY_MB, NetworkMode, PlayStatus, RtpKind, RuntimeModuleId,
    SUSPICIOUS_SAVE_EXTENSIONS, SandboxPolicy, SecurityAlert, SecurityStatus, SnapshotKind,
    SnapshotMeta, SuspiciousFileEntry, extract_suspicious_extension,
    is_allowed_profile_registry_file, is_suspicious_profile_file, is_suspicious_save_file,
    validate_game_notes, validate_launch_args, validate_local_save_subdirs, validate_memory_mb,
};
pub use path_guard::{
    MAX_GAME_ID_LEN, WIN_FILE_ATTRIBUTE_REPARSE_POINT, ensure_child_path,
    ensure_no_reparse_points_in_path, ensure_no_reparse_points_under_root,
    ensure_not_reparse_point, is_reparse_point_meta, is_reparse_point_path,
    is_windows_reserved_device_name, normalize_host_path, paths_overlap,
    sanitize_local_save_subdir, validate_game_id, validate_safe_relative_path,
};
pub use protocol::{
    AGENT_STATUS_FILENAME, ALLOWED_ARCHIVE_FORMAT_HINTS, AgentLifecycleState, AgentPhase,
    AgentStatusReceipt, CURRENT_LAUNCH_SPEC_VERSION, DEFAULT_REGISTRY_SYNC_INTERVAL_SECS,
    FLUSH_ACK_FILENAME, FLUSH_SIGNAL_FILENAME, FlushAck, GUEST_AGENT_EXE_NAME, GUEST_SPEC_DIR,
    LAUNCH_SPEC_FILENAME, LaunchAction, LaunchSpec, MAX_AGENT_STATUS_BYTES, MAX_ZIP_ENTRIES,
    RunDiagnosticsSummary, RunPhaseTimingsMs, RuntimeSetupDiagnostic, RuntimeSetupStatus,
    SANDBOX_AGENT_STATUS_PATH, SANDBOX_FLUSH_ACK_PATH, SANDBOX_FLUSH_SIGNAL_PATH, SANDBOX_GAME_DIR,
    SANDBOX_GUEST_AGENT_EXE, SANDBOX_INPUT_DIR, SANDBOX_LAUNCH_SPEC_PATH, SANDBOX_PROFILE_DIR,
    SANDBOX_REGISTRY_DIR, SANDBOX_REGISTRY_FILE, SANDBOX_ROOT, SANDBOX_RUNTIME_DIR,
    SANDBOX_SAVES_DIR, SANDBOX_SPEC_DIR, SYSTEM_HKCU_SOFTWARE_IGNORE_KEYS,
    SYSTEM_WOW6432_IGNORE_KEYS, is_ignored_hkcu_software_key, is_ignored_wow6432_key,
    read_file_limited, read_json_limited, read_string_limited, validate_archive_format_hint,
};
pub use provider::{
    ISOLATED_TEST_PATH_EXEMPTION_ENABLED, MappedFolderSpec, SandboxExecRequest, SandboxProvider,
    SandboxRunAs, SandboxStartConfig, WSB_ERR_NO_SUCH_LOGON_SESSION, WsbEnvironmentEntry,
    WsbRawExecOutput, WsbRawListOutput, WsbRawStartOutput, build_wsb_inline_xml, escape_xml_text,
    validate_mapped_folder,
};
pub use vault::{DEFAULT_VAULT_PATH, SAVE_SUBDIR_NAMES, VaultLayout};
pub use zip_guard::{
    MAX_ZIP_CENTRAL_DIRECTORY_BYTES, PreflightedZipReader, validate_zip_central_directory_limits,
    validate_zip_central_directory_limits_with_byte_limit,
};

#[cfg(test)]
mod tests;
