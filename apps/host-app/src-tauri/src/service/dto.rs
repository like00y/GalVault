//! 游戏库与会话的传输类型、事件接口和时钟。

use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use galvault_core::engine_detect::EngineDetectionResult;
use galvault_core::{
    GameEngineKind, GameProfile, GpuMode, NetworkMode, PlayStatus, RtpKind, RuntimeModuleId,
    SandboxPolicy,
};
use serde::{Deserialize, Serialize};

/// 前端监听沙盒会话状态变更的 Tauri 全局事件名称。
pub const EVENT_SESSION_UPDATED: &str = "galvault://session-updated";

/// 文件夹候选扫描结果 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderScanResult {
    pub folder_path: String,
    pub suggested_title: String,
    pub exe_candidates: Vec<String>,
    pub detected_rtp: Option<RtpKind>,
    pub engine_detection: Option<EngineDetectionResult>,
}

/// 文件夹双模式入库请求 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportGameFolderRequest {
    pub source_folder_path: String,
    pub title: String,
    pub exe_relative_path: String,
    /// `"managedInVault"` 或 `"externalReference"`。
    pub storage_mode: String,
    #[serde(
        default = "SandboxPolicy::recommended_defaults",
        deserialize_with = "SandboxPolicy::deserialize_for_import"
    )]
    pub policy: SandboxPolicy,
    pub tags: Option<Vec<String>>,
    pub cover_image_path: Option<String>,
    pub detected_engine: Option<GameEngineKind>,
}

/// 保留原有顶层档案字段，清理警告只在本次操作的响应中出现。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportGameFolderResult {
    #[serde(flatten)]
    pub profile: GameProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_warning: Option<String>,
}

/// 正常移除仍返回 null，仅在已提交但有暂存目录残留时返回对象。
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoveGameResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_warning: Option<String>,
}

/// 游戏档案更新请求 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateGameProfileRequest {
    pub game_id: String,
    pub title: Option<String>,
    pub exe_relative_path: Option<String>,
    pub cover_image_path: Option<String>,
    pub clear_cover_image: Option<bool>,
    pub tags: Option<Vec<String>>,
    pub is_favorite: Option<bool>,
    pub play_status: Option<PlayStatus>,
    #[serde(
        default,
        deserialize_with = "deserialize_nullable_update",
        skip_serializing_if = "Option::is_none"
    )]
    pub notes: Option<Option<String>>,
    pub policy: Option<SandboxPolicyUpdate>,
}

/// 省略的策略字段沿用已保存值，兼容只提交旧版策略字段的客户端。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxPolicyUpdate {
    pub gpu_mode: Option<GpuMode>,
    pub network_mode: Option<NetworkMode>,
    pub allow_clipboard: Option<bool>,
    pub allow_audio_input: Option<bool>,
    pub allow_video_input: Option<bool>,
    pub game_dir_read_only: Option<bool>,
    pub use_locale_emulator: Option<bool>,
    pub auto_snapshot_on_exit: Option<bool>,
    pub enabled_runtime_modules: Option<Vec<RuntimeModuleId>>,
    pub launch_args: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "deserialize_nullable_update",
        skip_serializing_if = "Option::is_none"
    )]
    pub memory_mb: Option<Option<u32>>,
    pub local_save_subdirs: Option<Vec<String>>,
}

impl SandboxPolicyUpdate {
    pub(super) fn apply(self, current: &SandboxPolicy) -> SandboxPolicy {
        SandboxPolicy {
            gpu_mode: self.gpu_mode.unwrap_or(current.gpu_mode),
            network_mode: self.network_mode.unwrap_or(current.network_mode),
            allow_clipboard: self.allow_clipboard.unwrap_or(current.allow_clipboard),
            allow_audio_input: self.allow_audio_input.unwrap_or(current.allow_audio_input),
            allow_video_input: self.allow_video_input.unwrap_or(current.allow_video_input),
            game_dir_read_only: self
                .game_dir_read_only
                .unwrap_or(current.game_dir_read_only),
            use_locale_emulator: self
                .use_locale_emulator
                .unwrap_or(current.use_locale_emulator),
            auto_snapshot_on_exit: self
                .auto_snapshot_on_exit
                .unwrap_or(current.auto_snapshot_on_exit),
            enabled_runtime_modules: self
                .enabled_runtime_modules
                .unwrap_or_else(|| current.enabled_runtime_modules.clone()),
            launch_args: self
                .launch_args
                .unwrap_or_else(|| current.launch_args.clone()),
            memory_mb: self.memory_mb.unwrap_or(current.memory_mb),
            local_save_subdirs: self
                .local_save_subdirs
                .unwrap_or_else(|| current.local_save_subdirs.clone()),
        }
    }
}

// 字段缺省时保留原值，显式 null 时清空。
fn deserialize_nullable_update<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SandboxTaskKind {
    Game,
    IsolatedImport,
    RuntimeExtraction,
    PatchGame,
}

/// 当前活跃沙盒会话实时信息 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveSessionInfo {
    /// 仅归属未知的待回收会话携带，普通重试不授权强停。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_candidate_ids: Option<Vec<String>>,
    pub game_id: String,
    pub sandbox_id: String,
    /// `"starting"` | `"running"` | `"stopping"` | `"stopUnconfirmed"`。
    pub phase: String,
    pub started_at: String,
    pub elapsed_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_kind: Option<SandboxTaskKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_title: Option<String>,
}

/// `SYSTEM_POWER_STATUS.ACLineStatus` 常量：电池供电（离线）。
pub const AC_LINE_STATUS_BATTERY: u8 = 0;

/// `SYSTEM_POWER_STATUS.ACLineStatus` 常量：外接交流电供电（在线）。
pub const AC_LINE_STATUS_AC: u8 = 1;

/// 宿主机电源休眠保护守护状态 DTO（与前端 `camelCase` 100% 严格对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerGuardStatus {
    pub listening: bool,
    /// 监听启动失败时的具体原因，正常监听或正常停止时省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub suspend_events_handled: u64,
    /// 最近一次紧急刷盘收到注册表导出确认的时间，包含完整归档。
    pub last_emergency_flush_at: Option<String>,
    /// 仅主代理确认注册表与存档均已归档时更新。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_complete_flush_at: Option<String>,
}

/// 会话状态变更广播接收器抽象（解耦 Tauri `AppHandle::emit` 与纯 Rust 单元测试）。
pub trait SessionEventSink: Send + Sync {
    fn on_session_updated(&self, session: Option<ActiveSessionInfo>);
}

/// 默认空事件接收器（用于无需监听 UI 广播的无头测试场景）。
#[derive(Debug, Default)]
pub struct NoopSessionEventSink;

impl SessionEventSink for NoopSessionEventSink {
    fn on_session_updated(&self, _session: Option<ActiveSessionInfo>) {}
}

/// 时钟源抽象（生产环境使用真实系统时钟，单元测试可注入受控时钟验证时长累加与排序）。
pub trait TimeSource: Send + Sync {
    fn now_utc_rfc3339(&self) -> String;
    fn elapsed_seconds(&self, started_instant: Instant) -> u64;
}

/// 生产环境标准系统时钟。
#[derive(Debug, Default)]
pub struct SystemTimeSource;

impl TimeSource for SystemTimeSource {
    fn now_utc_rfc3339(&self) -> String {
        Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
    }

    fn elapsed_seconds(&self, started_instant: Instant) -> u64 {
        started_instant.elapsed().as_secs()
    }
}

/// 会话编排轮询与超时参数配置（默认对齐 `ADR-0002`：`300ms` 轮询、`15s` 超时）。
#[derive(Debug, Clone)]
pub struct SessionOrchestratorTuning {
    pub existing_login_poll_interval: Duration,
    pub existing_login_timeout: Duration,
    /// 回执运行态探测间隔上限。
    pub running_confirm_threshold: Duration,
    pub list_monitor_interval: Duration,
}

impl Default for SessionOrchestratorTuning {
    fn default() -> Self {
        Self {
            existing_login_poll_interval: Duration::from_millis(300),
            existing_login_timeout: Duration::from_secs(15),
            running_confirm_threshold: Duration::from_millis(250),
            list_monitor_interval: Duration::from_millis(500),
        }
    }
}
