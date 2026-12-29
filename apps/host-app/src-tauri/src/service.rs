//! 宿主机零执行游戏入库、双模式目录纳管与沙盒会话生命周期编排核心服务（`service.rs`）。
//!
//! 严格遵守的安全与工程红线：
//! 1. **宿主机零执行**：扫描、入库校验与启动预检只做静态读取，严禁在宿主机执行游戏及其组件；
//! 2. **懒初始化**：纯查询（`get_app_settings`、`list_games`、`list_snapshots`、`list_security_alerts`）在库未创建时绝不在磁盘创建 `D:\GalVaultData`；
//! 3. **ADR-0002 启动与回收时序**：`start` -> 并行(`connect`, `exec(System, system-setup)`) ->
//!    `ExistingLogin` 退避轮询（默认 `300ms` 间隔、`15s` 超时） -> 阻塞守护 `launch-game` + 并发监控 `wsb list` ->
//!    幂等 `stop` 回收、累加游玩时长、更新最近游玩时间并广播 `galvault://session-updated`。

pub(crate) mod dto;
mod library;
mod runtime_imports;
mod snapshots_security;

#[cfg(test)]
#[path = "service_lifecycle_tests.rs"]
mod lifecycle_tests;
#[path = "service_v11_host_features.rs"]
mod v11_host_features;

pub use crate::isolated_importer::guest_agent::{
    ENV_GUEST_AGENT_BIN, locate_bundled_guest_agent_from_exe,
};
pub use crate::screenshot_archive::GameScreenshot;
pub use crate::sentinel::{AlertRollbackResult, ShredResult};
pub use crate::vault_storage::{OrphanStagingCleanup, VaultStorageStats};
pub use dto::{
    ActiveSessionInfo, EVENT_SESSION_UPDATED, FolderScanResult, ImportGameFolderRequest,
    ImportGameFolderResult, NoopSessionEventSink, PowerGuardStatus, RemoveGameResult,
    SandboxPolicyUpdate, SessionEventSink, SessionOrchestratorTuning, SystemTimeSource, TimeSource,
    UpdateGameProfileRequest,
};
pub use library::sync_bundled_guest_agent_from_install_dir;
pub use v11_host_features::{LaunchPreflightReport, PreflightIssue, SafeHostDirectoryTarget};

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, Weak};
use std::time::{Duration, Instant};

use galvault_core::engine_detect::detect_game_engine_for_exe;
use galvault_core::protocol::{
    FLUSH_SOURCE_MAIN_AGENT, clean_registry_export_staging, validate_override_exe_relative_path,
};
use galvault_core::{
    AgentLifecycleState, AgentPhase, AgentStatusReceipt, CoreError, FlushAck, GameProfile,
    GameStorageMode, LaunchAction, LaunchSpec, MAX_AGENT_STATUS_BYTES, RtpKind, RuntimeModuleId,
    SANDBOX_GUEST_AGENT_EXE, SANDBOX_LAUNCH_SPEC_PATH, SandboxExecRequest, SandboxPolicy,
    SandboxProvider, SandboxRunAs, SandboxStartConfig, SnapshotKind, VaultLayout,
    ensure_child_path, ensure_no_reparse_points_in_path, ensure_no_reparse_points_under_root,
    ensure_not_reparse_point, is_reparse_point_meta, normalize_host_path, read_json_limited,
    validate_game_id, validate_safe_relative_path,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::cover_archive::migrate_legacy_covers;
use crate::db::{PlaySessionRecord, VaultDb};
pub(crate) use crate::isolated_importer::guest_agent::{
    sync_validated_guest_agent, validate_existing_guest_agent,
};
use crate::isolated_importer::{IsolatedImportManager, IsolatedImportTuning};
use crate::pe_icon::{detect_rtp_from_game_ini_enhanced, detect_rtp_from_rpg_rt_ini_enhanced};
use crate::runtime_pack::{RuntimeModuleStatus, RuntimePackManager};
use crate::sandbox_lifecycle::{
    GameOperation, RecoveryMode, SandboxCleanupGuard, SandboxCoordinator, SandboxLease,
    same_sandbox_id,
};
use crate::screenshot_archive::archive_screenshots;
use crate::sentinel::{sanitize_legacy_windows_appdata_noise, win32_path};
use crate::settings::SettingsStore;
use crate::snapshot_manager::{
    create_snapshot_in_vault, migrate_legacy_snapshots_if_needed, raw_game_root,
};
use crate::vault_access::VaultAccess;
use dto::{AC_LINE_STATUS_AC, AC_LINE_STATUS_BATTERY, SandboxTaskKind};
use library::resolve_launch_game_dir;
use snapshots_security::cleanup_and_update_sentinel_alerts;

// 原位的生命周期测试通过 super::* 使用这些类型和辅助函数。
#[cfg(test)]
use crate::isolated_importer::{
    ApplyGamePatchRequest, IsolatedImportStagingResult, StageIsolatedImportRequest,
};
#[cfg(test)]
use crate::settings::AppSettings;
#[cfg(test)]
use crate::snapshot_manager::{ImportExternalSaveRequest, import_save, restore_game_snapshot};
#[cfg(test)]
use galvault_core::{
    GameEngineKind, GpuMode, MappedFolderSpec, NetworkMode, PlayStatus, RunDiagnosticsSummary,
    SecurityStatus, SnapshotMeta, paths_overlap,
};
#[cfg(test)]
use library::{game_data_dirs, relocate_folder_into_vault};

struct ActiveSessionRuntime {
    session_id: String,
    session_nonce: String,
    game_id: String,
    game_title: Mutex<String>,
    sandbox_id: String,
    vault: VaultLayout,
    started_at: String,
    started_instant: Instant,
    phase: Mutex<String>,
    game_started: AtomicBool,
    sandbox_gone: AtomicBool,
    finalized: AtomicBool,
    flush_signal_lock: Mutex<()>,
    flush_seq: Arc<AtomicU64>,
    flush_history: Arc<Mutex<FlushHistory>>,
    emergency_flush: Mutex<Weak<EmergencyFlush>>,
    #[cfg(test)]
    before_emergency_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    sandbox: Mutex<Option<GameSandbox>>,
}

impl ActiveSessionRuntime {
    fn next_flush_request(&self) -> FlushRequest {
        let seq = self.flush_seq.fetch_add(1, Ordering::Relaxed);
        FlushRequest {
            seq,
            token: format!("seq-{seq:016x}-{}", Uuid::new_v4().simple()),
        }
    }

    fn mark_running(&self) {
        self.game_started.store(true, Ordering::SeqCst);
        if let Some(sandbox) = self
            .sandbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            sandbox.lease.running();
        }
    }
    fn snapshot(&self, time_source: &dyn TimeSource) -> ActiveSessionInfo {
        let phase = self
            .phase
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone());
        ActiveSessionInfo {
            game_id: self.game_id.clone(),
            sandbox_id: self.sandbox_id.clone(),
            phase,
            started_at: self.started_at.clone(),
            elapsed_seconds: time_source.elapsed_seconds(self.started_instant),
            task_kind: None,
            task_title: None,
            recovery_candidate_ids: None,
        }
    }

    fn set_phase_and_emit(
        &self,
        new_phase: &str,
        time_source: &dyn TimeSource,
        sink: &dyn SessionEventSink,
    ) {
        let changed = {
            let mut guard = self.phase.lock().unwrap_or_else(|e| e.into_inner());
            if guard.as_str() == new_phase
                || guard.as_str() == "stopUnconfirmed"
                || (guard.as_str() == "stopping" && new_phase != "stopUnconfirmed")
            {
                false
            } else {
                *guard = new_phase.to_string();
                true
            }
        };
        if changed {
            sink.on_session_updated(Some(self.snapshot(time_source)));
        }
    }
}

struct GameSandbox {
    cleanup: SandboxCleanupGuard<Arc<dyn SandboxProvider>>,
    lease: SandboxLease,
    _vault_access: Arc<Mutex<VaultAccess>>,
}

type ActiveGame = Mutex<Option<Arc<ActiveSessionRuntime>>>;

#[derive(Clone, Copy)]
enum SessionEnd {
    AgentExited(i32),
    Failed(Option<i32>),
    StoppedByUser,
}

const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// 休眠刷盘与主动停止时等待 `flush_ack.json` 确认的硬上限。
const MAX_EMERGENCY_FLUSH_TIMEOUT: Duration = Duration::from_millis(1500);

/// 响应系统休眠时默认等待 `flush_ack.json` 确认时长（1.5s）。
const DEFAULT_EMERGENCY_FLUSH_TIMEOUT: Duration = Duration::from_millis(1500);

/// `PBT_APMPOWERSTATUSCHANGE` 从 AC 切换为电池供电触发轻量刷盘信号的默认冷却去抖窗口（30s）。
const DEFAULT_POWER_STATUS_COOLDOWN: Duration = Duration::from_secs(30);

/// 后台轮询 `flush_ack.json` 的探测间隔。
const FLUSH_ACK_POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Default)]
struct PowerStatusDebounceState {
    last_ac_line_status: Option<u8>,
    last_ac_to_battery_trigger: Option<Instant>,
}

struct FlushRequest {
    seq: u64,
    token: String,
}

#[derive(Debug)]
pub(crate) struct PowerFlushError {
    req_seq: u64,
    reason: String,
}

#[derive(Default)]
struct FlushHistory {
    registry_at: Option<String>,
    complete_at: Option<String>,
    last_confirmed_seq: u64,
    last_error_seq: u64,
    last_error: Option<String>,
}

impl FlushHistory {
    fn confirm(&mut self, req_seq: u64) {
        self.last_confirmed_seq = self.last_confirmed_seq.max(req_seq);
        if req_seq >= self.last_error_seq {
            self.last_error = None;
        }
    }
}

fn record_flush_error(history: &Mutex<FlushHistory>, req_seq: u64, message: String) {
    eprintln!("{message}");
    let mut history = history.lock().unwrap_or_else(|e| e.into_inner());
    if req_seq > history.last_confirmed_seq && req_seq >= history.last_error_seq {
        history.last_error_seq = req_seq;
        history.last_error = Some(message);
    }
}

/// 等待者持有请求，工作线程只持弱引用。所有等待者退出后不再发布信号或触发兜底。
struct EmergencyFlush {
    req_seq: u64,
    deadline: Instant,
    result: Mutex<Option<Result<bool, String>>>,
    ready: Condvar,
}

impl EmergencyFlush {
    fn finish(&self, result: Result<bool, String>) {
        *self.result.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
        self.ready.notify_all();
    }

    fn wait(&self, cancel: Option<&AtomicBool>) -> Result<bool, PowerFlushError> {
        let mut result = self.result.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                return Ok(false);
            }
            if let Some(outcome) = result.as_ref() {
                return outcome.clone().map_err(|reason| PowerFlushError {
                    req_seq: self.req_seq,
                    reason,
                });
            }
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            result = self
                .ready
                .wait_timeout(result, remaining.min(FLUSH_ACK_POLL_INTERVAL))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

fn lock_before<T>(lock: &Mutex<T>, deadline: Instant) -> Option<MutexGuard<'_, T>> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match lock.try_lock() {
            Ok(guard) => return Some(guard),
            Err(TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(TryLockError::WouldBlock) => {
                std::thread::sleep(remaining.min(Duration::from_millis(5)))
            }
        }
    }
}

/// GalVault 宿主机核心业务编排服务。
pub struct GalVaultService {
    settings_store: SettingsStore,
    provider: Arc<dyn SandboxProvider>,
    event_sink: Arc<dyn SessionEventSink>,
    time_source: Arc<dyn TimeSource>,
    tuning: SessionOrchestratorTuning,
    guest_agent_override: Option<PathBuf>,
    runtime_pack_manager: RuntimePackManager,
    isolated_import_manager: IsolatedImportManager,
    db_write_lock: Arc<Mutex<()>>,
    coordinator: Arc<SandboxCoordinator>,
    active_game: Arc<ActiveGame>,
    power_guard_state: Mutex<Result<bool, String>>,
    suspend_events_handled: AtomicU64,
    flush_seq: Arc<AtomicU64>,
    flush_history: Arc<Mutex<FlushHistory>>,
    emergency_flush_timeout: Duration,
    power_status_cooldown: Duration,
    power_status_state: Mutex<PowerStatusDebounceState>,
    vault_access: Arc<Mutex<VaultAccess>>,
}

impl GalVaultService {
    /// 构建生产环境宿主机业务服务实例。
    pub fn new(
        settings_store: SettingsStore,
        provider: Arc<dyn SandboxProvider>,
        event_sink: Arc<dyn SessionEventSink>,
    ) -> Result<Self, String> {
        let vault = settings_store.load()?.vault_layout()?;
        let vault_access = Arc::new(Mutex::new(VaultAccess::new(vault.clone())?));
        let coordinator = Arc::new(SandboxCoordinator::with_event_sink(Arc::clone(&event_sink)));
        let service = Self {
            settings_store,
            provider,
            event_sink,
            time_source: Arc::new(SystemTimeSource),
            tuning: SessionOrchestratorTuning::default(),
            guest_agent_override: None,
            runtime_pack_manager: RuntimePackManager::new()
                .with_coordinator(Arc::clone(&coordinator)),
            isolated_import_manager: IsolatedImportManager::new()
                .with_coordinator(Arc::clone(&coordinator)),
            db_write_lock: Arc::new(Mutex::new(())),
            coordinator,
            active_game: Arc::default(),
            power_guard_state: Mutex::new(Ok(false)),
            suspend_events_handled: AtomicU64::new(0),
            flush_seq: Arc::new(AtomicU64::new(1)),
            flush_history: Arc::default(),
            emergency_flush_timeout: DEFAULT_EMERGENCY_FLUSH_TIMEOUT,
            power_status_cooldown: DEFAULT_POWER_STATUS_COOLDOWN,
            power_status_state: Mutex::new(PowerStatusDebounceState::default()),
            vault_access,
        };
        // 仅在服务启动时收敛；其他短连接打开同一个库时可能已有活跃会话。
        if let Err(err) = service.prepare_existing_vault(&vault) {
            eprintln!("启动时准备历史保险库失败：{err}");
        }
        Ok(service)
    }

    fn prepare_existing_vault(&self, vault: &VaultLayout) -> Result<(), String> {
        crate::vault_storage::cleanup_orphan_passwords(vault);
        crate::runtime_pack::cleanup_pending_uninstalls(vault);
        if let Some(mut db) = VaultDb::open_if_exists(vault)? {
            vault.ensure_vault_dirs().map_err(|e| e.to_string())?;
            db.interrupt_running_sessions(&self.time_source.now_utc_rfc3339())?;
            migrate_legacy_covers(vault, &mut db)?;
        }
        Ok(())
    }

    /// 自定义 `RuntimePackManager`（供测试注入自定义下载源或白名单清单）。
    pub fn with_runtime_pack_manager(mut self, manager: RuntimePackManager) -> Self {
        self.runtime_pack_manager = manager.with_coordinator(Arc::clone(&self.coordinator));
        self
    }

    /// 自定义电源刷盘确认等待窗（强制收敛 `<= 1.5s`）与 AC 切电池冷却去抖时长（供单测精准验证超时与去抖）。
    pub fn with_power_guard_tuning(
        mut self,
        flush_ack_timeout: Duration,
        ac_to_battery_cooldown: Duration,
    ) -> Self {
        self.emergency_flush_timeout = flush_ack_timeout.min(MAX_EMERGENCY_FLUSH_TIMEOUT);
        self.power_status_cooldown = ac_to_battery_cooldown;
        self
    }

    /// 预置当前宿主机 AC/电池供电状态基线（`PowerGuard::start` 启动采样或单元测试模拟初始插电状态使用）。
    pub fn seed_power_ac_line_status(&self, ac_line_status: Option<u8>) {
        let mut state = self
            .power_status_state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.last_ac_line_status = ac_line_status;
    }

    /// 自定义调优参数、时钟源与 `guest-agent` 路径覆盖（供单元测试与集成测试精确编排）。
    pub fn with_test_options(
        mut self,
        tuning: SessionOrchestratorTuning,
        time_source: Arc<dyn TimeSource>,
        guest_agent_override: Option<PathBuf>,
    ) -> Self {
        let import_tuning = IsolatedImportTuning {
            existing_login_poll_interval: tuning.existing_login_poll_interval,
            existing_login_timeout: tuning.existing_login_timeout,
        };
        self.isolated_import_manager = IsolatedImportManager::new()
            .with_coordinator(Arc::clone(&self.coordinator))
            .with_test_options(
                import_tuning,
                Arc::clone(&time_source),
                guest_agent_override.clone(),
                guest_agent_override.is_some(),
            );
        self.tuning = tuning;
        self.time_source = time_source;
        self.guest_agent_override = guest_agent_override;
        self
    }

    /// 等待沙盒和单游戏独占操作完成收尾。
    pub fn wait_for_session_idle(&self, timeout: Duration) -> bool {
        self.coordinator.wait_idle(timeout)
    }

    /// 查询游戏沙盒是否占位，涵盖启动、运行、结算和停止未确认。
    pub fn game_sandbox_busy(&self, game_id: Option<&str>) -> bool {
        self.coordinator.game_sandbox_busy(game_id)
    }

    pub(crate) fn begin_shutdown(&self) -> bool {
        self.coordinator.begin_shutdown()
    }

    pub(crate) fn shutdown_ready(&self) -> bool {
        self.coordinator.shutdown_ready()
    }

    pub(crate) fn retry_shutdown(&self) {
        self.coordinator.retry_shutdown();
    }

    pub(crate) fn spawn_shutdown(self: &Arc<Self>, on_ready: impl FnOnce() + Send + 'static) {
        let service = Arc::clone(self);
        if let Err(err) = std::thread::Builder::new()
            .name("galvault-graceful-exit".into())
            .spawn(move || match service.finish_shutdown() {
                Ok(()) => on_ready(),
                Err(err) => eprintln!("{err}"),
            })
        {
            self.retry_shutdown();
            eprintln!("启动优雅退出线程失败：{err}");
        }
    }

    pub(crate) fn wait_shutdown_ready(&self, grace: Duration) -> bool {
        self.coordinator.wait_shutdown_ready(grace)
    }

    pub(crate) fn finish_shutdown(self: &Arc<Self>) -> Result<(), String> {
        let service = Arc::clone(self);
        if let Err(err) = std::thread::Builder::new()
            .name("galvault-stop-for-exit".into())
            .spawn(move || report_background_settlement(service.stop_active_game()))
        {
            eprintln!("启动退出刷盘线程失败，将使用兜底回收：{err}");
        }
        self.finish_shutdown_with_timeout(SHUTDOWN_GRACE)
    }

    fn finish_shutdown_with_timeout(&self, grace: Duration) -> Result<(), String> {
        if !self.wait_for_session_idle(grace)
            && let Err(err) = self
                .coordinator
                .recover_sandbox(self.provider.as_ref(), RecoveryMode::Shutdown)
        {
            self.retry_shutdown();
            return Err(format!("退出时未能确认沙盒已销毁，可重试回收或退出：{err}"));
        }
        while !self.coordinator.wait_shutdown_settled() {
            let result = if let Some(runtime) = self.active_runtime() {
                self.retry_game_stop(&runtime)
            } else {
                self.coordinator
                    .recover_sandbox(self.provider.as_ref(), RecoveryMode::CheckPending)
            };
            if let Err(err) = result {
                self.retry_shutdown();
                return Err(format!("退出时会话收尾失败，可重试退出：{err}"));
            }
        }
        Ok(())
    }

    fn reserve_game_operation(&self, game_id: &str) -> Result<GameOperation<'_>, String> {
        self.coordinator.reserve_game_operation(game_id)
    }

    // =========================================================================
    // 9 ~ 11: 沙盒会话状态查询、ADR-0002 启动编排与强制回收
    // =========================================================================

    fn active_runtime(&self) -> Option<Arc<ActiveSessionRuntime>> {
        self.active_game
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn active_game_title(&self, game_id: &str) -> Option<String> {
        let runtime = self.active_runtime().filter(|rt| rt.game_id == game_id)?;
        Some(
            runtime
                .game_title
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        )
    }

    /// 获取活跃游戏、隔离补丁或待回收的沙盒任务。
    pub fn get_active_session(&self) -> Result<Option<ActiveSessionInfo>, String> {
        Ok(self
            .active_runtime()
            .map(|rt| rt.snapshot(self.time_source.as_ref()))
            .or_else(|| self.coordinator.task_session()))
    }

    /// 一键隔离启动指定游戏（严格遵循 ADR-0002）。
    pub fn launch_game(
        &self,
        game_id: &str,
        override_exe_relative_path: Option<String>,
    ) -> Result<ActiveSessionInfo, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let lease = self
            .coordinator
            .reserve(SandboxTaskKind::Game, Some(game_id))?;
        self.launch_game_inner(game_id, override_exe_relative_path, lease)
    }

    fn launch_game_inner(
        &self,
        game_id: &str,
        override_exe_relative_path: Option<String>,
        lease: SandboxLease,
    ) -> Result<ActiveSessionInfo, String> {
        let vault = self.current_vault_layout()?;
        let Some(db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let Some(profile) = db.get_game(game_id)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let all_games = db.list_games()?;
        drop(db);

        // 2. 启动入口安全防线（防坑清单 #3）：
        // 在任何 canonicalize 之前，逐级拒绝 Vault 固定根和单游戏子目录链路上的任何重解析点；
        // 并对已登记的外部引用目录复用 Vault 双向重叠 + 跨游戏目录重叠校验。
        vault
            .ensure_game_paths_no_reparse_points(game_id)
            .map_err(|e| format!("安全拦截：游戏保险库目录存在重解析点：{e}"))?;

        // 宿主机仅校验本次选中的入口存在且不含重解析点。
        let host_game_dir = resolve_launch_game_dir(&vault, &profile, &all_games)?;
        let (safe_exe_rel, _) = v11_host_features::resolve_launch_target(
            &host_game_dir,
            &profile,
            override_exe_relative_path.as_deref(),
        )
        .map_err(|issue| issue.detail)?;

        // 预检结果可能已过期，写入启动清单前按本次档案重新核验。
        let runtime_modules = v11_host_features::effective_runtime_modules(&profile.policy);
        let mut runtime_warnings = Vec::new();
        for &module in &runtime_modules {
            let status = self.runtime_pack_manager.verify_module(&vault, module);
            if let Some(issue) = v11_host_features::runtime_blocker(module, &status) {
                return Err(issue.detail);
            }
            if let Ok(status) = status {
                v11_host_features::append_runtime_warnings(&status, &mut runtime_warnings);
            }
        }
        for warning in runtime_warnings {
            eprintln!("警告：{}", warning.detail);
        }

        // 3. 启动前强制检查并完成旧版 Profiles/<GameID>/Snapshots 原子外迁；失败必须阻止启动！
        migrate_legacy_snapshots_if_needed(&vault, game_id)?;

        // 确保目录与只读 RuntimePack 下的 galvault-guest-agent.exe 已同步就绪
        vault.ensure_vault_dirs().map_err(|e| e.to_string())?;
        let profile_dir = vault
            .init_game_profile_dirs(game_id)
            .map_err(|e| e.to_string())?;
        let skipped = sanitize_legacy_windows_appdata_noise(&profile_dir);
        crate::sentinel::log_cleanup_skips(game_id, &skipped);
        self.sync_guest_agent_binary(&vault)?;

        // 清理上一次残留的状态回执、刷盘信号、刷盘确认与旧版 Profile 内可写 launch_spec.json
        for stale_res in [
            vault.agent_status_path(game_id),
            vault.flush_signal_path(game_id),
            vault.flush_ack_path(game_id),
            vault.legacy_launch_spec_path(game_id),
        ] {
            if let Ok(stale_file) = stale_res
                && fs::symlink_metadata(&stale_file).is_ok()
            {
                let _ = fs::remove_file(&stale_file);
            }
        }
        // 二次确认历史可写 legacy launch_spec.json 已彻底清除，绝不遗留进沙盒可写 Profile
        if let Ok(legacy_spec) = vault.legacy_launch_spec_path(game_id)
            && fs::symlink_metadata(&legacy_spec).is_ok()
        {
            return Err(format!(
                "清理旧版可写启动清单 {:?} 失败，为防沙盒内篡改已阻止启动",
                legacy_spec
            ));
        }

        // 4. 生成并写入本次会话的只读启动指令清单（<Vault>\Specs\<GameID>\launch_spec.json）
        // 临时入口由 guest-agent 使用该入口所在目录作为工作目录。
        let working_dir_relative = if override_exe_relative_path.is_none() {
            safe_exe_rel
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_string_lossy().into_owned())
        } else {
            None
        };

        let auto_hide_taskbar = match self.get_app_settings() {
            Ok(settings) => settings.auto_hide_sandbox_taskbar,
            Err(err) => {
                eprintln!("警告：读取全局设置失败，本次跳过隐藏沙盒任务栏：{err}");
                false
            }
        };
        let session_nonce = Uuid::new_v4().to_string();
        let launch_spec = LaunchSpec {
            launch_args: profile.policy.launch_args.clone(),
            override_exe_relative_path,
            capture_screenshots: true,
            auto_hide_taskbar,
            ..LaunchSpec::new(
                &session_nonce,
                &profile.game_id,
                LaunchAction::RunGame {
                    exe_relative_path: profile.exe_relative_path.clone(),
                    args: Vec::new(),
                    working_dir_relative,
                    use_locale_emulator: profile.policy.use_locale_emulator,
                },
                runtime_modules,
            )
        };
        launch_spec.validate().map_err(|e| e.to_string())?;

        let spec_path = vault.launch_spec_path(game_id).map_err(|e| e.to_string())?;
        ensure_not_reparse_point(&spec_path)
            .map_err(|e| format!("安全拦截：只读启动清单路径为重解析点：{e}"))?;
        let spec_json = serde_json::to_string_pretty(&launch_spec)
            .map_err(|e| format!("序列化 launch_spec.json 失败：{e}"))?;
        fs::write(&spec_path, spec_json.as_bytes())
            .map_err(|e| format!("写入 {:?} 失败：{e}", spec_path))?;

        // 5. 构建一游一仓启动配置并调用 provider.start
        let start_config =
            SandboxStartConfig::for_game_session(&vault, &profile).map_err(|e| e.to_string())?;
        let cleanup = match lease.start(Arc::clone(&self.provider), &start_config) {
            Ok(cleanup) => cleanup,
            Err(err) => {
                lease.cleanup_after_stop(move || {
                    if let Err(err) = fs::remove_file(&spec_path)
                        && err.kind() != std::io::ErrorKind::NotFound
                    {
                        eprintln!("清理游戏启动暂存清单 {spec_path:?} 失败：{err}");
                    }
                });
                return Err(err);
            }
        };
        let sandbox_id = cleanup.id().to_owned();

        let session_id = Uuid::new_v4().to_string();
        let started_at = self.time_source.now_utc_rfc3339();
        let started_instant = Instant::now();

        {
            let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut db = VaultDb::open_in_vault(&vault)?;
            db.insert_play_session(&PlaySessionRecord {
                session_id: session_id.clone(),
                game_id: profile.game_id.clone(),
                sandbox_id: sandbox_id.clone(),
                started_at: started_at.clone(),
                ended_at: None,
                duration_seconds: 0,
                exit_status: "running".to_string(),
                exit_code: None,
            })?;
        }

        let runtime = Arc::new(ActiveSessionRuntime {
            session_id: session_id.clone(),
            session_nonce,
            game_id: profile.game_id.clone(),
            game_title: Mutex::new(profile.title.clone()),
            sandbox_id: sandbox_id.clone(),
            vault: vault.clone(),
            started_at,
            started_instant,
            phase: Mutex::new("starting".to_string()),
            game_started: AtomicBool::new(false),
            sandbox_gone: AtomicBool::new(false),
            finalized: AtomicBool::new(false),
            flush_signal_lock: Mutex::new(()),
            flush_seq: Arc::clone(&self.flush_seq),
            flush_history: Arc::clone(&self.flush_history),
            emergency_flush: Mutex::default(),
            #[cfg(test)]
            before_emergency_publish: Mutex::default(),
            sandbox: Mutex::new(Some(GameSandbox {
                cleanup,
                lease,
                _vault_access: Arc::clone(&self.vault_access),
            })),
        });

        // 6. ADR-0002 第 2 步：并行执行 connect(Stdio::null()) 与 exec(System, system-setup)
        let system_cmd = format!(
            r#"{} --phase {} --spec {}"#,
            SANDBOX_GUEST_AGENT_EXE,
            AgentPhase::SystemSetup.as_cli_arg(),
            SANDBOX_LAUNCH_SPEC_PATH
        );
        let sys_req = SandboxExecRequest {
            run_as: SandboxRunAs::System,
            command: system_cmd,
            working_directory: None,
        };

        let provider_ref = self.provider.as_ref();
        let sb_id_ref = sandbox_id.as_str();
        let (connect_res, sys_exec_res) = std::thread::scope(|s| {
            let h_conn = s.spawn(|| provider_ref.connect(sb_id_ref));
            let h_sys = s.spawn(|| provider_ref.exec_system_setup(sb_id_ref, &sys_req));

            let c = h_conn.join().unwrap_or_else(|_| {
                Err(CoreError::SandboxProvider {
                    operation: "connect",
                    exit_code: None,
                    message: "沙盒桌面建连工作线程异常中止".to_string(),
                })
            });
            let x = h_sys.join().unwrap_or_else(|_| {
                Err(CoreError::SandboxProvider {
                    operation: "exec",
                    exit_code: None,
                    message: "沙盒系统级预装配工作线程异常中止".to_string(),
                })
            });
            (c, x)
        });

        let setup_error = match (connect_res, sys_exec_res) {
            (Err(err), _) => Some((format!("连接沙盒桌面会话失败：{err}"), None)),
            (_, Ok(0)) => None,
            (_, Ok(code)) => Some((
                format!("沙盒系统级环境预装配（system-setup）返回非零退出码：{code}"),
                Some(code),
            )),
            (_, Err(err)) => Some((format!("执行沙盒系统级预装配失败：{err}"), None)),
        };
        if let Some((message, code)) = setup_error {
            *self.active_game.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(Arc::clone(&runtime));
            return Err(
                match self.finalize_active_session(&runtime, SessionEnd::Failed(code)) {
                    Ok(()) => message,
                    Err(err) => format!("{message}；{err}"),
                },
            );
        }

        let initial_snapshot = runtime.snapshot(self.time_source.as_ref());
        // 发布会话和启动通知后，由监督线程或主动停止路径接管守卫。
        *self.active_game.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&runtime));
        self.event_sink
            .on_session_updated(Some(initial_snapshot.clone()));
        if self.coordinator.shutting_down() {
            self.finalize_active_session(&runtime, SessionEnd::StoppedByUser)?;
            return Err("应用正在退出，已回收启动中的游戏沙盒".to_string());
        }

        if let Err(err) = self.spawn_session_supervisor_threads(Arc::clone(&runtime)) {
            self.finalize_active_session(&runtime, SessionEnd::Failed(None))?;
            return Err(err);
        }
        Ok(initial_snapshot)
    }

    /// 主动停止游戏会话或重试回收独占槽中的沙盒任务。
    pub fn stop_active_game(&self) -> Result<(), String> {
        self.stop_game(None)
    }

    pub(crate) fn stop_game(&self, confirmed_ids: Option<&[String]>) -> Result<(), String> {
        if let Some(rt) = self.active_runtime() {
            if confirmed_ids.is_some() {
                return Err("待回收目标已变化，已保留当前游戏会话".into());
            }
            if rt.phase.lock().unwrap_or_else(|e| e.into_inner()).as_str() == "stopUnconfirmed" {
                return self.retry_game_stop(&rt);
            }
            self.finalize_active_session(&rt, SessionEnd::StoppedByUser)
        } else {
            let mode = confirmed_ids.map_or(RecoveryMode::CheckPending, RecoveryMode::Confirmed);
            self.coordinator
                .recover_sandbox(self.provider.as_ref(), mode)
        }
    }

    fn retry_game_stop(&self, runtime: &ActiveSessionRuntime) -> Result<(), String> {
        let mut slot = runtime.sandbox.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sandbox) = slot.as_ref() {
            sandbox.cleanup.stop(true)?;
        }
        if let Some(sandbox) = slot.take() {
            sandbox.lease.settling();
            drop(slot);
            let result =
                rescan_recovered_game(runtime, self.time_source.as_ref(), &self.db_write_lock);
            release_game_sandbox(
                sandbox,
                runtime,
                self.event_sink.as_ref(),
                &self.active_game,
            );
            return result.map_err(|err| {
                format!(
                    "会话 [{}] 的沙盒已确认销毁，占位已释放。{err}",
                    runtime.session_id
                )
            });
        }
        Ok(())
    }

    fn spawn_session_supervisor_threads(
        &self,
        runtime: Arc<ActiveSessionRuntime>,
    ) -> Result<(), String> {
        let provider_exec = Arc::clone(&self.provider);
        let provider_mon = Arc::clone(&self.provider);
        let sink_exec = Arc::clone(&self.event_sink);
        let sink_mon = Arc::clone(&self.event_sink);
        let time_exec = Arc::clone(&self.time_source);
        let time_mon = Arc::clone(&self.time_source);
        let active_exec = Arc::clone(&self.active_game);
        let active_mon = Arc::clone(&self.active_game);
        let db_lock_exec = Arc::clone(&self.db_write_lock);
        let db_lock_mon = Arc::clone(&self.db_write_lock);
        let tuning_exec = self.tuning.clone();
        let tuning_mon = self.tuning.clone();
        let rt_mon = Arc::clone(&runtime);

        // 守护线程 A：轮询等待 ExistingLogin 就绪并阻塞运行 guest-agent --phase launch-game
        let run_guest = move || {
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

            let deadline = Instant::now() + tuning_exec.existing_login_timeout;
            let launch = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                loop {
                    if runtime.finalized.load(Ordering::SeqCst)
                        || runtime.sandbox_gone.load(Ordering::SeqCst)
                    {
                        break SessionEnd::Failed(None);
                    }

                    match provider_exec.exec(&runtime.sandbox_id, &launch_req) {
                        Ok(code) => break SessionEnd::AgentExited(code),
                        Err(err) if err.is_session_not_ready() => {
                            if Instant::now() >= deadline {
                                break SessionEnd::Failed(None);
                            }
                            std::thread::sleep(tuning_exec.existing_login_poll_interval);
                        }
                        Err(CoreError::SandboxProvider { exit_code, .. }) => {
                            break SessionEnd::Failed(exit_code);
                        }
                        Err(_) => break SessionEnd::Failed(None),
                    }
                }
            }));
            report_background_settlement(finalize_session_standalone(
                &runtime,
                time_exec.as_ref(),
                sink_exec.as_ref(),
                &active_exec,
                &db_lock_exec,
                launch.unwrap_or(SessionEnd::Failed(None)),
            ));
        };
        std::thread::Builder::new()
            .name("galvault-game-exec".into())
            .spawn(run_guest)
            .map_err(|e| format!("启动游戏执行线程失败：{e}"))?;

        // 守护线程 B：晋升 running 状态 + 轮询 wsb list 防止用户手动关掉沙盒窗口后悬挂
        let monitor_guest = move || {
            let tick = tuning_mon
                .list_monitor_interval
                .min(tuning_mon.running_confirm_threshold)
                .max(Duration::from_millis(10));

            while !rt_mon.finalized.load(Ordering::SeqCst) {
                std::thread::sleep(tick);
                if rt_mon.finalized.load(Ordering::SeqCst) {
                    break;
                }

                // 只有匹配 nonce 的客体回执能证明游戏已启动。
                if !rt_mon.game_started.load(Ordering::SeqCst)
                    && read_session_agent_receipt(&rt_mon).is_some_and(|receipt| {
                        receipt.state == AgentLifecycleState::GameRunning
                            && receipt_shows_game_started(&receipt)
                    })
                {
                    rt_mon.mark_running();
                    rt_mon.set_phase_and_emit("running", time_mon.as_ref(), sink_mon.as_ref());
                }

                // 2. 轮询 provider.list() 检测沙盒窗口是否已被用户手动关闭
                if let Ok(active_list) = provider_mon.list()
                    && !active_list
                        .iter()
                        .any(|id| same_sandbox_id(id, &rt_mon.sandbox_id))
                {
                    rt_mon.sandbox_gone.store(true, Ordering::SeqCst);
                    report_background_settlement(finalize_session_standalone(
                        &rt_mon,
                        time_mon.as_ref(),
                        sink_mon.as_ref(),
                        &active_mon,
                        &db_lock_mon,
                        SessionEnd::Failed(None),
                    ));
                    break;
                }
            }
        };
        if let Err(err) = std::thread::Builder::new()
            .name("galvault-game-monitor".into())
            .spawn(monitor_guest)
        {
            eprintln!("启动游戏监控线程失败：{err}");
        }
        Ok(())
    }
    fn finalize_active_session(
        &self,
        runtime: &Arc<ActiveSessionRuntime>,
        end: SessionEnd,
    ) -> Result<(), String> {
        finalize_session_standalone(
            runtime,
            self.time_source.as_ref(),
            self.event_sink.as_ref(),
            &self.active_game,
            &self.db_write_lock,
            end,
        )
    }

    /// 响应宿主机 Windows 系统电源休眠/挂起广播：
    /// 1. 累加休眠事件处理计数 `suspend_events_handled`；
    /// 2. 若当前存在活跃沙盒会话，优先写入带唯一 `token` 的 `<Vault>\Profiles\<GameID>\flush_now.signal` 并强制落盘；
    /// 3. 在严格 `<= 1.5s` 短时等待窗内限量轮询校验 `<Vault>\Profiles\<GameID>\flush_ack.json`（核对 `session_nonce`、`token` 与 `registry_exported == true`），
    ///    短宽限内未见主代理确认时异步兜底派生 `--phase flush-now`；
    /// 4. **只有真正收到合法确认才更新 `last_emergency_flush_at` 并返回 `Ok(true)`**，超时或校验失败绝不误记。
    pub fn handle_system_power_suspend(&self) -> Result<bool, String> {
        self.handle_system_power_suspend_cancellable(None)
            .map_err(|err| err.reason)
    }

    pub(crate) fn handle_system_power_suspend_cancellable(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, PowerFlushError> {
        self.suspend_events_handled.fetch_add(1, Ordering::SeqCst);
        self.trigger_active_session_flush(true, cancel)
    }

    /// 收到关机或休眠询问时，后台写入刷盘信号即返回。
    pub(crate) fn handle_query_end_session_cancellable(
        &self,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, PowerFlushError> {
        self.suspend_events_handled.fetch_add(1, Ordering::SeqCst);
        self.trigger_active_session_flush(false, cancel)
    }

    /// 响应 `PBT_APMPOWERSTATUSCHANGE` 供电状态变化事件：
    /// - 仅当供电状态真实由外接交流电（`AC = 1`）切换为电池供电（`Battery = 0`），且满足冷却去抖窗口（默认 30s）时，
    ///   写入带唯一 `token` 的 `flush_now.signal` 后立即返回 `Ok(true)`；
    /// - **严禁派生重型 `wsb exec`**；未发生真实切电池或处于冷却期内时直接静默跳过并返回 `Ok(false)`。
    pub fn handle_power_status_change(
        &self,
        current_ac_line_status: Option<u8>,
    ) -> Result<bool, String> {
        self.handle_power_status_change_cancellable(current_ac_line_status, None)
            .map_err(|err| err.reason)
    }

    pub(crate) fn handle_power_status_change_cancellable(
        &self,
        current_ac_line_status: Option<u8>,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, PowerFlushError> {
        let should_trigger = {
            let mut state = self
                .power_status_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(curr) = current_ac_line_status else {
                return Ok(false);
            };
            let prev = state.last_ac_line_status.replace(curr);
            if prev == Some(AC_LINE_STATUS_AC) && curr == AC_LINE_STATUS_BATTERY {
                let cooldown_ok = state
                    .last_ac_to_battery_trigger
                    .is_none_or(|last| last.elapsed() >= self.power_status_cooldown);
                if cooldown_ok {
                    state.last_ac_to_battery_trigger = Some(Instant::now());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };

        if !should_trigger {
            return Ok(false);
        }

        self.suspend_events_handled.fetch_add(1, Ordering::SeqCst);
        self.trigger_active_session_flush(false, cancel)
    }

    fn trigger_active_session_flush(
        &self,
        emergency: bool,
        cancel: Option<&AtomicBool>,
    ) -> Result<bool, PowerFlushError> {
        let started = Instant::now();
        let budget = self
            .emergency_flush_timeout
            .min(MAX_EMERGENCY_FLUSH_TIMEOUT);
        let deadline = started + budget;
        if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return Ok(false);
        }
        let Some(rt) = lock_before(&self.active_game, deadline).and_then(|slot| slot.clone())
        else {
            return Ok(false);
        };
        if rt.finalized.load(Ordering::SeqCst) {
            return Ok(false);
        }
        if !emergency {
            // 轻量请求不启动兜底，也不覆盖正在等待回执的紧急令牌。
            let Some(_guard) = lock_before(&rt.flush_signal_lock, deadline) else {
                return Ok(false);
            };
            // 与紧急请求在同一把锁内分配序号，避免轻量信号先发布却拿到更大的序号。
            let Some(slot) = lock_before(&rt.emergency_flush, deadline) else {
                return Ok(false);
            };
            if rt.finalized.load(Ordering::SeqCst) || slot.upgrade().is_some() {
                return Ok(false);
            }
            let request = rt.next_flush_request();
            drop(slot);
            checked_flush_signal_path(&rt.vault, &rt.game_id)
                .and_then(|signal| {
                    write_flush_signal_while(&signal, &request.token, || {
                        Instant::now() < deadline && !rt.finalized.load(Ordering::SeqCst)
                    })
                    .map_err(|err| err.message)
                })
                .map_err(|reason| PowerFlushError {
                    req_seq: request.seq,
                    reason,
                })?;
            return Ok(true);
        }

        // 同一会话合并并发请求，后来的等待者沿用首个请求的截止时间。
        let Some(mut slot) = lock_before(&rt.emergency_flush, deadline) else {
            return Ok(false);
        };
        if let Some(current) = slot.upgrade().filter(|job| Instant::now() < job.deadline) {
            drop(slot);
            return current.wait(cancel);
        }
        let request = rt.next_flush_request();
        let job = Arc::new(EmergencyFlush {
            req_seq: request.seq,
            deadline,
            result: Mutex::new(None),
            ready: Condvar::new(),
        });
        let pending = Arc::downgrade(&job);
        *slot = pending.clone();
        drop(slot);

        // 路径检查、同步写入和回执读取都可能阻塞。调用方仅用剩余预算等待。
        let provider = Arc::clone(&self.provider);
        let clock = Arc::clone(&self.time_source);
        let fallback_at = started + (budget / 3).min(Duration::from_millis(250));
        if let Err(err) = std::thread::Builder::new().spawn(move || {
            let result = run_emergency_flush(
                &rt,
                &request,
                &pending,
                &provider,
                clock.as_ref(),
                deadline,
                fallback_at,
            );
            if let Some(waiters) = pending.upgrade() {
                waiters.finish(result);
            }
        }) {
            job.finish(Err(format!("启动紧急刷盘线程失败：{err}")));
        }
        job.wait(cancel)
    }

    /// 查询宿主机电源休眠保护监听状态与统计计数。
    pub fn get_power_guard_status(&self) -> Result<PowerGuardStatus, String> {
        let (listening, last_error) = match &*self
            .power_guard_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
        {
            Ok(listening) => (*listening, None),
            Err(reason) => (false, Some(reason.clone())),
        };
        let history = self.flush_history.lock().unwrap_or_else(|e| e.into_inner());
        Ok(PowerGuardStatus {
            listening,
            last_error: last_error.or_else(|| history.last_error.clone()),
            suspend_events_handled: self.suspend_events_handled.load(Ordering::SeqCst),
            last_emergency_flush_at: history.registry_at.clone(),
            last_complete_flush_at: history.complete_at.clone(),
        })
    }

    pub(crate) fn set_power_guard_listening(&self, listening: bool) {
        *self
            .power_guard_state
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Ok(listening);
    }

    pub(crate) fn record_power_guard_error(&self, reason: &str) {
        *self
            .power_guard_state
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Err(reason.to_owned());
    }

    pub(crate) fn record_power_flush_error(&self, err: &PowerFlushError) {
        record_flush_error(
            &self.flush_history,
            err.req_seq,
            format!("电源事件刷盘失败：{}", err.reason),
        );
    }
}

/// 单一收尾所有者负责停止确认、文件扫描与数据库落盘。
fn finalize_session_standalone(
    runtime: &Arc<ActiveSessionRuntime>,
    time_source: &dyn TimeSource,
    sink: &dyn SessionEventSink,
    active_game: &ActiveGame,
    db_write_lock: &Mutex<()>,
    end: SessionEnd,
) -> Result<(), String> {
    if runtime.finalized.swap(true, Ordering::SeqCst) {
        return if matches!(end, SessionEnd::StoppedByUser) {
            Err("沙盒正在停止确认或结算，请稍后重试".to_string())
        } else {
            Ok(())
        };
    }
    let stop_started = Instant::now();
    let mut needs_recovery_scan = false;
    let sandbox = runtime
        .sandbox
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .expect("会话收尾所有者必须持有沙盒守卫");
    sandbox.lease.settling();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let stopped_by_user = matches!(end, SessionEnd::StoppedByUser);
        let notify = || runtime.set_phase_and_emit("stopping", time_source, sink);
        let request_flush = stopped_by_user && !runtime.sandbox_gone.load(Ordering::SeqCst);
        let flush_confirmed = if request_flush {
            request_stop_flush(runtime, sandbox.cleanup.provider(), stop_started, notify)
        } else {
            !stopped_by_user
        };
        let mut receipt = read_session_agent_receipt(runtime);
        let completed = matches!(end, SessionEnd::AgentExited(0))
            && receipt.as_ref().is_some_and(|r| {
                r.state == AgentLifecycleState::Completed
                    && r.exit_code == Some(0)
                    && !r.le_target_unconfirmed()
            });
        if completed {
            runtime.set_phase_and_emit("running", time_source, sink);
        }
        if !request_flush {
            notify();
        }
        if !flush_confirmed {
            eprintln!(
                "[GalVault][WARN] 会话 [{}] 未确认完整刷盘，已跳过退出自动快照和旧备份淘汰",
                runtime.session_id
            );
        }

        let stop_result = if runtime.sandbox_gone.load(Ordering::SeqCst) {
            sandbox.cleanup.confirm_gone();
            Ok(())
        } else {
            sandbox.cleanup.stop(true)
        };
        if let Err(err) = &stop_result {
            eprintln!(
                "会话 [{}] 已跳过安全扫描和自动快照：{err}",
                runtime.session_id
            );
        }

        let mut stopped_receipt = if stopped_by_user && stop_result.is_ok() {
            read_session_agent_receipt(runtime)
        } else {
            None
        };
        // 即使早期回执把包装器误记为游戏，也不能据此累加时长或淘汰旧快照。
        let unconfirmed = stopped_receipt
            .as_ref()
            .filter(|r| r.diagnostics.is_some())
            .or(receipt.as_ref())
            .is_some_and(AgentStatusReceipt::le_target_unconfirmed);
        let played = !unconfirmed
            && (completed
                || runtime.game_started.load(Ordering::SeqCst)
                || receipt.as_ref().is_some_and(receipt_shows_game_started)
                || stopped_receipt
                    .as_ref()
                    .is_some_and(receipt_shows_game_started));
        const LE_UNCONFIRMED: &str =
            "转区目标游戏进程未确认，保留已归档进度，跳过计时、自动快照和旧快照淘汰";
        let exit_status = if unconfirmed {
            eprintln!("会话 [{}] {LE_UNCONFIRMED}", runtime.session_id);
            "unconfirmed"
        } else if stopped_by_user {
            "stoppedByUser"
        } else if completed {
            "completed"
        } else {
            let detail = receipt.as_ref().and_then(|r| r.message.as_deref());
            eprintln!(
                "会话 [{}] 执行失败，客体回执摘要：{detail:?}",
                runtime.session_id
            );
            "failed"
        };
        let provider_code = match end {
            SessionEnd::AgentExited(code) if code != 0 => Some(code),
            SessionEnd::Failed(code) => code,
            _ => None,
        };
        let receipt_code = receipt.as_ref().and_then(|r| r.exit_code);
        let exit_code = if unconfirmed {
            None
        } else {
            receipt_code
                .filter(|&code| code != 0)
                .or(provider_code)
                .or(receipt_code)
        };
        let duration_secs = played.then(|| time_source.elapsed_seconds(runtime.started_instant));
        let ended_at = time_source.now_utc_rfc3339();
        let _db_guard = db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut db = VaultDb::open(runtime.vault.db_path())?;
        let archive_error = stopped_receipt
            .as_ref()
            .or(receipt.as_ref())
            .filter(|r| r.state == AgentLifecycleState::Failed)
            .and_then(|r| r.message.as_deref())
            .filter(|message| {
                message.contains("归档不完整") || message.contains("注册表导出不完整")
            })
            .map(|message| message.chars().take(512).collect::<String>());
        let mut diagnostics = stopped_receipt
            .as_mut()
            .and_then(|r| r.diagnostics.take())
            .or_else(|| receipt.as_mut().and_then(|r| r.diagnostics.take()));
        if let Some(reason) = archive_error {
            diagnostics
                .get_or_insert_default()
                .archive_error
                .get_or_insert(reason);
        }
        if !flush_confirmed {
            diagnostics.get_or_insert_default();
        }
        if let Some(summary) = diagnostics.as_mut() {
            // 只有宿主能确认强停请求的最终结果，不采信旧回执中残留的标志。
            summary.stop_flush_unconfirmed = (!flush_confirmed).then_some(true);
            if unconfirmed {
                // 旧版诊断的退出码可能来自包装器或无关子进程，不能展示为游戏退出码。
                summary.exit_code = None;
                if !summary
                    .runtime_results
                    .iter()
                    .any(|item| item.component == Some(RuntimeModuleId::LocaleEmulator))
                {
                    summary
                        .runtime_results
                        .push(galvault_core::RuntimeSetupDiagnostic {
                            component: Some(RuntimeModuleId::LocaleEmulator),
                            status: Some(galvault_core::RuntimeSetupStatus::Skipped),
                            detail: Some(LE_UNCONFIRMED.into()),
                            ..Default::default()
                        });
                }
            }
            if let Err(err) = db.save_last_run_diagnostics(&runtime.game_id, summary) {
                eprintln!("会话 [{}] 保存运行诊断失败：{err}", runtime.session_id);
            }
        }
        let maybe_profile = db.finish_play_session(
            &runtime.session_id,
            &ended_at,
            duration_secs,
            if stop_result.is_ok() {
                exit_status
            } else {
                "stopUnconfirmed"
            },
            exit_code,
        )?;
        needs_recovery_scan = stop_result.is_err();
        stop_result?;

        let Some(game) = maybe_profile else {
            return Ok(());
        };
        if archive_and_scan_game(&runtime.vault, &mut db, &game, &ended_at)? {
            return Ok(());
        }
        if flush_confirmed
            && played
            && (completed || stopped_by_user)
            && game.policy.auto_snapshot_on_exit
        {
            if let Some(failed) = stopped_receipt
                .as_ref()
                .filter(|r| r.state == AgentLifecycleState::Failed)
            {
                eprintln!(
                    "会话 [{}] 已跳过自动快照，客体回执摘要：{:?}",
                    runtime.session_id, failed.message
                );
                return Ok(());
            }
            create_snapshot_in_vault(
                &runtime.vault,
                &mut db,
                &runtime.game_id,
                SnapshotKind::Auto,
                None,
                ended_at,
            )?;
        }
        Ok(())
    }))
    .unwrap_or_else(|_| Err(format!("会话 [{}] 结算异常中止", runtime.session_id)));

    if sandbox.lease.mounts_released() {
        // 首次停止失败，但退出兜底已在结算期间确认销毁。此时数据库写锁已释放。
        let result = if needs_recovery_scan {
            rescan_recovered_game(runtime, time_source, db_write_lock)
        } else {
            result
        };
        release_game_sandbox(sandbox, runtime, sink, active_game);
        return result;
    }
    let mut slot = runtime.sandbox.lock().unwrap_or_else(|e| e.into_inner());
    let pending = slot.insert(sandbox);
    runtime.set_phase_and_emit("stopUnconfirmed", time_source, sink);
    pending.lease.stop_unconfirmed();
    result
}

fn rescan_recovered_game(
    runtime: &ActiveSessionRuntime,
    time_source: &dyn TimeSource,
    db_write_lock: &Mutex<()>,
) -> Result<(), String> {
    let _guard = db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut db = VaultDb::open_if_exists(&runtime.vault)?
        .ok_or("找不到保险库数据库，无法执行归档与哨兵复扫")?;
    let recovered_at = time_source.now_utc_rfc3339();
    let scan = db.get_game(&runtime.game_id).and_then(|game| {
        let game = game.ok_or("找不到待复扫的游戏档案")?;
        archive_and_scan_game(&runtime.vault, &mut db, &game, &recovered_at)
    });
    let recorded = db.record_stop_recovery(&runtime.session_id, scan.is_ok());
    if let Err(err) = scan {
        let mut message = format!("回收后归档与哨兵复扫失败（{recovered_at}）：{err}");
        if let Err(record_err) = recorded {
            message.push_str(&format!("。{record_err}"));
        }
        return Err(message);
    }
    recorded
}

fn archive_and_scan_game(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game: &GameProfile,
    detected_at: &str,
) -> Result<bool, String> {
    let archive_result = archive_screenshots(vault, &game.game_id);
    if let Ok(registry_dir) = vault.registry_dir(&game.game_id) {
        clean_registry_export_staging(&registry_dir);
    }
    let (alert, _) = cleanup_and_update_sentinel_alerts(vault, db, game, detected_at)?;
    archive_result?;
    Ok(alert.is_some())
}

fn release_game_sandbox(
    sandbox: GameSandbox,
    runtime: &ActiveSessionRuntime,
    sink: &dyn SessionEventSink,
    active_game: &ActiveGame,
) {
    let GameSandbox {
        cleanup,
        lease,
        _vault_access,
    } = sandbox;
    drop(cleanup);
    let was_active = {
        let mut active = active_game.lock().unwrap_or_else(|e| e.into_inner());
        if active
            .as_ref()
            .is_some_and(|current| std::ptr::eq(current.as_ref(), runtime))
        {
            *active = None;
            true
        } else {
            false
        }
    };
    if was_active {
        sink.on_session_updated(None);
    }
    drop(lease);
}

fn report_background_settlement(result: Result<(), String>) {
    if let Err(err) = result {
        eprintln!("后台游戏会话收尾失败：{err}");
    }
}

fn run_emergency_flush(
    rt: &ActiveSessionRuntime,
    request: &FlushRequest,
    pending: &Weak<EmergencyFlush>,
    provider: &Arc<dyn SandboxProvider>,
    clock: &dyn TimeSource,
    deadline: Instant,
    fallback_at: Instant,
) -> Result<bool, String> {
    let active = || {
        Instant::now() < deadline
            && !rt.finalized.load(Ordering::SeqCst)
            && !rt.sandbox_gone.load(Ordering::SeqCst)
    };
    let waiting = || active() && pending.strong_count() > 0;
    let signal = {
        let Some(_guard) = lock_before(&rt.flush_signal_lock, deadline) else {
            return Ok(false);
        };
        if !waiting() {
            return Ok(false);
        }
        let path = checked_flush_signal_path(&rt.vault, &rt.game_id)?;
        if !waiting() {
            return Ok(false);
        }
        write_flush_signal_while(&path, &request.token, || {
            #[cfg(test)]
            if let Some(block) = rt.before_emergency_publish.lock().unwrap().take() {
                block();
            }
            waiting()
        })
    };
    if !waiting() {
        return Ok(false);
    }
    let signal_written = match signal {
        Ok(()) => true,
        Err(err) if err.retryable => {
            eprintln!("紧急刷盘信号写入失败，已请求注册表兜底：{}", err.message);
            spawn_registry_flush_fallback(provider, rt, request);
            false
        }
        Err(err) => return Err(err.message),
    };
    let mut fallback_spawned = !signal_written;
    let mut registry_confirmed = false;
    while active() && (registry_confirmed || waiting()) {
        let ack = read_matching_registry_flush_ack(
            &rt.vault,
            &rt.game_id,
            &rt.session_nonce,
            &request.token,
        );
        if let Some(ack) = ack {
            let complete = ack.source.as_deref() == Some(FLUSH_SOURCE_MAIN_AGENT);
            if !registry_confirmed || complete {
                let confirmed_at = clock.now_utc_rfc3339();
                let Some(mut times) = lock_before(&rt.flush_history, deadline) else {
                    break;
                };
                if !active() || (!registry_confirmed && !waiting()) {
                    break;
                }
                times.confirm(request.seq);
                if !registry_confirmed {
                    times.registry_at = Some(confirmed_at.clone());
                }
                if complete {
                    times.complete_at = Some(confirmed_at);
                    return Ok(true);
                }
                if !signal_written {
                    return Ok(true);
                }
                // 主代理先导出注册表再归档。立即通知等待者，在原预算内继续观察同令牌的完整回执。
                registry_confirmed = true;
                if let Some(job) = pending.upgrade() {
                    job.finish(Ok(true));
                }
            }
        } else if !registry_confirmed
            && !fallback_spawned
            && waiting()
            && Instant::now() >= fallback_at
        {
            fallback_spawned = true;
            spawn_registry_flush_fallback(provider, rt, request);
        }
        if registry_confirmed
            && !rt
                .emergency_flush
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ptr_eq(pending)
        {
            break;
        }
        std::thread::sleep(
            FLUSH_ACK_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    Ok(registry_confirmed)
}

fn request_stop_flush(
    runtime: &Arc<ActiveSessionRuntime>,
    provider: &Arc<dyn SandboxProvider>,
    started: Instant,
    notify: impl FnOnce(),
) -> bool {
    // 文件系统调用本身可能阻塞。前台等待、信号锁、写盘、兜底和回执共用同一截止时间。
    let deadline = started + MAX_EMERGENCY_FLUSH_TIMEOUT;
    let (tx, rx) = std::sync::mpsc::channel();
    let rt = Arc::clone(runtime);
    let provider = Arc::clone(provider);
    if let Err(err) = std::thread::Builder::new()
        .name("galvault-stop-flush".into())
        .spawn(move || {
            let confirmed = run_stop_flush(&rt, &provider, started, deadline, || {
                // 空值表示信号发布已处理，可以通知界面。
                let _ = tx.send(None);
            });
            let _ = tx.send(Some(confirmed));
        })
    {
        eprintln!("启动强停刷盘线程失败：{err}");
        notify();
        return false;
    }
    let receive = || rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
    let first = receive();
    notify();
    match first {
        Ok(None) => matches!(receive(), Ok(Some(true))),
        Ok(Some(confirmed)) => confirmed,
        Err(_) => false,
    }
}

fn run_stop_flush(
    runtime: &ActiveSessionRuntime,
    provider: &Arc<dyn SandboxProvider>,
    started: Instant,
    deadline: Instant,
    published: impl FnOnce(),
) -> bool {
    let request;
    let signal_result = {
        // 退出信号与可能已经开始写入的电源预刷盘信号串行，确保最终令牌属于本次停止。
        let Some(_guard) = lock_before(&runtime.flush_signal_lock, deadline) else {
            eprintln!("强停刷盘等待信号锁超时，未发布过期令牌");
            return false;
        };
        let signal_path = match checked_flush_signal_path(&runtime.vault, &runtime.game_id) {
            Ok(path) => path,
            Err(err) => {
                eprintln!("会话退出刷盘信号路径校验失败：{err}");
                return false;
            }
        };
        request = runtime.next_flush_request();
        write_flush_signal_while(&signal_path, &request.token, || {
            Instant::now() < deadline && !runtime.sandbox_gone.load(Ordering::SeqCst)
        })
    };
    if Instant::now() >= deadline || runtime.sandbox_gone.load(Ordering::SeqCst) {
        return false;
    }
    published();
    let signal_written = match signal_result {
        Ok(()) => true,
        Err(err) => {
            eprintln!("会话退出刷盘信号发送失败：{}", err.message);
            if !err.retryable {
                return false;
            }
            spawn_registry_flush_fallback(provider, runtime, &request);
            false
        }
    };
    let mut fallback_spawned = !signal_written;
    loop {
        let ack = read_matching_registry_flush_ack(
            &runtime.vault,
            &runtime.game_id,
            &runtime.session_nonce,
            &request.token,
        );
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        // 注册表兜底回执不代表 AppData 已归档，只有主代理的完整确认才能拍快照。
        if let Some(ack) = &ack {
            let Some(mut history) = lock_before(&runtime.flush_history, deadline) else {
                return false;
            };
            history.confirm(request.seq);
            if ack.source.as_deref() == Some(FLUSH_SOURCE_MAIN_AGENT) {
                return true;
            }
            if !signal_written {
                return false;
            }
        }
        if runtime.sandbox_gone.load(Ordering::SeqCst) {
            return false;
        }
        // 主代理可能仍在复制上一轮的大文件。给信号轮询留出时间，再独立保全注册表。
        if !fallback_spawned && ack.is_none() && started.elapsed() >= Duration::from_millis(500) {
            fallback_spawned = true;
            spawn_registry_flush_fallback(provider, runtime, &request);
        }
        std::thread::sleep(FLUSH_ACK_POLL_INTERVAL.min(remaining));
    }
}

fn spawn_registry_flush_fallback(
    provider: &Arc<dyn SandboxProvider>,
    runtime: &ActiveSessionRuntime,
    flush: &FlushRequest,
) {
    let req_seq = flush.seq;
    let request = SandboxExecRequest {
        run_as: SandboxRunAs::ExistingLogin,
        command: format!(
            "{} --phase {} --token {}",
            SANDBOX_GUEST_AGENT_EXE,
            AgentPhase::FlushNow.as_cli_arg(),
            flush.token
        ),
        working_directory: None,
    };
    let provider = Arc::clone(provider);
    let sandbox_id = runtime.sandbox_id.clone();
    let history = Arc::clone(&runtime.flush_history);
    if let Err(err) = std::thread::Builder::new().spawn(move || {
        let message = match provider.exec(&sandbox_id, &request) {
            Ok(0) => return,
            Ok(code) => format!("注册表兜底刷盘失败，退出码为 {code}"),
            Err(err) => format!("执行注册表兜底刷盘失败：{err}"),
        };
        record_flush_error(&history, req_seq, message);
    }) {
        record_flush_error(
            &runtime.flush_history,
            req_seq,
            format!("启动注册表兜底刷盘线程失败：{err}"),
        );
    }
}

fn checked_flush_signal_path(vault: &VaultLayout, game_id: &str) -> Result<PathBuf, String> {
    let signal_path = vault
        .flush_signal_path(game_id)
        .map_err(|e| e.to_string())?;
    ensure_not_reparse_point(&signal_path)
        .map_err(|e| format!("安全拦截：刷盘信号文件路径为重解析点：{e}"))?;
    if let Some(parent) = signal_path.parent() {
        ensure_not_reparse_point(parent)
            .map_err(|e| format!("安全拦截：游戏 Profile 目录为重解析点：{e}"))?;
    }
    match fs::symlink_metadata(&signal_path) {
        Ok(meta) if !meta.is_file() || is_reparse_point_meta(&meta) => {
            return Err(format!(
                "安全拦截：刷盘信号路径 {signal_path:?} 必须为普通文件"
            ));
        }
        Err(err) if err.kind() != io::ErrorKind::NotFound => {
            return Err(format!("检查刷盘信号路径 {signal_path:?} 失败：{err}"));
        }
        _ => {}
    }
    Ok(signal_path)
}

struct FlushSignalError {
    message: String,
    retryable: bool,
}

impl FlushSignalError {
    fn io(action: &str, path: &Path, error: io::Error) -> Self {
        use windows::Win32::Foundation::{ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION};
        let retryable = matches!(
            error.kind(),
            io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::ResourceBusy
                | io::ErrorKind::PermissionDenied
        ) || error.raw_os_error().is_some_and(|code| {
            code == ERROR_SHARING_VIOLATION.0 as i32 || code == ERROR_LOCK_VIOLATION.0 as i32
        });
        Self {
            message: format!("{action} {path:?} 失败：{error}"),
            retryable,
        }
    }
}

#[cfg(test)]
fn write_flush_signal_token(signal_path: &Path, token: &str) -> Result<(), String> {
    write_flush_signal_while(signal_path, token, || true).map_err(|err| err.message)
}

fn write_flush_signal_while(
    signal_path: &Path,
    token: &str,
    can_publish: impl FnOnce() -> bool,
) -> Result<(), FlushSignalError> {
    if let Some(parent) = signal_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| FlushSignalError::io("创建刷盘信号目录", parent, e))?;
    }
    let temp = signal_path.with_file_name(format!(".flush_now.{}.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)
        .map_err(|e| FlushSignalError::io("独占创建刷盘信号临时文件", &temp, e))?;
    let written = writeln!(file, "{}", token.trim())
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
        .map_err(|e| FlushSignalError::io("写入刷盘信号临时文件", &temp, e));
    drop(file);
    let result = written.and_then(|()| {
        if !can_publish() {
            return Err(FlushSignalError {
                message: "刷盘请求已过期，已取消信号发布".into(),
                retryable: false,
            });
        }
        publish_flush_signal(&temp, signal_path)
            .map_err(|e| FlushSignalError::io("原子发布刷盘信号", signal_path, e))
    });
    if let Err(mut err) = result {
        if let Err(e) = fs::remove_file(&temp)
            && e.kind() != io::ErrorKind::NotFound
        {
            err.message
                .push_str(&format!("，清理临时文件 {temp:?} 也失败：{e}"));
        }
        return Err(err);
    }
    Ok(())
}

#[allow(unsafe_code)]
fn publish_flush_signal(temp: &Path, signal_path: &Path) -> io::Result<()> {
    use windows::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let source = win32_path(temp);
    let target = win32_path(signal_path);
    // 两个路径缓冲区均以零结尾且在调用期间有效，只允许同目录原子替换。
    unsafe {
        MoveFileExW(
            &source,
            &target,
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    }
    .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))
}

fn read_matching_registry_flush_ack(
    vault: &VaultLayout,
    game_id: &str,
    expected_session_nonce: &str,
    expected_token: &str,
) -> Option<FlushAck> {
    let ack_path = vault.flush_ack_path(game_id).ok()?;
    let ack =
        read_json_limited::<FlushAck>(&ack_path, MAX_AGENT_STATUS_BYTES, "解析 flush_ack.json")
            .ok()?;
    (ack.validate().is_ok()
        && ack.matches_session(expected_session_nonce, Some(expected_token))
        && ack.registry_exported
        && ack.error.is_none())
    .then_some(ack)
}

fn read_session_agent_receipt(runtime: &ActiveSessionRuntime) -> Option<AgentStatusReceipt> {
    let path = runtime.vault.agent_status_path(&runtime.game_id).ok()?;
    let receipt: AgentStatusReceipt =
        read_json_limited(&path, MAX_AGENT_STATUS_BYTES, "解析 agent_status.json").ok()?;
    (receipt.phase == AgentPhase::LaunchGame && receipt.matches_session(&runtime.session_nonce))
        .then_some(receipt)
}

fn receipt_shows_game_started(receipt: &AgentStatusReceipt) -> bool {
    !receipt.le_target_unconfirmed()
        && receipt.game_pid.is_some_and(|pid| pid > 0)
        && matches!(
            receipt.state,
            AgentLifecycleState::GameRunning
                | AgentLifecycleState::Completed
                | AgentLifecycleState::Failed
        )
}
