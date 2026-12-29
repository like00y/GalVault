use std::collections::HashSet;
use std::ops::Deref;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use chrono::Utc;
use galvault_core::{CoreError, SandboxProvider, SandboxStartConfig};

pub use crate::service::dto::SandboxTaskKind;
use crate::service::dto::{ActiveSessionInfo, SessionEventSink};

pub(crate) fn same_sandbox_id(left: &str, right: &str) -> bool {
    let (left, right) = (left.trim(), right.trim());
    match (uuid::Uuid::try_parse(left), uuid::Uuid::try_parse(right)) {
        (Ok(a), Ok(b)) => a == b,
        _ => left.eq_ignore_ascii_case(right),
    }
}

#[test]
fn sandbox_id_compares_guid_values_and_preserves_mock_ids() {
    assert!(same_sandbox_id(
        " {ABCD1234-0001-4ABC-8123-0123456789AB} ",
        "abcd1234-0001-4abc-8123-0123456789ab"
    ));
    assert!(same_sandbox_id(" MOCK-SB-001 ", "mock-sb-001"));
    assert!(!same_sandbox_id("mock-sb-001", "mock-sb-002"));
}

pub(crate) fn recover_unknown_start(
    provider: &(impl SandboxProvider + ?Sized),
    existing_ids: &[String],
    candidates: &mut Option<Vec<String>>,
    confirmed_ids: Option<&[String]>,
) -> Result<(), String> {
    let contains = |ids: &[String], id: &str| ids.iter().any(|other| same_sandbox_id(other, id));
    let list = || {
        provider
            .list()
            .map_err(|e| format!("查询沙盒列表失败，无法核对启动归属：{e}"))
    };
    let current = list()?;
    // 首次有效核对固定候选。之后只缩小仍存活的范围，不接管等待期间新开的外部实例。
    let already_listed = candidates.is_some();
    let pending = candidates.get_or_insert_with(|| {
        current
            .iter()
            .filter(|id| !contains(existing_ids, id))
            .cloned()
            .collect()
    });
    pending.retain(|id| contains(&current, id));
    if already_listed && let Some(confirmed) = confirmed_ids {
        for id in pending.iter() {
            if contains(confirmed, id) {
                stop_known_sandbox(provider, id, true)?;
            }
        }
        let remaining = list()?;
        pending.retain(|id| contains(&remaining, id));
    }
    if pending.is_empty() {
        return Ok(());
    }
    let ids = pending.join("、");
    Err(format!(
        "检测到归属未知的沙盒实例：{ids}。请等待实例退出，或在主窗口核对 ID 后确认强制回收"
    ))
}

impl SandboxTaskKind {
    fn label(self) -> &'static str {
        match self {
            Self::Game => "游戏会话",
            Self::IsolatedImport => "隔离导入",
            Self::RuntimeExtraction => "运行库拆包",
            Self::PatchGame => "隔离打补丁",
        }
    }

    fn recovery_title(self) -> &'static str {
        match self {
            Self::Game => "沙盒启动待回收",
            Self::IsolatedImport => "隔离导入沙盒待回收",
            Self::RuntimeExtraction => "运行库拆包沙盒待回收",
            Self::PatchGame => "隔离打补丁沙盒待回收",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Starting,
    Running,
    Settling,
    StopUnconfirmed,
}

impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::Starting => "启动中",
            Self::Running => "运行中",
            Self::Settling => "结算中",
            Self::StopUnconfirmed => "待回收",
        }
    }
}

struct SandboxTask {
    kind: SandboxTaskKind,
    game_id: Option<String>,
    phase: Phase,
    sandbox: Option<Arc<TrackedSandbox>>,
    patch_session: Option<ActiveSessionInfo>,
    pending_session: Option<ActiveSessionInfo>,
}

#[derive(Clone, Copy)]
pub(crate) enum RecoveryMode<'a> {
    Shutdown,
    CheckPending,
    Confirmed(&'a [String]),
}

#[derive(Default, PartialEq, Eq)]
enum Shutdown {
    #[default]
    Open,
    Waiting,
    Retry,
    Ready,
}

#[derive(Default)]
struct State {
    // 停止未确认时保留任务与挂载清理，直到确认销毁。
    task: Option<SandboxTask>,
    game_operations: HashSet<String>,
    operations: usize,
    staging_cleanup: bool,
    shutdown: Shutdown,
}

impl State {
    fn is_idle(&self) -> bool {
        self.task.is_none() && self.game_operations.is_empty() && self.operations == 0
    }
}

#[derive(Default)]
pub(crate) struct SandboxCoordinator {
    state: Mutex<State>,
    changed: Condvar,
    // 串行发布待回收与空闲状态，并在通知完成前保留下一次预约的顺序。
    recovery_events: Mutex<()>,
    event_sink: Option<Arc<dyn SessionEventSink>>,
}

impl SandboxCoordinator {
    pub(crate) fn with_event_sink(event_sink: Arc<dyn SessionEventSink>) -> Self {
        Self {
            event_sink: Some(event_sink),
            ..Self::default()
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn reserve(
        self: &Arc<Self>,
        kind: SandboxTaskKind,
        game_id: Option<&str>,
    ) -> Result<SandboxLease, String> {
        let _events = self
            .recovery_events
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = self.lock();
        Self::ensure_sandbox_available(&state)?;
        if let Some(game_id) = game_id
            && state.game_operations.contains(game_id)
        {
            return Err(format!("游戏 [{game_id}] 正在执行独占操作，请稍后启动"));
        }
        state.task = Some(SandboxTask {
            kind,
            game_id: game_id.map(ToOwned::to_owned),
            phase: Phase::Starting,
            sandbox: None,
            patch_session: None,
            pending_session: None,
        });
        Ok(SandboxLease(Arc::clone(self)))
    }

    /// 已经预约拆包沙盒的任务沿用原独占槽，纯宿主任务只在发布期间预约。
    pub(crate) fn reserve_runtime_publication(
        self: &Arc<Self>,
        extraction: Option<&SandboxLease>,
    ) -> Result<Option<SandboxLease>, String> {
        if let Some(lease) = extraction {
            if !Arc::ptr_eq(self, &lease.0) {
                return Err("运行库拆包许可与发布协调器不一致".into());
            }
            return Ok(None);
        }
        self.reserve(SandboxTaskKind::RuntimeExtraction, None)
            .map(Some)
            .map_err(|err| format!("运行库发布受阻，未替换原组件：{err}"))
    }

    pub(crate) fn check_sandbox_available(&self) -> Result<(), String> {
        Self::ensure_sandbox_available(&self.lock())
    }

    fn ensure_sandbox_available(state: &State) -> Result<(), String> {
        Self::ensure_open(state)?;
        if let Some(task) = &state.task {
            return Err(format!(
                "沙盒独占槽已被{}占用（{}）",
                task.kind.label(),
                task.phase.label()
            ));
        }
        Ok(())
    }

    pub(crate) fn reserve_game_operation(
        &self,
        game_id: &str,
    ) -> Result<GameOperation<'_>, String> {
        let mut state = self.lock();
        Self::ensure_open(&state)?;
        if state.task.as_ref().and_then(|task| task.game_id.as_deref()) == Some(game_id)
            || !state.game_operations.insert(game_id.to_owned())
        {
            return Err(format!(
                "游戏 [{game_id}] 正在启动、运行、结算或执行独占操作"
            ));
        }
        Ok(GameOperation {
            coordinator: self,
            game_id: game_id.to_owned(),
        })
    }

    pub(crate) fn game_sandbox_busy(&self, game_id: Option<&str>) -> bool {
        self.lock().task.as_ref().is_some_and(|task| {
            matches!(task.kind, SandboxTaskKind::Game)
                && game_id.is_none_or(|id| task.game_id.as_deref() == Some(id))
        })
    }

    pub(crate) fn reserve_operation(&self) -> Result<Operation<'_>, String> {
        let mut state = self.lock();
        Self::ensure_open(&state)?;
        state.operations += 1;
        Ok(Operation(self))
    }

    pub(crate) fn reserve_staging_cleanup(&self) -> Result<Operation<'_>, String> {
        let mut state = self.lock();
        Self::ensure_open(&state)?;
        if !state.is_idle() {
            return Err("保险库仍有操作或沙盒任务，请在结束后清理暂存".into());
        }
        state.staging_cleanup = true;
        state.operations = 1;
        Ok(Operation(self))
    }

    #[cfg(test)]
    pub(crate) fn operation_count(&self) -> usize {
        self.lock().operations
    }

    pub(crate) fn wait_idle(&self, timeout: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), timeout, |state| !state.is_idle())
            .unwrap_or_else(|e| e.into_inner());
        state.is_idle()
    }

    pub(crate) fn idle_except_settings_update(&self) -> bool {
        let state = self.lock();
        state.task.is_none() && state.game_operations.is_empty() && state.operations == 1
    }

    pub(crate) fn task_session(&self) -> Option<ActiveSessionInfo> {
        self.lock().task.as_ref().and_then(|task| {
            let mut info = task
                .pending_session
                .as_ref()
                .or(task.patch_session.as_ref())?
                .clone();
            if let Some(sandbox) = &task.sandbox {
                info.recovery_candidate_ids = sandbox.candidate_ids();
            }
            Some(info)
        })
    }

    fn ensure_open(state: &State) -> Result<(), String> {
        if state.staging_cleanup {
            Err("保险库正在清理孤立暂存，请稍后重试".into())
        } else if state.shutdown == Shutdown::Open {
            Ok(())
        } else {
            Err("应用正在退出，无法开始新的操作".to_string())
        }
    }

    pub(crate) fn shutting_down(&self) -> bool {
        self.lock().shutdown != Shutdown::Open
    }

    pub(crate) fn begin_shutdown(&self) -> bool {
        let mut state = self.lock();
        if matches!(state.shutdown, Shutdown::Open | Shutdown::Retry) {
            state.shutdown = Shutdown::Waiting;
            self.changed.notify_all();
            true
        } else {
            false
        }
    }

    pub(crate) fn shutdown_ready(&self) -> bool {
        self.lock().shutdown == Shutdown::Ready
    }

    pub(crate) fn wait_shutdown_ready(&self, grace: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(self.lock(), grace, |state| {
                state.shutdown == Shutdown::Waiting
            })
            .unwrap_or_else(|e| e.into_inner());
        state.shutdown == Shutdown::Ready
    }

    /// 空闲即可退出。若游戏收尾已交还给用户，退出线程接手清除待回收会话。
    pub(crate) fn wait_shutdown_settled(&self) -> bool {
        let mut state = self
            .changed
            .wait_while(self.lock(), |state| {
                !state.is_idle()
                    && !state
                        .task
                        .as_ref()
                        .is_some_and(|task| task.phase == Phase::StopUnconfirmed)
            })
            .unwrap_or_else(|e| e.into_inner());
        if state.is_idle() {
            state.shutdown = Shutdown::Ready;
            self.changed.notify_all();
            true
        } else {
            false
        }
    }

    pub(crate) fn retry_shutdown(&self) {
        self.lock().shutdown = Shutdown::Retry;
        self.changed.notify_all();
    }

    pub(crate) fn recover_sandbox(
        &self,
        provider: &dyn SandboxProvider,
        mode: RecoveryMode<'_>,
    ) -> Result<(), String> {
        let include_active = matches!(mode, RecoveryMode::Shutdown);
        let state = if include_active {
            // 启动命令有自己的时限。先等启动者登记结果，才能判断是否需要强停。
            self.changed
                .wait_while(self.lock(), |state| {
                    state
                        .task
                        .as_ref()
                        .is_some_and(|task| task.phase == Phase::Starting && task.sandbox.is_none())
                })
                .unwrap_or_else(|e| e.into_inner())
        } else {
            self.lock()
        };
        let sandbox = state
            .task
            .as_ref()
            .filter(|task| include_active || task.pending_session.is_some())
            .and_then(|task| task.sandbox.clone());
        drop(state);
        if let Some(sandbox) = sandbox {
            let confirmed = match mode {
                RecoveryMode::Confirmed(ids) => Some(ids),
                _ => None,
            };
            sandbox.stop(provider, true, confirmed)?;
            let _events = self
                .recovery_events
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut state = self.lock();
            if state.task.as_ref().is_some_and(|task| {
                task.pending_session.is_some()
                    && task
                        .sandbox
                        .as_ref()
                        .is_some_and(|id| Arc::ptr_eq(id, &sandbox))
            }) {
                state.task = None;
                self.changed.notify_all();
                drop(state);
                if let Some(sink) = &self.event_sink {
                    sink.on_session_updated(None);
                }
            }
        }
        Ok(())
    }
}

pub(crate) struct Operation<'a>(&'a SandboxCoordinator);

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.operations -= 1;
        state.staging_cleanup = false;
        self.0.changed.notify_all();
    }
}

pub(crate) struct GameOperation<'a> {
    coordinator: &'a SandboxCoordinator,
    game_id: String,
}

impl Drop for GameOperation<'_> {
    fn drop(&mut self) {
        self.coordinator
            .lock()
            .game_operations
            .remove(&self.game_id);
        self.coordinator.changed.notify_all();
    }
}

pub(crate) struct SandboxLease(Arc<SandboxCoordinator>);

impl SandboxLease {
    pub(crate) fn announce_patch(&self, title: &str) {
        self.publish_patch_session(|task| {
            task.patch_session = Some(ActiveSessionInfo {
                game_id: task.game_id.clone().unwrap_or_default(),
                sandbox_id: String::new(),
                phase: "starting".into(),
                started_at: Utc::now().to_rfc3339(),
                elapsed_seconds: 0,
                task_kind: Some(SandboxTaskKind::PatchGame),
                task_title: Some(format!("正在为《{title}》隔离打补丁")),
                recovery_candidate_ids: None,
            });
        });
    }

    pub(crate) fn patch_running(&self, sandbox_id: &str) {
        self.publish_patch_session(|task| {
            task.phase = Phase::Running;
            if let Some(info) = &mut task.patch_session {
                info.sandbox_id = sandbox_id.to_owned();
                info.phase = "running".into();
            }
        });
    }

    pub(crate) fn patch_stopping(&self) {
        self.publish_patch_session(|task| {
            task.phase = Phase::Settling;
            if let Some(info) = &mut task.patch_session {
                info.phase = "stopping".into();
            }
        });
    }

    fn publish_patch_session(&self, update: impl FnOnce(&mut SandboxTask)) {
        let _events = self
            .0
            .recovery_events
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let info = self.0.lock().task.as_mut().and_then(|task| {
            debug_assert_eq!(task.kind, SandboxTaskKind::PatchGame);
            update(task);
            task.patch_session.clone()
        });
        self.0.changed.notify_all();
        if let Some(sink) = &self.0.event_sink {
            sink.on_session_updated(info);
        }
    }

    pub(crate) fn shutting_down(&self) -> bool {
        self.0.shutting_down()
    }

    pub(crate) fn start<P>(
        &self,
        provider: P,
        config: &SandboxStartConfig,
    ) -> Result<SandboxCleanupGuard<P>, String>
    where
        P: Deref,
        P::Target: SandboxProvider,
    {
        SandboxCoordinator::ensure_open(&self.0.lock())?;
        let target = match provider.start(config) {
            Ok(id) => SandboxTarget::Known(id),
            Err(CoreError::SandboxStartUnconfirmed {
                existing_ids,
                candidate_ids,
                message,
            }) => {
                self.track(SandboxTarget::Unknown {
                    existing_ids,
                    candidates: Mutex::new(candidate_ids),
                });
                return Err(format!("沙盒启动结果未确认：{message}"));
            }
            Err(err) => return Err(err.to_string()),
        };
        Ok(SandboxCleanupGuard {
            provider,
            sandbox: self.track(target),
        })
    }

    fn track(&self, target: SandboxTarget) -> Arc<TrackedSandbox> {
        let sandbox = Arc::new(TrackedSandbox {
            target,
            confirmed_gone: AtomicBool::new(false),
            deferred_cleanup: Mutex::new(Vec::new()),
        });
        if let Some(task) = &mut self.0.lock().task {
            task.sandbox = Some(Arc::clone(&sandbox));
        }
        self.0.changed.notify_all();
        sandbox
    }

    pub(crate) fn running(&self) {
        if let Some(task) = &mut self.0.lock().task
            && task.phase == Phase::Starting
        {
            task.phase = Phase::Running;
        }
    }

    pub(crate) fn settling(&self) {
        if let Some(task) = &mut self.0.lock().task {
            task.phase = Phase::Settling;
        }
        self.0.changed.notify_all();
    }

    pub(crate) fn stop_unconfirmed(&self) {
        if let Some(task) = &mut self.0.lock().task {
            task.phase = Phase::StopUnconfirmed;
        }
        self.0.changed.notify_all();
    }

    pub(crate) fn has_tracked_sandbox(&self) -> bool {
        self.0
            .lock()
            .task
            .as_ref()
            .is_some_and(|task| task.sandbox.is_some())
    }

    pub(crate) fn mounts_released(&self) -> bool {
        self.0
            .lock()
            .task
            .as_ref()
            .and_then(|task| task.sandbox.as_ref())
            .is_none_or(|sandbox| sandbox.confirmed_gone.load(Ordering::Acquire))
    }

    pub(crate) fn cleanup_after_stop(&self, cleanup: impl FnOnce() + Send + 'static) {
        let sandbox = self
            .0
            .lock()
            .task
            .as_ref()
            .and_then(|task| task.sandbox.clone());
        if let Some(sandbox) = sandbox {
            let mut deferred = sandbox
                .deferred_cleanup
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !sandbox.confirmed_gone.load(Ordering::Acquire) {
                deferred.push(Box::new(cleanup));
                return;
            }
        }
        cleanup();
    }
}

impl Drop for SandboxLease {
    fn drop(&mut self) {
        let _events = self
            .0
            .recovery_events
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = self.0.lock();
        let announced_patch = state
            .task
            .as_ref()
            .is_some_and(|task| task.patch_session.is_some());
        let pending = if let Some(task) = &mut state.task
            && let Some(sandbox) = &task.sandbox
            && !sandbox.confirmed_gone.load(Ordering::Acquire)
        {
            task.phase = Phase::StopUnconfirmed;
            let info = ActiveSessionInfo {
                game_id: task.game_id.clone().unwrap_or_default(),
                sandbox_id: match &sandbox.target {
                    SandboxTarget::Known(id) => id.clone(),
                    SandboxTarget::Unknown { .. } => String::new(),
                },
                phase: "stopUnconfirmed".into(),
                started_at: task
                    .patch_session
                    .as_ref()
                    .map_or_else(|| Utc::now().to_rfc3339(), |info| info.started_at.clone()),
                elapsed_seconds: 0,
                task_kind: Some(task.kind),
                task_title: Some(task.kind.recovery_title().into()),
                recovery_candidate_ids: sandbox.candidate_ids(),
            };
            task.pending_session = Some(info.clone());
            Some(info)
        } else {
            state.task = None;
            None
        };
        self.0.changed.notify_all();
        drop(state);
        if let Some(sink) = &self.0.event_sink
            && (pending.is_some() || announced_patch)
        {
            sink.on_session_updated(pending);
        }
    }
}

enum SandboxTarget {
    Known(String),
    Unknown {
        existing_ids: Vec<String>,
        candidates: Mutex<Option<Vec<String>>>,
    },
}

struct TrackedSandbox {
    target: SandboxTarget,
    confirmed_gone: AtomicBool,
    deferred_cleanup: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl TrackedSandbox {
    fn candidate_ids(&self) -> Option<Vec<String>> {
        match &self.target {
            SandboxTarget::Unknown { candidates, .. } => {
                candidates.lock().unwrap_or_else(|e| e.into_inner()).clone()
            }
            SandboxTarget::Known(_) => None,
        }
    }

    fn stop(
        &self,
        provider: &(impl SandboxProvider + ?Sized),
        allow_list_confirmation: bool,
        confirmed_ids: Option<&[String]>,
    ) -> Result<(), String> {
        let mut deferred = self
            .deferred_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.confirmed_gone.load(Ordering::Acquire) {
            return Ok(());
        }
        match &self.target {
            SandboxTarget::Known(_) if confirmed_ids.is_some() => {
                return Err("待回收目标已变化，请重新核对沙盒状态".into());
            }
            SandboxTarget::Known(id) => stop_known_sandbox(provider, id, allow_list_confirmation)?,
            SandboxTarget::Unknown {
                existing_ids,
                candidates,
            } => {
                // 停止操作已由清理锁串行化。查询实例和等待停止期间仍允许界面读取上次核对结果。
                let mut pending = self.candidate_ids();
                let result =
                    recover_unknown_start(provider, existing_ids, &mut pending, confirmed_ids);
                *candidates.lock().unwrap_or_else(|e| e.into_inner()) = pending;
                result?;
            }
        }
        self.confirm_gone(&mut deferred);
        Ok(())
    }

    fn confirm_gone(&self, deferred: &mut Vec<Box<dyn FnOnce() + Send>>) {
        for cleanup in deferred.drain(..) {
            cleanup();
        }
        self.confirmed_gone.store(true, Ordering::Release);
    }
}

fn stop_known_sandbox(
    provider: &(impl SandboxProvider + ?Sized),
    id: &str,
    allow_list_confirmation: bool,
) -> Result<(), String> {
    let Err(err) = provider.stop(id) else {
        return Ok(());
    };
    let message = format!("未确认沙盒 [{id}] 已销毁：{err}");
    if !allow_list_confirmation {
        return Err(message);
    }
    match provider.list() {
        Ok(ids) if !ids.iter().any(|listed| same_sandbox_id(listed, id)) => {
            eprintln!("{message}；有效列表已确认目标实例消失");
            Ok(())
        }
        Ok(_) => Err(message),
        Err(list_err) => Err(format!("{message}；查询沙盒列表失败：{list_err}")),
    }
}

/// 先销毁沙盒守卫，再清理挂载目录，最后释放任务占位。
pub(crate) struct SandboxCleanupGuard<P>
where
    P: Deref,
    P::Target: SandboxProvider,
{
    provider: P,
    sandbox: Arc<TrackedSandbox>,
}

impl<P> SandboxCleanupGuard<P>
where
    P: Deref,
    P::Target: SandboxProvider,
{
    pub(crate) fn id(&self) -> &str {
        match &self.sandbox.target {
            SandboxTarget::Known(id) => id,
            SandboxTarget::Unknown { .. } => unreachable!("只有已知实例持有清理守卫"),
        }
    }

    pub(crate) fn exec(
        &self,
        request: &galvault_core::SandboxExecRequest,
    ) -> galvault_core::CoreResult<i32> {
        let mut last_probe = std::time::Instant::now();
        self.provider.exec_until_gone(self.id(), request, &mut || {
            if self.sandbox.confirmed_gone.load(Ordering::Acquire) {
                return true;
            }
            // 手动关闭也可能遗留挂起的外部命令。列表读取失败不算销毁。
            if last_probe.elapsed() >= Duration::from_secs(2) {
                let gone = self
                    .provider
                    .list()
                    .is_ok_and(|ids| !ids.iter().any(|id| same_sandbox_id(id, self.id())));
                last_probe = std::time::Instant::now();
                if gone {
                    self.confirm_gone();
                    return true;
                }
                return self.sandbox.confirmed_gone.load(Ordering::Acquire);
            }
            false
        })
    }

    pub(crate) fn provider(&self) -> &P {
        &self.provider
    }

    pub(crate) fn confirm_gone(&self) {
        let mut deferred = self
            .sandbox
            .deferred_cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.sandbox.confirm_gone(&mut deferred);
    }

    pub(crate) fn stop(&self, allow_list_confirmation: bool) -> Result<(), String> {
        self.sandbox
            .stop(&*self.provider, allow_list_confirmation, None)
    }
}

impl<P> Drop for SandboxCleanupGuard<P>
where
    P: Deref,
    P::Target: SandboxProvider,
{
    fn drop(&mut self) {
        match catch_unwind(AssertUnwindSafe(|| self.stop(true))) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => eprintln!("自动回收失败：{err}"),
            Err(_) => eprintln!("自动回收沙盒 [{}] 时发生 panic", self.id()),
        }
    }
}
