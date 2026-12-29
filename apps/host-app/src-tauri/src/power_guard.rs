//! 宿主机 Windows `WM_POWERBROADCAST` 电源休眠与关机紧急刷盘守护模块（`power_guard.rs`）。
//!
//! ## 架构与防阻塞防丢档机制
//! - Windows 下 `HWND_MESSAGE`（Message-Only Window）默认不接收系统级顶层广播（如 `WM_POWERBROADCAST` / `WM_QUERYENDSESSION`）；
//! - 本模块在独立后台线程创建 `0x0` 尺寸、无可见样式（不含 `WS_VISIBLE`，绝不调用 `ShowWindow`）的隐藏顶层 `WS_POPUP` 窗口；
//! - 电源广播与关机询问在 `WndProc` 中非阻塞投递到 `galvault-power-worker`，并立即返回 `TRUE(1)`：
//!   - `WM_QUERYENDSESSION` / `PBT_APMQUERYSUSPEND`：后台写入轻量刷盘信号即返回；
//!   - `PBT_APMPOWERSTATUSCHANGE`：仅在交流电切至电池且满足冷却窗口时，后台写入刷盘信号即返回；
//!   - `PBT_APMSUSPEND`：后台写入刷盘信号，并在不超过 1.5 秒内等待确认和按需触发兜底。
//! - `WM_ENDSESSION(TRUE)` 启动或加入优雅退出结算，在系统宽限内等待，随后返回 `0`；取消关机直接返回 `0`。

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows::Win32::Foundation::{BOOL, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, HCURSOR, HICON, HMENU, MSG, PostMessageW, PostQuitMessage, RegisterClassExW,
    SetWindowLongPtrW, TranslateMessage, UnregisterClassW, WM_CLOSE, WM_DESTROY, WM_ENDSESSION,
    WM_POWERBROADCAST, WM_QUERYENDSESSION, WNDCLASSEXW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_POPUP,
};
use windows::core::PCWSTR;

use crate::service::GalVaultService;
pub use crate::service::dto::{AC_LINE_STATUS_AC, AC_LINE_STATUS_BATTERY, PowerGuardStatus};

/// `WM_POWERBROADCAST` 子事件：系统询问是否允许挂起（旧版兼容广播 `0x0000`）。
pub const PBT_APMQUERYSUSPEND_CODE: usize = 0x0000;

/// `WM_POWERBROADCAST` 子事件：系统即将进入睡眠/休眠挂起态（`0x0004`）。
pub const PBT_APMSUSPEND_CODE: usize = 0x0004;

/// `WM_POWERBROADCAST` 子事件：交流电/电池/供电链路状态切换（`0x000A`，覆盖笔记本与 OCuLink 电源波动）。
pub const PBT_APMPOWERSTATUSCHANGE_CODE: usize = 0x000A;

static WINDOW_CLASS_SEQ: AtomicU64 = AtomicU64::new(1);
const END_SESSION_GRACE: Duration = Duration::from_millis(3500);

#[derive(Debug, Clone, Copy)]
enum PowerGuardEvent {
    Suspend,
    QuerySuspend,
    PowerStatusChange(Option<u8>),
    QueryEndSession,
}

#[derive(Default)]
struct PendingPowerEvents {
    suspend: AtomicBool,
    query_suspend: AtomicBool,
    query_end_session: AtomicBool,
}

impl PendingPowerEvents {
    fn post(&self, tx: &mpsc::SyncSender<PowerGuardEvent>, event: PowerGuardEvent) {
        // 先标记再尝试唤醒。即使发送时队列已满，消费任一在途事件也能看到标志。
        let (flag, label) = match event {
            PowerGuardEvent::Suspend => (Some(&self.suspend), "休眠"),
            PowerGuardEvent::QuerySuspend => (Some(&self.query_suspend), "休眠预告"),
            PowerGuardEvent::QueryEndSession => (Some(&self.query_end_session), "关机预告"),
            PowerGuardEvent::PowerStatusChange(_) => (None, "供电变化"),
        };
        if let Some(flag) = flag {
            flag.store(true, Ordering::Release);
        }
        match tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) if flag.is_some() => {
                eprintln!("电源事件通道已满，已保留{label}标志，等待后台优先处理");
            }
            Err(mpsc::TrySendError::Full(_)) => eprintln!("电源事件通道已满，跳过本次供电变化"),
            Err(mpsc::TrySendError::Disconnected(_)) => {
                eprintln!("电源事件工作线程已断开，无法处理{label}")
            }
        }
    }

    fn take(&self, wake: PowerGuardEvent) -> impl Iterator<Item = PowerGuardEvent> {
        // 同类预告合并一次，队列中剩余的唤醒消息不会重复触发刷盘。
        [
            self.suspend
                .swap(false, Ordering::AcqRel)
                .then_some(PowerGuardEvent::Suspend),
            self.query_end_session
                .swap(false, Ordering::AcqRel)
                .then_some(PowerGuardEvent::QueryEndSession),
            self.query_suspend
                .swap(false, Ordering::AcqRel)
                .then_some(PowerGuardEvent::QuerySuspend),
            matches!(wake, PowerGuardEvent::PowerStatusChange(_)).then_some(wake),
        ]
        .into_iter()
        .flatten()
    }
}

#[test]
fn full_power_channel_preserves_each_critical_event_and_consumes_it_once() {
    use PowerGuardEvent::*;
    let pending = PendingPowerEvents::default();
    let (tx, rx) = mpsc::sync_channel(1);
    pending.post(&tx, PowerStatusChange(Some(1)));
    for event in [QuerySuspend, QueryEndSession, Suspend, Suspend] {
        pending.post(&tx, event);
    }
    let events: Vec<_> = pending.take(rx.try_recv().unwrap()).collect();
    assert!(matches!(
        events.as_slice(),
        [
            Suspend,
            QueryEndSession,
            QuerySuspend,
            PowerStatusChange(Some(1))
        ]
    ));
    assert!(pending.take(Suspend).next().is_none());
    pending.post(&tx, Suspend);
    assert!(matches!(
        pending.take(rx.try_recv().unwrap()).next(),
        Some(Suspend)
    ));
}

struct PowerWndContext {
    event_tx: mpsc::SyncSender<PowerGuardEvent>,
    pending: Arc<PendingPowerEvents>,
    service: Arc<GalVaultService>,
    end_session_received: AtomicBool,
}

/// 查询当前 Windows 宿主机交流电供电状态：`Some(1)` 为 AC 在线、`Some(0)` 为电池离线、`None` 为未知或查询失败。
#[allow(unsafe_code)]
pub fn query_system_ac_line_status() -> Option<u8> {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` 为有效局部栈变量，Windows API 仅写入固定字段。
    let ok = unsafe { GetSystemPowerStatus(&mut status) };
    if ok.is_ok()
        && matches!(
            status.ACLineStatus,
            AC_LINE_STATUS_BATTERY | AC_LINE_STATUS_AC
        )
    {
        Some(status.ACLineStatus)
    } else {
        None
    }
}

/// 宿主机电源与关机广播后台监听守护句柄（线程安全 `Send + Sync`，支持优雅停止与自动 `Drop` 回收）。
pub struct PowerGuard {
    hwnd_raw: isize,
    window_thread_id: thread::ThreadId,
    service: Arc<GalVaultService>,
    stopped: AtomicBool,
    worker_cancel: Arc<AtomicBool>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl PowerGuard {
    /// 启动独立后台线程创建隐藏顶层 `WS_POPUP` 广播监听窗口与异步刷盘工作线程，并进入 Win32 消息循环。
    ///
    /// 本方法会阻塞等待窗口在后台线程真实创建就绪后再返回，确保返回后立即可接收 `WM_POWERBROADCAST` 消息。
    pub fn start(service: Arc<GalVaultService>) -> Result<Self, String> {
        Self::start_with(service, Self::start_threads)
    }

    pub(crate) fn start_with(
        service: Arc<GalVaultService>,
        initialize: impl FnOnce(Arc<GalVaultService>) -> Result<Self, String>,
    ) -> Result<Self, String> {
        initialize(Arc::clone(&service))
            .inspect_err(|reason| service.record_power_guard_error(reason))
    }

    fn start_threads(service: Arc<GalVaultService>) -> Result<Self, String> {
        service.seed_power_ac_line_status(query_system_ac_line_status());

        let (event_tx, event_rx) = mpsc::sync_channel::<PowerGuardEvent>(16);
        let pending = Arc::new(PendingPowerEvents::default());
        let worker_pending = Arc::clone(&pending);
        let worker_cancel = Arc::new(AtomicBool::new(false));
        let worker_service = Arc::clone(&service);
        let worker_cancel_clone = Arc::clone(&worker_cancel);

        let worker_handle = thread::Builder::new()
            .name("galvault-power-worker".to_string())
            .spawn(move || {
                run_power_worker_loop(
                    worker_service,
                    event_rx,
                    worker_cancel_clone,
                    worker_pending,
                );
            })
            .map_err(|e| format!("派生电源异步刷盘工作线程失败：{e}"))?;

        let (ready_tx, ready_rx) =
            mpsc::sync_channel::<Result<(isize, thread::ThreadId), String>>(1);
        let svc_for_thread = Arc::clone(&service);

        let handle = match thread::Builder::new()
            .name("galvault-power-guard".to_string())
            .spawn(move || {
                run_hidden_power_window_loop(svc_for_thread, event_tx, ready_tx, pending);
            }) {
            Ok(h) => h,
            Err(e) => {
                worker_cancel.store(true, Ordering::SeqCst);
                let _ = worker_handle.join();
                return Err(format!("派生电源保护监听线程失败：{e}"));
            }
        };

        match ready_rx.recv() {
            Ok(Ok((hwnd_raw, window_thread_id))) => Ok(Self {
                hwnd_raw,
                window_thread_id,
                service,
                stopped: AtomicBool::new(false),
                worker_cancel,
                join_handle: Mutex::new(Some(handle)),
                worker_handle: Mutex::new(Some(worker_handle)),
            }),
            Ok(Err(err)) => {
                worker_cancel.store(true, Ordering::SeqCst);
                let _ = handle.join();
                let _ = worker_handle.join();
                Err(err)
            }
            Err(recv_err) => {
                worker_cancel.store(true, Ordering::SeqCst);
                let _ = handle.join();
                let _ = worker_handle.join();
                Err(format!(
                    "等待电源保护隐藏窗口初始化信号异常中断：{recv_err}"
                ))
            }
        }
    }

    /// 返回底层隐藏顶层广播窗口的原生句柄值（可供集成测试构造 `HWND` 发送 `SendMessageW` 验证）。
    pub fn hwnd_raw(&self) -> isize {
        self.hwnd_raw
    }

    /// 当前守护线程是否仍在监听广播。
    pub fn is_listening(&self) -> bool {
        !self.stopped.load(Ordering::SeqCst)
    }

    /// 优雅通知后台消息循环关闭隐藏窗口、取消未完成轮询并等待窗口与工作线程退出（幂等安全）。
    #[allow(unsafe_code)]
    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }

        self.worker_cancel.store(true, Ordering::SeqCst);
        self.service.set_power_guard_listening(false);

        let hwnd = HWND(self.hwnd_raw as *mut c_void);
        // SAFETY: `hwnd` 由本实例后台线程创建，在线程收到 `WM_CLOSE` 前始终有效；`PostMessageW` 支持跨线程安全投递。
        unsafe {
            let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
        }

        if thread::current().id() != self.window_thread_id {
            let maybe_handle = self
                .join_handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(h) = maybe_handle {
                let _ = h.join();
            }

            let maybe_worker = self
                .worker_handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(w) = maybe_worker {
                let _ = w.join();
            }
        }
    }
}

impl Drop for PowerGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_power_worker_loop(
    service: Arc<GalVaultService>,
    event_rx: mpsc::Receiver<PowerGuardEvent>,
    cancel: Arc<AtomicBool>,
    pending: Arc<PendingPowerEvents>,
) {
    for event in event_rx.into_iter().flat_map(|wake| pending.take(wake)) {
        if cancel.load(Ordering::SeqCst) {
            break;
        }
        let cancel = Some(cancel.as_ref());
        let result = match event {
            PowerGuardEvent::Suspend => service.handle_system_power_suspend_cancellable(cancel),
            PowerGuardEvent::QueryEndSession | PowerGuardEvent::QuerySuspend => {
                service.handle_query_end_session_cancellable(cancel)
            }
            PowerGuardEvent::PowerStatusChange(ac_status) => {
                service.handle_power_status_change_cancellable(ac_status, cancel)
            }
        };
        if let Err(err) = result {
            service.record_power_flush_error(&err);
        }
    }
}

#[allow(unsafe_code)]
fn run_hidden_power_window_loop(
    service: Arc<GalVaultService>,
    event_tx: mpsc::SyncSender<PowerGuardEvent>,
    ready_tx: mpsc::SyncSender<Result<(isize, thread::ThreadId), String>>,
    pending: Arc<PendingPowerEvents>,
) {
    let seq = WINDOW_CLASS_SEQ.fetch_add(1, Ordering::SeqCst);
    let class_name_wide = encode_wide_null(&format!("GalVaultPowerGuardClass_{seq}"));
    let window_title_wide = encode_wide_null("GalVaultPowerGuardHiddenTopWindow");

    // SAFETY: 获取当前进程模块句柄以注册局部窗口类，不涉及外部不可信指针。
    let hmodule = match unsafe { GetModuleHandleW(None) } {
        Ok(m) => m,
        Err(e) => {
            let _ = ready_tx.send(Err(format!("获取当前模块句柄 GetModuleHandleW 失败：{e}")));
            return;
        }
    };
    let hinstance = HINSTANCE(hmodule.0);

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(power_guard_wndproc),
        hInstance: hinstance,
        hIcon: HICON::default(),
        hCursor: HCURSOR::default(),
        lpszClassName: PCWSTR(class_name_wide.as_ptr()),
        ..Default::default()
    };

    // SAFETY: `wc` 结构体生命周期覆盖注册过程且类名以 NUL 结尾。
    let atom = unsafe { RegisterClassExW(&wc) };
    if atom == 0 {
        let _ = ready_tx.send(Err(
            "注册电源守护隐藏窗口类 RegisterClassExW 失败".to_string()
        ));
        return;
    }

    let ctx_box = Box::new(PowerWndContext {
        event_tx,
        pending,
        service: Arc::clone(&service),
        end_session_received: AtomicBool::new(false),
    });
    let ctx_ptr = Box::into_raw(ctx_box);

    // 注意：严禁传入 HWND_MESSAGE，必须创建无父窗口的顶层隐藏 WS_POPUP 窗口（0x0 尺寸且不调用 ShowWindow），
    // 才能接收 Windows 内核广播给所有顶层窗口的 WM_POWERBROADCAST 与 WM_QUERYENDSESSION。
    // SAFETY: 窗口类已注册，无可见样式且尺寸为 0x0，不在桌面呈现任何视觉元素。
    let create_res = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            PCWSTR(class_name_wide.as_ptr()),
            PCWSTR(window_title_wide.as_ptr()),
            WS_POPUP,
            0,
            0,
            0,
            0,
            HWND::default(),
            HMENU::default(),
            hinstance,
            None,
        )
    };

    let hwnd = match create_res {
        Ok(h) if !h.0.is_null() => h,
        Ok(_) => {
            // SAFETY: 窗口未成功建立，立即回收刚分配的上下文指针并注销窗口类。
            unsafe {
                drop(Box::from_raw(ctx_ptr));
                let _ = UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance);
            }
            let _ = ready_tx.send(Err("创建隐藏电源监听窗口返回空句柄".to_string()));
            return;
        }
        Err(e) => {
            // SAFETY: 窗口创建失败，回收上下文指针并注销窗口类。
            unsafe {
                drop(Box::from_raw(ctx_ptr));
                let _ = UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance);
            }
            let _ = ready_tx.send(Err(format!(
                "创建隐藏电源监听窗口 CreateWindowExW 失败：{e}"
            )));
            return;
        }
    };

    // SAFETY: 在把 `hwnd` 暴露给外部线程之前绑定 `GWLP_USERDATA`，此后 `wndproc` 可安全读取 `ctx_ptr`。
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr as isize);
    }

    service.set_power_guard_listening(true);
    if ready_tx
        .send(Ok((hwnd.0 as isize, thread::current().id())))
        .is_err()
    {
        service.set_power_guard_listening(false);
        // SAFETY: 调用方已放弃接收句柄，本线程直接销毁窗口、回收上下文并注销窗口类。
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = DestroyWindow(hwnd);
            drop(Box::from_raw(ctx_ptr));
            let _ = UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance);
        }
        return;
    }

    let mut msg = MSG::default();
    // SAFETY: 标准单线程 Win32 消息泵，`hwnd` 归当前线程所有，收到 `WM_QUIT`（返回 0）或错误（-1）时退出。
    loop {
        let ret: BOOL = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
        if ret.0 <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    service.set_power_guard_listening(false);

    // SAFETY: 消息循环已退出，窗口已在 WM_CLOSE 中销毁，此处唯一释放 `ctx_ptr`（同时关闭 `event_tx` 通知工作线程退出）。
    unsafe {
        let _ = UnregisterClassW(PCWSTR(class_name_wide.as_ptr()), hinstance);
        drop(Box::from_raw(ctx_ptr));
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn power_guard_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = std::panic::catch_unwind(|| match msg {
        WM_POWERBROADCAST => {
            let event = match wparam.0 {
                PBT_APMSUSPEND_CODE => Some(PowerGuardEvent::Suspend),
                PBT_APMQUERYSUSPEND_CODE => Some(PowerGuardEvent::QuerySuspend),
                PBT_APMPOWERSTATUSCHANGE_CODE => Some(PowerGuardEvent::PowerStatusChange(
                    query_system_ac_line_status(),
                )),
                _ => None,
            };
            if let Some(ev) = event {
                // SAFETY: `GWLP_USERDATA` 在消息循环启动前设置为合法 `PowerWndContext` 指针，并在消息循环退出后才释放。
                let raw_ptr =
                    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const PowerWndContext;
                if !raw_ptr.is_null() {
                    let ctx = unsafe { &*raw_ptr };
                    ctx.pending.post(&ctx.event_tx, ev);
                }
            }
            Some(LRESULT(1))
        }
        WM_QUERYENDSESSION => {
            // 非阻塞投递轻量通知并立刻返回 TRUE(1)，严禁在 WndProc 内同步阻塞系统关机流程
            let raw_ptr =
                unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const PowerWndContext;
            if !raw_ptr.is_null() {
                let ctx = unsafe { &*raw_ptr };
                ctx.pending
                    .post(&ctx.event_tx, PowerGuardEvent::QueryEndSession);
            }
            Some(LRESULT(1))
        }
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                let raw_ptr =
                    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const PowerWndContext;
                if !raw_ptr.is_null() {
                    let ctx = unsafe { &*raw_ptr };
                    if !ctx.end_session_received.swap(true, Ordering::SeqCst) {
                        // Windows 负责结束进程。此处等待协调器状态，避免依赖 Tauri 消息循环退出。
                        if ctx.service.begin_shutdown() {
                            ctx.service.spawn_shutdown(|| {});
                        }
                        ctx.service.wait_shutdown_ready(END_SESSION_GRACE);
                    }
                }
            }
            Some(LRESULT(0))
        }
        WM_CLOSE => {
            // SAFETY: 关闭前先清空 `GWLP_USERDATA` 防止销毁期间重入访问，再销毁当前窗口触发 `WM_DESTROY`。
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(hwnd);
            }
            Some(LRESULT(0))
        }
        WM_DESTROY => {
            // SAFETY: 通知当前窗口线程退出 `GetMessageW` 阻塞循环。
            unsafe {
                PostQuitMessage(0);
            }
            Some(LRESULT(0))
        }
        _ => None,
    });

    match handled {
        Ok(Some(result)) => result,
        // SAFETY: 未拦截的常规窗口消息交由系统默认窗口过程处理。
        Ok(None) | Err(_) => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn encode_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}
