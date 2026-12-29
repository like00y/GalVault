//! 右下角系统托盘菜单、实时会话状态联动与活跃沙盒防误关守护模块（`tray.rs`）。
//!
//! ## 核心职责
//! 1. 构建系统托盘图标（优先复用窗口默认图标，缺失时使用内嵌的 32px PNG）与中文右键菜单；
//! 2. 联动 `TauriSessionEventSink::on_session_updated` 实时刷新只读状态栏、Tooltip 与「一键强制回收沙盒」可用状态；
//! 3. 左键单击托盘图标或点击「显示主界面」立即还原并聚焦 `"main"` 主窗口；
//! 4. 拦截主窗口关闭请求：当存在活跃沙盒会话且非用户点击「彻底退出程序」时，自动隐藏进托盘继续守护存档同步。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use tauri::image::Image;
use tauri::menu::{MenuBuilder, MenuItem, MenuItemBuilder, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager, Wry};

use crate::commands::AppState;
use crate::service::ActiveSessionInfo;

/// 系统托盘组件唯一标识。
pub const TRAY_ICON_ID: &str = "galvault-main-tray";

/// 系统托盘默认悬停提示文案。
pub const TRAY_DEFAULT_TOOLTIP: &str = "GalVault — 独立游戏安全沙盒保险库";

/// 沙盒空闲待命时的托盘菜单只读状态文案。
pub const TRAY_STATUS_IDLE_TEXT: &str = "沙盒状态：空闲待命（宿主机零执行）";

/// 托盘右键菜单项 ID：显示主界面。
pub const TRAY_MENU_ID_SHOW_MAIN: &str = "tray_show_main";

/// 托盘右键菜单项 ID：沙盒实时状态展示栏（只读禁用态）。
pub const TRAY_MENU_ID_STATUS: &str = "tray_sandbox_status";

/// 托盘右键菜单项 ID：一键强制回收沙盒。
pub const TRAY_MENU_ID_FORCE_STOP: &str = "tray_force_stop_sandbox";

/// 托盘右键菜单项 ID：彻底退出程序。
pub const TRAY_MENU_ID_QUIT_APP: &str = "tray_quit_app";

/// 判断主窗口触发 `CloseRequested` 时是否应拦截关闭并自动隐藏至系统托盘。
///
/// 规则：仅当未主动请求彻底退出（`!exit_requested`）且当前存在活跃沙盒会话（`has_active_session`）时返回 `true`。
pub fn should_hide_to_tray_on_close(exit_requested: bool, has_active_session: bool) -> bool {
    !exit_requested && has_active_session
}

/// 格式化托盘右键菜单只读状态栏文案。
///
/// - 空闲时返回 `"沙盒状态：空闲待命（宿主机零执行）"`；
/// - 运行中返回 `"沙盒运行中：<游戏标题或ID> (<阶段>)"`。
pub fn format_tray_status_text(
    session: Option<&ActiveSessionInfo>,
    game_title: Option<&str>,
) -> String {
    if let Some(title) = session.and_then(|info| info.task_title.as_ref()) {
        return title.clone();
    }
    match session {
        None => TRAY_STATUS_IDLE_TEXT.to_string(),
        Some(info) if info.phase == "stopUnconfirmed" => {
            let display_name = resolve_display_title_or_id(game_title, &info.game_id);
            format!("沙盒待回收：{display_name}")
        }
        Some(info) => {
            let display_name = resolve_display_title_or_id(game_title, &info.game_id);
            format!("沙盒运行中：{display_name} ({})", info.phase)
        }
    }
}

/// 格式化系统托盘悬停 Tooltip 文案。
pub fn format_tray_tooltip(
    session: Option<&ActiveSessionInfo>,
    game_title: Option<&str>,
) -> String {
    match session {
        None => TRAY_DEFAULT_TOOLTIP.to_string(),
        Some(info) => format!(
            "{TRAY_DEFAULT_TOOLTIP}\n{}",
            format_tray_status_text(Some(info), game_title)
        ),
    }
}

fn resolve_display_title_or_id<'a>(game_title: Option<&'a str>, game_id: &'a str) -> &'a str {
    game_title
        .map(str::trim)
        .filter(|title| !title.is_empty())
        .unwrap_or(game_id)
}

pub(crate) fn tray_force_stop_enabled(session: Option<&ActiveSessionInfo>) -> bool {
    session.is_some_and(|info| {
        info.task_kind != Some(crate::SandboxTaskKind::PatchGame) || info.phase == "stopUnconfirmed"
    })
}

/// 恢复最小化、显示并聚焦 `"main"` 主窗口。
pub fn restore_and_focus_main_window(app_handle: &AppHandle<Wry>) {
    if let Some(window) = app_handle.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// 托管在 Tauri 全局状态中的系统托盘运行期控制器。
pub struct TrayController {
    tray_icon: TrayIcon<Wry>,
    status_item: MenuItem<Wry>,
    force_stop_item: MenuItem<Wry>,
    exit_requested: Arc<AtomicBool>,
}

impl TrayController {
    /// 查询用户是否已点击「彻底退出程序」。
    pub fn is_exit_requested(&self) -> bool {
        self.exit_requested.load(Ordering::SeqCst)
    }

    /// 显式置位全局彻底退出标志。
    pub fn mark_exit_requested(&self) {
        self.exit_requested.store(true, Ordering::SeqCst);
    }

    /// 根据最新沙盒会话状态动态刷新托盘菜单状态栏文本、Tooltip 与强制回收按钮可用状态。
    pub fn update_for_session(
        &self,
        session: Option<&ActiveSessionInfo>,
        game_title: Option<&str>,
    ) {
        let status_text = format_tray_status_text(session, game_title);
        let tooltip_text = format_tray_tooltip(session, game_title);
        let _ = self.status_item.set_text(&status_text);
        let _ = self
            .force_stop_item
            .set_enabled(tray_force_stop_enabled(session));
        let _ = self.tray_icon.set_tooltip(Some(&tooltip_text));
    }
}

/// 在 Tauri `setup` 阶段初始化右下角系统托盘与右键菜单，并返回 [`TrayController`]。
pub fn setup_system_tray(app: &App<Wry>) -> tauri::Result<TrayController> {
    let show_main_item = MenuItemBuilder::with_id(TRAY_MENU_ID_SHOW_MAIN, "显示主界面")
        .enabled(true)
        .build(app)?;
    let status_item = MenuItemBuilder::with_id(TRAY_MENU_ID_STATUS, TRAY_STATUS_IDLE_TEXT)
        .enabled(false)
        .build(app)?;
    let force_stop_item = MenuItemBuilder::with_id(TRAY_MENU_ID_FORCE_STOP, "一键强制回收沙盒")
        .enabled(false)
        .build(app)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItemBuilder::with_id(TRAY_MENU_ID_QUIT_APP, "彻底退出程序")
        .enabled(true)
        .build(app)?;

    let tray_menu = MenuBuilder::new(app)
        .item(&show_main_item)
        .item(&status_item)
        .item(&force_stop_item)
        .item(&separator)
        .item(&quit_item)
        .build()?;

    let tray_image = match app.default_window_icon().cloned() {
        Some(icon) => icon,
        None => Image::from_bytes(include_bytes!("../icons/32x32.png"))?,
    };

    let exit_requested = Arc::new(AtomicBool::new(false));

    let tray_icon = TrayIconBuilder::with_id(TRAY_ICON_ID)
        .icon(tray_image)
        .tooltip(TRAY_DEFAULT_TOOLTIP)
        .menu(&tray_menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app_handle, event| match event.id().as_ref() {
            TRAY_MENU_ID_SHOW_MAIN => {
                restore_and_focus_main_window(app_handle);
            }
            TRAY_MENU_ID_FORCE_STOP => {
                if let Some(state) = app_handle.try_state::<AppState>() {
                    let svc = Arc::clone(&state.service);
                    let _ = thread::Builder::new()
                        .name("galvault-tray-force-stop".to_string())
                        .spawn(move || {
                            if let Err(err) = svc.stop_active_game() {
                                eprintln!("托盘回收沙盒失败：{err}");
                            }
                        });
                }
            }
            TRAY_MENU_ID_QUIT_APP => crate::request_graceful_exit(app_handle),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                restore_and_focus_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(TrayController {
        tray_icon,
        status_item,
        force_stop_item,
        exit_requested,
    })
}
