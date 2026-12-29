//! `galvault-host`：GalVault 宿主机桌面端 Rust 后端核心库。
//!
//! 公开导出 SQLite 持久化层（[`db`]）、客户端配置（[`settings`]）、在线显卡检测（[`gpu`]）、
//! `wsb.exe` 引擎实现（[`wsb_provider`]）及业务编排服务（[`service`]），方便端到端集成测试直接复用。

pub mod commands;
mod copied_file;
mod cover_archive;
pub mod db;
pub mod gpu;
pub mod icon_gen;
pub mod isolated_importer;
pub mod native_dialog;
pub mod pe_icon;
pub mod power_guard;
pub mod runtime_pack;
mod sandbox_lifecycle;
mod screenshot_archive;
pub mod sentinel;
pub mod service;
pub mod settings;
pub mod snapshot_manager;
pub mod tray;
mod vault_access;
mod vault_storage;
pub mod wsb_provider;

use std::sync::Arc;

use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

pub use commands::AppState;
pub use db::{PlaySessionRecord, VaultDb};
pub use gpu::{
    GpuAdapterInfo, HostGpuStatus, classify_adapter_is_discrete, detect_host_gpu_status,
};
pub use isolated_importer::{
    ApplyGamePatchRequest, ApplyGamePatchResult, ContinueIsolatedImportRequest,
    FinalizeIsolatedImportRequest, FinalizeIsolatedImportResult, IsolatedImportManager,
    IsolatedImportStagingResult, MAX_ISOLATED_IMPORT_RELAY_DEPTH, NestedImportCandidate,
    NestedRelayActionKind, StageIsolatedImportRequest, StagingFileCandidate,
};
pub use native_dialog::{
    DialogFilterSpec, FileDialogFilterKind, filter_specs_for_kind, is_dialog_cancelled_hresult,
    parse_file_dialog_filter_kind, sanitize_selected_dialog_path,
};
pub use pe_icon::{ExtractedExeVisuals, compute_dominant_theme_hex, extract_exe_visuals};
pub use power_guard::{
    PBT_APMPOWERSTATUSCHANGE_CODE, PBT_APMQUERYSUSPEND_CODE, PBT_APMSUSPEND_CODE, PowerGuard,
    PowerGuardStatus,
};
pub use runtime_pack::{
    EVENT_RUNTIME_DOWNLOAD_PROGRESS, RuntimeDownloadProgressEvent, RuntimeModuleStatus,
    RuntimePackManager, RuntimeProgressSink, RuntimeVerificationState,
};
pub use sandbox_lifecycle::SandboxTaskKind;
pub use sentinel::{AlertRollbackResult, ShredResult};
pub use service::{
    ActiveSessionInfo, EVENT_SESSION_UPDATED, FolderScanResult, GalVaultService,
    ImportGameFolderRequest, ImportGameFolderResult, NoopSessionEventSink, RemoveGameResult,
    SessionEventSink, SessionOrchestratorTuning, SystemTimeSource, TimeSource,
    UpdateGameProfileRequest, locate_bundled_guest_agent_from_exe,
    sync_bundled_guest_agent_from_install_dir,
};
pub use settings::{AppSettings, ENV_CONFIG_DIR, ENV_VAULT_PATH, SettingsStore};
pub use snapshot_manager::{
    ExternalSaveTargetSlot, ImportExternalSaveRequest, ImportExternalSaveResult,
    SnapshotExportResult,
};
pub use tray::{
    TRAY_DEFAULT_TOOLTIP, TRAY_STATUS_IDLE_TEXT, TrayController, format_tray_status_text,
    format_tray_tooltip, setup_system_tray, should_hide_to_tray_on_close,
};
pub use wsb_provider::WsbProvider;

struct TauriSessionEventSink {
    app_handle: AppHandle,
}

impl SessionEventSink for TauriSessionEventSink {
    fn on_session_updated(&self, session: Option<ActiveSessionInfo>) {
        if let Some(tray_ctrl) = self.app_handle.try_state::<TrayController>() {
            let game_title = session
                .as_ref()
                .filter(|info| info.task_title.is_none())
                .and_then(|info| {
                    self.app_handle
                        .try_state::<AppState>()?
                        .service
                        .active_game_title(&info.game_id)
                });
            tray_ctrl.update_for_session(session.as_ref(), game_title.as_deref());
        }
        let _ = self.app_handle.emit(EVENT_SESSION_UPDATED, &session);
    }
}

pub(crate) fn request_graceful_exit(app: &AppHandle) {
    let state = app.state::<AppState>();
    if !state.service.begin_shutdown() {
        return;
    }
    if let Some(tray) = app.try_state::<TrayController>() {
        tray.mark_exit_requested();
    }

    let handle = app.clone();
    state.service.spawn_shutdown(move || handle.exit(0));
}

/// 启动 Tauri 2 桌面客户端主程序。
pub fn run() {
    let _desktop_lock = match vault_access::open_named_mutex(
        "Global\\GalVault_Desktop_SingleInstance",
        "已有 GalVault 桌面端实例运行",
    ) {
        Ok(lock) => lock,
        Err(err) => {
            eprintln!("无法启动 GalVault 桌面端：{err}");
            return;
        }
    };
    tauri::Builder::default()
        // 每次请求按当前 Vault 校验封面和宿主机独占截图，切库后旧路径立即失效。
        .register_asynchronous_uri_scheme_protocol("asset", |context, request, responder| {
            use tauri::http::{Method, Response, StatusCode};
            // 先异步等待读取名额，避免相册并发加载时占满阻塞线程池。
            static READ_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
            let service = context
                .app_handle()
                .try_state::<AppState>()
                .map(|state| Arc::clone(&state.service));
            let path = (request.method() == Method::GET)
                .then(|| cover_archive::decode_asset_path(request.uri().path()))
                .flatten();
            let respond = move |image: Option<(Vec<u8>, &'static str)>| {
                let response = Response::builder()
                    .header("Cache-Control", "no-store")
                    .header("X-Content-Type-Options", "nosniff");
                let response = if let Some((bytes, mime)) = image {
                    response.header("Content-Type", mime).body(bytes)
                } else {
                    response.status(StatusCode::FORBIDDEN).body(Vec::new())
                };
                responder.respond(response.expect("图片响应使用固定且合法的 HTTP 头"));
            };
            let (Some(service), Some(path)) = (service, path) else {
                return respond(None);
            };
            tauri::async_runtime::spawn(async move {
                let permit = READ_SLOTS.acquire().await.expect("图片读取信号量不会关闭");
                tauri::async_runtime::spawn_blocking(move || {
                    // 代次核对后直接交付，避免旧图在异步任务队列中等待发送。
                    let _permit = permit;
                    respond(service.read_vault_asset(&path).ok());
                });
            });
        })
        .setup(|app| {
            let default_cfg_dir =
                settings::resolve_config_dir(std::env::var(ENV_CONFIG_DIR).ok().as_deref(), || {
                    app.path().app_config_dir().map_err(|e| e.to_string())
                })
                .map_err(std::io::Error::other)?;

            let settings_store = SettingsStore::new(default_cfg_dir);
            let provider = Arc::new(WsbProvider::new());
            let event_sink = Arc::new(TauriSessionEventSink {
                app_handle: app.handle().clone(),
            });

            let service = Arc::new(
                GalVaultService::new(settings_store, provider, event_sink)
                    .map_err(std::io::Error::other)?,
            );
            match PowerGuard::start(Arc::clone(&service)) {
                Ok(power_guard) => {
                    app.manage(power_guard);
                }
                Err(err) => eprintln!("电源与休眠保护监听不可用：{err}"),
            }
            app.manage(AppState { service });

            let tray_controller = setup_system_tray(app)?;
            app.manage(tray_controller);
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main"
                && let WindowEvent::CloseRequested { api, .. } = event
            {
                let app_handle = window.app_handle();
                let exit_requested = app_handle
                    .try_state::<TrayController>()
                    .map(|t| t.is_exit_requested())
                    .unwrap_or(false);
                let has_active_session = app_handle
                    .try_state::<AppState>()
                    .map(|s| {
                        s.service.game_sandbox_busy(None)
                            || s.service
                                .get_active_session()
                                .is_ok_and(|session| session.is_some())
                    })
                    .unwrap_or(false);

                api.prevent_close();
                if should_hide_to_tray_on_close(exit_requested, has_active_session) {
                    let _ = window.hide();
                } else {
                    request_graceful_exit(app_handle);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_app_settings,
            commands::update_app_settings,
            commands::get_host_gpu_status,
            commands::list_games,
            commands::scan_folder_candidates,
            commands::import_game_folder,
            commands::update_game_profile,
            commands::remove_game,
            commands::get_active_session,
            commands::launch_game,
            commands::preflight_launch_game,
            commands::list_game_screenshots,
            commands::delete_game_screenshot,
            commands::get_vault_storage_stats,
            commands::cleanup_orphan_staging,
            commands::open_safe_host_directory,
            commands::get_last_run_diagnostics,
            commands::stop_active_game,
            commands::list_snapshots,
            commands::list_security_alerts,
            commands::create_manual_snapshot,
            commands::restore_snapshot,
            commands::export_game_snapshot,
            commands::import_external_save,
            commands::delete_snapshot,
            commands::refresh_game_visuals,
            commands::list_runtime_pack_status,
            commands::verify_runtime_module,
            commands::download_runtime_module,
            commands::import_local_runtime_package,
            commands::uninstall_runtime_module,
            commands::scan_game_sentinel,
            commands::quarantine_shred_suspicious_files,
            commands::rollback_alert_to_clean_snapshot,
            commands::get_power_guard_status,
            commands::stage_isolated_import,
            commands::continue_isolated_import,
            commands::finalize_isolated_import,
            commands::cancel_isolated_import,
            commands::apply_game_patch,
            commands::pick_folder_dialog,
            commands::pick_file_dialog,
            commands::pick_save_file_dialog,
        ])
        .build(tauri::generate_context!())
        .expect("启动 GalVault 桌面客户端失败")
        .run(|app, event| {
            if let RunEvent::ExitRequested { api, .. } = event
                && !app.state::<AppState>().service.shutdown_ready()
            {
                api.prevent_exit();
                request_graceful_exit(app);
            }
        });
}
