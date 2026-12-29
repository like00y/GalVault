//! 与前端严格对齐的 Tauri IPC 命令契约（`commands.rs`，全部 `camelCase` JSON 交互）。

use std::sync::Arc;

use galvault_core::{
    GameProfile, RunDiagnosticsSummary, RuntimeModuleId, SecurityAlert, SnapshotMeta,
};
use tauri::ipc::Request;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::gpu::HostGpuStatus;
use crate::isolated_importer::{
    ApplyGamePatchRequest, ApplyGamePatchResult, ContinueIsolatedImportRequest,
    FinalizeIsolatedImportRequest, FinalizeIsolatedImportResult, IsolatedImportStagingResult,
    StageIsolatedImportRequest,
};
use crate::native_dialog::{pick_file_blocking, pick_folder_blocking};
use crate::power_guard::PowerGuardStatus;
use crate::runtime_pack::{
    EVENT_RUNTIME_DOWNLOAD_PROGRESS, RuntimeDownloadProgressEvent, RuntimeModuleStatus,
    RuntimeProgressSink,
};
use crate::sentinel::{AlertRollbackResult, ShredResult};
use crate::service::{
    ActiveSessionInfo, FolderScanResult, GalVaultService, GameScreenshot, ImportGameFolderRequest,
    ImportGameFolderResult, LaunchPreflightReport, OrphanStagingCleanup, RemoveGameResult,
    SafeHostDirectoryTarget, UpdateGameProfileRequest, VaultStorageStats,
};
use crate::settings::AppSettings;
use crate::snapshot_manager::{
    ImportExternalSaveRequest, ImportExternalSaveResult, SnapshotExportResult,
};

/// Tauri 全局托管应用状态。
pub struct AppState {
    pub service: Arc<GalVaultService>,
}

/// 在 Tokio 阻塞线程池执行同步业务调用，确保不阻塞 Tauri 主窗口消息循环。
async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("后台任务调度异常：{e}"))?
}

/// 1. 读取全局客户端配置。
#[tauri::command]
pub async fn get_app_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.get_app_settings()).await
}

/// 2. 更新并持久化全局客户端配置。
#[tauri::command]
pub async fn update_app_settings(
    settings: AppSettings,
    state: State<'_, AppState>,
) -> Result<AppSettings, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.update_app_settings(settings)).await
}

/// 3. 查询宿主机当前在线 GPU 列表与双显卡自适应建议。
#[tauri::command]
pub async fn get_host_gpu_status(state: State<'_, AppState>) -> Result<HostGpuStatus, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.get_host_gpu_status()).await
}

/// 4. 列出入库游戏（按 `last_played_at DESC NULLS LAST, created_at DESC` 排序）。
#[tauri::command]
pub async fn list_games(state: State<'_, AppState>) -> Result<Vec<GameProfile>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.list_games()).await
}

/// 5. 零执行扫描候选游戏文件夹内的 `.exe` 列表与老版 RPG Maker RTP 依赖。
#[tauri::command]
pub async fn scan_folder_candidates(
    folder_path: String,
    state: State<'_, AppState>,
) -> Result<FolderScanResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.scan_folder_candidates(&folder_path)).await
}

/// 6. 双模式导入已解压游戏文件夹（移入保险库托管 / 原地外部引用）。
#[tauri::command]
pub async fn import_game_folder(
    req: ImportGameFolderRequest,
    state: State<'_, AppState>,
) -> Result<ImportGameFolderResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.import_game_folder_with_cleanup(req)).await
}

/// 7. 更新游戏档案元数据或单游戏隔离策略。
#[tauri::command]
pub async fn update_game_profile(
    req: UpdateGameProfileRequest,
    state: State<'_, AppState>,
) -> Result<GameProfile, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.update_game_profile(req)).await
}

/// 8. 从游戏库移除指定游戏（可选连带清理存档仓与托管游戏目录）。
#[tauri::command]
pub async fn remove_game(
    game_id: String,
    delete_files: bool,
    state: State<'_, AppState>,
) -> Result<Option<RemoveGameResult>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.remove_game(&game_id, delete_files)).await
}

/// 9. 获取当前正在运行的沙盒会话状态。
#[tauri::command]
pub async fn get_active_session(
    state: State<'_, AppState>,
) -> Result<Option<ActiveSessionInfo>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.get_active_session()).await
}

/// 10. 启动指定游戏的隔离沙盒会话。
#[tauri::command]
pub async fn launch_game(
    game_id: String,
    override_exe_relative_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<ActiveSessionInfo, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.launch_game(&game_id, override_exe_relative_path)).await
}

/// 读取最近一次收到且通过会话校验的游戏运行诊断。
#[tauri::command]
pub async fn get_last_run_diagnostics(
    game_id: String,
    state: State<'_, AppState>,
) -> Result<Option<RunDiagnosticsSummary>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.get_last_run_diagnostics(&game_id)).await
}

#[tauri::command]
pub async fn preflight_launch_game(
    state: State<'_, AppState>,
    game_id: String,
    override_exe_relative_path: Option<String>,
) -> Result<LaunchPreflightReport, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.preflight_launch_game(&game_id, override_exe_relative_path)).await
}

#[tauri::command]
pub async fn list_game_screenshots(
    state: State<'_, AppState>,
    game_id: String,
) -> Result<Vec<GameScreenshot>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.list_game_screenshots(&game_id)).await
}

#[tauri::command]
pub async fn delete_game_screenshot(
    state: State<'_, AppState>,
    game_id: String,
    file_name: String,
) -> Result<(), String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.delete_game_screenshot(&game_id, &file_name)).await
}

#[tauri::command]
pub async fn get_vault_storage_stats(
    state: State<'_, AppState>,
) -> Result<VaultStorageStats, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.get_vault_storage_stats()).await
}

#[tauri::command]
pub async fn cleanup_orphan_staging(
    state: State<'_, AppState>,
) -> Result<OrphanStagingCleanup, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.cleanup_orphan_staging()).await
}

#[tauri::command]
pub async fn open_safe_host_directory(
    state: State<'_, AppState>,
    target: SafeHostDirectoryTarget,
) -> Result<(), String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.open_safe_host_directory(target)).await
}

/// 11. 普通调用仍无参数。仅显式确认时通过 Tauri 请求头传递 ID，解析失败不得回退为普通停止。
#[tauri::command]
pub async fn stop_active_game(
    state: State<'_, AppState>,
    request: Request<'_>,
) -> Result<(), String> {
    let confirmed_ids = request
        .headers()
        .get("x-galvault-confirmed-ids")
        .map(|value| serde_json::from_slice::<Vec<String>>(value.as_bytes()))
        .transpose()
        .map_err(|e| format!("无法读取已确认的沙盒 ID 列表：{e}"))?;
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.stop_game(confirmed_ids.as_deref())).await
}

/// 12. 列出指定游戏的存档快照时间轴。
#[tauri::command]
pub async fn list_snapshots(
    game_id: String,
    state: State<'_, AppState>,
) -> Result<Vec<SnapshotMeta>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.list_snapshots(&game_id)).await
}

/// 13. 列出安全审计中心告警记录。
#[tauri::command]
pub async fn list_security_alerts(
    only_unresolved: Option<bool>,
    state: State<'_, AppState>,
) -> Result<Vec<SecurityAlert>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.list_security_alerts(only_unresolved)).await
}

/// 14. 手动创建一份永久保留的存档 + 注册表 ZIP 快照。
#[tauri::command]
pub async fn create_manual_snapshot(
    game_id: String,
    note: Option<String>,
    state: State<'_, AppState>,
) -> Result<SnapshotMeta, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.create_manual_snapshot(&game_id, note)).await
}

/// 15. 一键安全回滚至指定的历史存档快照。
#[tauri::command]
pub async fn restore_snapshot(
    game_id: String,
    snapshot_id: String,
    state: State<'_, AppState>,
) -> Result<SnapshotMeta, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.restore_snapshot(&game_id, &snapshot_id)).await
}

#[tauri::command]
pub async fn export_game_snapshot(
    game_id: String,
    snapshot_id: Option<String>,
    dest_zip_path: String,
    state: State<'_, AppState>,
) -> Result<SnapshotExportResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.export_game_snapshot(&game_id, snapshot_id, dest_zip_path)).await
}

#[tauri::command]
pub async fn import_external_save(
    req: ImportExternalSaveRequest,
    state: State<'_, AppState>,
) -> Result<ImportExternalSaveResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.import_external_save(req)).await
}

/// 16. 删除指定游戏的单份存档快照。
#[tauri::command]
pub async fn delete_snapshot(
    game_id: String,
    snapshot_id: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.delete_snapshot(&game_id, &snapshot_id)).await
}

/// 17. 重新从游戏主 `.exe` 静态提取高清原生图标、计算主色调并刷新 RTP 识别状态。
#[tauri::command]
pub async fn refresh_game_visuals(
    game_id: String,
    state: State<'_, AppState>,
) -> Result<GameProfile, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.refresh_game_visuals(&game_id)).await
}

/// 18. 获取 `RuntimePack` 全部 11 项白名单组件的实时安装与校验状态。
#[tauri::command]
pub async fn list_runtime_pack_status(
    state: State<'_, AppState>,
) -> Result<Vec<RuntimeModuleStatus>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.list_runtime_pack_status()).await
}

/// 19. 对指定运行库组件重新执行 `.galvault_receipt.json` 文件指纹与标志文件完整性核验。
#[tauri::command]
pub async fn verify_runtime_module(
    module_id: RuntimeModuleId,
    state: State<'_, AppState>,
) -> Result<RuntimeModuleStatus, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.verify_runtime_module(module_id)).await
}

struct TauriRuntimeProgressSink {
    app_handle: AppHandle,
}

impl RuntimeProgressSink for TauriRuntimeProgressSink {
    fn on_progress(&self, event: RuntimeDownloadProgressEvent) {
        let _ = self
            .app_handle
            .emit(EVENT_RUNTIME_DOWNLOAD_PROGRESS, &event);
    }
}

/// 20. 从官方来源允许清单中的直链下载、校验并安全装配指定运行库组件。
#[tauri::command]
pub async fn download_runtime_module(
    app_handle: AppHandle,
    module_id: RuntimeModuleId,
    state: State<'_, AppState>,
) -> Result<RuntimeModuleStatus, String> {
    let svc = Arc::clone(&state.service);
    let sink = TauriRuntimeProgressSink { app_handle };
    run_blocking(move || svc.download_runtime_module_with_progress(module_id, Some(&sink))).await
}

/// 21. 导入本地已获取的官方运行库压缩包或老版 RTP 安装程序（`.exe`/`.msi` 自动送入断网沙盒拆解）。
#[tauri::command]
pub async fn import_local_runtime_package(
    module_id: RuntimeModuleId,
    source_path: String,
    state: State<'_, AppState>,
) -> Result<RuntimeModuleStatus, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.import_local_runtime_package(module_id, &source_path)).await
}

/// 卸载指定的运行库组件。
#[tauri::command]
pub async fn uninstall_runtime_module(
    module_id: RuntimeModuleId,
    state: State<'_, AppState>,
) -> Result<RuntimeModuleStatus, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.uninstall_runtime_module(module_id)).await
}

/// 22. 主动触发指定游戏 `Saves/` 目录异常可执行文件/脚本安全哨兵扫描。
#[tauri::command]
pub async fn scan_game_sentinel(
    game_id: String,
    state: State<'_, AppState>,
) -> Result<Option<SecurityAlert>, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.scan_game_sentinel(&game_id)).await
}

/// 23. 一键物理零覆写粉碎指定游戏存档仓内的全部可疑文件并解除安全红标告警。
#[tauri::command]
pub async fn quarantine_shred_suspicious_files(
    game_id: String,
    state: State<'_, AppState>,
) -> Result<ShredResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.quarantine_shred_suspicious_files(&game_id)).await
}

/// 24. 将触发告警的游戏存档与注册表一键回滚至指定或最近一份干净快照并解除告警。
#[tauri::command]
pub async fn rollback_alert_to_clean_snapshot(
    game_id: String,
    snapshot_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<AlertRollbackResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.rollback_alert_to_clean_snapshot(&game_id, snapshot_id.as_deref()))
        .await
}

/// 25. 查询宿主机 Windows 电源休眠/关机广播守护线程状态与紧急刷盘统计。
#[tauri::command]
pub async fn get_power_guard_status(
    state: State<'_, AppState>,
) -> Result<PowerGuardStatus, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.get_power_guard_status()).await
}

/// 26. 第一阶段：在强制断网沙盒内全隔离拆包压缩包或运行安装程序，返回候选主程序列表。
#[tauri::command]
pub async fn stage_isolated_import(
    req: StageIsolatedImportRequest,
    state: State<'_, AppState>,
) -> Result<IsolatedImportStagingResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.stage_isolated_import(req)).await
}

/// 在断网沙盒内继续解压或安装用户选中的内层文件。
#[tauri::command]
pub async fn continue_isolated_import(
    req: ContinueIsolatedImportRequest,
    state: State<'_, AppState>,
) -> Result<IsolatedImportStagingResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.continue_isolated_import(req)).await
}

/// 27. 第二阶段：将隔离拆包暂存目录原子转正入库（默认保留原压缩包，仅勾选时清理源文件）。
#[tauri::command]
pub async fn finalize_isolated_import(
    req: FinalizeIsolatedImportRequest,
    state: State<'_, AppState>,
) -> Result<FinalizeIsolatedImportResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.finalize_isolated_import(req)).await
}

/// 28. 取消隔离导入并彻底清理暂存目录（零残留）。
#[tauri::command]
pub async fn cancel_isolated_import(
    staging_id: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.cancel_isolated_import(&staging_id)).await
}

/// 应用断网隔离补丁并返回游戏目录和安全哨兵复扫结果。
#[tauri::command]
pub async fn apply_game_patch(
    req: ApplyGamePatchRequest,
    state: State<'_, AppState>,
) -> Result<ApplyGamePatchResult, String> {
    let svc = Arc::clone(&state.service);
    run_blocking(move || svc.apply_game_patch(req)).await
}

/// 29. 调起宿主机原生 Win32 COM 文件夹选择框（取消选择时返回 `Ok(None)`）。
#[tauri::command]
pub async fn pick_folder_dialog(
    app: AppHandle,
    title: Option<String>,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    let owner = main_window_owner(&app);
    run_blocking(move || pick_folder_blocking(title, default_dir, owner)).await
}

/// 30. 调起宿主机原生 Win32 COM 文件选择框。
#[tauri::command]
pub async fn pick_file_dialog(
    app: AppHandle,
    filter_kind: String,
    title: Option<String>,
    default_dir: Option<String>,
) -> Result<Option<String>, String> {
    let owner = main_window_owner(&app);
    run_blocking(move || pick_file_blocking(&filter_kind, title, default_dir, owner)).await
}

#[tauri::command]
pub async fn pick_save_file_dialog(
    app: AppHandle,
    filter_kind: Option<String>,
    title: Option<String>,
    default_dir: Option<String>,
    default_file_name: Option<String>,
    default_extension: Option<String>,
) -> Result<Option<String>, String> {
    let owner = main_window_owner(&app).ok_or("无法获取主窗口句柄，不能打开保存对话框")?;
    run_blocking(move || {
        crate::native_dialog::pick_save_file_dialog(
            filter_kind,
            title,
            default_dir,
            default_file_name,
            default_extension,
            Some(owner),
        )
    })
    .await
}

fn main_window_owner(app: &AppHandle) -> Option<isize> {
    let hwnd = app.get_webview_window("main")?.hwnd().ok()?;
    (!hwnd.0.is_null()).then_some(hwnd.0 as isize)
}
