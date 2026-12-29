import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type {
  ActiveSessionInfo,
  AlertRollbackResult,
  AppSettings,
  ApplyGamePatchRequest,
  ApplyGamePatchResult,
  ContinueIsolatedImportRequest,
  FinalizeIsolatedImportRequest,
  FinalizeIsolatedImportResult,
  FolderScanResult,
  GameProfile,
  GameScreenshot,
  HostGpuStatus,
  ImportGameFolderRequest,
  ImportGameFolderResult,
  RemoveGameResult,
  ImportExternalSaveRequest,
  ImportExternalSaveResult,
  IsolatedImportStagingResult,
  LaunchPreflightReport,
  NativeFileDialogFilterKind,
  OrphanStagingCleanup,
  PowerGuardStatus,
  RunDiagnosticsSummary,
  RuntimeDownloadProgressEvent,
  RuntimeModuleId,
  RuntimeModuleStatus,
  SafeHostDirectoryTarget,
  SaveFileDialogOptions,
  SecurityAlert,
  ShredResult,
  SnapshotExportResult,
  SnapshotMeta,
  StageIsolatedImportRequest,
  UpdateGameProfileRequest,
  VaultStorageStats,
} from "../types/models";

/** 封装 43 条原生 Tauri IPC 命令。窗口操作与事件订阅由 Tauri API 单独提供。 */
export const nativeClient = {
  /** 获取全局应用设置 */
  async getAppSettings(): Promise<AppSettings> {
    return invoke<AppSettings>("get_app_settings");
  },

  /** 更新全局应用设置 */
  async updateAppSettings(settings: AppSettings): Promise<AppSettings> {
    return invoke<AppSettings>("update_app_settings", { settings });
  },

  /** 获取宿主机显卡适配器与双显卡状态 */
  async getHostGpuStatus(): Promise<HostGpuStatus> {
    return invoke<HostGpuStatus>("get_host_gpu_status");
  },

  /** 获取全部入库游戏列表 */
  async listGames(): Promise<GameProfile[]> {
    return invoke<GameProfile[]>("list_games");
  },

  /** 扫描待导入文件夹内的候选主程序与 RTP 特征 */
  async scanFolderCandidates(folderPath: string): Promise<FolderScanResult> {
    return invoke<FolderScanResult>("scan_folder_candidates", { folderPath });
  },

  /** 导入已解压游戏文件夹（支持移入保险库托管或原地引用） */
  async importGameFolder(req: ImportGameFolderRequest): Promise<ImportGameFolderResult> {
    return invoke<ImportGameFolderResult>("import_game_folder", { req });
  },

  /** 更新单游戏档案与隔离策略 */
  async updateGameProfile(req: UpdateGameProfileRequest): Promise<GameProfile> {
    return invoke<GameProfile>("update_game_profile", { req });
  },

  /** 移除游戏（可选仅移除索引或连同保险库文件彻底清理） */
  async removeGame(gameId: string, deleteFiles: boolean): Promise<RemoveGameResult | null> {
    return invoke<RemoveGameResult | null>("remove_game", { gameId, deleteFiles });
  },

  /** 查询当前活跃沙盒会话状态 */
  async getActiveSession(): Promise<ActiveSessionInfo | null> {
    return invoke<ActiveSessionInfo | null>("get_active_session");
  },

  /** 启动指定游戏的隔离沙盒 */
  async launchGame(gameId: string, overrideExeRelativePath?: string | null): Promise<ActiveSessionInfo> {
    return invoke<ActiveSessionInfo>("launch_game", { gameId, overrideExeRelativePath: overrideExeRelativePath ?? null });
  },

  async getLastRunDiagnostics(gameId: string): Promise<RunDiagnosticsSummary | null> {
    return invoke<RunDiagnosticsSummary | null>("get_last_run_diagnostics", { gameId });
  },

  async preflightLaunchGame(gameId: string, overrideExeRelativePath?: string | null): Promise<LaunchPreflightReport> {
    return invoke<LaunchPreflightReport>("preflight_launch_game", { gameId, overrideExeRelativePath: overrideExeRelativePath ?? null });
  },

  async applyGamePatch(req: ApplyGamePatchRequest): Promise<ApplyGamePatchResult> {
    if (req.useLocaleEmulator) throw new Error("当前客体补丁协议不支持 Locale Emulator 转区");
    return invoke<ApplyGamePatchResult>("apply_game_patch", { req });
  },

  /** 强制停止并回收当前活跃沙盒 */
  async stopActiveGame(confirmedIds?: string[]): Promise<void> {
    // 只传递用户勾选的实例。旧版无参数调用和所有命令的参数键保持不变。
    const options = confirmedIds === undefined ? [] as const
      : [undefined, { headers: { "x-galvault-confirmed-ids": JSON.stringify(confirmedIds) } }] as const;
    return invoke<void>("stop_active_game", ...options);
  },

  /** 列出指定游戏的存档快照时间轴 */
  async listSnapshots(gameId: string): Promise<SnapshotMeta[]> {
    return invoke<SnapshotMeta[]>("list_snapshots", { gameId });
  },

  /** 创建手动存档快照（带备注，永久保留） */
  async createManualSnapshot(gameId: string, note: string): Promise<SnapshotMeta> {
    return invoke<SnapshotMeta>("create_manual_snapshot", { gameId, note });
  },

  /** 一键回滚存档与注册表至指定快照 */
  async restoreSnapshot(gameId: string, snapshotId: string): Promise<SnapshotMeta> {
    return invoke<SnapshotMeta>("restore_snapshot", { gameId, snapshotId });
  },

  /** 删除指定存档快照 */
  async deleteSnapshot(gameId: string, snapshotId: string): Promise<void> {
    return invoke<void>("delete_snapshot", { gameId, snapshotId });
  },

  async exportGameSnapshot(gameId: string, snapshotId: string | null, destZipPath: string): Promise<SnapshotExportResult> {
    return invoke<SnapshotExportResult>("export_game_snapshot", { gameId, snapshotId, destZipPath });
  },

  async importExternalSave(req: ImportExternalSaveRequest): Promise<ImportExternalSaveResult> {
    return invoke<ImportExternalSaveResult>("import_external_save", { req });
  },

  async listGameScreenshots(gameId: string): Promise<GameScreenshot[]> {
    return invoke<GameScreenshot[]>("list_game_screenshots", { gameId });
  },

  async deleteGameScreenshot(gameId: string, fileName: string): Promise<void> {
    return invoke<void>("delete_game_screenshot", { gameId, fileName });
  },

  async getVaultStorageStats(): Promise<VaultStorageStats> {
    return invoke<VaultStorageStats>("get_vault_storage_stats");
  },

  async cleanupOrphanStaging(): Promise<OrphanStagingCleanup> {
    return invoke<OrphanStagingCleanup>("cleanup_orphan_staging");
  },

  async openSafeHostDirectory(target: SafeHostDirectoryTarget): Promise<void> {
    return invoke<void>("open_safe_host_directory", { target });
  },

  /** 重新从游戏 .exe 提取原生高清图标并计算主题色 */
  async refreshGameVisuals(gameId: string): Promise<GameProfile> {
    return invoke<GameProfile>("refresh_game_visuals", { gameId });
  },

  /** 获取 RuntimePack 全部 11 项白名单组件的实时安装与校验状态 */
  async listRuntimePackStatus(): Promise<RuntimeModuleStatus[]> {
    return invoke<RuntimeModuleStatus[]>("list_runtime_pack_status");
  },

  /** 对指定运行库组件重新执行 SHA-256 与数字签名完整性核验 */
  async verifyRuntimeModule(moduleId: RuntimeModuleId): Promise<RuntimeModuleStatus> {
    return invoke<RuntimeModuleStatus>("verify_runtime_module", { moduleId });
  },

  /** 从官方来源允许清单中的直链获取并校验装配指定运行库组件 */
  async downloadRuntimeModule(moduleId: RuntimeModuleId): Promise<RuntimeModuleStatus> {
    return invoke<RuntimeModuleStatus>("download_runtime_module", { moduleId });
  },

  /** 导入本地已下载的官方运行库或老版 RTP 包（在断网沙盒内隔离拆解并校验入库） */
  async importLocalRuntimePackage(
    moduleId: RuntimeModuleId,
    sourcePath: string
  ): Promise<RuntimeModuleStatus> {
    return invoke<RuntimeModuleStatus>("import_local_runtime_package", {
      moduleId,
      sourcePath,
    });
  },

  async uninstallRuntimeModule(moduleId: RuntimeModuleId): Promise<RuntimeModuleStatus> {
    return invoke<RuntimeModuleStatus>("uninstall_runtime_module", { moduleId });
  },

  /** 列出异常文件安全哨兵告警记录 */
  async listSecurityAlerts(onlyUnresolved: boolean): Promise<SecurityAlert[]> {
    return invoke<SecurityAlert[]>("list_security_alerts", { onlyUnresolved });
  },

  /** 立即扫描指定游戏存档仓的异常可执行/脚本文件（安全哨兵手动巡检） */
  async scanGameSentinel(gameId: string): Promise<SecurityAlert | null> {
    return invoke<SecurityAlert | null>("scan_game_sentinel", { gameId });
  },

  /** 确认后粉碎指定档案仓的可疑文件，复扫结果决定告警状态 */
  async quarantineShredSuspiciousFiles(gameId: string): Promise<ShredResult> {
    return invoke<ShredResult>("quarantine_shred_suspicious_files", { gameId });
  },

  /** 确认后回滚至选定或最近的干净快照并复扫 */
  async rollbackAlertToCleanSnapshot(
    gameId: string,
    snapshotId?: string | null
  ): Promise<AlertRollbackResult> {
    return invoke<AlertRollbackResult>("rollback_alert_to_clean_snapshot", {
      gameId,
      snapshotId: snapshotId ?? null,
    });
  },

  /** 查询宿主机电源/休眠广播（WM_POWERBROADCAST）防丢档监听状态 */
  async getPowerGuardStatus(): Promise<PowerGuardStatus> {
    return invoke<PowerGuardStatus>("get_power_guard_status");
  },

  /** 第一阶段：在强制断网沙盒内全隔离拆包压缩包或运行安装程序，返回候选主程序列表 */
  async stageIsolatedImport(
    req: StageIsolatedImportRequest
  ): Promise<IsolatedImportStagingResult> {
    return invoke<IsolatedImportStagingResult>("stage_isolated_import", { req });
  },

  /** 按用户选择在断网沙盒内继续处理一层，成功后返回新的暂存候选。 */
  async continueIsolatedImport(
    req: ContinueIsolatedImportRequest
  ): Promise<IsolatedImportStagingResult> {
    return invoke<IsolatedImportStagingResult>("continue_isolated_import", { req });
  },

  /** 第二阶段：将隔离拆包暂存仓原子转正为正式馆藏游戏（按勾选决定保留或删除原压缩包） */
  async finalizeIsolatedImport(req: FinalizeIsolatedImportRequest): Promise<FinalizeIsolatedImportResult> {
    return invoke<FinalizeIsolatedImportResult>("finalize_isolated_import", { req });
  },

  /** 取消隔离导入并清理暂存目录 */
  async cancelIsolatedImport(stagingId: string): Promise<void> {
    return invoke<void>("cancel_isolated_import", { stagingId });
  },

  /** 调起宿主机原生 Win32 COM 文件夹选择框（取消选择时返回 null） */
  async pickFolderDialog(
    title?: string,
    defaultDir?: string
  ): Promise<string | null> {
    return invoke<string | null>("pick_folder_dialog", {
      title: title ?? null,
      defaultDir: defaultDir ?? null,
    });
  },

  /** 调起宿主机原生 Win32 COM 文件选择框（支持导入归档安装包 / 封面图片 / 本地运行库包） */
  async pickFileDialog(
    filterKind: NativeFileDialogFilterKind,
    title?: string,
    defaultDir?: string
  ): Promise<string | null> {
    return invoke<string | null>("pick_file_dialog", {
      filterKind,
      title: title ?? null,
      defaultDir: defaultDir ?? null,
    });
  },

  async pickSaveFileDialog(options: SaveFileDialogOptions = {}): Promise<string | null> {
    return invoke<string | null>("pick_save_file_dialog", {
      filterKind: options.filterKind ?? null,
      title: options.title ?? null,
      defaultDir: options.defaultDir ?? null,
      defaultFileName: options.defaultFileName ?? null,
      defaultExtension: options.defaultExtension ?? null,
    });
  },

  /** 订阅 `galvault://runtime-download-progress` 运行库实时下载与装配进度事件 */
  async subscribeRuntimeDownloadProgress(
    onProgress: (payload: RuntimeDownloadProgressEvent) => void
  ): Promise<() => void> {
    const unlisten = await listen<RuntimeDownloadProgressEvent>(
      "galvault://runtime-download-progress",
      (event) => {
        onProgress(event.payload);
      }
    );
    return unlisten;
  },

  /** 无边框窗口控制：最小化窗口 */
  async windowMinimize(): Promise<void> {
    await getCurrentWindow().minimize();
  },

  /** 无边框窗口控制：切换最大化/还原并返回切换后的最大化状态 */
  async windowToggleMaximize(): Promise<boolean> {
    const win = getCurrentWindow();
    await win.toggleMaximize();
    return win.isMaximized();
  },

  /** 无边框窗口控制：关闭窗口（后端当存在活跃沙盒会话时自动拦截并收进系统托盘） */
  async windowClose(): Promise<void> {
    await getCurrentWindow().close();
  },

  /** 无边框窗口控制：查询当前窗口是否最大化 */
  async windowIsMaximized(): Promise<boolean> {
    return getCurrentWindow().isMaximized();
  },

  /** 订阅主窗口尺寸/最大化状态变更，自动同步最大化还原图标 */
  async subscribeWindowMaximizedChanged(
    onChanged: (maximized: boolean) => void
  ): Promise<() => void> {
    const win = getCurrentWindow();
    const unlisten = await win.onResized(async () => {
      try {
        const max = await win.isMaximized();
        onChanged(max);
      } catch {
        // 忽略关闭瞬间查询异常
      }
    });
    return unlisten;
  },

  /** 订阅 `galvault://session-updated` 会话变更事件 */
  async subscribeSessionUpdated(
    onChanged: (payload: ActiveSessionInfo | null | undefined) => void
  ): Promise<() => void> {
    const unlisten = await listen<ActiveSessionInfo | null>(
      "galvault://session-updated",
      (event) => {
        onChanged(event.payload);
      }
    );
    return unlisten;
  },

  /** 订阅全窗口原生文件/文件夹拖放事件 */
  async subscribeWindowDragDrop(handlers: {
    onDragHover: (paths?: string[]) => void;
    onDragLeave: () => void;
    onDropPaths: (paths: string[]) => void;
  }): Promise<() => void> {
    const unlisten = await getCurrentWebview().onDragDropEvent((event) => {
      const payload = event.payload;
      if (payload.type === "enter") {
        handlers.onDragHover(payload.paths);
      } else if (payload.type === "over") {
        handlers.onDragHover();
      } else if (payload.type === "leave") {
        handlers.onDragLeave();
      } else if (payload.type === "drop") {
        handlers.onDragLeave();
        if (payload.paths && payload.paths.length > 0) {
          handlers.onDropPaths(payload.paths);
        }
      }
    });
    return unlisten;
  },
};
