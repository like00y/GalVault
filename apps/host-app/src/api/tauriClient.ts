import type { ThemeMode } from "../types/models";
import { nativeClient } from "./nativeClient";

/** 判断当前是否运行于真实 Tauri 2 WebView 宿主环境 */
export function isTauriEnvironment(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** 首屏由 CSS 跟随系统。挂载后仅在跟随模式下监听外观变化。 */
export function applyThemeModeToDocument(mode: ThemeMode): void | (() => void) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  if (mode !== "system") {
    root.dataset.theme = mode;
    return;
  }
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const sync = () => {
    root.dataset.theme = media.matches ? "dark" : "light";
  };
  sync();
  media.addEventListener("change", sync);
  return () => media.removeEventListener("change", sync);
}

// 只有开发服务器中的普通浏览器加载演示数据。生产构建直接裁掉整个导入分支。
const previewMock = import.meta.env.DEV && !isTauriEnvironment()
  ? (await import("./previewMock")).previewMock : null;

// 原生错误直接交给调用方，不回退到预览。
function currentClient() {
  return previewMock && !isTauriEnvironment() ? previewMock : nativeClient;
}

export const tauriClient: typeof nativeClient = {
  getAppSettings: () => currentClient().getAppSettings(),
  updateAppSettings: (settings) => currentClient().updateAppSettings(settings),
  getHostGpuStatus: () => currentClient().getHostGpuStatus(),
  listGames: () => currentClient().listGames(),
  scanFolderCandidates: (folderPath) => currentClient().scanFolderCandidates(folderPath),
  importGameFolder: (req) => currentClient().importGameFolder(req),
  updateGameProfile: (req) => currentClient().updateGameProfile(req),
  removeGame: (gameId, deleteFiles) => currentClient().removeGame(gameId, deleteFiles),
  getActiveSession: () => currentClient().getActiveSession(),
  launchGame: (gameId, overrideExeRelativePath) => currentClient().launchGame(gameId, overrideExeRelativePath),
  getLastRunDiagnostics: (gameId) => currentClient().getLastRunDiagnostics(gameId),
  preflightLaunchGame: (gameId, overrideExeRelativePath) =>
    currentClient().preflightLaunchGame(gameId, overrideExeRelativePath),
  applyGamePatch: (req) => currentClient().applyGamePatch(req),
  stopActiveGame: (confirmedIds) => currentClient().stopActiveGame(confirmedIds),
  listSnapshots: (gameId) => currentClient().listSnapshots(gameId),
  createManualSnapshot: (gameId, note) => currentClient().createManualSnapshot(gameId, note),
  restoreSnapshot: (gameId, snapshotId) => currentClient().restoreSnapshot(gameId, snapshotId),
  deleteSnapshot: (gameId, snapshotId) => currentClient().deleteSnapshot(gameId, snapshotId),
  exportGameSnapshot: (gameId, snapshotId, destZipPath) =>
    currentClient().exportGameSnapshot(gameId, snapshotId, destZipPath),
  importExternalSave: (req) => currentClient().importExternalSave(req),
  listGameScreenshots: (gameId) => currentClient().listGameScreenshots(gameId),
  deleteGameScreenshot: (gameId, fileName) => currentClient().deleteGameScreenshot(gameId, fileName),
  getVaultStorageStats: () => currentClient().getVaultStorageStats(),
  cleanupOrphanStaging: () => currentClient().cleanupOrphanStaging(),
  openSafeHostDirectory: (target) => currentClient().openSafeHostDirectory(target),
  refreshGameVisuals: (gameId) => currentClient().refreshGameVisuals(gameId),
  listRuntimePackStatus: () => currentClient().listRuntimePackStatus(),
  verifyRuntimeModule: (moduleId) => currentClient().verifyRuntimeModule(moduleId),
  downloadRuntimeModule: (moduleId) => currentClient().downloadRuntimeModule(moduleId),
  importLocalRuntimePackage: (moduleId, sourcePath) => currentClient().importLocalRuntimePackage(moduleId, sourcePath),
  uninstallRuntimeModule: (moduleId) => currentClient().uninstallRuntimeModule(moduleId),
  listSecurityAlerts: (onlyUnresolved) => currentClient().listSecurityAlerts(onlyUnresolved),
  scanGameSentinel: (gameId) => currentClient().scanGameSentinel(gameId),
  quarantineShredSuspiciousFiles: (gameId) => currentClient().quarantineShredSuspiciousFiles(gameId),
  rollbackAlertToCleanSnapshot: (gameId, snapshotId) =>
    currentClient().rollbackAlertToCleanSnapshot(gameId, snapshotId),
  getPowerGuardStatus: () => currentClient().getPowerGuardStatus(),
  stageIsolatedImport: (req) => currentClient().stageIsolatedImport(req),
  continueIsolatedImport: (req) => currentClient().continueIsolatedImport(req),
  finalizeIsolatedImport: (req) => currentClient().finalizeIsolatedImport(req),
  cancelIsolatedImport: (stagingId) => currentClient().cancelIsolatedImport(stagingId),
  pickFolderDialog: (title, defaultDir) => currentClient().pickFolderDialog(title, defaultDir),
  pickFileDialog: (filterKind, title, defaultDir) => currentClient().pickFileDialog(filterKind, title, defaultDir),
  pickSaveFileDialog: (...args) => currentClient().pickSaveFileDialog(...args),
  subscribeRuntimeDownloadProgress: (onProgress) => currentClient().subscribeRuntimeDownloadProgress(onProgress),
  windowMinimize: () => currentClient().windowMinimize(),
  windowToggleMaximize: () => currentClient().windowToggleMaximize(),
  windowClose: () => currentClient().windowClose(),
  windowIsMaximized: () => currentClient().windowIsMaximized(),
  subscribeWindowMaximizedChanged: (onChanged) => currentClient().subscribeWindowMaximizedChanged(onChanged),
  subscribeSessionUpdated: (onChanged) => currentClient().subscribeSessionUpdated(onChanged),
  subscribeWindowDragDrop: (handlers) => currentClient().subscribeWindowDragDrop(handlers),
};
