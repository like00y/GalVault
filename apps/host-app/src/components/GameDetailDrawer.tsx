import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { tauriClient } from "../api/tauriClient";
import type {
  ApplyGamePatchRequest,
  ApplyGamePatchResult,
  ActiveSessionInfo,
  GameProfile,
  GameScreenshot,
  ImportExternalSaveRequest,
  RuntimeModuleId,
  RuntimeModuleStatus,
  SandboxPolicy,
  SafeHostDirectoryTarget,
  SecurityAlert,
  SnapshotMeta,
} from "../types/models";
import { editGameBasics, editRuntimeModule, isGameStartupLocked, type GameEdit, type PolicyEdit } from "../utils/gameUpdates";
import { snapshotListErrorMessage, snapshotRestoreLocalSaveWarning, snapshotZipFileName } from "../utils/drawerExtras";
import { createDrawerScope, createRequestSequence } from "../utils/interactionGuards";
import { describeSandboxTask, isGameSession } from "../utils/sessionReader";
import { REFRESH_WARNING, refreshAfterCommit, type OperationNotice, type WithRefreshWarning } from "../utils/libraryActions";
import type { RequestSentinelAction, SentinelAction } from "./SentinelConfirmation";
import { auxiliaryExeCandidates, resolveGameFolder } from "../utils/startupSettings";
import { drawerTabForKey, type DrawerTabId } from "../utils/drawerTabs";
import { ArchivePanel } from "./drawer/ArchivePanel";
import { DrawerConfirmations } from "./drawer/DrawerConfirmations";
import { DrawerHeader } from "./drawer/DrawerHeader";
import { LaunchPanel } from "./drawer/LaunchPanel";
import { SavesPanel, type SnapshotExportFeedback } from "./drawer/SavesPanel";
import { ImportExternalSaveModal } from "./ImportExternalSaveModal";
import { PatchGameModal } from "./PatchGameModal";

interface GameDetailDrawerProps {
  game: GameProfile;
  vaultPath: string;
  coverVersion?: number;
  onClose: (gameId: string) => void;
  activeSession: ActiveSessionInfo | null;
  sandboxBusyReason: string | null;
  launchingGameId: string | null;
  preflightChecking: boolean;
  patching: boolean;
  alertsForGame?: readonly SecurityAlert[];
  onLaunchGame: (gameId: string, overrideExeRelativePath: string | null, isCurrent: () => boolean) => void;
  onApplyPatch: (req: ApplyGamePatchRequest) => Promise<WithRefreshWarning<ApplyGamePatchResult>>;
  onNavigateToSecurity: () => void;
  onStopActiveGame: () => void;
  onUpdateGame: (game: GameProfile, edit: GameEdit) => Promise<GameProfile>;
  onRequestSentinelAction: RequestSentinelAction;
  onReplaceGameVisuals: (updated: GameProfile) => void;
  onScanSentinel: (gameId: string) => Promise<OperationNotice>;
  onAlertsChanged: (isCurrent: () => boolean) => Promise<void>;
  onListScreenshots: (vaultPath: string, gameId: string) => Promise<GameScreenshot[]>;
  onRemoveGame: (gameId: string, deleteFiles: boolean) => Promise<void>;
  onNavigateToRuntimePack?: () => void;
  onNotify?: (kind: OperationNotice["kind"], message: string) => void;
}

/** App 按保险库与游戏设置 key。切换页签只隐藏面板，保留草稿、请求与各自的滚动位置。 */
export function GameDetailDrawer({
  game,
  vaultPath,
  coverVersion,
  onClose,
  activeSession,
  sandboxBusyReason,
  launchingGameId,
  preflightChecking,
  patching,
  alertsForGame = [],
  onLaunchGame,
  onApplyPatch,
  onNavigateToSecurity,
  onStopActiveGame,
  onUpdateGame,
  onRequestSentinelAction,
  onReplaceGameVisuals,
  onScanSentinel,
  onAlertsChanged,
  onListScreenshots,
  onRemoveGame,
  onNavigateToRuntimePack,
  onNotify,
}: GameDetailDrawerProps) {
  const drawerDialogRef = useRef<HTMLDialogElement | null>(null);
  const sheetRef = useRef<HTMLDivElement | null>(null);
  const headingId = useId();
  const [activeTab, setActiveTab] = useState<DrawerTabId>("launch");
  const titleInputId = useId();
  const exeInputId = useId();
  const launchExeInputId = useId();
  const tagInputId = useId();
  const snapshotNoteInputId = useId();
  const [savePathFeedback, setSavePathFeedback] = useState<string | null>(null);

  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [drawerScope] = useState(createDrawerScope);
  const snapshotReadSeqRef = useRef(createRequestSequence());
  const [loadingSnapshots, setLoadingSnapshots] = useState(true);
  const [snapshotsError, setSnapshotsError] = useState<string | null>(null);
  const [runtimeStatuses, setRuntimeStatuses] = useState<RuntimeModuleStatus[]>([]);

  // 手动快照创建与回滚/删除二次确认态
  const [manualNoteInput, setManualNoteInput] = useState("");
  const [creatingSnapshot, setCreatingSnapshot] = useState(false);
  const [pendingRestoreSnap, setPendingRestoreSnap] = useState<SnapshotMeta | null>(null);
  const [isRestoringSnap, setIsRestoringSnap] = useState(false);
  const [restoreError, setRestoreError] = useState<string | null>(null);
  const [pendingDeleteSnap, setPendingDeleteSnap] = useState<SnapshotMeta | null>(null);
  const [isDeletingSnap, setIsDeletingSnap] = useState(false);
  const [importSaveOpen, setImportSaveOpen] = useState(false);
  const [exportFeedback, setExportFeedback] = useState<SnapshotExportFeedback | null>(null);
  const exportingSnapshot = exportFeedback?.status === "pending";
  const [directoryError, setDirectoryError] = useState<string | null>(null);

  // 原生图标与主色调重提取态
  const [refreshingVisuals, setRefreshingVisuals] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [saveNotice, setSaveNotice] = useState<OperationNotice | null>(null);

  // 基础元数据与自定义封面编辑态
  const [editTitle, setEditTitle] = useState(game.title);
  const [editExe, setEditExe] = useState(game.exeRelativePath);
  const [newTagInput, setNewTagInput] = useState("");
  const [savingMeta, setSavingMeta] = useState(false);
  const [updatingCover, setUpdatingCover] = useState(false);

  // 联网二次提醒与卸载确认弹窗
  const [confirmNetOpen, setConfirmNetOpen] = useState(false);
  const [removeModalOpen, setRemoveModalOpen] = useState(false);
  const [deleteFilesChoice, setDeleteFilesChoice] = useState(false);
  const [isRemoving, setIsRemoving] = useState(false);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [pendingPolicyEdits, setPendingPolicyEdits] = useState<{ gameId: string; edit: PolicyEdit }[]>([]);
  const [exeCandidates, setExeCandidates] = useState<string[] | null>(null);
  const [overrideExe, setOverrideExe] = useState("");
  const [scanningExes, setScanningExes] = useState(false);
  const [exeScanError, setExeScanError] = useState<string | null>(null);
  const exeScanSequence = useRef(createRequestSequence());
  const [patchModalOpen, setPatchModalOpen] = useState(false);

  useLayoutEffect(() => {
    const invalidate = drawerScope.open(game.gameId);
    const dialog = drawerDialogRef.current;
    if (!dialog) return invalidate;
    const handleClose = () => {
      // StrictMode 清理期间发出的延迟 close 事件不影响重新打开的抽屉。
      if (dialog.open) return;
      invalidate();
      dialog.returnValue = "";
      onClose(game.gameId);
    };
    dialog.addEventListener("close", handleClose);
    if (!dialog.open) dialog.showModal();
    return () => {
      invalidate();
      dialog.removeEventListener("close", handleClose);
      if (dialog.open) dialog.close();
    };
  }, [drawerScope, game.gameId, onClose]);

  const captureRequest = useCallback(() => {
    const isCurrent = drawerScope.capture(game.gameId);
    return () => isCurrent() && drawerDialogRef.current?.open === true;
  }, [drawerScope, game.gameId]);

  const refreshSnapshots = useCallback(async (
    isDrawerCurrent = captureRequest(),
    committed = false,
    created?: SnapshotMeta,
  ): Promise<string | null> => {
    if (!isDrawerCurrent()) return null;
    const generation = snapshotReadSeqRef.current.advance();
    const isCurrent = () => isDrawerCurrent() && snapshotReadSeqRef.current.isCurrent(generation);
    setLoadingSnapshots(true);
    setSnapshotsError(null);
    try {
      const latest = await tauriClient.listSnapshots(game.gameId);
      if (isCurrent()) {
        setSnapshots((previous) => latest.length === 0 && created ? [created, ...previous] : latest);
      }
      return null;
    } catch (err) {
      if (!isCurrent()) return null;
      const message = (committed ? REFRESH_WARNING : "") + snapshotListErrorMessage(err);
      setSnapshotsError(message);
      return message;
    } finally {
      if (isCurrent()) setLoadingSnapshots(false);
    }
  }, [captureRequest, game.gameId]);

  useEffect(() => {
    let cancelled = false;
    const isDrawerCurrent = captureRequest();
    const isCurrent = () => !cancelled && isDrawerCurrent();
    void refreshSnapshots(isCurrent);
    tauriClient.listRuntimePackStatus()
      .catch(() => [] as RuntimeModuleStatus[])
      .then((rtList) => {
        if (isCurrent()) setRuntimeStatuses(rtList);
      });

    return () => {
      cancelled = true;
    };
  }, [captureRequest, refreshSnapshots, activeSession?.sandboxId]);

  const isThisRunning = activeSession?.gameId === game.gameId;
  const isAnotherRunning = Boolean(activeSession && activeSession.gameId !== game.gameId);
  const isLaunching = launchingGameId !== null;
  const startupLocked = isGameStartupLocked(game.gameId, launchingGameId, activeSession);
  const gameSessionId = isThisRunning && isGameSession(activeSession) ? activeSession.sandboxId : null;
  const historyExportBlocked = startupLocked ? sandboxBusyReason ?? "此游戏的沙盒仍在使用中。" : null;
  const saveAvailability = useRef({ live: sandboxBusyReason, historical: historyExportBlocked });
  useLayoutEffect(() => {
    saveAvailability.current = { live: sandboxBusyReason, historical: historyExportBlocked };
  }, [sandboxBusyReason, historyExportBlocked]);
  const patchUnavailable = activeSession
    ? activeSession.phase === "stopUnconfirmed" ? "沙盒待回收，请先完成回收。" : `沙盒正用于${describeSandboxTask(activeSession)}，回收后可打补丁。`
    : sandboxBusyReason;
  const auxiliaryExes = auxiliaryExeCandidates(exeCandidates ?? [], game.exeRelativePath);
  const selectedOverride = auxiliaryExes.includes(overrideExe) ? overrideExe : "";
  const policy = pendingPolicyEdits.reduce<SandboxPolicy>((current, pending) =>
    pending.gameId === game.gameId ? { ...current, ...pending.edit(current) } : current,
  game.policy);
  const restoreLocalSaveWarning = snapshotRestoreLocalSaveWarning(game.policy.localSaveSubdirs, game.storageMode.kind);

  const patchPolicy = async (edit: PolicyEdit, needsRestart = true) => {
    if (needsRestart && startupLocked) return false;
    const isCurrent = captureRequest();
    const pending = { gameId: game.gameId, edit };
    setPendingPolicyEdits((edits) => [...edits, pending]);
    setDrawerError(null);
    try {
      await onUpdateGame(game, (current) => ({ policy: edit(current.policy) }));
      return isCurrent();
    } catch (err) {
      if (isCurrent()) setDrawerError(err instanceof Error ? err.message : String(err));
      return false;
    } finally {
      if (isCurrent()) setPendingPolicyEdits((edits) => edits.filter((entry) => entry !== pending));
    }
  };

  const handleToggleRuntimeModule = (moduleId: RuntimeModuleId, checked: boolean) => {
    void patchPolicy((current) => editRuntimeModule(current, moduleId, checked));
  };

  const handleToggleNetworking = () => {
    if (startupLocked) return;
    if (policy.networkMode === "disabled") {
      setConfirmNetOpen(true);
    } else {
      void patchPolicy(() => ({ networkMode: "disabled" }));
    }
  };

  const scanExecutables = async () => {
    const isCurrentDrawer = captureRequest();
    const request = exeScanSequence.current.advance();
    const isCurrent = () => isCurrentDrawer() && exeScanSequence.current.isCurrent(request);
    setScanningExes(true);
    setExeScanError(null);
    try {
      const scan = await tauriClient.scanFolderCandidates(resolveGameFolder(vaultPath, game));
      if (isCurrent()) {
        setExeCandidates(scan.exeCandidates);
        setOverrideExe((previous) => scan.exeCandidates.includes(previous) ? previous : "");
      }
    } catch (err) {
      if (isCurrent()) {
        setExeCandidates(null);
        setOverrideExe("");
        setExeScanError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (isCurrent()) setScanningExes(false);
    }
  };

  const handleApplyPatch = async (req: ApplyGamePatchRequest) => {
    const isCurrent = captureRequest();
    let candidates: string[] | null = null;
    try {
      const result = await onApplyPatch(req);
      if (result.gameId === game.gameId) candidates = result.exeCandidates;
      return result;
    } finally {
      if (isCurrent()) {
        // 补丁可能已修改文件，旧候选在成功和失败时都需要作废。
        exeScanSequence.current.advance();
        setScanningExes(false);
        setExeScanError(null);
        setExeCandidates(candidates);
        setOverrideExe("");
      }
    }
  };

  const handleRefreshVisuals = async () => {
    if (refreshingVisuals) return;
    const isCurrent = captureRequest();
    setRefreshingVisuals(true);
    setDrawerError(null);
    try {
      const updated = await tauriClient.refreshGameVisuals(game.gameId);
      if (!isCurrent()) return;
      onReplaceGameVisuals(updated);
      onNotify?.("success", `已重新从《${updated.title}》提取原生高清图标与典藏盒主题色。`);
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setDrawerError(msg);
      onNotify?.("error", `提取原生图标失败：${msg}`);
    } finally {
      if (isCurrent()) setRefreshingVisuals(false);
    }
  };

  const unresolvedGameAlerts = alertsForGame.filter((a) => !a.resolved);
  const suspiciousEntries = unresolvedGameAlerts.flatMap((a) => a.entries);
  const hasCoralAlert =
    game.securityStatus.kind === "suspiciousAlert" || unresolvedGameAlerts.length > 0;

  const handleManualSentinelScan = async () => {
    if (scanning) return;
    const isCurrent = captureRequest();
    setScanning(true);
    setDrawerError(null);
    setSaveNotice(null);
    try {
      const notice = await onScanSentinel(game.gameId);
      if (!isCurrent()) return;
      setSaveNotice(notice);
      onNotify?.(notice.kind, notice.message);
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setDrawerError(msg);
      onNotify?.("error", `存档仓巡检失败：${msg}`);
    } finally {
      if (isCurrent()) setScanning(false);
    }
  };

  const requestSentinelAction = (action: SentinelAction) => {
    if (scanning || isThisRunning || pendingPolicyEdits.length) return;
    const isCurrent = captureRequest();
    onRequestSentinelAction(game.gameId, action, {
      isCurrent,
      onResult(notice) {
        setDrawerError(null);
        setSaveNotice(notice);
        if (action === "rollback" && notice.kind !== "error") void refreshSnapshots(isCurrent, true);
      },
    });
  };

  const refreshSnapshotsAndAlerts = async (isCurrent: () => boolean) => {
    if (!isCurrent()) return;
    // 快照列表有独立的错误提示和重试入口，安全状态回读失败不能重新开放提交按钮。
    const [listError, warning] = await Promise.all([
      refreshSnapshots(isCurrent, true),
      refreshAfterCommit(() => onAlertsChanged(isCurrent)),
    ]);
    if (!isCurrent()) return;
    if (warning) {
      setSaveNotice({ kind: "warning", message: warning });
      onNotify?.("warning", warning);
    }
    return warning || listError;
  };

  const handleExportSnapshot = async (snapshot: SnapshotMeta | null) => {
    if (exportingSnapshot || (snapshot ? historyExportBlocked : sandboxBusyReason)) return;
    const isCurrent = captureRequest();
    const snapshotId = snapshot?.snapshotId ?? null;
    setExportFeedback({ snapshotId, status: "pending" });
    try {
      const destZipPath = await tauriClient.pickSaveFileDialog({
        filterKind: "snapshotZip",
        title: snapshot ? "导出历史存档快照" : "导出当前存档",
        defaultFileName: snapshot?.fileName ?? snapshotZipFileName(game.title),
        defaultExtension: "zip",
      });
      if (!isCurrent()) return;
      if (!destZipPath) {
        setExportFeedback(null);
        return;
      }
      const blocked = snapshot ? saveAvailability.current.historical : saveAvailability.current.live;
      if (blocked) throw new Error(blocked);
      const result = await tauriClient.exportGameSnapshot(game.gameId, snapshotId, destZipPath);
      if (isCurrent()) setExportFeedback({ snapshotId, status: "success", result });
    } catch (err) {
      const message = `导出存档失败：${err instanceof Error ? err.message : String(err)}`;
      if (isCurrent()) setExportFeedback({ snapshotId, status: "error", message });
    }
  };

  const handleImportExternalSave = async (request: ImportExternalSaveRequest) => {
    const isCurrent = captureRequest();
    if (!isCurrent() || request.gameId !== game.gameId) throw new Error("游戏详情已切换，请重新打开导入窗口。");
    const blocked = saveAvailability.current.live;
    if (blocked) throw new Error(blocked);
    setSaveNotice(null);
    let result;
    try {
      result = await tauriClient.importExternalSave(request);
    } catch (err) {
      // 导入失败前也可能已创建保护快照。保留原始错误，不把失败说成已完成。
      if (isCurrent()) await Promise.allSettled([refreshSnapshots(isCurrent), onAlertsChanged(isCurrent)]);
      throw err;
    }
    const refreshWarning = await refreshSnapshotsAndAlerts(isCurrent);
    return refreshWarning ? { ...result, refreshWarning } : result;
  };

  const openGameDirectory = (kind: Exclude<SafeHostDirectoryTarget["kind"], "runtimePackDir">) =>
    tauriClient.openSafeHostDirectory(kind === "vaultRoot" ? { kind } : { kind, gameId: game.gameId });

  const handleOpenGameDirectory = async (kind: Parameters<typeof openGameDirectory>[0], label: string) => {
    const isCurrent = captureRequest();
    setDirectoryError(null);
    try {
      await openGameDirectory(kind);
    } catch (err) {
      if (isCurrent()) setDirectoryError(`暂时无法打开${label}：${err instanceof Error ? err.message : String(err)}`);
    }
  };

  // 安全目录接口没有 Saves 目标。只提供可复制的路径，打开目录仍严格走白名单。
  const savePath = [vaultPath.replace(/[\\/]+$/, ""), "Profiles", game.gameId, "Saves"].join("\\");
  const copySavePath = async () => {
    const isCurrent = captureRequest();
    try {
      await navigator.clipboard.writeText(savePath);
      if (isCurrent()) setSavePathFeedback("已复制存档路径，可粘贴到资源管理器地址栏。");
    } catch {
      if (isCurrent()) setSavePathFeedback("无法访问剪贴板，请选中路径手动复制。");
    }
  };

  const handleCreateManualSnapshot = async (e: FormEvent) => {
    e.preventDefault();
    if (creatingSnapshot) return;
    const isCurrent = captureRequest();
    const cleanNote = manualNoteInput.trim();
    setCreatingSnapshot(true);
    setDrawerError(null);
    setSaveNotice(null);
    let created;
    try {
      created = await tauriClient.createManualSnapshot(game.gameId, cleanNote);
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setDrawerError(msg);
      onNotify?.("error", `创建手动快照失败：${msg}`);
      return;
    } finally {
      if (isCurrent()) setCreatingSnapshot(false);
    }
    if (!isCurrent()) return;
    setManualNoteInput("");
    const warning = await refreshSnapshots(isCurrent, true, created);
    if (isCurrent()) onNotify?.(warning ? "warning" : "success", warning || `已创建永久手动快照「${created.note || created.fileName}」。`);
  };

  const handleConfirmRestoreSnapshot = async () => {
    if (!pendingRestoreSnap || isRestoringSnap) return;
    const isCurrent = captureRequest();
    setIsRestoringSnap(true);
    setDrawerError(null);
    setRestoreError(null);
    setSaveNotice(null);
    let restored;
    try {
      restored = await tauriClient.restoreSnapshot(game.gameId, pendingRestoreSnap.snapshotId);
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setRestoreError(msg);
      onNotify?.("error", `回滚快照失败：${msg}`);
      return;
    } finally {
      if (isCurrent()) setIsRestoringSnap(false);
    }
    if (!isCurrent()) return;
    setPendingRestoreSnap(null);
    const warning = await refreshSnapshotsAndAlerts(isCurrent);
    if (!warning && isCurrent()) {
      onNotify?.("success", `存档与注册表已成功回滚至快照「${restored.note || restored.fileName}」。`);
    }
  };

  const handleConfirmDeleteSnapshot = async () => {
    if (!pendingDeleteSnap || isDeletingSnap) return;
    const isCurrent = captureRequest();
    setIsDeletingSnap(true);
    setDrawerError(null);
    setSaveNotice(null);
    try {
      await tauriClient.deleteSnapshot(game.gameId, pendingDeleteSnap.snapshotId);
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setDrawerError(msg);
      onNotify?.("error", `删除快照失败：${msg}`);
      return;
    } finally {
      if (isCurrent()) setIsDeletingSnap(false);
    }
    if (!isCurrent()) return;
    setSnapshots((prev) => prev.filter((s) => s.snapshotId !== pendingDeleteSnap.snapshotId));
    setPendingDeleteSnap(null);
    const warning = await refreshSnapshots(isCurrent, true);
    if (isCurrent()) onNotify?.(warning ? "warning" : "success", warning || "已删除选定的存档快照文件。");
  };

  const handleSaveBasicMeta = async () => {
    if (savingMeta) return;
    const isCurrent = captureRequest();
    const cleanTitle = editTitle.trim();
    const cleanExe = editExe.trim();
    if (!cleanTitle) {
      setDrawerError("游戏标题不能为空。");
      return;
    }
    if (!startupLocked && cleanExe !== game.exeRelativePath && (!cleanExe || cleanExe.includes(".."))) {
      setDrawerError("请填写合法的启动程序相对路径（禁止包含 ..）。");
      return;
    }
    setSavingMeta(true);
    setDrawerError(null);
    try {
      const updated = await onUpdateGame(game, (current) => editGameBasics(current, cleanTitle, cleanExe, startupLocked));
      if (!isCurrent()) return;
      if (!startupLocked) setEditExe((value) => value.trim() === cleanExe ? updated.exeRelativePath : value);
    } catch (err) {
      if (!isCurrent()) return;
      setDrawerError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrent()) setSavingMeta(false);
    }
  };

  const handleBrowseCustomCover = async () => {
    if (updatingCover) return;
    const isCurrent = captureRequest();
    setUpdatingCover(true);
    setDrawerError(null);
    try {
      const picked = await tauriClient.pickFileDialog(
        "coverImage",
        "选择自定义封面海报图片"
      );
      if (!picked || !isCurrent()) return;
      await onUpdateGame(game, () => ({ coverImagePath: picked }));
      if (!isCurrent()) return;
      onNotify?.("success", "已更新自定义封面海报并立即生效。");
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setDrawerError(msg);
      onNotify?.("error", `更换封面海报失败：${msg}`);
    } finally {
      if (isCurrent()) setUpdatingCover(false);
    }
  };

  const handleClearCustomCover = async () => {
    if (updatingCover) return;
    const isCurrent = captureRequest();
    setUpdatingCover(true);
    setDrawerError(null);
    try {
      await onUpdateGame(game, () => ({ clearCoverImage: true }));
      if (!isCurrent()) return;
      onNotify?.("success", "已恢复默认典藏盒面。");
    } catch (err) {
      if (!isCurrent()) return;
      const msg = err instanceof Error ? err.message : String(err);
      setDrawerError(msg);
      onNotify?.("error", `恢复默认盒面失败：${msg}`);
    } finally {
      if (isCurrent()) setUpdatingCover(false);
    }
  };

  const handleAddTag = async () => {
    const tag = newTagInput.trim().replace(/^#/, "");
    if (!tag) return;
    setNewTagInput("");
    await updateTags((tags) => tags.includes(tag) ? tags : [...tags, tag]);
  };

  const handleRemoveTag = async (target: string) => {
    await updateTags((tags) => tags.filter((tag) => tag !== target));
  };

  const updateTags = async (edit: (tags: string[]) => string[]) => {
    const isCurrent = captureRequest();
    setDrawerError(null);
    try {
      await onUpdateGame(game, (current) => ({ tags: edit(current.tags) }));
    } catch (err) {
      if (!isCurrent()) return;
      setDrawerError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmRemove = async () => {
    if (isRemoving) return;
    const isCurrent = captureRequest();
    setIsRemoving(true);
    setDrawerError(null);
    try {
      await onRemoveGame(game.gameId, deleteFilesChoice);
      if (!isCurrent()) return;
      setRemoveModalOpen(false);
      onClose(game.gameId);
    } catch (err) {
      if (!isCurrent()) return;
      setDrawerError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrent()) setIsRemoving(false);
    }
  };

  const exeDirty = editExe.trim() !== game.exeRelativePath;
  const metaDirty = editTitle.trim() !== game.title || (!startupLocked && exeDirty);

  const panelProps = (id: DrawerTabId) => ({
    id: `${headingId}-panel-${id}`,
    role: "tabpanel",
    "aria-labelledby": `${headingId}-tab-${id}`,
    tabIndex: 0,
    hidden: activeTab !== id,
    className: "w98-tab-body gv-drawer-content",
  });
  const savesNotice = hasCoralAlert ? "有待处理的安全告警" : snapshotsError ? "快照读取失败" : null;
  const savingPolicy = pendingPolicyEdits.length > 0;
  const launchDisabled = isLaunching || isAnotherRunning || patching ||
    (scanningExes && Boolean(selectedOverride)) || savingPolicy || savingMeta;

  return (
    <>
      <dialog
        ref={drawerDialogRef}
        aria-labelledby={headingId}
        onClick={(e) => {
          if (sheetRef.current && !sheetRef.current.contains(e.target as Node)) {
            drawerDialogRef.current?.close();
          }
        }}
        className="gv-drawer-dialog fixed inset-0 m-0 h-screen max-h-none w-screen max-w-none justify-end border-0 bg-transparent p-1 text-[var(--gv-text-primary)] open:flex"
      >
        <div
          ref={sheetRef}
          className="gv-drawer-panel"
        >
          <DrawerHeader
            game={game}
            vaultPath={vaultPath}
            coverVersion={coverVersion}
            headingId={headingId}
            titleInputId={titleInputId}
            editTitle={editTitle}
            metaDirty={metaDirty}
            exeDirty={exeDirty}
            savingMeta={savingMeta}
            startupLocked={startupLocked}
            onTitleChange={setEditTitle}
            onSaveMeta={() => void handleSaveBasicMeta()}
            onToggleFavorite={() =>
              void onUpdateGame(game, (current) => ({ isFavorite: !current.isFavorite }))
                .catch((err) => setDrawerError(err instanceof Error ? err.message : String(err)))
            }
            onClose={() => drawerDialogRef.current?.close()}
            activeSession={activeSession}
            isThisRunning={isThisRunning}
            isAnotherRunning={isAnotherRunning}
            isLaunching={isLaunching}
            preflightChecking={preflightChecking}
            patching={patching}
            selectedOverride={selectedOverride}
            launchDisabled={launchDisabled}
            onLaunch={() => {
              onLaunchGame(game.gameId, selectedOverride || null, captureRequest());
              setOverrideExe("");
            }}
            onStopActiveGame={onStopActiveGame}
            drawerError={drawerError}
            activeTab={activeTab}
            savesNotice={savesNotice}
            onTabChange={setActiveTab}
            onTabKeyDown={(id, event) => {
              const next = drawerTabForKey(id, event.key);
              if (!next) return;
              event.preventDefault();
              setActiveTab(next);
              document.getElementById(`${headingId}-tab-${next}`)?.focus();
            }}
          />

          <div {...panelProps("launch")}>
            <LaunchPanel
              game={game}
              policy={policy}
              startupLocked={startupLocked}
              savingPolicy={savingPolicy}
              onToggleNetworking={handleToggleNetworking}
              onEditPolicy={(changes) => patchPolicy(typeof changes === "function" ? changes : () => changes)}
              onLocaleEmulatorChange={(useLocaleEmulator) => {
                void patchPolicy((current) => ({
                  ...(useLocaleEmulator ? editRuntimeModule(current, "localeEmulator", true) : {}),
                  useLocaleEmulator,
                }));
              }}
              onAutoSnapshotChange={(autoSnapshotOnExit) => {
                void patchPolicy(() => ({ autoSnapshotOnExit }), false);
              }}
              exeInputId={exeInputId}
              launchExeInputId={launchExeInputId}
              editExe={editExe}
              exeDirty={exeDirty}
              selectedOverride={selectedOverride}
              auxiliaryExes={auxiliaryExes}
              candidatesLoaded={Boolean(exeCandidates)}
              scanningExes={scanningExes}
              exeScanError={exeScanError}
              overrideDisabled={Boolean(activeSession) || isLaunching || patching || scanningExes || auxiliaryExes.length === 0}
              scanDisabled={scanningExes || patching}
              onExeChange={setEditExe}
              onOverrideChange={setOverrideExe}
              onScanExecutables={() => void scanExecutables()}
              runtimeStatuses={runtimeStatuses}
              onToggleRuntimeModule={handleToggleRuntimeModule}
              onNavigateToRuntimePack={onNavigateToRuntimePack}
            />
          </div>

          <div {...panelProps("saves")}>
            {saveNotice && (
              <div role={saveNotice.kind === "success" ? "status" : "alert"}
                className={`gv-notice ${saveNotice.kind === "warning" ? "gv-warning" : saveNotice.kind === "error" ? "gv-alert" : "gv-ready"}`}>
                {saveNotice.message}
              </div>
            )}
            <SavesPanel
              isThisRunning={isThisRunning}
              hasCoralAlert={hasCoralAlert}
              suspiciousEntries={suspiciousEntries}
              scanning={scanning}
              savingPolicy={savingPolicy}
              onScan={() => void handleManualSentinelScan()}
              onRequestSentinelAction={requestSentinelAction}
              snapshots={snapshots}
              loadingSnapshots={loadingSnapshots}
              snapshotsError={snapshotsError}
              snapshotNoteInputId={snapshotNoteInputId}
              manualNoteInput={manualNoteInput}
              creatingSnapshot={creatingSnapshot}
              onNoteChange={setManualNoteInput}
              onCreateSnapshot={handleCreateManualSnapshot}
              onRetrySnapshots={() => void refreshSnapshots()}
              onRequestRestore={(snap) => {
                setRestoreError(null);
                setPendingRestoreSnap(snap);
              }}
              onRequestDelete={setPendingDeleteSnap}
              exportingSnapshot={exportingSnapshot}
              exportFeedback={exportFeedback}
              historyExportBlocked={historyExportBlocked}
              sandboxBusyReason={sandboxBusyReason}
              patchUnavailable={patchUnavailable}
              onExportSnapshot={(snap) => void handleExportSnapshot(snap)}
              onImportSave={() => setImportSaveOpen(true)}
              onPatch={() => setPatchModalOpen(true)}
            />
          </div>

          <div {...panelProps("archive")}>
            <ArchivePanel
              game={game}
              vaultPath={vaultPath}
              gameSessionId={gameSessionId}
              isThisRunning={isThisRunning}
              captureRequest={captureRequest}
              onUpdateGame={onUpdateGame}
              onListScreenshots={onListScreenshots}
              onOpenScreenshotsDirectory={() => openGameDirectory("gameScreenshotsDir")}
              updatingCover={updatingCover}
              refreshingVisuals={refreshingVisuals}
              onBrowseCover={() => void handleBrowseCustomCover()}
              onClearCover={() => void handleClearCustomCover()}
              onRefreshVisuals={() => void handleRefreshVisuals()}
              tagInputId={tagInputId}
              newTagInput={newTagInput}
              onTagChange={setNewTagInput}
              onAddTag={() => void handleAddTag()}
              onRemoveTag={(tag) => void handleRemoveTag(tag)}
              directoryError={directoryError}
              savePath={savePath}
              savePathFeedback={savePathFeedback}
              onOpenDirectory={(kind, label) => void handleOpenGameDirectory(kind, label)}
              onCopySavePath={() => void copySavePath()}
              onRequestRemove={() => {
                setDeleteFilesChoice(false);
                setRemoveModalOpen(true);
              }}
            />
          </div>
        </div>
      </dialog>

      {importSaveOpen && (
        <ImportExternalSaveModal game={game} unavailableReason={sandboxBusyReason}
          captureRequest={captureRequest} onImport={handleImportExternalSave} onClose={() => setImportSaveOpen(false)} />
      )}

      {patchModalOpen && (
        <PatchGameModal game={game} unavailableReason={patchUnavailable} previousCandidates={exeCandidates}
          onApply={handleApplyPatch} onClose={() => setPatchModalOpen(false)}
          onOpenSecurity={onNavigateToSecurity}
          onReviewMainExe={() => {
            const isCurrent = captureRequest();
            setPatchModalOpen(false);
            setActiveTab("launch");
            requestAnimationFrame(() => {
              if (!isCurrent()) return;
              const input = document.getElementById(exeInputId);
              const advanced = input?.closest("details");
              if (advanced) advanced.open = true;
              input?.focus();
              input?.scrollIntoView({ block: "center" });
            });
          }} />
      )}

      <DrawerConfirmations
        game={game}
        startupLocked={startupLocked}
        pendingRestoreSnap={pendingRestoreSnap}
        isRestoringSnap={isRestoringSnap}
        restoreLocalSaveWarning={restoreLocalSaveWarning}
        restoreError={restoreError}
        onCancelRestore={() => setPendingRestoreSnap(null)}
        onConfirmRestore={() => void handleConfirmRestoreSnapshot()}
        pendingDeleteSnap={pendingDeleteSnap}
        isDeletingSnap={isDeletingSnap}
        onCancelDelete={() => setPendingDeleteSnap(null)}
        onConfirmDelete={() => void handleConfirmDeleteSnapshot()}
        confirmNetOpen={confirmNetOpen}
        onCancelNetworking={() => setConfirmNetOpen(false)}
        onConfirmNetworking={() => {
          setConfirmNetOpen(false);
          void patchPolicy(() => ({ networkMode: "enabled" }));
        }}
        removeModalOpen={removeModalOpen}
        isRemoving={isRemoving}
        deleteFilesChoice={deleteFilesChoice}
        onDeleteFilesChange={setDeleteFilesChoice}
        onCancelRemove={() => setRemoveModalOpen(false)}
        onConfirmRemove={() => void handleConfirmRemove()}
      />
    </>
  );
}
