import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { applyThemeModeToDocument, tauriClient } from "./api/tauriClient";
import { DropOverlay, EmptyShelfGuide } from "./components/DropOverlay";
import { FlatControlDeck } from "./components/FlatControlDeck";
import { GameDetailDrawer } from "./components/GameDetailDrawer";
import { ImportGameModal, type ImportSource } from "./components/ImportGameModal";
import { LaunchPreflightModal } from "./components/LaunchPreflightModal";
import { NativeModal } from "./components/NativeModal";
import { RuntimePackView } from "./components/RuntimePackView";
import { SecurityCenterView } from "./components/SecurityCenterView";
import {
  SentinelConfirmation, type RequestSentinelAction, type SentinelAction, type SentinelDrawerFeedback,
} from "./components/SentinelConfirmation";
import { SettingsView } from "./components/SettingsView";
import { Shelf3DStage } from "./components/Shelf3DStage";
import { ShelfGridView } from "./components/ShelfGridView";
import { ShelfListView } from "./components/ShelfListView";
import { Sidebar } from "./components/Sidebar";
import { TopBar, type ShelfTagStat } from "./components/TopBar";
import {
  Win98AlertIcon, Win98CloseIcon, Win98LeftIcon, Win98RightIcon,
  Win98ShieldIcon, Win98StopIcon, Win98WarningIcon,
} from "./components/Win98Icons";
import { SECTION_META, WindowTitleBar } from "./components/WindowTitleBar";
import {
  type ActiveSessionInfo,
  type AppSettings,
  type ApplyGamePatchRequest,
  type ContinueIsolatedImportRequest,
  type FinalizeIsolatedImportRequest,
  type GameProfile,
  type HostGpuStatus,
  type ImportGameFolderRequest,
  type NavSection,
  type PowerGuardStatus,
  type SecurityAlert,
  type ShelfViewMode,
  type StageIsolatedImportRequest,
  type ThemeMode,
} from "./types/models";
import { formatLiveTimer } from "./utils/formatters";
import {
  confirmedGameEdit, confirmedGameVisuals, createGameUpdateQueue, guardGameStartupEdit, isGameStartupLocked, mergeRefreshedGames,
  recordGameWrite, type GameEdit, type GameWriteVersions,
} from "./utils/gameUpdates";
import { createScreenshotRequests } from "./utils/drawerExtras";
import { createRequestSequence, focusShelfGame, shouldHandleShelfKey } from "./utils/interactionGuards";
import {
  describeIsolatedImport,
  describeSentinelResult,
  loadInitialAppData,
  readGpuStatus,
  refreshAfterCommit,
  rollbackToLatestCleanSnapshot,
  scanSentinelAndRefresh,
  switchVaultAndReload,
  withRefreshWarning,
  type OperationNotice,
} from "./utils/libraryActions";
import { createLaunchFlow, decideLaunch, type LaunchAttempt } from "./utils/launchFlow";
import { canRecoverSession, createSessionReader, describeSandboxConflict, describeSandboxTask, describeSessionPhase, isGameSession } from "./utils/sessionReader";
import { filterShelfGames, sortShelfGames, type PlayStatusFilter, type ShelfSort } from "./utils/shelfFilter";
import { useRuntimePack } from "./utils/useRuntimePack";
import { withNetworkLaunchWarning } from "./utils/startupSettings";

interface ToastNotice extends OperationNotice {
  id: number;
}

interface PendingSentinelAction {
  game: GameProfile;
  action: SentinelAction;
  drawer?: SentinelDrawerFeedback;
  busy: boolean;
}

const TOAST_ICONS = { success: Win98ShieldIcon, warning: Win98WarningIcon, error: Win98AlertIcon };

const DEFAULT_SETTINGS: AppSettings = {
  vaultPath: "D:\\GalVaultData",
  themeMode: "system",
  shelfViewMode: "shelf3d",
  defaultGpuMode: "softwareOnly",
  autoHideSandboxTaskbar: true,
};
const RUNTIME_SANDBOX_BUSY = "沙盒正用于运行库任务，请在任务结束并回收后重试。";
const SIDEBAR_COLLAPSED_KEY = "galvault.sidebarCollapsed";

export function App() {
  const [activeNav, setActiveNav] = useState<NavSection>("shelf");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => {
    try {
      return typeof window !== "undefined" && window.localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === "true";
    } catch {
      return false;
    }
  });
  const toggleSidebar = () => {
    const next = !sidebarCollapsed;
    setSidebarCollapsed(next);
    try {
      window.localStorage.setItem(SIDEBAR_COLLAPSED_KEY, String(next));
    } catch {
      // 存储受限时仍保留本次窗口内的选择。
    }
  };
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const settingsRef = useRef<AppSettings | null>(null);
  const settingsWriteRef = useRef(Promise.resolve());
  const [switchingVault, setSwitchingVault] = useState(false);
  const switchingVaultRef = useRef(false);
  const vaultGenerationRef = useRef(0);
  const refreshGalleryAfterSwitch = useRef(false);
  const [gpuStatus, setGpuStatus] = useState<HostGpuStatus | null>(null);
  const gpuReadSequence = useRef(createRequestSequence());
  const [powerGuardStatus, setPowerGuardStatus] = useState<PowerGuardStatus | null>(
    null
  );
  const [games, setGames] = useState<GameProfile[]>([]);
  const gamesRef = useRef(games);
  const gameWriteVersions = useRef<GameWriteVersions>(new Map());
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [pendingAction, setPendingAction] = useState<PendingSentinelAction | null>(null);
  const pendingActionRef = useRef<PendingSentinelAction | null>(null);
  const changePendingAction = useCallback((next: PendingSentinelAction | null) => {
    pendingActionRef.current = next;
    setPendingAction(next);
  }, []);
  const [activeSession, setActiveSession] = useState<ActiveSessionInfo | null>(null);
  const [recoveryIds, setRecoveryIds] = useState<string[]>([]);
  const [sessionReader] = useState(() => createSessionReader(tauriClient.getActiveSession));
  const sessionOperationRef = useRef(false);
  const patchOperationRef = useRef(false);
  const [patching, setPatching] = useState(false);
  const [initialLoading, setInitialLoading] = useState(true);
  const [launchAttempt, setLaunchAttempt] = useState<LaunchAttempt | null>(null);
  const [launchFlow] = useState(() => createLaunchFlow(setLaunchAttempt));
  const launchingGameId = launchAttempt?.target.gameId ?? null;
  const isLaunching = launchingGameId !== null;

  // 书架筛选与聚焦状态（铁律 1：默认聚焦最近游玩第 0 号）
  const [searchQuery, setSearchQuery] = useState("");
  const [onlyFavorites, setOnlyFavorites] = useState(false);
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [playStatusFilter, setPlayStatusFilter] = useState<PlayStatusFilter>("all");
  const [shelfSort, setShelfSort] = useState<ShelfSort>("lastPlayed");
  const resetShelfFilters = () => {
    setOnlyFavorites(false);
    setSelectedTag(null);
    setPlayStatusFilter("all");
    setShelfSort("lastPlayed");
  };
  const [focusedGameId, setFocusedGameId] = useState<string | null>(null);
  const [drawerGameId, setDrawerGameId] = useState<string | null>(null);
  const [screenshotRequests] = useState(createScreenshotRequests);
  const selectShelfGame = useCallback((gameId: string) => {
    launchFlow.cancelShelfPreflight(gameId);
    setFocusedGameId(gameId);
  }, [launchFlow]);
  const openDetailDrawer = useCallback((gameId: string) => {
    launchFlow.cancelShelfPreflight(gameId);
    setDrawerGameId(gameId);
  }, [launchFlow]);
  const closeDrawer = useCallback((gameId: string) => {
    const target = launchFlow.current()?.target;
    if (target?.fromDrawer && target.gameId === gameId) launchFlow.cancel();
    setDrawerGameId((current) => current === gameId ? null : current);
  }, [launchFlow]);

  // 全窗口拖放与导入弹窗状态
  const [isDragHovering, setIsDragHovering] = useState(false);
  const [dragPathHint, setDragPathHint] = useState<string | null>(null);
  const [importSource, setImportSource] = useState<ImportSource | null>(null);
  const dropSeqRef = useRef(createRequestSequence());
  const importOperationBusyRef = useRef(false);
  const [importOperationBusy, setImportOperationBusy] = useState(false);
  const handleImportOperationBusy = useCallback((busy: boolean) => {
    importOperationBusyRef.current = busy;
    setImportOperationBusy(busy);
  }, []);
  const closeImport = useCallback(() => {
    dropSeqRef.current.advance();
    setImportSource(null);
  }, []);
  const openManualImport = () => {
    setImportSource({ generation: dropSeqRef.current.advance(), path: "" });
  };

  // 轻量顶部通知
  const [toast, setToast] = useState<ToastNotice | null>(null);
  const prevSessionRef = useRef<ActiveSessionInfo | null>(null);
  const [coverVersions, setCoverVersions] = useState<ReadonlyMap<string, number>>(() => new Map());
  const libraryReadSequence = useRef(createRequestSequence());
  const gameUpdateQueue = useMemo(() => createGameUpdateQueue(
    tauriClient.updateGameProfile, gameWriteVersions.current,
  ), [settings.vaultPath]);

  const applyGames = useCallback((loaded: GameProfile[]) => {
    gamesRef.current = sortShelfGames(loaded, "lastPlayed");
    setGames(gamesRef.current);
  }, []);

  useLayoutEffect(() => applyThemeModeToDocument(settings.themeMode), [settings.themeMode]);

  const applySettings = useCallback((loaded: AppSettings) => {
    settingsRef.current = loaded;
    setSettings(loaded);
  }, []);

  const toastSequence = useRef(0);
  const pushToast = useCallback((kind: ToastNotice["kind"], message: string) => {
    const id = ++toastSequence.current;
    setToast({ id, kind, message });
    setTimeout(() => {
      setToast((prev) => (prev?.id === id ? null : prev));
    }, kind === "warning" ? 9000 : 4200);
  }, []);

  const vaultGeneration = useCallback(() => vaultGenerationRef.current, []);
  const canStartRuntimeTask = useCallback(() => !switchingVaultRef.current && !patchOperationRef.current, []);
  const runtime = useRuntimePack(settings.vaultPath, vaultGeneration, canStartRuntimeTask, pushToast);
  const { loadStatuses: loadRuntimeStatuses, reset: resetRuntime, isSandboxBusy: isRuntimeSandboxBusy } = runtime;
  const sandboxBusyReason = describeSandboxConflict(activeSession) ?? (
    runtime.tasks.sandboxBusy ? RUNTIME_SANDBOX_BUSY
      : patching ? "正在隔离打补丁，请等待任务结束。"
        : isLaunching ? "游戏启动流程进行中，请稍候。"
          : importOperationBusy ? "游戏导入正在进行，请等待任务结束。" : null
  );
  useEffect(() => {
    if (activeNav === "runtime" && !initialLoading && !switchingVault) {
      void loadRuntimeStatuses().catch(() => {});
    }
  }, [activeNav, initialLoading, switchingVault, loadRuntimeStatuses]);

  const refreshLibraryAndAlerts = useCallback(async (isCurrent: () => boolean = () => true) => {
    if (!isCurrent()) return;
    const generation = vaultGenerationRef.current;
    const request = libraryReadSequence.current.advance();
    const readVersions = new Map(gameWriteVersions.current);
    const [gamesRead, alertsRead, powerRead] = await Promise.allSettled([
      tauriClient.listGames(),
      tauriClient.listSecurityAlerts(false),
      tauriClient.getPowerGuardStatus(),
    ]);
    if (!isCurrent() || generation !== vaultGenerationRef.current || !libraryReadSequence.current.isCurrent(request)) return;
    const failures: string[] = [];
    if (gamesRead.status === "fulfilled") {
      const current = gamesRef.current;
      const merged = mergeRefreshedGames(gamesRead.value, current, readVersions, gameWriteVersions.current);
      const previousStatuses = new Map(current.map(({ gameId, securityStatus }) => [gameId, securityStatus]));
      for (const { gameId, securityStatus } of merged) {
        const previous = previousStatuses.get(gameId);
        if (previous && (previous.kind !== securityStatus.kind ||
          (previous.kind === "suspiciousAlert" && securityStatus.kind === "suspiciousAlert" && previous.count !== securityStatus.count))) {
          recordGameWrite(gameWriteVersions.current, gameId, { securityStatus });
        }
      }
      applyGames(merged);
      const sorted = gamesRef.current;
      setFocusedGameId((prev) => prev && sorted.some((g) => g.gameId === prev) ? prev : null);
    } else {
      failures.push(`游戏列表刷新失败（${String(gamesRead.reason)}）`);
    }
    if (alertsRead.status === "fulfilled") {
      setAlerts(alertsRead.value);
    } else {
      failures.push(`安全告警刷新失败（${String(alertsRead.reason)}）`);
    }
    if (powerRead.status === "fulfilled" && powerRead.value) setPowerGuardStatus(powerRead.value);
    if (failures.length) throw new Error(failures.join("。"));
  }, [applyGames]);

  const reportRefreshError = useCallback((err: Error) => pushToast("error", err.message), [pushToast]);

  const refreshGallerySecurity = useCallback((generation: number) => {
    const isCurrent = () => {
      if (generation !== vaultGenerationRef.current) return false;
      if (!switchingVaultRef.current) return true;
      refreshGalleryAfterSwitch.current = true;
      return false;
    };
    return refreshLibraryAndAlerts(isCurrent).catch(reportRefreshError);
  }, [refreshLibraryAndAlerts, reportRefreshError]);

  const listDrawerScreenshots = useCallback((vaultPath: string, gameId: string) => {
    if (switchingVaultRef.current || settingsRef.current?.vaultPath !== vaultPath) return Promise.resolve([]);
    const generation = vaultGenerationRef.current;
    return screenshotRequests.list(vaultPath, gameId, () => {
      const request = tauriClient.listGameScreenshots(gameId);
      // 查询失败前也可能已写入告警。关闭抽屉不影响当前库的安全回读。
      const refreshSecurity = () => void refreshGallerySecurity(generation);
      void request.then(refreshSecurity, refreshSecurity);
      return request;
    });
  }, [refreshGallerySecurity, screenshotRequests]);

  const applySession = useCallback((next: ActiveSessionInfo | null) => {
    const hadSession = Boolean(prevSessionRef.current);
    prevSessionRef.current = next;
    setActiveSession(next);
    setRecoveryIds(ids => ids.length ? ids.filter(id => next?.recoveryCandidateIds?.includes(id)) : ids);
    if (hadSession && !next && !patchOperationRef.current) {
      const generation = vaultGenerationRef.current;
      void refreshAfterCommit(refreshLibraryAndAlerts).then((warning) => {
        if (warning && generation === vaultGenerationRef.current) pushToast("warning", warning);
      });
    }
  }, [pushToast, refreshLibraryAndAlerts]);

  const canReadSession = useCallback(() => !switchingVaultRef.current && !sessionOperationRef.current, []);
  const reconcileSession = useCallback(() =>
    sessionReader.refresh(canReadSession, applySession).catch(() => {}),
  [applySession, canReadSession, sessionReader]);

  const refreshGpuStatus = useCallback(async () => {
    const version = gpuReadSequence.current.advance();
    const next = await readGpuStatus(tauriClient.getHostGpuStatus);
    if (gpuReadSequence.current.isCurrent(version)) setGpuStatus(next);
  }, []);

  // 显卡探测可单独完成，书架无需等待诊断结果。
  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      const generation = vaultGenerationRef.current;
      const isCurrent = () => !cancelled && generation === vaultGenerationRef.current;
      try {
        const version = gpuReadSequence.current.advance();
        const request = libraryReadSequence.current.advance();
        const readVersions = new Map(gameWriteVersions.current);
        const { settings: settingsRead, library, gpu } = loadInitialAppData(tauriClient);
        void gpu.then((next) => {
          if (!cancelled && gpuReadSequence.current.isCurrent(version)) setGpuStatus(next);
        });
        const [, [loadedGames, loadedAlerts, loadedPower]] = await Promise.all([
          settingsRead.then((loadedSettings) => {
            if (!isCurrent()) return;
            applySettings(loadedSettings);
            setSettingsLoaded(true);
          }),
          library,
        ]);
        if (!isCurrent() || !libraryReadSequence.current.isCurrent(request)) return;
        setPowerGuardStatus(loadedPower);
        applyGames(mergeRefreshedGames(loadedGames, gamesRef.current, readVersions, gameWriteVersions.current));
        setFocusedGameId(gamesRef.current[0]?.gameId ?? null);
        setAlerts(loadedAlerts);
      } catch (err) {
        if (!cancelled && generation === vaultGenerationRef.current) {
          pushToast(
            "error",
            `初始化连接后端失败：${err instanceof Error ? err.message : String(err)}`
          );
        }
      } finally {
        if (!cancelled) {
          setInitialLoading(false);
        }
      }
    }
    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, [applyGames, applySettings, pushToast]);

  // 会话事件只触发读取。跨库迟到的事件载荷不直接写入界面。
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;

    const isActive = () => !disposed && canReadSession();
    const refresh = () => void sessionReader.refresh(isActive, applySession).catch(() => {});
    tauriClient
      .subscribeSessionUpdated(() => {
        if (!isActive()) return;
        sessionReader.invalidate();
        refresh();
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
          refresh();
        }
      })
      .catch(() => {
        refresh();
      });

    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [applySession, canReadSession, sessionReader]);

  // 运行期 1.5s 轻量轮询 `get_active_session` 实时刷新计时与状态灯
  const hasActiveSession = activeSession !== null || patching;
  useEffect(() => {
    if (!hasActiveSession) return;
    let disposed = false;
    const isActive = () => !disposed && canReadSession();
    let timer = window.setTimeout(poll, 1500);
    async function poll() {
      await sessionReader.refresh(isActive, applySession).catch(() => {});
      if (!disposed) timer = window.setTimeout(poll, 1500);
    }
    return () => {
      disposed = true;
      window.clearTimeout(timer);
    };
  }, [hasActiveSession, applySession, canReadSession, sessionReader]);

  // 全窗口原生文件拖放感应监听
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;

    tauriClient
      .subscribeWindowDragDrop({
        onDragHover: (paths) => {
          if (disposed) return;
          setIsDragHovering(true);
          if (paths && paths.length > 0) {
            setDragPathHint(paths[0]);
          }
        },
        onDragLeave: () => {
          if (disposed) return;
          setIsDragHovering(false);
          setDragPathHint(null);
        },
        onDropPaths: (paths) => {
          if (disposed || paths.length === 0) return;
          setIsDragHovering(false);
          setDragPathHint(null);
          if (importOperationBusyRef.current || switchingVaultRef.current || patchOperationRef.current ||
            launchFlow.current() || pendingActionRef.current) return;
          const firstPath = paths[0].trim();
          if (!firstPath) return;

          setActiveNav("shelf");
          setImportSource({ generation: dropSeqRef.current.advance(), path: firstPath });
        },
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [launchFlow]);

  // 自动聚合馆藏所有游戏已有的标签（按出现频次降序、同频按名称排序，去重统计数量）
  const tagStats = useMemo<ShelfTagStat[]>(() => {
    const counts = new Map<string, number>();
    for (const g of games) {
      const uniqueInGame = new Set(g.tags.map((t) => t.trim()).filter(Boolean));
      for (const tag of uniqueInGame) {
        counts.set(tag, (counts.get(tag) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .map(([tag, count]) => ({ tag, count }))
      .sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag, "zh-Hans-CN"));
  }, [games]);

  useEffect(() => {
    if (selectedTag && !tagStats.some((item) => item.tag === selectedTag)) {
      setSelectedTag(null);
    }
  }, [selectedTag, tagStats]);

  const filteredGames = useMemo(() => {
    const matches = filterShelfGames(games, { searchQuery, onlyFavorites, selectedTag, playStatus: playStatusFilter });
    return shelfSort === "lastPlayed" ? matches : sortShelfGames(matches, shelfSort);
  }, [games, searchQuery, onlyFavorites, selectedTag, playStatusFilter, shelfSort]);

  // 计算当前焦点索引（若筛选后原焦点不在列表内，自动回落至第 0 项）
  const focusedIndex = useMemo(() => {
    if (filteredGames.length === 0) return 0;
    const idx = filteredGames.findIndex((g) => g.gameId === focusedGameId);
    return idx >= 0 ? idx : 0;
  }, [filteredGames, focusedGameId]);

  const focusedGame = filteredGames[focusedIndex] ?? null;
  const effectiveFocusedGameId = focusedGame?.gameId ?? null;
  useLayoutEffect(() => {
    launchFlow.cancelShelfPreflight(effectiveFocusedGameId);
  }, [effectiveFocusedGameId, launchFlow]);

  const drawerGame = useMemo(
    () => (drawerGameId ? games.find((g) => g.gameId === drawerGameId) ?? null : null),
    [games, drawerGameId]
  );

  const sessionGameId = isGameSession(activeSession) ? activeSession?.gameId : undefined;
  const sessionGame = useMemo(
    () => sessionGameId ? games.find((game) => game.gameId === sessionGameId) : undefined,
    [games, sessionGameId]
  );
  const sessionTitle = activeSession
    ? activeSession.taskTitle ?? (sessionGameId ? sessionGame?.title ?? sessionGameId : describeSandboxTask(activeSession))
    : null;
  const sessionSecurity = sessionGameId ? sessionGame?.securityStatus.kind : "clean";

  const unresolvedAlertCount = useMemo(
    () => alerts.filter((a) => !a.resolved).length,
    [alerts]
  );

  // 普通设置和切库共用写入顺序，后续设置总是基于已确认的保险库路径。
  const handleSaveSettings = useCallback(
    (patch: Partial<Omit<AppSettings, "vaultPath">>) => {
      if (!settingsLoaded || switchingVaultRef.current) return;
      settingsWriteRef.current = settingsWriteRef.current.then(async () => {
        const current = settingsRef.current;
        if (!current) return;
        try {
          applySettings(await tauriClient.updateAppSettings({ ...current, ...patch }));
        } catch (err) {
          pushToast("error", `保存设置失败：${err instanceof Error ? err.message : String(err)}`);
        }
      });
    },
    [applySettings, pushToast, settingsLoaded]
  );

  const handleSwitchVault = useCallback(async (vaultPath: string) => {
    if (switchingVaultRef.current) return;
    if (!settingsLoaded) throw new Error("尚未读取当前设置，请在设置加载后重试。");
    if (pendingActionRef.current) throw new Error("请先完成或取消安全处置，再切换保险库。");
    if (sessionOperationRef.current) throw new Error("正在启动或回收沙盒，请在操作结束后切换保险库。");
    if (patchOperationRef.current) throw new Error("正在隔离打补丁，请在操作结束后切换保险库。");
    switchingVaultRef.current = true;
    launchFlow.cancel();
    sessionReader.invalidate();
    setSwitchingVault(true);
    try {
      await settingsWriteRef.current;
      const current = settingsRef.current;
      if (!current) throw new Error("尚未读取当前设置，请在设置加载后重试。");
      await switchVaultAndReload({ ...current, vaultPath }, tauriClient.updateAppSettings, async (saved) => {
        if (saved.vaultPath === current.vaultPath) {
          applySettings(saved);
          return;
        }

        // 后端确认切库后，立即清除旧库数据，并作废仍在途的旧库读取。
        vaultGenerationRef.current++;
        refreshGalleryAfterSwitch.current = false;
        gameWriteVersions.current.clear();
        sessionReader.invalidate();
        closeImport();
        applySettings(saved);
        applyGames([]);
        setAlerts([]);
        resetRuntime();
        setCoverVersions(new Map());
        setFocusedGameId(null);
        setDrawerGameId(null);
        setSelectedTag(null);
        prevSessionRef.current = null;
        setActiveSession(null);
        setToast(null);

        const [warning, results] = await Promise.all([
          refreshAfterCommit(refreshLibraryAndAlerts),
          Promise.allSettled([
            loadRuntimeStatuses(),
            tauriClient.getAppSettings().then(applySettings),
            sessionReader.refresh(() => true, applySession),
          ]),
        ]);
        const failures = results.flatMap((result) => result.status === "rejected"
          ? [result.reason instanceof Error ? result.reason.message : String(result.reason)]
          : []);
        if (warning || failures.length) {
          pushToast("warning", `保险库已切换。${warning}${failures.length ? "部分状态刷新失败，请手动刷新。" + failures.join("。") : ""}`);
        }
      });
    } finally {
      switchingVaultRef.current = false;
      setSwitchingVault(false);
      if (refreshGalleryAfterSwitch.current) {
        refreshGalleryAfterSwitch.current = false;
        void refreshGallerySecurity(vaultGenerationRef.current);
      }
      reconcileSession();
    }
  }, [
    applyGames, applySession, applySettings, closeImport, launchFlow, loadRuntimeStatuses,
    pushToast, reconcileSession, refreshGallerySecurity, refreshLibraryAndAlerts, resetRuntime, sessionReader, settingsLoaded,
  ]);

  const handleChangeViewMode = useCallback(
    (shelfViewMode: ShelfViewMode) => {
      handleSaveSettings({ shelfViewMode });
    },
    [handleSaveSettings]
  );

  const handleCycleThemeMode = useCallback(() => {
    const order: ThemeMode[] = ["dark", "light", "system"];
    const next = order[(order.indexOf(settings.themeMode) + 1) % order.length];
    handleSaveSettings({ themeMode: next });
  }, [handleSaveSettings, settings.themeMode]);

  const startCheckedGame = useCallback(
    async (target: LaunchAttempt["target"]) => {
      const generation = vaultGenerationRef.current;
      // 确保在途的全局设置写入（如刚切换的任务栏自动隐藏开关）先落盘后再拉起沙盒。
      await settingsWriteRef.current.catch(() => {});
      const screenshots = target.fromDrawer && screenshotRequests.get(settingsRef.current?.vaultPath ?? "", target.gameId);
      if (screenshots) await screenshots.catch(() => {});
      if (generation !== vaultGenerationRef.current) {
        launchFlow.finish(target);
        return;
      }
      const attempt = launchFlow.current();
      if (attempt?.target !== target || attempt.phase === "launching") return;
      // 原生 dialog 的 open 状态会先于排队的 close 事件更新。
      if (target.isCurrentDrawer && !target.isCurrentDrawer()) {
        launchFlow.finish(target);
        return;
      }
      if (prevSessionRef.current || sessionOperationRef.current || switchingVaultRef.current || patchOperationRef.current) {
        launchFlow.finish(target);
        const session = prevSessionRef.current;
        pushToast("error", session ? `沙盒正用于${describeSandboxTask(session)}，请在沙盒回收后再启动游戏。`
          : "有其他操作正在进行，请稍后再启动游戏。");
        return;
      }
      if (!launchFlow.start(target)) return;
      const { gameId, overrideExeRelativePath } = target;
      sessionOperationRef.current = true;
      sessionReader.invalidate();
      try {
        const session = await tauriClient.launchGame(gameId, overrideExeRelativePath);
        if (generation !== vaultGenerationRef.current || switchingVaultRef.current) return;
        applySession(session);
        const gameTitle = gamesRef.current.find((game) => game.gameId === gameId)?.title ?? gameId;
        pushToast("success", `《${gameTitle}》${describeSessionPhase(session)}。`);
      } catch (err) {
        if (generation !== vaultGenerationRef.current || switchingVaultRef.current) return;
        pushToast(
          "error",
          `启动沙盒失败：${err instanceof Error ? err.message : String(err)}`
        );
      } finally {
        launchFlow.finish(target);
        sessionOperationRef.current = false;
        sessionReader.invalidate();
        reconcileSession();
      }
    },
    [applySession, launchFlow, pushToast, reconcileSession, screenshotRequests, sessionReader]
  );

  // 书架与抽屉共用同一个启动目标，预检期间不占用后端沙盒操作锁。
  const handleLaunchGame = useCallback(async (
    gameId: string, overrideExeRelativePath: string | null = null, isCurrentDrawer?: () => boolean,
  ) => {
    if (launchFlow.current() || sessionOperationRef.current || switchingVaultRef.current || pendingActionRef.current ||
      patchOperationRef.current || importOperationBusyRef.current) return;
    if (prevSessionRef.current) {
      if (prevSessionRef.current.gameId === gameId && isGameSession(prevSessionRef.current)) return;
      pushToast("error", `沙盒正用于${describeSandboxTask(prevSessionRef.current)}，请在沙盒回收后再启动游戏。`);
      return;
    }
    const generation = vaultGenerationRef.current;
    const target = launchFlow.begin({
      gameId, overrideExeRelativePath, fromDrawer: Boolean(isCurrentDrawer), isCurrentDrawer,
    });
    if (!target) return;
    const isCurrent = () => launchFlow.current()?.target === target && generation === vaultGenerationRef.current &&
      !switchingVaultRef.current && (!isCurrentDrawer || isCurrentDrawer());
    try {
      const screenshots = isCurrentDrawer && screenshotRequests.get(settingsRef.current?.vaultPath ?? "", gameId);
      if (screenshots) await screenshots.catch(() => {});
      if (!isCurrent()) {
        launchFlow.finish(target);
        return;
      }
      const report = await tauriClient.preflightLaunchGame(gameId, overrideExeRelativePath);
      if (!isCurrent()) {
        launchFlow.finish(target);
        return;
      }
      const policy = gamesRef.current.find((game) => game.gameId === gameId)?.policy;
      if (launchFlow.resolve(target, withNetworkLaunchWarning(report, policy)) === "launch") await startCheckedGame(target);
    } catch (err) {
      if (isCurrent()) pushToast("error", `启动预检失败：${err instanceof Error ? err.message : String(err)}`);
      launchFlow.finish(target);
    }
  }, [launchFlow, pushToast, screenshotRequests, startCheckedGame]);

  const preflightToShow = launchAttempt?.report && decideLaunch(launchAttempt.report) !== "launch"
    ? launchAttempt : null;

  const openRuntimePack = useCallback(() => {
    if (sessionOperationRef.current) return;
    launchFlow.cancel();
    setDrawerGameId(null);
    setActiveNav("runtime");
  }, [launchFlow]);

  const handleApplyPatch = useCallback(async (req: ApplyGamePatchRequest) => {
    if (isRuntimeSandboxBusy()) throw new Error(RUNTIME_SANDBOX_BUSY);
    if (sessionOperationRef.current || patchOperationRef.current || switchingVaultRef.current ||
      launchFlow.current() || importOperationBusyRef.current) throw new Error("有其他操作正在进行，请稍后再打补丁。");
    const session = prevSessionRef.current;
    if (session) throw new Error(`沙盒正用于${describeSandboxTask(session)}，请在回收后打补丁。`);
    const generation = vaultGenerationRef.current;
    const isCurrent = () => generation === vaultGenerationRef.current && !switchingVaultRef.current;
    patchOperationRef.current = true;
    setPatching(true);
    sessionReader.invalidate();
    let result;
    let refreshWarning;
    try {
      const pending = tauriClient.applyGamePatch(req);
      void reconcileSession();
      result = await pending;
    } finally {
      sessionReader.invalidate();
      const [, warning] = await Promise.all([
        reconcileSession(),
        result ? refreshAfterCommit(() => refreshLibraryAndAlerts(isCurrent))
          : refreshLibraryAndAlerts(isCurrent).catch((err: Error) => `补丁任务结束后${err.message}。请手动刷新。`),
      ]);
      patchOperationRef.current = false;
      setPatching(false);
      if (isCurrent() && warning) {
        refreshWarning = warning;
        pushToast("warning", warning);
      }
    }
    return refreshWarning ? { ...result, refreshWarning } : result;
  }, [isRuntimeSandboxBusy, launchFlow, pushToast, reconcileSession, refreshLibraryAndAlerts, sessionReader]);

  // 强制停止并回收活跃沙盒
  const handleStopActiveGame = useCallback(async (confirmedIds?: string[]) => {
    const previous = prevSessionRef.current;
    if (!previous || !canRecoverSession(previous) || sessionOperationRef.current || patchOperationRef.current || switchingVaultRef.current) return;
    sessionOperationRef.current = true;
    sessionReader.invalidate();
    const generation = vaultGenerationRef.current;
    setActiveSession((prev) => (prev ? { ...prev, phase: "stopping" } : null));
    try {
      await tauriClient.stopActiveGame(confirmedIds);
      if (generation !== vaultGenerationRef.current || switchingVaultRef.current) return;
      applySession(null);
      pushToast("success", "隔离沙盒已确认回收。");
    } catch (err) {
      if (generation !== vaultGenerationRef.current || switchingVaultRef.current) return;
      applySession(previous);
      if (!confirmedIds && previous.phase === "stopUnconfirmed" && !previous.sandboxId) {
        const pending = await tauriClient.getActiveSession().catch(() => null);
        if (generation !== vaultGenerationRef.current || switchingVaultRef.current) return;
        if (pending?.phase === "stopUnconfirmed" && pending.recoveryCandidateIds?.length) {
          applySession(pending);
          setRecoveryIds([...pending.recoveryCandidateIds]);
          return;
        }
      }
      pushToast(
        "error",
        `回收沙盒异常：${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      sessionOperationRef.current = false;
      sessionReader.invalidate();
      reconcileSession();
    }
  }, [applySession, pushToast, reconcileSession, sessionReader]);

  // 全局书架键盘导航（左右键切盒、Enter 键 1 秒开玩）
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (activeNav !== "shelf" || filteredGames.length === 0) return;
      if (!shouldHandleShelfKey(e, Boolean(importSource || drawerGame || document.querySelector("dialog[open]")))) return;

      if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
        e.preventDefault();
        const direction = e.key === "ArrowLeft" ? -1 : 1;
        const nextIdx = Math.max(0, Math.min(filteredGames.length - 1, focusedIndex + direction));
        const { gameId } = filteredGames[nextIdx];
        selectShelfGame(gameId);
        if (settings.shelfViewMode !== "list") focusShelfGame(document, gameId);
      } else if (e.key === "Enter" && focusedGame && !e.repeat) {
        e.preventDefault();
        void handleLaunchGame(focusedGame.gameId);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [activeNav, drawerGame, filteredGames, focusedGame, focusedIndex, handleLaunchGame, importSource, selectShelfGame, settings.shelfViewMode]);

  // 导入确认（已解压文件夹）
  const handleConfirmImport = useCallback(
    async (req: ImportGameFolderRequest) => {
      const generation = vaultGenerationRef.current;
      const created = await tauriClient.importGameFolder(req);
      if (generation !== vaultGenerationRef.current) return;
      const refreshFailure = await refreshAfterCommit(refreshLibraryAndAlerts);
      if (generation !== vaultGenerationRef.current) return;
      setFocusedGameId(created.gameId);
      const warning = created.cleanupWarning?.trim() ?? "";
      const notice = withRefreshWarning({
        kind: warning ? "warning" : "success",
        message: `《${created.title}》已成功入库（编号 ${created.serialCode}）。${warning}`,
      }, refreshFailure);
      pushToast(notice.kind, notice.message);
    },
    [pushToast, refreshLibraryAndAlerts]
  );

  // 两阶段隔离拆包/安装：第一阶段暂存
  const handleStageIsolatedImport = useCallback(
    async (req: StageIsolatedImportRequest) => {
      return tauriClient.stageIsolatedImport(req);
    },
    []
  );

  const handleContinueIsolatedImport = useCallback(
    (req: ContinueIsolatedImportRequest) => tauriClient.continueIsolatedImport(req),
    []
  );

  // 两阶段隔离拆包/安装：第二阶段转正入库
  const handleFinalizeIsolatedImport = useCallback(
    async (req: FinalizeIsolatedImportRequest) => {
      const generation = vaultGenerationRef.current;
      const created = await tauriClient.finalizeIsolatedImport(req);
      if (generation !== vaultGenerationRef.current) return;
      const refreshFailure = await refreshAfterCommit(refreshLibraryAndAlerts);
      if (generation !== vaultGenerationRef.current) return;
      setFocusedGameId(created.gameId);
      const notice = withRefreshWarning(describeIsolatedImport(created, req.deleteOriginalSource ?? false), refreshFailure);
      pushToast(notice.kind, notice.message);
    },
    [pushToast, refreshLibraryAndAlerts]
  );

  // 两阶段隔离拆包/安装：取消清理暂存仓
  const handleCancelIsolatedImport = useCallback(async (stagingId: string) => {
    await tauriClient.cancelIsolatedImport(stagingId);
  }, []);

  // 巡检可能写入告警。无论列表回读是否成功，都保留巡检结果。
  const scanGameAndRefresh = useCallback(async (gameId: string) => {
    const generation = vaultGenerationRef.current;
    const title = gamesRef.current.find((g) => g.gameId === gameId)?.title ?? gameId;
    const { result: alert, warning } = await scanSentinelAndRefresh(
      () => tauriClient.scanGameSentinel(gameId),
      refreshLibraryAndAlerts,
      () => generation === vaultGenerationRef.current,
    );
    return withRefreshWarning(alert?.entries.length
      ? { kind: "error", message: `《${title}》巡检检出 ${alert.entries.length} 个可疑文件，请查看安全告警。` }
      : { kind: "success", message: `《${title}》本次巡检未检出可疑文件。` }, warning);
  }, [refreshLibraryAndAlerts]);

  const handleScanGameSentinel = useCallback(async (gameId: string) => {
    const generation = vaultGenerationRef.current;
    try {
      const notice = await scanGameAndRefresh(gameId);
      if (generation === vaultGenerationRef.current) pushToast(notice.kind, notice.message);
    } catch (err) {
      if (generation === vaultGenerationRef.current) {
        pushToast("error", `存档仓巡检失败：${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }, [pushToast, scanGameAndRefresh]);

  const applyConfirmedGame = useCallback((gameId: string, patch: Partial<GameProfile>) => {
    recordGameWrite(gameWriteVersions.current, gameId, patch);
    applyGames(gamesRef.current.map((game) => game.gameId === gameId ? { ...game, ...patch } : game));
  }, [applyGames]);

  const requestSentinelAction: RequestSentinelAction = (gameId, action, drawer) => {
    if (pendingActionRef.current || switchingVaultRef.current || launchFlow.current()) return;
    const game = gamesRef.current.find((entry) => entry.gameId === gameId);
    if (!game || prevSessionRef.current?.gameId === gameId || (drawer && !drawer.isCurrent())) return;
    changePendingAction({ game, action, drawer, busy: false });
  };

  const actionGame = pendingAction && games.find((entry) => entry.gameId === pendingAction.game.gameId);
  const confirmSentinelAction = async () => {
    // 确认只对本次弹窗有效，取消、重复点击或切换目标后旧回调均不能提交。
    if (!pendingAction || pendingActionRef.current !== pendingAction || pendingAction.busy) return;
    const { game: { gameId }, action, drawer } = pendingAction;
    if (switchingVaultRef.current || prevSessionRef.current?.gameId === gameId ||
      !gamesRef.current.some((entry) => entry.gameId === gameId) || (drawer && !drawer.isCurrent())) {
      changePendingAction(null);
      return;
    }
    changePendingAction({ ...pendingAction, busy: true });
    const finish = (notice: OperationNotice) => {
      changePendingAction(null);
      pushToast(notice.kind, notice.message);
      if (drawer?.isCurrent()) drawer.onResult(notice);
    };

    let result;
    try {
      result = action === "shred"
        ? await tauriClient.quarantineShredSuspiciousFiles(gameId)
        : await rollbackToLatestCleanSnapshot(tauriClient.rollbackAlertToCleanSnapshot, gameId);
    } catch (err) {
      const operation = action === "shred" ? "粉碎可疑文件" : "回滚干净快照";
      finish({ kind: "error", message: `${operation}失败：${err instanceof Error ? err.message : String(err)}` });
      return;
    }

    const { securityStatus } = result.updatedProfile;
    applyConfirmedGame(gameId, { securityStatus });
    if (securityStatus.kind !== "suspiciousAlert") {
      setAlerts((current) => current.map((alert) => alert.gameId === gameId ? { ...alert, resolved: true } : alert));
    }
    const warning = await refreshAfterCommit(refreshLibraryAndAlerts);
    finish(withRefreshWarning(describeSentinelResult(result), warning));
  };

  // 更新单游戏档案与策略
  const refreshCover = useCallback((gameId: string) => {
    setCoverVersions((previous) => new Map(previous).set(gameId, (previous.get(gameId) ?? 0) + 1));
  }, []);

  const handleReplaceGameVisuals = useCallback((updated: GameProfile) => {
    applyConfirmedGame(updated.gameId, confirmedGameVisuals(updated));
    refreshCover(updated.gameId);
  }, [applyConfirmedGame, refreshCover]);

  const handleUpdateGame = useCallback(
    (game: GameProfile, edit: GameEdit) => {
      const generation = vaultGenerationRef.current;
      return gameUpdateQueue(game.gameId, () => {
        if (generation !== vaultGenerationRef.current || switchingVaultRef.current) {
          throw new Error("保险库正在切换或已切换，请重新打开游戏详情。");
        }
        const current = gamesRef.current.find((entry) => entry.gameId === game.gameId);
        if (!current) throw new Error("当前保险库中已找不到该游戏。");
        return current;
      }, (current) => guardGameStartupEdit(edit(current), isGameStartupLocked(
        game.gameId, launchFlow.current()?.target.gameId ?? null, prevSessionRef.current,
      )), (updated, changes, syncSecurityStatus) => {
        if (generation === vaultGenerationRef.current) {
          const current = gamesRef.current.find((entry) => entry.gameId === updated.gameId);
          if (!current) return;
          const patch = confirmedGameEdit(updated, changes, syncSecurityStatus);
          applyConfirmedGame(updated.gameId, patch);
          if (patch.coverImagePath !== undefined) refreshCover(updated.gameId);
        }
      });
    },
    [applyConfirmedGame, gameUpdateQueue, launchFlow, refreshCover]
  );

  // 移除游戏
  const handleRemoveGame = useCallback(
    async (gameId: string, deleteFiles: boolean) => {
      const generation = vaultGenerationRef.current;
      const result = await tauriClient.removeGame(gameId, deleteFiles);
      if (generation !== vaultGenerationRef.current) return;
      libraryReadSequence.current.advance();
      gameWriteVersions.current.delete(gameId);
      applyGames(gamesRef.current.filter((game) => game.gameId !== gameId));
      setAlerts((current) => current.filter((alert) => alert.gameId !== gameId));
      setFocusedGameId((current) => current === gameId ? null : current);
      const warning = result?.cleanupWarning?.trim();
      pushToast(
        warning ? "warning" : "success",
        warning ? `游戏已移除。${warning}` : deleteFiles ? "游戏及保险库档案已清理。" : "已从书架移除游戏索引。"
      );
    },
    [applyGames, pushToast]
  );

  const handleRefreshAudit = useCallback(async () => {
    await Promise.all([refreshGpuStatus(), refreshLibraryAndAlerts().catch(reportRefreshError)]);
  }, [refreshGpuStatus, refreshLibraryAndAlerts, reportRefreshError]);

  const shelfProps = {
    vaultPath: settings.vaultPath,
    coverVersions,
    games: filteredGames,
    focusedIndex,
    onSelectIndex: (idx: number) => {
      const target = filteredGames[idx];
      if (target) selectShelfGame(target.gameId);
    },
    onLaunchGame: (id: string) => void handleLaunchGame(id),
    activeSession,
  };
  const viewLabel = activeNav === "shelf" ? `${filteredGames.length} 个对象` : SECTION_META[activeNav].label;
  const ToastIcon = toast && TOAST_ICONS[toast.kind];
  const networkLabel = sessionGame?.policy.networkMode === "enabled" ? "当前游戏允许联网" : "默认断网隔离";
  const gpuMode = sessionGame?.policy.gpuMode ?? settings.defaultGpuMode;
  const taskbarPolicy = settings.autoHideSandboxTaskbar ? "任务栏自动隐藏" : "任务栏保持原状";
  const sessionLabel = activeSession
    ? `${sessionTitle} · ${describeSessionPhase(activeSession)}`
    : sandboxBusyReason ?? "沙盒待命 (wsb.exe)";

  return (
    <div className="w98-window gv-shell">
      {/* 全窗口文件拖放感应遮罩 */}
      <DropOverlay visible={isDragHovering} hoveredPathHint={dragPathHint} />

      {/* 通知靠下避开窗口控制三键。 */}
      {toast && ToastIcon && (
        <div
          role={toast.kind === "warning" ? "alert" : "status"}
          className="gv-floating-card fixed top-16 right-5 z-50 max-w-md px-3 py-2 flex items-center gap-2.5 text-xs"
        >
          <ToastIcon />
          <span className="leading-snug break-all">{toast.message}</span>
          <button
            type="button"
            onClick={() => setToast(null)}
            aria-label="关闭通知"
            className="w98-win-btn"
          >
            <Win98CloseIcon />
          </button>
        </div>
      )}

      {activeNav === "shelf" ? (
        <TopBar
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          onlyFavorites={onlyFavorites}
          onToggleFavorites={() => setOnlyFavorites((v) => !v)}
          tagStats={tagStats}
          selectedTag={selectedTag}
          onSelectTag={setSelectedTag}
          playStatusFilter={playStatusFilter}
          onPlayStatusFilterChange={setPlayStatusFilter}
          shelfSort={shelfSort}
          onShelfSortChange={setShelfSort}
          onResetFilters={resetShelfFilters}
          shelfViewMode={settings.shelfViewMode}
          onChangeViewMode={handleChangeViewMode}
          themeMode={settings.themeMode}
          settingsDisabled={!settingsLoaded || switchingVault}
          onCycleThemeMode={handleCycleThemeMode}
          onOpenManualImport={openManualImport}
          filteredCount={filteredGames.length}
          totalCount={games.length}
        />
      ) : (
        <WindowTitleBar
          activeNav={activeNav}
          themeMode={settings.themeMode}
          settingsDisabled={!settingsLoaded || switchingVault}
          onCycleThemeMode={handleCycleThemeMode}
          activeSession={activeSession}
          sessionSecurity={sessionSecurity}
          unresolvedAlertCount={unresolvedAlertCount}
        />
      )}

      <div className="gv-workspace">
        <Sidebar
          collapsed={sidebarCollapsed}
          onToggleCollapsed={toggleSidebar}
          activeNav={activeNav}
          onSelectNav={(nav) => {
            if (switchingVaultRef.current) return;
            if (nav !== activeNav) launchFlow.cancel();
            setActiveNav(nav);
          }}
          gameCount={games.length}
          unresolvedAlertCount={unresolvedAlertCount}
          activeSession={activeSession}
          sessionTitle={sessionTitle}
          sessionSecurity={sessionSecurity}
          onStopActiveGame={() => void handleStopActiveGame()}
        />

        <main className="gv-content">
          {activeNav === "shelf" && (
            initialLoading ? (
              <div className="flex-1 flex items-center justify-center text-xs text-[var(--gv-text-secondary)]">
                正在加载安全馆藏书架...
              </div>
            ) : filteredGames.length === 0 ? (
              <EmptyShelfGuide
                isFilteredOut={games.length > 0}
                onResetFilter={() => {
                  setSearchQuery("");
                  resetShelfFilters();
                }}
                onOpenManualImport={openManualImport}
                vaultPath={settings.vaultPath}
              />
            ) : (
              <div className="w98-sunken gv-shelf">
                <FlatControlDeck
                  game={focusedGame}
                  activeSession={activeSession}
                  isLaunching={isLaunching || patching}
                  unresolvedAlertsForGame={
                    focusedGame
                      ? alerts.filter(
                          (a) => a.gameId === focusedGame.gameId && !a.resolved
                        )
                      : []
                  }
                  onLaunchGame={(id) => void handleLaunchGame(id)}
                  onStopActiveGame={() => void handleStopActiveGame()}
                  onOpenDetailDrawer={openDetailDrawer}
                  onToggleFavorite={(game) =>
                    void handleUpdateGame(game, (current) => ({ isFavorite: !current.isFavorite }))
                      .catch((err) => pushToast("error", err instanceof Error ? err.message : String(err)))
                  }
                  onScanSentinel={handleScanGameSentinel}
                  onRequestSentinelAction={requestSentinelAction}
                />
                {settings.shelfViewMode === "shelf3d" && (
                  <Shelf3DStage
                    {...shelfProps}
                    previousIcon={<Win98LeftIcon />}
                    nextIcon={<Win98RightIcon />}
                  />
                )}
                {settings.shelfViewMode === "grid" && <ShelfGridView {...shelfProps} />}
                {settings.shelfViewMode === "list" && (
                  <ShelfListView
                    {...shelfProps}
                    onStopActiveGame={() => void handleStopActiveGame()}
                    onOpenDetailDrawer={openDetailDrawer}
                  />
                )}
              </div>
            )
          )}

          {activeNav === "runtime" && (
            <RuntimePackView key={settings.vaultPath} vaultPath={settings.vaultPath} runtime={runtime} />
          )}

          {activeNav === "security" && (
            <SecurityCenterView
              games={games}
              gpuStatus={gpuStatus}
              powerGuardStatus={powerGuardStatus}
              activeSession={activeSession}
              alerts={alerts}
              onRefreshAudit={handleRefreshAudit}
              onScanGameSentinel={handleScanGameSentinel}
              onRequestSentinelAction={requestSentinelAction}
            />
          )}

          {activeNav === "settings" && (
            <SettingsView
              settings={settings}
              sandboxBusyReason={sandboxBusyReason}
              gpuStatus={gpuStatus}
              onSaveSettings={handleSaveSettings}
              onSwitchVault={handleSwitchVault}
              switchingVault={switchingVault}
              settingsLoaded={settingsLoaded}
              onRefreshGpu={refreshGpuStatus}
            />
          )}
        </main>
      </div>

      <footer className="gv-statusbar" aria-label="窗口状态栏">
        <div className="w98-cell">
          <span className="truncate">{viewLabel} · 宿主机零执行 · {networkLabel}</span>
          {unresolvedAlertCount > 0 && (
            <span className="gv-rail-alert">{unresolvedAlertCount} 条告警</span>
          )}
        </div>
        <div className="w98-cell" title={`Windows 11 Sandbox · 启动游戏时${taskbarPolicy}`}>
          <span className="truncate">
            {taskbarPolicy} · {sessionGame ? "会话" : "默认"}{gpuMode === "softwareOnly" ? " CPU 软渲染" : " 自动 vGPU"}
          </span>
        </div>
        <div className="w98-cell" data-security={sessionSecurity} title={sessionLabel}
          role="status" aria-label={`${sessionLabel} · 宿主机零执行 · ${networkLabel}`}>
          <span className="gv-status-dot" aria-hidden="true" />
          <span className="truncate">{sessionLabel}</span>
          {activeSession && (
            <>
              <span className="font-mono" role="timer" aria-live="off">{formatLiveTimer(activeSession.elapsedSeconds)}</span>
              <button
                type="button"
                className="w98-btn gv-session-stop"
                aria-label={activeSession.phase === "stopUnconfirmed" ? "重试回收沙盒" : "强制回收沙盒"}
                onClick={() => void handleStopActiveGame()}
                disabled={!canRecoverSession(activeSession)}
              >
                <Win98StopIcon />
                {activeSession.phase === "stopUnconfirmed" ? "重试" : "回收"}
              </button>
            </>
          )}
          <span className="gv-size-grip" aria-hidden="true" />
        </div>
      </footer>

      {recoveryIds.length > 0 && (
        <NativeModal open title="核对待回收的沙盒" onClose={() => setRecoveryIds([])}
          subtitle="无法确定这些实例的归属。强制停止会丢失未保存的内容，请只勾选确定要停止的 ID。">
          <form className="space-y-3 text-xs" onSubmit={event => {
            event.preventDefault();
            const selected = new FormData(event.currentTarget).getAll("sandboxId");
            const ids = recoveryIds.filter(id => selected.includes(id));
            if (!ids.length) return;
            setRecoveryIds([]);
            void handleStopActiveGame(ids);
          }}>
            <fieldset className="w98-groupbox max-h-56 overflow-auto">
              <legend>候选沙盒 ID</legend>
              {recoveryIds.map(id => (
                <label className="flex items-center gap-2 py-1 font-mono" key={id}>
                  <input type="checkbox" name="sandboxId" value={id} />{id}
                </label>
              ))}
            </fieldset>
            <div className="gv-dialog-actions">
              <button type="button" autoFocus className="w98-btn-default" onClick={() => setRecoveryIds([])}>取消</button>
              <button type="submit" className="w98-btn">强制停止勾选的实例</button>
            </div>
          </form>
        </NativeModal>
      )}

      {/* 入库配置与断网沙盒隔离拆包向导弹窗 */}
      <ImportGameModal
        source={importSource}
        onClose={closeImport}
        onOperationBusy={handleImportOperationBusy}
        onNotify={pushToast}
        defaultGpuMode={settingsLoaded ? settings.defaultGpuMode : "softwareOnly"}
        recommendedGpuMode={gpuStatus?.recommendedGpuMode ?? null}
        vaultPath={settings.vaultPath}
        onScanFolder={(path) => tauriClient.scanFolderCandidates(path)}
        onConfirmImport={handleConfirmImport}
        onStageIsolatedImport={handleStageIsolatedImport}
        onContinueIsolatedImport={handleContinueIsolatedImport}
        onFinalizeIsolatedImport={handleFinalizeIsolatedImport}
        onCancelIsolatedImport={handleCancelIsolatedImport}
      />

      {/* 右侧滑出游戏详情与隔离配置抽屉 */}
      {drawerGame && (
        <GameDetailDrawer
          key={`${settings.vaultPath}|${drawerGame.gameId}`}
          game={drawerGame}
          coverVersion={coverVersions.get(drawerGame.gameId)}
          vaultPath={settings.vaultPath}
          onClose={closeDrawer}
          activeSession={activeSession}
          sandboxBusyReason={sandboxBusyReason}
          launchingGameId={launchingGameId}
          preflightChecking={launchAttempt?.phase === "checking"}
          patching={patching}
          alertsForGame={alerts.filter((a) => a.gameId === drawerGame.gameId)}
          onLaunchGame={(id, override, isCurrent) => void handleLaunchGame(id, override, isCurrent)}
          onApplyPatch={handleApplyPatch}
          onNavigateToSecurity={() => {
            launchFlow.cancel();
            setDrawerGameId(null);
            setActiveNav("security");
          }}
          onStopActiveGame={() => void handleStopActiveGame()}
          onUpdateGame={handleUpdateGame}
          onRequestSentinelAction={requestSentinelAction}
          onReplaceGameVisuals={handleReplaceGameVisuals}
          onScanSentinel={scanGameAndRefresh}
          onAlertsChanged={refreshLibraryAndAlerts}
          onListScreenshots={listDrawerScreenshots}
          onRemoveGame={handleRemoveGame}
          onNavigateToRuntimePack={openRuntimePack}
          onNotify={pushToast}
        />
      )}

      {pendingAction && (
        <SentinelConfirmation
          game={actionGame ?? pendingAction.game}
          action={pendingAction.action}
          busy={pendingAction.busy}
          disabled={!actionGame || activeSession?.gameId === actionGame.gameId}
          onCancel={() => {
            if (pendingActionRef.current === pendingAction && !pendingAction.busy) changePendingAction(null);
          }}
          onConfirm={confirmSentinelAction}
        />
      )}

      {preflightToShow?.report && (
        <LaunchPreflightModal
          report={preflightToShow.report}
          targetLabel={[
            games.find((game) => game.gameId === preflightToShow.target.gameId)?.title ?? preflightToShow.target.gameId,
            preflightToShow.target.overrideExeRelativePath,
          ].filter(Boolean).join(" · ")}
          busy={preflightToShow.phase === "launching"}
          onClose={launchFlow.cancel}
          onContinue={() => void startCheckedGame(preflightToShow.target)}
          onNavigateToRuntime={openRuntimePack}
        />
      )}
    </div>
  );
}
