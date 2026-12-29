import { useEffect, useId, useState } from "react";
import {
  Win98AlertIcon, Win98AlertLargeIcon, Win98GlobeIcon, Win98MonitorIcon, Win98RollbackIcon, Win98ScanIcon,
  Win98ShieldIcon, Win98ShieldLargeIcon, Win98ShredIcon, Win98VaultIcon, Win98WarningIcon,
} from "./Win98Icons";
import { SUSPICIOUS_SAVE_EXTENSIONS } from "../constants/runtimeCatalog";
import type {
  ActiveSessionInfo,
  GameProfile,
  HostGpuStatus,
  PowerGuardStatus,
  SecurityAlert,
} from "../types/models";
import { formatBytes, formatRelativeOrDate } from "../utils/formatters";
import type { RequestSentinelAction } from "./SentinelConfirmation";

interface SecurityCenterViewProps {
  games: readonly GameProfile[];
  gpuStatus: HostGpuStatus | null;
  powerGuardStatus: PowerGuardStatus | null;
  activeSession: ActiveSessionInfo | null;
  alerts: readonly SecurityAlert[];
  onRefreshAudit: () => Promise<void>;
  onScanGameSentinel: (gameId: string) => Promise<void>;
  onRequestSentinelAction: RequestSentinelAction;
}

export function SecurityCenterView({
  games,
  gpuStatus,
  powerGuardStatus,
  activeSession,
  alerts,
  onRefreshAudit,
  onScanGameSentinel,
  onRequestSentinelAction,
}: SecurityCenterViewProps) {
  const scanTargetSelectId = useId();
  const [onlyUnresolved, setOnlyUnresolved] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [selectedScanGameId, setSelectedScanGameId] = useState<string>("");
  const [scanningSelected, setScanningSelected] = useState(false);
  const [busyAlertAction, setBusyAlertAction] = useState<string | null>(null);

  useEffect(() => {
    if (games.length === 0) {
      setSelectedScanGameId("");
      return;
    }
    if (!selectedScanGameId || !games.some((g) => g.gameId === selectedScanGameId)) {
      const firstAlertGame = games.find(
        (g) => g.securityStatus.kind === "suspiciousAlert"
      );
      setSelectedScanGameId(firstAlertGame?.gameId ?? games[0].gameId);
    }
  }, [games, selectedScanGameId]);

  const gameTitleMap = new Map(
    games.map((g) => [g.gameId, `${g.serialCode} · ${g.title}`])
  );
  const networkingGames = games.filter((g) => g.policy.networkMode === "enabled");
  const hasProfileAlert = games.some((game) => game.securityStatus.kind === "suspiciousAlert");
  const unresolvedAlerts = alerts.filter((a) => !a.resolved);
  const displayedAlerts = onlyUnresolved ? unresolvedAlerts : alerts;
  const overallStatus = unresolvedAlerts.length || hasProfileAlert
    ? "suspiciousAlert" : networkingGames.length ? "networkingEnabled" : "clean";

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefreshAudit();
    } finally {
      setRefreshing(false);
    }
  };

  const handleManualScanSelected = async () => {
    if (!selectedScanGameId || scanningSelected) return;
    setScanningSelected(true);
    try {
      await onScanGameSentinel(selectedScanGameId);
    } finally {
      setScanningSelected(false);
    }
  };

  const handleAlertQuickAction = async (
    actionKey: string,
    task: () => Promise<void>
  ) => {
    if (busyAlertAction) return;
    setBusyAlertAction(actionKey);
    try {
      await task();
    } finally {
      setBusyAlertAction(null);
    }
  };

  return (
    <div className="gv-subpage">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="gv-section-heading"><Win98ShieldIcon />安全审计中心</h1>
          <span className="gv-status-pill" data-security={overallStatus}>
            <span className="gv-status-dot" aria-hidden="true" />
            {unresolvedAlerts.length ? `${unresolvedAlerts.length} 条待处理告警` : hasProfileAlert ? "存在可疑文件" : "无待处理告警"}
          </span>
          {networkingGames.length > 0 && (
            <span className="gv-status-pill" data-security="networkingEnabled">
              <span className="gv-status-dot" aria-hidden="true" />{networkingGames.length} 部允许联网
            </span>
          )}
        </div>
        <button
          type="button"
          onClick={() => void handleRefresh()}
          disabled={refreshing}
          className="gv-action"
        >
          <Win98ScanIcon />
          <span>重新扫描审计</span>
        </button>
      </div>

      <fieldset className="w98-groupbox">
        <legend>存档仓安全哨兵</legend>
        <p>
          每次沙盒退出后自动扫描 <code>Profiles\&lt;GameID&gt;\Saves</code>，检查全部 {SUSPICIOUS_SAVE_EXTENSIONS.length} 类高危扩展名、尾部空格或句点及 ADS 流伪装，发现异常时告警并阻止自动快照。
        </p>
        <div className="w98-sunken gv-extensions" aria-label="高危扩展名">
          {SUSPICIOUS_SAVE_EXTENSIONS.map((ext) => <code key={ext}>{ext}</code>)}
        </div>
        {games.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor={scanTargetSelectId}
              className="font-medium"
            >
              单游戏巡检
            </label>
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <select
                id={scanTargetSelectId}
                name="scanTargetGameId"
                value={selectedScanGameId}
                onChange={(e) => setSelectedScanGameId(e.target.value)}
                className="gv-field flex-1 basis-48"
              >
                {games.map((g) => (
                  <option key={g.gameId} value={g.gameId}>
                    {g.serialCode} · {g.title}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={
                  scanningSelected ||
                  !selectedScanGameId ||
                  activeSession?.gameId === selectedScanGameId
                }
                onClick={() => void handleManualScanSelected()}
                className="w98-btn-default"
              >
                <Win98ScanIcon />
                <span>{scanningSelected ? "正在巡检..." : "立即扫描存档仓"}</span>
              </button>
            </div>
          </div>
        )}
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>存档仓可疑文件告警记录</legend>
        <div role="group" aria-label="筛选告警记录" className="flex flex-wrap gap-1">
          <button className="gv-action"
            type="button"
            onClick={() => setOnlyUnresolved(true)}
            aria-pressed={onlyUnresolved}
          >
            未处理 ({unresolvedAlerts.length})
          </button>
          <button className="gv-action"
            type="button"
            onClick={() => setOnlyUnresolved(false)}
            aria-pressed={!onlyUnresolved}
          >
            全部记录 ({alerts.length})
          </button>
        </div>

        {displayedAlerts.length === 0 ? (
          <div className="w98-sunken gv-audit-empty">
            {hasProfileAlert ? (
              <>
                <Win98AlertLargeIcon />
                <div className="font-bold">游戏档案仍有安全告警</div>
                <p className="text-xs text-[var(--gv-text-secondary)]">暂未读到对应记录，请刷新审计或重新扫描存档仓。</p>
              </>
            ) : (
              <>
                <Win98ShieldLargeIcon />
                <div className="font-bold">当前未检出未解决告警</div>
                <p className="text-xs text-[var(--gv-text-secondary)]">
                  可选择游戏重新扫描存档仓，核对最新状态。
                </p>
              </>
            )}
          </div>
        ) : (
          <div className="w98-sunken gv-detail-list">
            {displayedAlerts.map((alert) => {
              const isGameRunning = activeSession?.gameId === alert.gameId;
              const actionDisabled = Boolean(busyAlertAction) || isGameRunning || !gameTitleMap.has(alert.gameId);
              const rescanKey = `scan-${alert.alertId}`;

              return (
                <article
                  key={alert.alertId}
                  className="space-y-2"
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <div className="flex min-w-0 items-center gap-2">
                      <span
                        className={`gv-badge shrink-0 ${alert.resolved ? "gv-ready" : "gv-alert"}`}
                      >
                        {alert.resolved ? <Win98ShieldIcon /> : <Win98AlertIcon />}
                        {alert.resolved ? "已处置结案" : "高危告警"}
                      </span>
                      <span className="font-semibold text-sm">
                        {gameTitleMap.get(alert.gameId) ?? alert.gameId}
                      </span>
                    </div>
                    <span className="text-xs font-mono text-[var(--gv-text-secondary)]">
                      检出时间：{formatRelativeOrDate(alert.createdAt)}
                    </span>
                  </div>

                  <div className="select-text bg-[var(--gv-bg-hover)]">
                    {alert.entries.map((entry) => (
                      <div
                        key={`${alert.alertId}-${entry.relativePath}`}
                        className="flex flex-wrap items-center justify-between gap-2 px-2 py-1 font-mono"
                      >
                        <span
                          className={
                            alert.resolved
                              ? "text-[var(--gv-text-secondary)] line-through break-all"
                              : "text-[var(--gv-alert)] break-all"
                          }
                        >
                          {entry.relativePath}
                        </span>
                        <span className={`gv-badge shrink-0 ${alert.resolved ? "" : "gv-alert"}`}>
                          .{entry.extension} · {formatBytes(entry.sizeBytes)}
                        </span>
                      </div>
                    ))}
                  </div>

                  {!alert.resolved ? (
                    <div
                      data-slot={`security-alert-actions-${alert.alertId}`}
                      className="flex flex-wrap items-center justify-between gap-3 pt-1"
                    >
                      <span className="text-xs text-[var(--gv-alert)]">
                        请勿双击可疑文件。请先核对游戏和操作范围。
                      </span>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={actionDisabled}
                          onClick={() => onRequestSentinelAction(alert.gameId, "shred")}
                          className="gv-delete-button"
                        >
                          <Win98ShredIcon />
                          <span>粉碎可疑文件…</span>
                        </button>

                        <button
                          type="button"
                          disabled={actionDisabled}
                          onClick={() => onRequestSentinelAction(alert.gameId, "rollback")}
                          className="gv-action gv-action-blue"
                        >
                          <Win98RollbackIcon />
                          <span>回滚至上一份干净快照…</span>
                        </button>

                        <button
                          type="button"
                          disabled={Boolean(busyAlertAction) || isGameRunning}
                          onClick={() =>
                            void handleAlertQuickAction(rescanKey, () =>
                              onScanGameSentinel(alert.gameId)
                            )
                          }
                          className="gv-action"
                        >
                          <Win98ScanIcon />
                          <span>
                            {busyAlertAction === rescanKey
                              ? "扫描中..."
                              : "立即扫描存档仓"}
                          </span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="text-xs text-[var(--gv-safe)]">
                      该告警已标记为已解决。
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </fieldset>

      <fieldset className="w98-groupbox" aria-label="宿主机电源休眠防丢档守护状态">
        <legend>宿主机电源与休眠防丢档守护（OCuLink 双显卡链路保护）</legend>
        <div className="flex flex-wrap items-center gap-2">
          {powerGuardStatus?.listening ? <Win98MonitorIcon /> : <Win98WarningIcon />}
          <span
            className={`gv-badge ${powerGuardStatus?.listening ? "gv-ready" : "gv-warning"}`}
          >
            {powerGuardStatus?.listening
              ? "WM_POWERBROADCAST 实时监听中"
              : powerGuardStatus?.lastError
                ? "电源监听不可用"
                : "监听状态同步中"}
          </span>
        </div>
        {powerGuardStatus?.lastError ? (
          <p role="alert" className="gv-notice gv-warning break-words text-xs">
            {powerGuardStatus.listening ? "最近一次电源刷盘出现异常。" : null}
            {powerGuardStatus.lastError}。休眠或关机前请先保存游戏并结束会话。
          </p>
        ) : (
          <p className="text-xs text-[var(--gv-text-secondary)] leading-relaxed">
            实时监听 Windows 系统挂起、合盖睡眠与关机广播事件，在沙盒冻结前第一时间投递{" "}
            <code className="font-mono">flush_now.signal</code>{" "}
            强制触发增量注册表原子刷盘落袋。
          </p>
        )}

        <dl className="w98-sunken gv-power-log">
          <dt>已处理电源事件</dt>
          <dd>{powerGuardStatus ? `${powerGuardStatus.suspendEventsHandled} 次` : "—"}</dd>
          <dt>紧急刷盘 · 注册表确认</dt>
          <dd>{powerGuardStatus?.lastEmergencyFlushAt ? formatRelativeOrDate(powerGuardStatus.lastEmergencyFlushAt) : "尚无确认"}</dd>
          <dt>完整归档确认</dt>
          <dd>{powerGuardStatus?.lastCompleteFlushAt ? formatRelativeOrDate(powerGuardStatus.lastCompleteFlushAt) : "暂无"}</dd>
        </dl>
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>四大隔离防线与显卡链路</legend>
        <div className="w98-sunken gv-detail-list">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--gv-safe)]">
                <Win98ShieldIcon />
                宿主机零执行防线
              </span>
              <span className="gv-badge gv-ready">
                强制生效
              </span>
            </div>
            <p className="text-xs text-[var(--gv-text-secondary)] leading-relaxed">
              宿主机端严禁直接启动游戏目录、压缩包、安装器或存档仓内任何可执行文件，全部封闭于 Windows Sandbox。
            </p>
          </div>

          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--gv-accent-text)]">
                <Win98VaultIcon />
                一游一仓挂载隔离
              </span>
              <span className="gv-badge gv-info">
                {games.length} 独立仓
              </span>
            </div>
            <p className="text-xs text-[var(--gv-text-secondary)] leading-relaxed">
              单次会话仅映射只读 RuntimePack、当前游戏目录与专属 Profiles/&lt;ID&gt;，严禁暴露宿主机用户目录或其他游戏存档。
            </p>
          </div>

          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span
                className={`text-xs font-semibold inline-flex items-center gap-1.5 ${
                  networkingGames.length > 0 ? "text-[var(--gv-warning)]" : "text-[var(--gv-safe)]"
                }`}
              >
                <Win98GlobeIcon className="size-4" />
                联网与设备映射策略
              </span>
              <span
                className={`gv-badge ${networkingGames.length > 0 ? "gv-warning" : "gv-ready"}`}
              >
                {networkingGames.length > 0
                  ? `${networkingGames.length} 部例外联网`
                  : "全馆断网"}
              </span>
            </div>
            <p className="text-xs text-[var(--gv-text-secondary)] leading-relaxed">
              按当前游戏策略，允许剪贴板共享的有 {games.filter(g => g.policy.allowClipboard).length} 部，
              允许麦克风输入的有 {games.filter(g => g.policy.allowAudioInput).length} 部，
              允许摄像头输入的有 {games.filter(g => g.policy.allowVideoInput).length} 部。绿灯只表示未检出未解决告警、当前断网。
            </p>
          </div>

          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--gv-accent-text)]">
                <Win98MonitorIcon />
                在线显卡渲染链路
              </span>
              <span className="gv-badge gv-info">
                {gpuStatus ? (gpuStatus.hasDualGpu ? "双显卡就绪" : "单显卡在线") : "诊断暂不可用"}
              </span>
            </div>
            <div className="text-xs text-[var(--gv-text-secondary)] space-y-1">
              {gpuStatus && gpuStatus.adapters.length > 0 ? (
                gpuStatus.adapters.map((ad) => (
                  <div key={ad.name} className="truncate" title={ad.name}>
                    • {ad.isDiscrete ? "[独显] " : "[核显] "}
                    {ad.name}
                  </div>
                ))
              ) : (
                <div>{gpuStatus ? "未检测到显卡适配器。" : "显卡诊断暂不可用，可刷新重试。"}</div>
              )}
            </div>
          </div>
        </div>
      </fieldset>
    </div>
  );
}
