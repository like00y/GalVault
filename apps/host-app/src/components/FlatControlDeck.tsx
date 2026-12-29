import { useLayoutEffect, useRef, useState } from "react";
import {
  Win98AlertIcon,
  Win98DiscLargeIcon,
  Win98PlayIcon,
  Win98PropsIcon,
  Win98RollbackIcon,
  Win98ScanIcon,
  Win98ShredIcon,
  Win98StarIcon,
  Win98StopIcon,
} from "./Win98Icons";
import { RTP_DISPLAY_NAMES } from "../constants/runtimeCatalog";
import type { ActiveSessionInfo, GameProfile, SecurityAlert } from "../types/models";
import {
  formatLiveTimer,
  formatPlayDuration,
  formatRelativeOrDate,
} from "../utils/formatters";
import { canRecoverSession, describeSessionPhase, isGameSession } from "../utils/sessionReader";
import { PlayStatusBadge } from "./PlayStatusBadge";
import { StatusDot } from "./StatusDot";
import type { RequestSentinelAction } from "./SentinelConfirmation";

interface FlatControlDeckProps {
  game: GameProfile | null;
  activeSession: ActiveSessionInfo | null;
  isLaunching: boolean;
  unresolvedAlertsForGame?: readonly SecurityAlert[];
  onLaunchGame: (gameId: string) => void;
  onStopActiveGame: () => void;
  onOpenDetailDrawer: (gameId: string) => void;
  onToggleFavorite: (game: GameProfile) => void;
  onScanSentinel?: (gameId: string) => Promise<void>;
  onRequestSentinelAction: RequestSentinelAction;
}

function PolicyBadges({ game }: { game: GameProfile }) {
  const { policy, detectedRtp } = game;
  return (
    <>
      {policy.networkMode === "enabled" && game.securityStatus.kind !== "networkingEnabled" && (
        <span className="gv-status-pill" data-security="networkingEnabled">单游联网</span>
      )}
      {policy.useLocaleEmulator && <span className="gv-policy-badge">LE 日区</span>}
      {policy.gpuMode === "softwareOnly" && <span className="gv-policy-badge">CPU 软渲染</span>}
      {detectedRtp && <span className="gv-policy-badge">{RTP_DISPLAY_NAMES[detectedRtp]}</span>}
      {policy.gameDirReadOnly && <span className="gv-policy-badge">本体只读</span>}
      {!policy.autoSnapshotOnExit && <span className="gv-policy-badge">自动快照关闭</span>}
      {policy.memoryMb != null && <span className="gv-policy-badge">{policy.memoryMb} MB</span>}
      {policy.launchArgs.length > 0 && <span className="gv-policy-badge">启动参数</span>}
      {policy.localSaveSubdirs.length > 0 && (
        <span className="gv-policy-badge" title={policy.localSaveSubdirs.join("、")}>本体存档目录</span>
      )}
    </>
  );
}

export function FlatControlDeck({
  game,
  activeSession,
  isLaunching,
  unresolvedAlertsForGame = [],
  onLaunchGame,
  onStopActiveGame,
  onOpenDetailDrawer,
  onToggleFavorite,
  onScanSentinel,
  onRequestSentinelAction,
}: FlatControlDeckProps) {
  const [scanning, setScanning] = useState(false);
  const pane = useRef<HTMLElement>(null);

  // 上一部作品的滚动位置不能遮住新选中作品的标题和安全提示。
  useLayoutEffect(() => {
    if (pane.current) pane.current.scrollTop = 0;
  }, [game?.gameId]);

  if (!game) {
    return null;
  }

  const isThisGameRunning = activeSession?.gameId === game.gameId;
  const isAnotherGameRunning = Boolean(activeSession && activeSession.gameId !== game.gameId);
  const isSuspiciousAlert = game.securityStatus.kind === "suspiciousAlert";

  const rescueDisabled = scanning || isThisGameRunning || isLaunching;
  const suspiciousFiles = unresolvedAlertsForGame
    .flatMap((alert) => alert.entries)
    .map(({ relativePath }) => relativePath.split(/[\\/]/).pop() || relativePath)
    .join("、");

  const scan = async () => {
    if (!onScanSentinel || rescueDisabled) return;
    setScanning(true);
    try {
      await onScanSentinel(game.gameId);
    } finally {
      setScanning(false);
    }
  };

  return (
    <section
      ref={pane}
      aria-label="当前聚焦游戏操作台"
      className="gv-deck w98-webview-pane"
      data-alert={isSuspiciousAlert}
    >
      <header className="gv-deck-heading">
        <div className="flex items-center gap-2">
          <Win98DiscLargeIcon />
          <span className="min-w-0 flex-1 font-mono">{game.serialCode}</span>
          <button
            type="button"
            onClick={() => onToggleFavorite(game)}
            aria-label={game.isFavorite ? "取消收藏" : "加入收藏"}
            aria-pressed={game.isFavorite}
            title={game.isFavorite ? "取消收藏" : "加入收藏"}
            className="w98-tool-btn gv-favorite"
          >
            <Win98StarIcon />
          </button>
        </div>
        <h2 title={game.title}>{game.title}</h2>
        <div className="w98-rainbow-line" aria-hidden="true" />
      </header>

      <div className="flex flex-wrap gap-1">
        <StatusDot
          status={game.securityStatus}
          isRunning={isThisGameRunning && activeSession.phase === "running" && isGameSession(activeSession)}
          showLabel
        />
        <PlayStatusBadge status={game.playStatus} />
      </div>
      <dl className="gv-play-data">
        <dt>累计时长</dt>
        <dd>{formatPlayDuration(game.totalPlaySeconds)}</dd>
        <dt>上次游玩</dt>
        <dd>{formatRelativeOrDate(game.lastPlayedAt)}</dd>
      </dl>
      <div className="gv-policies">
        <PolicyBadges game={game} />
      </div>

      {game.securityStatus.kind === "suspiciousAlert" && (
        <div role="alert" className="gv-sentinel">
          <div className="min-w-0 flex-1">
            <div className="font-semibold">
              <Win98AlertIcon className="mr-1 inline-block" />
              安全哨兵在存档仓检出 {game.securityStatus.count} 个可疑可执行文件或脚本
            </div>
            <div className="mt-1 truncate text-[11px] text-[var(--gv-text-secondary)]" title={suspiciousFiles}>
              宿主机已阻止执行{suspiciousFiles && ` · ${suspiciousFiles}`}
            </div>
          </div>
          <div className="gv-rescue-actions">
            <button type="button" disabled={rescueDisabled} className="gv-delete-button"
              onClick={() => onRequestSentinelAction(game.gameId, "shred")}>
              <Win98ShredIcon />
              粉碎可疑文件…
            </button>
            <button type="button" className="w98-btn" disabled={rescueDisabled}
              onClick={() => onRequestSentinelAction(game.gameId, "rollback")}>
              <Win98RollbackIcon />
              回滚至上一份干净快照…
            </button>
            {onScanSentinel && (
              <button
                type="button"
                className="w98-btn"
                disabled={rescueDisabled}
                onClick={() => void scan()}
              >
                <Win98ScanIcon />
                {scanning ? "巡检中…" : "重新巡检"}
              </button>
            )}
          </div>
        </div>
      )}
      <div className="gv-deck-actions">
        {onScanSentinel && !isSuspiciousAlert && (
          <button
            type="button"
            disabled={rescueDisabled}
            onClick={() => void scan()}
            title="立即扫描存档仓"
            aria-label={scanning ? "巡检中" : "立即扫描存档仓"}
            className="gv-web-link"
          >
            <Win98ScanIcon />
            {scanning ? "巡检中" : "立即扫描存档仓"}
          </button>
        )}
        <button
          type="button"
          onClick={() => onOpenDetailDrawer(game.gameId)}
          className="gv-web-link"
        >
          <Win98PropsIcon />
          隔离配置与快照
        </button>
      </div>

      {isThisGameRunning ? (
        <button
          type="button"
          onClick={onStopActiveGame}
          disabled={!canRecoverSession(activeSession)}
          className="w98-btn gv-session-stop gv-deck-launch"
        >
          <Win98StopIcon />
          {!canRecoverSession(activeSession) ? describeSessionPhase(activeSession) : (
            <span>
              {activeSession.taskKind === "patchGame" ? "回收补丁沙盒" : "强制回收沙盒"}
              <span className="font-mono"> ({formatLiveTimer(activeSession.elapsedSeconds)})</span>
            </span>
          )}
        </button>
      ) : (
        <button
          type="button"
          onClick={() => onLaunchGame(game.gameId)}
          disabled={isLaunching || isAnotherGameRunning}
          title={isAnotherGameRunning ? "当前已有另一个隔离沙盒实例正在运行" : "按回车或双击游戏盒直接启动"}
          className="w98-btn w98-btn-default gv-deck-launch"
        >
          <Win98PlayIcon />
          {isLaunching ? "正在预检或启动…" : isAnotherGameRunning ? "单沙盒占用中" : "隔离启动"}
        </button>
      )}
    </section>
  );
}
