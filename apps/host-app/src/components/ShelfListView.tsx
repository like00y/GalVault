import { Win98PlayIcon, Win98PropsIcon, Win98StarIcon, Win98StopIcon } from "./Win98Icons";
import type { ActiveSessionInfo, GameProfile } from "../types/models";
import { formatPlayDuration, formatRelativeOrDate } from "../utils/formatters";
import { canRecoverSession, describeSessionPhase, isGameSession } from "../utils/sessionReader";
import { BoxCoverArtwork } from "./BoxCoverArtwork";
import { PlayStatusBadge } from "./PlayStatusBadge";
import { StatusDot } from "./StatusDot";

interface ShelfListViewProps {
  games: readonly GameProfile[];
  vaultPath: string;
  coverVersions: ReadonlyMap<string, number>;
  focusedIndex: number;
  onSelectIndex: (index: number) => void;
  onLaunchGame: (gameId: string) => void;
  onStopActiveGame: () => void;
  onOpenDetailDrawer: (gameId: string) => void;
  activeSession: ActiveSessionInfo | null;
}

/**
 * 紧凑列表视图（高信息密度，支持单击选中、双击行直启及行尾快捷操作）
 */
export function ShelfListView({
  games,
  vaultPath,
  coverVersions,
  focusedIndex,
  onSelectIndex,
  onLaunchGame,
  onStopActiveGame,
  onOpenDetailDrawer,
  activeSession,
}: ShelfListViewProps) {
  const isAnyRunning = Boolean(activeSession);

  return (
    <div className="gv-library-list">
      <table className="w-full table-fixed border-separate border-spacing-0 text-left text-xs">
        <thead>
          <tr>
            <th>馆藏</th>
            <th className="w-16">进度</th>
            <th className="w-24">累计时长</th>
            <th className="gv-last-played w-32">上次游玩</th>
            <th className="w-32">安全状态</th>
            <th className="w-28 text-right">快捷操作</th>
          </tr>
        </thead>
        <tbody>
          {games.map((game, idx) => {
            const isThisRunning = activeSession?.gameId === game.gameId;
            const isPlaying = isThisRunning && activeSession.phase === "running" && isGameSession(activeSession);

            return (
              <tr
                key={game.gameId}
                className="gv-library-row"
                data-selected={idx === focusedIndex}
                data-running={isPlaying}
                onClick={() => onSelectIndex(idx)}
                onDoubleClick={() => onLaunchGame(game.gameId)}
              >
                <td>
                  <div className="flex items-center gap-2">
                    <div className="gv-mini-case">
                      <BoxCoverArtwork
                        variant="mini"
                        game={game}
                        vaultPath={vaultPath}
                        coverVersion={coverVersions.get(game.gameId)}
                      />
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="truncate text-[13px] font-semibold" title={game.title}>{game.title}</span>
                        {game.isFavorite && <Win98StarIcon aria-label="已收藏" />}
                      </div>
                      <div className="truncate text-[11px] text-[var(--gv-text-secondary)]" title={game.exeRelativePath}>
                        <span className="font-mono">{game.serialCode}</span>
                        {game.storageMode.kind === "managedInVault" ? " · 保险库托管" : " · 原地引用"}
                        {game.policy.gpuMode === "autoVgpu" ? " · vGPU" : " · CPU 软渲染"}
                        {game.policy.useLocaleEmulator && " · LE 日区"}
                        {game.policy.gameDirReadOnly && " · 只读"}
                      </div>
                    </div>
                  </div>
                </td>
                <td><PlayStatusBadge status={game.playStatus} /></td>
                <td className="font-mono">{formatPlayDuration(game.totalPlaySeconds)}</td>
                <td className="gv-last-played font-mono text-[var(--gv-text-secondary)]">{formatRelativeOrDate(game.lastPlayedAt)}</td>
                <td>
                  <StatusDot status={game.securityStatus} isRunning={isPlaying} showLabel />
                </td>
                <td
                  className="text-right"
                  onClick={(e) => e.stopPropagation()}
                  onDoubleClick={(e) => e.stopPropagation()}
                >
                  <div className="inline-flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => onOpenDetailDrawer(game.gameId)}
                      aria-label={`配置 ${game.title}`}
                      title="隔离配置与快照"
                      className="gv-icon-button"
                    >
                      <Win98PropsIcon />
                    </button>
                    {isThisRunning ? (
                      <button
                        type="button"
                        onClick={onStopActiveGame}
                        disabled={!canRecoverSession(activeSession)}
                        className="w98-btn gv-session-stop"
                      >
                        <Win98StopIcon />
                        <span>{canRecoverSession(activeSession) ? "回收" : describeSessionPhase(activeSession)}</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={isAnyRunning}
                        onClick={() => {
                          onSelectIndex(idx);
                          onLaunchGame(game.gameId);
                        }}
                        className="w98-btn"
                      >
                        <Win98PlayIcon />
                        <span>启动</span>
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
