import { Win98StarIcon } from "./Win98Icons";
import type { ActiveSessionInfo, GameProfile } from "../types/models";
import { formatPlayDuration } from "../utils/formatters";
import { shouldHandleShelfItemKey } from "../utils/interactionGuards";
import { isGameSession } from "../utils/sessionReader";
import { getPlayStatus, PLAY_STATUS_META } from "../utils/shelfFilter";
import { BoxCoverArtwork } from "./BoxCoverArtwork";
import { PlayStatusBadge } from "./PlayStatusBadge";
import { StatusDot } from "./StatusDot";

interface ShelfGridViewProps {
  games: readonly GameProfile[];
  vaultPath: string;
  coverVersions: ReadonlyMap<string, number>;
  focusedIndex: number;
  onSelectIndex: (index: number) => void;
  onLaunchGame: (gameId: string) => void;
  activeSession: ActiveSessionInfo | null;
}

/**
 * 平铺海报墙视图（单击聚焦联动信息栏，双击立即隔离启动）
 */
export function ShelfGridView({
  games,
  vaultPath,
  coverVersions,
  focusedIndex,
  onSelectIndex,
  onLaunchGame,
  activeSession,
}: ShelfGridViewProps) {
  return (
    <div className="gv-poster-view">
      <div className="gv-poster-grid">
        {games.map((game, idx) => {
          const isFocused = idx === focusedIndex;
          const isRunning = activeSession?.phase === "running"
            && activeSession.gameId === game.gameId && isGameSession(activeSession);

          return (
            <div
              key={game.gameId}
              role="button"
              data-shelf-item={game.gameId}
              tabIndex={0}
              onFocus={() => onSelectIndex(idx)}
              onClick={() => onSelectIndex(idx)}
              onDoubleClick={() => onLaunchGame(game.gameId)}
              onKeyDown={(e) => {
                if (!shouldHandleShelfItemKey(e.nativeEvent, e.currentTarget)) return;
                if (e.key === "Enter") {
                  e.preventDefault();
                  onLaunchGame(game.gameId);
                } else if (e.key === " ") {
                  e.preventDefault();
                  onSelectIndex(idx);
                }
              }}
              aria-label={`${game.serialCode} ${game.title}，${PLAY_STATUS_META[getPlayStatus(game.playStatus)].label}`}
              aria-pressed={isFocused}
              data-running={isRunning}
              className="gv-poster"
            >
              <div className="gv-poster-case">
                <BoxCoverArtwork
                  variant="poster"
                  game={game}
                  vaultPath={vaultPath}
                  coverVersion={coverVersions.get(game.gameId)}
                />
              </div>
              <div className="gv-poster-label">
                <StatusDot status={game.securityStatus} isRunning={isRunning} size="sm" />
                <span className="truncate" title={game.title}>{game.title}</span>
                {game.isFavorite && <Win98StarIcon aria-label="已收藏" />}
              </div>
              <div className="mt-1 flex items-center justify-center gap-1 text-xs text-[var(--gv-text-secondary)]">
                <PlayStatusBadge status={game.playStatus} />
                <span className="truncate font-mono">{formatPlayDuration(game.totalPlaySeconds)}</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
