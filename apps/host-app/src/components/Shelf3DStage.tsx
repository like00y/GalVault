import { useEffect, useRef, type MouseEvent, type PointerEvent, type ReactNode, type WheelEvent } from "react";
import type { ActiveSessionInfo, GameProfile } from "../types/models";
import { shouldHandleShelfItemKey } from "../utils/interactionGuards";
import { isGameSession } from "../utils/sessionReader";
import { BoxCoverArtwork } from "./BoxCoverArtwork";
import { StatusDot } from "./StatusDot";

interface Shelf3DStageProps {
  previousIcon: ReactNode;
  nextIcon: ReactNode;
  games: readonly GameProfile[];
  vaultPath: string;
  coverVersions: ReadonlyMap<string, number>;
  focusedIndex: number;
  onSelectIndex: (index: number) => void;
  onLaunchGame: (gameId: string) => void;
  activeSession: ActiveSessionInfo | null;
}

interface BoxClick {
  gameId: string;
  clientX: number;
  clientY: number;
  timeStamp: number;
}

// 焦点盒的微倾由盒底支点控制，银盘探出 60% 时整体投影约为 -173 到 174。第三列只用于出入场。
const WINDOW_RADIUS = 3;
const POSES = [
  { left: -50, right: -50, y: -4, z: 100, angle: 0 },
  { left: -298, right: 304, y: 4, z: -50, angle: 34 },
  { left: -402, right: 408, y: 10, z: -136, angle: 50 },
  { left: -546, right: 552, y: 16, z: -210, angle: 62 },
];

function coverFlowPose(diff: number) {
  const distance = Math.abs(diff);
  const { left, right, y, z, angle } = POSES[distance];
  const x = diff < 0 ? left : right;
  return {
    transform: `translate3d(calc(${x} * var(--case-unit)), calc(${y} * var(--case-unit)), calc(${z} * var(--case-unit))) rotateY(${diff > 0 ? -angle : angle}deg)`,
    zIndex: WINDOW_RADIUS + 1 - distance,
  };
}

function tiltCover(event: PointerEvent<HTMLDivElement>) {
  if (event.pointerType === "touch" || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  // 以不随微倾转动的外框为基准，指针移动只更新当前盒的 CSS 属性。
  const slot = event.currentTarget;
  const bounds = slot.getBoundingClientRect();
  const x = Math.min(1, Math.max(0, (event.clientX - bounds.left) / bounds.width));
  const y = Math.min(1, Math.max(0, (event.clientY - bounds.top) / bounds.height));
  slot.style.setProperty("--tilt-x", `${(0.5 - y) * 4}deg`);
  slot.style.setProperty("--tilt-y", `${(x - 0.5) * 8}deg`);
  slot.style.setProperty("--glare-x", `${x * 100}%`);
  slot.style.setProperty("--glare-y", `${y * 100}%`);
}

function resetTilt(slot: HTMLDivElement) {
  for (const key of ["--tilt-x", "--tilt-y", "--glare-x", "--glare-y"]) {
    slot.style.removeProperty(key);
  }
}

export function Shelf3DStage({
  previousIcon,
  nextIcon,
  games,
  vaultPath,
  coverVersions,
  focusedIndex,
  onSelectIndex,
  onLaunchGame,
  activeSession,
}: Shelf3DStageProps) {
  const slotRefs = useRef(new Map<number, HTMLDivElement>());
  const wheelAccumRef = useRef(0);
  const lastBoxClick = useRef<BoxClick | null>(null);
  const start = Math.max(0, focusedIndex - WINDOW_RADIUS);
  const visible = games.slice(start, focusedIndex + WINDOW_RADIUS + 1);

  useEffect(() => {
    const slot = slotRefs.current.get(focusedIndex);
    return () => { if (slot) resetTilt(slot); };
  }, [focusedIndex, games[focusedIndex]?.gameId]);

  const stepTo = (next: number, focusCard: boolean) => {
    if (next < 0 || next >= games.length || next === focusedIndex) return;
    onSelectIndex(next);
    if (focusCard) slotRefs.current.get(next)?.focus({ preventScroll: true });
  };

  const clearBoxClick = () => { lastBoxClick.current = null; };

  // 首击后盒子会移开，第二击按舞台上的原坐标判定，先于新落点的 onClick 处理。
  const handleClickCapture = (e: MouseEvent<HTMLDivElement>) => {
    const first = lastBoxClick.current;
    clearBoxClick();
    if (!first || e.button !== 0 || e.detail < 1 || (e.target as Element).closest("button")) return;
    const elapsed = e.timeStamp - first.timeStamp;
    const distance = Math.hypot(e.clientX - first.clientX, e.clientY - first.clientY);
    if (elapsed < 0 || elapsed > 420 || distance > 12) return;
    if (games[focusedIndex]?.gameId !== first.gameId) return;
    e.stopPropagation();
    onLaunchGame(first.gameId);
  };

  const handleBoxClick = (e: MouseEvent<HTMLDivElement>, idx: number) => {
    if (e.button !== 0) return;
    const { currentTarget: slot, detail, clientX, clientY, timeStamp } = e;
    // 延后鼠标聚焦，避免 mousedown 先选中刚滑入的盒子。新焦点由 onFocus 选中。
    if (detail >= 1 && slot !== slot.ownerDocument.activeElement) slot.focus({ preventScroll: true });
    else onSelectIndex(idx);
    if (detail >= 1) lastBoxClick.current = { gameId: games[idx].gameId, clientX, clientY, timeStamp };
  };

  const handleWheel = (e: WheelEvent<HTMLDivElement>) => {
    clearBoxClick();
    if (games.length <= 1 || e.ctrlKey) return;
    const delta = Math.abs(e.deltaX) > Math.abs(e.deltaY) ? e.deltaX : e.deltaY;
    if (!delta) return;
    wheelAccumRef.current += delta;
    if (Math.abs(wheelAccumRef.current) < 52) return;
    const next = focusedIndex + Math.sign(wheelAccumRef.current);
    wheelAccumRef.current = 0;
    const active = e.currentTarget.ownerDocument.activeElement;
    stepTo(next, Array.from(slotRefs.current.values()).some((slot) => slot === active));
  };

  return (
    <div
      className="gv-shelf-stage"
      data-count={games.length}
      onWheel={handleWheel}
      onKeyDownCapture={clearBoxClick}
      onFocusCapture={clearBoxClick}
      onClickCapture={handleClickCapture}
    >
      <div className="gv-shelf-viewport">
        <div className="gv-shelf-plank" aria-hidden="true" />
        {visible.map((game, offset) => {
          const idx = start + offset;
          const diff = idx - focusedIndex;
          const isFocused = diff === 0;
          const hidden = Math.abs(diff) === WINDOW_RADIUS;
          const isRunning = activeSession?.phase === "running"
            && activeSession.gameId === game.gameId && isGameSession(activeSession);

          return (
            <div
              key={game.gameId}
              ref={(slot) => {
                if (slot) slotRefs.current.set(idx, slot);
                else slotRefs.current.delete(idx);
              }}
              className="gv-box-slot"
              style={coverFlowPose(diff)}
              data-shelf-item={game.gameId}
              data-distance={Math.abs(diff)}
              data-running={isRunning}
              role="button"
              aria-hidden={hidden}
              aria-pressed={isFocused}
              aria-label={`${game.serialCode} ${game.title}${isFocused ? "，双击或按回车启动" : "，选择游戏"}`}
              tabIndex={hidden ? undefined : isFocused ? 0 : -1}
              onFocus={() => onSelectIndex(idx)}
              onMouseDown={(e) => { if (e.button === 0) e.preventDefault(); }}
              onClick={(e) => handleBoxClick(e, idx)}
              onKeyDown={(e) => {
                if (!shouldHandleShelfItemKey(e.nativeEvent, e.currentTarget)) return;
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  if (isFocused) onLaunchGame(game.gameId);
                  else onSelectIndex(idx);
                }
              }}
              onPointerMove={isFocused ? tiltCover : undefined}
              onPointerLeave={(e) => resetTilt(e.currentTarget)}
              onBlur={(e) => resetTilt(e.currentTarget)}
            >
              <div className="gv-box-rig" aria-hidden="true">
                <div className="gv-box-face-back" />
                <div className="gv-box-face-spine">
                  <StatusDot status={game.securityStatus} isRunning={isRunning} size="sm" />
                  <span>{game.serialCode}</span>
                </div>
                <div className="gv-box-face-right" />
                <div className="gv-box-face-top" />
                <div className="gv-box-face-bottom" />
                <BoxCoverArtwork
                  variant="stage"
                  game={game}
                  vaultPath={vaultPath}
                  coverVersion={coverVersions.get(game.gameId)}
                />
              </div>
            </div>
          );
        })}
      </div>

      <button
        type="button"
        className="w98-btn gv-stage-arrow left-4"
        disabled={focusedIndex <= 0}
        aria-label="聚焦上一部游戏"
        onClick={() => stepTo(focusedIndex - 1, true)}
      >
        {previousIcon}
      </button>
      <button
        type="button"
        className="w98-btn gv-stage-arrow right-4"
        disabled={focusedIndex >= games.length - 1}
        aria-label="聚焦下一部游戏"
        onClick={() => stepTo(focusedIndex + 1, true)}
      >
        {nextIcon}
      </button>
      <div className="gv-stage-guide">
        <span className="w98-sunken font-mono tabular-nums" aria-live="polite">
          {String(focusedIndex + 1).padStart(2, "0")} / {String(games.length).padStart(2, "0")}
        </span>
        <span>滚轮或 ← → 切换　·　双击或回车启动</span>
      </div>
    </div>
  );
}
