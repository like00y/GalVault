import type { KeyboardEvent } from "react";
import {
  Win98CloseIcon, Win98PlayIcon, Win98PropsIcon, Win98StarIcon, Win98StopIcon,
} from "../Win98Icons";
import type { ActiveSessionInfo, GameProfile } from "../../types/models";
import { DRAWER_TABS, type DrawerTabId } from "../../utils/drawerTabs";
import { formatLiveTimer, formatPlayDuration, formatRelativeOrDate } from "../../utils/formatters";
import { canRecoverSession, describeSessionPhase, isGameSession } from "../../utils/sessionReader";
import { BoxCoverArtwork } from "../BoxCoverArtwork";
import { StatusDot } from "../StatusDot";

interface DrawerHeaderProps {
  game: GameProfile;
  vaultPath: string;
  coverVersion?: number;
  headingId: string;
  titleInputId: string;
  editTitle: string;
  metaDirty: boolean;
  exeDirty: boolean;
  savingMeta: boolean;
  startupLocked: boolean;
  onTitleChange: (title: string) => void;
  onSaveMeta: () => void;
  onToggleFavorite: () => void;
  onClose: () => void;

  activeSession: ActiveSessionInfo | null;
  isThisRunning: boolean;
  isAnotherRunning: boolean;
  isLaunching: boolean;
  preflightChecking: boolean;
  patching: boolean;
  selectedOverride: string;
  launchDisabled: boolean;
  onLaunch: () => void;
  onStopActiveGame: () => void;

  drawerError: string | null;
  activeTab: DrawerTabId;
  savesNotice: string | null;
  onTabChange: (tab: DrawerTabId) => void;
  onTabKeyDown: (tab: DrawerTabId, event: KeyboardEvent<HTMLButtonElement>) => void;
}

export function DrawerHeader({
  game, vaultPath, coverVersion, headingId, titleInputId, editTitle, metaDirty, exeDirty, savingMeta,
  startupLocked, onTitleChange, onSaveMeta, onToggleFavorite, onClose,
  activeSession, isThisRunning, isAnotherRunning, isLaunching, preflightChecking, patching,
  selectedOverride, launchDisabled, onLaunch, onStopActiveGame,
  drawerError, activeTab, savesNotice, onTabChange, onTabKeyDown,
}: DrawerHeaderProps) {
  return (
    <header className="gv-drawer-header">
      <div className="w98-titlebar">
        <Win98PropsIcon />
        <h1 id={headingId} className="min-w-0 flex-1 truncate" title={game.title}>「{game.title}」属性</h1>
        <button type="button" autoFocus onClick={onClose} aria-label="关闭详情抽屉" className="w98-win-btn">
          <Win98CloseIcon />
        </button>
      </div>
      <div className="gv-drawer-summary">
        <div className="flex items-center gap-2">
          <div className="gv-mini-case w-12">
            <BoxCoverArtwork variant="mini" game={game} vaultPath={vaultPath} coverVersion={coverVersion} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="relative">
              <label htmlFor={titleInputId} className="sr-only">游戏标题</label>
              <input id={titleInputId} name="editTitle" type="text" className="gv-drawer-title"
                value={editTitle} title={editTitle} onChange={(e) => onTitleChange(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229 && metaDirty) {
                    e.preventDefault();
                    onSaveMeta();
                  }
                }} />
              <Win98PropsIcon className="pointer-events-none absolute top-1/2 right-2 -translate-y-1/2" />
            </div>
            <div className="mt-1 flex flex-wrap items-center gap-2 pl-1.5">
              <span className="font-mono text-xs text-[var(--gv-text-secondary)]">{game.serialCode}</span>
              <StatusDot status={game.securityStatus} showLabel
                isRunning={isThisRunning && activeSession?.phase === "running" && isGameSession(activeSession)} />
            </div>
          </div>
          <button type="button" onClick={onToggleFavorite} aria-pressed={game.isFavorite}
            aria-label={game.isFavorite ? "取消收藏" : "收藏游戏"} className="gv-action gv-favorite">
            <Win98StarIcon />
          </button>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-1 text-xs text-[var(--gv-text-secondary)]">
          <span>累计 {formatPlayDuration(game.totalPlaySeconds)} · 上次 {formatRelativeOrDate(game.lastPlayedAt)}</span>
          {metaDirty && (
            <button
              type="button"
              disabled={savingMeta}
              onClick={onSaveMeta}
              className="gv-action gv-action-blue min-h-7 text-xs"
            >
              <span>{savingMeta ? "正在保存…" : startupLocked || !exeDirty ? "保存标题" : "保存标题与路径修改"}</span>
            </button>
          )}
        </div>
        {isThisRunning && activeSession ? (
          <div className={`gv-notice flex items-center justify-between gap-2 py-2 ${activeSession.phase === "running" ? "gv-ready" : "gv-warning"}`}>
            <span className="font-semibold">{describeSessionPhase(activeSession)} · {formatLiveTimer(activeSession.elapsedSeconds)}</span>
            <button type="button" onClick={onStopActiveGame} disabled={!canRecoverSession(activeSession)}
              className="gv-danger-button">
              <Win98StopIcon />
              {activeSession.taskKind === "patchGame" ? "回收补丁沙盒" : "强制回收沙盒"}
            </button>
          </div>
        ) : (
          <button
            type="button"
            disabled={launchDisabled}
            aria-label={!selectedOverride && !isLaunching && !isAnotherRunning && !patching ? "在隔离沙盒中启动" : undefined}
            onClick={onLaunch}
            className="w98-btn-default w-full"
          >
            <Win98PlayIcon />
            <span>
              {isLaunching
                ? preflightChecking ? "正在预检…" : "正在拉起沙盒…"
                : isAnotherRunning
                  ? "其他沙盒会话运行中"
                  : patching ? "正在隔离打补丁…"
                  : selectedOverride ? "临时启动辅助程序"
                  : "在隔离沙盒中启动"}
            </span>
          </button>
        )}
        {drawerError && (
          <div
            role="alert"
            className="gv-notice gv-alert max-h-[15vh] overflow-y-auto"
          >
            {drawerError}
          </div>
        )}
      </div>
      <div className="gv-drawer-tabs" role="tablist" aria-label="游戏详情">
        {DRAWER_TABS.map(({ id, label }) => (
          <button key={id} type="button" className="w98-tab" id={`${headingId}-tab-${id}`} role="tab"
            aria-selected={activeTab === id} aria-controls={`${headingId}-panel-${id}`}
            tabIndex={activeTab === id ? 0 : -1} onClick={() => onTabChange(id)}
            onKeyDown={(event) => onTabKeyDown(id, event)}>
            {label}
            {id === "saves" && savesNotice && (
              <span className="size-2 bg-[var(--gv-alert-dot)]" title={savesNotice}>
                <span className="sr-only">{savesNotice}</span>
              </span>
            )}
          </button>
        ))}
      </div>
    </header>
  );
}
