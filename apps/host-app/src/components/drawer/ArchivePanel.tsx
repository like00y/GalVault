import {
  Win98CloseIcon, Win98FolderIcon, Win98ImportIcon, Win98ListIcon,
  Win98RollbackIcon, Win98ScanIcon, Win98ShredIcon,
} from "../Win98Icons";
import type { GameProfile, GameScreenshot } from "../../types/models";
import type { GameEdit } from "../../utils/gameUpdates";
import { GameArchiveFields } from "../GameArchiveFields";
import { GameScreenshotsSection } from "../GameScreenshotsSection";
import { RunDiagnosticsCard } from "../RunDiagnosticsCard";

const directoryShortcuts = [
  { kind: "gameDir", label: "游戏目录" },
  { kind: "vaultRoot", label: "保险库根目录" },
  { kind: "gameSnapshotsDir", label: "快照目录" },
  { kind: "gameScreenshotsDir", label: "截图目录" },
] as const;

interface ArchivePanelProps {
  game: GameProfile;
  vaultPath: string;
  gameSessionId: string | null;
  isThisRunning: boolean;
  captureRequest: () => () => boolean;
  onUpdateGame: (game: GameProfile, edit: GameEdit) => Promise<GameProfile>;
  onListScreenshots: (vaultPath: string, gameId: string) => Promise<GameScreenshot[]>;
  onOpenScreenshotsDirectory: () => Promise<void>;

  updatingCover: boolean;
  refreshingVisuals: boolean;
  onBrowseCover: () => void;
  onClearCover: () => void;
  onRefreshVisuals: () => void;
  tagInputId: string;
  newTagInput: string;
  onTagChange: (tag: string) => void;
  onAddTag: () => void;
  onRemoveTag: (tag: string) => void;

  directoryError: string | null;
  savePath: string;
  savePathFeedback: string | null;
  onOpenDirectory: (kind: typeof directoryShortcuts[number]["kind"], label: string) => void;
  onCopySavePath: () => void;
  onRequestRemove: () => void;
}

export function ArchivePanel({
  game, vaultPath, gameSessionId, isThisRunning, captureRequest, onUpdateGame,
  onListScreenshots, onOpenScreenshotsDirectory,
  updatingCover, refreshingVisuals, onBrowseCover, onClearCover, onRefreshVisuals,
  tagInputId, newTagInput, onTagChange, onAddTag, onRemoveTag,
  directoryError, savePath, savePathFeedback, onOpenDirectory, onCopySavePath, onRequestRemove,
}: ArchivePanelProps) {
  return (
    <>
      <fieldset className="w98-groupbox">
        <legend>封面与原生图标</legend>
        {/* 自定义封面海报设置项 */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-[var(--gv-text-secondary)]">
              自定义封面海报
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                disabled={updatingCover}
                onClick={onBrowseCover}
                className="gv-action gv-action-blue text-xs"
              >
                <Win98ImportIcon />
                <span>浏览更换海报…</span>
              </button>
              {game.coverImagePath && (
                <button
                  type="button"
                  disabled={updatingCover}
                  onClick={onClearCover}
                  className="gv-action text-xs"
                >
                  <Win98RollbackIcon />
                  <span>恢复默认盒面</span>
                </button>
              )}
            </div>
          </div>
          <div className="w98-sunken gv-path">
            {game.coverImagePath ? (
              <span className="font-mono text-[var(--gv-text-primary)]">
                {game.coverImagePath}
              </span>
            ) : (
              <span>{game.iconPngBase64 ? "当前使用程序原生图标" : "当前使用默认光盘封面"}</span>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <div className="inline-flex items-center gap-1.5 text-xs text-[var(--gv-text-secondary)]">
            <span
              className="size-3 shrink-0 border border-[var(--gv-border-strong)]"
              style={{ backgroundColor: game.themeColorHex ?? "var(--gv-accent)" }}
            />
            <span className="font-mono">
              {game.themeColorHex ?? "默认主题色"}
            </span>
          </div>
          <button
            type="button"
            disabled={refreshingVisuals}
            onClick={onRefreshVisuals}
            className="gv-action text-xs"
          >
            <Win98ScanIcon />
            <span>
              {refreshingVisuals
                ? "正在提取图标..."
                : "重新提取原生图标与主题色"}
            </span>
          </button>
        </div>
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>档案与标签</legend>
        {/* 标签编辑（遵循 ime-safe-enter-submit：拦截输入法组词态回车） */}
        <div className="space-y-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            {game.tags.map((t) => (
              <span
                key={t}
                className="gv-badge gv-info max-w-full"
              >
                #{t}
                <button
                  type="button"
                  onClick={() => onRemoveTag(t)}
                  aria-label={`移除标签 ${t}`}
                  className="w98-win-btn"
                >
                  <Win98CloseIcon />
                </button>
              </span>
            ))}
          </div>
          <div className="flex items-center gap-1.5">
            <label htmlFor={tagInputId} className="sr-only">
              新增分类标签
            </label>
            <input
              id={tagInputId}
              name="newTag"
              type="text"
              value={newTagInput}
              onChange={(e) => onTagChange(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  if (e.nativeEvent.isComposing || e.keyCode === 229) {
                    return;
                  }
                  onAddTag();
                }
              }}
              placeholder="新增标签后按回车..."
              className="gv-field flex-1"
            />
            <button
              type="button"
              onClick={onAddTag}
              className="gv-action"
            >
              <span>添加</span>
            </button>
          </div>
        </div>
      </fieldset>

      <GameArchiveFields game={game} captureRequest={captureRequest} onUpdateGame={onUpdateGame} />

      <GameScreenshotsSection gameId={game.gameId} vaultPath={vaultPath} sessionId={gameSessionId}
        captureRequest={captureRequest} onListScreenshots={onListScreenshots}
        onOpenDirectory={onOpenScreenshotsDirectory} />

      <RunDiagnosticsCard gameId={game.gameId} sessionId={gameSessionId} captureRequest={captureRequest} />

      <fieldset className="w98-groupbox">
        <legend>宿主机目录</legend>
        <div aria-label="宿主机目录" role="group" className="flex flex-wrap gap-2">
          {directoryShortcuts.map(({ kind, label }) => (
            <button key={kind} type="button" onClick={() => onOpenDirectory(kind, label)}
              className="gv-action px-2.5 text-xs">
              <Win98FolderIcon className="size-4" />{label}
            </button>
          ))}
        </div>
        {directoryError && <p role="alert" className="break-words text-[var(--gv-alert)]">{directoryError}</p>}
        <div className="space-y-2 border-t border-[var(--gv-border)] pt-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium">存档目录</span>
            <button type="button" className="gv-action text-xs" onClick={onCopySavePath}>
              <Win98ListIcon />复制存档路径
            </button>
          </div>
          <code className="w98-sunken gv-path">{savePath}</code>
          {savePathFeedback && <p role="status">{savePathFeedback}</p>}
        </div>
      </fieldset>

      {/* 危险区域：卸载与清理 */}
      <section className="gv-notice gv-alert flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">卸载与清理</h2>
        <button
          type="button"
          disabled={isThisRunning}
          onClick={onRequestRemove}
          className="gv-danger-button"
        >
          <Win98ShredIcon />
          <span>移除游戏或清理档案…</span>
        </button>
      </section>
    </>
  );
}
