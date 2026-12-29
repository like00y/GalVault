import { Win98GridIcon, Win98WarningIcon } from "./Win98Icons";
import { useCallback, useEffect, useRef, useState } from "react";
import { tauriClient } from "../api/tauriClient";
import type { GameScreenshot } from "../types/models";
import { isVaultScreenshot, resolveScreenshotImageUrl } from "../utils/coverArt";
import { formatBytes } from "../utils/formatters";
import { createRequestSequence } from "../utils/interactionGuards";
import { NativeModal } from "./NativeModal";

interface GameScreenshotsSectionProps {
  gameId: string;
  vaultPath: string;
  sessionId: string | null;
  captureRequest: () => () => boolean;
  onListScreenshots: (vaultPath: string, gameId: string) => Promise<GameScreenshot[]>;
  onOpenDirectory: () => Promise<void>;
}

function ScreenshotImage({ src, fileName, large = false }: { src: string | null; fileName: string; large?: boolean }) {
  const [failed, setFailed] = useState(false);
  return src && !failed ? (
    <img src={src} alt={large ? fileName : ""} loading={large ? "eager" : "lazy"}
      onError={() => setFailed(true)}
      className={large ? "mx-auto max-h-[50vh] max-w-full object-contain" : "h-full w-full object-cover"} />
  ) : (
    <span className="flex h-full min-h-16 items-center justify-center gap-1.5 text-[var(--gv-text-secondary)]">
      <Win98WarningIcon />
      {large && "图片预览不可用"}
    </span>
  );
}

export function GameScreenshotsSection({ gameId, vaultPath, sessionId, captureRequest, onListScreenshots, onOpenDirectory }: GameScreenshotsSectionProps) {
  const [screenshots, setScreenshots] = useState<GameScreenshot[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [viewerError, setViewerError] = useState<string | null>(null);
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const [selectedName, setSelectedName] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const requests = useRef(createRequestSequence());
  const selectedIndex = screenshots.findIndex(({ fileName }) => fileName === selectedName);
  const selected = screenshots[selectedIndex];

  const refresh = useCallback(async () => {
    const isCurrentDrawer = captureRequest();
    const generation = requests.current.advance();
    const isCurrent = () => isCurrentDrawer() && requests.current.isCurrent(generation);
    setLoading(true);
    setError(null);
    try {
      const rows = await onListScreenshots(vaultPath, gameId);
      if (isCurrent()) setScreenshots(rows.filter((row) => isVaultScreenshot(row, vaultPath, gameId)));
    } catch (err) {
      if (isCurrent()) setError(`无法读取截图：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (isCurrent()) setLoading(false);
    }
  }, [captureRequest, gameId, onListScreenshots, vaultPath]);

  useEffect(() => { void refresh(); }, [refresh, sessionId]);

  function selectScreenshot(row?: GameScreenshot) {
    setSelectedName(row?.fileName ?? null);
    setConfirmDelete(false);
    setViewerError(null);
  }

  async function openDirectory() {
    const isCurrent = captureRequest();
    setViewerError(null);
    try {
      await onOpenDirectory();
    } catch (err) {
      if (isCurrent()) setViewerError(`暂时无法打开截图目录：${err instanceof Error ? err.message : String(err)}`);
    }
  }

  async function deleteScreenshot(row: GameScreenshot) {
    if (deleting) return;
    const isCurrent = captureRequest();
    setDeleting(true);
    setViewerError(null);
    try {
      await tauriClient.deleteGameScreenshot(gameId, row.fileName);
      if (!isCurrent()) return;
      selectScreenshot();
      setScreenshots((previous) => previous.filter(({ fileName }) => fileName !== row.fileName));
      setDeleteNotice(`已删除「${row.fileName}」。`);
      await refresh();
    } catch (err) {
      if (isCurrent()) setViewerError(`删除截图失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      if (isCurrent()) setDeleting(false);
    }
  }

  return (
    <fieldset className="w98-groupbox">
      <legend><Win98GridIcon className="mr-1 inline-block" />截图相册</legend>
      <div className="flex justify-end">
        <button type="button" disabled={loading || deleting} onClick={() => void refresh()} className="gv-action gv-action-blue">刷新截图</button>
      </div>
      <div className="w98-sunken gv-gallery" aria-busy={loading}>
        {deleteNotice && <p role="status" className="break-words text-[var(--gv-text-secondary)]">{deleteNotice}</p>}
        {error && <p role="alert" className="gv-notice gv-alert">{error}</p>}
        {screenshots.length ? (
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            {screenshots.map((row) => (
              <button key={row.fileName} type="button" disabled={deleting} onClick={() => {
                setDeleteNotice(null);
                selectScreenshot(row);
              }} className="min-w-0 overflow-hidden text-left">
                <span className="block aspect-video overflow-hidden">
                  <ScreenshotImage src={resolveScreenshotImageUrl(row, vaultPath, gameId)} fileName={row.fileName} />
                </span>
                <span className="block truncate px-1 py-1 text-xs" title={row.fileName}>{row.fileName}</span>
              </button>
            ))}
          </div>
        ) : loading ? <p>正在读取截图…</p> : !error && (
          <p className="text-[var(--gv-text-secondary)]">暂无截图。沙盒内的截图会在退出或归档时通过安全校验并同步到这里。</p>
        )}
      </div>
      {selected && (
        <NativeModal open busy={deleting} title="截图预览" maxWidthClass="max-w-3xl" onClose={() => selectScreenshot()}>
          <div className="space-y-3 text-xs">
            <div className="w98-sunken overflow-hidden">
              <ScreenshotImage key={selected.fileName} src={resolveScreenshotImageUrl(selected, vaultPath, gameId)} fileName={selected.fileName} large />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0 space-y-1">
                <p className="break-all font-medium">{selected.fileName}</p>
                <p className="text-[var(--gv-text-secondary)]">
                  {formatBytes(selected.sizeBytes)} · 拍摄时间{" "}
                  <time dateTime={selected.capturedAt}>{new Date(selected.capturedAt).toLocaleString("zh-CN")}</time>
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button type="button" disabled={deleting || confirmDelete || selectedIndex === 0}
                  onClick={() => selectScreenshot(screenshots[selectedIndex - 1])} className="gv-action">上一张</button>
                <span>{selectedIndex + 1} / {screenshots.length}</span>
                <button type="button" disabled={deleting || confirmDelete || selectedIndex === screenshots.length - 1}
                  onClick={() => selectScreenshot(screenshots[selectedIndex + 1])} className="gv-action">下一张</button>
              </div>
            </div>
            {viewerError && <p role="alert" className="gv-notice gv-alert">{viewerError}</p>}
            {confirmDelete && <p role="status" className="gv-notice gv-alert">确定永久删除「{selected.fileName}」？</p>}
            <div className="flex flex-wrap justify-end gap-2">
              {confirmDelete ? (
                <>
                  <button type="button" autoFocus disabled={deleting} onClick={() => setConfirmDelete(false)} className="w98-btn-default">保留截图</button>
                  <button type="button" disabled={deleting} onClick={() => void deleteScreenshot(selected)}
                    className="gv-delete-button">{deleting ? "正在删除…" : "确认删除"}</button>
                </>
              ) : (
                <>
                  <button type="button" onClick={() => void openDirectory()} className="gv-action">打开截图目录</button>
                  <button type="button" onClick={() => { setViewerError(null); setConfirmDelete(true); }}
                    className="gv-danger-button">删除截图</button>
                </>
              )}
            </div>
          </div>
        </NativeModal>
      )}
    </fieldset>
  );
}
