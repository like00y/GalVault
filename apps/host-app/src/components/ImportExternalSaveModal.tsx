import { useId, useState, type FormEvent } from "react";
import { tauriClient } from "../api/tauriClient";
import type { ExternalSaveTargetSlot, GameProfile, ImportExternalSaveRequest, ImportExternalSaveResult } from "../types/models";
import { buildExternalSaveRequest, EXTERNAL_SAVE_SLOTS, LOCAL_SAVE_UNCONFIGURED } from "../utils/drawerExtras";
import { formatBytes } from "../utils/formatters";
import type { WithRefreshWarning } from "../utils/libraryActions";
import { Win98FolderIcon, Win98ShieldIcon } from "./Win98Icons";
import { NativeModal } from "./NativeModal";

interface ImportExternalSaveModalProps {
  game: GameProfile;
  unavailableReason: string | null;
  captureRequest: () => () => boolean;
  onImport: (request: ImportExternalSaveRequest) => Promise<WithRefreshWarning<ImportExternalSaveResult>>;
  onClose: () => void;
}

export function ImportExternalSaveModal({ game, unavailableReason, captureRequest, onImport, onClose }: ImportExternalSaveModalProps) {
  const sourceId = useId();
  const [sourceKind, setSourceKind] = useState<"folder" | "zip">("folder");
  const [sourcePath, setSourcePath] = useState("");
  const [slot, setSlot] = useState<ExternalSaveTargetSlot["kind"]>("appDataRoaming");
  const [relativePath, setRelativePath] = useState("");
  const [busy, setBusy] = useState<"picker" | "import" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<WithRefreshWarning<ImportExternalSaveResult> | null>(null);
  const localSaveSubdirs = game.policy.localSaveSubdirs ?? [];
  const localSaveReason = slot === "localSaveSubdir" ? (
    !localSaveSubdirs.length ? LOCAL_SAVE_UNCONFIGURED
      : game.policy.gameDirReadOnly ? "本体目录为只读，请先在启动设置中允许写入。" : null
  ) : null;

  async function pickSource() {
    if (busy || unavailableReason) return;
    const isCurrent = captureRequest();
    setBusy("picker");
    setError(null);
    try {
      const picked = sourceKind === "folder"
        ? await tauriClient.pickFolderDialog("选择外部存档文件夹")
        : await tauriClient.pickFileDialog("snapshotZip", "选择标准 ZIP 存档包");
      if (isCurrent() && picked) setSourcePath(picked);
    } catch (err) {
      if (isCurrent()) setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrent()) setBusy(null);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || result || unavailableReason || localSaveReason) return;
    const isCurrent = captureRequest();
    setError(null);
    try {
      const request = buildExternalSaveRequest(game.gameId, { kind: sourceKind, path: sourcePath }, slot, relativePath, localSaveSubdirs);
      setBusy("import");
      const imported = await onImport(request);
      if (isCurrent()) setResult(imported);
    } catch (err) {
      if (isCurrent()) setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (isCurrent()) setBusy(null);
    }
  }

  return (
    <NativeModal open busy={busy !== null} allowBackdropDismiss={false}
      onClose={onClose} title="安全导入外部存档" subtitle={game.title}>
      {result ? (
        <div className="space-y-3 text-xs">
          <div role="status" className="gv-notice gv-ready space-y-1.5 break-all">
            <p className="flex items-center gap-2 font-bold"><Win98ShieldIcon />存档已导入</p>
            <p>保护快照 <code>{result.backupSnapshotId}</code></p>
            <p>导入 {result.importedFileCount} 个文件，共 {formatBytes(result.importedBytes)}（{result.importedBytes.toLocaleString("zh-CN")} 字节）</p>
          </div>
          {result.refreshWarning && <p role="alert" className="gv-notice gv-warning break-all">{result.refreshWarning}</p>}
          <div className="gv-dialog-actions">
            <button type="button" autoFocus onClick={onClose} className="w98-btn-default">完成</button>
          </div>
        </div>
      ) : (
        <form onSubmit={(event) => void submit(event)} className="space-y-2 text-xs">
          <p className="gv-notice gv-warning">
            导入前将自动运行安全哨兵，拦截可执行文件、脚本和重解析点，并创建一份导入前保护快照。
            同名文件将被覆盖，槽位中的其他文件会保留。
          </p>
          <fieldset disabled={busy !== null || Boolean(unavailableReason)} className="w98-groupbox">
            <legend>外部存档来源与目标</legend>
            <label className="grid gap-1.5">
              <span>来源类型</span>
              <select value={sourceKind} onChange={(event) => {
                setSourceKind(event.target.value as typeof sourceKind);
                setSourcePath("");
                setError(null);
              }} className="gv-field w-full">
                <option value="folder">本地文件夹</option>
                <option value="zip">标准 .zip 存档包</option>
              </select>
            </label>
            <div className="grid gap-1.5">
              <label htmlFor={sourceId}>存档来源</label>
              <div className="flex gap-2">
                <input id={sourceId} readOnly value={sourcePath} placeholder="使用浏览按钮选择"
                  className="gv-field flex-1 font-mono" />
                <button type="button" onClick={() => void pickSource()}
                  className="w98-btn">
                  <Win98FolderIcon className="size-4" />
                  {busy === "picker" ? "正在选择…" : "浏览…"}
                </button>
              </div>
              <p className="text-[var(--gv-text-secondary)]">仅支持本地文件夹和标准 .zip，无法导入 .rar 或 .7z。</p>
            </div>
            <label className="grid gap-1.5">
              <span>目标槽位</span>
              <select value={slot} onChange={(event) => {
                setSlot(event.target.value as typeof slot);
                setRelativePath("");
                setError(null);
              }} className="gv-field w-full">
                {Object.entries(EXTERNAL_SAVE_SLOTS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
              </select>
            </label>
            {slot === "localSaveSubdir" && !localSaveReason && (
              <label className="grid gap-1.5">
                <span>本体存档子目录</span>
                <select required value={relativePath} onChange={(event) => setRelativePath(event.target.value)}
                  className="gv-field w-full">
                  <option value="">请选择已配置的子目录</option>
                  {localSaveSubdirs.map((path) => <option key={path}>{path}</option>)}
                </select>
              </label>
            )}
          </fieldset>
          {(unavailableReason || localSaveReason) && (
            <p role="status" className="gv-notice gv-warning">{unavailableReason || localSaveReason}</p>
          )}
          {error && <p role="alert" className="gv-notice gv-alert">{error}</p>}
          <div className="gv-dialog-actions">
            <button type="button" disabled={busy !== null} onClick={onClose}
              className="w98-btn">取消</button>
            <button type="submit" disabled={Boolean(busy || unavailableReason || localSaveReason || !sourcePath || (slot === "localSaveSubdir" && !relativePath))}
              className="w98-btn-default">
              {busy === "import" ? "正在校验并导入…" : "导入存档"}
            </button>
          </div>
        </form>
      )}
    </NativeModal>
  );
}
