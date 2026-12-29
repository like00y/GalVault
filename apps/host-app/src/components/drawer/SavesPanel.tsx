import type { FormEvent } from "react";
import {
  Win98AlertIcon, Win98ArchiveIcon, Win98BoxIcon, Win98RollbackIcon,
  Win98ScanIcon, Win98ShieldIcon, Win98ShredIcon, Win98WarningIcon,
} from "../Win98Icons";
import type { SnapshotExportResult, SnapshotMeta, SuspiciousFileEntry } from "../../types/models";
import { formatBytes, formatRelativeOrDate } from "../../utils/formatters";
import type { SentinelAction } from "../SentinelConfirmation";

export type SnapshotExportFeedback = { snapshotId: string | null } & (
  { status: "pending" } | { status: "success"; result: SnapshotExportResult } | { status: "error"; message: string }
);

interface SavesPanelProps {
  isThisRunning: boolean;
  hasCoralAlert: boolean;
  suspiciousEntries: readonly SuspiciousFileEntry[];
  scanning: boolean;
  savingPolicy: boolean;
  onScan: () => void;
  onRequestSentinelAction: (action: SentinelAction) => void;

  snapshots: readonly SnapshotMeta[];
  loadingSnapshots: boolean;
  snapshotsError: string | null;
  snapshotNoteInputId: string;
  manualNoteInput: string;
  creatingSnapshot: boolean;
  onNoteChange: (note: string) => void;
  onCreateSnapshot: (event: FormEvent) => void;
  onRetrySnapshots: () => void;
  onRequestRestore: (snapshot: SnapshotMeta) => void;
  onRequestDelete: (snapshot: SnapshotMeta) => void;

  exportingSnapshot: boolean;
  exportFeedback: SnapshotExportFeedback | null;
  historyExportBlocked: string | null;
  sandboxBusyReason: string | null;
  patchUnavailable: string | null;
  onExportSnapshot: (snapshot: SnapshotMeta | null) => void;
  onImportSave: () => void;
  onPatch: () => void;
}

function SnapshotExportNotice({ feedback }: { feedback: SnapshotExportFeedback }) {
  if (feedback.status === "pending") return <p role="status">正在导出存档…</p>;
  if (feedback.status === "error") {
    return <p role="alert" className="break-words text-[var(--gv-alert)]">{feedback.message}</p>;
  }
  const { destZipPath, sizeBytes } = feedback.result;
  return <p role="status" className="break-all">已导出 {formatBytes(sizeBytes)} 到 <code>{destZipPath}</code></p>;
}

export function SavesPanel({
  isThisRunning, hasCoralAlert, suspiciousEntries, scanning, savingPolicy, onScan, onRequestSentinelAction,
  snapshots, loadingSnapshots, snapshotsError, snapshotNoteInputId, manualNoteInput, creatingSnapshot,
  onNoteChange, onCreateSnapshot, onRetrySnapshots, onRequestRestore, onRequestDelete,
  exportingSnapshot, exportFeedback, historyExportBlocked, sandboxBusyReason, patchUnavailable,
  onExportSnapshot, onImportSave, onPatch,
}: SavesPanelProps) {
  return (
    <>
      <fieldset className="w98-groupbox">
        <legend>
          {hasCoralAlert ? <Win98AlertIcon className="mr-1 inline-block" /> : <Win98ShieldIcon className="mr-1 inline-block" />}
          存档仓安全哨兵
        </legend>
        <div className="flex justify-end">
          <button
            type="button"
            disabled={scanning || isThisRunning}
            onClick={onScan}
            className="gv-action text-xs"
          >
            <Win98ScanIcon />
            <span>
              {scanning ? "正在扫描..." : "立即扫描存档仓"}
            </span>
          </button>
        </div>

        {hasCoralAlert ? (
          <div
            role="alert"
            className="gv-notice gv-alert space-y-3"
          >
            <div className="space-y-1">
              <div className="font-semibold text-[var(--gv-alert)]">
                高危拦截：存档仓内检出可疑可执行或脚本文件
              </div>
              <p className="text-xs leading-relaxed">
                请勿在宿主机上打开这些文件。确认范围后可清除可疑文件或回滚到干净快照。
              </p>
            </div>

            {suspiciousEntries.length > 0 && (
              <div className="w98-sunken gv-detail-list">
                {suspiciousEntries.map((entry) => (
                  <div
                    key={`${entry.relativePath}-${entry.detectedAt}`}
                    className="px-3 py-2 flex items-center justify-between gap-2 font-mono text-xs"
                  >
                    <span className="text-[var(--gv-alert)] break-all">{entry.relativePath}</span>
                    <span className="gv-badge gv-alert shrink-0">
                      .{entry.extension} · {formatBytes(entry.sizeBytes)}
                    </span>
                  </div>
                ))}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={scanning || isThisRunning || savingPolicy}
                onClick={() => onRequestSentinelAction("shred")}
                className="gv-delete-button"
              >
                <Win98ShredIcon />
                <span>粉碎可疑文件…</span>
              </button>
              <button
                type="button"
                disabled={scanning || isThisRunning || savingPolicy}
                onClick={() => onRequestSentinelAction("rollback")}
                className="gv-action gv-action-blue"
              >
                <Win98RollbackIcon />
                <span>回滚至上一份干净快照…</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="gv-notice gv-ready flex items-center gap-3">
            <span>沙盒退出时自动扫描存档仓。当前未检出未解决告警。</span>
          </div>
        )}
      </fieldset>

      {/* 存档快照时光机时间轴 */}
      <fieldset className="w98-groupbox">
        <legend>
          <Win98RollbackIcon className="mr-1 inline-block" />
          存档快照时光机
          {!loadingSnapshots && !snapshotsError && <span>（共 {snapshots.length} 份）</span>}
        </legend>
        <div
          data-slot="snapshot-timeline"
          className="space-y-2"
        >
          {/* 创建手动快照（填写备注，永久保留）表单 */}
          <form
            onSubmit={onCreateSnapshot}
            className="space-y-1"
          >
            <label
              htmlFor={snapshotNoteInputId}
              className="block text-xs font-medium text-[var(--gv-text-secondary)]"
            >
              手动快照永久保留，可填写备注
            </label>
            <div className="flex items-center gap-2">
              <input
                id={snapshotNoteInputId}
                name="snapshotNote"
                type="text"
                value={manualNoteInput}
                onChange={(e) => onNoteChange(e.target.value)}
                placeholder="例如：第三章关键选项分歧前留档..."
                className="gv-field flex-1"
              />
              <button
                type="submit"
                disabled={creatingSnapshot || isThisRunning}
                title={isThisRunning ? "请先停止运行中的沙盒后再创建一致性快照" : undefined}
                className="w98-btn-default"
              >
                <Win98BoxIcon />
                <span>{creatingSnapshot ? "打包中..." : "创建快照"}</span>
              </button>
            </div>
            {isThisRunning && (
              <p className="text-xs text-[var(--gv-warning)]">
                当前沙盒正在运行中，为保证存档与注册表事务一致性，请在游戏退出后再创建或回滚快照。
              </p>
            )}
          </form>

          {loadingSnapshots ? (
            <div role="status" className="py-4 text-center text-[var(--gv-text-secondary)]">
              正在读取存档快照记录...
            </div>
          ) : snapshotsError ? (
            <div className="gv-notice gv-alert space-y-2">
              <div role="alert" className="flex items-start gap-2">
                <Win98WarningIcon />
                <div className="min-w-0 space-y-1">
                  <p className="font-semibold">读取存档快照失败</p>
                  <p className="break-words">{snapshotsError}</p>
                </div>
              </div>
              <button type="button" onClick={onRetrySnapshots} className="gv-action">重试</button>
            </div>
          ) : snapshots.length === 0 ? (
            <div className="py-4 text-center space-y-1 text-[var(--gv-text-secondary)]">
              <Win98ArchiveIcon className="mx-auto size-8" />
              <div>暂无存档快照</div>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                首次完成隔离游玩退出后将自动滚动保留最近 10 份快照，也可在上方随时创建永久手动快照。
              </p>
            </div>
          ) : (
            <ol className="w98-sunken gv-detail-list">
              {snapshots.map((snap) => (
                <li
                  key={snap.snapshotId}
                  className="space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <span
                      className={snap.kind === "manual" ? "gv-badge gv-info" : "gv-badge"}
                    >
                      {snap.kind === "manual"
                        ? "手动快照（永久保留）"
                        : "自动快照（滚动保留最近 10 份）"}
                    </span>
                    <span className="font-mono text-xs text-[var(--gv-text-secondary)]">
                      {formatBytes(snap.sizeBytes)} · {formatRelativeOrDate(snap.createdAt)}
                    </span>
                  </div>

                  {snap.note && (
                    <div className="text-xs font-medium text-[var(--gv-text-primary)]">
                      {snap.note}
                    </div>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-1">
                    <span className="min-w-0 flex-1 basis-32 select-text break-all font-mono text-xs text-[var(--gv-text-secondary)]">
                      {snap.fileName}
                    </span>
                    <div className="flex flex-wrap items-center gap-1">
                      <button type="button" disabled={exportingSnapshot || Boolean(historyExportBlocked)}
                        title={historyExportBlocked ?? undefined}
                        aria-label={`导出快照 ${snap.note || snap.fileName}`}
                        onClick={() => onExportSnapshot(snap)} className="gv-action px-2 text-xs">导出 ZIP</button>
                      <button
                        type="button"
                        disabled={isThisRunning}
                        onClick={() => onRequestRestore(snap)}
                        className="gv-action gv-action-blue px-2.5 text-xs"
                      >
                        <Win98RollbackIcon />
                        <span>一键回滚</span>
                      </button>
                      <button
                        type="button"
                        disabled={isThisRunning}
                        onClick={() => onRequestDelete(snap)}
                        aria-label={`删除快照 ${snap.note || snap.fileName}`}
                        className="gv-danger-button px-2.5 text-xs"
                      >
                        <Win98ShredIcon />
                        <span>删除</span>
                      </button>
                    </div>
                  </div>
                  {exportFeedback?.snapshotId === snap.snapshotId && <SnapshotExportNotice feedback={exportFeedback} />}
                </li>
              ))}
            </ol>
          )}
        </div>
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>存档迁移与补丁</legend>
        <div className="flex flex-wrap gap-2">
          <button type="button" disabled={exportingSnapshot || Boolean(sandboxBusyReason)}
            onClick={() => onExportSnapshot(null)} className="gv-action">导出当前存档 ZIP</button>
          <button type="button" disabled={exportingSnapshot || Boolean(sandboxBusyReason)}
            onClick={onImportSave} className="gv-action gv-action-blue">导入外部存档</button>
        </div>
        {sandboxBusyReason && (
          <p className="text-[var(--gv-text-secondary)]">实时导出与外部导入暂不可用。{sandboxBusyReason}</p>
        )}
        {exportFeedback?.snapshotId === null && <SnapshotExportNotice feedback={exportFeedback} />}
        <div className="space-y-2 border-t border-[var(--gv-border)] pt-3">
          <p className="text-[var(--gv-text-secondary)]">补丁将在断网沙盒内应用到游戏本体。</p>
          <button type="button" disabled={Boolean(patchUnavailable)} onClick={onPatch}
            className="gv-action gv-action-blue">
            安全打补丁
          </button>
          {patchUnavailable && <p className="text-[var(--gv-text-secondary)]">{patchUnavailable}</p>}
        </div>
      </fieldset>
    </>
  );
}
