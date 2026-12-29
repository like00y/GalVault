import { Win98WarningLargeIcon } from "../Win98Icons";
import type { GameProfile, SnapshotMeta } from "../../types/models";
import { formatBytes, formatRelativeOrDate } from "../../utils/formatters";
import { NativeModal } from "../NativeModal";

interface DrawerConfirmationsProps {
  game: GameProfile;
  startupLocked: boolean;
  pendingRestoreSnap: SnapshotMeta | null;
  isRestoringSnap: boolean;
  restoreLocalSaveWarning: string | null;
  restoreError: string | null;
  onCancelRestore: () => void;
  onConfirmRestore: () => void;

  pendingDeleteSnap: SnapshotMeta | null;
  isDeletingSnap: boolean;
  onCancelDelete: () => void;
  onConfirmDelete: () => void;

  confirmNetOpen: boolean;
  onCancelNetworking: () => void;
  onConfirmNetworking: () => void;

  removeModalOpen: boolean;
  isRemoving: boolean;
  deleteFilesChoice: boolean;
  onDeleteFilesChange: (deleteFiles: boolean) => void;
  onCancelRemove: () => void;
  onConfirmRemove: () => void;
}

export function DrawerConfirmations({
  game, startupLocked, pendingRestoreSnap, isRestoringSnap, restoreLocalSaveWarning, restoreError,
  onCancelRestore, onConfirmRestore, pendingDeleteSnap, isDeletingSnap, onCancelDelete, onConfirmDelete,
  confirmNetOpen, onCancelNetworking, onConfirmNetworking,
  removeModalOpen, isRemoving, deleteFilesChoice, onDeleteFilesChange, onCancelRemove, onConfirmRemove,
}: DrawerConfirmationsProps) {
  return (
    <>
      {/* 快照一键回滚二次确认弹窗（遵循 dialog 规范：安全取消按钮默认聚焦防手滑） */}
      <NativeModal
        open={Boolean(pendingRestoreSnap)}
        onClose={() => {
          if (!isRestoringSnap) onCancelRestore();
        }}
        title="确认回滚存档与注册表快照？"
        subtitle="回滚将用选定快照完整替换当前游戏的 Saves 目录与 game_hkcu.reg"
        maxWidthClass="max-w-md"
        busy={isRestoringSnap}
      >
        {pendingRestoreSnap && (
          <div className="space-y-2 text-xs">
            <fieldset className="w98-groupbox">
              <legend>回滚目标</legend>
              <div className="font-semibold">
                目标快照：{pendingRestoreSnap.note || pendingRestoreSnap.fileName}
              </div>
              <div className="w98-sunken gv-path font-mono">
                {pendingRestoreSnap.fileName} · {formatBytes(pendingRestoreSnap.sizeBytes)} ·{" "}
                {formatRelativeOrDate(pendingRestoreSnap.createdAt)}
              </div>
              <p className="pt-1 text-xs">
                若当前还有尚未备份的最新进度，建议先取消并创建一份手动快照后再执行回滚。
              </p>
            </fieldset>

            {restoreLocalSaveWarning && (
              <p className="gv-notice gv-warning">
                {restoreLocalSaveWarning}
              </p>
            )}
            {restoreError && (
              <p role="alert" className="gv-notice gv-alert">{restoreError}</p>
            )}
            <div className="gv-dialog-actions">
              <button
                type="button"
                autoFocus
                data-initial-focus
                disabled={isRestoringSnap}
                onClick={onCancelRestore}
                className="w98-btn-default"
              >
                取消
              </button>
              <button
                type="button"
                disabled={isRestoringSnap || startupLocked}
                onClick={onConfirmRestore}
                className="w98-btn"
              >
                {isRestoringSnap ? "正在回滚..." : "确认回滚至此快照"}
              </button>
            </div>
          </div>
        )}
      </NativeModal>

      {/* 删除快照二次确认弹窗 */}
      <NativeModal
        open={Boolean(pendingDeleteSnap)}
        onClose={() => {
          if (!isDeletingSnap) onCancelDelete();
        }}
        title="确认删除此存档快照？"
        subtitle="删除后该 ZIP 快照文件将从保险库移除且不可恢复"
        maxWidthClass="max-w-md"
        busy={isDeletingSnap}
      >
        {pendingDeleteSnap && (
          <div className="space-y-2 text-xs">
            <fieldset className="w98-groupbox">
              <legend>删除目标</legend>
              <div className="font-semibold">
                {pendingDeleteSnap.kind === "manual"
                  ? "手动快照（永久保留）"
                  : "自动快照"}
                ：{pendingDeleteSnap.note || pendingDeleteSnap.fileName}
              </div>
              <div className="w98-sunken gv-path font-mono">
                {pendingDeleteSnap.fileName} ({formatBytes(pendingDeleteSnap.sizeBytes)})
              </div>
            </fieldset>

            <div className="gv-dialog-actions">
              <button
                type="button"
                autoFocus
                data-initial-focus
                disabled={isDeletingSnap}
                onClick={onCancelDelete}
                className="w98-btn-default"
              >
                保留快照
              </button>
              <button
                type="button"
                disabled={isDeletingSnap}
                onClick={onConfirmDelete}
                className="gv-delete-button"
              >
                {isDeletingSnap ? "正在删除..." : "确认删除"}
              </button>
            </div>
          </div>
        )}
      </NativeModal>

      {/* 开启联网二次确认弹窗 */}
      <NativeModal
        open={confirmNetOpen}
        onClose={onCancelNetworking}
        title="开启单游戏联网权限确认"
        subtitle="GalVault 默认禁用沙盒网络，开启后游戏可以对外通信"
        maxWidthClass="max-w-md"
      >
        <div className="space-y-2 text-xs">
          <div className="gv-notice gv-warning flex items-start gap-2.5">
            <Win98WarningLargeIcon />
            <div>
              为《<strong>{game.title}</strong>》开启联网后，若无未解决告警，游戏盒将显示<strong>琥珀黄提醒灯</strong>。其他游戏的联网策略保持不变。
            </div>
          </div>

          <div className="gv-dialog-actions">
            <button
              type="button"
              autoFocus
              data-initial-focus
              onClick={onCancelNetworking}
              className="w98-btn-default"
            >
              保持断网（推荐）
            </button>
            <button
              type="button"
              disabled={startupLocked}
              onClick={onConfirmNetworking}
              className="w98-btn"
            >
              确认允许联网
            </button>
          </div>
        </div>
      </NativeModal>

      {/* 卸载与清理二选一确认弹窗 */}
      <NativeModal
        open={removeModalOpen}
        onClose={onCancelRemove}
        title={`移除《${game.title}》`}
        subtitle="请选择仅移除书架索引，或连同保险库数据一并彻底清理"
        maxWidthClass="max-w-md"
        busy={isRemoving}
      >
        <div className="space-y-2 text-xs">
          <fieldset disabled={isRemoving} className="w98-groupbox">
            <legend>移除方式</legend>
            <label className="block cursor-pointer">
              <div className="flex items-center gap-2 font-semibold">
                <input
                  type="radio"
                  name="remove-mode"
                  checked={!deleteFilesChoice}
                  onChange={() => onDeleteFilesChange(false)}
                  className="shrink-0"
                />
                <span>仅从书架移除索引（安全保留磁盘文件与存档）</span>
              </div>
            </label>

            <label className="block cursor-pointer">
              <div className="flex items-center gap-2 font-semibold text-[var(--gv-alert)]">
                <input
                  type="radio"
                  name="remove-mode"
                  checked={deleteFilesChoice}
                  onChange={() => onDeleteFilesChange(true)}
                  className="shrink-0 accent-[var(--gv-alert-dot)]"
                />
                <span>连根彻底清理保险库档案</span>
              </div>
              <p className="mt-1 pl-5 text-xs text-[var(--gv-text-secondary)] leading-relaxed">
                {game.storageMode.kind === "managedInVault"
                  ? "将永久删除保险库内的托管游戏本体目录、全部存档、注册表与快照，不可恢复。"
                  : "原地引用的外部原游戏目录将完好保留不动，仅彻底清除保险库内该游戏的专属存档仓与快照。"}
              </p>
            </label>
          </fieldset>

          <div className="gv-dialog-actions">
            <button
              type="button"
              autoFocus
              data-initial-focus
              disabled={isRemoving}
              onClick={onCancelRemove}
              className="w98-btn-default"
            >
              取消
            </button>
            <button
              type="button"
              disabled={isRemoving}
              onClick={onConfirmRemove}
              className="gv-delete-button"
            >
              {isRemoving
                ? "正在清理..."
                : deleteFilesChoice
                  ? "确认彻底清理"
                  : "确认移除索引"}
            </button>
          </div>
        </div>
      </NativeModal>
    </>
  );
}
