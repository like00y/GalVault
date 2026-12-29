import type { GameProfile } from "../types/models";
import type { OperationNotice } from "../utils/libraryActions";
import { NativeModal } from "./NativeModal";

export type SentinelAction = "shred" | "rollback";

export interface SentinelDrawerFeedback {
  isCurrent: () => boolean;
  onResult: (notice: OperationNotice) => void;
}

export type RequestSentinelAction = (gameId: string, action: SentinelAction, drawer?: SentinelDrawerFeedback) => void;

interface SentinelConfirmationProps {
  game: GameProfile;
  action: SentinelAction;
  busy: boolean;
  disabled: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

/** 书架、安全中心和存档抽屉共用。只在确认后按游戏编号提交。 */
export function SentinelConfirmation({ game, action, busy, disabled, onCancel, onConfirm }: SentinelConfirmationProps) {
  const shred = action === "shred";
  const subdirs = game.policy.localSaveSubdirs ?? [];
  const external = game.storageMode.kind === "externalReference" && subdirs.length > 0;
  const verb = shred ? "粉碎" : "回滚";
  return (
    <NativeModal open title={shred ? "确认粉碎可疑文件？" : "确认回滚至上一份干净快照？"}
      onClose={onCancel} busy={busy} maxWidthClass="max-w-md">
      <div className="space-y-2 text-xs">
        <p className="font-semibold break-all">目标游戏《{game.title}》</p>
        <p>{shred
          ? "将按游戏重新扫描存档仓、截图中转仓和已配置的本体存档子目录，清除检出的全部可疑文件。范围不限于当前告警，删除后无法撤销。"
          : "将用最近一份通过检查的干净快照覆盖当前存档仓和注册表，并恢复快照记录的本体存档子目录。未备份的进度可能丢失。"}</p>
        {external && (
          <p role="alert" className="gv-notice gv-warning break-all">
            此游戏为原地引用，{verb}可能直接{shred ? "删除外部真实目录中的可疑文件" : "覆盖或移除外部真实目录中的存档"}。
            请核对本体存档子目录「{subdirs.join("」、「")}」。
          </p>
        )}
        <div className="gv-dialog-actions">
          <button type="button" className="w98-btn-default" autoFocus data-initial-focus
            disabled={busy} onClick={onCancel}>取消</button>
          <button type="button" className="gv-delete-button" disabled={busy || disabled}
            onClick={onConfirm}>{busy ? `正在${verb}…` : `确认${verb}`}</button>
        </div>
      </div>
    </NativeModal>
  );
}
