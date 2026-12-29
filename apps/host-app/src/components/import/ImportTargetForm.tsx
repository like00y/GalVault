import { Win98FolderIcon, Win98ImportIcon, Win98VaultIcon } from "../Win98Icons";
import type { ImportStorageModeChoice } from "../../types/models";

interface ImportTargetFormProps {
  titleInputId: string;
  exeInputId: string;
  tagsInputId: string;
  coverInputId: string;
  showStorageMode: boolean;
  storageMode: ImportStorageModeChoice;
  vaultPath: string;
  activeCandidates: readonly string[];
  customExeMode: boolean;
  exeRelativePath: string;
  title: string;
  tagsInput: string;
  coverImagePath: string;
  isBusy: boolean;
  onStorageModeChange: (mode: ImportStorageModeChoice) => void;
  onTitleChange: (title: string) => void;
  onToggleCustomExe: () => void;
  onExeChange: (path: string) => void;
  onTagsChange: (tags: string) => void;
  onCoverImageChange: (path: string) => void;
  onBrowseCoverImage: () => void;
}

export function ImportTargetForm({
  titleInputId, exeInputId, tagsInputId, coverInputId, showStorageMode, storageMode, vaultPath,
  activeCandidates, customExeMode, exeRelativePath, title, tagsInput, coverImagePath, isBusy,
  onStorageModeChange, onTitleChange, onToggleCustomExe, onExeChange, onTagsChange,
  onCoverImageChange, onBrowseCoverImage,
}: ImportTargetFormProps) {
  return (
    <>
      {showStorageMode && (
        <fieldset className="w98-groupbox">
          <legend>游戏本体存储模式（存档与注册表均独立收拢于保险库 Profiles 仓）</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            <button type="button" onClick={() => onStorageModeChange("managedInVault")}
              aria-pressed={storageMode === "managedInVault"} className="gv-action gv-choice">
              <Win98VaultIcon />移入保险库托管（默认推荐）
            </button>
            <button type="button" onClick={() => onStorageModeChange("externalReference")}
              aria-pressed={storageMode === "externalReference"} className="gv-action gv-choice">
              <Win98FolderIcon className="size-4" />原地引用（不搬动原文件）
            </button>
          </div>
          <p className="text-[var(--gv-text-secondary)]">
            {storageMode === "managedInVault" ? (
              <>迁入 <code>{vaultPath}\Games\&lt;ID&gt;</code> 统一纳管（同盘瞬间移动，卸载时可一键连根清理）。</>
            ) : "游戏本体保留在原磁盘目录不动，仅将存档、注册表与快照收拢在保险库独立仓内。"}
          </p>
        </fieldset>
      )}

      <fieldset className="w98-groupbox">
        <legend>游戏档案</legend>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor={titleInputId}
              className="block font-medium text-[var(--gv-text-secondary)]"
            >
              馆藏显示标题
            </label>
            <input
              id={titleInputId}
              name="title"
              type="text"
              autoFocus
              required
              value={title}
              onChange={(e) => onTitleChange(e.target.value)}
              className="gv-field w-full"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label
                htmlFor={exeInputId}
                className="font-medium text-[var(--gv-text-secondary)]"
              >
                启动主程序 (.exe 相对路径)
              </label>
              {activeCandidates.length > 0 && (
                <button
                  type="button"
                  onClick={onToggleCustomExe}
                  className="w98-btn px-2"
                >
                  {customExeMode ? "返回候选下拉" : "手动输入"}
                </button>
              )}
            </div>

            {!customExeMode && activeCandidates.length > 0 ? (
              <select
                id={exeInputId}
                name="exeRelativePath"
                value={exeRelativePath}
                onChange={(e) => onExeChange(e.target.value)}
                className="gv-field w-full font-mono"
              >
                {activeCandidates.map((exe) => (
                  <option key={exe} value={exe}>
                    {exe}
                  </option>
                ))}
              </select>
            ) : (
              <input
                id={exeInputId}
                name="exeRelativePath"
                type="text"
                required
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={exeRelativePath}
                onChange={(e) => onExeChange(e.target.value)}
                placeholder="例如：Game.exe 或 bin/Start.exe"
                className="gv-field w-full font-mono"
              />
            )}
          </div>
        </div>

        {/* 可选标签与封面 */}
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label
              htmlFor={tagsInputId}
              className="block font-medium text-[var(--gv-text-secondary)]"
            >
              分类标签（可选，空格或逗号分隔）
            </label>
            <input
              id={tagsInputId}
              name="tags"
              type="text"
              value={tagsInput}
              onChange={(e) => onTagsChange(e.target.value)}
              placeholder="例如：Galgame 悬疑 Kirikiri"
              className="gv-field w-full"
            />
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor={coverInputId}
              className="block font-medium text-[var(--gv-text-secondary)]"
            >
              自定义封面图路径（可选，留空自动提取原生图标渲染盒面）
            </label>
            <div className="flex items-center gap-2">
              <input
                id={coverInputId}
                name="coverImagePath"
                type="text"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                value={coverImagePath}
                onChange={(e) => onCoverImageChange(e.target.value)}
                placeholder="本地海报图片绝对路径或留空"
                className="gv-field flex-1 font-mono"
              />
              <button
                type="button"
                disabled={isBusy}
                onClick={onBrowseCoverImage}
                className="w98-btn"
              >
                <Win98ImportIcon />
                <span>浏览…</span>
              </button>
            </div>
          </div>
        </div>
      </fieldset>
    </>
  );
}
