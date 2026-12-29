import {
  Win98ArchiveIcon, Win98BoxLargeIcon, Win98DiscLargeIcon, Win98FolderIcon, Win98ImportIcon,
  Win98SearchLargeIcon, Win98ShieldIcon,
} from "./Win98Icons";
import { classifyImportSourcePath } from "../types/models";

interface DropOverlayProps {
  visible: boolean;
  hoveredPathHint?: string | null;
}

export function DropOverlay({ visible, hoveredPathHint }: DropOverlayProps) {
  if (!visible) return null;

  const kind = hoveredPathHint ? classifyImportSourcePath(hoveredPathHint) : "folder";
  const Icon = kind === "archive" ? Win98ArchiveIcon : kind === "installer" ? Win98BoxLargeIcon : Win98FolderIcon;

  return (
    <div aria-live="polite" className="w98-dither-backdrop pointer-events-none fixed inset-0 z-[100] grid place-items-center p-4">
      <div className="w98-window w-full max-w-md min-w-0">
        <h2 className="w98-titlebar"><span>松开鼠标，导入游戏</span></h2>
        <div className="flex items-start gap-3 p-4">
          <Icon />
          <div className="min-w-0 space-y-2">
            <p>
              {kind === "archive"
                ? "压缩包将在断网沙盒内解压，支持分卷和密码。"
                : kind === "installer"
                  ? "安装向导将在断网沙盒内运行，安装后自动查找主程序。"
                  : "可拖入游戏目录、压缩包或安装包。"}
            </p>
            {hoveredPathHint && <p className="w98-sunken gv-path font-mono">{hoveredPathHint}</p>}
          </div>
        </div>
      </div>
    </div>
  );
}

interface EmptyShelfGuideProps {
  isFilteredOut: boolean;
  onResetFilter: () => void;
  onOpenManualImport: () => void;
  vaultPath: string;
}

export function EmptyShelfGuide({
  isFilteredOut,
  onResetFilter,
  onOpenManualImport,
  vaultPath,
}: EmptyShelfGuideProps) {
  return (
    <div className="w98-sunken flex min-h-0 flex-1">
      <section className="w98-webview-pane gv-empty-guide">
        {isFilteredOut ? <Win98SearchLargeIcon /> : <Win98DiscLargeIcon />}
        <h2>{isFilteredOut ? "没有匹配的游戏" : "把第一部游戏拖到这里"}</h2>
        <div className="w98-rainbow-line" aria-hidden="true" />
        {isFilteredOut ? (
          <>
            <p>换个关键词，或重置筛选查看全部馆藏。</p>
            <button type="button" onClick={onResetFilter} className="w98-btn-default">
              重置搜索与筛选
            </button>
          </>
        ) : (
          <>
            <p>支持游戏目录、压缩包（含分卷）和安装包</p>
            <button type="button" onClick={onOpenManualImport} className="w98-btn-default">
              <Win98ImportIcon />导入游戏
            </button>
            <div className="flex items-center gap-2">
              <Win98ShieldIcon />宿主机零执行 · 一游一仓永久存档
            </div>
            <code className="select-text break-all">{vaultPath}</code>
          </>
        )}
      </section>
    </div>
  );
}
