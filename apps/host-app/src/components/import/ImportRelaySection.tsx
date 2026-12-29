import type { FormEventHandler, ReactNode } from "react";
import { Win98ArchiveIcon, Win98RightIcon } from "../Win98Icons";
import type { IsolatedImportStagingResult } from "../../types/models";
import { formatBytes } from "../../utils/formatters";

/** 只在比较时统一 Windows 路径，提交时保留暂存扫描返回的原始相对路径。 */
export function describeImportRelay(stage: IsolatedImportStagingResult) {
  const archives = stage.nestedArchiveCandidates ?? [];
  const installers = stage.nestedInstallerCandidates ?? [];
  const depth = stage.relayDepth ?? 0;
  const maxDepth = stage.maxRelayDepth ?? 5;
  const atLimit = depth >= maxDepth;
  const pathKey = (path: string) => path.replace(/\\/g, "/").toLowerCase();
  const installerPaths = new Set(installers.map(item => pathKey(item.relativePath)));
  const onlyInstallers = stage.exeCandidates.length > 0 &&
    stage.exeCandidates.every(path => installerPaths.has(pathKey(path)));
  const automatic = onlyInstallers ? [...installers, ...archives] : [...archives, ...installers];
  const files = stage.stagingFiles ?? [];
  const manualFallback = !atLimit && automatic.length === 0 && stage.exeCandidates.length === 0 && files.length > 0;
  // 后端已按体积降序排列。保留原路径与顺序，手动候选只允许尝试解压。
  const candidates = manualFallback
    ? files.map(file => ({ ...file, kind: "extractArchive" as const }))
    : automatic;
  const relayOnly = !atLimit && candidates.length > 0 && stage.exeCandidates.length === 0;
  return { depth, maxDepth, atLimit, candidates, manualFallback, relayOnly, defaultExpanded: relayOnly || onlyInstallers };
}

interface ImportRelaySectionProps {
  relay: ReturnType<typeof describeImportRelay>;
  expanded: boolean;
  selectedIndex: number;
  disabled: boolean;
  onToggle: () => void;
  onSelect: (index: number) => void;
  onSubmit: FormEventHandler<HTMLFormElement>;
  children: ReactNode;
}

export function ImportRelaySection({
  relay, expanded, selectedIndex, disabled, onToggle, onSelect, onSubmit, children,
}: ImportRelaySectionProps) {
  const { depth, maxDepth, atLimit, candidates, manualFallback, relayOnly } = relay;
  if (atLimit) {
    return (
      <div role="status" className="gv-notice gv-warning">
        <strong>已达连续隔离接力上限（{depth}/{maxDepth} 层）。</strong>
        可选择当前暂存中的主程序入库，或取消导入并清理暂存。
      </div>
    );
  }
  if (!candidates.length) return null;

  return (
    <fieldset className="w98-groupbox">
      <legend>隔离接力</legend>
      {relayOnly ? (
        <h2 className="flex items-center gap-2 font-semibold text-[var(--gv-accent-text)]">
          <Win98ArchiveIcon className="size-4" />
          {manualFallback ? "手动选择暂存文件" : "检测到内层压缩包 / 安装程序"}（当前第 {depth}/{maxDepth} 层）
        </h2>
      ) : (
        <button type="button" aria-expanded={expanded} disabled={disabled} onClick={onToggle}
          className="w98-btn w-full justify-between text-left">
          发现内层归档 / 安装程序，需要继续在沙盒内拆包或安装？
          <Win98RightIcon className={expanded ? "rotate-90" : undefined} />
        </button>
      )}
      {expanded && (
        <form onSubmit={onSubmit}>
          <fieldset disabled={disabled} className="min-w-0 space-y-3">
            <legend className="sr-only">{manualFallback ? "选择一个暂存文件尝试拆包" : "选择一个内层文件"}</legend>
            <p className="text-[var(--gv-text-secondary)] leading-relaxed">
              {manualFallback && "未自动识别到主程序或常见压缩包，可手动选择暂存文件在断网沙盒中尝试拆包。"}
              {!relayOnly && "已有游戏主程序时可直接入库，无需拆解资源包。"}
              接力成功后，新产物将替换当前暂存内容。失败时可在本层重试。
            </p>
            <div className="w98-sunken gv-detail-list max-h-48 overflow-y-auto overscroll-contain">
              {candidates.map((item, index) => (
                <label key={item.relativePath} className="flex items-center gap-2">
                  <input type="radio" name="relayCandidate" value={item.relativePath}
                    checked={selectedIndex === index} onChange={() => onSelect(index)}
                    className="shrink-0 accent-[var(--gv-accent)]" />
                  <span className="min-w-0 space-y-1">
                    <bdi className="block break-all font-mono">{item.relativePath}</bdi>
                    <span className="flex flex-wrap items-center gap-2 text-xs text-[var(--gv-text-secondary)]">
                      {"partCount" in item ? (
                        <>
                          <span className="gv-badge gv-info">{item.detectedFormat?.toUpperCase() ?? "格式未知"}</span>
                          {item.embeddedOffset !== undefined && item.embeddedOffset > 0
                            ? <span className="gv-badge gv-warning">拼接伪装包</span>
                            : item.disguisedExtension && <span className="gv-badge gv-warning">改后缀伪装</span>}
                          {item.kind === "runInstaller"
                            ? "安装程序 · " + (item.partCount - 1) + " 个伴随文件"
                            : item.partCount > 1 ? item.partCount + " 个分卷" : "单卷"}
                        </>
                      ) : <span className="gv-badge gv-info">手动尝试拆包</span>}
                      <span>{formatBytes(item.sizeBytes)}</span>
                    </span>
                  </span>
                </label>
              ))}
            </div>
            {children}
          </fieldset>
        </form>
      )}
    </fieldset>
  );
}
