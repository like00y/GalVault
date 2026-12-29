import { useId, useMemo, useState, type FormEvent } from "react";
import {
  Win98AlertIcon, Win98ArchiveIcon, Win98AudioIcon, Win98CheckIcon, Win98DllIcon, Win98DotNetIcon,
  Win98EmptyCircleIcon, Win98FolderIcon, Win98FontIcon, Win98GlobeIcon, Win98ImportIcon,
  Win98MediaIcon, Win98RuntimeFolderLargeIcon, Win98ScanIcon, Win98TrashIcon, Win98WarningIcon,
} from "./Win98Icons";
import { tauriClient } from "../api/tauriClient";
import {
  ESSENTIAL_MODULES,
  RUNTIME_MODULE_CATALOG,
  type RuntimeModuleDescriptor,
  type RuntimePackStatus,
} from "../constants/runtimeCatalog";
import type {
  RuntimeDownloadProgressEvent,
  RuntimeModuleId,
  RuntimeVerificationState,
} from "../types/models";
import { formatBytes } from "../utils/formatters";
import { NativeModal } from "./NativeModal";

import type { useRuntimePack } from "../utils/useRuntimePack";

interface RuntimePackViewProps {
  vaultPath: string;
  runtime: ReturnType<typeof useRuntimePack>;
}

const MODULE_ICONS: Record<RuntimeModuleId, typeof Win98DllIcon> = {
  vcRedistDx9: Win98DllIcon,
  dotNetXna: Win98DotNetIcon,
  openAlSoft: Win98AudioIcon,
  lavFilters: Win98MediaIcon,
  localeEmulator: Win98GlobeIcon,
  notoCjkJpFonts: Win98FontIcon,
  sevenZipCli: Win98ArchiveIcon,
  adoptiumOpenJdk: Win98DllIcon,
  rpgMakerXpRtp: Win98FolderIcon,
  rpgMakerVxRtp: Win98FolderIcon,
  rpgMakerVxAceRtp: Win98FolderIcon,
};

const CATEGORY_TITLES: Record<RuntimeModuleDescriptor["category"], string> = {
  core: "核心图形、运行库与音频底座",
  media_locale: "Galgame 视频解码、日语字体与免重启转区",
  tooling: "断网沙盒拆包工具与扩展运行时",
  rtp: "历代老版 RPG Maker 标准素材库（日本官网直链 · 断网沙盒拆解）",
};

function essentialsButtonLabel(missingCount: number, statusMap: ReadonlyMap<RuntimeModuleId, RuntimePackStatus>) {
  if (missingCount) return `一键配齐常用核心环境（待补齐 ${missingCount} 项）`;
  const essentials = ESSENTIAL_MODULES.map((id) => statusMap.get(id));
  const pending = "核心环境状态待确认（请先刷新）";
  if (essentials.some((s) => !s || s.verificationState === "unknown")) return pending;
  if (essentials.some((s) => s?.verificationState === "unverifiedLocal")) return "常用核心环境已安装（含本地未校验项）";
  return essentials.every((s) => s?.verificationState === "verified" && s.installed && !s.needsDualArchUpgrade)
    ? "常用核心环境已全部配齐"
    : pending;
}

function describeVerificationBadge(state: RuntimeVerificationState | "unknown"): {
  label: string;
  className: string;
  Icon: typeof Win98CheckIcon;
} {
  switch (state) {
    case "verified":
      return {
        label: "已校验 · 官方哈希/签名通过",
        className: "gv-ready",
        Icon: Win98CheckIcon,
      };
    case "unverifiedLocal":
      return {
        label: "本地来源 · 未匹配最新官方哈希",
        className: "gv-warning",
        Icon: Win98WarningIcon,
      };
    case "corrupted":
      return {
        label: "校验异常 · 哈希不匹配",
        className: "gv-alert",
        Icon: Win98AlertIcon,
      };
    case "notInstalled":
      return {
        label: "未安装",
        className: "",
        Icon: Win98EmptyCircleIcon,
      };
    case "unknown":
      return {
        label: "状态待确认（请重试刷新）",
        className: "gv-warning",
        Icon: Win98WarningIcon,
      };
  }
}

function sandboxExtractionHint(id: RuntimeModuleId, sourceKind: "download" | "import"): string | null {
  switch (id) {
    case "vcRedistDx9":
      return "正在断网沙盒内静默提取官方 DLL，微软安装包离线验签通常需数分钟，请勿强行退出。";
    case "sevenZipCli":
      return "正在断网沙盒内静默拆解官方安装包，可能需要数分钟，请勿强行退出。";
    case "rpgMakerXpRtp":
    case "rpgMakerVxRtp":
    case "rpgMakerVxAceRtp":
      return sourceKind === "download"
        ? "正在断网沙盒内静默拆解官方 RTP 安装包，可能需要数分钟，请勿强行退出。"
        : "正在断网沙盒内静默拆解本地 RTP 安装包，可能需要数分钟，请勿强行退出。";
    default:
      return null;
  }
}

function describeProgressPhase(phase: RuntimeDownloadProgressEvent["phase"]): string {
  switch (phase) {
    case "downloading":
      return "下载中";
    case "verifying":
      return "校验签名与哈希";
    case "extracting":
      return "隔离拆解中";
    case "completed":
      return "已完成";
  }
}

export function RuntimePackView({ vaultPath, runtime }: RuntimePackViewProps) {
  const { statuses, loading, loadError, tasks, missingEssentials } = runtime;
  const { busy, progress, batchProgress, batchNotice, notice, moduleNotices } = tasks;
  const canInstallEssentials = missingEssentials.length > 0 && !missingEssentials.some((id) => busy.has(id));

  // 本地官方包隔离拆解导入弹窗态
  const [importTargetModule, setImportTargetModule] = useState<RuntimeModuleId | null>(null);
  const [localSourcePath, setLocalSourcePath] = useState("");
  const [uninstallTarget, setUninstallTarget] = useState<RuntimeModuleDescriptor | null>(null);
  const isUninstalling = uninstallTarget !== null && busy.has(uninstallTarget.id);
  const isImportingLocal = importTargetModule !== null && busy.has(importTargetModule);
  const [importModalError, setImportModalError] = useState<string | null>(null);
  const sourcePathInputId = useId();
  const importNotice = importTargetModule && moduleNotices[importTargetModule];
  const uninstallNotice = uninstallTarget && moduleNotices[uninstallTarget.id];
  const importError = importModalError ?? (importNotice?.kind === "error" ? importNotice.message : null);
  const uninstallError = uninstallNotice?.kind === "error" ? uninstallNotice.message : null;

  const categories: RuntimeModuleDescriptor["category"][] = [
    "core",
    "media_locale",
    "tooling",
    "rtp",
  ];

  const statusMap = useMemo(() => new Map(statuses?.map((item) => [item.moduleId, item])), [statuses]);

  const summary = useMemo(() => {
    let installedCount = 0;
    let totalBytes = 0;
    let corruptedCount = 0;
    for (const s of statuses ?? []) {
      if (s.verificationState === "unknown") continue;
      if (s.installed) {
        installedCount += 1;
        totalBytes += s.installedBytes;
      }
      if (s.verificationState === "corrupted") {
        corruptedCount += 1;
      }
    }
    return { installedCount, totalCount: RUNTIME_MODULE_CATALOG.length, totalBytes, corruptedCount };
  }, [statuses]);

  const openLocalImportModal = (moduleId: RuntimeModuleId) => {
    setImportTargetModule(moduleId);
    setLocalSourcePath("");
    setImportModalError(null);
  };

  const handleBrowseLocalPackage = async () => {
    if (isImportingLocal) return;
    try {
      const selected = await tauriClient.pickFileDialog(
        "runtimePackage",
        "选择本地官方运行库安装包或归档"
      );
      if (selected) {
        setLocalSourcePath(selected);
        if (importModalError) setImportModalError(null);
      }
    } catch (err) {
      setImportModalError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleConfirmLocalImport = async (e: FormEvent) => {
    e.preventDefault();
    if (!importTargetModule || isImportingLocal) return;
    const trimmedPath = localSourcePath.trim();
    if (!trimmedPath || trimmedPath.includes("..")) {
      setImportModalError("请输入合法的本地官方安装包（.zip / .exe / .msi）绝对路径。");
      return;
    }

    setImportModalError(null);
    if (await runtime.runModule(importTargetModule, "import", trimmedPath)) {
      setImportTargetModule(null);
    }
  };

  const handleUninstall = async () => {
    if (uninstallTarget && await runtime.runModule(uninstallTarget.id, "uninstall")) {
      setUninstallTarget(null);
    }
  };

  const activeImportDescriptor = useMemo(
    () =>
      importTargetModule
        ? RUNTIME_MODULE_CATALOG.find((m) => m.id === importTargetModule) ?? null
        : null,
    [importTargetModule]
  );
  const isSandboxRtpImport = activeImportDescriptor?.category === "rtp" || activeImportDescriptor?.requiresManualImport;
  // 本地导入没有下载进度事件，弹窗仅显示等待提示，不推算百分比。
  const importWaitHint = isImportingLocal && activeImportDescriptor &&
    (isSandboxRtpImport || /\.(exe|msi)$/i.test(localSourcePath.trim()))
    ? sandboxExtractionHint(activeImportDescriptor.id, "import")
    : null;
  const importStatus = importTargetModule ? statusMap.get(importTargetModule) : undefined;
  const activeImportStatus = importStatus?.verificationState === "unknown" ? undefined : importStatus;
  const uninstallStatusUnknown = uninstallTarget !== null && statusMap.get(uninstallTarget.id)?.verificationState === "unknown";

  return (
    <div className="gv-runtime">
      <section className="w98-sunken">
        <div className="w98-webview-pane gv-runtime-summary">
          <header className="gv-deck-heading">
            <Win98RuntimeFolderLargeIcon />
            <h1>运行库配件箱</h1>
            <div className="w98-rainbow-line" aria-hidden="true" />
          </header>
          <dl className="gv-play-data">
            <dt>已安装</dt><dd>{summary.installedCount} / {summary.totalCount} 项</dd>
            <dt>总占用</dt><dd>{formatBytes(summary.totalBytes)}</dd>
          </dl>
          <p>
            组件存放在只读运行库
            <code className="my-1 block select-text break-all">{vaultPath}\RuntimePack</code>
            仅在沙盒内装配，宿主机的系统目录和注册表保持不变。
          </p>
          <div data-slot="runtime-pack-global-actions" className="grid gap-2">
            <button
              type="button"
              disabled={loading || busy.size > 0}
              onClick={() => void runtime.loadStatuses().catch(() => {})}
              className="w98-btn"
            >
              <Win98ScanIcon />刷新状态
            </button>
            <button
              type="button"
              disabled={loading || !statuses || Boolean(batchProgress) || !canInstallEssentials}
              onClick={() => void runtime.installEssentials()}
              className="w98-btn-default py-2"
            >
              {batchProgress ?? essentialsButtonLabel(missingEssentials.length, statusMap)}
            </button>
          </div>

          {summary.corruptedCount > 0 && (
            <div
              role="alert"
              className="gv-notice gv-alert flex items-center gap-2.5"
            >
              <Win98WarningIcon />
              <span>
                检测到 {summary.corruptedCount} 项运行库文件校验异常（哈希不匹配或文件残缺），建议点击对应组件的「官方直链下载」或「重新导入」修复。
              </span>
            </div>
          )}

          {loadError && <div role="alert" className="gv-notice gv-alert whitespace-pre-line">{loadError}</div>}
          {[batchNotice, notice].map((item) => item && (
            <div
              key={item.moduleId ?? "batch"}
              role={item.kind === "error" ? "alert" : "status"}
              className={`gv-notice ${item.kind === "error" ? "gv-alert" : "gv-info"} whitespace-pre-line`}
            >
              {item.message}
            </div>
          ))}
        </div>
      </section>

      <div className="w98-sunken gv-runtime-list">
        {categories.map((cat) => {
          const items = RUNTIME_MODULE_CATALOG.filter((m) => m.category === cat);
          return (
            <section key={cat}>
              <h2 className="gv-list-heading">{CATEGORY_TITLES[cat]}</h2>
              {items.map((mod) => {
                const ModuleIcon = MODULE_ICONS[mod.id];
                const status = statusMap.get(mod.id);
                const verState = status?.verificationState ?? "notInstalled";
                const rt = status?.verificationState === "unknown" ? undefined : status;
                const badge = describeVerificationBadge(verState);
                const BadgeIcon = badge.Icon;
                const phase = busy.get(mod.id);
                const isBusy = Boolean(phase);
                const actionsDisabled = loading || isBusy || verState === "unknown";
                const activeProgress = progress[mod.id];
                const extracting = activeProgress?.phase === "extracting";
                const waitHint = extracting ? sandboxExtractionHint(mod.id, "download") : null;
                const installed = rt?.installed ?? false;
                const version = rt?.version ?? "待同步清单";
                const officialUrl = rt?.officialSourceUrl ?? "";
                const requiresManual = rt?.requiresManualImport ?? mod.requiresManualImport;

                return (
                  <article key={mod.id} className="gv-runtime-row">
                    <ModuleIcon />
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="text-[13px] font-bold">
                          {rt?.displayName ?? mod.displayName}
                        </h3>
                        <span
                          className={`gv-badge ${badge.className}`}
                        >
                          <BadgeIcon />
                          <span>{badge.label}</span>
                        </span>
                      </div>

                      <p className="text-xs text-[var(--gv-text-secondary)] leading-relaxed">
                        {rt?.description ?? mod.description}
                      </p>

                      {rt?.needsDualArchUpgrade && (
                        <p className="gv-notice gv-warning">
                          当前仅安装单架构 LAV 滤镜，「一键配齐」可升级为 x86 和 x64 双架构。
                        </p>
                      )}

                      {mod.category === "rtp" && !requiresManual && (
                        <p className="gv-notice gv-info">
                          闭源素材须遵循官方许可，仅用于游玩 RPG Maker 游戏。点击下载后，程序会从日本官网直链获取安装包并在断网沙盒内拆解。也可离线导入本地官方包。
                        </p>
                      )}

                      {requiresManual && (
                        <div className="gv-notice gv-warning flex items-start gap-2 text-xs">
                          <Win98WarningIcon />
                          <span>
                            闭源引擎素材遵循官方许可：请先前往日本官网下载原版安装包，再点击下方按钮在<strong>断网沙盒内隔离拆解</strong>导入。
                          </span>
                        </div>
                      )}

                      <div className="gv-runtime-properties">
                        <div><span>版本</span><code>{version}</code></div>
                        <div><span>体积</span><code>{verState === "unknown" ? "—" : installed ? formatBytes(rt?.installedBytes ?? 0) : "未安装"}</code></div>
                        <div><span>挂载子目录</span><code>RuntimePack\{rt?.subdirName ?? mod.subdirName}</code></div>
                        {rt?.manifestExpectedSha256 ? (
                          <div>
                            <span>白名单 SHA-256</span>
                            <code title={rt.manifestExpectedSha256}>
                              {rt.manifestExpectedSha256.slice(0, 12)}…{rt.manifestExpectedSha256.slice(-8)}
                            </code>
                          </div>
                        ) : !requiresManual && mod.category !== "rtp" && (
                          <div><span>白名单校验策略</span><span>动态官版 · 微软签名主体门禁</span></div>
                        )}
                        {rt?.installedSourceSha256 && (
                          <div>
                            <span>实测源 SHA-256</span>
                            <code title={rt.installedSourceSha256}
                              className={rt.manifestExpectedSha256?.toLowerCase() === rt.installedSourceSha256.toLowerCase()
                                ? "text-[var(--gv-safe)]" : undefined}>
                              {rt.installedSourceSha256.slice(0, 12)}…{rt.installedSourceSha256.slice(-8)}
                            </code>
                          </div>
                        )}
                        {officialUrl && (
                          <div>
                            <span>官方来源</span>
                            <a href={officialUrl} target="_blank" rel="noopener noreferrer" className="gv-web-link">
                              {mod.sourceVendor}
                            </a>
                          </div>
                        )}
                      </div>
                      {phase && !activeProgress && <p role="status" className="text-[var(--gv-accent-text)]">{phase}</p>}
                      {activeProgress && (
                        <div
                          role="status"
                          aria-live="polite"
                          data-slot={`runtime-module-progress-${mod.id}`}
                          className="gv-notice gv-info space-y-2"
                        >
                          <div className="flex items-center justify-between gap-2 text-xs">
                            <span className="font-semibold">
                              {describeProgressPhase(activeProgress.phase)}
                            </span>
                            <span className="font-mono text-xs text-[var(--gv-text-secondary)]">
                              {activeProgress.totalBytes !== null &&
                              activeProgress.totalBytes > 0
                                ? `${formatBytes(activeProgress.downloadedBytes)} / ${formatBytes(activeProgress.totalBytes)}`
                                : activeProgress.downloadedBytes > 0
                                  ? `已下载 ${formatBytes(activeProgress.downloadedBytes)}`
                                  : "正在连接官方源…"}
                              {activeProgress.percent !== null && (
                                <span className="ml-1.5 font-semibold text-[var(--gv-accent-text)]">
                                  {Math.round(activeProgress.percent)}%
                                </span>
                              )}
                            </span>
                          </div>
                          <progress
                            className={`gv-progress w-full block${extracting ? " gv-progress-extracting" : ""}`}
                            max={100}
                            value={
                              activeProgress.percent !== null
                                ? Math.min(100, Math.max(0, activeProgress.percent))
                                : undefined
                            }
                            aria-label={`${rt?.displayName ?? mod.displayName}：${describeProgressPhase(activeProgress.phase)}`}
                          />
                          {waitHint && <p>{waitHint}</p>}
                        </div>
                      )}

                      {/* 组件操作按钮栏 */}
                      <div
                        data-slot={`runtime-module-action-${mod.id}`}
                        className="flex flex-wrap items-center gap-2 pt-2"
                      >
                        {!requiresManual ? (
                          <button
                            type="button"
                            disabled={actionsDisabled}
                            onClick={() => void runtime.runModule(mod.id, "download")}
                            className="w98-btn"
                          >
                            <Win98GlobeIcon className="size-4" />
                            <span>
                              {isBusy
                                ? "正在处理..."
                                : !installed || verState === "corrupted"
                                  ? "官方直链下载"
                                  : "重新获取覆盖"}
                            </span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={actionsDisabled}
                            onClick={() => openLocalImportModal(mod.id)}
                            className="w98-btn"
                          >
                            <Win98ImportIcon />
                            <span>
                              {installed
                                ? "重新导入官方包"
                                : "导入本地官方包（沙盒隔离拆解）"}
                            </span>
                          </button>
                        )}

                        {!requiresManual && (
                          <button
                            type="button"
                            disabled={actionsDisabled}
                            onClick={() => openLocalImportModal(mod.id)}
                            title="从已离线下载的官方原版包导入"
                            className="gv-action gv-action-blue"
                          >
                            <Win98ImportIcon />
                            <span>离线导入</span>
                          </button>
                        )}

                        {installed && (
                          <button
                            type="button"
                            disabled={loading || isBusy}
                            onClick={() => void runtime.runModule(mod.id, "verify")}
                            className="gv-action"
                          >
                            <Win98ScanIcon />
                            <span>重新校验哈希</span>
                          </button>
                        )}
                        {installed && (
                          <button
                            type="button"
                            disabled={loading || isBusy}
                            onClick={() => setUninstallTarget(mod)}
                            className="gv-danger-button"
                          >
                            <Win98TrashIcon />
                            <span>卸载组件</span>
                          </button>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })}
            </section>
          );
        })}
      </div>

      {/* 导入本地官方包（沙盒隔离拆解）路径输入弹窗 */}
      <NativeModal
        open={Boolean(importTargetModule)}
        onClose={() => {
          if (!isImportingLocal) setImportTargetModule(null);
        }}
        title={`导入本地官方包：${activeImportDescriptor?.displayName ?? ""}`}
        subtitle="宿主机遵循零执行原则：安装程序或压缩包将在断网沙盒内隔离拆解并核验后写入 RuntimePack"
        maxWidthClass="max-w-lg"
        busy={isImportingLocal}
      >
        {activeImportDescriptor && (
          <form onSubmit={handleConfirmLocalImport} className="space-y-4 text-xs">
            <fieldset className="w98-groupbox">
              <legend>官方获取渠道与校验说明</legend>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                请仅从官方发布渠道获取原版文件（严禁使用第三方下载站或非官方改包），
                {isSandboxRtpImport
                  ? "支持官方 .zip 归档或 .exe / .msi 安装程序，将全程在一次性断网沙盒内隔离拆解并剔除可执行残留。命中官方哈希的包标为「已校验」，其他官方替代包标为「本地来源」。"
                  : "支持命中官方白名单 SHA-256 的 .zip 归档或通过官方签名核验的 .exe / .msi 安装程序，"}
                目标将归档至只读目录{" "}
                <code className="font-mono">
                  {vaultPath}\RuntimePack\{activeImportDescriptor.subdirName}
                </code>
                。
              </p>
              {activeImportStatus?.officialSourceUrl && (
                <a
                  href={activeImportStatus.officialSourceUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--gv-accent-text)] hover:underline"
                >
                  <Win98GlobeIcon className="size-4" />
                  <span>打开官方发布页面：{activeImportStatus.officialSourceUrl}</span>
                </a>
              )}
            </fieldset>

            <div className="space-y-1.5">
              <label
                htmlFor={sourcePathInputId}
                className="block font-medium text-[var(--gv-text-secondary)]"
              >
                本地官方安装包或归档绝对路径
              </label>
              <div className="flex items-center gap-2">
                <input
                  id={sourcePathInputId}
                  name="localRuntimeSourcePath"
                  type="text"
                  disabled={isImportingLocal}
                  autoFocus
                  required
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={localSourcePath}
                  onChange={(e) => {
                    setLocalSourcePath(e.target.value);
                    if (importModalError) setImportModalError(null);
                  }}
                  placeholder={
                    isSandboxRtpImport
                      ? "例如：D:\\Downloads\\vxace_rtp100.zip 或官方 Setup.exe / .msi 路径"
                      : "例如：D:\\Downloads\\official_package.zip 或官方 .exe / .msi 路径"
                  }
                  className="gv-field flex-1 font-mono"
                />
                <button
                  type="button"
                  disabled={isImportingLocal}
                  onClick={() => void handleBrowseLocalPackage()}
                  className="gv-action"
                >
                  <Win98FolderIcon className="size-4" />
                  <span>浏览…</span>
                </button>
              </div>
            </div>

            {importWaitHint && (
              <div role="status" className="gv-notice gv-info space-y-2">
                <progress className="gv-progress gv-progress-extracting w-full block" aria-label="正在隔离拆解与核验" />
                <p>{importWaitHint}</p>
              </div>
            )}

            {importError && (
              <div
                role="alert"
                className="gv-notice gv-alert"
              >
                {importError}
              </div>
            )}

            <div className="gv-dialog-actions">
              <button
                type="button"
                disabled={isImportingLocal}
                onClick={() => setImportTargetModule(null)}
                className="gv-action px-4"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={isImportingLocal}
                className="w98-btn-default"
              >
                {isImportingLocal ? "正在隔离拆解与核验..." : "确认校验导入"}
              </button>
            </div>
          </form>
        )}
      </NativeModal>

      <NativeModal
        open={uninstallTarget !== null}
        onClose={() => setUninstallTarget(null)}
        title={`卸载运行库：${uninstallTarget?.displayName ?? ""}`}
        subtitle="此操作会移除当前保险库中的组件文件，可以从官方包重新安装。"
        busy={isUninstalling}
      >
        {uninstallError && <p role="alert" className="gv-notice gv-alert">{uninstallError}</p>}
        <div className="gv-dialog-actions">
          <button type="button" disabled={isUninstalling} onClick={() => setUninstallTarget(null)} className="w98-btn-default" autoFocus>取消</button>
          <button type="button" disabled={isUninstalling || uninstallStatusUnknown} onClick={() => void handleUninstall()} className="gv-delete-button px-4">
            {isUninstalling ? "正在卸载…" : "确认卸载"}
          </button>
        </div>
      </NativeModal>
    </div>
  );
}
