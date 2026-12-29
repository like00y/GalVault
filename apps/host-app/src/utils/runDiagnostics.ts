import { RUNTIME_MODULE_CATALOG } from "../constants/runtimeCatalog";
import type { RunDiagnosticsSummary, RunPhaseTimingsMs, RuntimeSetupStatus } from "../types/models";

const RUNTIME_STATUS_LABELS: Record<RuntimeSetupStatus, string> = {
  installed: "已装配",
  skipped: "已跳过",
  failed: "失败",
};

const LOCALE_STATUS_LABELS: Record<string, string> = {
  disabled: "未启用",
  applied: "已通过日语转区启动",
  fallback_x64: "目标为 x64，已回退直启",
  fallback_missing: "转区组件不可用，已回退直启",
  fallback_unknown_pe: "目标架构未知，已回退直启",
  failed: "转区启动失败",
};

const PHASE_LABELS: Record<keyof RunPhaseTimingsMs, string> = {
  runtimeSetupMs: "运行库装配",
  bridgeSetupMs: "目录桥接",
  registryImportMs: "注册表导入",
  gameRunMs: "游戏运行",
  flushArchiveMs: "刷盘归档",
  totalMs: "总耗时",
};

export function formatRunDiagnostics(report: RunDiagnosticsSummary): string {
  const runtimeLines = (report.runtimeResults ?? []).map(({ component, status, detail, elapsedMs }) => {
    const name = RUNTIME_MODULE_CATALOG.find(({ id }) => id === component)?.displayName ?? component ?? "未知组件";
    const outcome = status ? RUNTIME_STATUS_LABELS[status] ?? status : "未记录状态";
    return `- ${name}：${outcome}（${elapsedMs} 毫秒）${detail ? ` · ${detail}` : ""}`;
  });
  const timingLines = (Object.entries(PHASE_LABELS) as [keyof RunPhaseTimingsMs, string][])
    .map(([key, label]) => `- ${label}：${report.phaseTimingsMs[key]} 毫秒`);
  const localeStatus = report.leStatus && Object.hasOwn(LOCALE_STATUS_LABELS, report.leStatus)
    ? LOCALE_STATUS_LABELS[report.leStatus] : report.leStatus || "无记录";
  return [
    "最近运行诊断",
    `目标 PE 架构：${report.peArch || "未知"}`,
    `主进程退出码：${report.exitCode ?? "无记录"}`,
    `加载字体数：${report.fontsLoadedCount}`,
    `Locale Emulator：${localeStatus}`,
    `捕获注册表键数：${report.registryKeysCaptured}`,
    `同步截图文件数：${report.screenshotsSyncedCount}`,
    ...(report.archiveError ? [`归档不完整：${report.archiveError}`] : []),
    ...(report.stopFlushUnconfirmed ? ["强停前未确认注册表和存档已完整刷盘，本次已跳过自动快照。"] : []),
    "",
    "运行库装配结果",
    ...(runtimeLines.length ? runtimeLines : ["- 暂无装配记录"]),
    "",
    "阶段耗时",
    ...timingLines,
  ].join("\n");
}
