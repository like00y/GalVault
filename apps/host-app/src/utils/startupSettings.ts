import type { GameProfile, LaunchPreflightReport, SandboxPolicy } from "../types/models";

export const MEMORY_PRESETS_MB = [4096, 8192, 12288, 16384] as const;
export const MAX_LOCAL_SAVE_SUBDIRS = 8;
export const MAX_LAUNCH_ARGS = 32;
const MAX_LAUNCH_ARG_CHARS = 512;
const MAX_LAUNCH_ARGS_TOTAL_CHARS = 2048;
export const ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS = [
  "--no-sandbox", "--in-process-gpu", "--use-gl=angle", "--use-angle=d3d11", "--ignore-gpu-blocklist",
] as const;
const CONTROL_CHAR = /[\u0000-\u001f\u007f-\u009f]/;

function firstLaunchArgIssue(args: readonly string[]) {
  let total = 0;
  for (const [index, arg] of args.entries()) {
    if (index >= MAX_LAUNCH_ARGS) return { index, message: `启动参数最多允许 ${MAX_LAUNCH_ARGS} 项。` };
    const length = Array.from(arg).length;
    if (length > MAX_LAUNCH_ARG_CHARS) return { index, message: `第 ${index + 1} 项启动参数不能超过 ${MAX_LAUNCH_ARG_CHARS} 个字符。` };
    if (CONTROL_CHAR.test(arg)) return { index, message: `第 ${index + 1} 项启动参数不能包含控制字符。` };
    total += length;
    if (total > MAX_LAUNCH_ARGS_TOTAL_CHARS) return { index, message: `启动参数合计不能超过 ${MAX_LAUNCH_ARGS_TOTAL_CHARS} 个字符。` };
  }
}

export function validateLaunchArgs(args: readonly string[]): void {
  const issue = firstLaunchArgIssue(args);
  if (issue) throw new Error(issue.message);
}

export function isSandboxWeakeningLaunchArg(arg: string): boolean {
  return /^--(?:no-sandbox|disable-gpu-sandbox)(?:=|$)/i.test(arg.trim());
}

export function hasSandboxWeakeningLaunchArg(args: readonly string[]): boolean {
  return args.some(isSandboxWeakeningLaunchArg);
}

export const NETWORK_RECOMMENDATION_NOTICE = "已允许联网，仅跳过本次新增危险参数，已有参数仍生效。";

// 预览或旧版宿主可能没有这条预检警告。保留原有阻断项和其他警告。
export function withNetworkLaunchWarning(report: LaunchPreflightReport, policy?: SandboxPolicy): LaunchPreflightReport {
  const code = "networkSandboxRisk";
  if (policy?.networkMode !== "enabled" || !hasSandboxWeakeningLaunchArg(policy.launchArgs) ||
    report.warnings.some((issue) => issue.code === code)) return report;
  return {
    ...report,
    warnings: [...report.warnings, {
      code, title: "已允许联网，启动参数会削弱内部沙盒隔离",
      detail: "已有 --no-sandbox 或 --disable-gpu-sandbox 参数仍生效，可能关闭浏览器引擎或 GPU 进程的内部沙盒。建议取消启动，移除相关参数或改为断网隔离。",
    }],
  };
}

function launchArgKey(arg: string): string {
  const [name] = arg.trim().split("=", 1);
  return isSandboxWeakeningLaunchArg(arg) ? name.toLowerCase() : name;
}

export function mergeRecommendedLaunchArgs(
  existingArgs: readonly string[],
  recommendedArgs: readonly string[],
  { networkEnabled }: { networkEnabled: boolean },
) {
  // 保留用户原有顺序、重复项和参数值，只对新增项按名称去重。
  const merged = [...existingArgs];
  const names = new Set(existingArgs.map(launchArgKey));
  let skippedNoSandbox = false;
  for (const arg of recommendedArgs) {
    if (networkEnabled && isSandboxWeakeningLaunchArg(arg)) {
      skippedNoSandbox = true;
      continue;
    }
    const key = launchArgKey(arg);
    if (names.has(key)) continue;
    names.add(key);
    merged.push(arg);
  }
  const issue = firstLaunchArgIssue(merged);
  return {
    launchArgs: issue ? merged.slice(0, issue.index) : merged,
    skippedNoSandbox,
    truncatedByLimit: Boolean(issue),
  };
}

export function parseMemoryQuota(input: string): { memoryMb: number | null } {
  const value = input.trim();
  if (!value) return { memoryMb: null };
  const memoryMb = Number(value);
  if (!/^\d+$/.test(value) || memoryMb < 2048 || memoryMb > 65536) {
    throw new Error("请输入 2048 至 65536 之间的整数，单位为 MB。");
  }
  return { memoryMb };
}

export function validateLocalSaveSubdirs(subdirs: readonly string[]): string[] {
  if (subdirs.length > MAX_LOCAL_SAVE_SUBDIRS) throw new Error("本体内存档子目录最多允许 8 项。");
  const seen = new Set<string>();
  return subdirs.map((path) => {
    const parts = path.split(/[\\/]/);
    if (CONTROL_CHAR.test(path) || parts.some((part) =>
      !part.trim() || /[:<>"|?*]|[ .]$/.test(part) || /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part)
    )) {
      throw new Error("请输入有效的相对子目录，例如 savedata 或 save/slot。不能使用盘符、绝对路径或 .、.. 路径段。");
    }
    const normalized = parts.join("\\");
    const key = normalized.toLowerCase();
    if (seen.has(key)) throw new Error("此本体存档子目录已添加。");
    seen.add(key);
    return normalized;
  });
}

export function resolveGameFolder(vaultPath: string, game: Pick<GameProfile, "storageMode" | "gameId">): string {
  return game.storageMode.kind === "externalReference"
    ? game.storageMode.rootDir
    : `${vaultPath.replace(/[\\/]+$/, "")}\\Games\\${game.gameId}`;
}

function exeKey(path: string): string {
  return path.replace(/\\/g, "/").toLowerCase();
}

export function auxiliaryExeCandidates(candidates: readonly string[], mainExe: string): string[] {
  const seen = new Set([exeKey(mainExe)]);
  return candidates.filter((path) => {
    const key = exeKey(path);
    if (!key.endsWith(".exe") || seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function compareExeCandidates(before: readonly string[], after: readonly string[]) {
  const beforeKeys = new Set(before.map(exeKey));
  const afterKeys = new Set(after.map(exeKey));
  return {
    added: after.filter((path) => !beforeKeys.has(exeKey(path))),
    removed: before.filter((path) => !afterKeys.has(exeKey(path))),
  };
}
