import type { VaultStorageStats } from "../types/models";

const STORAGE_PARTITIONS = [
  ["gamesBytes", "托管游戏"],
  ["profilesBytes", "游戏档案与存档"],
  ["snapshotsBytes", "存档快照"],
  ["screenshotsBytes", "截图"],
  ["coversBytes", "封面"],
  ["runtimePackBytes", "运行库"],
  ["stagingBytes", "暂存"],
  ["otherBytes", "其他"],
] as const satisfies readonly (readonly [keyof VaultStorageStats, string])[];

export function vaultStoragePartitions(stats: VaultStorageStats) {
  return STORAGE_PARTITIONS.map(([key, label]) => {
    const bytes = stats[key];
    const percent = stats.totalBytes > 0 ? Math.min(100, bytes / stats.totalBytes * 100) : 0;
    return { key, label, bytes, percent };
  });
}
