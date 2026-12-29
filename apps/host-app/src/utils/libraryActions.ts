import type { AlertRollbackResult, AppSettings, FinalizeIsolatedImportResult, ShredResult } from "../types/models";
import type { tauriClient } from "../api/tauriClient";

export interface OperationNotice {
  kind: "success" | "warning" | "error";
  message: string;
}

/** 仅在界面层附带回读提示，不改动原生回执或请求。 */
export type WithRefreshWarning<T> = T & { refreshWarning?: string };

export const REFRESH_WARNING = "操作已完成，列表刷新失败，请手动刷新。";

/** 只包住已提交操作的回读。保留提交回执和清理提示，禁止把回读失败当成提交失败。 */
export async function refreshAfterCommit(refresh: () => Promise<void>): Promise<string> {
  try {
    await refresh();
    return "";
  } catch (err) {
    return REFRESH_WARNING + (err instanceof Error ? err.message : String(err));
  }
}

export function withRefreshWarning(notice: OperationNotice, warning: string): OperationNotice {
  return warning ? { kind: "warning", message: `${notice.message} ${warning}` } : notice;
}

export function describeSentinelResult(result: ShredResult | AlertRollbackResult): OperationNotice {
  const { title, securityStatus } = result.updatedProfile;
  const summary = "shreddedFiles" in result
    ? `《${title}》已粉碎 ${result.shreddedFiles.length} 个可疑文件。`
    : `《${title}》已回滚至干净快照「${result.restoredSnapshot.note || result.restoredSnapshot.fileName}」。`;
  switch (securityStatus.kind) {
    case "clean":
      return { kind: "success", message: summary + "告警已清除，已恢复翠绿断网隔离。" };
    case "networkingEnabled":
      return { kind: "warning", message: summary + "告警已清除，当前仍允许联网（琥珀黄）。" };
    case "suspiciousAlert":
      return { kind: "warning", message: summary + `仍有 ${securityStatus.count} 项可疑记录，请查看安全中心。` };
  }
}

export async function readGpuStatus(read: typeof tauriClient.getHostGpuStatus) {
  try {
    return await read();
  } catch {
    return null;
  }
}

export function loadInitialAppData(api: Pick<typeof tauriClient,
  "getAppSettings" | "listGames" | "listSecurityAlerts" | "getPowerGuardStatus" | "getHostGpuStatus"
>) {
  return {
    settings: api.getAppSettings(),
    library: Promise.all([
      api.listGames(),
      api.listSecurityAlerts(false),
      api.getPowerGuardStatus().catch(() => null),
    ]),
    gpu: readGpuStatus(() => api.getHostGpuStatus()),
  };
}

export async function scanSentinelAndRefresh<T>(
  scan: () => Promise<T>,
  refresh: (isCurrent: () => boolean) => Promise<void>,
  isVaultCurrent: () => boolean,
) {
  const result = await scan();
  const warning = isVaultCurrent() ? await refreshAfterCommit(() => refresh(isVaultCurrent)) : "";
  return { result, warning };
}

export async function discardImportStaging(
  stagingId: string,
  cancel: (stagingId: string) => Promise<void>,
  onDiscarded: () => void,
) {
  try {
    await cancel(stagingId);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`清理暂存失败：${reason}。请释放文件占用后重试关闭或清理。`);
  }
  onDiscarded();
}

export function rollbackToLatestCleanSnapshot(
  rollback: (gameId: string, snapshotId: null) => Promise<AlertRollbackResult>,
  gameId: string
) {
  return rollback(gameId, null);
}

export async function switchVaultAndReload(
  next: AppSettings,
  save: (settings: AppSettings) => Promise<AppSettings>,
  reload: (saved: AppSettings) => Promise<void>
): Promise<void> {
  const saved = await save(next);
  await reload(saved);
}
export function describeIsolatedImport(result: FinalizeIsolatedImportResult, deleteRequested: boolean) {
  const message = `《${result.title}》已成功入库（编号 ${result.serialCode}）`;
  if (result.sourceDeleted) return { kind: "success", message: `${message}，清单内的源文件已全部删除。` } as const;
  if (deleteRequested) return {
    kind: "warning",
    message: `游戏已入库，但源文件未全部删除：${result.sourceDeleteWarning || "后端未返回删除失败原因"}`,
  } as const;
  return { kind: "success", message: `${message}。` } as const;
}
