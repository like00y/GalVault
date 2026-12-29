import { useCallback, useEffect, useRef, useState } from "react";
import { tauriClient } from "../api/tauriClient";
import { ESSENTIAL_MODULES, RUNTIME_MODULE_CATALOG, runtimeModuleNeedsPreparation, type RuntimePackStatus } from "../constants/runtimeCatalog";
import type { RuntimeModuleId } from "../types/models";
import { createRuntimeTasks, uninstallRuntimeWithRefresh, type RuntimeTasks } from "./runtimeTasks";

function essentialModuleIssue(status: RuntimePackStatus | undefined): string | null {
  if (!status || status.verificationState === "unknown") return "组件状态待确认";
  if (status.verificationState === "corrupted") return "完整性校验异常，哈希不匹配或文件残缺";
  if (!status.installed || status.verificationState === "notInstalled") return "组件未安装";
  if (status.needsDualArchUpgrade) return "仍缺少双架构组件";
  return status.verificationState === "verified" ? null : "未能确认官方哈希或签名";
}

const errorMessage = (err: unknown) => err instanceof Error ? err.message : String(err);
const downloadUsesSandbox = (id: RuntimeModuleId) =>
  id === "vcRedistDx9" || id === "sevenZipCli" ||
  id === "rpgMakerXpRtp" || id === "rpgMakerVxRtp" || id === "rpgMakerVxAceRtp";

export function useRuntimePack(
  vaultPath: string,
  generation: () => number,
  canStart: () => boolean,
  notify: (kind: "success" | "error", message: string) => void,
) {
  const [tasks, setTasks] = useState<RuntimeTasks>();
  const [taskStore] = useState(() => createRuntimeTasks(setTasks));
  const isSandboxBusy = useCallback(() => taskStore.current().sandboxBusy, [taskStore]);
  const [statuses, setStatuses] = useState<RuntimePackStatus[]>();
  const statusesRef = useRef(statuses);
  const versionsRef = useRef<Map<RuntimeModuleId, number>>(new Map());
  const [loading, setLoading] = useState(false);
  const loadingRef = useRef(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const applyStatuses = useCallback((next: RuntimePackStatus[] | undefined) => {
    statusesRef.current = next;
    setStatuses(next);
  }, []);

  const reset = useCallback(() => {
    taskStore.reset();
    versionsRef.current.clear();
    applyStatuses(undefined);
    loadingRef.current = false;
    setLoading(false);
    setLoadError(null);
  }, [applyStatuses, taskStore]);

  const refreshStatuses = useCallback(async (isCurrent: () => boolean) => {
    if (!isCurrent()) return;
    const beforeVersions = new Map(versionsRef.current);
    const next = await tauriClient.listRuntimePackStatus();
    if (!isCurrent()) return;
    // 全量回读不递增序号，只有单项确认的写入才能挡住并发回读。
    const merged = new Map<RuntimeModuleId, RuntimePackStatus>(next.map((entry) => [entry.moduleId, entry]));
    for (const entry of statusesRef.current ?? []) {
      if (versionsRef.current.get(entry.moduleId) !== beforeVersions.get(entry.moduleId)) {
        merged.set(entry.moduleId, entry);
      }
    }
    applyStatuses([...merged.values()]);
    return merged;
  }, [applyStatuses]);

  const loadStatuses = useCallback(async () => {
    if (loadingRef.current || taskStore.current().busy.size) return;
    const requested = generation();
    loadingRef.current = true;
    setLoading(true);
    setLoadError(null);
    try {
      await refreshStatuses(() => generation() === requested);
    } catch (err) {
      if (generation() === requested) setLoadError(errorMessage(err));
      throw err;
    } finally {
      if (generation() === requested) {
        loadingRef.current = false;
        setLoading(false);
      }
    }
  }, [generation, refreshStatuses, taskStore]);

  useEffect(() => {
    const requested = generation();
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void tauriClient.subscribeRuntimeDownloadProgress((event) => {
      if (!disposed && generation() === requested) taskStore.progress(event);
    }).then((cleanup) => {
      if (disposed) cleanup();
      else unlisten = cleanup;
    }).catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [generation, taskStore, vaultPath]);

  const upsert = (status: RuntimePackStatus) => {
    versionsRef.current.set(status.moduleId, (versionsRef.current.get(status.moduleId) ?? 0) + 1);
    const previous = statusesRef.current ?? [];
    applyStatuses(previous.some((entry) => entry.moduleId === status.moduleId)
      ? previous.map((entry) => entry.moduleId === status.moduleId ? status : entry)
      : [...previous, status]);
  };

  const runModule = async (id: RuntimeModuleId, action: "download" | "verify" | "import" | "uninstall", source = "") => {
    if (!canStart() || loadingRef.current) return false;
    if (statusesRef.current?.some((entry) => entry.moduleId === id && entry.verificationState === "unknown")) return false;
    const requested = generation();
    const labels = { download: "下载", verify: "校验", import: "隔离拆解与核验", uninstall: "卸载" };
    const phase = labels[action];
    const entry = RUNTIME_MODULE_CATALOG.find((entry) => entry.id === id);
    const name = entry?.displayName ?? id;
    const usesSandbox = action === "uninstall" ||
      (action === "download" && downloadUsesSandbox(id)) ||
      (action === "import" && (downloadUsesSandbox(id) || Boolean(entry?.requiresManualImport) || /\.(exe|msi)$/i.test(source)));
    const task = taskStore.begin([id], `正在${phase}…`, false, usesSandbox);
    if (!task) return false;
    const isCurrent = () => generation() === requested && task.isCurrent();
    setLoadError(null);
    const finish = (kind: "success" | "error", message: string) => {
      task.finish({ kind, message, moduleId: id });
      notify(kind, message);
    };
    const refreshUninstalled = async () => {
      if (!isCurrent()) return;
      const beforeVersion = versionsRef.current.get(id);
      const canApply = () => isCurrent() && versionsRef.current.get(id) === beforeVersion;
      try {
        const target = (await tauriClient.listRuntimePackStatus()).find((entry) => entry.moduleId === id);
        if (!target) throw new Error(`列表中缺少「${name}」`);
        if (canApply()) upsert(target);
      } catch (err) {
        if (!canApply()) return;
        upsert({ moduleId: id, verificationState: "unknown" });
        setLoadError(`卸载后读取运行库状态失败：${errorMessage(err)}`);
      }
    };
    try {
      if (action === "download") task.seedDownload(id);
      const updated = await ({
        download: () => tauriClient.downloadRuntimeModule(id),
        verify: () => tauriClient.verifyRuntimeModule(id),
        import: () => tauriClient.importLocalRuntimePackage(id, source),
        uninstall: () => uninstallRuntimeWithRefresh(
          () => tauriClient.uninstallRuntimeModule(id), refreshUninstalled,
        ),
      })[action]();
      if (!isCurrent()) return false;
      if (action !== "uninstall") upsert(updated);
      if (updated.verificationState === "corrupted") {
        finish("error", `「${name}」完整性校验异常，请重新获取官方包。`);
        return false;
      }
      finish("success", `「${name}」已完成${phase}。`);
      return true;
    } catch (err) {
      if (isCurrent()) finish("error", `${phase}「${name}」失败：${errorMessage(err)}`);
      return false;
    }
  };

  const missingEssentials = ESSENTIAL_MODULES.filter((id) =>
    runtimeModuleNeedsPreparation(statuses?.find((entry) => entry.moduleId === id))
  );

  const installEssentials = async () => {
    if (!canStart() || loadingRef.current || !statusesRef.current) return;
    const queue = ESSENTIAL_MODULES.filter((id) =>
      runtimeModuleNeedsPreparation(statusesRef.current?.find((entry) => entry.moduleId === id))
    );
    const task = taskStore.begin(queue, "等待一键配齐…", true, queue.some(downloadUsesSandbox));
    if (!task) return;
    setLoadError(null);
    const requested = generation();
    const isCurrent = () => generation() === requested && task.isCurrent();
    const failures: string[] = [];
    const completed = new Map<RuntimeModuleId, string>();
    for (const [index, id] of queue.entries()) {
      if (!isCurrent()) return;
      if (!canStart()) break;
      const label = RUNTIME_MODULE_CATALOG.find((entry) => entry.id === id)?.displayName ?? id;
      task.setBatchProgress(`正在配齐（${index + 1}/${queue.length}）${label}…`);
      task.seedDownload(id);
      try {
        const updated = await tauriClient.downloadRuntimeModule(id);
        if (!isCurrent()) return;
        upsert(updated);
        const issue = essentialModuleIssue(updated);
        if (issue) throw new Error(issue);
        completed.set(id, label);
        task.finishDownload(id, "本次已配齐");
      } catch (err) {
        if (!isCurrent()) return;
        failures.push(`「${label}」：${errorMessage(err)}`);
        task.finishDownload(id, "本次配齐失败");
      }
    }

    if (!isCurrent()) return;
    task.setBatchProgress("正在刷新运行库状态…");
    // 回读失败时保留逐项确认的结果和原有待确认状态。
    const finalStatuses = await refreshStatuses(isCurrent).catch(() => undefined);
    if (!isCurrent()) return;
    let succeeded = completed.size;
    if (finalStatuses) {
      for (const [id, label] of completed) {
        const issue = essentialModuleIssue(finalStatuses.get(id));
        if (issue) {
          succeeded--;
          failures.push(`「${label}」最终状态复核异常：${issue}`);
        }
      }
    }
    const skipped = queue.length - succeeded - failures.length;
    const kind = failures.length || skipped ? "error" : "success";
    const message = kind === "success"
      ? `本次已配齐 ${succeeded} 项常用核心运行库。`
      : [
          `一键配齐成功 ${succeeded} 项，失败 ${failures.length} 项。`,
          ...failures,
          ...(skipped ? [`配齐已停止，剩余 ${skipped} 项未执行，请稍后重试。`] : []),
        ].join("\n");
    task.finish({ kind, message });
    notify(kind, message);
  };

  return {
    tasks: tasks ?? taskStore.current(), statuses, loading, loadError, missingEssentials,
    loadStatuses, reset, runModule, installEssentials, isSandboxBusy,
  };
}
