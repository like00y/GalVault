import type { RuntimeDownloadProgressEvent, RuntimeModuleId } from "../types/models";

type Notice = { kind: "success" | "error"; message: string; moduleId?: RuntimeModuleId };

export interface RuntimeTasks {
  busy: ReadonlyMap<RuntimeModuleId, string>;
  sandboxBusy: boolean;
  progress: Partial<Record<RuntimeModuleId, RuntimeDownloadProgressEvent>>;
  batchProgress: string | null;
  batchNotice: Notice | null;
  notice: Notice | null;
  moduleNotices: Partial<Record<RuntimeModuleId, Notice>>;
}

function emptyTasks(): RuntimeTasks {
  return {
    busy: new Map(), sandboxBusy: false, progress: {}, batchProgress: null,
    batchNotice: null, notice: null, moduleNotices: {},
  };
}

export async function uninstallRuntimeWithRefresh<T>(
  uninstall: () => Promise<T>,
  refresh: () => Promise<void>,
): Promise<T> {
  try {
    return await uninstall();
  } finally {
    await refresh();
  }
}

export function createRuntimeTasks(publish: (state: RuntimeTasks) => void) {
  let state = emptyTasks();
  let generation = 0;
  let sandboxUsers = 0;
  const update = (patch: Partial<RuntimeTasks>) => {
    state = { ...state, ...patch };
    publish(state);
  };
  const updateProgress = (event: RuntimeDownloadProgressEvent) =>
    update({ progress: { ...state.progress, [event.moduleId]: event } });

  return {
    current: () => state,
    reset() {
      generation++;
      sandboxUsers = 0;
      state = emptyTasks();
      publish(state);
    },
    progress(event: RuntimeDownloadProgressEvent) {
      // 事件仅携带组件 ID，只接收当前任务已开始下载的组件进度。
      if (state.progress[event.moduleId]) updateProgress(event);
    },
    begin(ids: readonly RuntimeModuleId[], phase: string, batch = false, usesSandbox = false) {
      if (ids.length === 0 || (batch && state.batchProgress) || ids.some((id) => state.busy.has(id))) return;
      const started = generation;
      const busy = new Map(state.busy);
      ids.forEach((id) => busy.set(id, phase));
      if (usesSandbox) sandboxUsers++;
      const startedTasks = { busy, sandboxBusy: sandboxUsers > 0 };
      if (batch) {
        update({ ...startedTasks, batchProgress: phase, batchNotice: null });
      } else {
        const moduleNotices = { ...state.moduleNotices };
        for (const id of ids) delete moduleNotices[id];
        const notice = state.notice?.moduleId && ids.includes(state.notice.moduleId) ? null : state.notice;
        update({ ...startedTasks, moduleNotices, notice });
      }
      let finished = false;
      const isCurrent = () => !finished && generation === started;

      return {
        isCurrent,
        seedDownload(id: RuntimeModuleId) {
          if (isCurrent()) updateProgress({ moduleId: id, downloadedBytes: 0, totalBytes: null, percent: 0, phase: "downloading" });
        },
        finishDownload(id: RuntimeModuleId, label: string) {
          if (!isCurrent()) return;
          // 单项结束即停止接收迟到的进度事件，组件占用保留到整批汇总。
          const progress = { ...state.progress };
          delete progress[id];
          update({ progress, busy: new Map(state.busy).set(id, label) });
        },
        setBatchProgress(batchProgress: string) {
          if (isCurrent()) update({ batchProgress });
        },
        finish(notice?: Notice) {
          if (!isCurrent()) return;
          finished = true;
          const busy = new Map(state.busy);
          const progress = { ...state.progress };
          for (const id of ids) {
            busy.delete(id);
            delete progress[id];
          }
          if (usesSandbox) sandboxUsers--;
          const remaining = { busy, progress, sandboxBusy: sandboxUsers > 0 };
          if (batch) {
            update({ ...remaining, batchProgress: null, batchNotice: notice ?? null });
          } else if (notice) {
            const moduleNotices = { ...state.moduleNotices, [ids[0]]: notice };
            update({ ...remaining, notice, moduleNotices });
          } else {
            update(remaining);
          }
        },
      };
    },
  };
}
