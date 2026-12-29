import type { ActiveSessionInfo, SandboxTaskKind } from "../types/models";

const TASK_LABELS: Record<SandboxTaskKind, string> = {
  game: "游戏会话",
  isolatedImport: "隔离导入",
  runtimeExtraction: "运行库拆包",
  patchGame: "隔离打补丁",
};

export function isGameSession(session: ActiveSessionInfo | null | undefined): boolean {
  return Boolean(session && (session.taskKind ?? "game") === "game");
}

export function describeSandboxTask(session: ActiveSessionInfo): string {
  return TASK_LABELS[session.taskKind ?? "game"];
}

export function describeSandboxConflict(session: ActiveSessionInfo | null): string | null {
  if (!session) return null;
  return session.phase === "stopUnconfirmed" ? "沙盒待回收，请先完成回收。"
    : `沙盒正用于${describeSandboxTask(session)}，请在任务结束并回收后重试。`;
}

/** 非游戏任务由后端自行收尾，待回收时才可通过通用回收命令重试。 */
export function canRecoverSession(session: ActiveSessionInfo): boolean {
  return isGameSession(session) ? session.phase !== "stopping" : session.phase === "stopUnconfirmed";
}

export function describeSessionPhase(session: ActiveSessionInfo): string {
  if (session.taskKind === "patchGame") {
    switch (session.phase) {
      case "starting": return "正在准备隔离补丁";
      case "running": return "隔离打补丁中";
      case "stopping": return "正在回收补丁沙盒";
      case "stopUnconfirmed": return "补丁沙盒待回收";
    }
  }
  switch (session.phase) {
    case "starting": return isGameSession(session) ? "沙盒已创建，正在等待客体启动" : "正在装配沙盒...";
    case "running": return isGameSession(session) ? "隔离沙盒运行中" : `${describeSandboxTask(session)}中`;
    case "stopping": return isGameSession(session) ? "正在刷盘回收..." : "正在回收沙盒...";
    case "stopUnconfirmed": return "沙盒待回收";
  }
}

/** 共用一个在途读取，旧代次落地前也不启动第二个请求。 */
export function createSessionReader<T>(read: () => Promise<T>) {
  let version = 0;
  let pending: { version: number; result: Promise<T> } | undefined;

  return {
    invalidate: () => { version++; },
    async refresh(isActive: () => boolean, apply: (value: T) => void) {
      const requestedVersion = version;
      const canApply = () => version === requestedVersion && isActive();
      while (pending && pending.version !== requestedVersion) {
        await pending.result.catch(() => {});
        if (!canApply()) return;
      }
      if (!canApply()) return;

      const request = pending ??= {
        version: requestedVersion,
        result: Promise.resolve().then(read),
      };
      try {
        const value = await request.result;
        if (canApply()) apply(value);
      } catch (err) {
        if (canApply()) throw err;
      } finally {
        if (pending === request) pending = undefined;
      }
    },
  };
}

