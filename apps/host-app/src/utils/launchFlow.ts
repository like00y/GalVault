import type { LaunchPreflightReport } from "../types/models";

interface LaunchTarget {
  gameId: string;
  overrideExeRelativePath: string | null;
  fromDrawer: boolean;
  isCurrentDrawer?: () => boolean;
}

export interface LaunchAttempt {
  target: LaunchTarget;
  phase: "checking" | "ready" | "confirm" | "launching";
  report: LaunchPreflightReport | null;
}

export function decideLaunch(report: LaunchPreflightReport): "blocked" | "confirm" | "launch" {
  if (!report.canLaunch || report.blockingIssues.length) return "blocked";
  return report.warnings.length ? "confirm" : "launch";
}

export function createLaunchFlow(publish: (attempt: LaunchAttempt | null) => void) {
  let attempt: LaunchAttempt | null = null;
  const set = (next: LaunchAttempt | null) => {
    attempt = next;
    publish(next);
  };
  return {
    current: () => attempt,
    begin(target: LaunchTarget) {
      if (attempt) return null;
      set({ target, phase: "checking", report: null });
      return target;
    },
    resolve(target: LaunchTarget, report: LaunchPreflightReport) {
      if (attempt?.target !== target || attempt.phase !== "checking") return null;
      const decision = decideLaunch(report);
      set({ target, phase: decision === "launch" ? "ready" : "confirm", report });
      return decision;
    },
    start(target: LaunchTarget) {
      if (attempt?.target !== target || !attempt.report ||
        (attempt.phase !== "ready" && attempt.phase !== "confirm") || decideLaunch(attempt.report) === "blocked") return false;
      set({ ...attempt, phase: "launching" });
      return true;
    },
    cancel() {
      if (attempt && attempt.phase !== "launching") set(null);
    },
    cancelShelfPreflight(nextGameId: string | null) {
      if ((attempt?.phase === "checking" || attempt?.phase === "ready") && !attempt.target.fromDrawer && attempt.target.gameId !== nextGameId) set(null);
    },
    finish(target: LaunchTarget) {
      if (attempt?.target === target) set(null);
    },
  };
}
