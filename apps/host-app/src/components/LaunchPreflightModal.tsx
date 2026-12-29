import { RUNTIME_MODULE_CATALOG } from "../constants/runtimeCatalog";
import type { LaunchPreflightReport, PreflightIssue } from "../types/models";
import { decideLaunch } from "../utils/launchFlow";
import { Win98AlertIcon, Win98WarningIcon } from "./Win98Icons";
import { NativeModal } from "./NativeModal";

interface LaunchPreflightModalProps {
  report: LaunchPreflightReport;
  targetLabel: string;
  busy: boolean;
  onClose: () => void;
  onContinue: () => void;
  onNavigateToRuntime: () => void;
}

export function LaunchPreflightModal({
  report, targetLabel, busy, onClose, onContinue, onNavigateToRuntime,
}: LaunchPreflightModalProps) {
  const canContinue = decideLaunch(report) === "confirm";
  const renderIssues = (issues: PreflightIssue[], tone: "gv-alert" | "gv-warning") => (
    <ul className="w98-sunken gv-detail-list">
      {issues.map((issue, index) => (
        <li key={`${issue.code}-${index}`} className={`space-y-1 ${tone}`}>
          <div className="flex items-center gap-2 font-bold text-[var(--gv-tone)]">
            {tone === "gv-alert" ? <Win98AlertIcon /> : <Win98WarningIcon />}
            {issue.title}
          </div>
          <p className="text-[var(--gv-text-secondary)] break-words">{issue.detail}</p>
          {issue.runtimeComponent && (
            <button type="button" disabled={busy} onClick={onNavigateToRuntime}
              className="gv-action gv-action-blue whitespace-normal">
              在配件箱查看 {RUNTIME_MODULE_CATALOG.find(({ id }) => id === issue.runtimeComponent)?.displayName ?? issue.runtimeComponent}
            </button>
          )}
        </li>
      ))}
    </ul>
  );

  return (
    <NativeModal open onClose={onClose} title="启动前预检" subtitle={targetLabel} busy={busy}>
      <div className="space-y-2 text-xs">
        {decideLaunch(report) === "blocked" && (
          <fieldset className="w98-groupbox">
            <legend>阻断问题</legend>
            {report.blockingIssues.length ? renderIssues(report.blockingIssues, "gv-alert") : <p>预检未允许启动。</p>}
          </fieldset>
        )}
        {report.warnings.length > 0 && (
          <fieldset className="w98-groupbox">
            <legend>注意事项</legend>
            {renderIssues(report.warnings, "gv-warning")}
          </fieldset>
        )}
        <div className="gv-dialog-actions">
          <button type="button" autoFocus data-initial-focus disabled={busy} onClick={onClose}
            className="w98-btn-default">
            取消
          </button>
          <button type="button" disabled={busy || !canContinue} onClick={onContinue}
            className="w98-btn">
            {busy ? "正在启动…" : canContinue ? "忽略警告并启动" : "继续启动"}
          </button>
        </div>
      </div>
    </NativeModal>
  );
}
