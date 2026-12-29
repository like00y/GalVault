import { Win98ListIcon, Win98RightIcon } from "./Win98Icons";
import { useEffect, useState } from "react";
import { tauriClient } from "../api/tauriClient";
import type { RunDiagnosticsSummary } from "../types/models";
import { formatRunDiagnostics } from "../utils/runDiagnostics";

interface RunDiagnosticsCardProps {
  gameId: string;
  sessionId: string | null;
  captureRequest: () => () => boolean;
}

export function RunDiagnosticsCard({ gameId, sessionId, captureRequest }: RunDiagnosticsCardProps) {
  const [report, setReport] = useState<RunDiagnosticsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copyStatus, setCopyStatus] = useState<"copied" | "manual" | null>(null);
  const summary = report ? formatRunDiagnostics(report) : "";

  useEffect(() => {
    let disposed = false;
    const isCurrent = captureRequest();
    setLoading(true);
    setError(null);
    void tauriClient.getLastRunDiagnostics(gameId).then((latest) => {
      if (!disposed && isCurrent()) setReport(latest);
    }).catch((err: unknown) => {
      if (!disposed && isCurrent()) {
        setReport(null);
        setError(err instanceof Error ? err.message : String(err));
      }
    }).finally(() => {
      if (!disposed && isCurrent()) setLoading(false);
    });
    return () => { disposed = true; };
  }, [captureRequest, gameId, sessionId]);

  useEffect(() => {
    if (copyStatus !== "copied") return;
    const timer = window.setTimeout(() => setCopyStatus(null), 1700);
    return () => window.clearTimeout(timer);
  }, [copyStatus]);

  async function copySummary() {
    const isCurrent = captureRequest();
    try {
      await navigator.clipboard.writeText(summary);
      if (isCurrent()) setCopyStatus("copied");
    } catch {
      if (isCurrent()) setCopyStatus("manual");
    }
  }

  return (
    <details className="gv-disclosure">
      <summary>
        <Win98ListIcon />
        最近运行诊断
        <span className="ml-auto text-xs font-normal text-[var(--gv-text-secondary)]">
          {loading ? "读取中…" : error ? "读取失败"
            : !report ? "暂无运行诊断记录" : report.exitCode == null ? "未记录退出码" : `退出码 ${report.exitCode}`}
        </span>
        <Win98RightIcon />
      </summary>
      {error && <p role="alert" className="gv-notice gv-alert mx-3.5 mb-3.5">{error}</p>}
      {report && (
        <fieldset className="w98-groupbox">
          <legend>诊断摘要</legend>
          <pre className="w98-sunken gv-path whitespace-pre-wrap font-mono">
            {summary}
          </pre>
          <button type="button" onClick={() => void copySummary()}
            className="gv-action gv-action-blue">
            一键复制诊断摘要
          </button>
          {copyStatus === "copied" && <span role="status" className="ml-2">已复制</span>}
          {copyStatus === "manual" && <p role="status">无法访问剪贴板，请在上方选中诊断文字后手动复制。</p>}
        </fieldset>
      )}
    </details>
  );
}
