import type { SecurityStatus } from "../types/models";
import { describeSecurityStatus } from "../utils/formatters";

interface StatusDotProps {
  status: SecurityStatus;
  isRunning?: boolean;
  showLabel?: boolean;
  size?: "sm" | "md";
}

/** 方灯和徽章共用窗口的 data-security 语义，告警优先于运行状态。 */
export function StatusDot({ status, isRunning = false, showLabel = false, size = "md" }: StatusDotProps) {
  const { shortLabel, detailLabel } = describeSecurityStatus(status, isRunning);
  const label = status.kind === "suspiciousAlert"
    ? `可疑文件告警 (${status.count})`
    : status.kind === "networkingEnabled" && !isRunning ? "单游联网" : shortLabel;

  return (
    <span
      data-security={status.kind}
      className={showLabel ? "gv-badge gv-status-pill" : "inline-flex shrink-0"}
      title={detailLabel}
      role={showLabel ? undefined : "img"}
      aria-label={showLabel ? undefined : label}
    >
      <span className="gv-status-dot" data-size={size} aria-hidden="true" />
      {showLabel && label}
    </span>
  );
}
