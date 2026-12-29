import { Win98ScanIcon } from "./Win98Icons";
import type { EngineDetectionResult } from "../types/models";

export function EngineDetectionBadge({ detection }: { detection: EngineDetectionResult }) {
  const signals = detection.matchedSignals.slice(0, 3);
  const remaining = detection.matchedSignals.length - signals.length;
  return (
    <div className="space-y-1.5">
      <span className="gv-badge gv-info text-xs">
        <Win98ScanIcon />
        引擎识别 · {detection.displayName}
      </span>
      {signals.length > 0 && (
        <p className="break-all text-[11px] text-[var(--gv-text-secondary)]" title={detection.matchedSignals.join("、")}>
          检测依据：{signals.join("、")}{remaining > 0 ? ` 等 ${detection.matchedSignals.length} 项` : ""}
        </p>
      )}
    </div>
  );
}
