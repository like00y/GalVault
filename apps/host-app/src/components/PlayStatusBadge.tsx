import type { PlayStatus } from "../types/models";
import { getPlayStatus, PLAY_STATUS_META } from "../utils/shelfFilter";

export function PlayStatusBadge({ status }: { status?: PlayStatus | null }) {
  const progress = getPlayStatus(status);
  return (
    <span className="gv-badge gv-play-badge" data-progress={progress}>
      {PLAY_STATUS_META[progress].label}
    </span>
  );
}
