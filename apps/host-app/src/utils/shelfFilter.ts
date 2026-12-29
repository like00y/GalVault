import type { GameProfile, PlayStatus } from "../types/models";

export type PlayStatusFilter = "all" | PlayStatus;

export const PLAY_STATUS_META = {
  unplayed: { label: "未开始", tone: "neutral" },
  playing: { label: "游玩中", tone: "sky" },
  completed: { label: "已通关", tone: "emerald" },
  onHold: { label: "搁置", tone: "violet" },
} as const satisfies Record<PlayStatus, { label: string; tone: string }>;

export const SHELF_SORT_LABELS = {
  lastPlayed: "最近游玩",
  playTime: "累计时长",
  createdAt: "入库时间",
  title: "标题",
} as const;

export type ShelfSort = keyof typeof SHELF_SORT_LABELS;

interface ShelfFilters {
  searchQuery: string;
  onlyFavorites: boolean;
  selectedTag: string | null;
  playStatus: PlayStatusFilter;
}

/** 兼容缺少进度的旧档案，沿用 Rust 的未开始默认值。 */
export function getPlayStatus(status?: PlayStatus | null): PlayStatus {
  return status ?? "unplayed";
}

export function filterShelfGames(games: readonly GameProfile[], filters: ShelfFilters): GameProfile[] {
  const query = filters.searchQuery.trim().toLowerCase();
  return games.filter((game) => {
    if (filters.onlyFavorites && !game.isFavorite) return false;
    if (filters.selectedTag && !game.tags.includes(filters.selectedTag)) return false;
    if (filters.playStatus !== "all" && getPlayStatus(game.playStatus) !== filters.playStatus) return false;
    return !query || [game.title, game.serialCode, game.exeRelativePath, ...game.tags]
      .some((value) => value.toLowerCase().includes(query));
  });
}

function compareDatesDescending(a?: string | null, b?: string | null): number {
  const aTime = Date.parse(a ?? "");
  const bTime = Date.parse(b ?? "");
  if (Number.isNaN(aTime)) return Number.isNaN(bTime) ? 0 : 1;
  if (Number.isNaN(bTime)) return -1;
  return bTime - aTime;
}

function compareTitles(a: GameProfile, b: GameProfile): number {
  return a.title.localeCompare(b.title, "zh-CN", { numeric: true, sensitivity: "base" });
}

const compareLastPlayed = (a: GameProfile, b: GameProfile) =>
  compareDatesDescending(a.lastPlayedAt, b.lastPlayedAt);
const compareCreatedAt = (a: GameProfile, b: GameProfile) =>
  compareDatesDescending(a.createdAt, b.createdAt);

const shelfComparators: Record<ShelfSort, (a: GameProfile, b: GameProfile) => number> = {
  lastPlayed: (a, b) => compareLastPlayed(a, b) || compareCreatedAt(a, b) || compareTitles(a, b),
  playTime: (a, b) => b.totalPlaySeconds - a.totalPlaySeconds || compareLastPlayed(a, b) || compareTitles(a, b),
  createdAt: (a, b) => compareCreatedAt(a, b) || compareTitles(a, b),
  title: compareTitles,
};

export function sortShelfGames(games: readonly GameProfile[], sort: ShelfSort): GameProfile[] {
  return [...games].sort(shelfComparators[sort]);
}
