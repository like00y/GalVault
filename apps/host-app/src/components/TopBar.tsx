import { useId, useRef, useState, type WheelEvent } from "react";
import {
  Win98BoxIcon,
  Win98BrandIcon,
  Win98CloseIcon,
  Win98FilterIcon,
  Win98GridIcon,
  Win98ImportIcon,
  Win98ListIcon,
  Win98RollbackIcon,
  Win98SearchIcon,
  Win98StarIcon,
} from "./Win98Icons";
import type { PlayStatus, ShelfViewMode, ThemeMode } from "../types/models";
import {
  PLAY_STATUS_META,
  SHELF_SORT_LABELS,
  type PlayStatusFilter,
  type ShelfSort,
} from "../utils/shelfFilter";
import { TitleStrip, WindowActions } from "./WindowTitleBar";

export interface ShelfTagStat {
  tag: string;
  count: number;
}

interface TopBarProps {
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onlyFavorites: boolean;
  onToggleFavorites: () => void;
  tagStats: readonly ShelfTagStat[];
  selectedTag: string | null;
  onSelectTag: (tag: string | null) => void;
  playStatusFilter: PlayStatusFilter;
  onPlayStatusFilterChange: (status: PlayStatusFilter) => void;
  shelfSort: ShelfSort;
  onShelfSortChange: (sort: ShelfSort) => void;
  onResetFilters: () => void;
  shelfViewMode: ShelfViewMode;
  onChangeViewMode: (mode: ShelfViewMode) => void;
  themeMode: ThemeMode;
  onCycleThemeMode: () => void;
  settingsDisabled: boolean;
  onOpenManualImport: () => void;
  filteredCount: number;
  totalCount: number;
}

const VIEW_MODES: readonly {
  mode: ShelfViewMode;
  label: string;
  icon: typeof Win98BoxIcon;
}[] = [
  { mode: "shelf3d", label: "3D 典藏架", icon: Win98BoxIcon },
  { mode: "grid", label: "平铺海报墙", icon: Win98GridIcon },
  { mode: "list", label: "紧凑列表", icon: Win98ListIcon },
];

function handleTagStripWheel(event: WheelEvent<HTMLDivElement>) {
  const strip = event.currentTarget;
  if (strip.scrollWidth > strip.clientWidth && Math.abs(event.deltaY) > Math.abs(event.deltaX)) {
    strip.scrollLeft += event.deltaY;
  }
}

export function TopBar({
  searchQuery,
  onSearchChange,
  onlyFavorites,
  onToggleFavorites,
  tagStats,
  selectedTag,
  onSelectTag,
  playStatusFilter,
  onPlayStatusFilterChange,
  shelfSort,
  onShelfSortChange,
  onResetFilters,
  shelfViewMode,
  onChangeViewMode,
  themeMode,
  onCycleThemeMode,
  settingsDisabled,
  onOpenManualImport,
  filteredCount,
  totalCount,
}: TopBarProps) {
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const filterId = useId();
  const activeCount = [
    onlyFavorites,
    playStatusFilter !== "all",
    selectedTag !== null,
    shelfSort !== "lastPlayed",
  ].filter(Boolean).length;
  const filterLabel = activeCount ? `筛选，已启用 ${activeCount} 项` : "筛选";
  const searchId = useId();

  return (
    <header className="select-none">
      <TitleStrip icon={<Win98BrandIcon />} title="浏览 - GalVault 游戏书架">
        <WindowActions
          themeMode={themeMode}
          onCycleThemeMode={onCycleThemeMode}
          settingsDisabled={settingsDisabled}
        />
      </TitleStrip>

      <div className="w98-rebar gv-toolbar">
        <span className="w98-grip" aria-hidden="true" />
        <button type="button" className="w98-tool-btn" onClick={onOpenManualImport}>
          <Win98ImportIcon />
          导入游戏
        </button>
        <div role="group" aria-label="书架视图切换" className="gv-view-switch">
          {VIEW_MODES.map(({ mode, label, icon: Icon }) => (
            <button
              key={mode}
              type="button"
              className="w98-tool-btn"
              onClick={() => onChangeViewMode(mode)}
              disabled={settingsDisabled}
              aria-pressed={shelfViewMode === mode}
              aria-label={label}
              title={label}
            >
              <Icon />
              <span>{label}</span>
            </button>
          ))}
        </div>
        <button
          type="button"
          className="w98-tool-btn gv-filter-button"
          aria-expanded={filtersOpen}
          aria-controls={filterId}
          aria-label={filterLabel}
          title={filterLabel}
          data-active={activeCount > 0}
          onClick={() => setFiltersOpen((open) => !open)}
        >
          <Win98FilterIcon />
          筛选
          {activeCount > 0 && (
            <span className="inline-flex items-center gap-1 font-mono">
              <span className="size-1.5 bg-[var(--gv-accent)]" />
              {activeCount}
            </span>
          )}
        </button>
      </div>

      <div className="w98-rebar gv-address">
        <span className="w98-grip" aria-hidden="true" />
        <label htmlFor={searchId}>查找(<u>S</u>)</label>
        <div className="w98-sunken gv-search">
          <Win98SearchIcon />
          <input
            id={searchId}
            accessKey="s"
            ref={searchInputRef}
            type="search"
            value={searchQuery}
            onChange={(event) => onSearchChange(event.currentTarget.value)}
            placeholder="查找标题、编号或标签"
            aria-label="搜索馆藏游戏"
          />
          {searchQuery && (
            <button
              type="button"
              className="w98-tool-btn"
              onClick={() => {
                onSearchChange("");
                searchInputRef.current?.focus();
              }}
              aria-label="清空搜索词"
              title="清空搜索词"
            >
              <Win98CloseIcon />
            </button>
          )}
        </div>
        <span role="status" className="px-2 font-mono">
          <span className="sr-only">匹配</span> {filteredCount} / {totalCount} <span className="sr-only">部</span>
        </span>
      </div>

      <div id={filterId} className="gv-filter-panel" aria-hidden={!filtersOpen}>
        <div className="min-h-0 min-w-0 overflow-hidden">
          <fieldset className="w98-rebar gv-filter-row" disabled={!filtersOpen} aria-label="书架筛选与排序">
            <span className="w98-grip" aria-hidden="true" />
            <button type="button" className="w98-tool-btn" onClick={onToggleFavorites} aria-pressed={onlyFavorites}>
              <Win98StarIcon />
              仅看收藏
            </button>
            <label>
              游玩进度
              <select
                className="gv-field"
                value={playStatusFilter}
                data-active={playStatusFilter !== "all"}
                onChange={(event) => onPlayStatusFilterChange(event.currentTarget.value as PlayStatusFilter)}
              >
                <option value="all">全部</option>
                {(Object.keys(PLAY_STATUS_META) as PlayStatus[]).map((status) => (
                  <option key={status} value={status}>{PLAY_STATUS_META[status].label}</option>
                ))}
              </select>
            </label>
            <label>
              排序
              <select
                className="gv-field"
                value={shelfSort}
                data-active={shelfSort !== "lastPlayed"}
                onChange={(event) => onShelfSortChange(event.currentTarget.value as ShelfSort)}
              >
                {Object.entries(SHELF_SORT_LABELS).map(([sort, label]) => (
                  <option key={sort} value={sort}>{label}</option>
                ))}
              </select>
            </label>
            {tagStats.length > 0 && (
              <div
                role="group"
                aria-label="按分类标签筛选馆藏"
                onWheel={handleTagStripWheel}
                className="gv-tag-strip"
              >
                <button
                  type="button"
                  className="w98-tool-btn"
                  aria-pressed={selectedTag === null}
                  onClick={() => onSelectTag(null)}
                >
                  全部 <span className="tabular-nums">{totalCount}</span>
                </button>
                {tagStats.map(({ tag, count }) => (
                  <button
                    key={tag}
                    type="button"
                    className="w98-tool-btn"
                    aria-pressed={selectedTag === tag}
                    onClick={() => onSelectTag(selectedTag === tag ? null : tag)}
                  >
                    {tag}
                    <span className="tabular-nums">{count}</span>
                  </button>
                ))}
              </div>
            )}
            <button
              type="button"
              className="w98-tool-btn ml-auto"
              onClick={onResetFilters}
              disabled={activeCount === 0}
              title="恢复默认筛选和排序，保留搜索词"
            >
              <Win98RollbackIcon />
              重置筛选
            </button>
          </fieldset>
        </div>
      </div>
    </header>
  );
}
