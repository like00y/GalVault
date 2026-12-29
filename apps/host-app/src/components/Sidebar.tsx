import {
  Win98AlertIcon,
  Win98LeftIcon,
  Win98RightIcon,
  Win98RollbackIcon,
  Win98ShelfIcon,
  Win98StopIcon,
  Win98VaultIcon,
} from "./Win98Icons";
import { SECTION_META } from "./WindowTitleBar";
import type { ActiveSessionInfo, NavSection, SecurityStatus } from "../types/models";
import { formatLiveTimer } from "../utils/formatters";
import { canRecoverSession, describeSessionPhase } from "../utils/sessionReader";

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapsed: () => void;
  activeNav: NavSection;
  onSelectNav: (nav: NavSection) => void;
  gameCount: number;
  unresolvedAlertCount: number;
  activeSession: ActiveSessionInfo | null;
  sessionTitle: string | null;
  sessionSecurity: SecurityStatus["kind"] | undefined;
  onStopActiveGame: () => void;
}

const NAV_ITEMS = [
  { id: "shelf", label: "游戏书架", icon: Win98ShelfIcon },
  { id: "runtime", ...SECTION_META.runtime },
  { id: "security", ...SECTION_META.security },
  { id: "settings", ...SECTION_META.settings },
] as const;

export function Sidebar({
  collapsed,
  onToggleCollapsed,
  activeNav,
  onSelectNav,
  gameCount,
  unresolvedAlertCount,
  activeSession,
  sessionTitle,
  sessionSecurity,
  onStopActiveGame,
}: SidebarProps) {
  const toggleLabel = collapsed ? "展开侧栏" : "收起侧栏";
  const ToggleIcon = collapsed ? Win98RightIcon : Win98LeftIcon;

  return (
    <aside className="gv-sidebar" data-collapsed={collapsed}>
      <div className="gv-tree-title">
        <span className="gv-rail-copy">馆藏目录</span>
        <button
          type="button"
          className="w98-win-btn"
          onClick={onToggleCollapsed}
          aria-expanded={!collapsed}
          aria-controls="gv-main-nav"
          aria-label={toggleLabel}
          title={toggleLabel}
        >
          <ToggleIcon />
        </button>
      </div>
      <nav id="gv-main-nav" aria-label="主导航" className="w98-sunken gv-tree">
        <div className="gv-tree-root" title="GalVault 安全匣">
          <Win98VaultIcon />
          <span className="gv-rail-copy">GalVault 安全匣</span>
        </div>
        {NAV_ITEMS.map(({ id, label, icon: Icon }) => {
          const showAlerts = id === "security" && unresolvedAlertCount > 0;
          const showCount = id === "shelf" && gameCount > 0;
          const description = showAlerts
            ? `${label}，${unresolvedAlertCount} 条未处理安全告警`
            : showCount ? `${label}，${gameCount} 部游戏` : label;

          return (
            <button
              key={id}
              type="button"
              className="gv-rail-button"
              onClick={() => onSelectNav(id)}
              aria-current={activeNav === id ? "page" : undefined}
              aria-label={description}
              title={description}
            >
              {showAlerts ? <Win98AlertIcon /> : <Icon />}
              <span className="gv-rail-copy">{label}</span>
              {showCount && (
                <span className="gv-rail-count gv-rail-copy">{gameCount}</span>
              )}
              {showAlerts && (
                <span className="gv-rail-alert" aria-hidden="true">
                  {collapsed && unresolvedAlertCount > 99 ? "99+" : unresolvedAlertCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {activeSession !== null && (
        <div className="gv-rail-footer">
          <SessionCard
            session={activeSession}
            title={sessionTitle ?? activeSession.gameId}
            security={sessionSecurity}
            collapsed={collapsed}
            onExpand={onToggleCollapsed}
            onStop={onStopActiveGame}
          />
        </div>
      )}
    </aside>
  );
}

interface SessionCardProps {
  session: ActiveSessionInfo;
  title: string;
  security: SecurityStatus["kind"] | undefined;
  collapsed: boolean;
  onExpand: () => void;
  onStop: () => void;
}

function SessionCard({ session, title, security, collapsed, onExpand, onStop }: SessionCardProps) {
  const retry = session.phase === "stopUnconfirmed";
  const stopLabel = retry ? "重试回收沙盒" : "强制回收沙盒";
  const StopIcon = retry ? Win98RollbackIcon : Win98StopIcon;
  const phase = session.phase === "running" && security === "networkingEnabled"
    ? "联网沙盒运行中"
    : describeSessionPhase(session);
  const elapsed = formatLiveTimer(session.elapsedSeconds);
  const summary = `${title} · ${phase} · ${elapsed}`;

  return (
    <section className="gv-session w98-cell" aria-label="活跃沙盒会话">
      {collapsed ? (
        <button
          type="button"
          className="gv-session-expand w98-tool-btn"
          data-security={security}
          title={`${summary}，展开查看`}
          aria-label={`${summary}，展开查看`}
          onClick={onExpand}
        >
          <span className="gv-status-dot" aria-hidden="true" />
          <span className="font-mono">{elapsed}</span>
        </button>
      ) : (
        <>
          <span className="gv-status-pill" data-security={security}>
            <span className="gv-status-dot" aria-hidden="true" />
            {phase}
          </span>
          <p className="truncate text-[13px] font-semibold" title={title}>{title}</p>
          <p className="font-mono">{elapsed}</p>
        </>
      )}
      <button
        type="button"
        className="w98-btn gv-session-stop"
        onClick={onStop}
        disabled={!canRecoverSession(session)}
        aria-label={stopLabel}
        title={`${stopLabel} · ${summary}`}
      >
        <StopIcon />
        {!collapsed && stopLabel}
      </button>
    </section>
  );
}
