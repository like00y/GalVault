import { useEffect, useState, type ReactNode } from "react";
import {
  Win98AlertIcon,
  Win98CloseIcon,
  Win98MaximizeIcon,
  Win98MinimizeIcon,
  Win98MonitorIcon,
  Win98MoonIcon,
  Win98RestoreIcon,
  Win98RuntimeFolderIcon,
  Win98SettingsIcon,
  Win98ShieldIcon,
  Win98SunIcon,
} from "./Win98Icons";
import { tauriClient } from "../api/tauriClient";
import type { ActiveSessionInfo, NavSection, SecurityStatus, ThemeMode } from "../types/models";
import { describeSessionPhase } from "../utils/sessionReader";

const THEMES = {
  system: { label: "跟随系统", icon: Win98MonitorIcon },
  light: { label: "浅色", icon: Win98SunIcon },
  dark: { label: "深色", icon: Win98MoonIcon },
} as const;

interface ThemeControlsProps {
  themeMode: ThemeMode;
  onCycleThemeMode: () => void;
  settingsDisabled: boolean;
}

/** 书架和次级页共用同一组主题按钮和窗口三键。 */
export function WindowActions({
  themeMode,
  onCycleThemeMode,
  settingsDisabled,
}: ThemeControlsProps) {
  const { label, icon: ThemeIcon } = THEMES[themeMode];
  const themeLabel = `主题：${label}，点击切换`;

  return (
    <div className="flex shrink-0 items-center gap-1.5">
      <button
        type="button"
        className="w98-win-btn gv-theme-button"
        onClick={onCycleThemeMode}
        disabled={settingsDisabled}
        title={themeLabel}
        aria-label={themeLabel}
      >
        <ThemeIcon />
      </button>
      <WindowControls />
    </div>
  );
}

export function WindowControls() {
  const [isMaximized, setIsMaximized] = useState(false);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;

    tauriClient
      .windowIsMaximized()
      .then((max) => {
        if (!disposed) setIsMaximized(max);
      })
      .catch(() => {});

    tauriClient
      .subscribeWindowMaximizedChanged((max) => {
        if (!disposed) setIsMaximized(max);
      })
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const handleToggleMaximize = async () => {
    const next = await tauriClient.windowToggleMaximize();
    setIsMaximized(next);
  };

  return (
    <div
      role="group"
      aria-label="窗口控制"
      className="inline-flex items-center gap-px"
    >
      <button
        type="button"
        onClick={() => void tauriClient.windowMinimize()}
        aria-label="最小化窗口"
        title="最小化"
        className="w98-win-btn"
      >
        <Win98MinimizeIcon />
      </button>

      <button
        type="button"
        onClick={(event) => {
          if (event.detail <= 1) void handleToggleMaximize();
        }}
        aria-label={isMaximized ? "向下还原窗口" : "最大化窗口"}
        title={isMaximized ? "向下还原" : "最大化"}
        className="w98-win-btn"
      >
        {isMaximized ? <Win98RestoreIcon /> : <Win98MaximizeIcon />}
      </button>

      <button
        type="button"
        onClick={() => void tauriClient.windowClose()}
        aria-label="关闭窗口"
        title="关闭"
        className="w98-win-btn gv-window-close"
      >
        <Win98CloseIcon />
      </button>
    </div>
  );
}

interface WindowTitleBarProps extends ThemeControlsProps {
  activeNav: Exclude<NavSection, "shelf">;
  activeSession: ActiveSessionInfo | null;
  sessionSecurity: SecurityStatus["kind"] | undefined;
  unresolvedAlertCount: number;
}

export const SECTION_META = {
  runtime: { label: "运行库配件箱", icon: Win98RuntimeFolderIcon },
  security: { label: "安全审计中心", icon: Win98ShieldIcon },
  settings: { label: "全局设置", icon: Win98SettingsIcon },
} as const;

// 图标和文字穿透到 Tauri 拖拽区，按钮独立命中。
export function TitleStrip({ title, icon, status, children }: {
  title: string;
  icon: ReactNode;
  status?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="w98-titlebar" data-tauri-drag-region>
      <h1 className="pointer-events-none flex min-w-0 items-center gap-1">
        {icon}
        <span className="truncate">{title}</span>
        {status}
      </h1>
      {children}
    </div>
  );
}

export function WindowTitleBar({
  activeNav,
  activeSession,
  sessionSecurity,
  unresolvedAlertCount,
  ...themeControls
}: WindowTitleBarProps) {
  const { label, icon: SectionIcon } = SECTION_META[activeNav];

  const status = activeSession ? (
    <span data-security={sessionSecurity} className="gv-caption-status">
      <span className="gv-status-dot" aria-hidden="true" />
      {describeSessionPhase(activeSession)}
    </span>
  ) : unresolvedAlertCount > 0 ? (
    <span className="gv-caption-status"><Win98AlertIcon />{unresolvedAlertCount} 项异常待处置</span>
  ) : null;

  return (
    <header>
      <TitleStrip icon={<SectionIcon />} title={`${label} - GalVault`} status={status}>
        <WindowActions {...themeControls} />
      </TitleStrip>
    </header>
  );
}
