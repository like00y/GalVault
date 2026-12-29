import { useEffect, useState, type FormEvent } from "react";
import {
  Win98FolderIcon, Win98GridIcon, Win98ListIcon, Win98MonitorIcon, Win98MoonIcon,
  Win98ScanIcon, Win98SettingsIcon, Win98ShelfIcon, Win98SunIcon, Win98VaultIcon,
} from "./Win98Icons";
import { tauriClient } from "../api/tauriClient";
import type {
  AppSettings,
  GpuMode,
  HostGpuStatus,
  ShelfViewMode,
  ThemeMode,
} from "../types/models";
import { VaultStorageCard } from "./VaultStorageCard";

interface SettingsViewProps {
  settings: AppSettings;
  sandboxBusyReason: string | null;
  gpuStatus: HostGpuStatus | null;
  onSaveSettings: (patch: Partial<Omit<AppSettings, "vaultPath">>) => void;
  onSwitchVault: (path: string) => Promise<void>;
  switchingVault: boolean;
  settingsLoaded: boolean;
  onRefreshGpu: () => Promise<void>;
}

const RECOMMENDED_VAULT_PATH = "D:\\GalVaultData";

const THEME_OPTIONS = [
  { mode: "system", label: "跟随系统", Icon: Win98MonitorIcon },
  { mode: "light", label: "浅色（Windows 98 SE）", Icon: Win98SunIcon },
  { mode: "dark", label: "深色（护眼暗炭）", Icon: Win98MoonIcon },
] as const;

const SHELF_OPTIONS = [
  { mode: "shelf3d", label: "3D 典藏架", Icon: Win98ShelfIcon },
  { mode: "grid", label: "平铺海报墙", Icon: Win98GridIcon },
  { mode: "list", label: "紧凑列表", Icon: Win98ListIcon },
] as const;

export function SettingsView({
  settings,
  sandboxBusyReason,
  gpuStatus,
  onSaveSettings,
  onSwitchVault,
  switchingVault,
  settingsLoaded,
  onRefreshGpu,
}: SettingsViewProps) {
  const [vaultEdit, setVaultInput] = useState<string | null>(null);
  const vaultInput = vaultEdit ?? settings.vaultPath;
  const settingsDisabled = !settingsLoaded || switchingVault;
  const [savedToast, setSavedToast] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [refreshingGpu, setRefreshingGpu] = useState(false);
  const [osPrefersDark, setOsPrefersDark] = useState(() =>
    typeof window !== "undefined"
      ? window.matchMedia("(prefers-color-scheme: dark)").matches
      : true
  );

  useEffect(() => {
    setVaultInput(null);
  }, [settings.vaultPath]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const listener = (e: MediaQueryListEvent) => setOsPrefersDark(e.matches);
    mq.addEventListener("change", listener);
    return () => mq.removeEventListener("change", listener);
  }, []);

  const handleSaveVaultPath = async (e: FormEvent) => {
    e.preventDefault();
    if (settingsDisabled) return;
    const cleaned = vaultInput.trim();
    if (!cleaned) {
      setErrorMsg("保险库路径不能为空。");
      return;
    }
    if (cleaned === settings.vaultPath) return;
    setSavedToast(false);
    setErrorMsg(null);
    try {
      await onSwitchVault(cleaned);
      setSavedToast(true);
      setTimeout(() => setSavedToast(false), 2000);
    } catch (err) {
      setVaultInput(null);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleThemeSelect = (themeMode: ThemeMode) => {
    onSaveSettings({ themeMode });
  };

  const handleViewSelect = (shelfViewMode: ShelfViewMode) => {
    onSaveSettings({ shelfViewMode });
  };

  const handleDefaultGpuSelect = (defaultGpuMode: GpuMode) => {
    onSaveSettings({ defaultGpuMode });
  };

  const handleBrowseVaultFolder = async () => {
    try {
      const picked = await tauriClient.pickFolderDialog(
        "选择 GalVault 保险库根目录",
        vaultInput.trim() || undefined
      );
      if (picked) {
        setVaultInput(picked);
        setErrorMsg(null);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const isCDriveWarning = /^[cC]:[\\/]/.test(vaultInput.trim());

  return (
    <div className="gv-subpage">
      <h1 className="gv-section-heading"><Win98SettingsIcon />全局设置</h1>
      <fieldset className="w98-groupbox">
        <legend>外观与书架</legend>
        <div className="gv-settings-row">
          <span>界面外观主题</span>
          <div role="group" aria-label="外观主题" className="flex flex-wrap gap-1">
            {THEME_OPTIONS.map(({ mode, label, Icon }) => (
              <button key={mode} type="button" onClick={() => handleThemeSelect(mode)}
                disabled={settingsDisabled} aria-pressed={settings.themeMode === mode} className="gv-action">
                <Icon />{label}
                {mode === "system" && <span>（当前{osPrefersDark ? "深色" : "浅色"}）</span>}
              </button>
            ))}
          </div>
        </div>
        <div className="gv-settings-row">
          <span>默认书架视图</span>
          <div role="group" aria-label="默认书架视图" className="flex flex-wrap gap-1">
            {SHELF_OPTIONS.map(({ mode, label, Icon }) => (
              <button key={mode} type="button" onClick={() => handleViewSelect(mode)}
                disabled={settingsDisabled} aria-pressed={settings.shelfViewMode === mode} className="gv-action">
                <Icon />{label}
              </button>
            ))}
          </div>
        </div>
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>沙盒与游戏启动</legend>
        <label className="inline-flex items-center gap-2">
          <input
            type="checkbox"
            name="autoHideSandboxTaskbar"
            aria-describedby="sandbox-taskbar-hint"
            disabled={settingsDisabled}
            checked={settings.autoHideSandboxTaskbar}
            onChange={(e) => onSaveSettings({ autoHideSandboxTaskbar: e.target.checked })}
          />
          启动游戏时自动隐藏沙盒任务栏
        </label>
        <p id="sandbox-taskbar-hint" className="ml-6 text-[var(--gv-text-secondary)]">
          启动游戏前自动收起 Windows 沙盒底栏，避免遮挡游戏底部对话框，鼠标移至沙盒底边仍可随时呼出
        </p>
        <div className="gv-settings-row">
          <span>新导入游戏默认显卡策略</span>
          <div className="flex flex-wrap gap-1">
            <button type="button" onClick={() => handleDefaultGpuSelect("autoVgpu")}
              disabled={settingsDisabled} aria-pressed={settings.defaultGpuMode === "autoVgpu"} className="gv-action">
              自动启用 vGPU 硬件加速（推荐）
            </button>
            <button type="button" onClick={() => handleDefaultGpuSelect("softwareOnly")}
              disabled={settingsDisabled} aria-pressed={settings.defaultGpuMode === "softwareOnly"} className="gv-action">
              默认纯 CPU WARP 软渲染
            </button>
          </div>
        </div>
        <p className="text-[var(--gv-text-secondary)]">
          vGPU 自动适配外接 OCuLink 独显与集成核显。老游戏若出现花屏，可在游戏属性中单独切换为软渲染。
        </p>
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>双显卡与 vGPU 动态适配诊断</legend>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={refreshingGpu}
            onClick={async () => {
              setRefreshingGpu(true);
              try {
                await onRefreshGpu();
              } finally {
                setRefreshingGpu(false);
              }
            }}
            className="w98-btn"
          >
            <Win98ScanIcon />重新检测
          </button>
          {gpuStatus ? (
            <>
              <span>拓扑识别：{gpuStatus.hasDualGpu ? "双显卡在线（独显 + 核显）" : "单显卡模式"}</span>
              <span>推荐策略：{gpuStatus.recommendedGpuMode === "autoVgpu" ? "自动启用 vGPU 硬件加速" : "纯 CPU WARP 软渲染"}</span>
            </>
          ) : <span>显卡诊断信息暂不可用，可点击重新检测。</span>}
        </div>
        {gpuStatus && (
          <ul className="w98-sunken gv-detail-list">
            {gpuStatus.adapters.map((adapter) => (
              <li key={`${adapter.name}-${adapter.driverVersion}`} className="flex flex-wrap items-center gap-2">
                <Win98MonitorIcon />
                <span>{adapter.name}</span>
                <span>{adapter.isDiscrete ? "独立显卡" : "集成核显"}</span>
                <span className="ml-auto font-mono">驱动版本：{adapter.driverVersion || "系统默认驱动"}</span>
              </li>
            ))}
          </ul>
        )}
      </fieldset>

      <fieldset className="w98-groupbox">
        <legend>保险库（Vault）根目录配置</legend>
        <div className="flex flex-wrap items-center gap-2">
          <Win98VaultIcon />
          <span className="flex-1 select-text break-all">当前生效目录 <code>{settings.vaultPath}</code></span>
          <button type="button" disabled={settingsDisabled} onClick={() => setVaultInput(RECOMMENDED_VAULT_PATH)}
            className="w98-btn">填入推荐路径 {RECOMMENDED_VAULT_PATH}</button>
        </div>
        <p className="text-[var(--gv-text-secondary)]">
          保险库存放索引、只读运行库、托管游戏与存档快照。建议选择空间充足的非系统盘，并与源码工作区分开。
        </p>
        {isCDriveWarning && (
          <div className="gv-notice gv-warning">
            当前路径位于 C 盘。若 D 盘可用，可选择上方推荐路径以节省系统盘空间。
          </div>
        )}

        {errorMsg && (
          <div role="alert" className="gv-notice gv-alert whitespace-pre-wrap">
            {errorMsg}
          </div>
        )}

        <form onSubmit={handleSaveVaultPath} aria-busy={switchingVault} className="flex flex-wrap items-center gap-2.5">
          <input
            type="text"
            disabled={settingsDisabled}
            value={vaultInput}
            onChange={(e) => setVaultInput(e.target.value)}
            aria-label="目标保险库目录绝对路径"
            className="gv-field flex-1 basis-52 font-mono"
          />
          <button
            type="button"
            disabled={settingsDisabled}
            onClick={() => void handleBrowseVaultFolder()}
            className="w98-btn"
          >
            <Win98FolderIcon className="size-4" />
            <span>浏览…</span>
          </button>
          <button
            type="submit"
            disabled={settingsDisabled || vaultInput.trim() === settings.vaultPath}
            className="w98-btn-default"
          >
            <span aria-live="polite">{switchingVault ? "正在切换并加载…" : !settingsLoaded ? "等待读取设置" : savedToast ? "已生效" : "保存路径"}</span>
          </button>
        </form>
      </fieldset>

      <VaultStorageCard key={settings.vaultPath} vaultPath={settings.vaultPath}
        enabled={!settingsDisabled} sandboxBusyReason={sandboxBusyReason} />
    </div>
  );
}
