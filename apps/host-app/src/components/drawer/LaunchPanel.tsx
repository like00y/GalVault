import {
  Win98BoxIcon, Win98FontIcon, Win98GlobeIcon, Win98MonitorIcon,
  Win98RuntimeFolderIcon, Win98ScanIcon, Win98VaultIcon, Win98WarningIcon,
} from "../Win98Icons";
import {
  RTP_DISPLAY_NAMES,
  RUNTIME_MODULE_CATALOG,
  rtpToRuntimeModuleId,
} from "../../constants/runtimeCatalog";
import type { GameProfile, RuntimeModuleId, RuntimeModuleStatus, SandboxPolicy } from "../../types/models";
import { formatGameEngine } from "../../utils/formatters";
import type { PolicyEdit } from "../../utils/gameUpdates";
import { ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS, mergeRecommendedLaunchArgs, NETWORK_RECOMMENDATION_NOTICE } from "../../utils/startupSettings";
import { GameStartupSettings } from "../GameStartupSettings";
import { LaunchArgsWarning } from "../LaunchArgsWarning";

const runtimeBadges = {
  verified: { label: "已就绪", className: "gv-ready" },
  unverifiedLocal: { label: "本地来源", className: "gv-warning" },
  corrupted: { label: "校验异常", className: "gv-alert" },
  notInstalled: { label: "未装配", className: "" },
} as const;

interface LaunchPanelProps {
  game: GameProfile;
  policy: SandboxPolicy;
  startupLocked: boolean;
  savingPolicy: boolean;
  onToggleNetworking: () => void;
  onEditPolicy: (changes: Partial<SandboxPolicy> | PolicyEdit) => Promise<boolean>;
  onLocaleEmulatorChange: (checked: boolean) => void;
  onAutoSnapshotChange: (checked: boolean) => void;

  exeInputId: string;
  launchExeInputId: string;
  editExe: string;
  exeDirty: boolean;
  selectedOverride: string;
  auxiliaryExes: readonly string[];
  candidatesLoaded: boolean;
  scanningExes: boolean;
  exeScanError: string | null;
  overrideDisabled: boolean;
  scanDisabled: boolean;
  onExeChange: (path: string) => void;
  onOverrideChange: (path: string) => void;
  onScanExecutables: () => void;

  runtimeStatuses: readonly RuntimeModuleStatus[];
  onToggleRuntimeModule: (moduleId: RuntimeModuleId, checked: boolean) => void;
  onNavigateToRuntimePack?: () => void;
}

export function LaunchPanel({
  game, policy, startupLocked, savingPolicy, onToggleNetworking, onEditPolicy,
  onLocaleEmulatorChange, onAutoSnapshotChange,
  exeInputId, launchExeInputId, editExe, exeDirty, selectedOverride, auxiliaryExes,
  candidatesLoaded, scanningExes, exeScanError, overrideDisabled, scanDisabled,
  onExeChange, onOverrideChange, onScanExecutables,
  runtimeStatuses, onToggleRuntimeModule, onNavigateToRuntimePack,
}: LaunchPanelProps) {
  const statusByModule = new Map<RuntimeModuleId, RuntimeModuleStatus>(
    runtimeStatuses.map((s) => [s.moduleId, s])
  );

  const networkEnabled = policy.networkMode === "enabled";
  // 点击和保存出队时任一状态允许联网，均跳过会关闭内部沙盒的参数。
  const mergeWebGL = (current: SandboxPolicy) => mergeRecommendedLaunchArgs(
    current.launchArgs, ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS,
    { networkEnabled: networkEnabled || current.networkMode === "enabled" },
  );
  const webGL = game.detectedEngine === "electron" ? mergeWebGL(policy) : null;
  const additions = webGL?.launchArgs.slice(policy.launchArgs.length) ?? [];

  const detectedRtpModuleId = game.detectedRtp
    ? rtpToRuntimeModuleId(game.detectedRtp)
    : null;
  const rtpState = detectedRtpModuleId
    ? statusByModule.get(detectedRtpModuleId)?.verificationState
    : undefined;
  const isLocalRtp = rtpState === "unverifiedLocal";
  const showRtpMissingBanner = Boolean(
    game.detectedRtp && (!detectedRtpModuleId || rtpState === "notInstalled" || rtpState === "corrupted")
  );
  const showRtpUncheckedBanner = Boolean(
    game.detectedRtp &&
      detectedRtpModuleId &&
      (rtpState === "verified" || isLocalRtp) &&
      !policy.enabledRuntimeModules.includes(detectedRtpModuleId)
  );

  return (
    <>
      {/* 单游戏隔离策略即时开关面板 */}
      <fieldset className="w98-groupbox">
        <legend>隔离策略</legend>
        {game.detectedEngine && (
          <span className="gv-badge gv-info text-xs">
            <Win98ScanIcon />引擎识别 · {formatGameEngine(game.detectedEngine)}
          </span>
        )}
        <LaunchArgsWarning networkEnabled={networkEnabled} launchArgs={policy.launchArgs} />
        {startupLocked && (
          <p role="status" className="text-xs text-[var(--gv-text-secondary)]">
            沙盒退出并完成结算后可修改启动配置。标题和退出自动快照仍可调整。
          </p>
        )}

        <div className="gv-policy-list">
          {/* 联网权限（带琥珀二次确认） */}
          <div className="flex items-center justify-between gap-3">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5 font-medium">
                <Win98GlobeIcon className="size-4" />
                <span>允许单游戏联网</span>
              </div>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                {policy.networkMode === "disabled"
                  ? "默认断网，仅此游戏可单独放行"
                  : "此游戏已联网，其他游戏的设置不受影响"}
              </p>
            </div>
            <button
              type="button"
              role="switch"
              disabled={startupLocked}
              aria-checked={networkEnabled}
              onClick={onToggleNetworking}
              aria-label="允许单游戏联网"
              className="gv-toggle gv-network"
            />
          </div>

          {/* vGPU / 纯 CPU 软渲染 */}
          <div className="flex items-center justify-between gap-3">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5 font-medium">
                <Win98MonitorIcon />
                <span>显卡渲染模式</span>
              </div>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                老游戏花屏时可改用纯 CPU 软渲染
              </p>
            </div>
            <select
              name="gpuMode"
              disabled={startupLocked}
              value={policy.gpuMode}
              onChange={(e) => {
                const gpuMode = e.target.value === "softwareOnly" ? "softwareOnly" : "autoVgpu";
                void onEditPolicy({ gpuMode });
              }}
              aria-label="显卡渲染模式"
              className="gv-field shrink-0 cursor-pointer"
            >
              <option value="autoVgpu">启用 vGPU 加速</option>
              <option value="softwareOnly">纯 CPU 软渲染</option>
            </select>
          </div>

          {/* 游戏本体只读保护 */}
          <label className="flex items-center justify-between gap-3 cursor-pointer">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5 font-medium">
                <Win98VaultIcon />
                <span>游戏本体目录只读挂载</span>
              </div>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                游戏需要在本体目录写入存档时，请关闭此项
              </p>
            </div>
            <input
              type="checkbox"
              name="gameDirReadOnly"
              disabled={startupLocked}
              checked={policy.gameDirReadOnly}
              onChange={(e) => void onEditPolicy({ gameDirReadOnly: e.target.checked })}
              className="gv-toggle"
            />
          </label>

          {/* Locale Emulator 日语转区 */}
          <label className="flex items-center justify-between gap-3 cursor-pointer">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5 font-medium">
                <Win98FontIcon className="size-4" />
                <span>Locale Emulator 日语转区启动</span>
              </div>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                在沙盒内应用日语环境（CP932 / LCID 1041）
              </p>
            </div>
            <input
              type="checkbox"
              name="useLocaleEmulator"
              disabled={startupLocked}
              checked={policy.useLocaleEmulator}
              onChange={(e) => onLocaleEmulatorChange(e.target.checked)}
              className="gv-toggle"
            />
          </label>

          {/* 退出自动快照 */}
          <label className="flex items-center justify-between gap-3 cursor-pointer">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5 font-medium">
                <Win98BoxIcon />
                <span>每次退出自动创建存档快照</span>
              </div>
              <p className="text-xs text-[var(--gv-text-secondary)]">
                备份存档与注册表，滚动保留最近 10 份
              </p>
            </div>
            <input
              type="checkbox"
              name="autoSnapshotOnExit"
              checked={policy.autoSnapshotOnExit}
              onChange={(e) => onAutoSnapshotChange(e.target.checked)}
              className="gv-toggle"
            />
          </label>
        </div>
      </fieldset>

      {webGL && (
        <fieldset className="w98-groupbox">
          <legend>Electron WebGL 兼容建议</legend>
          <p>若人物骨骼缺失、画面异常或严重卡顿，可手动启用 vGPU 显卡加速，并将沙盒内存设为 8192 MB。</p>
          <p>仅建议在默认断网沙盒中使用全套参数。<code>--no-sandbox</code> 会关闭浏览器内部沙盒，外层 Windows 沙盒仍保留隔离。</p>
          <p>使用 <code>--in-process-gpu</code> 时，显卡驱动重置会使游戏直接退出。</p>
          {webGL.skippedNoSandbox && <p className="text-[var(--gv-warning)]">{NETWORK_RECOMMENDATION_NOTICE}</p>}
          {additions.length > 0 ? (
            <>
              <p className="break-words">将补全 <code>{additions.join(" ")}</code></p>
              <button type="button" className="gv-action gv-action-blue" disabled={startupLocked || savingPolicy}
                onClick={() => void onEditPolicy((current) => ({ launchArgs: mergeWebGL(current).launchArgs }))}>
                补全 WebGL 兼容参数
              </button>
            </>
          ) : !webGL.truncatedByLimit && (
            <p role="status">{savingPolicy ? "正在保存配置…" : "适用的 WebGL 兼容参数已配齐，保留已有同名设置。"}</p>
          )}
          {webGL.truncatedByLimit && (
            <p role="status" className="text-[var(--gv-warning)]">启动参数空间不足，请在「高级启动」中移除不需要的参数后再补全。</p>
          )}
        </fieldset>
      )}

      <GameStartupSettings policy={policy} locked={startupLocked} saving={savingPolicy}
        executableHint={exeScanError ? "扫描失败" : exeDirty ? "路径未保存"
          : selectedOverride ? "本次使用辅助程序" : undefined}
        onEdit={onEditPolicy}>
        <div className="space-y-1">
          <label
            htmlFor={exeInputId}
            className="block text-xs text-[var(--gv-text-secondary)]"
          >
            主启动程序（相对路径）
          </label>
          <input
            id={exeInputId}
            name="editExe"
            type="text"
            autoCorrect="off"
            autoCapitalize="none"
            spellCheck={false}
            disabled={startupLocked}
            value={startupLocked ? game.exeRelativePath : editExe}
            onChange={(e) => onExeChange(e.target.value)}
            className="gv-field w-full font-mono"
          />
        </div>
        <div className="space-y-2">
          <label htmlFor={launchExeInputId} className="block font-medium">本次启动程序</label>
          <div className="flex gap-2">
            <select id={launchExeInputId} value={selectedOverride} onChange={(e) => onOverrideChange(e.target.value)}
              disabled={overrideDisabled}
              className="gv-field flex-1 font-mono">
              <option value="">默认主程序（{game.exeRelativePath}）</option>
              {auxiliaryExes.map((path) => <option key={path} value={path}>{path}</option>)}
            </select>
            <button type="button" disabled={scanDisabled} onClick={onScanExecutables}
              className="gv-action">
              {scanningExes ? "扫描中…" : candidatesLoaded ? "刷新候选" : "加载候选"}
            </button>
          </div>
          {exeScanError ? <p role="alert" className="break-words text-[var(--gv-alert)]">{exeScanError}</p> : (
            <p className="text-[var(--gv-text-secondary)]" aria-live="polite">
              {candidatesLoaded && auxiliaryExes.length === 0 ? "游戏目录中未找到辅助 .exe。" : "临时选择仅用于本次启动，档案主程序保持原值。"}
            </p>
          )}
        </div>
      </GameStartupSettings>

      {/* 单游戏运行库模块勾选面板 */}
      <fieldset className="w98-groupbox">
        <legend>
          <Win98RuntimeFolderIcon className="mr-1 inline-block" />
          只读挂载运行库（已启用 {policy.enabledRuntimeModules.length} 项）
        </legend>
        {/* 老版 RPG Maker RTP 未安装或未勾选温和提示横幅 */}
        {game.detectedRtp && showRtpMissingBanner && (
          <div className="gv-notice gv-warning flex items-start gap-2.5">
            <Win98WarningIcon />
            <div className="space-y-1.5 flex-1">
              <div className="font-semibold">
                检测到《{RTP_DISPLAY_NAMES[game.detectedRtp]}》引擎依赖，{rtpState === "corrupted" ? "该 RTP 校验异常" : "尚未安装该 RTP"}
              </div>
              <p className="text-xs">
                若本作属于不含公共素材的精简包，启动可能提示缺图或缺音频。
                {detectedRtpModuleId
                  ? "建议前往「运行库配件箱」官方直链下载或离线导入对应 RTP 安装包。"
                  : "「运行库配件箱」暂未收录该版本的 RTP。"}
              </p>
              {detectedRtpModuleId && onNavigateToRuntimePack && (
                <button
                  type="button"
                  onClick={onNavigateToRuntimePack}
                  className="gv-action gv-action-blue text-xs"
                >
                  <Win98RuntimeFolderIcon />
                  <span>前往运行库配件箱获取 RTP</span>
                </button>
              )}
            </div>
          </div>
        )}

        {game.detectedRtp && showRtpUncheckedBanner && detectedRtpModuleId && (
          <div className={`gv-notice ${isLocalRtp ? "gv-warning" : "gv-info"} flex items-center justify-between gap-2.5`}>
            <span className="text-xs leading-snug">
              <strong>{RTP_DISPLAY_NAMES[game.detectedRtp]}</strong>
              {isLocalRtp
                ? " 为本地来源，请确认来源可信后再勾选。"
                : " 已就绪，勾选即可在启动时免安装映射注册表。"}
            </span>
            <button
              type="button"
              disabled={startupLocked}
              onClick={() => onToggleRuntimeModule(detectedRtpModuleId, true)}
              className="gv-action gv-action-blue"
            >
              一键勾选
            </button>
          </div>
        )}

        <fieldset disabled={startupLocked} className="w98-sunken gv-detail-list min-w-0">
          <legend className="sr-only">勾选本游戏启动时需动态挂载的绿色运行库模块</legend>
          {RUNTIME_MODULE_CATALOG.map((mod) => {
            const checked = policy.enabledRuntimeModules.includes(mod.id);
            const badge = runtimeBadges[statusByModule.get(mod.id)?.verificationState ?? "notInstalled"];

            return (
              <label
                key={mod.id}
                className="flex items-start gap-2"
              >
                <input
                  type="checkbox"
                  name={`runtime-${mod.id}`}
                  checked={checked}
                  onChange={(e) => onToggleRuntimeModule(mod.id, e.target.checked)}
                  className="mt-0.5 size-3.5 shrink-0"
                />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-[var(--gv-text-primary)]">
                      {mod.displayName}
                    </span>
                    <span className={`gv-badge shrink-0 ${badge.className}`}>
                      {badge.label}
                    </span>
                  </div>
                  <p className="text-xs leading-snug text-[var(--gv-text-secondary)]">
                    {mod.injectionMechanism}
                  </p>
                </div>
              </label>
            );
          })}
        </fieldset>
      </fieldset>
    </>
  );
}
