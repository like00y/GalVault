import type { ReactNode } from "react";
import { Win98RuntimeFolderIcon, Win98WarningIcon } from "../Win98Icons";
import { RTP_DISPLAY_NAMES, RUNTIME_MODULE_CATALOG } from "../../constants/runtimeCatalog";
import type { EngineDetectionResult, GpuMode, RtpKind, RuntimeModuleId } from "../../types/models";
import { NETWORK_RECOMMENDATION_NOTICE } from "../../utils/startupSettings";
import { EngineDetectionBadge } from "../EngineDetectionBadge";
import { LaunchArgsWarning } from "../LaunchArgsWarning";

interface ImportPolicyFieldsProps {
  engineDetection: EngineDetectionResult | null;
  activeDetectedRtp: RtpKind | null;
  recommendationFeedback: string;
  pendingLaunchArgs: readonly string[];
  skippedNoSandbox: boolean;
  launchArgs: readonly string[];
  availableModules: ReadonlySet<RuntimeModuleId>;
  runtimeModules: readonly RuntimeModuleId[];
  autoSnapshotOnExit: boolean;
  recommendedGpuMode: GpuMode | null;
  gpuMode: GpuMode;
  useLocaleEmulator: boolean;
  gameDirReadOnly: boolean;
  networkEnabled: boolean;
  memoryInput: string;
  isBusy: boolean;
  discardFailed: boolean;
  onApplyRecommendation: () => void;
  onRuntimeModuleChange: (id: RuntimeModuleId, checked: boolean) => void;
  onAutoSnapshotChange: (checked: boolean) => void;
  onGpuModeChange: (mode: GpuMode) => void;
  onLocaleEmulatorChange: (checked: boolean) => void;
  onGameDirReadOnlyChange: (checked: boolean) => void;
  onNetworkChange: (checked: boolean) => void;
  onLaunchArgsChange: (args: string[]) => void;
  onMemoryChange: (value: string) => void;
  /** 保持目标字段在运行库和隔离开关之间的原有顺序。 */
  children: ReactNode;
}

export function ImportPolicyFields({
  engineDetection, activeDetectedRtp, recommendationFeedback, availableModules, runtimeModules,
  autoSnapshotOnExit, recommendedGpuMode, gpuMode, useLocaleEmulator, gameDirReadOnly,
  networkEnabled, memoryInput, isBusy, discardFailed, onApplyRecommendation, onRuntimeModuleChange,
  onAutoSnapshotChange, onGpuModeChange, onLocaleEmulatorChange, onGameDirReadOnlyChange,
  onNetworkChange, launchArgs, pendingLaunchArgs, skippedNoSandbox, onLaunchArgsChange, onMemoryChange, children,
}: ImportPolicyFieldsProps) {
  return (
    <>
      {engineDetection && (
        <fieldset className="w98-groupbox">
          <legend>引擎检测</legend>
          <EngineDetectionBadge detection={engineDetection} />
          {engineDetection.hints.length > 0 && (
            <ul className="list-disc pl-4 space-y-1 text-[var(--gv-text-secondary)]">
              {engineDetection.hints.map((hint) => <li key={hint}>{hint}</li>)}
            </ul>
          )}
          {pendingLaunchArgs.length > 0 && (
            <div className="space-y-1">
              <p>将补全以下推荐启动参数，保留已有同名项</p>
              <code className="block break-words">{pendingLaunchArgs.join(" ")}</code>
            </div>
          )}
          {skippedNoSandbox && (
            <p className="text-[var(--gv-warning)]">
              {NETWORK_RECOMMENDATION_NOTICE}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" disabled={isBusy || discardFailed} onClick={onApplyRecommendation}
              className="gv-action gv-action-blue">
              一键应用推荐配置
            </button>
            <span role="status" className="text-[var(--gv-text-secondary)]">
              {recommendationFeedback}
            </span>
          </div>
        </fieldset>
      )}

      {/* 老版 RPG Maker RTP 温馨识别提示 */}
      {activeDetectedRtp && (
        <div className="gv-notice gv-info flex items-start gap-2.5">
          <Win98RuntimeFolderIcon />
          <div className="space-y-1 leading-relaxed">
            <div className="font-semibold">
              识别到老版引擎特征：{RTP_DISPLAY_NAMES[activeDetectedRtp]}
            </div>
            <p className="text-xs">
              若游戏依赖公共素材，可在「运行库配件箱」导入对应 RTP。勾选该组件后，沙盒启动时会装配注册表与素材。
            </p>
          </div>
        </div>
      )}

      <fieldset disabled={isBusy} className="w98-groupbox">
        <legend className="font-semibold">
          启动时装配的运行库
        </legend>
        <div className="w98-sunken gv-detail-list grid sm:grid-cols-2">
          {RUNTIME_MODULE_CATALOG.filter(({ id }) => availableModules.has(id)).map(({ id, displayName }) => (
            <label key={id} className="flex items-center gap-2">
              <input className="size-3.5 shrink-0"
                type="checkbox"
                checked={runtimeModules.includes(id)}
                onChange={(event) => onRuntimeModuleChange(id, event.target.checked)}
              />
              {displayName}
            </label>
          ))}
        </div>
      </fieldset>

      {children}

      <fieldset className="w98-groupbox">
        <legend>沙盒隔离与兼容参数（默认最严格断网隔离）</legend>
        <div>
          <label className="inline-flex items-center gap-1.5 text-xs text-[var(--gv-text-secondary)] cursor-pointer">
            <input
              type="checkbox"
              name="autoSnapshotOnExit"
              checked={autoSnapshotOnExit}
              onChange={(e) => onAutoSnapshotChange(e.target.checked)}
              className="gv-toggle"
            />
            <span>退出自动快照</span>
          </label>
        </div>

        <div role="note" className="gv-notice gv-warning flex items-start gap-2.5">
          <Win98WarningIcon />
          <div className="space-y-1 leading-relaxed">
            <strong>安全建议</strong>
            <p>对于不信任来源的游戏，建议开启「游戏本体只读挂载」，并关闭 vGPU，改用「纯 CPU 软渲染」。</p>
            <p>若老游戏需要在主程序同目录写入存档，再按需关闭本体只读。</p>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <label className="flex cursor-pointer flex-row-reverse items-start justify-end gap-2">
            <div>
              <div className="font-medium">启用 vGPU 显卡加速</div>
              <div className="text-xs text-[var(--gv-text-secondary)]">
                {recommendedGpuMode === null ? "暂无显卡探测结果"
                  : recommendedGpuMode === "autoVgpu" ? "系统推荐 vGPU 硬件加速" : "系统推荐纯 CPU WARP 软渲染"}
              </div>
            </div>
            <input
              type="checkbox"
              name="enableVgpu"
              checked={gpuMode === "autoVgpu"}
              onChange={(e) =>
                onGpuModeChange(e.target.checked ? "autoVgpu" : "softwareOnly")
              }
              className="gv-toggle"
            />
          </label>

          <label className="flex cursor-pointer flex-row-reverse items-start justify-end gap-2">
            <div>
              <div className="font-medium">Locale Emulator 日区转区</div>
              <div className="text-xs text-[var(--gv-text-secondary)]">
                修复日文原版 Galgame 乱码报错
              </div>
            </div>
            <input
              type="checkbox"
              name="useLocaleEmulator"
              disabled={isBusy}
              checked={useLocaleEmulator}
              onChange={(e) => onLocaleEmulatorChange(e.target.checked)}
              className="gv-toggle"
            />
          </label>

          <label className="flex cursor-pointer flex-row-reverse items-start justify-end gap-2">
            <div>
              <div className="font-medium">游戏本体只读挂载</div>
              <div className="text-xs text-[var(--gv-text-secondary)]">
                防篡改本体（老游戏写同目录存档时勿开）
              </div>
            </div>
            <input
              type="checkbox"
              name="gameDirReadOnly"
              checked={gameDirReadOnly}
              onChange={(e) => onGameDirReadOnlyChange(e.target.checked)}
              className="gv-toggle"
            />
          </label>

          <label className="flex cursor-pointer flex-row-reverse items-start justify-end gap-2">
            <div>
              <div className="font-medium">允许该游戏访问网络</div>
              <div className="text-xs text-[var(--gv-text-secondary)]">
                默认强制关闭，开启将亮琥珀提醒灯
              </div>
            </div>
            <input
              type="checkbox"
              name="networkEnabled"
              checked={networkEnabled}
              onChange={(e) => onNetworkChange(e.target.checked)}
              className="gv-toggle gv-network"
            />
          </label>
        </div>

        <LaunchArgsWarning networkEnabled={networkEnabled} launchArgs={launchArgs} />
        <div className="space-y-1">
          <div className="flex items-center justify-between gap-2">
            <span>启动参数（每行一条，忽略空行）</span>
            {launchArgs.length > 0 && (
              <button type="button" className="gv-danger-button" onClick={() => onLaunchArgsChange([])}>清空参数</button>
            )}
          </div>
          <textarea name="launchArgs" aria-label="启动参数" rows={Math.min(6, Math.max(2, launchArgs.length))}
            className="w98-sunken block w-full resize-y p-1 font-mono" spellCheck={false}
            value={launchArgs.join("\n")} placeholder="例如 -windowed"
            onChange={(e) => onLaunchArgsChange(e.target.value ? e.target.value.split(/\r?\n/) : [])} />
        </div>

        <label className="block space-y-1.5">
          <span className="font-medium">沙盒内存配额（MB）</span>
          <input name="memoryMb" inputMode="numeric" disabled={isBusy} value={memoryInput}
            onChange={(e) => onMemoryChange(e.target.value)} placeholder="留空使用系统默认"
            className="gv-field block w-full max-w-xs" />
          <span className="block text-xs text-[var(--gv-text-secondary)]">可填写 2048–65536 MB。</span>
        </label>

        {networkEnabled && (
          <div className="gv-notice gv-warning flex items-center gap-2">
            <Win98WarningIcon />
            <span>
              醒目提醒：开启联网后沙盒内程序可访问外网，建议仅对确需在线验证的正版独立作品开启。
            </span>
          </div>
        )}
      </fieldset>
    </>
  );
}
