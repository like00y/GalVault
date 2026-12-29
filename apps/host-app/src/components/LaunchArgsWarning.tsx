import { hasSandboxWeakeningLaunchArg } from "../utils/startupSettings";
import { Win98AlertIcon } from "./Win98Icons";

export function LaunchArgsWarning({ networkEnabled, launchArgs }: {
  networkEnabled: boolean;
  launchArgs: readonly string[];
}) {
  if (!networkEnabled || !hasSandboxWeakeningLaunchArg(launchArgs)) return null;
  return (
    <div role="alert" className="gv-notice gv-alert flex items-start gap-2">
      <Win98AlertIcon />
      <div>
        <strong>安全风险 · 已允许联网</strong>
        <p><code>--no-sandbox</code> 会关闭浏览器引擎内部沙盒，<code>--disable-gpu-sandbox</code> 会关闭 GPU 进程沙盒。
          仅建议在默认断网沙盒中使用。请移除相关参数或切回断网隔离。</p>
      </div>
    </div>
  );
}
