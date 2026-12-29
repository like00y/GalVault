import type { EngineDetectionResult, SandboxPolicy } from "../types/models";
import { mergeRecommendedLaunchArgs } from "./startupSettings";

type Recipe = Pick<SandboxPolicy, "enabledRuntimeModules" | "useLocaleEmulator" | "launchArgs"> & {
  memoryInput: string;
  networkEnabled: boolean;
};

export function applyEngineRecommendation(current: Recipe, detection: EngineDetectionResult) {
  const modules = new Set([...current.enabledRuntimeModules, ...detection.recommendedRuntimes]);
  if (detection.recommendLocaleEmulator) modules.add("localeEmulator");
  return {
    ...current,
    ...mergeRecommendedLaunchArgs(current.launchArgs, detection.recommendedLaunchArgs ?? [], current),
    enabledRuntimeModules: [...modules],
    useLocaleEmulator: detection.recommendLocaleEmulator,
    memoryInput: detection.recommendedMemoryMb == null ? current.memoryInput : String(detection.recommendedMemoryMb),
  };
}
