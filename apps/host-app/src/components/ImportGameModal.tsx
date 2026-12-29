import { useId, useLayoutEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Win98AlertIcon, Win98RollbackIcon, Win98ShieldIcon } from "./Win98Icons";
import { tauriClient } from "../api/tauriClient";
import { rtpToRuntimeModuleId } from "../constants/runtimeCatalog";
import {
  RECOMMENDED_IMPORT_RUNTIME_MODULES,
  classifyImportSourcePath,
  normalizeImportSourcePath,
  createImportSandboxPolicy,
  type ContinueIsolatedImportRequest,
  type FinalizeIsolatedImportRequest,
  type FolderScanResult,
  type GpuMode,
  type ImportGameFolderRequest,
  type ImportStorageModeChoice,
  type IsolatedImportStagingResult,
  type RtpKind,
  type RuntimeModuleId,
  type StageIsolatedImportRequest,
} from "../types/models";
import { applyEngineRecommendation } from "../utils/importRecommendations";
import { createRequestSequence } from "../utils/interactionGuards";
import { discardImportStaging } from "../utils/libraryActions";
import { parseMemoryQuota, validateLaunchArgs } from "../utils/startupSettings";
import { normalizeWindowsPath } from "../utils/windowsPath";
import { ImportPolicyFields } from "./import/ImportPolicyFields";
import { describeImportRelay, ImportRelaySection } from "./import/ImportRelaySection";
import { ImportActionFields, ImportSourceForm } from "./import/ImportSourceForm";
import { ImportTargetForm } from "./import/ImportTargetForm";
import { NativeModal } from "./NativeModal";

export interface ImportSource {
  generation: number;
  path: string;
}

// 只用于比较，提交时仍使用后端扫描确认的原路径。保留盘符根和 UNC 前缀。
function folderKey(path: string) {
  return normalizeWindowsPath(normalizeImportSourcePath(path)).toLowerCase();
}

interface ImportGameModalProps {
  source: ImportSource | null;
  onClose: () => void;
  onOperationBusy: (busy: boolean) => void;
  onNotify: (kind: "success", message: string) => void;
  defaultGpuMode: GpuMode;
  recommendedGpuMode: GpuMode | null;
  vaultPath: string;
  onScanFolder: (folderPath: string) => Promise<FolderScanResult>;
  onConfirmImport: (req: ImportGameFolderRequest) => Promise<void>;
  onStageIsolatedImport: (
    req: StageIsolatedImportRequest
  ) => Promise<IsolatedImportStagingResult>;
  onContinueIsolatedImport: (
    req: ContinueIsolatedImportRequest
  ) => Promise<IsolatedImportStagingResult>;
  onFinalizeIsolatedImport: (req: FinalizeIsolatedImportRequest) => Promise<void>;
  onCancelIsolatedImport: (stagingId: string) => Promise<void>;
}

/**
 * 全格式游戏入库与「断网沙盒全隔离拆包/安装向导」弹窗：
 * - 已解压文件夹：纯静态零执行扫描，提供「移入保险库托管」vs「原地引用」双模式；
 * - 压缩包、镜像和分卷包：静态探测改后缀包与拼接包，未识别时可手动选择暂存文件接力；
 * - 安装程序（setup.exe / .msi）：在断网沙盒交互桌面运行安装向导（支持可选静默参数），自动归拢扫描候选主程序；
 * - 拆包/安装完成后默认保留原包。取消关闭或换源前清理暂存目录，失败时可重试。
 */
export function ImportGameModal({
  source,
  onClose,
  onOperationBusy,
  onNotify,
  defaultGpuMode = "softwareOnly",
  recommendedGpuMode,
  vaultPath,
  onScanFolder,
  onConfirmImport,
  onStageIsolatedImport,
  onContinueIsolatedImport,
  onFinalizeIsolatedImport,
  onCancelIsolatedImport,
}: ImportGameModalProps) {
  const sourcePathInputId = useId();
  const actionInputId = useId();
  const stagingProgressLabelId = useId();
  const titleInputId = useId();
  const exeInputId = useId();
  const tagsInputId = useId();
  const coverInputId = useId();
  const deleteSourceCheckboxId = useId();

  const [sourceInput, setSourceInput] = useState("");
  const [forceArchiveMode, setForceArchiveMode] = useState(false);
  const [scanResult, setScanResult] = useState<FolderScanResult | null>(null);
  const [stagingResult, setStagingResult] = useState<IsolatedImportStagingResult | null>(null);

  const relay = useMemo(() => stagingResult && describeImportRelay(stagingResult), [stagingResult]);
  const [relayIndex, setRelayIndex] = useState(0);
  const [relayExpanded, setRelayExpanded] = useState<boolean | null>(null);
  const [manualFinalize, setManualFinalize] = useState(false);
  const selectedRelay = relay && !relay.atLimit ? relay.candidates[relayIndex] : undefined;
  // 只保留当前选中文件的密码或安装参数，换源、换文件或接力成功时清空。
  const [actionInput, setActionInput] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const resetActionInput = () => {
    setActionInput("");
    setShowPassword(false);
  };

  const [isScanning, setIsScanning] = useState(false);
  const [scanFailed, setScanFailed] = useState(false);
  const [isStagingIsolated, setIsStagingIsolated] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isDiscarding, setIsDiscarding] = useState(false);
  const [discardFailed, setDiscardFailed] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // 配置表单字段
  const [title, setTitle] = useState("");
  const [storageMode, setStorageMode] =
    useState<ImportStorageModeChoice>("managedInVault");
  const [exeRelativePath, setExeRelativePath] = useState("");
  const [customExeMode, setCustomExeMode] = useState(false);
  const [tagsInput, setTagsInput] = useState("");
  const [coverImagePath, setCoverImagePath] = useState("");
  const [deleteOriginalSource, setDeleteOriginalSource] = useState(false);

  // 隔离策略开关（新导入游戏初始 gpuMode 优先读取全局设置 defaultGpuMode）
  const [networkEnabled, setNetworkEnabled] = useState(false);
  const [gpuMode, setGpuMode] = useState<GpuMode>(defaultGpuMode);
  // 未手动选择时跟随普通目录的存储模式，显式关闭同样需要保留。
  const [readOnlyOverride, setReadOnlyOverride] = useState<boolean | null>(null);
  const gameDirReadOnly = readOnlyOverride ?? (scanResult !== null && storageMode === "externalReference");
  const [useLocaleEmulator, setUseLocaleEmulator] = useState(false);
  const [memoryInput, setMemoryInput] = useState("");
  const [launchArgs, setLaunchArgs] = useState<string[]>([]);
  const [recommendationFeedback, setRecommendationFeedback] = useState("");
  const [autoSnapshotOnExit, setAutoSnapshotOnExit] = useState(true);
  const [runtimeModules, setRuntimeModules] = useState<RuntimeModuleId[]>(
    () => [...RECOMMENDED_IMPORT_RUNTIME_MODULES]
  );

  // 追踪尚未转正入库的暂存 ID，确保用户点击取消或按 Esc 关闭时自动触发后端清理
  const activeStagingIdRef = useRef<string | null>(null);
  const scanSeqRef = useRef(createRequestSequence());
  const sourceGenerationRef = useRef<number | null>(null);
  const operationBusyRef = useRef(false);
  const sourceLocked = isStagingIsolated || isSubmitting || isDiscarding;
  const isBusy = sourceLocked || isScanning;

  const setOperationBusy = (busy: boolean) => {
    operationBusyRef.current = busy;
    onOperationBusy(busy);
  };

  const resetPolicyDefaults = (rtp: RtpKind | null = null) => {
    const rtpModule = rtp ? rtpToRuntimeModuleId(rtp) : null;
    setNetworkEnabled(false);
    setGpuMode(defaultGpuMode);
    setReadOnlyOverride(null);
    setUseLocaleEmulator(false);
    setMemoryInput("");
    setLaunchArgs([]);
    setRecommendationFeedback("");
    setAutoSnapshotOnExit(true);
    setRuntimeModules(rtpModule ? [...RECOMMENDED_IMPORT_RUNTIME_MODULES, rtpModule] : [...RECOMMENDED_IMPORT_RUNTIME_MODULES]);
    setDeleteOriginalSource(false);
  };

  const isSameFolder = (path: string) => scanResult !== null && folderKey(scanResult.folderPath) === folderKey(path);

  const populateFromFolderScan = (res: FolderScanResult, rescan: boolean) => {
    setStagingResult(null);
    activeStagingIdRef.current = null;
    setScanResult(res);
    setScanFailed(false);
    setSourceInput(res.folderPath);
    if (!rescan) {
      setTitle(res.suggestedTitle || "未命名游戏");
      setTagsInput("");
      setCoverImagePath("");
      setStorageMode("managedInVault");
      resetPolicyDefaults(res.detectedRtp);
    }
    const keepEntry = customExeMode ? Boolean(exeRelativePath.trim()) : res.exeCandidates.includes(exeRelativePath);
    if (!rescan || !keepEntry) {
      setExeRelativePath(res.exeCandidates[0] ?? "");
      setCustomExeMode(res.exeCandidates.length === 0);
    }
    setRecommendationFeedback("");
    setErrorMsg(null);
  };

  const selectRelay = (index: number) => {
    setRelayIndex(index);
    resetActionInput();
    setErrorMsg(null);
  };

  const populateFromIsolatedStaging = (res: IsolatedImportStagingResult) => {
    setScanResult(null);
    setStagingResult(res);
    selectRelay(0);
    setRelayExpanded(null);
    setManualFinalize(false);
    activeStagingIdRef.current = res.stagingId;
    setSourceInput(res.sourcePath);
    setTitle(res.suggestedTitle || "未命名游戏");
    setStorageMode("managedInVault");
    const firstExe = res.exeCandidates[0] ?? "";
    setExeRelativePath(firstExe);
    setCustomExeMode(res.exeCandidates.length === 0);
    setTagsInput("");
    setCoverImagePath("");
    resetPolicyDefaults(res.detectedRtp);
  };

  const afterStagingCleanup = async (proceed: () => void) => {
    if (operationBusyRef.current) return;
    const pendingId = activeStagingIdRef.current;
    if (!pendingId) {
      proceed();
      return;
    }
    setOperationBusy(true);
    setIsDiscarding(true);
    setErrorMsg(null);
    try {
      await discardImportStaging(pendingId, onCancelIsolatedImport, () => {
        activeStagingIdRef.current = null;
        setDiscardFailed(false);
        proceed();
      });
    } catch (err) {
      setDiscardFailed(true);
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setIsDiscarding(false);
      setOperationBusy(false);
    }
  };

  const clearPreparedTarget = () => {
    setScanResult(null);
    setScanFailed(false);
    setStagingResult(null);
    setErrorMsg(null);
    setTitle("");
    setExeRelativePath("");
    setCustomExeMode(false);
    setTagsInput("");
    setCoverImagePath("");
    resetPolicyDefaults();
  };

  const changeSource = (path: string, asArchive = false) => {
    scanSeqRef.current.advance();
    setIsScanning(false);
    setSourceInput(path);
    setForceArchiveMode(asArchive);
    setManualFinalize(false);
    resetActionInput();
    if (asArchive || !isSameFolder(path)) clearPreparedTarget();
  };

  const scanFolder = async (path: string) => {
    const generation = scanSeqRef.current.advance();
    const isCurrent = () => scanSeqRef.current.isCurrent(generation);
    const rescan = isSameFolder(path);
    setSourceInput(path);
    setErrorMsg(null);
    setIsScanning(true);
    try {
      const res = await onScanFolder(normalizeImportSourcePath(path));
      if (isCurrent()) populateFromFolderScan(res, rescan && isSameFolder(res.folderPath));
    } catch (err) {
      if (!isCurrent()) return;
      // 保留同源草稿以便重试，禁止拿旧的扫描结果直接入库。
      setScanFailed(true);
      const message = err instanceof Error ? err.message : String(err);
      if (/不是(?:普通)?(?:文件夹|目录)/.test(message)) {
        clearPreparedTarget();
        setForceArchiveMode(true);
      } else {
        setErrorMsg(message);
      }
    } finally {
      if (isCurrent()) setIsScanning(false);
    }
  };

  useLayoutEffect(() => {
    const generation = source?.generation ?? null;
    if (sourceGenerationRef.current === generation) return;
    const path = source?.path ?? "";
    const acceptSource = () => {
      sourceGenerationRef.current = generation;
      changeSource(path);
      if (!path) return;
      const kind = classifyImportSourcePath(path);
      if (kind === "folder") void scanFolder(path);
      else onNotify("success", kind === "archive"
        ? "已识别为压缩包或镜像，可在断网沙盒中拆包。"
        : "已识别为 .exe 或 .msi 安装程序，可在断网沙盒中安装。");
    };
    if (source) void afterStagingCleanup(acceptSource);
    else acceptSource();
  }, [source]);

  const handleBrowseGameFolder = async () => {
    if (isBusy) return;
    if (forceArchiveMode) changeSource(sourceInput);
    const generation = scanSeqRef.current.current();
    try {
      const picked = await tauriClient.pickFolderDialog("选择待导入的游戏文件夹");
      if (!picked || !scanSeqRef.current.isCurrent(generation)) return;
      changeSource(picked);
      await scanFolder(picked);
    } catch (err) {
      if (scanSeqRef.current.isCurrent(generation)) setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBrowseImportPackage = async () => {
    if (isBusy) return;
    const generation = scanSeqRef.current.current();
    try {
      const picked = await tauriClient.pickFileDialog(
        "importPackage",
        "选择压缩包、.iso 镜像或安装程序（改后缀请选「所有文件」）"
      );
      if (picked && scanSeqRef.current.isCurrent(generation)) {
        changeSource(picked, classifyImportSourcePath(picked) === "folder");
      }
    } catch (err) {
      if (scanSeqRef.current.isCurrent(generation)) setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleBrowseCoverImage = async () => {
    if (isBusy) return;
    const generation = scanSeqRef.current.current();
    try {
      const picked = await tauriClient.pickFileDialog(
        "coverImage",
        "选择自定义封面海报图片"
      );
      if (picked && scanSeqRef.current.isCurrent(generation)) {
        setCoverImagePath(picked);
      }
    } catch (err) {
      if (scanSeqRef.current.isCurrent(generation)) setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleModalDismiss = () => {
    if (isBusy || operationBusyRef.current) return;
    void afterStagingCleanup(() => {
      scanSeqRef.current.advance();
      onClose();
    });
  };

  const detectedPathKind = forceArchiveMode ? "archive" : classifyImportSourcePath(sourceInput);
  const isIsolatedMode = stagingResult !== null || detectedPathKind !== "folder";

  const runIsolatedStage = async (run: () => Promise<IsolatedImportStagingResult>) => {
    if (isBusy || operationBusyRef.current || discardFailed) return;
    scanSeqRef.current.advance();
    setOperationBusy(true);
    setIsStagingIsolated(true);
    setErrorMsg(null);
    // 接力期间保留原暂存和表单，只有后端确认切换才采用新结果。
    if (!stagingResult) clearPreparedTarget();
    try {
      populateFromIsolatedStaging(await run());
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setIsStagingIsolated(false);
      setOperationBusy(false);
    }
  };

  const handleScanOrStageSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (isBusy || operationBusyRef.current || stagingResult) return;
    const trimmed = normalizeImportSourcePath(sourceInput);
    if (!trimmed) {
      setErrorMsg("请输入游戏文件夹、压缩包、.iso 镜像或安装程序的路径。");
      return;
    }
    if (detectedPathKind === "folder") {
      await scanFolder(trimmed);
      return;
    }
    await runIsolatedStage(() => onStageIsolatedImport({
      sourcePath: trimmed,
      password: detectedPathKind === "archive" && actionInput ? actionInput : null,
      installerArgs: detectedPathKind === "installer" ? actionInput : undefined,
    }));
  };

  const handleRelaySubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!stagingResult || !selectedRelay) return;
    await runIsolatedStage(() => onContinueIsolatedImport({
      stagingId: stagingResult.stagingId,
      relativePath: selectedRelay.relativePath,
      actionKind: selectedRelay.kind,
      ...(selectedRelay.kind === "extractArchive"
        ? { password: actionInput || null }
        : { installerArgs: actionInput }),
    }));
  };

  const handleResetStaging = () => {
    if (isBusy || operationBusyRef.current) return;
    void afterStagingCleanup(() => changeSource(sourceInput, forceArchiveMode));
  };

  const activeCandidates = stagingResult
    ? stagingResult.exeCandidates
    : scanResult?.exeCandidates ?? [];
  const activeDetectedRtp = stagingResult
    ? stagingResult.detectedRtp
    : scanResult?.detectedRtp ?? null;
  // 初扫建议只属于默认入口。换主程序后由宿主按最终路径复核，避免沿用更新器的外壳信息。
  const engineDetection = exeRelativePath === (activeCandidates[0] ?? "")
    ? (stagingResult ?? scanResult)?.engineDetection ?? null : null;
  const rtpModule = activeDetectedRtp ? rtpToRuntimeModuleId(activeDetectedRtp) : null;
  const availableModules = new Set<RuntimeModuleId>([
    ...RECOMMENDED_IMPORT_RUNTIME_MODULES, "localeEmulator", ...runtimeModules, ...(engineDetection?.recommendedRuntimes ?? []),
  ]);
  if (rtpModule) availableModules.add(rtpModule);

  // 编辑时保留空行，应用或提交时跳过空行，参数内部和两端的空格原样保留。
  const selectedLaunchArgs = launchArgs.filter((arg) => arg.trim());
  const recommendation = engineDetection && applyEngineRecommendation({
    enabledRuntimeModules: runtimeModules, useLocaleEmulator, memoryInput,
    launchArgs: selectedLaunchArgs, networkEnabled,
  }, engineDetection);
  const handleApplyRecommendation = () => {
    if (!recommendation || isBusy || operationBusyRef.current) return;
    try {
      validateLaunchArgs(selectedLaunchArgs);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
      return;
    }
    setErrorMsg(null);
    setRuntimeModules(recommendation.enabledRuntimeModules);
    setUseLocaleEmulator(recommendation.useLocaleEmulator);
    setMemoryInput(recommendation.memoryInput);
    setLaunchArgs(recommendation.launchArgs);
    setRecommendationFeedback(
      recommendation.truncatedByLimit
        ? "启动参数已达上限，部分推荐项未添加。"
        : "已应用推荐配置，仍可按需微调。"
    );
  };

  const handleRuntimeModuleChange = (id: RuntimeModuleId, checked: boolean) => {
    setRuntimeModules((current) =>
      checked ? [...new Set([...current, id])] : current.filter((module) => module !== id)
    );
    if (id === "localeEmulator" && !checked) setUseLocaleEmulator(false);
  };

  const handleLocaleEmulatorChange = (checked: boolean) => {
    setUseLocaleEmulator(checked);
    if (checked) setRuntimeModules((current) => [...new Set<RuntimeModuleId>([...current, "localeEmulator"])]);
  };

  const hasPreparedTarget = stagingResult
    ? stagingResult.sourcePath === sourceInput && (!relay?.relayOnly || manualFinalize)
    : !scanFailed && isSameFolder(sourceInput);

  const handleSubmitFinalImport = async (e: FormEvent) => {
    e.preventDefault();
    if (!hasPreparedTarget || discardFailed || isBusy || operationBusyRef.current) return;

    const cleanTitle = title.trim();
    const cleanExe = exeRelativePath.trim();
    if (!cleanTitle) {
      setErrorMsg("游戏标题不能为空。");
      return;
    }
    if (!cleanExe || cleanExe.includes("..")) {
      setErrorMsg("请选择或填写合法的游戏主启动程序相对路径（严禁包含 .. 越界路径）。");
      return;
    }

    let memoryQuota;
    try {
      validateLaunchArgs(selectedLaunchArgs);
      memoryQuota = parseMemoryQuota(memoryInput);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
      return;
    }
    const finalPolicy = {
      ...createImportSandboxPolicy(gpuMode, runtimeModules),
      ...memoryQuota,
      launchArgs: selectedLaunchArgs,
      networkMode: networkEnabled ? ("enabled" as const) : ("disabled" as const),
      gameDirReadOnly,
      useLocaleEmulator,
      autoSnapshotOnExit,
    };

    const parsedTags = tagsInput
      .split(/[,，\s]+/)
      .map((t) => t.trim())
      .filter(Boolean);

    scanSeqRef.current.advance();
    setOperationBusy(true);
    setIsSubmitting(true);
    setErrorMsg(null);
    try {
      if (stagingResult) {
        await onFinalizeIsolatedImport({
          stagingId: stagingResult.stagingId,
          title: cleanTitle,
          exeRelativePath: cleanExe,
          policy: finalPolicy,
          detectedEngine: engineDetection?.engine,
          tags: parsedTags.length > 0 ? parsedTags : undefined,
          coverImagePath: coverImagePath.trim() ? coverImagePath.trim() : undefined,
          deleteOriginalSource,
        });
        activeStagingIdRef.current = null;
      } else if (scanResult) {
        await onConfirmImport({
          sourceFolderPath: scanResult.folderPath,
          title: cleanTitle,
          exeRelativePath: cleanExe,
          storageMode,
          policy: finalPolicy,
          detectedEngine: engineDetection?.engine,
          tags: parsedTags.length > 0 ? parsedTags : undefined,
          coverImagePath: coverImagePath.trim() ? coverImagePath.trim() : undefined,
        });
      }
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setIsSubmitting(false);
      setOperationBusy(false);
    }
  };

  const actionKind = selectedRelay
    ? selectedRelay.kind === "extractArchive" ? "archive" : "installer"
    : detectedPathKind;
  const actionFields = actionKind !== "folder" && (
    <ImportActionFields
      inputId={actionInputId}
      stagingProgressLabelId={stagingProgressLabelId}
      kind={actionKind}
      relay={Boolean(selectedRelay)}
      value={actionInput}
      showPassword={showPassword}
      isBusy={isBusy || discardFailed}
      isStagingIsolated={isStagingIsolated}
      onChange={(value) => {
        setActionInput(value);
        setErrorMsg(null);
      }}
      onTogglePassword={() => setShowPassword((visible) => !visible)}
    />
  );

  return (
    <NativeModal
      open={Boolean(source)}
      onClose={handleModalDismiss}
      title={
        isIsolatedMode
          ? "断网沙盒全隔离拆包/安装向导"
          : "导入游戏至安全保险库"
      }
      subtitle={
        isIsolatedMode
          ? "宿主机只读复制，拆包和安装均在断网沙盒内完成"
          : "静态扫描候选主程序并配置「一游一仓」沙盒隔离参数"
      }
      maxWidthClass="max-w-2xl"
      busy={isBusy}
    >
      <div className="space-y-2 text-xs">
        {/* 步骤 1：全格式源路径输入与模式自适应向导 */}
        {!stagingResult && (
          <ImportSourceForm
            sourcePathInputId={sourcePathInputId}
            sourceInput={sourceInput}
            detectedPathKind={detectedPathKind}
            forceArchiveMode={forceArchiveMode}
            hasScanResult={Boolean(scanResult)}
            sourceLocked={sourceLocked}
            isBusy={isBusy}
            isScanning={isScanning}
            onSourceChange={changeSource}
            onBrowseGameFolder={() => void handleBrowseGameFolder()}
            onBrowseImportPackage={() => void handleBrowseImportPackage()}
            onSubmit={handleScanOrStageSubmit}
          >
            {actionFields}
          </ImportSourceForm>
        )}

        {/* 隔离拆包完成顶部摘要横幅 */}
        {stagingResult && (
          <div className="gv-notice gv-ready flex items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <Win98ShieldIcon />
              <div className="min-w-0 space-y-0.5">
                <div className="font-semibold">
                  {stagingResult.sourceKind === "installer"
                    ? "断网沙盒安装向导已完成"
                    : "断网沙盒安全拆包已完成"}
                  {relay && relay.depth > 0 && ` · 第 ${relay.depth}/${relay.maxDepth} 层`}
                </div>
                <div
                  className="text-xs font-mono text-[var(--gv-text-secondary)] truncate"
                  title={stagingResult.sourcePath}
                >
                  最外层源文件：{stagingResult.sourcePath}
                </div>
              </div>
            </div>
            <button
              type="button"
              disabled={isBusy}
              onClick={handleResetStaging}
              className="gv-action"
            >
              <Win98RollbackIcon />
              <span>放弃并重选</span>
            </button>
          </div>
        )}

        {relay && (
          <ImportRelaySection
            relay={relay}
            expanded={relayExpanded ?? relay.defaultExpanded}
            selectedIndex={relayIndex}
            disabled={isBusy || discardFailed}
            onToggle={() => setRelayExpanded((value) => !(value ?? relay.defaultExpanded))}
            onSelect={selectRelay}
            onSubmit={handleRelaySubmit}
          >
            {actionFields}
          </ImportRelaySection>
        )}

        {errorMsg && (
          <div
            role="alert"
            className="gv-notice gv-alert flex items-start gap-2"
          >
            <Win98AlertIcon />
            <span className="leading-relaxed">{errorMsg}</span>
          </div>
        )}

        {relay?.relayOnly && (
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={() => setManualFinalize((v) => !v)}
              disabled={isBusy}
              className="gv-action"
            >
              {manualFinalize ? "隐藏手动入库表单" : "手动指定主程序入库"}
            </button>
            {!manualFinalize && (
              <button type="button" onClick={handleModalDismiss} disabled={isBusy} className="gv-action">
                取消
              </button>
            )}
          </div>
        )}

        {/* 步骤 2：扫描或拆包完成后的详细入库配置 */}
        {hasPreparedTarget && <form onSubmit={handleSubmitFinalImport}>
          <fieldset disabled={isBusy} className="min-w-0 space-y-2">
            <legend className="sr-only">确认入库</legend>
            <ImportPolicyFields
              engineDetection={engineDetection}
              activeDetectedRtp={activeDetectedRtp}
              recommendationFeedback={recommendationFeedback}
              pendingLaunchArgs={recommendation?.launchArgs.slice(selectedLaunchArgs.length) ?? []}
              skippedNoSandbox={recommendation?.skippedNoSandbox ?? false}
              launchArgs={launchArgs}
              availableModules={availableModules}
              runtimeModules={runtimeModules}
              autoSnapshotOnExit={autoSnapshotOnExit}
              recommendedGpuMode={recommendedGpuMode}
              gpuMode={gpuMode}
              useLocaleEmulator={useLocaleEmulator}
              gameDirReadOnly={gameDirReadOnly}
              networkEnabled={networkEnabled}
              memoryInput={memoryInput}
              isBusy={isBusy}
              discardFailed={discardFailed}
              onApplyRecommendation={handleApplyRecommendation}
              onRuntimeModuleChange={handleRuntimeModuleChange}
              onAutoSnapshotChange={setAutoSnapshotOnExit}
              onGpuModeChange={setGpuMode}
              onLocaleEmulatorChange={handleLocaleEmulatorChange}
              onGameDirReadOnlyChange={setReadOnlyOverride}
              onNetworkChange={(enabled) => {
                setNetworkEnabled(enabled);
                setRecommendationFeedback("");
              }}
              onLaunchArgsChange={(args) => {
                setLaunchArgs(args);
                setRecommendationFeedback("");
              }}
              onMemoryChange={setMemoryInput}
            >
              <ImportTargetForm
                titleInputId={titleInputId}
                exeInputId={exeInputId}
                tagsInputId={tagsInputId}
                coverInputId={coverInputId}
                showStorageMode={Boolean(scanResult && !stagingResult)}
                storageMode={storageMode}
                vaultPath={vaultPath}
                activeCandidates={activeCandidates}
                customExeMode={customExeMode}
                exeRelativePath={exeRelativePath}
                title={title}
                tagsInput={tagsInput}
                coverImagePath={coverImagePath}
                isBusy={isBusy}
                onStorageModeChange={setStorageMode}
                onTitleChange={setTitle}
                onToggleCustomExe={() => setCustomExeMode((v) => !v)}
                onExeChange={setExeRelativePath}
                onTagsChange={setTagsInput}
                onCoverImageChange={setCoverImagePath}
                onBrowseCoverImage={() => void handleBrowseCoverImage()}
              />
            </ImportPolicyFields>

            {/* 隔离拆包和安装默认保留原包 */}
            {stagingResult && (
              <div className="gv-notice gv-warning flex items-start gap-2.5">
                <input
                  id={deleteSourceCheckboxId}
                  name="deleteOriginalSource"
                  type="checkbox"
                  checked={deleteOriginalSource}
                  onChange={(e) => setDeleteOriginalSource(e.target.checked)}
                  className="mt-0.5 size-4 shrink-0 cursor-pointer accent-[var(--gv-warning-dot)]"
                />
                <label
                  htmlFor={deleteSourceCheckboxId}
                  className="cursor-pointer space-y-0.5 leading-relaxed"
                >
                  <span className="block font-medium text-[var(--gv-text-primary)]">
                    入库后删除所选源文件
                  </span>
                  <span className="block text-xs text-[var(--gv-text-secondary)]">
                    {classifyImportSourcePath(stagingResult.sourcePath) === "installer"
                      ? "默认保留安装程序。勾选后，入库成功时只尝试删除你选择的安装程序，保留同目录的 .bin 文件。"
                      : "默认保留原件。勾选后，入库成功时只尝试删除你选择的源文件，保留同目录的伴随文件及其他分卷。"}
                  </span>
                </label>
              </div>
            )}

            <div className="gv-dialog-actions">
              <button
                type="button"
                onClick={handleModalDismiss}
                disabled={isBusy}
                className="w98-btn"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={isBusy || discardFailed}
                className="w98-btn-default"
              >
                {isSubmitting ? "正在建立隔离档案..." : "确认入库并上架"}
              </button>
            </div>
          </fieldset>
        </form>}
      </div>
    </NativeModal>
  );
}
