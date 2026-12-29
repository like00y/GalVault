/**
 * 宿主机前端领域模型定义
 * 100% 严格对齐 `core/src/model.rs` 的 `camelCase` JSON 序列化契约与 Tauri 后端 IPC 接口签名。
 */

/** 沙盒显卡加速策略 */
export type GpuMode = "autoVgpu" | "softwareOnly";

/** 沙盒网络访问策略（默认强制断网） */
export type NetworkMode = "disabled" | "enabled";

/** 客户端外观主题模式 */
export type ThemeMode = "dark" | "light" | "system";

/** 书架视图展示模式 */
export type ShelfViewMode = "shelf3d" | "grid" | "list";

/** 游戏本体存储模式（对应 Rust 内部标签枚举 `tag = "kind"`） */
export type GameStorageMode =
  | { kind: "managedInVault" }
  | { kind: "externalReference"; rootDir: string };

/** 游戏安全呼吸灯状态语义（翠绿 / 琥珀黄 / 珊瑚红） */
export type SecurityStatus =
  | { kind: "clean" }
  | { kind: "networkingEnabled" }
  | { kind: "suspiciousAlert"; count: number };

/** 历代老版 RPG Maker 引擎 RTP 识别类型 */
export type RtpKind =
  | "rpgMaker2000"
  | "rpgMaker2003"
  | "rpgMakerXp"
  | "rpgMakerVx"
  | "rpgMakerVxAce";

/** 只读 RuntimePack 官方来源允许清单中的组件标识符（11 项） */
export type RuntimeModuleId =
  | "vcRedistDx9"
  | "dotNetXna"
  | "lavFilters"
  | "localeEmulator"
  | "notoCjkJpFonts"
  | "openAlSoft"
  | "sevenZipCli"
  | "adoptiumOpenJdk"
  | "rpgMakerXpRtp"
  | "rpgMakerVxRtp"
  | "rpgMakerVxAceRtp";

export type PlayStatus = "unplayed" | "playing" | "completed" | "onHold";

export type GameEngineKind =
  | "kirikiri"
  | "bgiEthornell"
  | "artemis"
  | "yuRis"
  | "renPy"
  | "tyranoScript"
  | "unity"
  | "godot"
  | "rpgMakerMvMz"
  | "rpgMakerLegacy"
  | "wolfRpg"
  | "gameMaker"
  | "electron";

export interface EngineDetectionResult {
  engine: GameEngineKind;
  displayName: string;
  recommendedRuntimes: RuntimeModuleId[];
  recommendLocaleEmulator: boolean;
  recommendedMemoryMb: number | null;
  recommendedRtp: RtpKind | null;
  recommendedLaunchArgs?: string[];
  hints: string[];
  matchedSignals: string[];
}

/** 单个游戏的安全沙盒隔离与环境装配策略 */
export interface SandboxPolicy {
  gpuMode: GpuMode;
  networkMode: NetworkMode;
  allowClipboard: boolean;
  allowAudioInput: boolean;
  allowVideoInput: boolean;
  gameDirReadOnly: boolean;
  useLocaleEmulator: boolean;
  autoSnapshotOnExit: boolean;
  enabledRuntimeModules: RuntimeModuleId[];
  launchArgs: string[];
  memoryMb?: number | null;
  localSaveSubdirs: string[];
}

/** 单个入库游戏的完整档案模型 */
export interface GameProfile {
  gameId: string;
  /** 供 3D 典藏盒书脊竖排展示的馆藏编号（如 "GV-001"） */
  serialCode: string;
  title: string;
  storageMode: GameStorageMode;
  /** 相对于游戏本体根目录的主启动程序路径 */
  exeRelativePath: string;
  coverImagePath: string | null;
  iconPngBase64: string | null;
  themeColorHex: string | null;
  tags: string[];
  isFavorite: boolean;
  policy: SandboxPolicy;
  detectedRtp: RtpKind | null;
  totalPlaySeconds: number;
  lastPlayedAt: string | null;
  createdAt: string;
  securityStatus: SecurityStatus;
  playStatus: PlayStatus;
  notes?: string | null;
  detectedEngine?: GameEngineKind | null;
}

/** 跨盘入库已提交，原目录可能仍有内容。 */
export interface ImportGameFolderResult extends GameProfile {
  cleanupWarning?: string;
}

/** 正常移除沿用 null 返回值。 */
export interface RemoveGameResult {
  cleanupWarning?: string;
}

/** 单游戏自动快照滚动保留上限（手动带备注快照永久保留） */
export const MAX_AUTO_SNAPSHOT_KEEP_COUNT = 10;

/** 存档快照创建方式 */
export type SnapshotKind = "auto" | "manual";

/** 单份存档 + 注册表 ZIP 快照元数据 */
export interface SnapshotMeta {
  snapshotId: string;
  gameId: string;
  kind: SnapshotKind;
  note: string | null;
  fileName: string;
  sizeBytes: number;
  createdAt: string;
}

/** 安全哨兵在 Saves/ 目录内检出的单个可疑可执行/脚本文件条目 */
export interface SuspiciousFileEntry {
  relativePath: string;
  extension: string;
  sizeBytes: number;
  detectedAt: string;
}

/** 单次安全哨兵扫描产生的告警记录 */
export interface SecurityAlert {
  alertId: string;
  gameId: string;
  createdAt: string;
  resolved: boolean;
  entries: SuspiciousFileEntry[];
}

/** 全局应用设置 */
export interface AppSettings {
  vaultPath: string;
  themeMode: ThemeMode;
  shelfViewMode: ShelfViewMode;
  defaultGpuMode: GpuMode;
  autoHideSandboxTaskbar: boolean;
}

/** 宿主机原生文件选择框过滤器类型 */
export type NativeFileDialogFilterKind =
  | "importPackage"
  | "coverImage"
  | "runtimePackage"
  | "snapshotZip";

export interface SaveFileDialogOptions {
  filterKind?: NativeFileDialogFilterKind | null;
  title?: string | null;
  defaultDir?: string | null;
  defaultFileName?: string | null;
  defaultExtension?: string | null;
}

/** 运行库下载与装配实时进度事件载荷（对应 `galvault://runtime-download-progress`） */
export interface RuntimeDownloadProgressEvent {
  moduleId: RuntimeModuleId;
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
  phase: "downloading" | "verifying" | "extracting" | "completed";
}

/** 宿主机显卡适配器信息 */
export interface GpuAdapterInfo {
  name: string;
  isDiscrete: boolean;
  driverVersion: string;
}

/** 宿主机在线显卡链路诊断状态 */
export interface HostGpuStatus {
  adapters: GpuAdapterInfo[];
  hasDualGpu: boolean;
  recommendedGpuMode: GpuMode;
}

/** 入库前扫描游戏目录返回的候选结果 */
export interface FolderScanResult {
  folderPath: string;
  suggestedTitle: string;
  exeCandidates: string[];
  detectedRtp: RtpKind | null;
  engineDetection?: EngineDetectionResult | null;
}

/** 入库请求存储模式选择 */
export type ImportStorageModeChoice = "managedInVault" | "externalReference";

/** 导入已解压游戏文件夹请求载荷 */
export interface ImportGameFolderRequest {
  sourceFolderPath: string;
  title: string;
  exeRelativePath: string;
  storageMode: ImportStorageModeChoice;
  policy?: Partial<SandboxPolicy>;
  tags?: string[] | null;
  coverImagePath?: string | null;
  detectedEngine?: GameEngineKind | null;
}

/** 策略更新中，缺省字段沿用原值，只有 memoryMb 可用 null 清空。 */
export type SandboxPolicyUpdate = {
  [Field in keyof SandboxPolicy]?: SandboxPolicy[Field] | null;
};

/** 更新游戏档案与策略请求载荷 */
export interface UpdateGameProfileRequest {
  gameId: string;
  title?: string | null;
  exeRelativePath?: string | null;
  coverImagePath?: string | null;
  clearCoverImage?: boolean | null;
  tags?: string[] | null;
  isFavorite?: boolean | null;
  playStatus?: PlayStatus | null;
  /** 省略时保留原备注，显式 null 清空。 */
  notes?: string | null;
  policy?: SandboxPolicyUpdate | null;
}

/** 活跃沙盒会话生命周期阶段 */
export type SessionPhase = "starting" | "running" | "stopping" | "stopUnconfirmed";

export type SandboxTaskKind = "game" | "isolatedImport" | "runtimeExtraction" | "patchGame";

/** 当前活跃沙盒运行会话信息 */
export interface ActiveSessionInfo {
  recoveryCandidateIds?: string[];
  gameId: string;
  sandboxId: string;
  phase: SessionPhase;
  startedAt: string;
  elapsedSeconds: number;
  taskKind?: SandboxTaskKind;
  taskTitle?: string;
}

export type RuntimeSetupStatus = "installed" | "skipped" | "failed";

export interface RuntimeSetupDiagnostic {
  component?: RuntimeModuleId;
  status?: RuntimeSetupStatus;
  detail?: string;
  elapsedMs: number;
}

export interface RunPhaseTimingsMs {
  runtimeSetupMs: number;
  bridgeSetupMs: number;
  registryImportMs: number;
  gameRunMs: number;
  flushArchiveMs: number;
  totalMs: number;
}

export interface RunDiagnosticsSummary {
  archiveError?: string;
  stopFlushUnconfirmed?: boolean;
  peArch?: string;
  runtimeResults?: RuntimeSetupDiagnostic[];
  fontsLoadedCount: number;
  leStatus?: string;
  registryKeysCaptured: number;
  screenshotsSyncedCount: number;
  exitCode?: number;
  phaseTimingsMs: RunPhaseTimingsMs;
}

export interface PreflightIssue {
  code: string;
  title: string;
  detail: string;
  runtimeComponent?: RuntimeModuleId;
}

export interface LaunchPreflightReport {
  canLaunch: boolean;
  blockingIssues: PreflightIssue[];
  warnings: PreflightIssue[];
}

export interface ApplyGamePatchRequest {
  gameId: string;
  patchSourcePath: string;
  archivePassword?: string | null;
  installerArgs?: string | null;
  /** 当前补丁协议拒绝 true。 */
  useLocaleEmulator?: false | null;
}

export interface ApplyGamePatchResult {
  gameId: string;
  exeCandidates: string[];
  engineDetection: EngineDetectionResult | null;
  mainExeExists: boolean;
  securityStatus: SecurityStatus;
  exitCode: number;
  cleanupWarning?: string;
  postCheckWarning?: string;
}

export interface SnapshotExportResult {
  destZipPath: string;
  sizeBytes: number;
  snapshotId: string | null;
}

export type ExternalSaveTargetSlot =
  | { kind: "appDataRoaming" | "appDataLocal" | "appDataLocalLow" | "documents" | "savedGames" }
  | { kind: "localSaveSubdir"; relativePath: string };

export interface ImportExternalSaveRequest {
  gameId: string;
  sourcePath: string;
  targetSlot: ExternalSaveTargetSlot;
  replaceExisting?: boolean;
}

export interface ImportExternalSaveResult {
  backupSnapshotId: string;
  importedFileCount: number;
  importedBytes: number;
  targetPath: string;
}

export interface GameScreenshot {
  fileName: string;
  filePath: string;
  sizeBytes: number;
  capturedAt: string;
}

export interface VaultStorageStats {
  vaultRoot: string;
  gamesBytes: number;
  profilesBytes: number;
  snapshotsBytes: number;
  screenshotsBytes: number;
  coversBytes: number;
  runtimePackBytes: number;
  stagingBytes: number;
  otherBytes: number;
  totalBytes: number;
  orphanStagingCount: number;
  orphanStagingBytes: number;
}

export interface OrphanStagingCleanup {
  removedCount: number;
  reclaimedBytes: number;
  skippedCount: number;
}

export type SafeHostDirectoryTarget =
  | { kind: "vaultRoot" | "runtimePackDir"; gameId?: never }
  | { kind: "gameDir" | "gameSnapshotsDir" | "gameScreenshotsDir"; gameId: string };

/** 左侧主导航栏四大核心入口 */
export type NavSection = "shelf" | "runtime" | "security" | "settings";

/** 运行库组件哈希与签名校验状态 */
export type RuntimeVerificationState =
  | "notInstalled"
  | "verified"
  | "unverifiedLocal"
  | "corrupted";

/** 纯绿色只读 RuntimePack 单个组件实时安装与校验状态 */
export interface RuntimeModuleStatus {
  moduleId: RuntimeModuleId;
  displayName: string;
  description: string;
  subdirName: string;
  installed: boolean;
  version: string;
  officialSourceUrl: string;
  /** 清单白名单锁定的官方预期 SHA-256（动态滚动包或闭源 RTP 未固定时为 null，绝不回填自算哈希） */
  manifestExpectedSha256: string | null;
  /** 本机实际已安装源包的实测 SHA-256（来自本地回执，未安装或缺失回执时为 null） */
  installedSourceSha256: string | null;
  requiresManualImport: boolean;
  installedBytes: number;
  verificationState: RuntimeVerificationState;
  needsDualArchUpgrade?: boolean;
}

/** 一键粉碎存档仓可疑可执行/脚本文件的返回结果 */
export interface ShredResult {
  gameId: string;
  shreddedFiles: string[];
  resolvedAlertCount: number;
  updatedProfile: GameProfile;
}

/** 安全告警一键回滚至干净快照的返回结果 */
export interface AlertRollbackResult {
  gameId: string;
  restoredSnapshot: SnapshotMeta;
  resolvedAlertCount: number;
  updatedProfile: GameProfile;
}

/** 宿主机电源/休眠事件（WM_POWERBROADCAST）防丢档监听状态 */
export interface PowerGuardStatus {
  listening: boolean;
  lastError?: string;
  suspendEventsHandled: number;
  lastEmergencyFlushAt: string | null;
  lastCompleteFlushAt?: string;
}

/** 断网沙盒全隔离导入源类型 */
export type IsolatedImportSourceKind = "archive" | "installer";

/** 第一阶段：断网沙盒全隔离拆包/安装暂存请求载荷 */
export interface StageIsolatedImportRequest {
  sourcePath: string;
  password?: string | null;
  /** 原始参数由后端解析，数组用于兼容已拆分的调用方。 */
  installerArgs?: string | string[];
}

export type NestedRelayActionKind = "extractArchive" | "runInstaller";

export interface NestedImportCandidate {
  relativePath: string;
  kind: NestedRelayActionKind;
  detectedFormat: string | null;
  disguisedExtension: boolean;
  /** 非零时表示文件前部含外壳前缀的拼接伪装压缩包偏移（字节）。 */
  embeddedOffset?: number;
  /** 含主文件的分卷或安装文件总数。 */
  partCount: number;
  sizeBytes: number;
}

export interface StagingFileCandidate {
  relativePath: string;
  sizeBytes: number;
}

export interface ContinueIsolatedImportRequest {
  stagingId: string;
  relativePath: string;
  actionKind: NestedRelayActionKind;
  password?: string | null;
  installerArgs?: string | string[];
}

/** 首次暂存与后续接力共用，旧版结果可省略接力字段。 */
export interface IsolatedImportStagingResult {
  stagingId: string;
  sourcePath: string;
  sourceKind: IsolatedImportSourceKind;
  suggestedTitle: string;
  exeCandidates: string[];
  detectedRtp: RtpKind | null;
  engineDetection?: EngineDetectionResult | null;
  nestedArchiveCandidates?: NestedImportCandidate[];
  nestedInstallerCandidates?: NestedImportCandidate[];
  stagingFiles?: StagingFileCandidate[];
  relayDepth?: number;
  maxRelayDepth?: number;
}

/** 第二阶段：确认主启动程序并将隔离暂存目录转正入库请求载荷 */
export interface FinalizeIsolatedImportRequest {
  stagingId: string;
  title: string;
  exeRelativePath: string;
  policy?: Partial<SandboxPolicy>;
  tags?: string[] | null;
  coverImagePath?: string | null;
  detectedEngine?: GameEngineKind | null;
  /** 默认 false（原封不动保留原压缩包/安装包；仅当用户显式勾选时在入库成功后删除源文件） */
  deleteOriginalSource?: boolean;
}

/** 隔离导入成功后的游戏档案和原包删除结果。 */
export interface FinalizeIsolatedImportResult extends GameProfile {
  sourceDeleted: boolean;
  sourceDeleteWarning: string | null;
}

export function normalizeImportSourcePath(rawPath: string): string {
  return rawPath.trim().replace(/^(["'])(.*)\1$/, "$2");
}

/** 根据用户拖入或填写的路径后缀静态识别导入源模式 */
export function classifyImportSourcePath(
  rawPath: string
): "folder" | "archive" | "installer" {
  const trimmed = normalizeImportSourcePath(rawPath);
  if (!trimmed) return "folder";
  if (/\.(exe|msi)$/i.test(trimmed)) {
    return "installer";
  }
  if (/[^\\/]\.((zip|7z|rar|iso|tar)(\.\d{2,})?|\d{3}|z\d{2,3}|r\d{2,})$/i.test(trimmed)) {
    return "archive";
  }
  return "folder";
}

/** 补丁只接收文件。普通导入仍允许把带年份等数字后缀的目录当作游戏目录。 */
export function classifyPatchSourcePath(rawPath: string) {
  return /[^\\/]\.\d{2,}$/.test(normalizeImportSourcePath(rawPath))
    ? "archive" : classifyImportSourcePath(rawPath);
}

/** 创建默认最严格隔离策略（对齐 Rust `SandboxPolicy::default()`） */
export function createDefaultSandboxPolicy(recommendedGpu: GpuMode = "autoVgpu"): SandboxPolicy {
  return {
    gpuMode: recommendedGpu,
    networkMode: "disabled",
    allowClipboard: false,
    allowAudioInput: false,
    allowVideoInput: false,
    gameDirReadOnly: false,
    useLocaleEmulator: false,
    autoSnapshotOnExit: true,
    enabledRuntimeModules: [],
    launchArgs: [],
    memoryMb: null,
    localSaveSubdirs: [],
  };
}

export const RECOMMENDED_IMPORT_RUNTIME_MODULES = [
  "vcRedistDx9",
  "lavFilters",
  "notoCjkJpFonts",
  "openAlSoft",
] as const satisfies readonly RuntimeModuleId[];

/** 新导入使用推荐运行库，提交时以表单选择为准。 */
export function createImportSandboxPolicy(
  gpuMode: GpuMode = "softwareOnly",
  selectedModules: readonly RuntimeModuleId[] = RECOMMENDED_IMPORT_RUNTIME_MODULES
): SandboxPolicy {
  return {
    ...createDefaultSandboxPolicy(gpuMode),
    enabledRuntimeModules: [...selectedModules],
  };
}
