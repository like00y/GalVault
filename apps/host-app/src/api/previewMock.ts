import {
  classifyImportSourcePath,
  classifyPatchSourcePath,
  createDefaultSandboxPolicy,
  createImportSandboxPolicy,
  MAX_AUTO_SNAPSHOT_KEEP_COUNT,
  type ActiveSessionInfo,
  type AppSettings,
  type EngineDetectionResult,
  type GameProfile,
  type GameScreenshot,
  type HostGpuStatus,
  type IsolatedImportSourceKind,
  type IsolatedImportStagingResult,
  type LaunchPreflightReport,
  type NestedImportCandidate,
  type PowerGuardStatus,
  type RunDiagnosticsSummary,
  type RuntimeDownloadProgressEvent,
  type RuntimeModuleId,
  type RuntimeModuleStatus,
  type SandboxPolicy,
  type SandboxPolicyUpdate,
  type SecurityAlert,
  type SnapshotMeta,
  type StagingFileCandidate,
} from "../types/models";
import { canRecoverSession, isGameSession } from "../utils/sessionReader";
import { ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS } from "../utils/startupSettings";
import { normalizeWindowsPath } from "../utils/windowsPath";
import type { nativeClient } from "./nativeClient";

// 浏览器预览共享一份内存状态，按规范化后的 Vault 路径分仓。
interface BrowserPreviewStore {
  vaultPath: string;
  gpuStatus: HostGpuStatus;
  powerGuardStatus: PowerGuardStatus;
  games: GameProfile[];
  activeSession: ActiveSessionInfo | null;
  sessionStartEpochMs: number;
  snapshotsByGame: Record<string, SnapshotMeta[]>;
  screenshotsByGame: Record<string, Omit<GameScreenshot, "filePath">[]>;
  diagnosticsByGame: Record<string, RunDiagnosticsSummary>;
  runtimeModules: RuntimeModuleStatus[];
  alerts: SecurityAlert[];
  stagedImports: Record<string, IsolatedImportStagingResult>;
}

const PREVIEW_ICON_SVG_BASE64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

const PREVIEW_THEME_PALETTE = [
  "#38bdf8",
  "#34d399",
  "#a78bfa",
  "#f59e0b",
  "#60a5fa",
  "#f472b6",
];

const INITIAL_PREVIEW_RUNTIME_MODULES: RuntimeModuleStatus[] = [
  {
    moduleId: "vcRedistDx9",
    displayName: "VC++ 运行库与 DirectX 9.0c",
    description: "提供纯净提取的 MSVC 运行库与 D3DX9 核心 DLL，解决绝大多数老游戏缺库报错",
    subdirName: "dx9_vcredist",
    installed: true,
    version: "14.42+DX9c-x86_x64",
    officialSourceUrl: "https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist",
    manifestExpectedSha256: null,
    installedSourceSha256: "e8a4b71f9d0c243a81290f6c3d519ea0c7742f1098a3b2c6d4e1f0a9b8c7d6e5",
    requiresManualImport: false,
    installedBytes: 38_420_480,
    verificationState: "verified",
  },
  {
    moduleId: "dotNetXna",
    displayName: ".NET 桌面运行时（x86/x64）",
    description: "提供微软 WinForms 和 WPF 桌面运行时，支持依赖 .NET 8 的游戏和 C# 启动器",
    subdirName: "dotnet_xna",
    installed: false,
    version: "8.0.11-Desktop-x86_x64",
    officialSourceUrl: "https://dotnet.microsoft.com/en-us/download/dotnet/8.0",
    manifestExpectedSha256: "869bd9b98e383f8901fa773f2ade92b883ea7869718caebf8fa4138d0db70b8f",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
  {
    moduleId: "lavFilters",
    displayName: "LAV Filters 音视频解码器",
    description: "沙盒内静默注册 DirectShow 解码滤镜，修复老 Galgame OP/ED 播片黑屏无声",
    subdirName: "lav_filters",
    installed: true,
    version: "0.79.2",
    officialSourceUrl: "https://github.com/Nevcairiel/LAVFilters/releases/tag/0.79.2",
    manifestExpectedSha256: "0d8510de9be1f6ca57e8892b3d6460bd60bb7ab436b052535f31207f23c67609",
    installedSourceSha256: "b48b8d1cff22cdf5ad0730aefc53c595aa4068cd76649725b5b008d1dd073c02",
    requiresManualImport: false,
    installedBytes: 24_641_536,
    verificationState: "verified",
  },
  {
    moduleId: "localeEmulator",
    displayName: "Locale Emulator 日区转区组件",
    description: "免重启系统实现 Shift-JIS 日语区域环境注入启动，消除日文乱码与路径报错",
    subdirName: "locale_emulator",
    installed: true,
    version: "2.5.0.1",
    officialSourceUrl: "https://github.com/xupefei/Locale-Emulator/releases/tag/v2.5.0.1",
    manifestExpectedSha256: "808ff584426d52cc775ad6406da00622f454be95bd4c8fbca42eef4b7235ad5c",
    installedSourceSha256: "808ff584426d52cc775ad6406da00622f454be95bd4c8fbca42eef4b7235ad5c",
    requiresManualImport: false,
    installedBytes: 612_352,
    verificationState: "verified",
  },
  {
    moduleId: "notoCjkJpFonts",
    displayName: "Noto Sans CJK JP（思源黑体日文）",
    description: "通过 AddFontResourceW 毫秒级动态加载开源日文字体，无需写入系统字体目录",
    subdirName: "fonts",
    installed: false,
    version: "2.004",
    officialSourceUrl: "https://github.com/notofonts/noto-cjk/releases/tag/Sans2.004",
    manifestExpectedSha256: "bf5b26feb83ee02533d4eb4a127bd90ed9d42bdd7ca7cb6e4030b2f21ef55cc5",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
  {
    moduleId: "openAlSoft",
    displayName: "OpenAL Soft 3D 音频库",
    description: "提供 OpenAL32.dll，修复同人弹幕与跨平台独立游戏音频缺失",
    subdirName: "openal_soft",
    installed: false,
    version: "1.24.3",
    officialSourceUrl: "https://github.com/kcat/openal-soft/releases/tag/1.24.3",
    manifestExpectedSha256: "03c8c0c0bcdba9d3fb54b0d3c2f9a565f81b3e2a19a538dd394f9b8cb6caaa22",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
  {
    moduleId: "sevenZipCli",
    displayName: "7-Zip 官方命令行解压工具",
    description: "供断网沙盒内部安全拆解 .zip / .7z / 分卷加密压缩包，实现宿主机零执行导入",
    subdirName: "7zip",
    installed: true,
    version: "26.06",
    officialSourceUrl: "https://github.com/ip7z/7zip/releases/tag/26.06",
    manifestExpectedSha256: "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec",
    installedSourceSha256: "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec",
    requiresManualImport: false,
    installedBytes: 3_145_728,
    verificationState: "verified",
  },
  {
    moduleId: "adoptiumOpenJdk",
    displayName: "Adoptium Temurin OpenJDK 运行环境",
    description: "按需供未自带 JRE 的 Java 独立游戏在沙盒内运行",
    subdirName: "openjdk",
    installed: false,
    version: "21.0.5+11",
    officialSourceUrl: "https://github.com/adoptium/temurin21-binaries/releases/tag/jdk-21.0.5%2B11",
    manifestExpectedSha256: "1749b36cfac273cee11802bf3e90caada5062de6a3fef1a3814c0568b25fd654",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
  {
    moduleId: "rpgMakerXpRtp",
    displayName: "RPG Maker XP 标准素材库 (RTP)",
    description: "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMXP 精简裸包缺失素材",
    subdirName: "rpgmaker_rtp\\xp",
    installed: false,
    version: "1.03",
    officialSourceUrl: "https://rpgmakerofficial.com/support/rtp/",
    manifestExpectedSha256: "96f00a114c541f527171b4f581cba1b3aa321468e3417e68e6cd6edecb95736f",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
  {
    moduleId: "rpgMakerVxRtp",
    displayName: "RPG Maker VX 标准素材库 (RTP)",
    description: "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMVX 精简裸包缺失素材",
    subdirName: "rpgmaker_rtp\\vx",
    installed: false,
    version: "2.02",
    officialSourceUrl: "https://rpgmakerofficial.com/support/rtp/",
    manifestExpectedSha256: "ac668cd1ea09abd6fcd66fc67f8203a2ae8a0c4e696389241549973dcdde42d0",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
  {
    moduleId: "rpgMakerVxAceRtp",
    displayName: "RPG Maker VX Ace 标准素材库 (RTP)",
    description: "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMVXAce 精简裸包缺失素材",
    subdirName: "rpgmaker_rtp\\vxace",
    installed: false,
    version: "1.00",
    officialSourceUrl: "https://rpgmakerofficial.com/support/rtp/",
    manifestExpectedSha256: "b3dad56dc143ed3ccd911f73a706a5707484e70c89dca67a55a70c3fabe00730",
    installedSourceSha256: null,
    requiresManualImport: false,
    installedBytes: 0,
    verificationState: "notInstalled",
  },
];

const PREVIEW_ESTIMATED_MODULE_BYTES: Record<RuntimeModuleId, number> = {
  vcRedistDx9: 38_420_480,
  dotNetXna: 62_914_560,
  lavFilters: 24_641_536,
  localeEmulator: 612_352,
  notoCjkJpFonts: 34_812_720,
  openAlSoft: 2_359_296,
  sevenZipCli: 3_145_728,
  adoptiumOpenJdk: 47_185_920,
  rpgMakerXpRtp: 28_311_552,
  rpgMakerVxRtp: 36_700_160,
  rpgMakerVxAceRtp: 196_083_712,
};

let previewSettings: AppSettings = {
  vaultPath: "C:\\GalVaultPreview",
  themeMode: "system",
  shelfViewMode: "shelf3d",
  defaultGpuMode: "autoVgpu",
  autoHideSandboxTaskbar: true,
};

const createPreviewStore = (vaultPath: string): BrowserPreviewStore => ({
  vaultPath,
  gpuStatus: {
    adapters: [
      {
        name: "NVIDIA GeForce RTX 4060 (eGPU)",
        isDiscrete: true,
        driverVersion: "",
      },
      {
        name: "Intel Integrated Graphics",
        isDiscrete: false,
        driverVersion: "",
      },
    ],
    hasDualGpu: true,
    recommendedGpuMode: "autoVgpu",
  },
  powerGuardStatus: {
    listening: true,
    suspendEventsHandled: 2,
    lastEmergencyFlushAt: new Date(Date.now() - 1000 * 3600 * 5).toISOString(),
  },
  games: [
    {
      gameId: "gv-stella-echo",
      serialCode: "GV-001",
      title: "星轨回响：白昼边境 (Stella Echoes)",
      storageMode: { kind: "managedInVault" },
      exeRelativePath: "StellaEcho.exe",
      coverImagePath: null,
      iconPngBase64: null,
      themeColorHex: "#38bdf8",
      tags: ["视觉小说", "科幻悬疑", "Kirikiri"],
      isFavorite: true,
      policy: {
        ...createDefaultSandboxPolicy("autoVgpu"),
        useLocaleEmulator: true,
        gameDirReadOnly: true,
        enabledRuntimeModules: ["vcRedistDx9", "lavFilters", "localeEmulator"],
        launchArgs: ["-windowed"],
        memoryMb: 4096,
      },
      detectedRtp: null,
      totalPlaySeconds: 48920,
      lastPlayedAt: new Date(Date.now() - 1000 * 60 * 42).toISOString(),
      createdAt: new Date(Date.now() - 1000 * 86400 * 14).toISOString(),
      securityStatus: { kind: "clean" },
      playStatus: "playing",
      notes: "下次从第二章开始。",
      detectedEngine: "kirikiri",
    },
    {
      gameId: "gv-mist-manor",
      serialCode: "GV-002",
      title: "雾雨馆异闻录 · 终章",
      storageMode: { kind: "externalReference", rootDir: "E:\\IndieArchive\\MistManor" },
      exeRelativePath: "bin/GameStart.exe",
      coverImagePath: null,
      iconPngBase64: PREVIEW_ICON_SVG_BASE64,
      themeColorHex: "#34d399",
      tags: ["推理", "RPG Maker", "多结局"],
      isFavorite: true,
      policy: {
        ...createDefaultSandboxPolicy("autoVgpu"),
        enabledRuntimeModules: ["notoCjkJpFonts", "rpgMakerVxAceRtp"],
        localSaveSubdirs: ["Save"],
      },
      detectedRtp: "rpgMakerVxAce",
      totalPlaySeconds: 21300,
      lastPlayedAt: new Date(Date.now() - 1000 * 3600 * 19).toISOString(),
      createdAt: new Date(Date.now() - 1000 * 86400 * 9).toISOString(),
      securityStatus: { kind: "clean" },
      playStatus: "completed",
      notes: null,
      detectedEngine: "rpgMakerLegacy",
    },
    {
      gameId: "gv-amber-atelier",
      serialCode: "GV-003",
      title: "琥珀工坊与机械庭院",
      storageMode: { kind: "managedInVault" },
      exeRelativePath: "AtelierAmber.exe",
      coverImagePath: null,
      iconPngBase64: null,
      themeColorHex: "#f59e0b",
      tags: ["模拟经营", "Unity", "云排行榜"],
      isFavorite: false,
      policy: {
        ...createDefaultSandboxPolicy("autoVgpu"),
        networkMode: "enabled",
      },
      detectedRtp: null,
      totalPlaySeconds: 9420,
      lastPlayedAt: new Date(Date.now() - 1000 * 86400 * 3).toISOString(),
      createdAt: new Date(Date.now() - 1000 * 86400 * 6).toISOString(),
      securityStatus: { kind: "networkingEnabled" },
      playStatus: "onHold",
      notes: null,
      detectedEngine: "unity",
    },
    {
      gameId: "gv-abyssal-note",
      serialCode: "GV-004",
      title: "深海残页：无名观测站",
      storageMode: { kind: "managedInVault" },
      exeRelativePath: "AbyssNote.exe",
      coverImagePath: null,
      iconPngBase64: null,
      themeColorHex: "#a78bfa",
      tags: ["独立恐怖", "像素探索"],
      isFavorite: false,
      policy: {
        ...createDefaultSandboxPolicy("softwareOnly"),
        gameDirReadOnly: true,
      },
      detectedRtp: "rpgMakerXp",
      totalPlaySeconds: 0,
      lastPlayedAt: null,
      createdAt: new Date(Date.now() - 1000 * 86400 * 5).toISOString(),
      securityStatus: { kind: "suspiciousAlert", count: 1 },
      playStatus: "unplayed",
      notes: null,
      detectedEngine: "rpgMakerLegacy",
    },
  ],
  activeSession: null,
  sessionStartEpochMs: 0,
  snapshotsByGame: {
    "gv-stella-echo": [
      {
        snapshotId: "snap-002",
        gameId: "gv-stella-echo",
        kind: "auto",
        note: null,
        fileName: "auto_20261126_210500.zip",
        sizeBytes: 4_915_200,
        createdAt: new Date(Date.now() - 1000 * 60 * 42).toISOString(),
      },
      {
        snapshotId: "snap-001",
        gameId: "gv-stella-echo",
        kind: "manual",
        note: "第三章分歧点：进入白昼真结局前留档",
        fileName: "manual_20261125_221500.zip",
        sizeBytes: 4_821_504,
        createdAt: new Date(Date.now() - 1000 * 3600 * 28).toISOString(),
      },
    ],
    "gv-abyssal-note": [
      {
        snapshotId: "snap-abyss-clean-01",
        gameId: "gv-abyssal-note",
        kind: "auto",
        note: "退出游戏自动备份（干净基线）",
        fileName: "auto_20261120_231000.zip",
        sizeBytes: 2_621_440,
        createdAt: new Date(Date.now() - 1000 * 86400 * 6).toISOString(),
      },
    ],
  },
  screenshotsByGame: {
    "gv-stella-echo": [{
      fileName: "preview-01.png",
      sizeBytes: 248_320,
      capturedAt: new Date(Date.now() - 1000 * 60 * 43).toISOString(),
    }],
  },
  diagnosticsByGame: {},
  runtimeModules: INITIAL_PREVIEW_RUNTIME_MODULES.map((m) => ({ ...m })),
  alerts: [
    {
      alertId: "alert-demo-01",
      gameId: "gv-abyssal-note",
      createdAt: new Date(Date.now() - 1000 * 86400 * 5).toISOString(),
      resolved: false,
      entries: [
        {
          relativePath: "AppData_Roaming/AbyssNote/updater_helper.bat",
          extension: "bat",
          sizeBytes: 1420,
          detectedAt: new Date(Date.now() - 1000 * 86400 * 5).toISOString(),
        },
      ],
    },
  ],
  stagedImports: {},
});

let previewStore = createPreviewStore(previewSettings.vaultPath);
const previewVaults = new Map([[previewStore.vaultPath.toLowerCase(), previewStore]]);
const previewSessionListeners = new Set<(session: ActiveSessionInfo | null) => void>();
const previewRuntimeListeners = new Set<(event: RuntimeDownloadProgressEvent) => void>();

function notifyPreviewSession(store = previewStore): void {
  if (store !== previewStore) return;
  const snap = store.activeSession ? { ...store.activeSession } : null;
  for (const fn of previewSessionListeners) {
    fn(snap);
  }
}

function extractFolderBaseName(folderPath: string): string {
  const cleaned = folderPath.replace(/[\\/]+$/, "");
  const parts = cleaned.split(/[\\/]/);
  return parts[parts.length - 1] || "新入库游戏";
}

// 浏览器无法读取本机文件。用示例文件名演示不同的接力路径。
let previewStageSequence = 0;
function previewImportLayer(
  stagingId: string, sourcePath: string, suggestedTitle: string,
  sourceKind: IsolatedImportSourceKind, relayDepth: number
): IsolatedImportStagingResult {
  const name = extractFolderBaseName(sourcePath);
  const maxRelayDepth = 5;
  const deep = /上限|deep/i.test(name);
  const polyglot = /视频种|图种|polyglot/i.test(name);
  const manual = /兜底|未知|manual/i.test(name);
  const archives: NestedImportCandidate[] = [];
  const installers: NestedImportCandidate[] = [];
  let stagingFiles: StagingFileCandidate[] | undefined;
  let exeCandidates = [
    `${suggestedTitle}\\${suggestedTitle}.exe`,
    `${suggestedTitle}\\Game.exe`,
    `${suggestedTitle}\\Config.exe`,
  ];
  if (sourceKind === "archive" && !deep && (polyglot || manual)) {
    // 两个场景都只接力一次，成功后直接沿用上面的游戏主程序列表。
    if (relayDepth === 0) {
      exeCandidates = [];
      if (polyglot) {
        archives.push({
          relativePath: /图种/.test(name) ? "封面.jpg" : "预告片.mkv",
          kind: "extractArchive", detectedFormat: "7z", embeddedOffset: 6758,
          disguisedExtension: true, partCount: 1, sizeBytes: 314_572_800,
        });
      } else {
        stagingFiles = [
          { relativePath: "payload.wim", sizeBytes: 268_435_456 },
          { relativePath: "readme.txt", sizeBytes: 2_048 },
        ];
      }
    }
  } else if (sourceKind === "archive") {
    const nested = /套娃|外层|nested|outer/i.test(name) || classifyImportSourcePath(name) === "folder";
    if (deep || (nested && relayDepth === 0)) {
      if (relayDepth < maxRelayDepth) exeCandidates = [];
      archives.push({
        relativePath: `内层\\第${relayDepth + 1}层.7z.001`, kind: "extractArchive", detectedFormat: "7z",
        disguisedExtension: false, partCount: 3, sizeBytes: 314_572_800,
      }, {
        relativePath: "内层\\光盘.bak", kind: "extractArchive", detectedFormat: "iso",
        disguisedExtension: true, partCount: 1, sizeBytes: 524_288_000,
      });
    } else if (relayDepth === (nested ? 1 : 0)) {
      if (nested || /\.iso$|安装|setup/i.test(name)) {
        exeCandidates = ["安装\\setup.exe"];
        installers.push({
          relativePath: exeCandidates[0], kind: "runInstaller", detectedFormat: "exe",
          disguisedExtension: false, partCount: 3, sizeBytes: 262_144_000,
        });
      }
      archives.push({
        relativePath: installers.length ? "免安装.zip" : "data.zip", kind: "extractArchive", detectedFormat: "zip",
        disguisedExtension: false, partCount: 1, sizeBytes: 134_217_728,
      });
    }
  }
  const engineDetection = previewEngineDetection(suggestedTitle);
  return {
    stagingId, sourcePath, sourceKind, suggestedTitle, exeCandidates,
    detectedRtp: engineDetection?.recommendedRtp ?? null, engineDetection,
    nestedArchiveCandidates: archives, nestedInstallerCandidates: installers,
    ...(stagingFiles && { stagingFiles }),
    relayDepth, maxRelayDepth,
  };
}

function buildCompactTimestamp(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}_${pad(
    d.getHours()
  )}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

function cloneSandboxPolicy(policy: SandboxPolicy): SandboxPolicy {
  return {
    ...policy,
    enabledRuntimeModules: [...policy.enabledRuntimeModules],
    launchArgs: [...policy.launchArgs],
    localSaveSubdirs: [...policy.localSaveSubdirs],
  };
}

function mergePreviewPolicy(current: SandboxPolicy, changes?: SandboxPolicyUpdate | null): SandboxPolicy {
  const replacements = Object.fromEntries(Object.entries(changes ?? {}).filter(
    ([key, value]) => value != null || (key === "memoryMb" && value === null)
  ));
  return cloneSandboxPolicy({ ...current, ...replacements });
}

function cloneGameProfile(g: GameProfile): GameProfile {
  return {
    ...g,
    tags: [...g.tags],
    policy: cloneSandboxPolicy(g.policy),
  };
}

function previewEngineDetection(title: string): EngineDetectionResult | null {
  if (/electron/i.test(title)) {
    return {
      engine: "electron",
      displayName: "Electron (Chromium)",
      recommendedRuntimes: [],
      recommendLocaleEmulator: false,
      recommendedMemoryMb: 8192,
      recommendedRtp: null,
      recommendedLaunchArgs: [...ELECTRON_WEBGL_RECOMMENDED_LAUNCH_ARGS],
      hints: [
        "若人物骨骼缺失、画面异常或严重卡顿，可手动勾选「启用 vGPU 显卡加速」并应用 WebGL 兼容参数，建议沙盒内存 8192 MB。",
        "这些参数仅作用于默认断网沙盒内的游戏进程，不会削弱外层 Windows 沙盒的隔离边界。",
        "使用 --in-process-gpu 时，显卡驱动意外重置会使游戏进程直接退出。开启「允许联网」时不建议保留 --no-sandbox。",
      ],
      matchedSignals: ["resources/app.asar", "LICENSE.electron.txt"],
    };
  }
  if (!/rpg|vx|xp/i.test(title)) return null;
  return {
    engine: "rpgMakerLegacy",
    displayName: "RPG Maker 旧版",
    recommendedRuntimes: ["vcRedistDx9", "lavFilters", "notoCjkJpFonts", "rpgMakerVxAceRtp"],
    recommendLocaleEmulator: true,
    recommendedMemoryMb: null,
    recommendedRtp: "rpgMakerVxAce",
    recommendedLaunchArgs: [],
    hints: ["缺少标准素材时可选用 RPG Maker VX Ace RTP。"],
    matchedSignals: ["Game.ini"],
  };
}

function getPreviewGame(gameId: string): GameProfile {
  const game = previewStore.games.find((item) => item.gameId === gameId);
  if (!game) throw new Error(`未找到游戏档案：${gameId}`);
  return game;
}

function previewVaultPath(...parts: string[]): string {
  return [previewStore.vaultPath.replace(/\\+$/, ""), ...parts].join("\\");
}

export const previewMock: typeof nativeClient = {
  async getAppSettings() {
    return { ...previewSettings };
  },

  async updateAppSettings(settings) {
    const vaultPath = normalizeWindowsPath(settings.vaultPath);
    const key = vaultPath.toLowerCase();
    previewStore = previewVaults.get(key) ?? createPreviewStore(vaultPath);
    previewVaults.set(key, previewStore);
    previewSettings = {
      ...settings,
      vaultPath: previewStore.vaultPath,
      autoHideSandboxTaskbar: settings.autoHideSandboxTaskbar ?? true,
    };
    return { ...previewSettings };
  },

  async getHostGpuStatus() {
    return {
      ...previewStore.gpuStatus,
      adapters: previewStore.gpuStatus.adapters.map((a) => ({ ...a })),
    };
  },

  async listGames() {
    return previewStore.games.map(cloneGameProfile);
  },

  async scanFolderCandidates(folderPath) {
    const base = extractFolderBaseName(folderPath);
    if (/\.(mp4|mkv|jpg|wim|bak|删|pdf)$/i.test(base)) throw new Error("所选路径不是普通文件夹");
    const engineDetection = previewEngineDetection(base);
    return {
      folderPath,
      suggestedTitle: base,
      exeCandidates: ["Game.exe", `${base}.exe`, "bin/Start.exe"],
      detectedRtp: engineDetection?.recommendedRtp ?? null,
      engineDetection,
    };
  },

  async importGameFolder(req) {
    const nextIdx = previewStore.games.length + 1;
    const nowIso = new Date().toISOString();
    const policy = mergePreviewPolicy(createImportSandboxPolicy(previewSettings.defaultGpuMode), req.policy);
    const engineDetection = previewEngineDetection(extractFolderBaseName(req.sourceFolderPath));
    const created: GameProfile = {
      gameId: `gv-preview-${Date.now()}`,
      serialCode: `GV-${String(nextIdx).padStart(3, "0")}`,
      title: req.title.trim() || "未命名游戏",
      storageMode:
        req.storageMode === "managedInVault"
          ? { kind: "managedInVault" }
          : { kind: "externalReference", rootDir: req.sourceFolderPath },
      exeRelativePath: req.exeRelativePath,
      coverImagePath: req.coverImagePath ?? null,
      iconPngBase64: null,
      themeColorHex: null,
      tags: [...(req.tags ?? [])],
      isFavorite: false,
      policy,
      detectedRtp: engineDetection?.recommendedRtp ?? null,
      detectedEngine: req.detectedEngine ?? engineDetection?.engine ?? null,
      playStatus: "unplayed",
      notes: null,
      totalPlaySeconds: 0,
      lastPlayedAt: null,
      createdAt: nowIso,
      securityStatus:
        policy.networkMode === "enabled" ? { kind: "networkingEnabled" } : { kind: "clean" },
    };
    previewStore.games = [created, ...previewStore.games];
    return cloneGameProfile(created);
  },

  async updateGameProfile(req) {
    const idx = previewStore.games.findIndex((g) => g.gameId === req.gameId);
    if (idx === -1) {
      throw new Error(`未找到游戏档案：${req.gameId}`);
    }
    const prev = previewStore.games[idx];
    const nextPolicy = mergePreviewPolicy(prev.policy, req.policy);
    const unresolvedCount = previewStore.alerts
      .filter((a) => a.gameId === prev.gameId && !a.resolved)
      .reduce((acc, a) => acc + a.entries.length, 0);

    const updated: GameProfile = {
      ...prev,
      title: req.title?.trim() ?? prev.title,
      exeRelativePath: req.exeRelativePath ?? prev.exeRelativePath,
      coverImagePath: req.clearCoverImage ? null : req.coverImagePath ?? prev.coverImagePath,
      tags: req.tags ? [...req.tags] : prev.tags,
      isFavorite: req.isFavorite ?? prev.isFavorite,
      playStatus: req.playStatus ?? prev.playStatus,
      notes: req.notes === undefined ? prev.notes : req.notes?.trim() ? req.notes : null,
      policy: nextPolicy,
      securityStatus:
        unresolvedCount > 0
          ? { kind: "suspiciousAlert", count: unresolvedCount }
          : nextPolicy.networkMode === "enabled"
            ? { kind: "networkingEnabled" }
            : { kind: "clean" },
    };
    previewStore.games[idx] = updated;
    return cloneGameProfile(updated);
  },

  async removeGame(gameId, deleteFiles) {
    previewStore.games = previewStore.games.filter((g) => g.gameId !== gameId);
    delete previewStore.diagnosticsByGame[gameId];
    if (deleteFiles) {
      delete previewStore.snapshotsByGame[gameId];
      delete previewStore.screenshotsByGame[gameId];
    }
    return null;
  },

  async getActiveSession() {
    const session = previewStore.activeSession;
    if (!session) return null;
    const elapsed = Math.max(
      0,
      Math.floor((Date.now() - previewStore.sessionStartEpochMs) / 1000)
    );
    return { ...session, elapsedSeconds: elapsed };
  },

  async launchGame(gameId, overrideExeRelativePath) {
    const store = previewStore;
    const preflight = await previewMock.preflightLaunchGame(gameId, overrideExeRelativePath);
    if (store.activeSession) throw new Error("当前已有沙盒任务。");
    if (!preflight.canLaunch) throw new Error(preflight.blockingIssues[0]?.detail);
    const nowIso = new Date().toISOString();
    store.sessionStartEpochMs = Date.now();
    const session: ActiveSessionInfo = {
      gameId,
      sandboxId: "wsb-preview-7f9a2c10",
      phase: "starting",
      startedAt: nowIso,
      elapsedSeconds: 0,
    };
    store.activeSession = session;
    notifyPreviewSession(store);
    setTimeout(() => {
      if (store.activeSession === session) {
        session.phase = "running";
        notifyPreviewSession(store);
      }
    }, 650);
    return { ...session };
  },

  async getLastRunDiagnostics(gameId) {
    const diagnostics = previewStore.diagnosticsByGame[gameId];
    return diagnostics ? structuredClone(diagnostics) : null;
  },

  async preflightLaunchGame(gameId, overrideExeRelativePath) {
    const game = getPreviewGame(gameId);
    const exe = overrideExeRelativePath ?? game.exeRelativePath;
    const blockingIssues: LaunchPreflightReport["blockingIssues"] = [];
    if (previewStore.activeSession) {
      blockingIssues.push({ code: "sandboxBusy", title: "沙盒当前不可用", detail: "当前已有沙盒任务。" });
    }
    if (!/\.exe$/i.test(exe)) {
      blockingIssues.push({ code: "invalidExePath", title: "启动入口路径不合法", detail: "请选择 .exe 启动程序。" });
    }
    const warnings = game.policy.enabledRuntimeModules
      .filter((id) => !previewStore.runtimeModules.some((module) => module.moduleId === id && module.installed))
      .map((id) => ({
        code: "runtimeNotInstalled",
        title: "运行库尚未安装",
        detail: "可在运行库配件箱中安装此组件。",
        runtimeComponent: id,
      }));
    return { canLaunch: blockingIssues.length === 0, blockingIssues, warnings };
  },

  async applyGamePatch(req) {
    if (req.useLocaleEmulator) throw new Error("当前客体补丁协议不支持 Locale Emulator 转区");
    const store = previewStore;
    if (store.activeSession) throw new Error("当前已有沙盒任务。");
    const game = getPreviewGame(req.gameId);
    if (classifyPatchSourcePath(req.patchSourcePath) === "folder") {
      throw new Error("请选择补丁压缩包或安装程序。");
    }
    store.sessionStartEpochMs = Date.now();
    store.activeSession = {
      gameId: game.gameId,
      sandboxId: "wsb-preview-patch",
      phase: "running",
      startedAt: new Date().toISOString(),
      elapsedSeconds: 0,
      taskKind: "patchGame",
      taskTitle: `正在为《${game.title}》隔离打补丁`,
    };
    notifyPreviewSession(store);
    await new Promise((resolve) => setTimeout(resolve, 420));
    store.activeSession = null;
    notifyPreviewSession(store);
    return {
      gameId: game.gameId,
      exeCandidates: [game.exeRelativePath],
      engineDetection: previewEngineDetection(game.tags.join(" ")),
      mainExeExists: true,
      securityStatus: { ...game.securityStatus },
      exitCode: 0,
    };
  },

  async stopActiveGame(confirmedIds?: string[]) {
    const finished = previewStore.activeSession;
    const candidates = finished?.recoveryCandidateIds;
    if (confirmedIds && !candidates?.length) throw new Error("待回收目标已变化");
    if (candidates?.some(id => !confirmedIds?.includes(id))) throw new Error("仍有未确认的沙盒实例");
    if (finished && canRecoverSession(finished)) {
      if (!isGameSession(finished)) {
        previewStore.activeSession = null;
        notifyPreviewSession();
        return;
      }
      const elapsed = Math.max(
        1,
        Math.floor((Date.now() - previewStore.sessionStartEpochMs) / 1000)
      );
      const now = new Date();
      const targetGame = previewStore.games.find((g) => g.gameId === finished.gameId);
      previewStore.diagnosticsByGame[finished.gameId] = {
        fontsLoadedCount: 0,
        registryKeysCaptured: 0,
        screenshotsSyncedCount: 0,
        phaseTimingsMs: {
          runtimeSetupMs: 0,
          bridgeSetupMs: 0,
          registryImportMs: 0,
          gameRunMs: elapsed * 1000,
          flushArchiveMs: 0,
          totalMs: elapsed * 1000,
        },
      };

      previewStore.games = previewStore.games.map((g) =>
        g.gameId === finished.gameId
          ? {
              ...g,
              totalPlaySeconds: g.totalPlaySeconds + elapsed,
              lastPlayedAt: now.toISOString(),
            }
          : g
      );

      // 预览态同步模拟退出自动快照与滚动保留最近 10 份机制
      if (targetGame?.policy.autoSnapshotOnExit) {
        const existing = previewStore.snapshotsByGame[finished.gameId] ?? [];
        const autoSnap: SnapshotMeta = {
          snapshotId: `snap-auto-${Date.now()}`,
          gameId: finished.gameId,
          kind: "auto",
          note: null,
          fileName: `auto_${buildCompactTimestamp(now)}.zip`,
          sizeBytes: 3_670_016 + (elapsed % 1024) * 512,
          createdAt: now.toISOString(),
        };
        const nextList = [autoSnap, ...existing];
        let autoSeen = 0;
        previewStore.snapshotsByGame[finished.gameId] = nextList.filter((item) => {
          if (item.kind === "manual") return true;
          autoSeen += 1;
          return autoSeen <= MAX_AUTO_SNAPSHOT_KEEP_COUNT;
        });
      }

      previewStore.activeSession = null;
      notifyPreviewSession();
    }
  },

  async listSnapshots(gameId) {
    const list = previewStore.snapshotsByGame[gameId] ?? [];
    return [...list]
      .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
      .map((s) => ({ ...s }));
  },

  async createManualSnapshot(gameId, note) {
    const now = new Date();
    const cleanNote = note.trim();
    const created: SnapshotMeta = {
      snapshotId: `snap-manual-${Date.now()}`,
      gameId,
      kind: "manual",
      note: cleanNote.length > 0 ? cleanNote : "手动永久存档备份",
      fileName: `manual_${buildCompactTimestamp(now)}.zip`,
      sizeBytes: 4_718_592,
      createdAt: now.toISOString(),
    };
    const existing = previewStore.snapshotsByGame[gameId] ?? [];
    previewStore.snapshotsByGame[gameId] = [created, ...existing];
    return { ...created };
  },

  async restoreSnapshot(gameId, snapshotId) {
    if (previewStore.activeSession?.gameId === gameId) {
      throw new Error("当前游戏沙盒正在运行中，请先停止回收沙盒后再执行快照回滚。");
    }
    const list = previewStore.snapshotsByGame[gameId] ?? [];
    const target = list.find((s) => s.snapshotId === snapshotId);
    if (!target) {
      throw new Error(`未找到目标存档快照：${snapshotId}`);
    }
    return { ...target };
  },

  async deleteSnapshot(gameId, snapshotId) {
    const list = previewStore.snapshotsByGame[gameId] ?? [];
    previewStore.snapshotsByGame[gameId] = list.filter((s) => s.snapshotId !== snapshotId);
  },

  async exportGameSnapshot(gameId, snapshotId, destZipPath) {
    getPreviewGame(gameId);
    if (previewStore.activeSession?.gameId === gameId) throw new Error("请在沙盒回收后导出存档。");
    const snapshots = previewStore.snapshotsByGame[gameId] ?? [];
    const snapshot = snapshots.find((item) => item.snapshotId === snapshotId);
    if (snapshotId !== null && !snapshot) throw new Error(`未找到目标存档快照：${snapshotId}`);
    return { snapshotId, destZipPath, sizeBytes: snapshot?.sizeBytes ?? 4_718_592 };
  },

  async importExternalSave(req) {
    const game = getPreviewGame(req.gameId);
    if (previewStore.activeSession?.gameId === req.gameId) throw new Error("请在沙盒回收后导入存档。");
    const slot = req.targetSlot;
    let targetPath: string;
    if (slot.kind === "localSaveSubdir") {
      const declared = game.policy.localSaveSubdirs.find(
        (path) => path.replaceAll("/", "\\").toLowerCase() === slot.relativePath.replaceAll("/", "\\").toLowerCase()
      );
      if (game.policy.gameDirReadOnly || !declared) throw new Error("请选择可写且已声明的本体存档子目录。");
      const gameDir = game.storageMode.kind === "externalReference"
        ? game.storageMode.rootDir : previewVaultPath("Games", req.gameId);
      targetPath = `${gameDir}\\${declared}`;
    } else {
      const folder = {
        appDataRoaming: "AppData_Roaming",
        appDataLocal: "AppData_Local",
        appDataLocalLow: "AppData_LocalLow",
        documents: "Documents",
        savedGames: "SavedGames",
      }[slot.kind];
      targetPath = previewVaultPath("Profiles", req.gameId, "Saves", folder);
    }
    const backup = await previewMock.createManualSnapshot(req.gameId, "导入外部存档前自动备份");
    return { backupSnapshotId: backup.snapshotId, importedFileCount: 3, importedBytes: 262_144, targetPath };
  },

  async listGameScreenshots(gameId) {
    getPreviewGame(gameId);
    return (previewStore.screenshotsByGame[gameId] ?? []).map((item) => ({
      ...item,
      filePath: previewVaultPath("Screenshots", gameId, item.fileName),
    }));
  },

  async deleteGameScreenshot(gameId, fileName) {
    getPreviewGame(gameId);
    const screenshots = previewStore.screenshotsByGame[gameId] ?? [];
    if (!screenshots.some((item) => item.fileName === fileName)) throw new Error(`未找到截图：${fileName}`);
    previewStore.screenshotsByGame[gameId] = screenshots.filter((item) => item.fileName !== fileName);
  },

  async getVaultStorageStats() {
    const sumBytes = (items: { sizeBytes: number }[]) => items.reduce((sum, item) => sum + item.sizeBytes, 0);
    const buckets = {
      gamesBytes: previewStore.games.filter((game) => game.storageMode.kind === "managedInVault").length * 268_435_456,
      profilesBytes: previewStore.games.length * 524_288,
      snapshotsBytes: sumBytes(Object.values(previewStore.snapshotsByGame).flat()),
      screenshotsBytes: sumBytes(Object.values(previewStore.screenshotsByGame).flat()),
      coversBytes: 0,
      runtimePackBytes: previewStore.runtimeModules.reduce((sum, module) => sum + module.installedBytes, 0),
      stagingBytes: Object.keys(previewStore.stagedImports).length * 268_435_456,
      otherBytes: 0,
    };
    return {
      vaultRoot: previewStore.vaultPath,
      ...buckets,
      totalBytes: Object.values(buckets).reduce((sum, bytes) => sum + bytes, 0),
      orphanStagingCount: 0,
      orphanStagingBytes: 0,
    };
  },

  async cleanupOrphanStaging() {
    return { removedCount: 0, reclaimedBytes: 0, skippedCount: 0 };
  },

  async openSafeHostDirectory(target) {
    if (target.gameId !== undefined) getPreviewGame(target.gameId);
    // 预览只验证内存中的目标，目录由原生客户端打开。
  },

  async refreshGameVisuals(gameId) {
    const idx = previewStore.games.findIndex((g) => g.gameId === gameId);
    if (idx === -1) {
      throw new Error(`未找到游戏档案：${gameId}`);
    }
    const prev = previewStore.games[idx];
    const curColorIdx = prev.themeColorHex
      ? PREVIEW_THEME_PALETTE.indexOf(prev.themeColorHex)
      : -1;
    const nextColor =
      PREVIEW_THEME_PALETTE[(curColorIdx + 1) % PREVIEW_THEME_PALETTE.length];
    const updated: GameProfile = {
      ...prev,
      iconPngBase64: prev.iconPngBase64 ?? PREVIEW_ICON_SVG_BASE64,
      themeColorHex: nextColor,
    };
    previewStore.games[idx] = updated;
    return cloneGameProfile(updated);
  },

  async listRuntimePackStatus() {
    return previewStore.runtimeModules.map((m) => ({ ...m }));
  },

  async verifyRuntimeModule(moduleId) {
    const idx = previewStore.runtimeModules.findIndex((m) => m.moduleId === moduleId);
    if (idx === -1) {
      throw new Error(`未知运行库组件：${moduleId}`);
    }
    const prev = previewStore.runtimeModules[idx];
    const updated: RuntimeModuleStatus = prev.installed
      ? { ...prev, verificationState: "verified" }
      : { ...prev, verificationState: "notInstalled" };
    previewStore.runtimeModules[idx] = updated;
    return { ...updated };
  },

  async downloadRuntimeModule(moduleId) {
    const store = previewStore;
    const idx = store.runtimeModules.findIndex((m) => m.moduleId === moduleId);
    if (idx === -1) {
      throw new Error(`未知运行库组件：${moduleId}`);
    }
    const prev = store.runtimeModules[idx];
    if (prev.requiresManualImport) {
      throw new Error(
        `「${prev.displayName}」未在官方来源允许清单中配置直链，请先前往官方网站获取原版包后再通过本地导入拆解。`
      );
    }
    const estTotal = PREVIEW_ESTIMATED_MODULE_BYTES[moduleId];
    const emitPreviewProgress = (
      downloadedBytes: number,
      percent: number,
      phase: RuntimeDownloadProgressEvent["phase"]
    ) => {
      if (store !== previewStore) return;
      const evt: RuntimeDownloadProgressEvent = {
        moduleId,
        downloadedBytes,
        totalBytes: estTotal,
        percent,
        phase,
      };
      for (const fn of previewRuntimeListeners) {
        fn(evt);
      }
    };
    emitPreviewProgress(Math.round(estTotal * 0.25), 25, "downloading");
    await new Promise((resolve) => setTimeout(resolve, 110));
    emitPreviewProgress(Math.round(estTotal * 0.72), 72, "downloading");
    await new Promise((resolve) => setTimeout(resolve, 110));
    emitPreviewProgress(estTotal, 92, "verifying");
    await new Promise((resolve) => setTimeout(resolve, 80));
    emitPreviewProgress(estTotal, 100, "completed");
    const updated: RuntimeModuleStatus = {
      ...prev,
      installed: true,
      installedBytes: PREVIEW_ESTIMATED_MODULE_BYTES[moduleId],
      installedSourceSha256:
        prev.manifestExpectedSha256 ??
        prev.installedSourceSha256 ??
        "e8a4b71f9d0c243a81290f6c3d519ea0c7742f1098a3b2c6d4e1f0a9b8c7d6e5",
      verificationState: "verified",
    };
    store.runtimeModules[idx] = updated;
    return { ...updated };
  },

  async importLocalRuntimePackage(moduleId, sourcePath) {
    const cleanPath = sourcePath.trim();
    if (!cleanPath || cleanPath.includes("..")) {
      throw new Error("请填写合法的本地官方安装包或目录绝对路径（禁止包含 ..）。");
    }
    const store = previewStore;
    const idx = store.runtimeModules.findIndex((m) => m.moduleId === moduleId);
    if (idx === -1) {
      throw new Error(`未知运行库组件：${moduleId}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 260));
    const prev = store.runtimeModules[idx];
    const updated: RuntimeModuleStatus = {
      ...prev,
      installed: true,
      installedBytes: PREVIEW_ESTIMATED_MODULE_BYTES[moduleId],
      installedSourceSha256:
        prev.manifestExpectedSha256 ??
        "c0ffee0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
      verificationState: prev.manifestExpectedSha256 ? "verified" : "unverifiedLocal",
    };
    store.runtimeModules[idx] = updated;
    return { ...updated };
  },

  async uninstallRuntimeModule(moduleId) {
    const idx = previewStore.runtimeModules.findIndex((m) => m.moduleId === moduleId);
    if (idx === -1) throw new Error(`未知运行库组件：${moduleId}`);
    const updated: RuntimeModuleStatus = {
      ...previewStore.runtimeModules[idx],
      installed: false,
      installedBytes: 0,
      installedSourceSha256: null,
      verificationState: "notInstalled",
      needsDualArchUpgrade: false,
    };
    previewStore.runtimeModules[idx] = updated;
    return { ...updated };
  },

  async listSecurityAlerts(onlyUnresolved) {
    const filtered = onlyUnresolved
      ? previewStore.alerts.filter((a) => !a.resolved)
      : previewStore.alerts;
    return filtered.map((a) => ({
      ...a,
      entries: a.entries.map((e) => ({ ...e })),
    }));
  },

  async scanGameSentinel(gameId) {
    const unresolved = previewStore.alerts.find((a) => a.gameId === gameId && !a.resolved);
    if (!unresolved) {
      return null;
    }
    return {
      ...unresolved,
      entries: unresolved.entries.map((e) => ({ ...e })),
    };
  },

  async quarantineShredSuspiciousFiles(gameId) {
    if (previewStore.activeSession?.gameId === gameId) {
      throw new Error("当前游戏正在沙盒内运行，请先停止回收沙盒后再执行可疑文件粉碎。");
    }
    const idx = previewStore.games.findIndex((g) => g.gameId === gameId);
    if (idx === -1) {
      throw new Error(`未找到游戏档案：${gameId}`);
    }
    const shreddedFiles: string[] = [];
    let resolvedAlertCount = 0;
    previewStore.alerts = previewStore.alerts.map((alert) => {
      if (alert.gameId === gameId && !alert.resolved) {
        resolvedAlertCount += 1;
        for (const entry of alert.entries) {
          shreddedFiles.push(entry.relativePath);
        }
        return { ...alert, resolved: true };
      }
      return alert;
    });

    const prev = previewStore.games[idx];
    const updated: GameProfile = {
      ...prev,
      securityStatus:
        prev.policy.networkMode === "enabled" ? { kind: "networkingEnabled" } : { kind: "clean" },
    };
    previewStore.games[idx] = updated;
    return {
      gameId,
      shreddedFiles,
      resolvedAlertCount,
      updatedProfile: cloneGameProfile(updated),
    };
  },

  async rollbackAlertToCleanSnapshot(gameId, snapshotId) {
    if (previewStore.activeSession?.gameId === gameId) {
      throw new Error("当前游戏正在沙盒内运行，请先停止回收沙盒后再执行干净快照回滚。");
    }
    const idx = previewStore.games.findIndex((g) => g.gameId === gameId);
    if (idx === -1) {
      throw new Error(`未找到游戏档案：${gameId}`);
    }
    const list = previewStore.snapshotsByGame[gameId] ?? [];
    const targetSnap = snapshotId
      ? list.find((s) => s.snapshotId === snapshotId)
      : list[0];
    if (!targetSnap) {
      throw new Error("该游戏尚无可用的历史干净快照，建议使用「一键粉碎可疑文件」清除异常脚本。");
    }

    let resolvedAlertCount = 0;
    previewStore.alerts = previewStore.alerts.map((alert) => {
      if (alert.gameId === gameId && !alert.resolved) {
        resolvedAlertCount += 1;
        return { ...alert, resolved: true };
      }
      return alert;
    });

    const prev = previewStore.games[idx];
    const updated: GameProfile = {
      ...prev,
      securityStatus:
        prev.policy.networkMode === "enabled" ? { kind: "networkingEnabled" } : { kind: "clean" },
    };
    previewStore.games[idx] = updated;
    return {
      gameId,
      restoredSnapshot: { ...targetSnap },
      resolvedAlertCount,
      updatedProfile: cloneGameProfile(updated),
    };
  },

  async getPowerGuardStatus() {
    return { ...previewStore.powerGuardStatus };
  },

  async stageIsolatedImport(req) {
    const store = previewStore;
    const cleanPath = req.sourcePath.trim();
    if (!cleanPath) {
      throw new Error("请填写待导入的压缩包或安装程序路径。");
    }
    // 预览中的 WIM 没有可识别签名，只能从外层归档的暂存文件列表手动接力。
    if (/\.wim$/i.test(cleanPath)) {
      throw new Error("不支持的导入文件格式，未知文件只能在隔离暂存中手动尝试拆包。");
    }
    await new Promise((resolve) => setTimeout(resolve, 420));
    if (req.password && req.password === "wrong") {
      throw new Error("解压失败：压缩包密码错误或归档已损坏");
    }

    // 文件选择框或非目录提示后明确提交的单文件可以没有标准后缀。
    const kind = classifyImportSourcePath(cleanPath) === "installer" ? "installer" : "archive";
    const rawBase = extractFolderBaseName(cleanPath)
      .replace(/\.(7z|zip|rar|iso|tar)\.\d{2,}$/i, "")
      .replace(/\.part\d+\.rar$/i, "")
      .replace(/\.(zip|7z|rar|iso|tar|exe|msi|mp4|mkv|jpg|bak|删|pdf|\d{3}|z\d{2}|r\d{2})$/i, "")
      .replace(/[_-]?setup$/i, "");
    const suggestedTitle = rawBase || "隔离导入新游戏";
    const stagingId = `stg_${++previewStageSequence}`;
    const result = previewImportLayer(stagingId, cleanPath, suggestedTitle, kind, 0);
    store.stagedImports[stagingId] = result;
    return structuredClone(result);
  },

  async continueIsolatedImport(req) {
    const store = previewStore;
    const current = store.stagedImports[req.stagingId];
    if (!current) throw new Error("未找到隔离导入暂存。");
    const depth = current.relayDepth ?? 0;
    if (depth >= (current.maxRelayDepth ?? 5)) throw new Error("已达连续隔离接力上限。");
    const extracting = req.actionKind === "extractArchive";
    const candidates = extracting ? current.nestedArchiveCandidates : current.nestedInstallerCandidates;
    const manual = extracting && current.stagingFiles?.some(file => file.relativePath === req.relativePath);
    if (!manual && !candidates?.some(item => item.kind === req.actionKind && item.relativePath === req.relativePath)) {
      throw new Error("接力操作与当前候选文件不匹配。");
    }
    if (extracting && req.installerArgs?.length) throw new Error("接力解压不能携带安装参数。");
    if (!extracting && req.password) throw new Error("接力安装不能携带解压密码。");
    await new Promise(resolve => setTimeout(resolve, 420));
    if (req.password === "wrong") throw new Error("本层密码错误，请修改后重试。");
    if (store.stagedImports[req.stagingId] !== current) throw new Error("暂存已清理或已切换到新层。");
    const next = previewImportLayer(
      req.stagingId, current.sourcePath, current.suggestedTitle, extracting ? "archive" : "installer", depth + 1
    );
    store.stagedImports[req.stagingId] = next;
    return structuredClone(next);
  },

  async finalizeIsolatedImport(req) {
    const staged = previewStore.stagedImports[req.stagingId];
    if (!staged) throw new Error(`未找到隔离导入暂存：${req.stagingId}`);
    delete previewStore.stagedImports[req.stagingId];

    const nextIdx = previewStore.games.length + 1;
    const nowIso = new Date().toISOString();
    const policy = mergePreviewPolicy(createImportSandboxPolicy(previewSettings.defaultGpuMode), req.policy);
    const created: GameProfile = {
      gameId: `gv-iso-${Date.now()}`,
      serialCode: `GV-${String(nextIdx).padStart(3, "0")}`,
      title: req.title.trim() || staged.suggestedTitle,
      storageMode: { kind: "managedInVault" },
      exeRelativePath: req.exeRelativePath,
      coverImagePath: req.coverImagePath ?? null,
      iconPngBase64: null,
      themeColorHex: "#34d399",
      tags: [...(req.tags ?? [])],
      isFavorite: false,
      policy,
      detectedRtp: staged.detectedRtp,
      detectedEngine: req.detectedEngine ?? staged.engineDetection?.engine ?? null,
      playStatus: "unplayed",
      notes: null,
      totalPlaySeconds: 0,
      lastPlayedAt: null,
      createdAt: nowIso,
      securityStatus:
        policy.networkMode === "enabled" ? { kind: "networkingEnabled" } : { kind: "clean" },
    };
    previewStore.games = [created, ...previewStore.games];
    return {
      ...cloneGameProfile(created),
      sourceDeleted: false,
      sourceDeleteWarning: req.deleteOriginalSource ? "浏览器预览无法删除本地原包" : null,
    };
  },

  async cancelIsolatedImport(stagingId) {
    delete previewStore.stagedImports[stagingId];
  },

  async pickFolderDialog() {
    return null;
  },

  async pickFileDialog() {
    return null;
  },

  async pickSaveFileDialog() {
    return null;
  },

  async subscribeRuntimeDownloadProgress(onProgress) {
    previewRuntimeListeners.add(onProgress);
    return () => {
      previewRuntimeListeners.delete(onProgress);
    };
  },

  async windowMinimize() {},

  async windowToggleMaximize() {
    return false;
  },

  async windowClose() {},

  async windowIsMaximized() {
    return false;
  },

  async subscribeWindowMaximizedChanged() {
    return () => {};
  },

  async subscribeSessionUpdated(onChanged) {
    const listener = (s: ActiveSessionInfo | null) => onChanged(s);
    previewSessionListeners.add(listener);
    return () => {
      previewSessionListeners.delete(listener);
    };
  },

  async subscribeWindowDragDrop(handlers) {
    // 浏览器预览环境 HTML5 拖放感应兜底
    let dragDepth = 0;
    const onDragEnter = (e: DragEvent) => {
      e.preventDefault();
      dragDepth += 1;
      handlers.onDragHover();
    };
    const onDragOver = (e: DragEvent) => {
      e.preventDefault();
    };
    const onDragLeave = (e: DragEvent) => {
      e.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) {
        handlers.onDragLeave();
      }
    };
    const onDrop = (e: DragEvent) => {
      e.preventDefault();
      dragDepth = 0;
      handlers.onDragLeave();
      const files = Array.from(e.dataTransfer?.files ?? []);
      if (files.length > 0) {
        const firstName = files[0].name || "DroppedGameFolder";
        handlers.onDropPaths([`D:\\Downloads\\${firstName}`]);
      }
    };

    window.addEventListener("dragenter", onDragEnter);
    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("dragenter", onDragEnter);
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
    };
  },
};
