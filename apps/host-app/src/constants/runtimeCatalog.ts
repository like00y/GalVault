import type { RtpKind, RuntimeModuleId, RuntimeModuleStatus } from "../types/models";

export type RuntimePackStatus = RuntimeModuleStatus | {
  moduleId: RuntimeModuleId;
  verificationState: "unknown";
};

export const ESSENTIAL_MODULES: readonly RuntimeModuleId[] = [
  "vcRedistDx9", "lavFilters", "localeEmulator", "notoCjkJpFonts", "openAlSoft", "sevenZipCli",
];

export function runtimeModuleNeedsPreparation(
  status: Pick<RuntimeModuleStatus, "installed" | "verificationState" | "needsDualArchUpgrade"> |
    { verificationState: "unknown" } | undefined,
): boolean {
  if (status?.verificationState === "unknown") return false;
  return !status?.installed ||
    status.verificationState === "corrupted" ||
    status.needsDualArchUpgrade === true;
}

export interface RuntimeModuleDescriptor {
  id: RuntimeModuleId;
  displayName: string;
  description: string;
  subdirName: string;
  sourceVendor: string;
  injectionMechanism: string;
  requiresManualImport: boolean;
  category: "core" | "media_locale" | "tooling" | "rtp";
}

/** 对齐 `core/src/model.rs` 中 `RtpKind::display_name` */
export const RTP_DISPLAY_NAMES: Record<RtpKind, string> = {
  rpgMaker2000: "RPG Maker 2000 RTP",
  rpgMaker2003: "RPG Maker 2003 RTP",
  rpgMakerXp: "RPG Maker XP RTP",
  rpgMakerVx: "RPG Maker VX RTP",
  rpgMakerVxAce: "RPG Maker VX Ace RTP",
};

/** 对齐 `core/src/model.rs` 中 `RTP -> RuntimeModuleId` 映射 */
export function rtpToRuntimeModuleId(rtp: RtpKind): RuntimeModuleId | null {
  switch (rtp) {
    case "rpgMakerXp":
      return "rpgMakerXpRtp";
    case "rpgMakerVx":
      return "rpgMakerVxRtp";
    case "rpgMakerVxAce":
      return "rpgMakerVxAceRtp";
    case "rpgMaker2000":
    case "rpgMaker2003":
      return null;
  }
}

/** 对齐 `core/src/model.rs` 的 11 项白名单绿色运行库组件目录 */
export const RUNTIME_MODULE_CATALOG: readonly RuntimeModuleDescriptor[] = [
  {
    id: "vcRedistDx9",
    displayName: "VC++ 运行库与 DirectX 9.0c (x86/x64)",
    description:
      "涵盖 32/64 位双架构 MSVC 运行库与 DirectX 9.0c (June 2010) 核心 DLL，全面兼容 Kirikiri2 / BGI / Yu-Ris 老 Galgame 与现代独立游戏",
    subdirName: "dx9_vcredist",
    sourceVendor: "Microsoft 官方直链 · 数字签名核验",
    injectionMechanism: "沙盒内 x86/x64 PATH 注入与 System32/SysWOW64 双保险补齐",
    requiresManualImport: false,
    category: "core",
  },
  {
    id: "dotNetXna",
    displayName: ".NET 桌面运行时（x86/x64）",
    description:
      "微软官方 .NET 8 桌面运行时，提供 x86 和 x64 版 WinForms、WPF 支持",
    subdirName: "dotnet_xna",
    sourceVendor: "Microsoft 官方免安装双架构归档",
    injectionMechanism: "设置 DOTNET_ROOT_X64 和 DOTNET_ROOT_X86，按目标架构注入 PATH",
    requiresManualImport: false,
    category: "core",
  },
  {
    id: "openAlSoft",
    displayName: "OpenAL Soft 3D 音频库",
    description: "提供 32/64 位双架构 OpenAL32.dll，修复老同人弹幕与跨平台独立游戏音频缺失",
    subdirName: "openal_soft",
    sourceVendor: "GitHub kcat/openal-soft 官方 Release",
    injectionMechanism: "补齐沙盒对应系统目录，按游戏架构注入 PATH",
    requiresManualImport: false,
    category: "core",
  },
  {
    id: "lavFilters",
    displayName: "LAV Filters 音视频解码器",
    description: "沙盒内静默注册 DirectShow 解码滤镜，修复老 Galgame OP/ED 播片黑屏无声",
    subdirName: "lav_filters",
    sourceVendor: "GitHub Nevcairiel/LAVFilters 官方 Release",
    injectionMechanism: "沙盒内按滤镜架构静默注册",
    requiresManualImport: false,
    category: "media_locale",
  },
  {
    id: "localeEmulator",
    displayName: "Locale Emulator 日区转区组件",
    description: "免重启系统实现 Shift-JIS 日语区域环境注入启动，消除日文乱码与路径报错",
    subdirName: "locale_emulator",
    sourceVendor: "GitHub xupefei/Locale-Emulator 官方 Release",
    injectionMechanism: "guest-agent 调用 LEProc.exe 注入拉起",
    requiresManualImport: false,
    category: "media_locale",
  },
  {
    id: "notoCjkJpFonts",
    displayName: "Noto Sans CJK JP（思源黑体日文）",
    description: "通过 AddFontResourceW 毫秒级动态加载开源日文字体，无需写入系统字体目录",
    subdirName: "fonts",
    sourceVendor: "Google / Adobe notofonts 官方 Release",
    injectionMechanism: "Win32 AddFontResourceW 内存级挂载",
    requiresManualImport: false,
    category: "media_locale",
  },
  {
    id: "sevenZipCli",
    displayName: "7-Zip 官方命令行解压工具",
    description: "供断网沙盒内部安全拆解 .zip / .7z / 分卷加密压缩包，实现宿主机零执行导入",
    subdirName: "7zip",
    sourceVendor: "GitHub ip7z/7zip 官方 Release",
    injectionMechanism: "断网沙盒内只读调用隔离拆包",
    requiresManualImport: false,
    category: "tooling",
  },
  {
    id: "adoptiumOpenJdk",
    displayName: "Adoptium Temurin OpenJDK 运行环境",
    description: "按需供未自带 JRE 的 Java 独立游戏在沙盒内运行",
    subdirName: "openjdk",
    sourceVendor: "Eclipse Adoptium 官方绿色包",
    injectionMechanism: "JAVA_HOME 与 PATH 沙盒内按需挂载",
    requiresManualImport: false,
    category: "tooling",
  },
  {
    id: "rpgMakerXpRtp",
    displayName: "RPG Maker XP 标准素材库 (RTP)",
    description: "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMXP 精简裸包缺失素材",
    subdirName: "rpgmaker_rtp\\xp",
    sourceVendor: "Gotcha Gotcha Games 日本官网直链 · 沙盒拆解",
    injectionMechanism: "沙盒拆解校验 + RTP 注册表路径导入",
    requiresManualImport: false,
    category: "rtp",
  },
  {
    id: "rpgMakerVxRtp",
    displayName: "RPG Maker VX 标准素材库 (RTP)",
    description: "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMVX 精简裸包缺失素材",
    subdirName: "rpgmaker_rtp\\vx",
    sourceVendor: "Gotcha Gotcha Games 日本官网直链 · 沙盒拆解",
    injectionMechanism: "沙盒拆解校验 + RTP 注册表路径导入",
    requiresManualImport: false,
    category: "rtp",
  },
  {
    id: "rpgMakerVxAceRtp",
    displayName: "RPG Maker VX Ace 标准素材库 (RTP)",
    description: "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMVXAce 精简裸包缺失素材",
    subdirName: "rpgmaker_rtp\\vxace",
    sourceVendor: "Gotcha Gotcha Games 日本官网直链 · 沙盒拆解",
    injectionMechanism: "沙盒拆解校验 + RTP 注册表路径导入",
    requiresManualImport: false,
    category: "rtp",
  },
] as const;

/** 安全哨兵高危扩展名列表（完整对齐 `core/src/model.rs` `SUSPICIOUS_SAVE_EXTENSIONS` 全部 34 项） */
export const SUSPICIOUS_SAVE_EXTENSIONS = [
  ".exe",
  ".dll",
  ".bat",
  ".cmd",
  ".ps1",
  ".vbs",
  ".scr",
  ".lnk",
  ".msi",
  ".com",
  ".hta",
  ".wsf",
  ".js",
  ".jse",
  ".wsh",
  ".msp",
  ".pif",
  ".reg",
  ".cpl",
  ".msc",
  ".url",
  ".scf",
  ".vbe",
  ".chm",
  ".iso",
  ".img",
  ".vhd",
  ".vhdx",
  ".jar",
  ".inf",
  ".sct",
  ".library-ms",
  ".searchconnector-ms",
  ".settingcontent-ms",
] as const;
