//! 宿主机与沙盒共享的核心领域模型（游戏档案、隔离策略、运行库白名单、存档快照与安全告警）。
//!
//! ## JSON 序列化约定（全栈统一）
//! - 所有结构体字段与纯单元枚举变体统一采用 `camelCase`；
//! - 带负载的复合枚举（[`GameStorageMode`]、[`SecurityStatus`]、[`crate::protocol::LaunchAction`]）
//!   统一采用内部标签 `#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]`，
//!   便于前端 TypeScript 直接以判别联合类型 `switch (item.kind)` 安全缩窄。

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::path_guard::{
    ensure_child_path, is_windows_or_platform_absolute, resolve_hybrid_path,
    sanitize_local_save_subdir, validate_game_id, validate_no_nul_or_ads_in_path,
    validate_safe_relative_path,
};
use crate::vault::VaultLayout;

/// 单游戏自动快照滚动保留上限（手动带备注快照永久保留，不受此上限约束）。
pub const MAX_AUTO_SNAPSHOTS_PER_GAME: usize = 10;

/// Roaming、Local 顶层的系统运行期目录。客体跳过桥接，宿主仅在整棵子树通过预检后清理。
pub const SYSTEM_APPDATA_RUNTIME_NOISE_DIRS: &[&str] = &[
    "microsoft",
    "packages",
    "temp",
    "d3dscache",
    "connecteddevicesplatform",
    "comms",
    "publishers",
    "placeholdertilelogofolder",
    "crashdumps",
    "squirreltemp",
    "cef",
];

/// 存档安全哨兵拦截的 34 项高危扩展名，涵盖可执行文件、脚本、快捷方式、磁盘映像及系统配置等。
/// 全部小写，不含前导点。
pub const SUSPICIOUS_SAVE_EXTENSIONS: [&str; 34] = [
    "exe",
    "dll",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "scr",
    "lnk",
    "msi",
    "com",
    "hta",
    "wsf",
    "js",
    "jse",
    "wsh",
    "msp",
    "pif",
    "reg",
    "cpl",
    "msc",
    "url",
    "scf",
    "vbe",
    "chm",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "jar",
    "inf",
    "sct",
    "library-ms",
    "searchconnector-ms",
    "settingcontent-ms",
];

/// 单游戏 `Profile` 内唯一合法放行的注册表增量存档相对路径（`Profiles/<GameID>/Registry/game_hkcu.reg`）。
pub const ALLOWED_PROFILE_REGISTRY_REL_PATH: &str = "Registry/game_hkcu.reg";

pub const MAX_LAUNCH_ARGS: usize = 32;
pub const MAX_LAUNCH_ARG_CHARS: usize = 512;
pub const MAX_LAUNCH_ARGS_TOTAL_CHARS: usize = 2048;
pub const MIN_SANDBOX_MEMORY_MB: u32 = 2048;
pub const MAX_SANDBOX_MEMORY_MB: u32 = 65536;
pub const MAX_LOCAL_SAVE_SUBDIRS: usize = 8;
pub const MAX_GAME_NOTES_CHARS: usize = 2000;

/// 校验独立启动参数，长度按 Unicode 字符计数。
pub fn validate_launch_args(args: &[String]) -> CoreResult<()> {
    validate_launch_args_with(args, |_, _| false)
}

pub(crate) fn validate_launch_args_with(
    args: &[String],
    allow_control: impl Fn(&str, char) -> bool,
) -> CoreResult<()> {
    if args.len() > MAX_LAUNCH_ARGS {
        return Err(CoreError::InvalidArgument {
            field: "launch_args",
            reason: format!("启动参数最多允许 {MAX_LAUNCH_ARGS} 项"),
        });
    }

    let mut total = 0;
    for (index, arg) in args.iter().enumerate() {
        let len = arg.chars().count();
        if len > MAX_LAUNCH_ARG_CHARS {
            return Err(CoreError::InvalidArgument {
                field: "launch_args",
                reason: format!(
                    "第 {} 项启动参数不能超过 {MAX_LAUNCH_ARG_CHARS} 个字符",
                    index + 1
                ),
            });
        }
        if arg
            .chars()
            .any(|ch| ch.is_control() && !allow_control(arg, ch))
        {
            return Err(CoreError::InvalidArgument {
                field: "launch_args",
                reason: format!(
                    "第 {} 项启动参数不能包含空字符、换行或其他控制字符",
                    index + 1
                ),
            });
        }
        total += len;
    }
    if total > MAX_LAUNCH_ARGS_TOTAL_CHARS {
        return Err(CoreError::InvalidArgument {
            field: "launch_args",
            reason: format!("启动参数合计不能超过 {MAX_LAUNCH_ARGS_TOTAL_CHARS} 个字符"),
        });
    }
    Ok(())
}

/// 校验显式内存配额。未设置时使用系统默认值。
pub fn validate_memory_mb(memory_mb: Option<u32>) -> CoreResult<()> {
    if let Some(mb) = memory_mb
        && !(MIN_SANDBOX_MEMORY_MB..=MAX_SANDBOX_MEMORY_MB).contains(&mb)
    {
        return Err(CoreError::InvalidArgument {
            field: "memory_mb",
            reason: format!(
                "沙盒内存配额必须在 {MIN_SANDBOX_MEMORY_MB} 至 {MAX_SANDBOX_MEMORY_MB} MB 之间，收到 {mb} MB"
            ),
        });
    }
    Ok(())
}

/// 校验原始条目数量及各个子路径，统一分隔符并保留首次出现的大小写和顺序。
pub fn validate_local_save_subdirs(subdirs: &[String]) -> CoreResult<Vec<String>> {
    if subdirs.len() > MAX_LOCAL_SAVE_SUBDIRS {
        return Err(CoreError::InvalidArgument {
            field: "local_save_subdirs",
            reason: format!("本体内存档子目录最多允许 {MAX_LOCAL_SAVE_SUBDIRS} 项"),
        });
    }
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(subdirs.len());
    for subdir in subdirs {
        let clean = sanitize_local_save_subdir(subdir)?;
        if seen.insert(clean.to_lowercase()) {
            normalized.push(clean);
        }
    }
    Ok(normalized)
}

/// 校验游戏备注长度和允许的多行文本字符。
pub fn validate_game_notes(notes: &str) -> CoreResult<()> {
    if notes.chars().count() > MAX_GAME_NOTES_CHARS {
        return Err(CoreError::InvalidArgument {
            field: "notes",
            reason: format!("游戏备注不能超过 {MAX_GAME_NOTES_CHARS} 个字符"),
        });
    }
    if notes
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(CoreError::InvalidArgument {
            field: "notes",
            reason: "游戏备注仅允许换行、回车和制表符作为控制字符".to_string(),
        });
    }
    Ok(())
}

/// 沙盒显卡加速策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GpuMode {
    /// 自动跟随宿主机当前在线显卡（支持外接 OCuLink 独显与 Intel Arc 核显无缝切换）。
    #[default]
    AutoVgpu,
    /// 禁用 vGPU，强制退回纯 CPU WARP 软件渲染（最高隔离与老游戏花屏兼容兜底）。
    SoftwareOnly,
}

/// 沙盒网络访问策略（默认强制断网）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NetworkMode {
    /// 强制断网隔离（默认）。
    #[default]
    Disabled,
    /// 允许访问网络（须由用户按单游戏显式开启并亮琥珀黄提示）。
    Enabled,
}

/// 单个游戏的安全沙盒隔离与环境装配策略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SandboxPolicy {
    pub gpu_mode: GpuMode,
    pub network_mode: NetworkMode,
    pub allow_clipboard: bool,
    pub allow_audio_input: bool,
    pub allow_video_input: bool,
    pub game_dir_read_only: bool,
    pub use_locale_emulator: bool,
    pub auto_snapshot_on_exit: bool,
    pub enabled_runtime_modules: Vec<RuntimeModuleId>,
    #[serde(default)]
    pub launch_args: Vec<String>,
    #[serde(default)]
    pub memory_mb: Option<u32>,
    #[serde(default)]
    pub local_save_subdirs: Vec<String>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            gpu_mode: GpuMode::AutoVgpu,
            network_mode: NetworkMode::Disabled,
            allow_clipboard: false,
            allow_audio_input: false,
            allow_video_input: false,
            game_dir_read_only: false,
            use_locale_emulator: false,
            auto_snapshot_on_exit: true,
            enabled_runtime_modules: Vec::new(),
            launch_args: Vec::new(),
            memory_mb: None,
            local_save_subdirs: Vec::new(),
        }
    }
}

impl SandboxPolicy {
    /// 校验可配置的启动参数、内存配额和本地存档目录。
    pub fn validate(&self) -> CoreResult<()> {
        validate_launch_args(&self.launch_args)?;
        validate_memory_mb(self.memory_mb)?;
        validate_local_save_subdirs(&self.local_save_subdirs)?;
        Ok(())
    }

    /// 新入库游戏的推荐策略。旧档案缺失字段时仍使用保守默认值。
    pub fn recommended_defaults() -> Self {
        Self {
            enabled_runtime_modules: vec![
                RuntimeModuleId::VcRedistDx9,
                RuntimeModuleId::LavFilters,
                RuntimeModuleId::NotoCjkJpFonts,
                RuntimeModuleId::OpenAlSoft,
            ],
            ..Self::default()
        }
    }

    /// 仅供入库请求使用。部分策略对象沿用新入库默认值，显式空列表仍保留。
    pub fn deserialize_for_import<'de, D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut policy = serde_json::Value::deserialize(deserializer)?;
        if let Some(fields) = policy.as_object_mut() {
            if let Some(mode) = fields.get_mut("gpuMode")
                && mode.as_str() == Some("cpu")
            {
                *mode = serde_json::json!(GpuMode::SoftwareOnly);
            }
            fields.entry("enabledRuntimeModules").or_insert_with(|| {
                serde_json::json!(Self::recommended_defaults().enabled_runtime_modules)
            });
        }
        serde_json::from_value(policy).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
#[test]
fn missing_runtime_modules_in_old_policy_use_the_conservative_default() {
    let old: SandboxPolicy = serde_json::from_str(r#"{"gpuMode":"softwareOnly"}"#).unwrap();
    assert_eq!(old.gpu_mode, GpuMode::SoftwareOnly);
    assert!(old.enabled_runtime_modules.is_empty());
    let old: SandboxPolicy =
        serde_json::from_str(r#"{"enabledRuntimeModules":["lavFilters"]}"#).unwrap();
    assert_eq!(old.enabled_runtime_modules, [RuntimeModuleId::LavFilters]);
}

/// 游戏本体存储模式。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum GameStorageMode {
    /// 移入保险库统一托管（位于 `<Vault>\Games\<GameID>`，默认推荐）。
    #[default]
    ManagedInVault,
    /// 原地引用（游戏本体保留在用户原磁盘目录不动，仅存档与注册表收拢在保险库）。
    ExternalReference { root_dir: PathBuf },
}

/// 游戏安全呼吸灯状态语义（翠绿 / 琥珀黄 / 珊瑚红）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SecurityStatus {
    /// 翠绿：策略为断网且无未解决告警，仅核算这两项。
    #[default]
    Clean,
    /// 琥珀黄：用户为该游戏显式开启了联网权限。
    NetworkingEnabled,
    /// 珊瑚红：安全哨兵在存档仓检出未处理的可疑可执行文件或脚本。
    SuspiciousAlert { count: usize },
}

/// 历代老版 RPG Maker 引擎 RTP（Runtime Package）识别类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RtpKind {
    RpgMaker2000,
    RpgMaker2003,
    RpgMakerXp,
    RpgMakerVx,
    RpgMakerVxAce,
}

impl RtpKind {
    /// 返回面向用户的中文名称。
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::RpgMaker2000 => "RPG Maker 2000 RTP",
            Self::RpgMaker2003 => "RPG Maker 2003 RTP",
            Self::RpgMakerXp => "RPG Maker XP RTP",
            Self::RpgMakerVx => "RPG Maker VX RTP",
            Self::RpgMakerVxAce => "RPG Maker VX Ace RTP",
        }
    }

    /// 映射至对应的可选 `RuntimePack` 组件 ID（若已纳入配件箱管理）。
    pub fn runtime_module_id(&self) -> Option<RuntimeModuleId> {
        match self {
            Self::RpgMakerXp => Some(RuntimeModuleId::RpgMakerXpRtp),
            Self::RpgMakerVx => Some(RuntimeModuleId::RpgMakerVxRtp),
            Self::RpgMakerVxAce => Some(RuntimeModuleId::RpgMakerVxAceRtp),
            Self::RpgMaker2000 | Self::RpgMaker2003 => None,
        }
    }
}

/// 只读 `RuntimePack` 官方来源允许清单中的组件标识符（覆盖 `docs/PRD.md` 第四.4 节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuntimeModuleId {
    VcRedistDx9,
    DotNetXna,
    LavFilters,
    LocaleEmulator,
    NotoCjkJpFonts,
    OpenAlSoft,
    SevenZipCli,
    AdoptiumOpenJdk,
    RpgMakerXpRtp,
    RpgMakerVxRtp,
    RpgMakerVxAceRtp,
}

impl RuntimeModuleId {
    /// 全部白名单运行库组件枚举列表。
    pub const ALL: [Self; 11] = [
        Self::VcRedistDx9,
        Self::DotNetXna,
        Self::LavFilters,
        Self::LocaleEmulator,
        Self::NotoCjkJpFonts,
        Self::OpenAlSoft,
        Self::SevenZipCli,
        Self::AdoptiumOpenJdk,
        Self::RpgMakerXpRtp,
        Self::RpgMakerVxRtp,
        Self::RpgMakerVxAceRtp,
    ];

    /// 组件中文显示名称。
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::VcRedistDx9 => "VC++ 运行库与 DirectX 9.0c",
            Self::DotNetXna => ".NET 桌面运行时（x86/x64）",
            Self::LavFilters => "LAV Filters 音视频解码器",
            Self::LocaleEmulator => "Locale Emulator 日区转区组件",
            Self::NotoCjkJpFonts => "Noto Sans CJK JP（思源黑体日文）",
            Self::OpenAlSoft => "OpenAL Soft 3D 音频库",
            Self::SevenZipCli => "7-Zip 官方命令行解压工具",
            Self::AdoptiumOpenJdk => "Adoptium Temurin OpenJDK 运行环境",
            Self::RpgMakerXpRtp => "RPG Maker XP 标准素材库 (RTP)",
            Self::RpgMakerVxRtp => "RPG Maker VX 标准素材库 (RTP)",
            Self::RpgMakerVxAceRtp => "RPG Maker VX Ace 标准素材库 (RTP)",
        }
    }

    /// 组件功能与适用场景说明。
    pub fn description(&self) -> &'static str {
        match self {
            Self::VcRedistDx9 => {
                "提供纯净提取的 MSVC 运行库与 D3DX9 核心 DLL，解决绝大多数老游戏缺库报错"
            }
            Self::DotNetXna => {
                "提供微软 WinForms 和 WPF 桌面运行时，支持依赖 .NET 8 的游戏和 C# 启动器"
            }
            Self::LavFilters => {
                "沙盒内静默注册 DirectShow 解码滤镜，修复老 Galgame OP/ED 播片黑屏无声"
            }
            Self::LocaleEmulator => {
                "免重启系统实现 Shift-JIS 日语区域环境注入启动，消除日文乱码与路径报错"
            }
            Self::NotoCjkJpFonts => {
                "通过 AddFontResourceW 毫秒级动态加载开源日文字体，无需写入系统字体目录"
            }
            Self::OpenAlSoft => "提供 OpenAL32.dll，修复同人弹幕与跨平台独立游戏音频缺失",
            Self::SevenZipCli => {
                "供断网沙盒内部安全拆解 .zip / .7z / 分卷加密压缩包，实现宿主机零执行导入"
            }
            Self::AdoptiumOpenJdk => "按需供未自带 JRE 的 Java 独立游戏在沙盒内运行",
            Self::RpgMakerXpRtp => {
                "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMXP 精简裸包缺失素材"
            }
            Self::RpgMakerVxRtp => {
                "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMVX 精简裸包缺失素材"
            }
            Self::RpgMakerVxAceRtp => {
                "由日本官网直链下载并经断网沙盒隔离拆解，补齐 RMVXAce 精简裸包缺失素材"
            }
        }
    }

    /// 对应 `<Vault>\RuntimePack\` 下的相对子目录路径。
    pub fn subdir_name(&self) -> &'static str {
        match self {
            Self::VcRedistDx9 => "dx9_vcredist",
            Self::DotNetXna => "dotnet_xna",
            Self::LavFilters => "lav_filters",
            Self::LocaleEmulator => "locale_emulator",
            Self::NotoCjkJpFonts => "fonts",
            Self::OpenAlSoft => "openal_soft",
            Self::SevenZipCli => "7zip",
            Self::AdoptiumOpenJdk => "openjdk",
            Self::RpgMakerXpRtp => r"rpgmaker_rtp\xp",
            Self::RpgMakerVxRtp => r"rpgmaker_rtp\vx",
            Self::RpgMakerVxAceRtp => r"rpgmaker_rtp\vxace",
        }
    }

    /// 是否为历代老版 RPG Maker RTP 素材库组件。
    pub fn is_rpg_maker_rtp(&self) -> bool {
        matches!(
            self,
            Self::RpgMakerXpRtp | Self::RpgMakerVxRtp | Self::RpgMakerVxAceRtp
        )
    }

    /// 是否仅支持手动导入。当前全部组件均有官方直链，保留此方法以兼容 IPC 契约。
    pub fn requires_manual_import(&self) -> bool {
        false
    }
}

/// 玩家记录的游玩状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PlayStatus {
    #[default]
    Unplayed,
    Playing,
    Completed,
    OnHold,
}

/// 离线识别的游戏引擎类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GameEngineKind {
    Kirikiri,
    BgiEthornell,
    Artemis,
    YuRis,
    RenPy,
    TyranoScript,
    Unity,
    Godot,
    RpgMakerMvMz,
    RpgMakerLegacy,
    WolfRpg,
    GameMaker,
    Electron,
}

/// 单个入库游戏的完整档案模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GameProfile {
    pub game_id: String,
    /// 供 3D 典藏盒书脊竖排展示的馆藏编号（如 `"GV-001"`）。
    pub serial_code: String,
    pub title: String,
    pub storage_mode: GameStorageMode,
    /// 相对于游戏本体根目录的主启动程序路径（如 `"Game.exe"` 或 `"bin/Start.exe"`）。
    pub exe_relative_path: String,
    pub cover_image_path: Option<String>,
    pub icon_png_base64: Option<String>,
    pub theme_color_hex: Option<String>,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    pub policy: SandboxPolicy,
    pub detected_rtp: Option<RtpKind>,
    pub total_play_seconds: u64,
    pub last_played_at: Option<String>,
    pub created_at: String,
    pub security_status: SecurityStatus,
    #[serde(default)]
    pub play_status: PlayStatus,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub detected_engine: Option<GameEngineKind>,
}

impl GameProfile {
    /// 校验当前游戏档案关键字段与安全路径约束。
    pub fn validate(&self) -> CoreResult<()> {
        validate_game_id(&self.game_id)?;
        if self.title.trim().is_empty() {
            return Err(CoreError::InvalidArgument {
                field: "title",
                reason: "游戏标题不能为空".to_string(),
            });
        }
        validate_safe_relative_path(&self.exe_relative_path)?;
        self.policy.validate()?;
        if let Some(notes) = &self.notes {
            validate_game_notes(notes)?;
        }
        if let GameStorageMode::ExternalReference { root_dir } = &self.storage_mode {
            validate_no_nul_or_ads_in_path(root_dir)?;
            if !is_windows_or_platform_absolute(root_dir) {
                return Err(CoreError::InvalidArgument {
                    field: "storage_mode.root_dir",
                    reason: format!("外部引用游戏目录必须为绝对路径：{:?}", root_dir),
                });
            }
        }
        Ok(())
    }

    /// 安全解析当前游戏在宿主机上的真实本体根目录。
    pub fn resolve_host_game_dir(&self, vault: &VaultLayout) -> CoreResult<PathBuf> {
        validate_game_id(&self.game_id)?;
        match &self.storage_mode {
            GameStorageMode::ManagedInVault => vault.game_dir(&self.game_id),
            GameStorageMode::ExternalReference { root_dir } => {
                validate_no_nul_or_ads_in_path(root_dir)?;
                if !is_windows_or_platform_absolute(root_dir) {
                    return Err(CoreError::InvalidArgument {
                        field: "storage_mode.root_dir",
                        reason: format!("外部引用游戏目录必须为绝对路径：{:?}", root_dir),
                    });
                }
                resolve_hybrid_path(root_dir)
            }
        }
    }

    /// 安全解析当前游戏主启动 `.exe` 在宿主机上的完整路径（严格限制在游戏本体目录边界内；
    /// 仅供宿主机校验文件存在或提取图标资源，严禁在宿主机直接执行）。
    pub fn resolve_host_exe_path(&self, vault: &VaultLayout) -> CoreResult<PathBuf> {
        let game_root = self.resolve_host_game_dir(vault)?;
        let safe_rel = validate_safe_relative_path(&self.exe_relative_path)?;
        ensure_child_path(&game_root, &game_root.join(safe_rel))
    }

    /// 根据未解决告警数量与当前联网开关，按安全优先级（红 > 黄 > 绿）计算状态语义。
    pub fn compute_security_status(&self, unresolved_suspicious_count: usize) -> SecurityStatus {
        if unresolved_suspicious_count > 0 {
            SecurityStatus::SuspiciousAlert {
                count: unresolved_suspicious_count,
            }
        } else if self.policy.network_mode == NetworkMode::Enabled {
            SecurityStatus::NetworkingEnabled
        } else {
            SecurityStatus::Clean
        }
    }
}

/// 存档快照创建方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SnapshotKind {
    /// 退出游戏时自动生成（单游戏滚动保留最近 10 份）。
    Auto,
    /// 用户手动创建并可附带备注（永久保留，不参与自动淘汰）。
    Manual,
}

/// 单份存档 + 注册表 ZIP 快照元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotMeta {
    pub snapshot_id: String,
    pub game_id: String,
    pub kind: SnapshotKind,
    pub note: Option<String>,
    pub file_name: String,
    pub size_bytes: u64,
    pub created_at: String,
}

/// 安全哨兵在 `Saves/` 目录内检出的单个可疑文件条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuspiciousFileEntry {
    /// 相对于 `Profiles/<GameID>/Saves/` 的路径。
    pub relative_path: String,
    /// 检出的小写危险扩展名（如 `"exe"`、`"ps1"`）。
    pub extension: String,
    pub size_bytes: u64,
    pub detected_at: String,
}

/// 单次安全哨兵扫描产生的告警记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAlert {
    pub alert_id: String,
    pub game_id: String,
    pub created_at: String,
    pub resolved: bool,
    pub entries: Vec<SuspiciousFileEntry>,
}

/// 检测存档文件路径是否命中高危扩展名（大小写不敏感，并防御尾部空格/句点截断与 ADS 伪装）。
///
/// 覆盖扩展名：`.exe`, `.dll`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.scr`, `.lnk`, `.msi`, `.com`,
/// `.hta`, `.wsf`, `.js`, `.jse`, `.wsh`, `.msp`, `.pif`, `.reg`, `.cpl`, `.msc`,
/// `.url`, `.scf`, `.vbe`, `.chm`, `.iso`, `.img`, `.vhd`, `.vhdx`, `.jar`, `.inf`, `.sct`,
/// `.library-ms`, `.searchconnector-ms`, `.settingcontent-ms`。
///
/// 注意：本函数面向 `Saves/` 或普通文件判定，会把 `.reg` 视为高危；若需扫描整个 `Profile/` 或快照 ZIP
/// 并精确放行合法注册表存档 `Registry/game_hkcu.reg`，请使用 [`is_allowed_profile_registry_file`] 或
/// [`is_suspicious_profile_file`]。
pub fn is_suspicious_save_file(path: &Path) -> bool {
    extract_suspicious_extension(path).is_some()
}

/// 精确判定相对于 `Profiles/<GameID>/`（或快照 ZIP 根目录）的路径是否为唯一合法的注册表存档文件
/// `Registry/game_hkcu.reg`。
///
/// 规则：
/// - 必须通过 [`validate_safe_relative_path`]（拒绝绝对路径、`..`、`.`、NTFS ADS、尾部空格/句点、保留名）；
/// - 严格要求恰好两级路径组件，依次为 `Registry` 与 `game_hkcu.reg`（ASCII 大小写不敏感，兼容 `/` 与 `\`）；
/// - 绝不放行其他 `.reg` 文件（如 `Registry/evil.reg`、`Saves/Registry/game_hkcu.reg` 或 `game_hkcu.reg`）。
pub fn is_allowed_profile_registry_file(relative_path: &Path) -> bool {
    let raw = relative_path.to_string_lossy();
    let Ok(safe_rel) = validate_safe_relative_path(&raw) else {
        return false;
    };
    let mut comps = safe_rel.components();
    let (Some(Component::Normal(dir)), Some(Component::Normal(file)), None) =
        (comps.next(), comps.next(), comps.next())
    else {
        return false;
    };
    dir.to_string_lossy().eq_ignore_ascii_case("registry")
        && file.to_string_lossy().eq_ignore_ascii_case("game_hkcu.reg")
}

/// 面向 `Profiles/<GameID>/` 根相对路径（如快照 ZIP 条目）的可疑文件判定：
/// 仅精确放行合法的 `Registry/game_hkcu.reg`，其余命中高危扩展名的文件一律返回 `true`。
pub fn is_suspicious_profile_file(relative_path: &Path) -> bool {
    if is_allowed_profile_registry_file(relative_path) {
        return false;
    }
    is_suspicious_save_file(relative_path)
}

/// 若路径命中高危扩展名，返回规范化的小写扩展名字符串（供构造 [`SuspiciousFileEntry`] 复用）。
pub fn extract_suspicious_extension(path: &Path) -> Option<String> {
    let raw_str = path.to_string_lossy();
    let last_seg = raw_str.rsplit(['/', '\\']).next().unwrap_or(&raw_str);
    // 若携带 NTFS ADS（如 "dropper.exe:$DATA"），提取主文件名部分检测扩展名
    let primary_name = last_seg.split(':').next().unwrap_or(last_seg);
    // 剥离 Windows NTFS 会自动忽略的末尾空格与句点（防御 "evil.exe." 或 "evil.bat "）
    let trimmed = primary_name.trim_end_matches([' ', '.']);
    let (_, ext) = trimmed.rsplit_once('.')?;
    let lower_ext = ext.to_ascii_lowercase();
    if SUSPICIOUS_SAVE_EXTENSIONS.contains(&lower_ext.as_str()) {
        Some(lower_ext)
    } else {
        None
    }
}
