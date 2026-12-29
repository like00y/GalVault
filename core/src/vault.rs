//! 宿主机 `Vault` 保险库标准目录布局与单游戏隔离仓初始化工具。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::path_guard::{
    ensure_child_path, ensure_no_reparse_points_under_root, ensure_not_reparse_point,
    expand_short_path_preserving_reparse_points, is_windows_or_platform_absolute,
    lexical_normalize, validate_game_id, validate_no_nul_or_ads_in_path,
};
use crate::protocol::{
    AGENT_STATUS_FILENAME, FLUSH_ACK_FILENAME, FLUSH_SIGNAL_FILENAME, GUEST_AGENT_EXE_NAME,
    LAUNCH_SPEC_FILENAME,
};

/// 首次启动默认推荐的宿主机保险库路径（置于 D 盘，严禁与源码工作区混放）。
pub const DEFAULT_VAULT_PATH: &str = r"D:\GalVaultData";

/// 单游戏存档仓（`Profiles/<GameID>/Saves/`）下的 5 个标准映射子目录名称。
pub const SAVE_SUBDIR_NAMES: [&str; 5] = [
    "AppData_Roaming",
    "AppData_Local",
    "AppData_LocalLow",
    "Documents",
    "SavedGames",
];

/// 宿主机 `Vault` 仓库物理路径计算与目录初始化器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultLayout {
    vault_root: PathBuf,
}

impl VaultLayout {
    /// 基于指定的宿主机保险库根目录创建布局实例（必须为合法的绝对路径）。
    pub fn new(vault_root: impl Into<PathBuf>) -> CoreResult<Self> {
        let raw_root = vault_root.into();
        validate_no_nul_or_ads_in_path(&raw_root)?;
        if !is_windows_or_platform_absolute(&raw_root) {
            return Err(CoreError::InvalidArgument {
                field: "vault_root",
                reason: format!("保险库根目录必须为绝对路径：{:?}", raw_root),
            });
        }
        let normalized = lexical_normalize(&raw_root)?;
        let expanded = expand_short_path_preserving_reparse_points(&normalized);
        let vault_root = lexical_normalize(&expanded)?;
        Ok(Self { vault_root })
    }

    /// 使用默认推荐路径 `D:\GalVaultData` 创建布局实例。
    pub fn default_recommended() -> Self {
        Self {
            vault_root: PathBuf::from(DEFAULT_VAULT_PATH),
        }
    }

    /// 返回保险库根目录路径。
    pub fn root(&self) -> &Path {
        &self.vault_root
    }

    /// SQLite 主数据库路径：`<Vault>\galvault.db`。
    pub fn db_path(&self) -> PathBuf {
        self.vault_root.join("galvault.db")
    }

    /// 纯绿色共享只读运行库目录：`<Vault>\RuntimePack`。
    pub fn runtime_pack_dir(&self) -> PathBuf {
        self.vault_root.join("RuntimePack")
    }

    /// 宿主机运行库目录内的沙盒守护程序路径：`<Vault>\RuntimePack\galvault-guest-agent.exe`。
    pub fn guest_agent_exe_path(&self) -> PathBuf {
        self.runtime_pack_dir().join(GUEST_AGENT_EXE_NAME)
    }

    /// 托管游戏本体总目录：`<Vault>\Games`。
    pub fn games_dir(&self) -> PathBuf {
        self.vault_root.join("Games")
    }

    /// 宿主机独占的封面目录，绝不挂载进沙盒。
    pub fn covers_dir(&self) -> PathBuf {
        self.vault_root.join("Covers")
    }

    /// 指定游戏的托管本体目录：`<Vault>\Games\<GameID>`（先逐级拒绝重解析点，再校验边界）。
    pub fn game_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        validate_game_id(game_id)?;
        let games = self.games_dir();
        let raw_target = games.join(game_id);
        ensure_no_reparse_points_under_root(&self.vault_root, &raw_target)?;
        ensure_child_path(&games, &raw_target)
    }

    /// 单游戏独立配置与存档总目录：`<Vault>\Profiles`。
    pub fn profiles_dir(&self) -> PathBuf {
        self.vault_root.join("Profiles")
    }

    /// 指定游戏的独占档案仓目录：`<Vault>\Profiles\<GameID>`（先逐级拒绝重解析点，再校验边界）。
    pub fn profile_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        validate_game_id(game_id)?;
        let profiles = self.profiles_dir();
        let raw_target = profiles.join(game_id);
        ensure_no_reparse_points_under_root(&self.vault_root, &raw_target)?;
        ensure_child_path(&profiles, &raw_target)
    }

    /// 宿主机独占的快照仓总目录：`<Vault>\Snapshots`（物理隔离于沙盒可写 `Profiles`，绝不挂载进沙盒）。
    pub fn snapshots_root(&self) -> PathBuf {
        self.vault_root.join("Snapshots")
    }

    /// 指定游戏的宿主机独占 ZIP 存档快照目录：`<Vault>\Snapshots\<GameID>`（绝不挂载进沙盒）。
    pub fn game_snapshots_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        validate_game_id(game_id)?;
        let snapshots = self.snapshots_root();
        let raw_target = snapshots.join(game_id);
        ensure_no_reparse_points_under_root(&self.vault_root, &raw_target)?;
        ensure_child_path(&snapshots, &raw_target)
    }

    /// 宿主机独占截图仓总目录：`<Vault>\Screenshots`。
    pub fn screenshots_root(&self) -> PathBuf {
        self.vault_root.join("Screenshots")
    }

    /// 指定游戏的宿主机独占截图目录：`<Vault>\Screenshots\<GameID>`。
    pub fn game_screenshots_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        validate_game_id(game_id)?;
        let screenshots = self.screenshots_root();
        let raw_target = screenshots.join(game_id);
        ensure_no_reparse_points_under_root(&self.vault_root, &raw_target)?;
        ensure_child_path(&screenshots, &raw_target)
    }

    /// 沙盒可写的游戏截图中转目录：`<Vault>\Profiles\<GameID>\Screenshots`。
    pub fn profile_screenshots_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        let profile = self.profile_dir(game_id)?;
        let raw_target = profile.join("Screenshots");
        ensure_no_reparse_points_under_root(&profile, &raw_target)?;
        ensure_child_path(&profile, &raw_target)
    }

    /// 指定游戏的 ZIP 存档快照目录（兼容别名，等价于 [`Self::game_snapshots_dir`]，位于 `<Vault>\Snapshots\<GameID>`）。
    pub fn snapshots_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        self.game_snapshots_dir(game_id)
    }

    /// v1.0.0 旧版历史快照目录路径：`<Vault>\Profiles\<GameID>\Snapshots`（仅用于检测并逐项迁移至
    /// `<Vault>\Snapshots\<GameID>`，新快照严禁再写入此目录）。
    pub fn legacy_game_snapshots_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join("Snapshots"))
    }

    /// 宿主机生成的只读启动指令清单总目录：`<Vault>\Specs`。
    pub fn specs_root(&self) -> PathBuf {
        self.vault_root.join("Specs")
    }

    /// 指定游戏的只读启动规格目录：`<Vault>\Specs\<GameID>`（启动时以 `read_only = true` 挂载至 `C:\GalVault\Spec`）。
    pub fn game_spec_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        validate_game_id(game_id)?;
        let specs = self.specs_root();
        let raw_target = specs.join(game_id);
        ensure_no_reparse_points_under_root(&self.vault_root, &raw_target)?;
        ensure_child_path(&specs, &raw_target)
    }

    /// 指定游戏的存档根目录：`<Vault>\Profiles\<GameID>\Saves`。
    pub fn saves_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join("Saves"))
    }

    /// 指定游戏的 5 个标准存档子目录完整路径（顺序对应 `SAVE_SUBDIR_NAMES`）。
    pub fn save_subdirs(&self, game_id: &str) -> CoreResult<[PathBuf; 5]> {
        let saves = self.saves_dir(game_id)?;
        Ok(SAVE_SUBDIR_NAMES.map(|sub| saves.join(sub)))
    }

    /// 指定游戏的注册表持久化目录：`<Vault>\Profiles\<GameID>\Registry`。
    pub fn registry_dir(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join("Registry"))
    }

    /// 指定游戏的 `HKCU\Software` 增量注册表文件：`<Vault>\Profiles\<GameID>\Registry\game_hkcu.reg`。
    pub fn registry_file_path(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.registry_dir(game_id)?.join("game_hkcu.reg"))
    }

    /// 本次会话只读启动指令清单路径：`<Vault>\Specs\<GameID>\launch_spec.json`。
    pub fn launch_spec_path(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.game_spec_dir(game_id)?.join(LAUNCH_SPEC_FILENAME))
    }

    /// v1.0.0 旧版启动指令清单路径：`<Vault>\Profiles\<GameID>\launch_spec.json`（仅用于启动前清理历史残留）。
    pub fn legacy_launch_spec_path(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join(LAUNCH_SPEC_FILENAME))
    }

    /// 沙盒内主代理独占写入的状态回执路径：`<Vault>\Profiles\<GameID>\agent_status.json`。
    pub fn agent_status_path(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join(AGENT_STATUS_FILENAME))
    }

    /// 宿主机紧急触发注册表刷盘信号文件路径：`<Vault>\Profiles\<GameID>\flush_now.signal`。
    pub fn flush_signal_path(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join(FLUSH_SIGNAL_FILENAME))
    }

    /// 双路刷盘独立确认回执文件路径：`<Vault>\Profiles\<GameID>\flush_ack.json`。
    pub fn flush_ack_path(&self, game_id: &str) -> CoreResult<PathBuf> {
        Ok(self.profile_dir(game_id)?.join(FLUSH_ACK_FILENAME))
    }

    /// 在 `canonicalize` 之前，逐级校验保险库固定根及指定游戏全部托管目录链路均不包含重解析点。
    pub fn ensure_game_paths_no_reparse_points(&self, game_id: &str) -> CoreResult<()> {
        validate_game_id(game_id)?;
        ensure_not_reparse_point(&self.vault_root)?;
        for target in [
            self.runtime_pack_dir(),
            self.games_dir().join(game_id),
            self.profiles_dir().join(game_id).join("Saves"),
            self.profiles_dir().join(game_id).join("Registry"),
            self.profiles_dir().join(game_id).join("Snapshots"),
            self.profiles_dir().join(game_id).join("Screenshots"),
            self.snapshots_root().join(game_id),
            self.screenshots_root().join(game_id),
            self.specs_root().join(game_id),
        ] {
            ensure_no_reparse_points_under_root(&self.vault_root, &target)?;
        }
        Ok(())
    }

    /// 创建保险库顶层骨架，拒绝已有顶层目录中的重解析点。
    pub fn ensure_vault_dirs(&self) -> CoreResult<()> {
        ensure_not_reparse_point(&self.vault_root)?;
        for dir in [
            self.vault_root.clone(),
            self.runtime_pack_dir(),
            self.games_dir(),
            self.covers_dir(),
            self.profiles_dir(),
            self.snapshots_root(),
            self.screenshots_root(),
            self.specs_root(),
        ] {
            ensure_no_reparse_points_under_root(&self.vault_root, &dir)?;
            std::fs::create_dir_all(&dir)
                .map_err(|e| CoreError::io(format!("创建保险库目录 {:?}", dir), e))?;
        }
        Ok(())
    }

    /// 初始化单个游戏的独占目录树（含 `Profiles/<GameID>/Saves` 下 5 个标准子目录、`Registry`、
    /// 宿主机独占 `Snapshots/<GameID>` 与只读挂载目录 `Specs/<GameID>`；绝不再在 `Profiles` 内建 `Snapshots`）。
    pub fn init_game_profile_dirs(&self, game_id: &str) -> CoreResult<PathBuf> {
        self.init_game_profile_dirs_with(game_id, |dir| std::fs::create_dir_all(dir))
    }

    /// 按父目录在前的顺序逐项建仓，允许转正流程独占创建并记录每个成功步骤。
    pub fn init_game_profile_dirs_with(
        &self,
        game_id: &str,
        mut create_dir: impl FnMut(&Path) -> std::io::Result<()>,
    ) -> CoreResult<PathBuf> {
        self.ensure_game_paths_no_reparse_points(game_id)?;
        let profile = self.profile_dir(game_id)?;
        let saves = self.saves_dir(game_id)?;
        let save_dirs = self.save_subdirs(game_id)?;
        let registry = self.registry_dir(game_id)?;
        let snapshots = self.game_snapshots_dir(game_id)?;
        let spec_dir = self.game_spec_dir(game_id)?;

        for dir in [&profile, &saves]
            .into_iter()
            .chain(&save_dirs)
            .chain([&registry, &snapshots, &spec_dir])
        {
            create_dir(dir)
                .map_err(|e| CoreError::io(format!("初始化游戏档案子目录 {:?}", dir), e))?;
        }
        Ok(profile)
    }
}

impl Default for VaultLayout {
    fn default() -> Self {
        Self::default_recommended()
    }
}
