use std::collections::HashMap;
use std::io;
use std::process::Command;

use galvault_core::pe::PeArchitecture;

use super::*;
use crate::runtime_pack::RuntimeVerificationState;
use crate::screenshot_archive::{delete_screenshot, list_screenshots};
use crate::vault_storage::{cleanup_staging, storage_stats};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightIssue {
    pub code: &'static str,
    pub title: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_component: Option<RuntimeModuleId>,
}

impl PreflightIssue {
    fn new(code: &'static str, title: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            title,
            detail: detail.into(),
            runtime_component: None,
        }
    }

    fn with_runtime(mut self, component: Option<RuntimeModuleId>) -> Self {
        self.runtime_component = component;
        self
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LaunchPreflightReport {
    pub can_launch: bool,
    pub blocking_issues: Vec<PreflightIssue>,
    pub warnings: Vec<PreflightIssue>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SafeHostDirectoryTarget {
    VaultRoot {},
    GameDir { game_id: String },
    GameSnapshotsDir { game_id: String },
    GameScreenshotsDir { game_id: String },
    RuntimePackDir {},
}

impl GalVaultService {
    pub fn preflight_launch_game(
        &self,
        game_id: &str,
        override_exe_relative_path: Option<String>,
    ) -> Result<LaunchPreflightReport, String> {
        let (vault, _lock) = self.pin_current_vault();
        let db = VaultDb::open_read_only(&vault)?;
        let game = find_game(db.as_ref(), game_id)?;
        let mut blocking_issues = Vec::new();
        let mut warnings = Vec::new();

        if let Err(err) = self.coordinator.check_sandbox_available() {
            blocking_issues.push(PreflightIssue::new("sandboxBusy", "沙盒当前不可用", err));
        }
        if let Err(err) = check_preflight_vault_paths(&vault, game_id) {
            blocking_issues.push(PreflightIssue::new(
                "unsafeVaultPaths",
                "游戏保险库路径不安全",
                err,
            ));
        }
        let all_games = if matches!(game.storage_mode, GameStorageMode::ExternalReference { .. }) {
            db.as_ref()
                .map(VaultDb::list_games)
                .transpose()?
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let game_dir = resolve_launch_game_dir(&vault, &game, &all_games)
            .and_then(|path| checked_directory(&path, "游戏目录不存在"));
        let mut selected = None;
        match game_dir {
            Ok(ref path) => {
                let architecture =
                    resolve_launch_target(path, &game, override_exe_relative_path.as_deref())
                        .and_then(|(relative, target)| {
                            selected = Some(relative);
                            preflight_exe(&target)
                        });
                match architecture {
                    Ok(PeArchitecture::X64) if game.policy.use_locale_emulator => {
                        warnings.push(PreflightIssue::new(
                            "localeEmulatorX64",
                            "64 位入口将直接启动",
                            "Locale Emulator 仅支持 32 位程序，客体代理将自动回退为直接启动。",
                        ));
                    }
                    Ok(_) => {}
                    Err(issue) => blocking_issues.push(issue),
                }
            }
            Err(ref err) => blocking_issues.push(PreflightIssue::new(
                "invalidGameDir",
                "无法访问安全的游戏目录",
                err,
            )),
        }

        let mut runtimes = HashMap::new();
        let runtime_path = vault.runtime_pack_dir();
        if ensure_no_reparse_points_in_path(&runtime_path).is_ok() {
            for module in effective_runtime_modules(&game.policy) {
                runtimes.entry(module).or_insert_with(|| {
                    let status = self.runtime_pack_manager.verify_module(&vault, module);
                    if let Some(issue) = runtime_blocker(module, &status) {
                        blocking_issues.push(issue);
                    } else if let Ok(status) = &status {
                        append_runtime_warnings(status, &mut warnings);
                    }
                    status
                });
            }
            if let Ok(path) = game_dir {
                match detect_required_rtp(&path, selected.as_deref()) {
                    Ok(Some(rtp)) => {
                        let component = rtp.runtime_module_id();
                        let installed = component.is_some_and(|id| {
                            runtimes
                                .entry(id)
                                .or_insert_with(|| {
                                    self.runtime_pack_manager.verify_module(&vault, id)
                                })
                                .as_ref()
                                .is_ok_and(|status| status.installed)
                        });
                        if !installed
                            || component.is_some_and(|id| {
                                !game.policy.enabled_runtime_modules.contains(&id)
                            })
                        {
                            let name = rtp.display_name();
                            let detail = match component {
                                None => format!(
                                    "检测到游戏可能需要 {name}。请检查游戏自带素材和发行方说明。"
                                ),
                                Some(_) if installed => {
                                    format!("{name} 已安装，但当前游戏未勾选此组件。")
                                }
                                Some(_) => format!(
                                    "当前运行库中缺少可用的 {name}，可前往运行库配件箱查看。"
                                ),
                            };
                            warnings.push(
                                PreflightIssue::new(
                                    "rtpUnavailable",
                                    "游戏可能缺少 RTP 素材",
                                    detail,
                                )
                                .with_runtime(component),
                            );
                        }
                    }
                    Ok(None) => {}
                    Err(err) => warnings.push(PreflightIssue::new(
                        "engineDetectionUnavailable",
                        "无法完成引擎识别",
                        err.to_string(),
                    )),
                }
            }
        }

        // 按已保存的策略预检，参数名匹配规则与前端推荐过滤一致。
        if game.policy.network_mode == galvault_core::NetworkMode::Enabled
            && game.policy.launch_args.iter().any(|arg| {
                let name = arg.trim().split('=').next().unwrap_or_default();
                name.eq_ignore_ascii_case("--no-sandbox")
                    || name.eq_ignore_ascii_case("--disable-gpu-sandbox")
            })
        {
            warnings.push(PreflightIssue::new(
                "networkSandboxRisk",
                "已允许联网，启动参数会削弱内部沙盒隔离",
                "已有 --no-sandbox 或 --disable-gpu-sandbox 参数仍生效，可能关闭浏览器引擎或 GPU 进程的内部沙盒。建议取消启动，移除相关参数或改为断网隔离。",
            ));
        }
        if game.policy.game_dir_read_only && !game.policy.local_save_subdirs.is_empty() {
            warnings.push(PreflightIssue::new(
                "readOnlyLocalSaves",
                "本体只读限制本地存档",
                "声明的本体存档子目录在沙盒内无法写入，也不会自动参与快照的备份和还原。",
            ));
        }
        Ok(LaunchPreflightReport {
            can_launch: blocking_issues.is_empty(),
            blocking_issues,
            warnings,
        })
    }

    pub fn list_game_screenshots(&self, game_id: &str) -> Result<Vec<GameScreenshot>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let operation = match self.reserve_game_operation(game_id) {
            Ok(operation) => Some(operation),
            Err(_) if self.game_sandbox_busy(Some(game_id)) => None,
            Err(err) => return Err(err),
        };
        let (vault, _lock) = self.pin_current_vault();
        // 运行中的相册查询只读宿主机独占仓。
        let read_db = VaultDb::open_read_only(&vault)?;
        find_game(read_db.as_ref(), game_id)?;
        drop(read_db);
        if operation.is_some() {
            let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut db = VaultDb::open_if_exists(&vault)?.ok_or_else(|| missing_game(game_id))?;
            let archive_result = archive_screenshots(&vault, game_id);
            self.scan_and_update_security(&vault, &mut db, game_id)?;
            archive_result?;
        }
        list_screenshots(&vault, game_id)
    }

    pub fn delete_game_screenshot(&self, game_id: &str, file_name: &str) -> Result<(), String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let _operation = self.coordinator.reserve_operation()?;
        let (vault, _lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let db = VaultDb::open_read_only(&vault)?;
        find_game(db.as_ref(), game_id)?;
        delete_screenshot(&vault, game_id, file_name)
    }

    pub fn get_vault_storage_stats(&self) -> Result<VaultStorageStats, String> {
        let (vault, _lock) = self.pin_current_vault();
        storage_stats(
            &vault,
            &self.isolated_import_manager.active_staging_ids(),
            &registered_game_ids(&vault)?,
        )
    }

    pub fn cleanup_orphan_staging(&self) -> Result<OrphanStagingCleanup, String> {
        let _cleanup = self.coordinator.reserve_staging_cleanup()?;
        let (vault, _lock) = self.pin_current_vault();
        cleanup_staging(
            &vault,
            &self.isolated_import_manager.active_staging_ids(),
            &registered_game_ids(&vault)?,
        )
    }

    pub fn open_safe_host_directory(&self, target: SafeHostDirectoryTarget) -> Result<(), String> {
        let _operation = self.coordinator.reserve_operation()?;
        let (vault, _lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = resolve_safe_host_directory(&vault, target)?;
        let windows = std::env::var_os("WINDIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .ok_or("无法定位 Windows 系统目录")?;
        Command::new(windows.join("explorer.exe"))
            .arg(&path)
            .spawn()
            .map_err(|err| format!("打开宿主机目录 {path:?} 失败：{err}"))?;
        Ok(())
    }
}

fn check_preflight_vault_paths(vault: &VaultLayout, game_id: &str) -> Result<(), String> {
    ensure_no_reparse_points_in_path(vault.root()).map_err(|e| e.to_string())?;
    vault
        .ensure_game_paths_no_reparse_points(game_id)
        .map_err(|e| e.to_string())?;
    // 旧库允许目录尚未初始化，但已存在的存档仓和标准槽位必须是真实目录。
    let profile = vault.profile_dir(game_id).map_err(|e| e.to_string())?;
    let slots = vault.save_subdirs(game_id).map_err(|e| e.to_string())?;
    for path in [
        profile.clone(),
        profile.join("Saves"),
        profile.join("Registry"),
        profile.join("Screenshots"),
    ]
    .into_iter()
    .chain(slots)
    {
        ensure_no_reparse_points_in_path(&path).map_err(|e| e.to_string())?;
        match fs::symlink_metadata(&path) {
            Ok(meta) if !meta.is_dir() => return Err(format!("存档仓路径 {path:?} 必须是目录")),
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                return Err(format!("检查存档仓路径 {path:?} 失败：{err}"));
            }
            _ => {}
        }
    }
    Ok(())
}

/// 预检和启动共用选路、目录边界和文件检查。旧档案的主入口兼容其他扩展名。
pub(super) fn resolve_launch_target(
    game_dir: &Path,
    game: &GameProfile,
    override_path: Option<&str>,
) -> Result<(PathBuf, PathBuf), PreflightIssue> {
    let path_error = |detail| PreflightIssue::new("invalidExePath", "启动入口路径不合法", detail);
    let (relative, label) = if let Some(path) = override_path {
        validate_override_exe_relative_path(path)
            .map_err(|e| path_error(format!("临时启动程序相对路径不合法：{e}")))?;
        (path, "临时启动程序")
    } else {
        (game.exe_relative_path.as_str(), "游戏主程序")
    };
    let relative = validate_safe_relative_path(relative).map_err(|e| path_error(e.to_string()))?;
    let raw = game_dir.join(&relative);
    ensure_no_reparse_points_under_root(game_dir, &raw).map_err(|e| path_error(e.to_string()))?;
    let target = ensure_child_path(game_dir, &raw).map_err(|e| path_error(e.to_string()))?;
    let meta = fs::symlink_metadata(&target).map_err(|err| {
        let code = if err.kind() == io::ErrorKind::NotFound {
            "missingExe"
        } else {
            "unreadableExe"
        };
        PreflightIssue::new(
            code,
            "无法访问启动程序",
            format!("无法访问{label}文件 {target:?}：{err}"),
        )
    })?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(path_error(format!(
            "未找到有效的{label}文件 {target:?}，必须是非重解析点的普通文件"
        )));
    }
    Ok((relative, target))
}

fn preflight_exe(target: &Path) -> Result<PeArchitecture, PreflightIssue> {
    PeArchitecture::from_file(target).map_err(|err| {
        PreflightIssue::new(
            "invalidPe",
            "无法识别启动程序的 PE 架构",
            format!("{target:?} 不是可识别的 32 位或 64 位 Windows PE：{err}"),
        )
    })
}

/// 旧档案可能只有独立的转区开关，无需改写它的持久化模块列表。
pub(super) fn effective_runtime_modules(policy: &SandboxPolicy) -> Vec<RuntimeModuleId> {
    let mut modules = Vec::new();
    for &module in &policy.enabled_runtime_modules {
        if !modules.contains(&module) {
            modules.push(module);
        }
    }
    if policy.use_locale_emulator && !modules.contains(&RuntimeModuleId::LocaleEmulator) {
        modules.push(RuntimeModuleId::LocaleEmulator);
    }
    modules
}

/// 预检和实际启动共用阻断条件，避免绕过预检后挂载异常组件。
pub(super) fn runtime_blocker(
    module: RuntimeModuleId,
    status: &Result<RuntimeModuleStatus, String>,
) -> Option<PreflightIssue> {
    let name = module.display_name();
    let remedy = "请先在运行库配件箱修复，或在启动设置中取消勾选该组件。";
    let issue = match status {
        Err(err) => PreflightIssue::new(
            "runtimeCheckFailed",
            "无法核验运行库",
            format!("运行库组件「{name}」核验失败：{err}。{remedy}"),
        ),
        Ok(status) if status.verification_state == RuntimeVerificationState::Corrupted => {
            PreflightIssue::new(
                "runtimeCorrupted",
                "所选运行库校验异常",
                format!("运行库组件「{name}」校验异常。{remedy}"),
            )
        }
        Ok(_) => return None,
    };
    Some(issue.with_runtime(Some(module)))
}

pub(super) fn append_runtime_warnings(
    status: &RuntimeModuleStatus,
    warnings: &mut Vec<PreflightIssue>,
) {
    let module = status.module_id;
    let name = module.display_name();
    let mut warn = |issue: PreflightIssue| warnings.push(issue.with_runtime(Some(module)));
    match status.verification_state {
        RuntimeVerificationState::NotInstalled => warn(PreflightIssue::new(
            "runtimeNotInstalled",
            "所选运行库未安装",
            format!("请在运行库配件箱中准备 {name}。"),
        )),
        RuntimeVerificationState::UnverifiedLocal => {
            let reason = if status.installed_source_sha256.is_none() {
                "缺少官方校验回执"
            } else {
                "现有回执不足以用官方哈希或签名确认来源"
            };
            warn(PreflightIssue::new(
                "runtimeUnverifiedLocal",
                "所选运行库为本地来源",
                format!("「{name}」为本地来源，{reason}。请确认来源可信后再继续启动。"),
            ));
        }
        _ => {}
    }
    if status.needs_dual_arch_upgrade {
        warn(PreflightIssue::new(
            "runtimeLavSingleArch",
            "LAV Filters 需要升级",
            "当前是旧单架构版本，可在运行库配件箱升级为双架构版本。",
        ));
    }
}

fn detect_required_rtp(game_dir: &Path, exe: Option<&Path>) -> Result<Option<RtpKind>, CoreError> {
    let detection = detect_game_engine_for_exe(game_dir, exe.and_then(Path::to_str))?;
    let selected = exe.and_then(Path::parent).map(|p| game_dir.join(p));
    let signal_dir = detection.as_ref().and_then(|engine| {
        let signal = engine.matched_signals.first()?;
        validate_safe_relative_path(signal)
            .ok()?
            .parent()
            .map(|p| game_dir.join(p))
    });
    let mut has_config = false;
    for dir in selected
        .iter()
        .chain([&game_dir.to_path_buf()])
        .chain(signal_dir.iter())
    {
        if ensure_no_reparse_points_in_path(dir).is_err() {
            continue;
        }
        for (name, inspect) in [
            (
                "Game.ini",
                detect_rtp_from_game_ini_enhanced as fn(&Path) -> Option<RtpKind>,
            ),
            ("RPG_RT.ini", detect_rtp_from_rpg_rt_ini_enhanced),
        ] {
            let path = dir.join(name);
            if fs::symlink_metadata(&path)
                .is_ok_and(|meta| !is_reparse_point_meta(&meta) && meta.is_file())
            {
                has_config = true;
                if let Some(rtp) = inspect(&path) {
                    return Ok(Some(rtp));
                }
            }
        }
    }
    // 独立完整包可通过 INI 声明无需 RTP；没有 INI 时才用静态引擎标记推测。
    Ok(detection
        .filter(|_| !has_config)
        .and_then(|engine| engine.recommended_rtp))
}

fn missing_game(game_id: &str) -> String {
    format!("未找到指定的游戏档案：{game_id}")
}

fn find_game(db: Option<&VaultDb>, game_id: &str) -> Result<GameProfile, String> {
    validate_game_id(game_id).map_err(|e| e.to_string())?;
    db.ok_or_else(|| missing_game(game_id))?
        .get_game(game_id)?
        .ok_or_else(|| missing_game(game_id))
}

fn registered_game_ids(vault: &VaultLayout) -> Result<Vec<String>, String> {
    let Some(db) = VaultDb::open_read_only(vault)? else {
        return Ok(Vec::new());
    };
    Ok(db
        .list_games()?
        .into_iter()
        .map(|game| game.game_id)
        .collect())
}

fn checked_directory(path: &Path, missing: &str) -> Result<PathBuf, String> {
    ensure_no_reparse_points_in_path(path).map_err(|e| e.to_string())?;
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            missing.to_string()
        } else {
            format!("检查宿主机目录 {path:?} 失败：{e}")
        }
    })?;
    if !meta.is_dir() || is_reparse_point_meta(&meta) {
        return Err(format!("宿主机路径 {path:?} 必须是非重解析点的真实目录"));
    }
    normalize_host_path(path).map_err(|e| e.to_string())
}

pub(super) fn resolve_safe_host_directory(
    vault: &VaultLayout,
    target: SafeHostDirectoryTarget,
) -> Result<PathBuf, String> {
    use SafeHostDirectoryTarget::*;
    let root = checked_directory(vault.root(), "保险库目录不存在")?;
    let known_game = |game_id: &str| {
        let db = VaultDb::open_read_only(vault)?;
        find_game(db.as_ref(), game_id)
    };
    let (path, missing) = match target {
        VaultRoot {} => return Ok(root),
        RuntimePackDir {} => (vault.runtime_pack_dir(), "运行库目录不存在"),
        GameDir { game_id } => (
            raw_game_root(vault, &known_game(&game_id)?),
            "游戏目录不存在",
        ),
        GameSnapshotsDir { game_id } => {
            known_game(&game_id)?;
            (
                vault
                    .game_snapshots_dir(&game_id)
                    .map_err(|e| e.to_string())?,
                "当前游戏尚未生成快照目录",
            )
        }
        GameScreenshotsDir { game_id } => {
            known_game(&game_id)?;
            (
                vault
                    .game_screenshots_dir(&game_id)
                    .map_err(|e| e.to_string())?,
                "当前游戏尚未生成截图目录",
            )
        }
    };
    checked_directory(&path, missing)
}
