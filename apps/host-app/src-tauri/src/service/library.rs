//! 设置与切库、游戏库管理、目录迁移与守护程序同步。

use std::fs;
use std::io;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use galvault_core::engine_detect::{detect_game_engine_for_exe, is_updater_path};
use galvault_core::{
    GUEST_AGENT_EXE_NAME, GameProfile, GameStorageMode, MappedFolderSpec, RtpKind,
    RunDiagnosticsSummary, SANDBOX_GAME_DIR, SandboxPolicy, SecurityStatus, VaultLayout,
    ensure_child_path, ensure_no_reparse_points_in_path, ensure_no_reparse_points_under_root,
    ensure_not_reparse_point, is_reparse_point_meta, normalize_host_path, paths_overlap,
    validate_game_id, validate_game_notes, validate_mapped_folder, validate_safe_relative_path,
};
use uuid::Uuid;

use super::dto::{
    FolderScanResult, ImportGameFolderRequest, ImportGameFolderResult, RemoveGameResult,
    UpdateGameProfileRequest,
};
use super::{
    GalVaultService, locate_bundled_guest_agent_from_exe, sync_validated_guest_agent,
    validate_existing_guest_agent,
};
use crate::copied_file::CopiedFile;
use crate::cover_archive::{
    ArchivedCover, VaultAssetKind, archive_cover, cleanup_cover, migrate_legacy_covers,
    read_cover_asset, validate_vault_asset_path,
};
use crate::db::VaultDb;
use crate::gpu::{HostGpuStatus, detect_host_gpu_status};
use crate::isolated_importer::guest_agent::locate_guest_agent_source;
use crate::isolated_importer::sanitize_tags;
use crate::pe_icon::{
    detect_rpg_maker_rtp_in_dir, detect_rtp_from_game_ini_enhanced,
    detect_rtp_from_rpg_rt_ini_enhanced, extract_exe_visuals,
};
use crate::screenshot_archive::read_screenshot_asset;
use crate::sentinel::win32_path;
use crate::settings::{AppSettings, ensure_vault_path_matches_override, vault_path_override};
use crate::snapshot_manager::{DirectoryCleanup, cleanup_committed_dirs, remove_dir_all_force};

impl GalVaultService {
    // =========================================================================
    // 1 ~ 3: 全局设置与在线显卡状态
    // =========================================================================

    /// 读取当前全局客户端设置（懒读取，绝不自动创建 `D:\GalVaultData`）。
    pub fn get_app_settings(&self) -> Result<AppSettings, String> {
        let access = self.vault_access.lock().unwrap_or_else(|e| e.into_inner());
        let mut settings = self.settings_store.load()?;
        settings.vault_path = access.current.root().to_string_lossy().into_owned();
        Ok(settings)
    }

    /// 保存全局客户端设置，并显式初始化目标 `vaultPath` 目录结构与 SQLite 数据库。
    pub fn update_app_settings(&self, settings: AppSettings) -> Result<AppSettings, String> {
        self.update_app_settings_with_override(settings, vault_path_override().as_deref())
    }

    pub(super) fn update_app_settings_with_override(
        &self,
        mut settings: AppSettings,
        pinned: Option<&str>,
    ) -> Result<AppSettings, String> {
        if let Some(pinned) = pinned {
            ensure_vault_path_matches_override(&settings.vault_path, pinned)?;
            settings.vault_path = pinned.to_string();
        }
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _operation = self.coordinator.reserve_operation()?;
        let settings = settings.validate_and_normalize()?;
        let vault = settings.vault_layout()?;
        let mut access = self.vault_access.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = access.clone();
        let (vault_key, vault_is_new) = next.lock(&vault)?;
        let switching = !access.is_current(&vault_key);
        if switching && !self.coordinator.idle_except_settings_update() {
            return Err("当前保险库仍有操作或沙盒会话，请在结束后切换".to_string());
        }
        if switching
            && paths_overlap(access.current.root(), vault.root()).map_err(|e| e.to_string())?
        {
            return Err("新旧保险库目录不能互相包含".to_string());
        }
        let mut db = VaultDb::open_in_vault(&vault)?;
        if vault_is_new {
            crate::vault_storage::cleanup_orphan_passwords(&vault);
            db.interrupt_running_sessions(&self.time_source.now_utc_rfc3339())?;
            migrate_legacy_covers(&vault, &mut db)?;
            crate::runtime_pack::cleanup_pending_uninstalls(&vault);
        }
        self.settings_store.save(&settings)?;
        next.select(vault, vault_key);
        let saved = AppSettings {
            vault_path: next.current.root().to_string_lossy().into_owned(),
            ..settings
        };
        *access = next;
        Ok(saved)
    }

    /// 检测本机当前在线 GPU 列表与双显卡自适应状态。
    pub fn get_host_gpu_status(&self) -> Result<HostGpuStatus, String> {
        detect_host_gpu_status()
    }

    // =========================================================================
    // 4 ~ 8: 游戏库查询、零执行扫描、双模式入库、档案修改与卸载
    // =========================================================================

    /// 列出当前保险库中的全部游戏（若保险库尚未初始化则返回空数组，不乱建目录）。
    pub fn list_games(&self) -> Result<Vec<GameProfile>, String> {
        let (vault, _vault_lock) = self.pin_current_vault();
        let Some(db) = VaultDb::open_if_exists(&vault)? else {
            return Ok(Vec::new());
        };
        db.list_games()
    }

    pub fn get_last_run_diagnostics(
        &self,
        game_id: &str,
    ) -> Result<Option<RunDiagnosticsSummary>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let (vault, _vault_lock) = self.pin_current_vault();
        let Some(db) = VaultDb::open_if_exists(&vault)? else {
            return Ok(None);
        };
        db.get_last_run_diagnostics(game_id)
    }

    /// 纯文件系统零执行扫描候选游戏文件夹（深度 `<= 3`，自动将辅助/卸载程序排至末尾并识别老版 RTP）。
    pub fn scan_folder_candidates(&self, folder_path: &str) -> Result<FolderScanResult, String> {
        self.scan_folder_for_exe(folder_path, None)
    }

    pub(super) fn scan_folder_for_exe(
        &self,
        folder_path: &str,
        selected: Option<&str>,
    ) -> Result<FolderScanResult, String> {
        let clean_root = normalize_clean_host_dir(folder_path)?;
        let suggested_title = clean_root
            .file_name()
            .map(|n| n.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "未命名游戏".to_string());

        let mut raw_exes: Vec<(usize, String)> = Vec::new();
        let mut detected_rtp: Option<RtpKind> = None;

        scan_dir_depth_bounded(
            &clean_root,
            &clean_root,
            1,
            3,
            &mut raw_exes,
            &mut detected_rtp,
        )?;

        let folder_stem_lower = suggested_title.to_ascii_lowercase();
        raw_exes.sort_by(|(depth_a, rel_a), (depth_b, rel_b)| {
            let key_a = exe_candidate_sort_key(*depth_a, rel_a, &folder_stem_lower);
            let key_b = exe_candidate_sort_key(*depth_b, rel_b, &folder_stem_lower);
            key_a.cmp(&key_b)
        });

        let exe_candidates: Vec<_> = raw_exes.into_iter().map(|(_, rel)| rel).collect();
        let preferred = selected.or_else(|| exe_candidates.first().map(String::as_str));
        let engine_detection = detect_game_engine_for_exe(&clean_root, preferred)
            .map_err(|e| format!("静态识别游戏引擎失败：{e}"))?;

        Ok(FolderScanResult {
            folder_path: clean_root.to_string_lossy().into_owned(),
            suggested_title,
            exe_candidates,
            detected_rtp,
            engine_detection,
        })
    }

    /// 双模式导入已解压游戏文件夹（`"managedInVault"` 迁入托管 或 `"externalReference"` 原地引用）。
    pub fn import_game_folder(&self, req: ImportGameFolderRequest) -> Result<GameProfile, String> {
        let result = self.import_game_folder_with_cleanup(req)?;
        if let Some(warning) = result.cleanup_warning {
            eprintln!("{warning}");
        }
        Ok(result.profile)
    }

    pub fn import_game_folder_with_cleanup(
        &self,
        req: ImportGameFolderRequest,
    ) -> Result<ImportGameFolderResult, String> {
        self.import_game_folder_inner(req, |source, target| fs::rename(source, target))
    }

    pub(super) fn import_game_folder_inner(
        &self,
        req: ImportGameFolderRequest,
        rename: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
    ) -> Result<ImportGameFolderResult, String> {
        let _operation = self.coordinator.reserve_operation()?;
        req.policy.validate().map_err(|e| e.to_string())?;
        let title = req.title.trim().to_string();
        if title.is_empty() {
            return Err("游戏标题不能为空".to_string());
        }

        let safe_exe_rel = validate_safe_relative_path(&req.exe_relative_path)
            .map_err(|e| format!("主启动程序相对路径不合法：{e}"))?;
        let normalized_exe_rel = safe_exe_rel.to_string_lossy().into_owned();

        let clean_source = normalize_clean_host_dir(&req.source_folder_path)?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        // 零执行校验主程序文件确实位于源文件夹边界内部且无重解析点穿透
        let raw_exe_in_source = clean_source.join(&safe_exe_rel);
        ensure_no_reparse_points_under_root(&clean_source, &raw_exe_in_source)
            .map_err(|e| format!("安全拦截：主启动程序路径包含重解析点：{e}"))?;
        let host_exe_in_source =
            ensure_child_path(&clean_source, &raw_exe_in_source).map_err(|e| e.to_string())?;
        let exe_meta = fs::symlink_metadata(&host_exe_in_source).map_err(|_| {
            format!(
                "在源文件夹中未找到指定的主程序文件：{:?}",
                normalized_exe_rel
            )
        })?;
        if is_reparse_point_meta(&exe_meta) || !exe_meta.is_file() {
            return Err(format!(
                "指定的主程序路径不是有效普通文件：{:?}",
                normalized_exe_rel
            ));
        }

        let is_managed = match req.storage_mode.as_str() {
            "managedInVault" => true,
            "externalReference" => false,
            other => {
                return Err(format!(
                    "不支持的入库存储模式 {:?}（仅允许 managedInVault 或 externalReference）",
                    other
                ));
            }
        };

        let vault = self.current_vault_layout()?;
        ensure_source_not_overlapping_vault(&clean_source, &vault)?;

        if !is_managed {
            // 原地引用模式下提前校验外部路径是否符合沙盒安全挂载防线（拦截 C:\Users 个人目录或系统目录）
            validate_mapped_folder(&MappedFolderSpec {
                host_folder: clean_source.clone(),
                sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                read_only: req.policy.game_dir_read_only,
            })
            .map_err(|e| format!("原地引用目录不符合沙盒安全挂载要求：{e}"))?;
        }

        // 扫描老版 RPG Maker RTP 依赖标志与游戏引擎。
        let scan_info =
            self.scan_folder_for_exe(&clean_source.to_string_lossy(), Some(&normalized_exe_rel))?;

        let tags = sanitize_tags(req.tags.unwrap_or_default());

        let uuid_hex = Uuid::new_v4().simple().to_string();
        let game_id = format!("game_{}", &uuid_hex[..12]);
        validate_game_id(&game_id).map_err(|e| e.to_string())?;

        // 懒初始化触发点：创建 Vault 目录树并打开 WAL 数据库
        let mut db = VaultDb::open_in_vault(&vault)?;

        // 跨游戏一游一仓防重叠校验：禁止导入目录与任何已登记游戏本体目录存在相同/包含/被包含重叠
        let existing_games = db.list_games()?;
        ensure_dir_not_overlapping_existing_games(&clean_source, None, &vault, &existing_games)?;

        let managed_target = is_managed
            .then(|| vault.game_dir(&game_id))
            .transpose()
            .map_err(|e| e.to_string())?;
        let storage_mode = if is_managed {
            GameStorageMode::ManagedInVault
        } else {
            GameStorageMode::ExternalReference {
                root_dir: clean_source.clone(),
            }
        };

        let visuals = extract_exe_visuals(&host_exe_in_source).unwrap_or_default();
        let profile_dirs = game_data_dirs(&vault, &game_id)?;
        for dir in &profile_dirs {
            if dir.try_exists().map_err(|e| e.to_string())? {
                return Err(format!("目标游戏档案目录已存在：{dir:?}"));
            }
        }

        let cover = archive_cover(&vault, &game_id, req.cover_image_path.as_deref())?;
        let created_at = self.time_source.now_utc_rfc3339();
        let draft_profile = GameProfile {
            game_id: game_id.clone(),
            serial_code: "GV-000".to_string(),
            title,
            storage_mode,
            exe_relative_path: normalized_exe_rel,
            cover_image_path: cover.as_ref().map(ArchivedCover::path),
            icon_png_base64: visuals.icon_png_base64,
            theme_color_hex: visuals.theme_color_hex,
            tags,
            is_favorite: false,
            policy: req.policy,
            detected_rtp: scan_info.detected_rtp,
            play_status: Default::default(),
            notes: None,
            detected_engine: req
                .detected_engine
                .or(scan_info.engine_detection.map(|result| result.engine)),
            total_play_seconds: 0,
            last_played_at: None,
            created_at,
            security_status: SecurityStatus::Clean,
        };

        let register = || {
            let result = vault
                .init_game_profile_dirs(&game_id)
                .map_err(|err| format!("初始化游戏专属档案仓失败：{err}"))
                .and_then(|_| db.insert_game_with_next_serial(draft_profile));
            if result.is_err() {
                for dir in &profile_dirs {
                    if let Err(err) = remove_dir_all_force(dir) {
                        eprintln!("清理入库失败的档案目录失败：{err}");
                    }
                }
            }
            result
        };
        let (profile, cleanup_warning) = match managed_target {
            Some(target) => relocate_folder_into_vault(&clean_source, &target, rename, register),
            None => register().map(|profile| (profile, None)),
        }?;
        if let Some(cover) = cover {
            cover.commit();
        }
        Ok(ImportGameFolderResult {
            profile,
            cleanup_warning,
        })
    }

    /// 更新指定游戏的档案属性与安全隔离策略。
    pub fn update_game_profile(
        &self,
        req: UpdateGameProfileRequest,
    ) -> Result<GameProfile, String> {
        validate_game_id(&req.game_id).map_err(|e| e.to_string())?;
        let _operation = self.coordinator.reserve_operation()?;
        let (vault, _vault_lock) = self.pin_current_vault();

        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{}", req.game_id));
        };

        let Some(mut profile) = db.get_game(&req.game_id)? else {
            return Err(format!("未找到指定的游戏档案：{}", req.game_id));
        };

        let next_exe = req
            .exe_relative_path
            .as_deref()
            .map(validate_safe_relative_path)
            .transpose()
            .map_err(|e| format!("主启动程序相对路径不合法：{e}"))?;
        let next_policy = req.policy.map(|policy| policy.apply(&profile.policy));
        let needs_restart = next_policy
            .as_ref()
            .is_some_and(|policy| startup_policy_changed(&profile.policy, policy))
            || next_exe.as_ref().is_some_and(|exe| {
                !validate_safe_relative_path(&profile.exe_relative_path)
                    .is_ok_and(|current| current.as_os_str().eq_ignore_ascii_case(exe.as_os_str()))
            });
        // 读取新策略到写入数据库之间，启动与策略更新必须互斥。
        let _startup_guard = needs_restart
            .then(|| {
                self.reserve_game_operation(&req.game_id)
                    .map_err(|e| format!("暂时无法修改需重启沙盒的隔离策略或启动程序：{e}"))
            })
            .transpose()?;

        if let Some(play_status) = req.play_status {
            profile.play_status = play_status;
        }
        if let Some(notes) = req.notes {
            let notes = notes.filter(|notes| !notes.trim().is_empty());
            if let Some(notes) = &notes {
                validate_game_notes(notes).map_err(|e| e.to_string())?;
            }
            profile.notes = notes;
        }
        if let Some(policy) = next_policy {
            policy.validate().map_err(|e| e.to_string())?;
            profile.policy = policy;
        }

        if let Some(new_title) = req.title {
            let trimmed = new_title.trim().to_string();
            if trimmed.is_empty() {
                return Err("游戏标题不能为空".to_string());
            }
            profile.title = trimmed;
        }

        if let Some(safe_rel) = next_exe {
            let game_root = profile
                .resolve_host_game_dir(&vault)
                .map_err(|e| e.to_string())?;
            let raw_target_exe = game_root.join(&safe_rel);
            ensure_no_reparse_points_under_root(&game_root, &raw_target_exe)
                .map_err(|e| format!("安全拦截：主启动程序路径包含重解析点：{e}"))?;
            let target_exe =
                ensure_child_path(&game_root, &raw_target_exe).map_err(|e| e.to_string())?;
            let exe_meta = fs::symlink_metadata(&target_exe)
                .map_err(|_| format!("主启动程序文件不存在：{:?}", safe_rel))?;
            if is_reparse_point_meta(&exe_meta) || !exe_meta.is_file() {
                return Err(format!(
                    "主启动程序文件不存在或为非法重解析点：{:?}",
                    safe_rel
                ));
            }
            profile.exe_relative_path = safe_rel.to_string_lossy().into_owned();
            profile.detected_engine =
                detect_game_engine_for_exe(&game_root, Some(&profile.exe_relative_path))
                    .map_err(|e| format!("复核主程序引擎失败：{e}"))?
                    .map(|result| result.engine);
            if let Ok(visuals) = extract_exe_visuals(&target_exe) {
                profile.icon_png_base64 = visuals.icon_png_base64;
                profile.theme_color_hex = visuals.theme_color_hex;
            }
        }

        let previous_cover = profile.cover_image_path.clone();
        let mut archived = None;
        if req.clear_cover_image == Some(true) {
            profile.cover_image_path = None;
        } else if let Some(cover) = req.cover_image_path {
            archived = archive_cover(&vault, &req.game_id, Some(&cover))?;
            profile.cover_image_path = archived.as_ref().map(ArchivedCover::path);
        }

        if let Some(tags) = req.tags {
            profile.tags = sanitize_tags(tags);
        }

        if let Some(fav) = req.is_favorite {
            profile.is_favorite = fav;
        }

        let updated = db.update_game(&profile)?;
        if let Some(runtime) = self
            .active_runtime()
            .filter(|rt| rt.game_id == updated.game_id)
        {
            runtime
                .game_title
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone_from(&updated.title);
        }
        if let Some(cover) = archived {
            cover.commit();
        }
        if updated.cover_image_path != previous_cover {
            cleanup_cover(&vault, &db, &req.game_id, previous_cover.as_deref());
        }
        Ok(updated)
    }

    /// 重新从目标游戏 `.exe` 静态提取高清原生图标、计算主色调并刷新老版 RPG Maker RTP 精简包标志。
    pub fn refresh_game_visuals(&self, game_id: &str) -> Result<GameProfile, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let (vault, _vault_lock) = self.pin_current_vault();

        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let Some(mut profile) = db.get_game(game_id)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };

        let host_game_dir = profile
            .resolve_host_game_dir(&vault)
            .map_err(|e| e.to_string())?;
        let safe_exe_rel =
            validate_safe_relative_path(&profile.exe_relative_path).map_err(|e| e.to_string())?;
        ensure_no_reparse_points_under_root(&host_game_dir, &host_game_dir.join(&safe_exe_rel))
            .map_err(|e| format!("安全拦截：游戏主程序路径包含重解析点：{e}"))?;
        let host_exe = profile
            .resolve_host_exe_path(&vault)
            .map_err(|e| e.to_string())?;

        let exe_meta = fs::symlink_metadata(&host_exe).map_err(|_| {
            format!(
                "未找到游戏主程序文件 {:?}，无法提取图标与视觉特征",
                host_exe
            )
        })?;
        if is_reparse_point_meta(&exe_meta) || !exe_meta.is_file() {
            return Err(format!(
                "未找到有效的游戏主程序文件 {:?}，无法提取图标与视觉特征",
                host_exe
            ));
        }

        let visuals = extract_exe_visuals(&host_exe)?;
        profile.icon_png_base64 = visuals.icon_png_base64;
        profile.theme_color_hex = visuals.theme_color_hex;
        profile.detected_rtp = detect_rpg_maker_rtp_in_dir(&host_game_dir, 2);

        db.update_game(&profile)
    }

    /// 移除游戏记录；若 `delete_files == true`，清理专属档案仓、快照仓和截图相册，
    /// 并在托管模式下清理 `Games/<GameID>`。提交后单独报告残留。
    pub fn remove_game(
        &self,
        game_id: &str,
        delete_files: bool,
    ) -> Result<Option<RemoveGameResult>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;

        let _game_operation = self.reserve_game_operation(game_id)?;

        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };

        let Some(profile) = db.get_game(game_id)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };

        if !delete_files {
            db.delete_game(game_id)?;
            cleanup_cover(&vault, &db, game_id, profile.cover_image_path.as_deref());
            return Ok(None);
        }

        let mut dirs = Vec::from(game_data_dirs(&vault, game_id)?);
        if matches!(profile.storage_mode, GameStorageMode::ManagedInVault) {
            dirs.push(vault.game_dir(game_id).map_err(|e| e.to_string())?);
        }
        let cleanup = stage_game_removal(&dirs, || {
            if db.delete_game(game_id)? {
                Ok(())
            } else {
                Err(format!("未找到指定的游戏档案：{game_id}"))
            }
        })?;
        cleanup_cover(&vault, &db, game_id, profile.cover_image_path.as_deref());
        Ok(cleanup.warning("游戏卸载").map(|warning| RemoveGameResult {
            cleanup_warning: Some(warning),
        }))
    }

    // =========================================================================
    // 内部辅助方法
    // =========================================================================

    /// 获取当前生效的 `VaultLayout`（不触发磁盘写入）。
    pub fn current_vault_layout(&self) -> Result<VaultLayout, String> {
        Ok(self
            .vault_access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current
            .clone())
    }

    pub(super) fn pin_current_vault(&self) -> (VaultLayout, Arc<OwnedHandle>) {
        self.vault_access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pin_current()
    }

    pub(crate) fn read_vault_asset(&self, path: &Path) -> Result<(Vec<u8>, &'static str), String> {
        self.read_vault_asset_with(path, |kind| match kind {
            VaultAssetKind::Cover => read_cover_asset(path),
            VaultAssetKind::Screenshot => {
                ensure_no_reparse_points_in_path(path)
                    .map_err(|e| format!("截图路径不安全：{e}"))?;
                read_screenshot_asset(path)
            }
        })
    }

    pub(super) fn read_vault_asset_with(
        &self,
        path: &Path,
        read: impl FnOnce(VaultAssetKind) -> Result<(Vec<u8>, &'static str), String>,
    ) -> Result<(Vec<u8>, &'static str), String> {
        let (kind, _vault_lock, generation) = {
            let mut access = self.vault_access.lock().unwrap_or_else(|e| e.into_inner());
            let (vault, handle, generation) = access.pin_asset();
            (validate_vault_asset_path(&vault, path)?, handle, generation)
        };
        // 读盘只保留该库的进程间独占句柄，不持有切库互斥锁。
        let image = read(kind)?;
        let access = self.vault_access.lock().unwrap_or_else(|e| e.into_inner());
        if access.generation != generation {
            return Err("读图期间保险库已切换，已丢弃旧图".into());
        }
        Ok(image)
    }

    /// 自动定位已编译的 `galvault-guest-agent.exe` 并同步至 `<Vault>\RuntimePack\galvault-guest-agent.exe`。
    pub fn sync_guest_agent_binary(&self, vault: &VaultLayout) -> Result<PathBuf, String> {
        let target_path = vault.guest_agent_exe_path();
        if let Some(source_bin) = locate_guest_agent_source(self.guest_agent_override.as_deref()) {
            sync_validated_guest_agent(&source_bin, &target_path)?;
            return Ok(target_path);
        }

        if target_path.is_file() {
            validate_existing_guest_agent(&target_path)?;
            return Ok(target_path);
        }

        Err(crate::isolated_importer::guest_agent::missing_agent_message())
    }
}

fn normalize_clean_host_dir(raw_path: &str) -> Result<PathBuf, String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err("文件夹路径不能为空".to_string());
    }
    let path = Path::new(trimmed);
    ensure_no_reparse_points_in_path(path).map_err(|e| format!("文件夹路径不安全：{e}"))?;
    let meta = fs::symlink_metadata(path).map_err(|e| format!("无法访问文件夹 {path:?}：{e}"))?;
    if !meta.is_dir() || is_reparse_point_meta(&meta) {
        return Err(format!("路径 {path:?} 不是普通文件夹"));
    }
    normalize_host_path(path).map_err(|e| format!("规范化文件夹路径失败：{e}"))
}

/// 递归受限深度扫描目录中的 `.exe` 候选文件与老版 RPG Maker `.ini` 特征（零执行，跳过符号链接）。
fn scan_dir_depth_bounded(
    root: &Path,
    current: &Path,
    depth: usize,
    max_depth: usize,
    exe_out: &mut Vec<(usize, String)>,
    detected_rtp: &mut Option<RtpKind>,
) -> Result<(), String> {
    if depth > max_depth {
        return Ok(());
    }

    let entries = fs::read_dir(current).map_err(|e| format!("遍历目录 {:?} 失败：{e}", current))?;

    let mut subdirs = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }

        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();

        if meta.is_file() {
            if depth <= 2 && detected_rtp.is_none() {
                if name_str.eq_ignore_ascii_case("Game.ini") {
                    *detected_rtp = detect_rtp_from_game_ini_enhanced(&path);
                } else if name_str.eq_ignore_ascii_case("RPG_RT.ini") {
                    *detected_rtp = detect_rtp_from_rpg_rt_ini_enhanced(&path);
                }
            }

            if Path::new(name_str.as_ref())
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                && let Ok(rel) = path.strip_prefix(root)
            {
                let rel_str = rel.to_string_lossy().into_owned();
                if validate_safe_relative_path(&rel_str).is_ok() {
                    exe_out.push((depth, rel_str));
                }
            }
        } else if meta.is_dir() && depth < max_depth {
            subdirs.push(path);
        }
    }

    subdirs.sort();
    for sub in subdirs {
        scan_dir_depth_bounded(root, &sub, depth + 1, max_depth, exe_out, detected_rtp)?;
    }
    Ok(())
}

/// 计算 `.exe` 候选程序的排序优先级元组：
/// - 将 `unins*.exe`、`UnityCrashHandler*.exe`、`UEPrereqSetup*.exe` 等卸载/崩溃/运行库工具强制排在末尾；
/// - 优先推荐根目录、与文件夹同名或标准主启动名（`game.exe` / `start.exe` 等）的可执行文件。
fn exe_candidate_sort_key(
    depth: usize,
    rel_path: &str,
    folder_stem_lower: &str,
) -> (u8, usize, u8, String) {
    let lower_rel = rel_path.to_ascii_lowercase();
    let file_name = lower_rel.rsplit(['/', '\\']).next().unwrap_or(&lower_rel);
    let stem = file_name.strip_suffix(".exe").unwrap_or(file_name);

    let is_demoted_helper = is_updater_path(rel_path)
        || stem.starts_with("unins")
        || stem.starts_with("unitycrashhandler")
        || stem.starts_with("ueprereqsetup")
        || stem.starts_with("ue4prereqsetup")
        || stem.starts_with("vcredist")
        || stem.starts_with("vc_redist")
        || stem.starts_with("dxsetup")
        || stem.starts_with("crashreport")
        || stem.starts_with("crashhandler")
        || stem == "oalinst"
        || stem == "notification_helper";

    let is_secondary_config = matches!(stem, "config" | "settings" | "setup" | "keyconfig");

    let noise_tier = if is_demoted_helper {
        2u8
    } else if is_secondary_config {
        1u8
    } else {
        0u8
    };

    let prefer_rank = if !folder_stem_lower.is_empty() && stem == folder_stem_lower {
        0u8
    } else if matches!(
        stem,
        "game" | "start" | "rpg_rt" | "bgi" | "siglusengine" | "play"
    ) {
        1u8
    } else {
        2u8
    };

    (noise_tier, depth, prefer_rank, lower_rel)
}

pub(super) fn resolve_launch_game_dir(
    vault: &VaultLayout,
    profile: &GameProfile,
    all_games: &[GameProfile],
) -> Result<PathBuf, String> {
    if let GameStorageMode::ExternalReference { root_dir } = &profile.storage_mode {
        ensure_no_reparse_points_in_path(root_dir)
            .map_err(|e| format!("安全拦截：外部引用游戏目录包含重解析点：{e}"))?;
        ensure_source_not_overlapping_vault(root_dir, vault)?;
        ensure_dir_not_overlapping_existing_games(
            root_dir,
            Some(&profile.game_id),
            vault,
            all_games,
        )?;
    }
    profile
        .resolve_host_game_dir(vault)
        .map_err(|e| e.to_string())
}

pub(super) fn ensure_source_not_overlapping_vault(
    source: &Path,
    vault: &VaultLayout,
) -> Result<(), String> {
    let overlaps = paths_overlap(source, vault.root())
        .map_err(|e| format!("校验目录与 Vault 重叠关系失败：{e}"))?;
    if overlaps {
        return Err(
            "安全拦截：游戏源目录与当前 Vault 保险库目录存在相同、祖先或子目录包含重叠，禁止导入或挂载"
                .to_string(),
        );
    }
    Ok(())
}

/// 跨游戏目录防重叠校验：禁止外部引用或待导入目录与任何其他已登记游戏的本体目录存在相同/包含/被包含重叠。
pub(super) fn ensure_dir_not_overlapping_existing_games(
    candidate_dir: &Path,
    self_game_id: Option<&str>,
    vault: &VaultLayout,
    existing_games: &[GameProfile],
) -> Result<(), String> {
    for other in existing_games {
        if self_game_id == Some(other.game_id.as_str()) {
            continue;
        }
        let other_dir = match &other.storage_mode {
            GameStorageMode::ManagedInVault => match vault.game_dir(&other.game_id) {
                Ok(dir) => dir,
                Err(_) => continue,
            },
            GameStorageMode::ExternalReference { root_dir } => root_dir.clone(),
        };
        if paths_overlap(candidate_dir, &other_dir)
            .map_err(|e| format!("校验跨游戏目录重叠失败：{e}"))?
        {
            return Err(format!(
                "安全拦截：目标目录与已登记游戏《{}》（{}）的本体目录 {:?} 存在相同或父子包含重叠，违反一游一仓隔离原则",
                other.title, other.game_id, other_dir
            ));
        }
    }
    Ok(())
}

pub(super) fn game_data_dirs(vault: &VaultLayout, game_id: &str) -> Result<[PathBuf; 4], String> {
    Ok([
        vault.profile_dir(game_id).map_err(|e| e.to_string())?,
        vault
            .game_snapshots_dir(game_id)
            .map_err(|e| e.to_string())?,
        vault.game_spec_dir(game_id).map_err(|e| e.to_string())?,
        vault
            .game_screenshots_dir(game_id)
            .map_err(|e| e.to_string())?,
    ])
}

/// 每个暂存目录都与原目录同父级，避免跨卷移动。提交前的任一错误都回迁已挪动的目录。
pub(super) fn stage_game_removal(
    dirs: &[PathBuf],
    delete_record: impl FnOnce() -> Result<(), String>,
) -> Result<DirectoryCleanup, String> {
    let token = Uuid::new_v4().simple();
    let mut staged = Vec::new();
    let result = (|| {
        for (idx, dir) in dirs.iter().enumerate() {
            match fs::symlink_metadata(dir) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(format!("检查待卸载目录 {dir:?} 失败：{err}")),
                Ok(meta) if !meta.is_dir() => return Err(format!("待卸载路径 {dir:?} 不是目录")),
                Ok(_) => {}
            }
            let temp = dir.with_file_name(format!("_remove_{token}_{idx}"));
            fs::rename(dir, &temp).map_err(|err| format!("暂存待卸载目录 {dir:?} 失败：{err}"))?;
            staged.push((dir, temp));
        }
        delete_record()
    })();
    if let Err(mut err) = result {
        for (dir, temp) in staged.iter().rev() {
            if let Err(restore_err) = fs::rename(temp, dir) {
                err.push_str(&format!(
                    "；无法回迁至 {dir:?}，目录保留在 {temp:?}：{restore_err}"
                ));
            }
        }
        return Err(err);
    }
    Ok(cleanup_committed_dirs(
        staged.iter().map(|(_, temp)| temp.as_path()),
    ))
}

pub(super) fn relocate_folder_into_vault<T>(
    source_dir: &Path,
    target_dir: &Path,
    rename: impl FnOnce(&Path, &Path) -> std::io::Result<()>,
    register: impl FnOnce() -> Result<T, String>,
) -> Result<(T, Option<String>), String> {
    if target_dir.try_exists().map_err(|e| e.to_string())? {
        return Err(format!("目标托管目录已存在：{target_dir:?}"));
    }

    crate::isolated_importer::reject_reparse_points_in_tree(source_dir)?;
    match rename(source_dir, target_dir) {
        Ok(()) => {
            return register().map(|profile| (profile, None)).map_err(|err| match fs::rename(target_dir, source_dir) {
                Ok(()) => err,
                Err(restore_err) => format!(
                    "{err}；回迁到源目录 {source_dir:?} 失败，游戏文件实际保留在 {target_dir:?}：{restore_err}"
                ),
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => {}
        Err(err) => return Err(format!("迁入托管目录 {target_dir:?} 失败：{err}")),
    }

    fs::create_dir(target_dir).map_err(|e| format!("创建托管目录 {target_dir:?} 失败：{e}"))?;
    populate_new_managed_dir(source_dir, target_dir, register)
}

/// 只接管本次跨盘迁入独占新建的目标根，注册成功前不清理任何源文件。
pub(super) fn populate_new_managed_dir<T>(
    source_dir: &Path,
    target_dir: &Path,
    register: impl FnOnce() -> Result<T, String>,
) -> Result<(T, Option<String>), String> {
    let mut copied_files = Vec::new();
    let mut copied_dirs = Vec::new();
    let copied = copy_dir_recursive_safe(
        source_dir,
        source_dir,
        target_dir,
        &mut copied_files,
        &mut copied_dirs,
    );
    match copied.and_then(|()| register()) {
        Ok(profile) => {
            // 继续清理所有已核实的副本，只回传首个原因，避免大量残留撑大响应。
            let mut first_error = None;
            for file in copied_files {
                if let Err(err) = file.remove_if_unchanged(&source_dir.join(&file.path)) {
                    first_error.get_or_insert(err);
                }
            }
            for dir in copied_dirs {
                if let Err(err) = ensure_no_reparse_points_in_path(&dir) {
                    first_error.get_or_insert_with(|| format!("已保留源文件夹 {dir:?}：{err}"));
                } else if let Err(err) = fs::remove_dir(&dir)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    first_error.get_or_insert_with(|| format!("已保留源文件夹 {dir:?}：{err}"));
                }
            }
            Ok((
                profile,
                first_error.map(|err| {
                    format!(
                        "托管入库已完成，原目录 {} 未完全清理。{err}",
                        source_dir.display()
                    )
                }),
            ))
        }
        Err(err) => match remove_dir_all_force(target_dir) {
            Ok(()) => Err(err),
            Err(cleanup_err) => Err(format!("{err}；清理托管副本失败：{cleanup_err}")),
        },
    }
}

fn copy_dir_recursive_safe(
    source_root: &Path,
    current_src: &Path,
    target_root: &Path,
    copied_files: &mut Vec<CopiedFile>,
    copied_dirs: &mut Vec<PathBuf>,
) -> Result<(), String> {
    ensure_not_reparse_point(source_root)
        .map_err(|e| format!("安全拦截：源根目录为重解析点：{e}"))?;
    ensure_not_reparse_point(target_root)
        .map_err(|e| format!("安全拦截：目标根目录为重解析点：{e}"))?;

    let entries =
        fs::read_dir(current_src).map_err(|e| format!("读取源目录 {:?} 失败：{e}", current_src))?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("读取目录项失败：{e}"))?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("读取文件元数据 {:?} 失败：{e}", src_path))?;

        // 跨盘迁移不跟随重解析点。
        if is_reparse_point_meta(&meta) {
            return Err(format!("安全拦截：跨盘迁移源目录包含重解析点 {src_path:?}"));
        }

        let rel = src_path
            .strip_prefix(source_root)
            .map_err(|_| format!("计算相对路径 {:?} 越界", src_path))?;
        let rel = rel
            .to_str()
            .ok_or_else(|| format!("跨盘迁移无法无损表示源路径 {src_path:?}"))?;
        let safe_rel = validate_safe_relative_path(rel)
            .map_err(|e| format!("源文件夹内包含不安全的子路径：{e}"))?;
        let dest_path = ensure_child_path(target_root, &target_root.join(&safe_rel))
            .map_err(|e| e.to_string())?;

        let create_error = |err: io::Error| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                format!("跨盘托管目标名称冲突，已中止迁入，拒绝覆盖文件或合并目录：{dest_path:?}")
            } else {
                format!("创建跨盘托管目标 {dest_path:?} 失败：{err}")
            }
        };
        if meta.is_dir() {
            fs::create_dir(&dest_path).map_err(create_error)?;
            copy_dir_recursive_safe(
                source_root,
                &src_path,
                target_root,
                copied_files,
                copied_dirs,
            )?;
        } else if meta.is_file() {
            copy_managed_file(&src_path, &dest_path).map_err(create_error)?;
            let source_len = fs::metadata(&src_path)
                .map_err(|e| format!("复核源文件 {src_path:?} 失败：{e}"))?
                .len();
            let dest_len = fs::metadata(&dest_path)
                .map_err(|e| format!("复核托管副本 {dest_path:?} 失败：{e}"))?
                .len();
            let copied = CopiedFile::record(safe_rel, &meta, dest_len)
                .filter(|_| source_len == dest_len)
                .ok_or_else(|| format!("跨盘复制文件 {src_path:?} 时大小发生变化，已中止迁入"))?;
            copied_files.push(copied);
        } else {
            return Err(format!("跨盘迁移遇到非常规文件 {src_path:?}，已中止迁入"));
        }
    }

    copied_dirs.push(current_src.to_owned());
    Ok(())
}

/// 由系统一并复制 NTFS 命名流、时间戳和文件属性，并独占新建目标文件。
#[allow(unsafe_code)]
fn copy_managed_file(source: &Path, target: &Path) -> io::Result<()> {
    use windows::Win32::Storage::FileSystem::CopyFileExW;
    // WinBase.h，windows 0.58 将该常量放在未启用的 WindowsProgramming 模块。
    const COPY_FILE_FAIL_IF_EXISTS: u32 = 1;
    let source = win32_path(source);
    let target = win32_path(target);
    // 两个路径已经过边界校验，缓冲区在同步复制期间有效，不传递回调或取消指针。
    unsafe { CopyFileExW(&source, &target, None, None, None, COPY_FILE_FAIL_IF_EXISTS) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))
}

fn startup_policy_changed(current: &SandboxPolicy, next: &SandboxPolicy) -> bool {
    // 自动快照由宿主机在会话结算时读取，其余字段用于启动沙盒。
    *current
        != (SandboxPolicy {
            auto_snapshot_on_exit: current.auto_snapshot_on_exit,
            ..next.clone()
        })
}

/// 从任意独立安装目录识别随包封装的 `galvault-guest-agent.exe` 并同步至 `<Vault>\RuntimePack\`。
pub fn sync_bundled_guest_agent_from_install_dir(
    install_dir_or_exe: &Path,
    vault: &VaultLayout,
) -> Result<PathBuf, String> {
    let source_bin = locate_bundled_guest_agent_from_exe(install_dir_or_exe).ok_or_else(|| {
        format!(
            "未在安装目录 {:?} 同级或 resources 子目录找到内置守护程序 {GUEST_AGENT_EXE_NAME}",
            install_dir_or_exe
        )
    })?;

    let target_path = vault.guest_agent_exe_path();
    sync_validated_guest_agent(&source_bin, &target_path)?;
    Ok(target_path)
}
