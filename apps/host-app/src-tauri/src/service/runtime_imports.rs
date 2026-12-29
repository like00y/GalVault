//! 运行库管理、隔离导入与隔离打补丁。

use std::fs;
use std::path::Path;
use std::sync::Arc;

use galvault_core::{
    CoreError, GameStorageMode, RuntimeModuleId, SecurityStatus, ensure_no_reparse_points_in_path,
    ensure_no_reparse_points_under_root, is_reparse_point_meta, validate_game_id,
    validate_safe_relative_path,
};

use super::GalVaultService;
use super::dto::SandboxTaskKind;
use super::library::{
    ensure_dir_not_overlapping_existing_games, ensure_source_not_overlapping_vault,
};
use super::snapshots_security::update_sentinel_alerts;
use crate::db::VaultDb;
use crate::isolated_importer::{
    ApplyGamePatchRequest, ApplyGamePatchResult, ContinueIsolatedImportRequest,
    FinalizeIsolatedImportRequest, FinalizeIsolatedImportResult, IsolatedImportStagingResult,
    StageIsolatedImportRequest,
};
use crate::runtime_pack::{RuntimeModuleStatus, RuntimeProgressSink};
use crate::snapshot_manager::raw_game_root;

impl GalVaultService {
    // =========================================================================
    // 18 ~ 21: 纯绿色只读 RuntimePack 配件箱状态、校验、官方下载与本地隔离导入
    // =========================================================================

    /// 列出全部 11 项白名单运行库组件的实时状态（懒检查，绝不在未初始化时创建 `D:\GalVaultData`）。
    pub fn list_runtime_pack_status(&self) -> Result<Vec<RuntimeModuleStatus>, String> {
        let (vault, _vault_lock) = self.pin_current_vault();
        self.runtime_pack_manager.list_status(&vault)
    }

    /// 对指定运行库组件重新执行 `.galvault_receipt.json` 文件 SHA-256 与标志文件核验（懒检查）。
    pub fn verify_runtime_module(
        &self,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        let (vault, _vault_lock) = self.pin_current_vault();
        self.runtime_pack_manager.verify_module(&vault, module_id)
    }

    /// 从官方来源允许清单中的直链获取并校验装配指定运行库组件。
    pub fn download_runtime_module(
        &self,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        self.download_runtime_module_with_progress(module_id, None)
    }

    /// 带实时进度回调的官方直链下载与安全装配。
    pub fn download_runtime_module_with_progress(
        &self,
        module_id: RuntimeModuleId,
        progress_sink: Option<&dyn RuntimeProgressSink>,
    ) -> Result<RuntimeModuleStatus, String> {
        let _operation = self.coordinator.reserve_operation()?;
        let vault = self.current_vault_layout()?;
        self.runtime_pack_manager
            .download_and_install_module_with_progress(
                &vault,
                self.provider.as_ref(),
                module_id,
                progress_sink,
            )
    }

    /// 导入本地运行库包。安装程序和手动 RTP ZIP 需要一次性断网沙盒。
    pub fn import_local_runtime_package(
        &self,
        module_id: RuntimeModuleId,
        source_path: &str,
    ) -> Result<RuntimeModuleStatus, String> {
        let trimmed = source_path.trim();
        if trimmed.is_empty() {
            return Err("待导入的本地运行库包路径不能为空".to_string());
        }

        let source = Path::new(trimmed);
        let _operation = self.coordinator.reserve_operation()?;
        let vault = self.current_vault_layout()?;
        self.runtime_pack_manager.import_local_package(
            &vault,
            self.provider.as_ref(),
            module_id,
            source,
        )
    }

    pub fn uninstall_runtime_module(
        &self,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        let _operation = self.coordinator.reserve_operation()?;
        let (vault, _vault_lock) = self.pin_current_vault();
        self.runtime_pack_manager
            .uninstall_module(&vault, module_id)
    }

    // =========================================================================
    // 26 ~ 28: 断网沙盒全隔离拆包与安装两阶段入库
    // =========================================================================

    /// 第一阶段：在强制断网沙盒内全隔离拆包压缩包（自动按需准备 `SevenZipCli`）或运行安装程序，返回候选 `.exe` 列表。
    pub fn stage_isolated_import(
        &self,
        req: StageIsolatedImportRequest,
    ) -> Result<IsolatedImportStagingResult, String> {
        let _operation = self.coordinator.reserve_operation()?;
        let vault = self.current_vault_layout()?;
        self.isolated_import_manager.stage_import_with_runtime_pack(
            &vault,
            self.provider.as_ref(),
            &self.runtime_pack_manager,
            true,
            req,
        )
    }

    /// 从当前暂存中选择一个内层文件，继续在断网沙盒内解压或安装。
    pub fn continue_isolated_import(
        &self,
        req: ContinueIsolatedImportRequest,
    ) -> Result<IsolatedImportStagingResult, String> {
        let _operation = self.coordinator.reserve_operation()?;
        let vault = self.current_vault_layout()?;
        self.isolated_import_manager
            .continue_import_with_runtime_pack(
                &vault,
                self.provider.as_ref(),
                &self.runtime_pack_manager,
                true,
                req,
            )
    }

    /// 第二阶段：确认主启动程序并将隔离拆包暂存目录原子转正为正式馆藏游戏。
    pub fn finalize_isolated_import(
        &self,
        req: FinalizeIsolatedImportRequest,
    ) -> Result<FinalizeIsolatedImportResult, String> {
        let _operation = self.coordinator.reserve_operation()?;
        req.policy.validate().map_err(|e| e.to_string())?;
        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut db = VaultDb::open_in_vault(&vault)?;
        self.isolated_import_manager
            .finalize_import(&vault, &mut db, req)
    }

    /// 取消隔离导入并彻底清理暂存目录（零残留）。
    pub fn cancel_isolated_import(&self, staging_id: &str) -> Result<(), String> {
        let _operation = self.coordinator.reserve_operation()?;
        let (vault, _vault_lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.isolated_import_manager
            .cancel_import(&vault, staging_id)
    }

    /// 在断网沙盒内应用补丁，确认销毁后静态刷新候选、引擎与安全哨兵。
    pub fn apply_game_patch(
        &self,
        req: ApplyGamePatchRequest,
    ) -> Result<ApplyGamePatchResult, String> {
        let game_id = req.game_id.clone();
        validate_game_id(&game_id).map_err(|e| e.to_string())?;
        let lease = self
            .coordinator
            .reserve(SandboxTaskKind::PatchGame, Some(&game_id))?;
        let (vault, vault_lock) = self.pin_current_vault();
        let missing_game = || format!("未找到指定的游戏档案：{game_id}");
        let db = VaultDb::open_if_exists(&vault)?.ok_or_else(missing_game)?;
        let game = db.get_game(&game_id)?.ok_or_else(missing_game)?;
        let raw_game_dir = raw_game_root(&vault, &game);
        ensure_no_reparse_points_in_path(&raw_game_dir)
            .map_err(|e| format!("补丁目标游戏目录不安全：{e}"))?;
        if !raw_game_dir.is_dir() {
            return Err(format!(
                "补丁目标游戏目录不存在或不是目录：{raw_game_dir:?}"
            ));
        }
        let game_dir = game
            .resolve_host_game_dir(&vault)
            .map_err(|e| e.to_string())?;
        if matches!(game.storage_mode, GameStorageMode::ExternalReference { .. }) {
            ensure_source_not_overlapping_vault(&game_dir, &vault)?;
            ensure_dir_not_overlapping_existing_games(
                &game_dir,
                Some(&game_id),
                &vault,
                &db.list_games()?,
            )?;
        }
        drop(db);

        lease.announce_patch(&game.title);
        let patch_result = self.isolated_import_manager.run_game_patch(
            &vault,
            self.provider.as_ref(),
            &self.runtime_pack_manager,
            &game_dir,
            req,
            &lease,
        );
        // 暂存由导入器先登记清理。此处将复扫接到同一次确认停止上。
        if patch_result.is_err() && lease.has_tracked_sandbox() {
            let game = game.clone();
            let vault = vault.clone();
            let vault_lock = Arc::clone(&vault_lock);
            let db_write_lock = Arc::clone(&self.db_write_lock);
            let time_source = Arc::clone(&self.time_source);
            lease.cleanup_after_stop(move || {
                let _vault_lock = vault_lock;
                let _guard = db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
                let scanned = (|| {
                    let mut db = VaultDb::open_if_exists(&vault)?
                        .ok_or_else(|| format!("未找到指定的游戏档案：{}", game.game_id))?;
                    update_sentinel_alerts(&vault, &mut db, &game, &time_source.now_utc_rfc3339())
                })();
                if let Err(err) = scanned {
                    eprintln!("补丁沙盒回收后的安全哨兵复扫失败：{err}");
                }
            });
        }
        let patch_result = patch_result?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let scanned_db = (|| {
            let mut db = VaultDb::open_if_exists(&vault)?.ok_or_else(missing_game)?;
            self.scan_and_update_security(&vault, &mut db, &game_id)?;
            Ok::<_, String>(db)
        })();
        let exit_code = match patch_result.exit_code {
            Ok(code) => code,
            Err(err) => {
                let mut detail = format!("{err}；游戏目录可能已被部分修改");
                if let Some(warning) = patch_result.cleanup_warning {
                    detail.push_str(&format!("；{warning}"));
                }
                if let Err(scan_err) = scanned_db {
                    detail.push_str(&format!("；安全哨兵复扫失败：{scan_err}"));
                }
                return Err(detail);
            }
        };
        // 此时补丁已生效。各项复核相互独立，失败不能让调用方误以为应该重打补丁。
        let mut warnings = Vec::new();
        let mut refreshed = match scanned_db {
            Ok(db) => match db
                .get_game(&game_id)
                .and_then(|g| g.ok_or_else(missing_game))
            {
                Ok(profile) => Some((db, profile)),
                Err(err) => {
                    warnings.push(format!("读取补丁后档案失败：{err}"));
                    None
                }
            },
            Err(err) => {
                warnings.push(format!("安全哨兵复扫失败：{err}"));
                None
            }
        };
        let profile = refreshed.as_ref().map_or(&game, |(_, profile)| profile);
        let security_status = match &profile.security_status {
            // 0 表示无法确认条目数，仅作为本次回执的保守状态，不写入档案。
            SecurityStatus::Clean if refreshed.is_none() => {
                SecurityStatus::SuspiciousAlert { count: 0 }
            }
            status => status.clone(),
        };
        let main_exe_exists = patch_main_exe_exists(&game_dir, &profile.exe_relative_path)
            .unwrap_or_else(|err| {
                warnings.push(format!("主程序复核失败：{err}"));
                false
            });
        let (exe_candidates, engine_detection) = match self.scan_folder_for_exe(
            &game_dir.to_string_lossy(),
            main_exe_exists.then_some(&profile.exe_relative_path),
        ) {
            Ok(scan) => {
                if let Some(detection) = &scan.engine_detection
                    && let Some((db, profile)) = &mut refreshed
                    && profile.detected_engine != Some(detection.engine)
                {
                    profile.detected_engine = Some(detection.engine);
                    if let Err(err) = db.update_game(profile) {
                        warnings.push(format!("更新补丁后档案失败：{err}"));
                    }
                }
                (scan.exe_candidates, scan.engine_detection)
            }
            Err(err) => {
                warnings.push(format!("候选程序扫描失败：{err}"));
                (Vec::new(), None)
            }
        };
        Ok(ApplyGamePatchResult {
            game_id,
            exe_candidates,
            engine_detection,
            main_exe_exists,
            security_status,
            post_check_warning: (!warnings.is_empty()).then(|| warnings.join("；")),
            exit_code,
            cleanup_warning: patch_result.cleanup_warning,
        })
    }
}

fn patch_main_exe_exists(game_dir: &Path, relative_path: &str) -> Result<bool, String> {
    let relative = validate_safe_relative_path(relative_path).map_err(|e| e.to_string())?;
    let path = game_dir.join(relative);
    match ensure_no_reparse_points_under_root(game_dir, &path) {
        Ok(()) => {}
        Err(CoreError::ReparsePointDetected { .. }) => return Ok(false),
        Err(err) => return Err(format!("校验补丁后的主程序路径失败：{err}")),
    }
    match fs::symlink_metadata(&path) {
        Ok(meta) => Ok(meta.is_file() && !is_reparse_point_meta(&meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("检查补丁后的主程序失败：{err}")),
    }
}
