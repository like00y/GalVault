//! 快照与外部存档、哨兵告警、可疑文件清理及安全回滚。

use std::path::Path;

use galvault_core::{
    GameProfile, SecurityAlert, SnapshotKind, SnapshotMeta, SuspiciousFileEntry, VaultLayout,
    validate_game_id,
};

use super::GalVaultService;
use crate::db::VaultDb;
use crate::sentinel::{
    AlertRollbackResult, ShredResult, scan_game_alerts, scan_game_suspicious_files, shred_error,
    shred_game_suspicious_files,
};
use crate::snapshot_manager::{
    ImportExternalSaveRequest, ImportExternalSaveResult, READ_ONLY_LOCAL_RESTORE,
    SnapshotExportResult, check_game_snapshot, create_snapshot_in_vault, delete_snapshot_in_vault,
    export_snapshot, import_save, migrate_legacy_snapshots_if_needed, restore_game_snapshot,
    stored_snapshot_path, validate_snapshot_id,
};

impl GalVaultService {
    // =========================================================================
    // 12 ~ 16: 存档快照时光机（列表 / 手动创建 / 自动创建滚动淘汰 / 安全回滚 / 删除）与安全告警列表
    // =========================================================================

    /// 只有取得游戏独占许可后才迁移旧目录。忙碌时仅查询已登记的快照。
    pub fn list_snapshots(&self, game_id: &str) -> Result<Vec<SnapshotMeta>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let permit = self.reserve_game_operation(game_id).ok();
        let (vault, _vault_lock) = self.pin_current_vault();
        let Some(db) = VaultDb::open_read_only(&vault)? else {
            return Ok(Vec::new());
        };
        if permit.is_some() {
            migrate_legacy_snapshots_if_needed(&vault, game_id)?;
        }
        db.list_snapshots(game_id)
    }

    /// 创建一份手动备注快照（`SnapshotKind::Manual`，永久保留，绝不被自动淘汰逻辑误删）。
    pub fn create_manual_snapshot(
        &self,
        game_id: &str,
        note: Option<String>,
    ) -> Result<SnapshotMeta, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        if self.game_sandbox_busy(Some(game_id)) {
            return Err(format!(
                "游戏 [{game_id}] 正在启动、运行或结算，无法执行手动快照独占操作"
            ));
        }
        let _game_operation = self.reserve_game_operation(game_id)?;
        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        if db.get_game(game_id)?.is_none() {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        }

        let created_at = self.time_source.now_utc_rfc3339();
        create_snapshot_in_vault(
            &vault,
            &mut db,
            game_id,
            SnapshotKind::Manual,
            note,
            created_at,
        )
    }

    /// 创建一份退出自动快照（`SnapshotKind::Auto`），并在超出 10 份上限时按从旧到新滚动清理最旧自动快照。
    pub fn create_auto_snapshot(
        &self,
        game_id: &str,
        note: Option<String>,
    ) -> Result<SnapshotMeta, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let _operation = self.reserve_game_operation(game_id)?;
        let (vault, _vault_lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        if db.get_game(game_id)?.is_none() {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        }

        let created_at = self.time_source.now_utc_rfc3339();
        create_snapshot_in_vault(
            &vault,
            &mut db,
            game_id,
            SnapshotKind::Auto,
            note,
            created_at,
        )
    }

    pub fn export_game_snapshot(
        &self,
        game_id: &str,
        snapshot_id: Option<String>,
        dest_zip_path: String,
    ) -> Result<SnapshotExportResult, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let _operation = self.reserve_game_operation(game_id)?;
        let (vault, _vault_lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;
        let source = if let Some(id) = snapshot_id.as_deref() {
            validate_snapshot_id(id)?;
            let record = db
                .get_snapshot_with_sha256(game_id, id)?
                .ok_or_else(|| format!("未找到游戏 [{game_id}] 下的指定快照：{id}"))?;
            migrate_legacy_snapshots_if_needed(&vault, game_id)?;
            Some(record)
        } else {
            None
        };
        export_snapshot(
            &vault,
            &game,
            source.as_ref().map(|(snap, sha)| (snap, sha.as_str())),
            Path::new(&dest_zip_path),
        )
    }

    pub fn import_external_save(
        &self,
        req: ImportExternalSaveRequest,
    ) -> Result<ImportExternalSaveResult, String> {
        let game_id = &req.game_id;
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let _operation = self.reserve_game_operation(game_id)?;
        let (vault, _vault_lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;
        import_save(
            &vault,
            &mut db,
            &game,
            &req,
            self.time_source.now_utc_rfc3339(),
            |db| {
                update_sentinel_alerts(&vault, db, &game, &self.time_source.now_utc_rfc3339())
                    .map(|_| ())
            },
        )
    }

    /// 一键安全回滚至指定存档快照（运行中拒绝回滚；防 Zip-Slip 预解压校验通过后原子替换 `Saves` 与 `Registry`）。
    pub fn restore_snapshot(
        &self,
        game_id: &str,
        snapshot_id: &str,
    ) -> Result<SnapshotMeta, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        validate_snapshot_id(snapshot_id)?;

        let _game_operation = self.reserve_game_operation(game_id)?;

        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;
        migrate_legacy_snapshots_if_needed(&vault, game_id)?;
        let Some((snap, expected_sha256)) = db.get_snapshot_with_sha256(game_id, snapshot_id)?
        else {
            return Err(format!(
                "未找到游戏 [{game_id}] 下的指定快照：{snapshot_id}"
            ));
        };

        let zip_path = stored_snapshot_path(&vault, &snap)?;
        restore_game_snapshot(
            &vault,
            game_id,
            Some(&game),
            &zip_path,
            Some(&expected_sha256),
            true,
            || {
                update_sentinel_alerts(&vault, &mut db, &game, &self.time_source.now_utc_rfc3339())
                    .map(|_| ())
            },
        )?;
        Ok(snap)
    }

    /// 删除指定游戏的单份存档快照（同步清理磁盘 `.zip` 与 SQLite 记录）。
    pub fn delete_snapshot(&self, game_id: &str, snapshot_id: &str) -> Result<(), String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        validate_snapshot_id(snapshot_id)?;

        let _game_operation = self.reserve_game_operation(game_id)?;
        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        delete_snapshot_in_vault(&vault, &mut db, game_id, snapshot_id)
    }

    /// 列出安全审计告警记录（默认返回全部或按 `only_unresolved` 过滤；未建库时返回空数组）。
    pub fn list_security_alerts(
        &self,
        only_unresolved: Option<bool>,
    ) -> Result<Vec<SecurityAlert>, String> {
        let (vault, _vault_lock) = self.pin_current_vault();
        let Some(db) = VaultDb::open_if_exists(&vault)? else {
            return Ok(Vec::new());
        };
        db.list_security_alerts(only_unresolved.unwrap_or(false))
    }

    // =========================================================================
    // 安全哨兵三大主动处置能力与宿主机电源休眠刷盘保护
    // =========================================================================

    /// 游戏空闲时主动扫描整个单游戏档案仓和已声明的本体存档子目录，
    /// 并同步更新数据库告警记录与 `GameProfile.security_status`。
    pub fn scan_game_sentinel(&self, game_id: &str) -> Result<Option<SecurityAlert>, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;
        let _operation = self.reserve_game_operation(game_id)?;
        let (vault, _vault_lock) = self.pin_current_vault();
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;
        cleanup_and_update_sentinel_alerts(
            &vault,
            &mut db,
            &game,
            &self.time_source.now_utc_rfc3339(),
        )
        .map(|(alert, _)| alert)
    }

    pub(super) fn scan_and_update_security(
        &self,
        vault: &VaultLayout,
        db: &mut VaultDb,
        game_id: &str,
    ) -> Result<(Option<SecurityAlert>, usize), String> {
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;
        update_sentinel_alerts(vault, db, &game, &self.time_source.now_utc_rfc3339())
    }

    /// 粉碎档案仓、截图中转仓和已声明的本体存档目录中的可疑文件，复扫干净后解除告警。
    pub fn quarantine_shred_suspicious_files(&self, game_id: &str) -> Result<ShredResult, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;

        let _game_operation = self.reserve_game_operation(game_id)?;

        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;

        let mut shredded_files = Vec::new();
        let shredded = shred_game_suspicious_files(&vault, &game, &mut shredded_files);
        // 即使中途清理失败也要复扫并保存剩余告警，且不能用复扫错误覆盖已处理列表。
        let verified = (|| {
            let detected_at = self.time_source.now_utc_rfc3339();
            let scan = scan_game_alerts(&vault, &game, &detected_at)?;
            let residual = scan.verify_shred();
            let (_, count) = record_sentinel_entries(&mut db, &game, scan.entries, &detected_at)?;
            residual.map(|()| count)
        })();
        let resolved_alert_count = match (shredded, verified) {
            (Ok(()), Ok(count)) => count,
            (cleanup, check) => {
                let message = cleanup
                    .err()
                    .into_iter()
                    .chain(check.err())
                    .collect::<Vec<_>>()
                    .join("。");
                return Err(shred_error(message, &shredded_files));
            }
        };

        let updated_profile = db
            .get_game(game_id)?
            .ok_or_else(|| format!("刷新游戏 [{game_id}] 状态时未找到档案记录"))?;

        Ok(ShredResult {
            game_id: game_id.to_string(),
            shredded_files,
            resolved_alert_count,
            updated_profile,
        })
    }

    /// 「回滚至上一份干净快照」：
    /// - 若指定 `snapshot_id`，严格核验该快照 ZIP 内不含任何可疑扩展名文件后执行回滚；
    /// - 若未指定 `snapshot_id`，按时间倒序遍历该游戏历史快照，自动挑选最新一份干净快照执行回滚。
    ///
    /// 回滚清空带毒存档并恢复干净存档与注册表后，将该游戏未解决告警标为 `resolved = true` 并恢复 `security_status`。
    pub fn rollback_alert_to_clean_snapshot(
        &self,
        game_id: &str,
        snapshot_id: Option<&str>,
    ) -> Result<AlertRollbackResult, String> {
        validate_game_id(game_id).map_err(|e| e.to_string())?;

        let _game_operation = self.reserve_game_operation(game_id)?;

        let normalized_sid = snapshot_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(sid) = normalized_sid {
            validate_snapshot_id(sid)?;
        }

        let vault = self.current_vault_layout()?;
        let _guard = self.db_write_lock.lock().unwrap_or_else(|e| e.into_inner());

        let Some(mut db) = VaultDb::open_if_exists(&vault)? else {
            return Err(format!("未找到指定的游戏档案：{game_id}"));
        };
        let game = db
            .get_game(game_id)?
            .ok_or_else(|| format!("未找到指定的游戏档案：{game_id}"))?;
        migrate_legacy_snapshots_if_needed(&vault, game_id)?;

        let (chosen_snap, chosen_zip_path, chosen_sha256) = if let Some(sid) = normalized_sid {
            let (snap, expected_sha) = db
                .get_snapshot_with_sha256(game_id, sid)?
                .ok_or_else(|| format!("未找到游戏 [{game_id}] 下的指定快照：{sid}"))?;
            let path = stored_snapshot_path(&vault, &snap)?;
            (snap, path, expected_sha)
        } else {
            let all_snaps = db.list_snapshots_with_sha256(game_id)?;
            if all_snaps.is_empty() {
                return Err(
                    "该游戏尚无任何历史存档快照可供回滚，请使用一键粉碎可疑文件".to_string()
                );
            }
            let mut reason = "未找到任何完整且符合当前存档策略的干净历史快照";
            let chosen = all_snaps.into_iter().find_map(|(snap, sha)| {
                let path = stored_snapshot_path(&vault, &snap).ok()?;
                match check_game_snapshot(&game, &path, &sha) {
                    Ok(()) => Some((snap, path, sha)),
                    Err(err) => {
                        if err == READ_ONLY_LOCAL_RESTORE {
                            reason = READ_ONLY_LOCAL_RESTORE;
                        }
                        None
                    }
                }
            });
            chosen.ok_or(reason)?
        };

        let mut resolved_alert_count = 0;
        let mut residual_alert = false;
        let restored = restore_game_snapshot(
            &vault,
            game_id,
            Some(&game),
            &chosen_zip_path,
            Some(&chosen_sha256),
            true,
            || {
                let entries =
                    scan_game_suspicious_files(&vault, &game, &self.time_source.now_utc_rfc3339())?;
                if !entries.is_empty() {
                    residual_alert = true;
                    return Err(format!(
                        "回滚后仍检测到 {} 项可疑条目，安全告警未解除",
                        entries.len()
                    ));
                }
                resolved_alert_count = db.resolve_all_game_alerts(game_id)?;
                Ok(())
            },
        );
        if residual_alert && let Err(err) = self.scan_and_update_security(&vault, &mut db, game_id)
        {
            eprintln!("回滚补偿后的安全哨兵复扫失败：{err}");
        }
        restored?;
        let updated_profile = db
            .get_game(game_id)?
            .ok_or_else(|| format!("刷新游戏 [{game_id}] 状态时未找到档案记录"))?;

        Ok(AlertRollbackResult {
            game_id: game_id.to_string(),
            restored_snapshot: chosen_snap,
            resolved_alert_count,
            updated_profile,
        })
    }
}

pub(super) fn cleanup_and_update_sentinel_alerts(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game: &GameProfile,
    detected_at: &str,
) -> Result<(Option<SecurityAlert>, usize), String> {
    let scan = crate::sentinel::cleanup_and_scan_game(vault, game, detected_at)?;
    record_sentinel_entries(db, game, scan.entries, detected_at)
}

/// 仅更新数据库告警，禁止在存档切换的验证回调中清理文件。
pub(super) fn update_sentinel_alerts(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game: &GameProfile,
    detected_at: &str,
) -> Result<(Option<SecurityAlert>, usize), String> {
    let entries = scan_game_suspicious_files(vault, game, detected_at)?;
    record_sentinel_entries(db, game, entries, detected_at)
}

fn record_sentinel_entries(
    db: &mut VaultDb,
    game: &GameProfile,
    entries: Vec<SuspiciousFileEntry>,
    detected_at: &str,
) -> Result<(Option<SecurityAlert>, usize), String> {
    if entries.is_empty() {
        Ok((None, db.resolve_all_game_alerts(&game.game_id)?))
    } else {
        let alert = db.upsert_unresolved_security_alert(&game.game_id, entries, detected_at)?;
        Ok((Some(alert), 0))
    }
}
