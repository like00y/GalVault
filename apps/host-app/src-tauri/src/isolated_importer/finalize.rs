//! 暂存转正、撤销与入库成功后的可选原包清理。

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use galvault_core::engine_detect::detect_game_engine_for_exe;
use galvault_core::{
    CoreError, GameEngineKind, GameProfile, GameStorageMode, LAUNCH_SPEC_FILENAME, LaunchAction,
    LaunchSpec, MAX_AGENT_STATUS_BYTES, SandboxPolicy, SecurityStatus, VaultLayout,
    ensure_child_path, ensure_no_reparse_points_under_root, read_file_limited, read_json_limited,
    validate_game_id, validate_safe_relative_path,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::IsolatedImportManager;
use super::source_args::reject_reparse_points_in_tree;
use super::staging::{
    MAX_STAGE_METADATA_BYTES, PersistedStageMetadata, STAGE_META_FILE_NAME, remove_dir_force,
    resolve_staging_game_dir, validate_staging_id,
};
use crate::cover_archive::{ArchivedCover, archive_cover};
use crate::db::VaultDb;
use crate::pe_icon::{detect_rpg_maker_rtp_in_dir, extract_exe_visuals};

/// 第二阶段：确认主程序并原子转正入库请求 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizeIsolatedImportRequest {
    pub staging_id: String,
    pub title: String,
    pub exe_relative_path: String,
    #[serde(
        default = "SandboxPolicy::recommended_defaults",
        deserialize_with = "SandboxPolicy::deserialize_for_import"
    )]
    pub policy: SandboxPolicy,
    pub tags: Option<Vec<String>>,
    pub cover_image_path: Option<String>,
    pub detected_engine: Option<GameEngineKind>,
    /// 默认 false（原封不动保留原压缩包/安装包；仅当用户显式勾选时在入库成功后删除源文件）
    #[serde(default)]
    pub delete_original_source: bool,
}

/// 游戏已成功入库，同时回传选中源文件的删除结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinalizeIsolatedImportResult {
    #[serde(flatten)]
    pub profile: GameProfile,
    pub source_deleted: bool,
    pub source_delete_warning: Option<String>,
}

impl IsolatedImportManager {
    pub(super) fn finalize_import_internal(
        &self,
        vault: &VaultLayout,
        db: &mut VaultDb,
        req: FinalizeIsolatedImportRequest,
    ) -> Result<FinalizeIsolatedImportResult, String> {
        req.policy.validate().map_err(|e| e.to_string())?;
        validate_staging_id(&req.staging_id)?;
        let _stage = self.reserve_stage(&req.staging_id)?;

        let clean_title = req.title.trim().to_string();
        if clean_title.is_empty() {
            return Err("游戏标题不能为空".to_string());
        }

        let safe_exe_rel = validate_safe_relative_path(&req.exe_relative_path)
            .map_err(|e| format!("主启动程序相对路径不合法：{e}"))?;
        if safe_exe_rel
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(STAGE_META_FILE_NAME))
        {
            return Err("禁止将暂存元数据文件作为主启动程序".into());
        }
        let normalized_exe_rel = safe_exe_rel.to_string_lossy().into_owned();

        let staging_dir = resolve_staging_game_dir(vault, &req.staging_id)?;
        Self::restore_relay_backup_if_needed(vault, &req.staging_id, &staging_dir)?;
        if !staging_dir.is_dir() {
            return Err(format!(
                "未找到待确认的隔离拆包暂存目录（stagingId={}），可能已超时或已被取消",
                req.staging_id
            ));
        }

        reject_reparse_points_in_tree(&staging_dir)?;

        let staged_exe_raw = staging_dir.join(&safe_exe_rel);
        ensure_no_reparse_points_under_root(&staging_dir, &staged_exe_raw)
            .map_err(|e| format!("安全拦截：主启动程序路径包含重解析点：{e}"))?;
        let staged_exe_path = ensure_child_path(&staging_dir, &staged_exe_raw)
            .map_err(|e| format!("主启动程序路径越出暂存目录边界：{e}"))?;
        if staged_exe_path
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(STAGE_META_FILE_NAME))
        {
            return Err("禁止将暂存元数据文件作为主启动程序".into());
        }
        if !staged_exe_path.is_file() {
            return Err(format!(
                "在隔离拆包产物中未找到指定的主启动程序：{:?}",
                normalized_exe_rel
            ));
        }

        let tags = sanitize_tags(req.tags.unwrap_or_default());

        let stage_meta = self.load_stage_metadata(&staging_dir, &req.staging_id)?;
        let detected_rtp = stage_meta
            .detected_rtp
            .or_else(|| detect_rpg_maker_rtp_in_dir(&staging_dir, 3));
        let detected_engine = match req.detected_engine {
            Some(engine) => Some(engine),
            None => detect_game_engine_for_exe(&staging_dir, Some(&normalized_exe_rel))
                .map_err(|e| format!("静态识别暂存游戏引擎失败：{e}"))?
                .map(|result| result.engine),
        };

        let uuid_hex = Uuid::new_v4().simple().to_string();
        let game_id = format!("game_{}", &uuid_hex[..12]);
        validate_game_id(&game_id).map_err(|e| e.to_string())?;

        let final_game_dir = vault.game_dir(&game_id).map_err(|e| e.to_string())?;
        if final_game_dir.exists() {
            return Err(format!("目标正式游戏目录已存在：{:?}", final_game_dir));
        }

        let cover = archive_cover(vault, &game_id, req.cover_image_path.as_deref())?;
        fs::rename(&staging_dir, &final_game_dir).map_err(|e| {
            format!(
                "将隔离暂存目录 {:?} 原子转正为 {:?} 失败：{e}",
                staging_dir, final_game_dir
            )
        })?;

        let mut created_dirs = Vec::new();
        let initialized = vault.init_game_profile_dirs_with(&game_id, |dir| {
            fs::create_dir(dir)?;
            created_dirs.push(dir.to_owned());
            Ok(())
        });
        let rollback = |mut error: String| {
            // 只逆序移除自己建成的空目录，遇到新内容或清理错误仍继续回迁。
            for dir in created_dirs.iter().rev() {
                if let Err(err) = ensure_no_reparse_points_under_root(vault.root(), dir) {
                    error.push_str(&format!("；无法安全清理档案目录 {}：{err}", dir.display()));
                } else if let Err(err) = fs::remove_dir(dir)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    error.push_str(&format!("；清理档案目录 {} 失败：{err}", dir.display()));
                }
            }
            if let Err(err) = fs::rename(&final_game_dir, &staging_dir) {
                self.forget_stage(&req.staging_id);
                error.push_str(&format!(
                    "；回迁至暂存目录 {} 失败：{err}，游戏文件实际滞留在 {}",
                    staging_dir.display(),
                    final_game_dir.display()
                ));
            }
            error
        };
        initialized.map_err(|err| rollback(format!("初始化游戏专属档案仓失败：{err}")))?;

        let final_host_exe = final_game_dir.join(&safe_exe_rel);
        let visuals = extract_exe_visuals(&final_host_exe).unwrap_or_default();

        let created_at = self.time_source.now_utc_rfc3339();
        let draft_profile = GameProfile {
            game_id: game_id.clone(),
            serial_code: "GV-000".to_string(),
            title: clean_title,
            storage_mode: GameStorageMode::ManagedInVault,
            exe_relative_path: normalized_exe_rel,
            cover_image_path: cover.as_ref().map(ArchivedCover::path),
            icon_png_base64: visuals.icon_png_base64,
            theme_color_hex: visuals.theme_color_hex,
            tags,
            is_favorite: false,
            policy: req.policy,
            detected_rtp,
            play_status: Default::default(),
            notes: None,
            detected_engine,
            total_play_seconds: 0,
            last_played_at: None,
            created_at,
            security_status: SecurityStatus::Clean,
        };

        let inserted = db
            .insert_game_with_next_serial(draft_profile)
            .map_err(rollback)?;
        if let Some(cover) = cover {
            cover.commit();
        }

        if let Err(err) = fs::remove_file(final_game_dir.join(STAGE_META_FILE_NAME))
            && err.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("清理已入库游戏的暂存标记失败：{err}");
        }

        self.forget_stage(&req.staging_id);

        // 仅在入库成功且用户勾选删除时处理授权清单，旧暂存不能从复制记录推断授权。
        let source_delete_warning = req
            .delete_original_source
            .then(|| delete_original_source_safely(&stage_meta, vault))
            .and_then(Result::err);
        Ok(FinalizeIsolatedImportResult {
            profile: inserted,
            source_deleted: req.delete_original_source && source_delete_warning.is_none(),
            source_delete_warning,
        })
    }

    fn forget_stage(&self, staging_id: &str) {
        self.staged_records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(staging_id);
    }

    pub(super) fn cancel_import_internal(
        &self,
        vault: &VaultLayout,
        staging_id: &str,
    ) -> Result<(), String> {
        validate_staging_id(staging_id)?;
        let _stage = self.reserve_stage(staging_id)?;
        let profiles_dir = vault.profiles_dir();
        let profiles_exist = profiles_dir
            .try_exists()
            .map_err(|e| format!("检查隔离输入暂存根目录 {:?} 失败：{e}", profiles_dir))?;

        self.forget_stage(staging_id);
        let staging_dir = resolve_staging_game_dir(vault, staging_id)?;
        Self::restore_relay_backup_if_needed(vault, staging_id, &staging_dir)?;
        if staging_dir
            .try_exists()
            .map_err(|e| format!("检查暂存目录失败：{e}"))?
        {
            Self::verify_stage_identity(&staging_dir, staging_id)
                .map_err(|e| format!("安全拦截：拒绝清理暂存目录 {staging_dir:?}：{e}"))?;
            remove_dir_force(&staging_dir)
                .map_err(|e| format!("清理隔离拆包暂存目录 {:?} 失败：{e}", staging_dir))?;
        }
        if profiles_exist {
            let raw_import_work_dir = profiles_dir.join(format!("_import_{staging_id}"));
            ensure_no_reparse_points_under_root(vault.root(), &raw_import_work_dir)
                .map_err(|e| format!("安全拦截：临时导入档案目录包含重解析点：{e}"))?;
            let import_work_dir = ensure_child_path(&profiles_dir, &raw_import_work_dir)
                .map_err(|e| format!("校验临时导入档案目录边界失败：{e}"))?;
            if Self::owns_import_work_dir(&import_work_dir, staging_id) {
                remove_dir_force(&import_work_dir)
                    .map_err(|e| format!("清理隔离输入暂存目录 {:?} 失败：{e}", import_work_dir))?;
            }
        }

        Ok(())
    }

    // 发布前工作目录通常已清理。重试只能凭本目录的只读导入指令判定归属。
    pub(crate) fn owns_import_work_dir(dir: &Path, staging_id: &str) -> bool {
        let path = dir.join("spec").join(LAUNCH_SPEC_FILENAME);
        ensure_no_reparse_points_under_root(dir, &path).is_ok()
            && read_json_limited::<LaunchSpec>(&path, MAX_AGENT_STATUS_BYTES, "复核导入指令")
                .is_ok_and(|spec| {
                    spec.game_id == format!("import_{staging_id}")
                        && matches!(
                            spec.action,
                            LaunchAction::ExtractArchive { .. } | LaunchAction::RunInstaller { .. }
                        )
                        && spec.validate().is_ok()
                })
    }

    pub(super) fn load_stage_metadata(
        &self,
        staging_dir: &Path,
        staging_id: &str,
    ) -> Result<PersistedStageMetadata, String> {
        let disk = Self::verify_stage_identity(staging_dir, staging_id)?;
        if self
            .staged_records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(staging_id)
            .is_some_and(|cached| cached != &disk)
        {
            return Err("暂存元数据与当前会话记录不符，已中止入库与删源".into());
        }
        Ok(disk)
    }

    /// 接力和删除前只认磁盘标识，进程内的旧记录不能证明当前目录仍属于该任务。
    pub(crate) fn verify_stage_identity(
        staging_dir: &Path,
        staging_id: &str,
    ) -> Result<PersistedStageMetadata, String> {
        let path = staging_dir.join(STAGE_META_FILE_NAME);
        ensure_no_reparse_points_under_root(staging_dir, &path).map_err(|e| e.to_string())?;
        let bytes =
            read_file_limited(&path, MAX_STAGE_METADATA_BYTES).map_err(|err| match err {
                CoreError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                    format!("暂存元数据文件不存在：{}", path.display())
                }
                CoreError::FileTooLarge { .. } => format!(
                    "暂存元数据超过上限 {MAX_STAGE_METADATA_BYTES} 字节：{}",
                    path.display()
                ),
                err => format!("读取暂存元数据失败：{err}"),
            })?;
        let meta: PersistedStageMetadata = serde_json::from_slice(&bytes)
            .map_err(|err| format!("暂存元数据 JSON 损坏或格式无效：{err}"))?;
        if meta.staging_id != staging_id {
            return Err(format!(
                "暂存元数据的会话标识不匹配（期望 {staging_id}，实际 {}）",
                meta.staging_id
            ));
        }
        Ok(meta)
    }
}

pub(crate) fn sanitize_tags(raw_tags: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut clean = Vec::new();
    for tag in raw_tags {
        let trimmed = tag.trim().to_string();
        if !trimmed.is_empty() && seen.insert(trimmed.to_lowercase()) {
            clean.push(trimmed);
        }
    }
    clean
}

/// 旧记录可能授权了全部分卷，转正时仍需与用户选择和实际复制记录取交集。
fn delete_original_source_safely(
    meta: &PersistedStageMetadata,
    vault: &VaultLayout,
) -> Result<(), String> {
    let file = meta
        .copied_source_files
        .iter()
        .find(|file| {
            file.path == Path::new(&meta.source_path) && meta.deletable_source_files.contains(file)
        })
        .ok_or("暂存记录缺少匹配的源文件删除授权，已保留原包")?;
    if !galvault_core::paths_overlap(vault.root(), &file.path).is_ok_and(|overlap| !overlap) {
        return Err(format!(
            "源文件 {:?} 未通过保险库路径检查，已保留",
            file.path
        ));
    }
    file.remove_if_unchanged(&file.path)
        .map_err(|err| format!("全部 1 个源文件均未删除：{err}"))
}

#[cfg(test)]
#[test]
fn cancel_import_reports_io_error_when_checking_profiles_dir() {
    // 构造元数据读取必然返回 I/O 错误的路径，避免依赖测试账号的目录权限。
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("invalid\0");
    let vault: VaultLayout =
        serde_json::from_value(serde_json::json!({ "vaultRoot": root })).unwrap();
    let err = IsolatedImportManager::new()
        .cancel_import(&vault, "test-cleanup")
        .unwrap_err();
    assert!(err.contains("检查隔离输入暂存根目录"), "{err}");
}
