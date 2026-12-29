use std::fs::{self, DirEntry, Metadata};
use std::io;
use std::path::{Path, PathBuf};

use galvault_core::{VaultLayout, ensure_no_reparse_points_in_path, is_reparse_point_meta};
use serde::Serialize;
use uuid::Uuid;

use crate::isolated_importer::IsolatedImportManager;
use crate::screenshot_archive::read_dir_if_exists;
use crate::snapshot_manager::remove_dir_all_force;

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultStorageStats {
    pub vault_root: PathBuf,
    pub games_bytes: u64,
    pub profiles_bytes: u64,
    pub snapshots_bytes: u64,
    pub screenshots_bytes: u64,
    pub covers_bytes: u64,
    pub runtime_pack_bytes: u64,
    pub staging_bytes: u64,
    pub other_bytes: u64,
    pub total_bytes: u64,
    pub orphan_staging_count: usize,
    pub orphan_staging_bytes: u64,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrphanStagingCleanup {
    pub removed_count: usize,
    pub reclaimed_bytes: u64,
    pub skipped_count: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StageGroup {
    Dedicated,
    Games,
    Profiles,
    Specs,
    Runtime,
}

impl StageGroup {
    fn staging_id(self, name: &str) -> Option<&str> {
        let import_id = |prefix| {
            name.strip_prefix(prefix)
                .filter(|id| id.len() == 12 && id.bytes().all(|ch| ch.is_ascii_hexdigit()))
        };
        match self {
            // 当前任务均在各自的子仓暂存。Staging 只统计占用。
            Self::Dedicated => None,
            Self::Games => import_id("_staging_").or_else(|| import_id("_import_output_")),
            Self::Profiles => import_id("_import_"),
            Self::Specs => name.strip_prefix("_patch_").filter(|id| is_job_uuid(id)),
            Self::Runtime if name == "downloads" => Some(name),
            Self::Runtime => name
                .strip_prefix("install-")
                .or_else(|| name.strip_prefix("import-"))
                .filter(|id| is_job_uuid(id)),
        }
    }
}

fn is_job_uuid(id: &str) -> bool {
    id.len() == 36
        && Uuid::parse_str(id).is_ok_and(|uuid| {
            uuid.get_version() == Some(uuid::Version::Random)
                && uuid.get_variant() == uuid::Variant::RFC4122
        })
}

/// 已取得保险库独占锁。仅处理清单能确认归属的解压任务，不清理其他文件。
pub(crate) fn cleanup_orphan_passwords(vault: &VaultLayout) {
    use galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME;
    use galvault_core::{
        LAUNCH_SPEC_FILENAME, LaunchAction, LaunchSpec, MAX_AGENT_STATUS_BYTES, read_json_limited,
    };

    for (root, group) in [
        (vault.profiles_dir(), StageGroup::Profiles),
        (vault.specs_root(), StageGroup::Specs),
    ] {
        if ensure_no_reparse_points_in_path(&root).is_err() {
            continue;
        }
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| group.staging_id(s)) else {
                continue;
            };
            let dir = entry.path().join("spec");
            let spec_path = dir.join(LAUNCH_SPEC_FILENAME);
            if ensure_no_reparse_points_in_path(&spec_path).is_err() {
                continue;
            }
            let Ok(spec) =
                read_json_limited::<LaunchSpec>(&spec_path, MAX_AGENT_STATUS_BYTES, "复核解压指令")
            else {
                continue;
            };
            let owned = match &spec.action {
                LaunchAction::ExtractArchive {
                    password_file: Some(_),
                    ..
                } => group == StageGroup::Profiles && spec.game_id == format!("import_{id}"),
                LaunchAction::PatchArchive {
                    password_file: Some(_),
                    ..
                } => group == StageGroup::Specs && spec.session_nonce == id,
                _ => false,
            };
            if owned
                && spec.validate().is_ok()
                && let Err(err) = crate::isolated_importer::password::remove_password(
                    &dir.join(ARCHIVE_PASSWORD_FILENAME),
                )
            {
                eprintln!("启动时清理残留解压密码失败：{err}");
            }
        }
    }
}

#[derive(Default)]
struct TreeUsage {
    bytes: u64,
    has_reparse: bool,
}

fn tree_usage(
    path: &Path,
    meta: &Metadata,
    ignore_at_root: impl Fn(&str) -> bool,
) -> Result<TreeUsage, String> {
    if is_reparse_point_meta(meta) {
        return Ok(TreeUsage {
            bytes: 0,
            has_reparse: true,
        });
    }
    if !meta.is_dir() {
        return Ok(TreeUsage {
            bytes: if meta.is_file() { meta.len() } else { 0 },
            has_reparse: false,
        });
    }
    let mut usage = TreeUsage::default();
    let mut pending = vec![(path.to_path_buf(), true)];
    while let Some((directory, is_root)) = pending.pop() {
        for entry in read_dir_if_exists(&directory)?.into_iter().flatten() {
            let (entry, meta) = entry_with_metadata(entry)?;
            if is_root && ignore_at_root(&entry.file_name().to_string_lossy().to_ascii_lowercase())
            {
                continue;
            }
            if is_reparse_point_meta(&meta) {
                usage.has_reparse = true;
            } else if meta.is_dir() {
                pending.push((entry.path(), false));
            } else if meta.is_file() {
                usage.bytes = usage.bytes.saturating_add(meta.len());
            }
        }
    }
    Ok(usage)
}

fn entry_with_metadata(entry: io::Result<DirEntry>) -> Result<(DirEntry, Metadata), String> {
    let entry = entry.map_err(|e| format!("读取保险库目录项失败：{e}"))?;
    let meta = entry
        .metadata()
        .map_err(|e| format!("读取保险库条目 {:?} 失败：{e}", entry.path()))?;
    Ok((entry, meta))
}

fn canonical_vault_root(vault: &VaultLayout) -> Result<Option<PathBuf>, String> {
    ensure_no_reparse_points_in_path(vault.root()).map_err(|e| e.to_string())?;
    match fs::canonicalize(vault.root()) {
        // Windows 的扩展路径保留目录枚举发现的尾部空格和句点。
        Ok(root) if root.is_dir() => Ok(Some(root)),
        Ok(_) => Err("保险库根路径必须是目录".into()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("检查保险库根目录失败：{err}")),
    }
}

#[derive(Default)]
struct StagingScan {
    bytes: u64,
    skipped: usize,
    orphans: Vec<(PathBuf, u64)>,
}

// 仅用于已通过 StageGroup 名称和位置筛选的候选。用磁盘原名中的 ID 精确核对。
fn staging_identity_matches(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    match name.rsplit_once('_') {
        Some((prefix, id)) if prefix.eq_ignore_ascii_case("_staging") => {
            IsolatedImportManager::verify_stage_identity(path, id).is_ok()
        }
        Some((prefix, id)) if prefix.eq_ignore_ascii_case("_import") => {
            IsolatedImportManager::owns_import_work_dir(path, id)
        }
        _ => true,
    }
}

fn scan_staging(
    root: &Path,
    active: &[String],
    game_ids: &[String],
) -> Result<StagingScan, String> {
    let mut scan = StagingScan::default();
    for (group, dir) in [
        (StageGroup::Dedicated, root.join("Staging")),
        (StageGroup::Games, root.join("Games")),
        (StageGroup::Profiles, root.join("Profiles")),
        (StageGroup::Specs, root.join("Specs")),
        (
            StageGroup::Runtime,
            root.join("RuntimePack").join(".staging"),
        ),
    ] {
        if group == StageGroup::Runtime
            && fs::symlink_metadata(root.join("RuntimePack"))
                .is_ok_and(|meta| is_reparse_point_meta(&meta))
        {
            continue;
        }
        match fs::symlink_metadata(&dir) {
            Ok(meta) if is_reparse_point_meta(&meta) => {
                scan.skipped += 1;
                continue;
            }
            Ok(meta) if !meta.is_dir() => {
                if group == StageGroup::Runtime && meta.is_file() {
                    scan.bytes = scan.bytes.saturating_add(meta.len());
                    scan.skipped += 1;
                }
                continue;
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("检查暂存根目录 {dir:?} 失败：{err}")),
        }
        for entry in read_dir_if_exists(&dir)?.into_iter().flatten() {
            let (entry, meta) = entry_with_metadata(entry)?;
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let staging_id = group.staging_id(&name);
            if staging_id.is_none() && !matches!(group, StageGroup::Dedicated | StageGroup::Runtime)
            {
                continue;
            }
            if matches!(
                group,
                StageGroup::Games | StageGroup::Profiles | StageGroup::Specs
            ) && game_ids.iter().any(|id| id.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            let path = entry.path();
            let usage = tree_usage(&path, &meta, |_| false)?;
            scan.bytes = scan.bytes.saturating_add(usage.bytes);
            let active_stage = staging_id
                .is_some_and(|stage| active.iter().any(|id| stage.eq_ignore_ascii_case(id)));
            if staging_id.is_some() && meta.is_dir() && !usage.has_reparse && !active_stage {
                scan.orphans.push((path, usage.bytes));
            } else {
                scan.skipped += 1;
            }
        }
    }
    Ok(scan)
}

pub(crate) fn storage_stats(
    vault: &VaultLayout,
    active: &[String],
    game_ids: &[String],
) -> Result<VaultStorageStats, String> {
    let mut stats = VaultStorageStats {
        vault_root: vault.root().to_path_buf(),
        ..Default::default()
    };
    let Some(root) = canonical_vault_root(vault)? else {
        return Ok(stats);
    };
    for entry in read_dir_if_exists(&root)?.into_iter().flatten() {
        let (entry, meta) = entry_with_metadata(entry)?;
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let (category, staging_group) = match name.as_str() {
            "games" => (&mut stats.games_bytes, Some(StageGroup::Games)),
            "profiles" => (&mut stats.profiles_bytes, Some(StageGroup::Profiles)),
            "snapshots" => (&mut stats.snapshots_bytes, None),
            "screenshots" => (&mut stats.screenshots_bytes, None),
            "covers" => (&mut stats.covers_bytes, None),
            "runtimepack" => (&mut stats.runtime_pack_bytes, None),
            "specs" => (&mut stats.other_bytes, Some(StageGroup::Specs)),
            "staging" if meta.is_dir() => continue,
            "staging" => (&mut stats.staging_bytes, None),
            _ => (&mut stats.other_bytes, None),
        };
        let usage = tree_usage(&entry.path(), &meta, |child| {
            (name == "runtimepack" && child == ".staging")
                || staging_group.is_some_and(|g| {
                    g.staging_id(child).is_some()
                        && !game_ids.iter().any(|id| id.eq_ignore_ascii_case(child))
                })
        })?;
        *category = category.saturating_add(usage.bytes);
        stats.total_bytes = stats.total_bytes.saturating_add(usage.bytes);
    }
    let mut staging = scan_staging(&root, active, game_ids)?;
    staging
        .orphans
        .retain(|(path, _)| staging_identity_matches(path));
    stats.staging_bytes = stats.staging_bytes.saturating_add(staging.bytes);
    stats.total_bytes = stats.total_bytes.saturating_add(staging.bytes);
    stats.orphan_staging_count = staging.orphans.len();
    stats.orphan_staging_bytes = staging.orphans.iter().map(|(_, bytes)| bytes).sum();
    Ok(stats)
}

pub(crate) fn cleanup_staging(
    vault: &VaultLayout,
    active: &[String],
    game_ids: &[String],
) -> Result<OrphanStagingCleanup, String> {
    let Some(root) = canonical_vault_root(vault)? else {
        return Ok(OrphanStagingCleanup::default());
    };
    let staging = scan_staging(&root, active, game_ids)?;
    let mut result = OrphanStagingCleanup {
        skipped_count: staging.skipped,
        ..Default::default()
    };
    for (path, bytes) in staging.orphans {
        ensure_no_reparse_points_in_path(&path).map_err(|e| e.to_string())?;
        if !staging_identity_matches(&path) {
            result.skipped_count += 1;
            continue;
        }
        match remove_dir_all_force(&path) {
            Ok(()) => {
                result.removed_count += 1;
                result.reclaimed_bytes = result.reclaimed_bytes.saturating_add(bytes);
            }
            Err(err) => {
                result.skipped_count += 1;
                eprintln!("清理孤立暂存 {path:?} 失败：{err}");
            }
        }
    }
    Ok(result)
}
