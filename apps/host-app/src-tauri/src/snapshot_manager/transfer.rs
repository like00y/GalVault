//! 外部存档导入与本机 ZIP 导出。导入前先检查来源并创建手动保护快照。

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf, Prefix};

use galvault_core::{
    CoreError, GameProfile, SnapshotKind, SnapshotMeta, VaultLayout,
    ensure_no_reparse_points_in_path, ensure_no_reparse_points_under_root, is_reparse_point_meta,
    paths_overlap, sanitize_local_save_subdir, validate_safe_relative_path,
};
use uuid::Uuid;

use super::migration_create::{
    create_snapshot, declared_snapshot_roots, move_snapshot_exclusive, preflight_legacy_zip,
    snapshot_local_roots, write_profile_zip_with_limits,
};
use super::restore_swap::{
    SaveDirSwap, SaveZipEntry, TempSaveTree, copy_save_entry, extract_save_entry,
    open_verified_snapshot, relative_suffix, switch_save_dirs,
};
use super::{
    ExternalSaveTargetSlot, ImportExternalSaveRequest, ImportExternalSaveResult, SaveBudget,
    SaveLimits, SnapshotExportResult, checked_child, checked_child_path, declared_local_dirs,
    is_zip_path, open_save_file, optional_directory, path_to_slash_string, raw_game_root,
};
use crate::db::VaultDb;
use crate::sentinel::{check_save_entry, check_zip_save_entry, open_save_zip};

/// 核验本地磁盘路径。拒绝网络共享也可防止经本机共享路径绕过保险库边界。
fn check_host_save_path(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("存档路径必须为宿主机绝对路径：{path:?}"));
    }
    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                if !is_local_drive(drive) {
                    return Err(format!("存档路径必须位于宿主机本地磁盘：{path:?}"));
                }
            }
            _ => return Err(format!("不支持此宿主机存档路径：{path:?}")),
        },
        _ => return Err(format!("不支持此宿主机存档路径：{path:?}")),
    }
    for component in path.components() {
        if let Component::Normal(name) = component {
            let name = name.to_str().ok_or("存档路径包含非法字符")?;
            validate_safe_relative_path(name).map_err(|e| e.to_string())?;
        }
    }
    ensure_no_reparse_points_in_path(path).map_err(|e| e.to_string())
}

#[allow(unsafe_code)]
fn is_local_drive(drive: u8) -> bool {
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;
    use windows::core::PCWSTR;

    let root = [u16::from(drive), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: 固定长度的盘符根路径以 NUL 结尾，缓冲区覆盖系统调用。
    let kind = unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) };
    // DRIVE_REMOVABLE、DRIVE_FIXED、DRIVE_CDROM、DRIVE_RAMDISK。
    matches!(kind, 2 | 3 | 5 | 6)
}

pub(crate) fn stored_snapshot_path(
    vault: &VaultLayout,
    snapshot: &SnapshotMeta,
) -> Result<PathBuf, String> {
    let root = vault
        .game_snapshots_dir(&snapshot.game_id)
        .map_err(|e| e.to_string())?;
    let name = validate_safe_relative_path(&snapshot.file_name).map_err(|e| e.to_string())?;
    if name.components().count() != 1 || !is_zip_path(&name) {
        return Err(format!("快照文件名不安全：{name:?}"));
    }
    checked_child(&root, &name)
}

pub(crate) fn export_snapshot(
    vault: &VaultLayout,
    game: &GameProfile,
    source: Option<(&SnapshotMeta, &str)>,
    dest: &Path,
) -> Result<SnapshotExportResult, String> {
    check_host_save_path(dest)?;
    if !is_zip_path(dest) {
        return Err("快照导出目标必须是 .zip 文件".to_string());
    }
    let parent = dest.parent().ok_or("快照导出目标缺少父目录")?;
    if !optional_directory(parent)? {
        return Err(format!("快照导出目标父目录不存在：{parent:?}"));
    }
    let name = dest.file_name().ok_or("快照导出目标缺少文件名")?;
    let dest = checked_child(parent, Path::new(name))?;
    if paths_overlap(vault.root(), &dest).map_err(|e| e.to_string())? {
        return Err("快照导出目标不能位于保险库内部".to_string());
    }
    // 保存框只确认了初选时的目标。在生成临时文件期间禁止改写或替换该文件。
    let selected = match fs::symlink_metadata(&dest) {
        Ok(meta) if !meta.is_file() || is_reparse_point_meta(&meta) => {
            return Err(format!("快照导出目标 {dest:?} 必须为普通文件"));
        }
        Ok(_) => Some(open_save_file(&dest)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("检查快照导出目标 {dest:?} 失败：{e}")),
    };

    let temp = parent.join(format!("_export_{}.part", Uuid::new_v4().simple()));
    let result = (|| {
        let size_bytes = if let Some((snapshot, sha256)) = source {
            if snapshot.game_id != game.game_id {
                return Err("快照不属于当前游戏".to_string());
            }
            let mut input =
                open_verified_snapshot(&stored_snapshot_path(vault, snapshot)?, Some(sha256))?;
            if sha256.trim().is_empty() {
                preflight_legacy_zip(&mut input, Some(game))?;
            }
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp)
                .map_err(|e| format!("创建快照导出临时文件失败：{e}"))?;
            let size = io::copy(&mut input, &mut output)
                .map_err(|e| format!("复制快照导出数据失败：{e}"))?;
            output
                .flush()
                .and_then(|()| output.sync_all())
                .map_err(|e| format!("同步快照导出临时文件失败：{e}"))?;
            size
        } else {
            let saves = vault.saves_dir(&game.game_id).map_err(|e| e.to_string())?;
            let registry = vault
                .registry_dir(&game.game_id)
                .map_err(|e| e.to_string())?;
            let roots = snapshot_local_roots(vault, game)?;
            for (_, root) in &roots.roots {
                if paths_overlap(root, &dest).map_err(|e| e.to_string())? {
                    return Err("快照导出目标不能位于待打包的本体存档子目录内".to_string());
                }
            }
            write_profile_zip_with_limits(
                &saves,
                &registry,
                &roots,
                &temp,
                Some(game),
                SaveLimits::default(),
            )?
            .0
        };
        check_host_save_path(&dest)?;
        publish_export(&temp, &dest, selected)?;
        Ok(SnapshotExportResult {
            dest_zip_path: dest,
            size_bytes,
            snapshot_id: source.map(|(snapshot, _)| snapshot.snapshot_id.clone()),
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

pub(super) fn publish_export(
    temp: &Path,
    dest: &Path,
    selected: Option<File>,
) -> Result<(), String> {
    if let Some(original) = selected {
        drop(original);
        return fs::rename(temp, dest)
            .map_err(|e| format!("原子替换已选导出文件 {dest:?} 失败：{e}"));
    }
    move_snapshot_exclusive(temp, dest).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("快照导出冲突：保存期间出现同名文件 {dest:?}，未覆盖，请重新选择保存位置")
        } else {
            format!("无覆盖提交快照导出文件 {dest:?} 失败：{e}")
        }
    })
}

fn import_slot_path(
    vault: &VaultLayout,
    game: &GameProfile,
    slot: &ExternalSaveTargetSlot,
) -> Result<PathBuf, String> {
    let explain_path_error = |err: CoreError| match err {
        CoreError::ReparsePointDetected { .. } => {
            format!("已中止导入，请先处理现有存档的安全告警：{err}")
        }
        _ => err.to_string(),
    };
    let name = match slot {
        ExternalSaveTargetSlot::AppDataRoaming => "AppData_Roaming",
        ExternalSaveTargetSlot::AppDataLocal => "AppData_Local",
        ExternalSaveTargetSlot::AppDataLocalLow => "AppData_LocalLow",
        ExternalSaveTargetSlot::Documents => "Documents",
        ExternalSaveTargetSlot::SavedGames => "SavedGames",
        ExternalSaveTargetSlot::LocalSaveSubdir { relative_path } => {
            if game.policy.game_dir_read_only {
                return Err("请先关闭本体只读，再导入到本体存档子目录".to_string());
            }
            let normalized =
                sanitize_local_save_subdir(relative_path).map_err(|e| e.to_string())?;
            let normalized = validate_safe_relative_path(&normalized).map_err(|e| e.to_string())?;
            let declared = declared_local_dirs(game)?
                .into_iter()
                .find(|dir| {
                    relative_suffix(&normalized, dir)
                        .is_some_and(|rest| rest.as_os_str().is_empty())
                })
                .ok_or("导入目标必须是该游戏已声明的本体存档子目录")?;
            let root = raw_game_root(vault, game);
            ensure_no_reparse_points_in_path(&root).map_err(explain_path_error)?;
            if !optional_directory(&root)? {
                return Err(format!("游戏本体目录不存在：{root:?}"));
            }
            return checked_child_path(&root, &declared).map_err(explain_path_error);
        }
    };
    let saves = vault.saves_dir(&game.game_id).map_err(explain_path_error)?;
    checked_child_path(&saves, Path::new(name)).map_err(explain_path_error)
}

fn copy_save_tree(
    source: &Path,
    target: &Path,
    inspect_source: bool,
    overwrite: bool,
) -> Result<SaveBudget, String> {
    let mut budget = SaveBudget::default();
    let mut pending = vec![PathBuf::new()];
    while let Some(relative) = pending.pop() {
        let directory = source.join(&relative);
        ensure_no_reparse_points_under_root(source, &directory).map_err(|e| e.to_string())?;
        let entries = fs::read_dir(&directory)
            .map_err(|e| format!("遍历存档来源 {directory:?} 失败：{e}"))?;
        for child in entries {
            let child = child.map_err(|e| format!("读取存档目录条目失败：{e}"))?;
            let path = child.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("读取存档条目 {path:?} 失败：{e}"))?;
            let reparse = is_reparse_point_meta(&meta);
            if inspect_source || reparse {
                check_save_entry(&child.file_name().to_string_lossy(), reparse)
                    .map_err(|e| format!("{e}（来源 {path:?}）"))?;
            }
            let name = child.file_name();
            let name = name.to_str().ok_or("存档名称包含非法字符")?;
            let relative =
                relative.join(validate_safe_relative_path(name).map_err(|e| e.to_string())?);
            let size = if meta.is_dir() { 0 } else { meta.len() };
            let limit = budget.check(&relative, meta.is_dir(), size)?;
            let dest = checked_child(target, &relative)?;
            if meta.is_dir() {
                fs::create_dir_all(&dest)
                    .map_err(|e| format!("创建存档暂存子目录 {dest:?} 失败：{e}"))?;
                pending.push(relative);
            } else if meta.is_file() {
                let source_file = checked_child(source, &relative)?;
                copy_save_entry(open_save_file(&source_file)?, &dest, size, limit, overwrite)?;
            } else {
                return Err(format!("安全拦截：存档条目 {path:?} 非普通文件"));
            }
        }
    }
    Ok(budget)
}

fn stage_save_zip(file: File, stage: &Path) -> Result<(), String> {
    let mut archive = open_save_zip(file)?;
    let mut budget = SaveBudget::default();
    let mut entries = Vec::with_capacity(archive.len());
    let mut names = HashSet::new();
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .map_err(|e| format!("读取外部 ZIP 第 {index} 个条目失败：{e}"))?;
        let (relative, is_directory) = check_zip_save_entry(&entry, false, true)?;
        if !names.insert(path_to_slash_string(&relative).to_lowercase()) {
            return Err(format!("安全拦截：外部 ZIP 含重复路径 {:?}", entry.name()));
        }
        let size = entry.size();
        let limit = budget.check(&relative, is_directory, size)?;
        entries.push(SaveZipEntry {
            relative,
            is_directory,
            size,
            limit,
        });
    }
    for (index, entry) in entries.iter().enumerate() {
        extract_save_entry(&mut archive, index, entry, stage)?;
    }
    Ok(())
}

/// 按打包规则计入文件、空子目录和本体存档根。非空中间目录不占 ZIP 条目。
fn check_merged_layout(
    vault: &VaultLayout,
    game: &GameProfile,
    target: &Path,
    staged: &Path,
    limits: SaveLimits,
) -> Result<(), String> {
    let mut budget = SaveBudget {
        limits,
        ..SaveBudget::default()
    };
    let saves = vault.saves_dir(&game.game_id).map_err(|e| e.to_string())?;
    let registry = vault
        .registry_dir(&game.game_id)
        .map_err(|e| e.to_string())?;
    let local = declared_snapshot_roots(vault, game, Some(target))?;
    let is_replaced =
        |path: &Path| relative_suffix(target, path).is_some_and(|tail| tail.as_os_str().is_empty());
    let mut pending = Vec::new();
    let roots = [
        ("Saves".to_string(), saves),
        ("Registry".to_string(), registry),
    ]
    .into_iter()
    .map(|(label, path)| (label, path, false))
    .chain(
        local
            .roots
            .into_iter()
            .map(|(label, path)| (label, path, true)),
    );
    let mut staged_root = None;
    for (label, root, is_local) in roots {
        if is_local {
            budget.check_zip_entry(&label, true, 0)?;
        }
        if let Some(suffix) = relative_suffix(target, &root) {
            // 暂存目录名不进入快照，按最终槽位相对于打包根的路径计费。
            let replacing_root = suffix.as_os_str().is_empty();
            let prefix = if replacing_root {
                label.clone()
            } else {
                format!("{label}/{}", path_to_slash_string(&suffix))
            };
            staged_root = Some((staged.to_owned(), prefix, !replacing_root));
            if replacing_root {
                continue;
            }
        }
        if optional_directory(&root)? {
            pending.push((root, label, false));
        }
    }
    pending.push(staged_root.ok_or("无法确定导入槽位对应的快照归档路径")?);
    while let Some((directory, prefix, count_if_empty)) = pending.pop() {
        ensure_no_reparse_points_in_path(&directory).map_err(|e| e.to_string())?;
        // 首次导入嵌套槽位时，原先为空的上级目录在切换后不再为空。
        let mut empty = relative_suffix(target, &directory).is_none();
        let entries = fs::read_dir(&directory)
            .map_err(|e| format!("复核存档目录 {directory:?} 失败：{e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("复核存档目录项失败：{e}"))?;
            let path = entry.path();
            empty = false;
            let meta = entry
                .metadata()
                .map_err(|e| format!("复核存档条目 {path:?} 失败：{e}"))?;
            if is_reparse_point_meta(&meta) {
                return Err(format!("安全拦截：复核存档时发现重解析点 {path:?}"));
            }
            let name = entry.file_name();
            let name = name.to_str().ok_or("存档名称包含非法字符")?;
            let archive_name = format!("{prefix}/{name}");
            if meta.is_dir() {
                if !is_replaced(&path) {
                    pending.push((path, archive_name, true));
                }
            } else if meta.is_file() {
                budget.check_zip_entry(&archive_name, false, meta.len())?;
            } else {
                return Err(format!("安全拦截：存档条目 {path:?} 非普通文件"));
            }
        }
        if empty && count_if_empty {
            budget.check_zip_entry(&prefix, true, 0)?;
        }
    }
    Ok(())
}

pub(crate) fn import_save(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game: &GameProfile,
    req: &ImportExternalSaveRequest,
    created_at: String,
    verify: impl FnOnce(&mut VaultDb) -> Result<(), String>,
) -> Result<ImportExternalSaveResult, String> {
    import_save_with_limits(
        vault,
        db,
        game,
        req,
        created_at,
        SaveLimits::default(),
        verify,
    )
}

pub(super) fn import_save_with_limits(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game: &GameProfile,
    req: &ImportExternalSaveRequest,
    created_at: String,
    limits: SaveLimits,
    verify: impl FnOnce(&mut VaultDb) -> Result<(), String>,
) -> Result<ImportExternalSaveResult, String> {
    let source = &req.source_path;
    check_host_save_path(source)?;
    let meta = fs::symlink_metadata(source)
        .map_err(|e| format!("读取外部存档来源 {source:?} 失败：{e}"))?;
    if is_reparse_point_meta(&meta) {
        return Err(format!("安全拦截：外部存档来源 {source:?} 为重解析点"));
    }
    if !meta.is_dir() && !(meta.is_file() && is_zip_path(source)) {
        return Err("外部存档导入仅支持本地目录或标准 .zip 文件".to_string());
    }
    let target = import_slot_path(vault, game, &req.target_slot)?;
    let target_exists = optional_directory(&target)?;
    ensure_no_reparse_points_in_path(vault.root()).map_err(|e| e.to_string())?;
    let incoming = TempSaveTree::new(vault.root())?;
    if meta.is_dir() {
        if paths_overlap(source, &incoming.0).map_err(|e| e.to_string())? {
            return Err("外部存档来源目录不能包含导入暂存区".to_string());
        }
        copy_save_tree(source, &incoming.0, true, false)?;
    } else {
        stage_save_zip(open_save_file(source)?, &incoming.0)?;
    }

    let backup = create_snapshot(
        vault,
        db,
        &game.game_id,
        SnapshotKind::Manual,
        Some("导入外部存档前自动备份".to_string()),
        created_at,
        SaveLimits::default(),
    )
    .map_err(|e| {
        format!("创建导入前保护快照失败，已中止导入。请先处理现有存档的安全告警或检查快照错误：{e}")
    })?;
    // 就近暂存，确保游戏和保险库分盘时最终切换也是同卷重命名。
    let parent = if matches!(
        req.target_slot,
        ExternalSaveTargetSlot::LocalSaveSubdir { .. }
    ) {
        raw_game_root(vault, game)
    } else {
        vault.profiles_dir()
    };
    let staging = TempSaveTree::new(&parent)?;
    if target_exists && !req.replace_existing {
        copy_save_tree(&target, &staging.0, false, false)?;
    }
    // 只统计本次实际写入最终槽位暂存树的文件，不计合并保留的旧存档。
    let budget = copy_save_tree(&incoming.0, &staging.0, false, !req.replace_existing)?;
    check_merged_layout(vault, game, &target, &staging.0, limits)
        .map_err(|e| format!("合并后的完整存档未通过快照预算复核，已中止导入：{e}"))?;
    switch_save_dirs(
        &mut [SaveDirSwap::new(
            target.clone(),
            Some(staging.0.clone()),
            &parent,
        )],
        || verify(db),
        |from, to| fs::rename(from, to),
    )?
    .report("外部存档导入");
    Ok(ImportExternalSaveResult {
        backup_snapshot_id: backup.snapshot_id,
        imported_file_count: budget.files,
        imported_bytes: budget.bytes,
        target_path: target,
    })
}
