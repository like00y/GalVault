//! 旧快照仓迁移、快照打包、自动快照滚动保留与删除。

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use galvault_core::{
    GameProfile, MAX_AUTO_SNAPSHOTS_PER_GAME, MAX_ZIP_CENTRAL_DIRECTORY_BYTES, MAX_ZIP_ENTRIES,
    SnapshotKind, SnapshotMeta, VaultLayout, ensure_child_path, ensure_no_reparse_points_in_path,
    ensure_no_reparse_points_under_root, ensure_not_reparse_point, is_reparse_point_meta,
    paths_overlap, validate_game_id, validate_safe_relative_path,
    validate_zip_central_directory_limits, validate_zip_central_directory_limits_with_byte_limit,
};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use super::restore_swap::{open_verified_snapshot, relative_suffix, snapshot_plan};
use super::transfer::stored_snapshot_path;
use super::{
    DEFAULT_AUTO_SNAPSHOT_NOTE, DEFAULT_MANUAL_SNAPSHOT_NOTE, LOCAL_SAVE_MANIFEST_PREFIX,
    MAX_LEGACY_ZIP_BYTES, MAX_RESTORE_ENTRY_BYTES, MAX_RESTORE_TOTAL_BYTES, SaveLimits,
    checked_child, clear_readonly_if_needed, compute_reader_sha256, declared_local_dirs,
    is_zip_path, open_save_file, optional_directory, path_to_slash_string, raw_game_root,
    validate_snapshot_id,
};
use crate::db::VaultDb;
use crate::sentinel::{check_save_entry, open_save_zip, win32_path};

/// 旧版 `<Vault>\Profiles\<GameID>\Snapshots\` 迁移全局互斥锁（防止列表查询与启动/创建并发竞态迁移）。
static LEGACY_SNAPSHOT_MIGRATION_LOCK: Mutex<()> = Mutex::new(());

/// 检测并将旧版 `<Vault>\Profiles\<GameID>\Snapshots\` 逐项预检并幂等迁移至宿主机独占 `<Vault>\Snapshots\<GameID>\`。
///
/// 迁移规则与安全保证：
/// - 若旧目录不存在，严守懒初始化直接返回 `Ok(0)`，绝不提前创建目录；
/// - 持进程级互斥锁串行化迁移；拒绝仓库目录链路上的重解析点；
/// - 已登记的文件校验失败时中止；未登记且未通过预检的目录项留在原处并记录告警；
/// - 逐文件先复制到目标目录临时文件并同步落盘，再无覆盖改名提交；
/// - 若目标已存在同名文件：分别计算 SHA-256，一致则跳过覆盖并安全清理源文件（幂等续迁），不一致则立即报错中止（绝不覆盖或静默丢数据）；
/// - 仅当旧 `Snapshots` 目录为空时删除它；迁移或清理失败均显式返回错误。
pub fn migrate_legacy_snapshots_if_needed(
    vault: &VaultLayout,
    game_id: &str,
) -> Result<usize, String> {
    validate_game_id(game_id).map_err(|e| e.to_string())?;
    let _guard = LEGACY_SNAPSHOT_MIGRATION_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let legacy_dir = vault
        .legacy_game_snapshots_dir(game_id)
        .map_err(|e| e.to_string())?;
    ensure_no_reparse_points_under_root(vault.root(), &legacy_dir)
        .map_err(|e| format!("安全拦截：旧快照目录链路包含重解析点：{e}"))?;

    let legacy_meta = match fs::symlink_metadata(&legacy_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("检查旧快照目录 {:?} 失败：{e}", legacy_dir)),
    };
    if is_reparse_point_meta(&legacy_meta) {
        return Err(format!(
            "安全拦截：旧快照目录 {:?} 为重解析点，拒绝迁移",
            legacy_dir
        ));
    }
    if !legacy_meta.is_dir() {
        return Err(format!(
            "旧快照路径 {:?} 不是有效目录，拒绝迁移以防数据损坏",
            legacy_dir
        ));
    }

    let target_dir = vault
        .game_snapshots_dir(game_id)
        .map_err(|e| e.to_string())?;
    ensure_no_reparse_points_under_root(vault.root(), &target_dir)
        .map_err(|e| format!("安全拦截：目标快照仓链路包含重解析点：{e}"))?;

    if !optional_directory(&target_dir)? {
        fs::create_dir_all(&target_dir)
            .map_err(|e| format!("创建宿主机独占快照目录 {:?} 失败：{e}", target_dir))?;
    }

    let db = VaultDb::open_if_exists(vault)?;
    let registered = db
        .as_ref()
        .map(|db| db.list_snapshots_with_sha256(game_id))
        .transpose()?
        .unwrap_or_default();
    let game = db
        .as_ref()
        .map(|db| db.get_game(game_id))
        .transpose()?
        .flatten();
    let mut legacy_entries = Vec::new();
    let read_dir = fs::read_dir(&legacy_dir)
        .map_err(|e| format!("遍历旧快照目录 {:?} 失败：{e}", legacy_dir))?;
    for item in read_dir {
        let entry = item.map_err(|e| format!("读取旧快照目录项失败：{e}"))?;
        legacy_entries.push(entry.path());
    }
    legacy_entries.sort();

    let mut migrated_count = 0usize;
    for src_path in legacy_entries {
        let registered_sha = src_path.file_name().and_then(|name| {
            registered.iter().find_map(|(record, sha)| {
                name.eq_ignore_ascii_case(&record.file_name)
                    .then_some(sha.as_str())
            })
        });
        let (safe_rel, mut source) =
            match open_legacy_snapshot(&src_path, registered_sha, game.as_ref()) {
                Ok(accepted) => accepted,
                Err(reason) if registered_sha.is_some() => {
                    return Err(format!("已登记的旧快照 {src_path:?} 迁移失败：{reason}"));
                }
                Err(reason) => {
                    eprintln!(
                        "[GalVault][WARN] 已跳过旧快照条目 {src_path:?}，文件留在原处：{reason}"
                    );
                    continue;
                }
            };
        let dest_path = ensure_child_path(&target_dir, &target_dir.join(&safe_rel))
            .map_err(|e| format!("旧快照迁移目标路径越界：{e}"))?;
        // 遇到同名文件时，保留已核对的目标句柄直至清理完源文件。
        let _verified_target =
            publish_legacy_snapshot(&mut source, &dest_path, fs::symlink_metadata(&dest_path))
                .map_err(|err| format!("迁移旧快照 {src_path:?} 失败：{err}"))?;

        drop(source);
        clear_readonly_if_needed(&src_path)
            .map_err(|e| format!("清除旧快照源文件 {:?} 只读属性失败：{e}", src_path))?;
        fs::remove_file(&src_path)
            .map_err(|e| format!("迁移完成后清理旧快照源文件 {:?} 失败：{e}", src_path))?;
        migrated_count += 1;
    }

    if fs::read_dir(&legacy_dir)
        .map_err(|e| format!("检查旧快照目录 {legacy_dir:?} 是否为空失败：{e}"))?
        .next()
        .is_none()
    {
        clear_readonly_if_needed(&legacy_dir)
            .map_err(|e| format!("清除旧快照目录 {legacy_dir:?} 只读属性失败：{e}"))?;
        match fs::remove_dir(&legacy_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => {}
            Err(err) => return Err(format!("清理已清空的旧快照目录 {legacy_dir:?} 失败：{err}")),
        }
    }

    Ok(migrated_count)
}

fn open_legacy_snapshot(
    path: &Path,
    registered_sha: Option<&str>,
    game: Option<&GameProfile>,
) -> Result<(PathBuf, File), String> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("旧快照文件名无效")?;
    let relative = validate_safe_relative_path(name).map_err(|err| err.to_string())?;
    if relative.components().count() != 1 {
        return Err("旧快照文件名必须为单段".into());
    }
    if registered_sha.is_none() && !is_zip_path(&relative) {
        return Err("未登记的文件必须是快照 ZIP".into());
    }
    let mut file =
        open_verified_snapshot(path, registered_sha.filter(|sha| !sha.trim().is_empty()))?;
    if registered_sha.is_none() {
        preflight_legacy_zip(&mut file, game)?;
    }
    Ok((relative, file))
}

/// 没有可信摘要时，按恢复规则检查全部条目并读到末尾验证内容，复用原句柄。
pub(super) fn preflight_legacy_zip(
    file: &mut File,
    game: Option<&GameProfile>,
) -> Result<(), String> {
    if file.metadata().map_err(|err| err.to_string())?.len() > MAX_LEGACY_ZIP_BYTES {
        return Err("旧快照 ZIP 磁盘体积超出安全上限".into());
    }
    let mut signature = [0; 4];
    file.read_exact(&mut signature)
        .map_err(|err| format!("读取快照 ZIP 文件头失败：{err}"))?;
    if !matches!(&signature, b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x06\x06") {
        return Err("旧快照文件缺少标准 ZIP 文件头".into());
    }
    let reader = file
        .try_clone()
        .map_err(|err| format!("复制旧快照句柄失败：{err}"))?;
    let mut archive = open_save_zip(reader)?;
    let (entries, _) = snapshot_plan(&mut archive, game, true)?;
    let files: HashSet<_> = entries
        .iter()
        .filter(|entry| !entry.is_directory)
        .map(|entry| path_to_slash_string(&entry.relative).to_lowercase())
        .collect();
    for (index, entry) in entries.iter().enumerate() {
        if entry
            .relative
            .ancestors()
            .skip(1)
            .any(|dir| files.contains(&path_to_slash_string(dir).to_lowercase()))
        {
            return Err(format!("快照条目 {:?} 的父路径是文件", entry.relative));
        }
        let payload = archive
            .by_index(index)
            .map_err(|err| format!("读取快照条目 {:?} 失败：{err}", entry.relative))?;
        let size = io::copy(&mut payload.take(entry.size + 1), &mut io::sink())
            .map_err(|err| format!("读取或校验快照条目 {:?} 失败：{err}", entry.relative))?;
        if size != entry.size {
            return Err(format!(
                "快照条目 {:?} 的解压体积与声明不符",
                entry.relative
            ));
        }
    }
    file.rewind()
        .map_err(|err| format!("重置旧快照文件偏移失败：{err}"))
}

pub(super) fn publish_legacy_snapshot(
    source: &mut File,
    dest: &Path,
    initial: io::Result<fs::Metadata>,
) -> Result<Option<File>, String> {
    match initial {
        Ok(meta) if is_reparse_point_meta(&meta) || !meta.is_file() => {
            return Err(format!(
                "旧快照迁移冲突：目标 {dest:?} 不是普通文件，已保留双方"
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let temp = dest.with_file_name(format!("tmp_migrate_{}.part", Uuid::new_v4()));
            let mut output = File::create_new(&temp)
                .map_err(|e| format!("创建迁移临时文件 {temp:?} 失败：{e}"))?;
            let copied = io::copy(source, &mut output)
                .and_then(|_| output.flush())
                .and_then(|()| output.sync_all());
            drop(output);
            let result = match copied {
                Ok(()) => match move_snapshot_exclusive(&temp, dest) {
                    Ok(()) => return Ok(None),
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                    Err(err) => Err(format!("无覆盖提交迁移快照到 {dest:?} 失败：{err}")),
                },
                Err(err) => Err(format!("复制并同步旧快照到 {temp:?} 失败：{err}")),
            };
            if let Err(err) = fs::remove_file(&temp) {
                return Err(format!(
                    "{}，清理迁移临时文件 {temp:?} 失败：{err}",
                    result.err().unwrap_or_else(|| format!(
                        "旧快照迁移冲突：目标 {dest:?} 已出现，已保留双方"
                    ))
                ));
            }
            result?;
        }
        Err(err) => return Err(format!("查询迁移目标 {dest:?} 失败，已中止发布：{err}")),
    }

    // 初查已存在和发布时被抢先占用共用这一条路径。复制后源句柄已在文件末尾。
    let mut compare = || -> Result<File, String> {
        let mut target = open_save_file(dest)?;
        source
            .rewind()
            .map_err(|e| format!("重置旧快照读取位置失败：{e}"))?;
        if compute_reader_sha256(source)? != compute_reader_sha256(&mut target)? {
            return Err("目标快照的 SHA-256 与源文件不一致".into());
        }
        Ok(target)
    };
    compare()
        .map(Some)
        .map_err(|e| format!("旧快照迁移冲突：无法确认 {dest:?} 内容一致，已保留双方：{e}"))
}

/// 将指定游戏当前的 `Saves/**` 与 `Registry/**` 压缩打包为 `<Vault>\Snapshots\<GameID>\<snapshot_id>.zip` 并落库 SHA-256。
///
/// 若 `kind == SnapshotKind::Auto`，创建完成后会自动检查该游戏的自动快照总数，
/// 超出 [`MAX_AUTO_SNAPSHOTS_PER_GAME`]（10 份）时按从旧到新顺序自动清理最旧的 `Auto` 快照（绝不触碰 `Manual` 快照）。
/// 若打包条目总数超出 [`MAX_ZIP_ENTRIES`]、单文件或总字节超出共用预算或中途失败，会在落盘提交与淘汰旧快照之前中止并清理临时文件。
pub fn create_snapshot_in_vault(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
    kind: SnapshotKind,
    note: Option<String>,
    created_at: String,
) -> Result<SnapshotMeta, String> {
    create_snapshot_in_vault_with_limits(
        vault,
        db,
        game_id,
        kind,
        note,
        created_at,
        MAX_ZIP_ENTRIES,
        MAX_RESTORE_ENTRY_BYTES,
        MAX_RESTORE_TOTAL_BYTES,
    )
}

/// 可指定最大条目预算的快照创建兼容入口（字节预算默认共用 [`MAX_RESTORE_ENTRY_BYTES`] 与 [`MAX_RESTORE_TOTAL_BYTES`]）。
pub fn create_snapshot_in_vault_with_entry_limit(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
    kind: SnapshotKind,
    note: Option<String>,
    created_at: String,
    max_entries: usize,
) -> Result<SnapshotMeta, String> {
    create_snapshot_in_vault_with_limits(
        vault,
        db,
        game_id,
        kind,
        note,
        created_at,
        max_entries,
        MAX_RESTORE_ENTRY_BYTES,
        MAX_RESTORE_TOTAL_BYTES,
    )
}

/// 可同时注入条目预算、单文件字节预算与累计总字节预算的快照创建核心实现
/// （生产统一经 [`create_snapshot_in_vault`] 与回滚端共用 20,000 条 / 512 MiB / 2 GiB 硬预算）。
#[allow(clippy::too_many_arguments)]
pub fn create_snapshot_in_vault_with_limits(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
    kind: SnapshotKind,
    note: Option<String>,
    created_at: String,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<SnapshotMeta, String> {
    create_snapshot_in_vault_with_zip_limits(
        vault,
        db,
        game_id,
        kind,
        note,
        created_at,
        max_entries,
        max_entry_bytes,
        max_total_bytes,
        MAX_ZIP_CENTRAL_DIRECTORY_BYTES,
    )
}

/// 在快照提交前预检封口的 ZIP，允许为回归测试调低中央目录字节预算。
#[allow(clippy::too_many_arguments)]
pub fn create_snapshot_in_vault_with_zip_limits(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
    kind: SnapshotKind,
    note: Option<String>,
    created_at: String,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
    max_central_directory_bytes: u64,
) -> Result<SnapshotMeta, String> {
    create_snapshot(
        vault,
        db,
        game_id,
        kind,
        note,
        created_at,
        SaveLimits {
            entries: max_entries,
            entry_bytes: max_entry_bytes,
            total_bytes: max_total_bytes,
            central_directory_bytes: max_central_directory_bytes,
        },
    )
}

pub(super) fn create_snapshot(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
    kind: SnapshotKind,
    note: Option<String>,
    created_at: String,
    limits: SaveLimits,
) -> Result<SnapshotMeta, String> {
    validate_game_id(game_id).map_err(|e| e.to_string())?;
    vault
        .ensure_game_paths_no_reparse_points(game_id)
        .map_err(|e| e.to_string())?;
    migrate_legacy_snapshots_if_needed(vault, game_id)?;
    vault
        .init_game_profile_dirs(game_id)
        .map_err(|e| e.to_string())?;

    let saves_dir = vault.saves_dir(game_id).map_err(|e| e.to_string())?;
    let registry_dir = vault.registry_dir(game_id).map_err(|e| e.to_string())?;
    let game = db.get_game(game_id)?;
    let local_roots = game
        .as_ref()
        .map(|game| snapshot_local_roots(vault, game))
        .transpose()?
        .unwrap_or_default();
    let snapshots_dir = vault
        .game_snapshots_dir(game_id)
        .map_err(|e| e.to_string())?;

    let snapshot_id = format!("snap_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let file_name = format!("{snapshot_id}.zip");
    let safe_file_rel = validate_safe_relative_path(&file_name).map_err(|e| e.to_string())?;
    let final_zip_path = ensure_child_path(&snapshots_dir, &snapshots_dir.join(&safe_file_rel))
        .map_err(|e| e.to_string())?;
    ensure_not_reparse_point(&final_zip_path).map_err(|e| e.to_string())?;

    let temp_name = format!("tmp_{snapshot_id}.part");
    let temp_zip_path = snapshots_dir.join(temp_name);

    let (size_bytes, sha256) = match write_profile_zip_with_limits(
        &saves_dir,
        &registry_dir,
        &local_roots,
        &temp_zip_path,
        game.as_ref(),
        limits,
    ) {
        Ok(info) => info,
        Err(err) => {
            if let Err(cleanup) = fs::remove_file(&temp_zip_path)
                && cleanup.kind() != io::ErrorKind::NotFound
            {
                return Err(format!(
                    "{err}，清理临时快照 {temp_zip_path:?} 失败：{cleanup}"
                ));
            }
            return Err(err);
        }
    };

    if let Err(err) = move_snapshot_exclusive(&temp_zip_path, &final_zip_path) {
        let _ = fs::remove_file(&temp_zip_path);
        return Err(format!("提交快照压缩包 {:?} 失败：{err}", final_zip_path));
    }

    let normalized_note = match kind {
        SnapshotKind::Manual => Some(
            note.map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| DEFAULT_MANUAL_SNAPSHOT_NOTE.to_string()),
        ),
        SnapshotKind::Auto => note
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(DEFAULT_AUTO_SNAPSHOT_NOTE.to_string())),
    };

    let meta = SnapshotMeta {
        snapshot_id,
        game_id: game_id.to_string(),
        kind,
        note: normalized_note,
        file_name,
        size_bytes,
        created_at,
    };

    if let Err(err) = db.insert_snapshot_with_sha256(&meta, &sha256) {
        let _ = fs::remove_file(&final_zip_path);
        return Err(err);
    }

    if kind == SnapshotKind::Auto
        && let Err(err) = prune_excess_auto_snapshots(vault, db, game_id)
    {
        eprintln!(
            "警告：游戏 [{game_id}] 的自动快照 [{}] 已创建并入库，淘汰旧快照失败：{err}",
            meta.snapshot_id
        );
    }

    Ok(meta)
}

/// 按时间从旧到新滚动清理指定游戏超出 [`MAX_AUTO_SNAPSHOTS_PER_GAME`]（10 份）的自动快照。
///
/// 铁律：仅筛选 `SnapshotKind::Auto`，手动快照（`SnapshotKind::Manual`）100% 永久保留。
pub fn prune_excess_auto_snapshots(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
) -> Result<usize, String> {
    validate_game_id(game_id).map_err(|e| e.to_string())?;
    let auto_list = db.list_auto_snapshots_oldest_first(game_id)?;
    if auto_list.len() <= MAX_AUTO_SNAPSHOTS_PER_GAME {
        return Ok(0);
    }

    let excess_count = auto_list.len() - MAX_AUTO_SNAPSHOTS_PER_GAME;
    let mut removed = 0usize;

    for old_snap in auto_list.into_iter().take(excess_count) {
        debug_assert_eq!(old_snap.kind, SnapshotKind::Auto);
        if let Some(warning) =
            delete_stored_snapshot(vault, &old_snap, |id| db.delete_snapshot(id))?
        {
            eprintln!("警告：{warning}");
        }
        removed += 1;
    }

    Ok(removed)
}

/// 删除单份存档快照（同步移除宿主机独占快照仓内的 `.zip` 与 SQLite 元数据记录）。
pub fn delete_snapshot_in_vault(
    vault: &VaultLayout,
    db: &mut VaultDb,
    game_id: &str,
    snapshot_id: &str,
) -> Result<(), String> {
    validate_game_id(game_id).map_err(|e| e.to_string())?;
    validate_snapshot_id(snapshot_id)?;
    migrate_legacy_snapshots_if_needed(vault, game_id)?;

    let Some(snap) = db.get_snapshot(game_id, snapshot_id)? else {
        return Err(format!(
            "未找到游戏 [{game_id}] 下的指定快照：{snapshot_id}"
        ));
    };

    if let Some(warning) = delete_stored_snapshot(vault, &snap, |id| db.delete_snapshot(id))? {
        eprintln!("警告：{warning}");
    }
    Ok(())
}

/// 在同目录内无覆盖改名。保留系统错误类别，便于识别发布时的同名冲突。
#[allow(unsafe_code)]
pub(super) fn move_snapshot_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    use windows::Win32::Storage::FileSystem::{MOVE_FILE_FLAGS, MoveFileExW};
    let from = win32_path(from);
    let to = win32_path(to);
    // 路径缓冲区在整个调用期间有效，不使用 REPLACE_EXISTING。
    unsafe { MoveFileExW(&from, &to, MOVE_FILE_FLAGS(0)) }
        .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xffff))
}

/// 仅在索引删除已提交后返回成功。附带的警告表示仍需清理同目录下的待删文件。
pub(super) fn delete_stored_snapshot(
    vault: &VaultLayout,
    snap: &SnapshotMeta,
    delete_record: impl FnOnce(&str) -> Result<bool, String>,
) -> Result<Option<String>, String> {
    let zip_path = stored_snapshot_path(vault, snap)?;
    let pending = match fs::symlink_metadata(&zip_path) {
        Ok(meta) => {
            if is_reparse_point_meta(&meta) || !meta.is_file() {
                return Err(format!(
                    "拒绝删除非普通文件或重解析点快照 {zip_path:?}，已保留索引"
                ));
            }
            let pending =
                zip_path.with_file_name(format!(".{}.deleting.{}", snap.file_name, Uuid::new_v4()));
            move_snapshot_exclusive(&zip_path, &pending)
                .map_err(|e| format!("将快照 {zip_path:?} 改名为待删文件失败，已保留索引：{e}"))?;
            Some(pending)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(format!("查询快照 {zip_path:?} 失败，已保留索引：{err}")),
    };

    let committed = delete_record(&snap.snapshot_id).and_then(|removed| {
        if removed {
            Ok(())
        } else {
            Err(format!("未删除快照 [{}] 的数据库记录", snap.snapshot_id))
        }
    });
    if let Err(err) = committed {
        if let Some(path) = pending
            && let Err(rollback) = move_snapshot_exclusive(&path, &zip_path)
        {
            return Err(format!(
                "删除快照索引失败：{err}。回滚改名至 {} 也失败（拒绝覆盖冲突目标）：{rollback}。待删文件滞留于 {}",
                zip_path.display(),
                path.display()
            ));
        }
        return Err(err);
    }

    if let Some(path) = pending
        && let Err(err) = clear_readonly_if_needed(&path).and_then(|()| fs::remove_file(&path))
    {
        return Ok(Some(format!(
            "快照 [{}] 的索引已删除，清理待删文件失败：{err}。请稍后重试清理残留文件 {}",
            snap.snapshot_id,
            path.display()
        )));
    }
    Ok(None)
}

/// 将 `Saves` 与 `Registry` 目录内容使用标准 Deflate 算法递归写入目标临时 ZIP 文件，
/// 严格执行重解析点防线、条目总数预算以及与回滚端一致的单文件/累计字节预算，
/// 并在封口同步落盘后基于同一句柄返回 `(size_bytes, sha256)`。
pub(super) fn write_profile_zip_with_limits(
    saves_dir: &Path,
    registry_dir: &Path,
    local: &SnapshotLocalDirs,
    out_zip_path: &Path,
    game: Option<&GameProfile>,
    limits: SaveLimits,
) -> Result<(u64, String), String> {
    let max_entries = limits.entries;
    let max_central_directory_bytes = limits.central_directory_bytes;
    validate_pack_root_not_reparse(saves_dir, "Saves")?;
    validate_pack_root_not_reparse(registry_dir, "Registry")?;

    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(out_zip_path)
        .map_err(|e| format!("创建快照临时压缩包 {:?} 失败：{e}", out_zip_path))?;
    let mut zip = ZipWriter::new(file);
    if !local.declarations.is_empty() {
        let manifest = serde_json::to_string(&local.declarations)
            .map_err(|e| format!("序列化快照本体存档清单失败：{e}"))?;
        let comment = format!("{LOCAL_SAVE_MANIFEST_PREFIX}{manifest}");
        if comment.len() > u16::MAX.into() {
            return Err("快照本体存档清单超出 ZIP 注释长度上限".into());
        }
        zip.set_comment(comment);
    }
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o644);
    let mut entry_count = 0usize;
    let mut total_packed_bytes = 0u64;

    let roots = [("Saves", saves_dir), ("Registry", registry_dir)]
        .into_iter()
        .map(|(label, path)| (label, path, false))
        .chain(
            local
                .roots
                .iter()
                .map(|(label, path)| (label.as_str(), path.as_path(), true)),
        );
    for (label, path, is_local) in roots {
        if !optional_directory(path)? {
            continue;
        }
        append_tree_to_zip(
            &mut zip,
            path,
            path,
            label,
            is_local,
            options,
            &mut entry_count,
            max_entries,
            &mut total_packed_bytes,
            limits.entry_bytes,
            limits.total_bytes,
        )?;
    }

    let mut finished_file = zip
        .finish()
        .map_err(|e| format!("封口快照 ZIP 归档失败：{e}"))?;
    finished_file
        .flush()
        .and_then(|()| finished_file.sync_all())
        .map_err(|e| format!("落盘同步快照 ZIP 文件失败：{e}"))?;

    if max_central_directory_bytes == MAX_ZIP_CENTRAL_DIRECTORY_BYTES {
        validate_zip_central_directory_limits(&mut finished_file, max_entries)
    } else {
        validate_zip_central_directory_limits_with_byte_limit(
            &mut finished_file,
            max_entries,
            max_central_directory_bytes,
        )
        .map(|_| ())
    }
    .map_err(|e| format!("快照 ZIP 中央目录预检未通过：{e}"))?;

    let size_bytes = finished_file
        .metadata()
        .map(|m| m.len())
        .map_err(|e| format!("读取快照文件大小失败：{e}"))?;
    let sha256 = compute_reader_sha256(&mut finished_file)?;
    // 封口后的同一句柄交给正式恢复计划复核，检查全部条目和本体目录映射。
    open_save_zip(finished_file)
        .and_then(|mut archive| snapshot_plan(&mut archive, game, true))
        .map_err(|err| format!("快照恢复预检未通过，已中止提交：{err}"))?;

    Ok((size_bytes, sha256))
}

fn validate_pack_root_not_reparse(root_dir: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(root_dir) {
        Ok(meta) => {
            if is_reparse_point_meta(&meta) {
                return Err(format!(
                    "安全拦截：待打包的 {label} 根目录 {:?} 为重解析点，拒绝打包",
                    root_dir
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "检查待打包 {label} 根目录 {:?} 失败：{e}",
            root_dir
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn append_tree_to_zip(
    zip: &mut ZipWriter<File>,
    root_dir: &Path,
    current_dir: &Path,
    zip_prefix: &str,
    is_local: bool,
    options: SimpleFileOptions,
    entry_count: &mut usize,
    max_entries: usize,
    total_packed_bytes: &mut u64,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<(), String> {
    let mut entries_vec = Vec::new();
    let read_dir = fs::read_dir(current_dir)
        .map_err(|e| format!("遍历待快照目录 {:?} 失败：{e}", current_dir))?;

    for item in read_dir {
        let entry = item.map_err(|e| format!("读取待快照目录项失败：{e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取文件元数据 {:?} 失败：{e}", path))?;
        // 严禁跟随符号链接或目录联接重解析点打包宿主机外部文件
        if is_reparse_point_meta(&meta) || (!meta.is_file() && !meta.is_dir()) {
            return Err(format!(
                "安全拦截：待快照条目 {path:?} 为重解析点或非常规文件，已中止打包"
            ));
        }
        entries_vec.push((path, meta.is_dir(), meta.is_file(), meta.len()));
    }

    // 按路径稳定排序，保证生成的 ZIP 条目顺序确定可复现
    entries_vec.sort_by(|a, b| a.0.cmp(&b.0));

    if (entries_vec.is_empty() && current_dir != root_dir) || (is_local && current_dir == root_dir)
    {
        if *entry_count >= max_entries {
            return Err(format!(
                "安全拦截：待快照条目总数超出允许上限（{}），已中止打包",
                max_entries
            ));
        }
        *entry_count += 1;

        let rel = current_dir
            .strip_prefix(root_dir)
            .map_err(|_| format!("计算子目录相对路径 {:?} 失败", current_dir))?;
        let zip_dir_name = if rel.as_os_str().is_empty() {
            format!("{zip_prefix}/")
        } else {
            let safe_rel =
                validate_safe_relative_path(rel.to_str().ok_or("存档目录名包含非法字符")?)
                    .map_err(|e| format!("存档目录包含非法路径组件：{e}"))?;
            format!("{}/{}/", zip_prefix, path_to_slash_string(&safe_rel))
        };
        zip.add_directory(zip_dir_name, options)
            .map_err(|e| format!("写入快照空目录条目失败：{e}"))?;
    }

    for (path, is_dir, is_file, file_len) in entries_vec {
        if is_dir {
            append_tree_to_zip(
                zip,
                root_dir,
                &path,
                zip_prefix,
                is_local,
                options,
                entry_count,
                max_entries,
                total_packed_bytes,
                max_entry_bytes,
                max_total_bytes,
            )?;
        } else if is_file {
            if *entry_count >= max_entries {
                return Err(format!(
                    "安全拦截：待快照条目总数超出允许上限（{}），已中止打包",
                    max_entries
                ));
            }
            *entry_count += 1;

            let rel = path
                .strip_prefix(root_dir)
                .map_err(|_| format!("计算文件相对路径 {:?} 失败", path))?;
            let safe_rel =
                validate_safe_relative_path(rel.to_str().ok_or("存档文件名包含非法字符")?)
                    .map_err(|e| format!("待快照文件名包含不安全字符：{e}"))?;
            let zip_entry_name = format!("{}/{}", zip_prefix, path_to_slash_string(&safe_rel));

            // 打包端与回滚端共用单文件与累计字节预算，防止产出无法回滚的超大快照或误淘汰旧快照
            let remaining_total = max_total_bytes.saturating_sub(*total_packed_bytes);
            if file_len > max_entry_bytes {
                return Err(format!(
                    "安全拦截：待快照单文件 {:?} 体积（{} 字节）超出单文件上限（{} 字节），已中止打包",
                    zip_entry_name, file_len, max_entry_bytes
                ));
            }
            if file_len > remaining_total {
                return Err(format!(
                    "安全拦截：待快照累计体积将超出总字节上限（{} 字节），已中止打包",
                    max_total_bytes
                ));
            }

            zip.start_file(&zip_entry_name, options)
                .map_err(|e| format!("创建 ZIP 条目 [{zip_entry_name}] 失败：{e}"))?;
            let path = checked_child(root_dir, &safe_rel)?;
            let src_file = open_save_file(&path)?;
            let entry_budget = max_entry_bytes.min(remaining_total);
            let mut limited_reader = src_file.take(entry_budget.saturating_add(1));
            let copied = io::copy(&mut limited_reader, zip)
                .map_err(|e| format!("压缩写入存档文件 {:?} 失败：{e}", path))?;

            if copied > entry_budget {
                if copied > max_entry_bytes {
                    return Err(format!(
                        "安全拦截：待快照单文件 {:?} 实际写入体积超出单文件上限（{} 字节），已中止打包",
                        zip_entry_name, max_entry_bytes
                    ));
                }
                return Err(format!(
                    "安全拦截：待快照累计体积超出总字节上限（{} 字节），已中止打包",
                    max_total_bytes
                ));
            }
            *total_packed_bytes = total_packed_bytes.saturating_add(copied);
        }
    }

    Ok(())
}

#[derive(Default)]
pub(super) struct SnapshotLocalDirs {
    declarations: Vec<String>,
    pub(super) roots: Vec<(String, PathBuf)>,
}

pub(super) fn snapshot_local_roots(
    vault: &VaultLayout,
    game: &GameProfile,
) -> Result<SnapshotLocalDirs, String> {
    declared_snapshot_roots(vault, game, None)
}

pub(super) fn declared_snapshot_roots(
    vault: &VaultLayout,
    game: &GameProfile,
    pending_slot: Option<&Path>,
) -> Result<SnapshotLocalDirs, String> {
    if game.policy.game_dir_read_only || game.policy.local_save_subdirs.is_empty() {
        return Ok(SnapshotLocalDirs::default());
    }
    let root = raw_game_root(vault, game);
    ensure_no_reparse_points_in_path(&root).map_err(|e| e.to_string())?;
    if !optional_directory(&root)? {
        return Ok(SnapshotLocalDirs::default());
    }
    let mut paths = declared_local_dirs(game)?;
    paths.sort_by_key(|path| path.components().count());
    let declarations = paths
        .iter()
        .map(|path| path_to_slash_string(path))
        .collect();
    let mut selected: Vec<(String, PathBuf)> = Vec::new();
    for sub in paths {
        let label = format!("GameLocal/{}", path_to_slash_string(&sub));
        let target = checked_child(&root, &sub)?;
        check_save_entry(&label, false)?;
        // 导入可能首次创建声明的本体目录，嵌套声明仍由最外层根统一计数。
        if !optional_directory(&target)?
            && !pending_slot.is_some_and(|slot| relative_suffix(slot, &target).is_some())
        {
            continue;
        }
        let mut covered = false;
        for (parent_label, parent) in &selected {
            if paths_overlap(parent, &target).map_err(|e| e.to_string())? {
                if label
                    .to_lowercase()
                    .starts_with(&format!("{}/", parent_label.to_lowercase()))
                {
                    covered = true;
                    break;
                }
                return Err(format!(
                    "本体存档子目录 {target:?} 与 {parent:?} 指向重叠路径"
                ));
            }
        }
        if !covered {
            selected.push((label, target));
        }
    }
    Ok(SnapshotLocalDirs {
        declarations,
        roots: selected,
    })
}
