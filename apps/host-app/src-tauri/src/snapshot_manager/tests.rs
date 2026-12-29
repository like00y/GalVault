use std::fs;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use galvault_core::{
    GameProfile, GameStorageMode, MAX_AUTO_SNAPSHOTS_PER_GAME, SandboxPolicy, SnapshotKind,
    SnapshotMeta, VaultLayout,
};
use uuid::Uuid;

use super::migration_create::{
    create_snapshot_in_vault, delete_snapshot_in_vault, delete_stored_snapshot,
    prune_excess_auto_snapshots, publish_legacy_snapshot,
};
use super::restore_swap::{SaveDirSwap, TempSaveTree, switch_save_dirs};
use super::transfer::{import_save_with_limits, publish_export, stored_snapshot_path};
use super::{ExternalSaveTargetSlot, ImportExternalSaveRequest, SaveLimits, remove_dir_all_force};
use crate::db::VaultDb;

struct SnapshotFixture {
    db: VaultDb,
    vault: VaultLayout,
    game: GameProfile,
    workspace: TempSaveTree,
}

impl SnapshotFixture {
    fn new(local: &[&str]) -> Self {
        let target = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .canonicalize()
            .unwrap();
        let workspace = TempSaveTree::new(&target).unwrap();
        let vault = VaultLayout::new(workspace.0.join("vault")).unwrap();
        let mut db = VaultDb::open_in_vault(&vault).unwrap();
        let game = db
            .insert_game_with_next_serial(GameProfile {
                game_id: "snapshot_test".into(),
                serial_code: String::new(),
                title: "快照测试".into(),
                storage_mode: GameStorageMode::ManagedInVault,
                exe_relative_path: "Game.exe".into(),
                cover_image_path: None,
                icon_png_base64: None,
                theme_color_hex: None,
                tags: Vec::new(),
                is_favorite: false,
                policy: SandboxPolicy {
                    game_dir_read_only: false,
                    local_save_subdirs: local.iter().map(|s| s.to_string()).collect(),
                    ..SandboxPolicy::default()
                },
                detected_rtp: None,
                total_play_seconds: 0,
                last_played_at: None,
                created_at: "2026-01-01T00:00:00Z".into(),
                security_status: Default::default(),
                play_status: Default::default(),
                notes: None,
                detected_engine: None,
            })
            .unwrap();
        vault.init_game_profile_dirs(&game.game_id).unwrap();
        fs::create_dir_all(vault.game_dir(&game.game_id).unwrap()).unwrap();
        Self {
            db,
            vault,
            game,
            workspace,
        }
    }

    fn snapshot(&mut self, kind: SnapshotKind) -> (SnapshotMeta, PathBuf) {
        let meta = create_snapshot_in_vault(
            &self.vault,
            &mut self.db,
            &self.game.game_id,
            kind,
            None,
            self.game.created_at.clone(),
        )
        .unwrap();
        let path = stored_snapshot_path(&self.vault, &meta).unwrap();
        (meta, path)
    }
}

#[test]
fn failed_restore_plan_never_publishes_or_rotates_ordinary_snapshots() {
    let mut f = SnapshotFixture::new(&["Slots"]);
    let id = f.game.game_id.clone();
    let save = f.vault.saves_dir(&id).unwrap().join("Documents/slot.sav");
    let local = f.vault.game_dir(&id).unwrap().join("Slots/slot.sav");
    fs::create_dir(local.parent().unwrap()).unwrap();
    for path in [&save, &local] {
        fs::write(path, b"original").unwrap();
    }
    for _ in 0..MAX_AUTO_SNAPSHOTS_PER_GAME {
        f.snapshot(SnapshotKind::Auto);
    }
    let before = f.db.list_snapshots_with_sha256(&id).unwrap();
    let dir = f.vault.game_snapshots_dir(&id).unwrap();
    let blocked = save.with_file_name("bad.cmd");
    fs::write(&blocked, b"test").unwrap();
    for kind in [SnapshotKind::Auto, SnapshotKind::Manual] {
        let err = create_snapshot_in_vault(
            &f.vault,
            &mut f.db,
            &id,
            kind,
            None,
            "2026-01-02T00:00:00Z".into(),
        )
        .unwrap_err();
        assert!(err.contains("恢复预检") && err.contains("bad.cmd"), "{err}");
        assert_eq!(f.db.list_snapshots_with_sha256(&id).unwrap(), before);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), before.len());
    }
    for (snap, hash) in &before {
        super::check_game_snapshot(&f.game, &dir.join(&snap.file_name), hash).unwrap();
    }
    fs::remove_file(blocked).unwrap();
    for path in [&save, &local] {
        fs::write(path, b"changed").unwrap();
    }
    let (snap, hash) = &before[0];
    super::restore_game_snapshot(
        &f.vault,
        &id,
        Some(&f.game),
        &dir.join(&snap.file_name),
        Some(hash),
        true,
        || Ok(()),
    )
    .unwrap();
    for path in [&save, &local] {
        assert_eq!(fs::read(path).unwrap(), b"original");
    }
}

#[test]
fn legacy_publication_rechecks_a_late_occupant_without_overwriting_it() {
    let mut f = SnapshotFixture::new(&[]);
    let (_, original) = f.snapshot(SnapshotKind::Auto);
    let bytes = fs::read(&original).unwrap();
    for identical in [false, true] {
        let dest = f.workspace.0.join(format!("late-{identical}.zip"));
        let mut source = super::open_save_file(&original).unwrap();
        let initial = fs::symlink_metadata(&dest);
        assert_eq!(
            initial.as_ref().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let occupant: &[u8] = if identical { &bytes } else { b"other" };
        fs::write(&dest, occupant).unwrap();
        let result = publish_legacy_snapshot(&mut source, &dest, initial);
        if identical {
            assert!(result.unwrap().is_some());
        } else {
            let err = result.unwrap_err();
            assert!(err.contains("迁移冲突") && err.contains("SHA-256"), "{err}");
        }
        assert_eq!(fs::read(&dest).unwrap(), occupant);
        assert_eq!(fs::read(&original).unwrap(), bytes);
        assert!(fs::read_dir(&f.workspace.0).unwrap().all(|p| {
            !p.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("tmp_migrate_")
        }));
    }
}

#[test]
fn legacy_metadata_failure_aborts_before_copy_and_late_export_never_replaces() {
    use std::io::Seek;
    let mut f = SnapshotFixture::new(&[]);
    let (_, original) = f.snapshot(SnapshotKind::Manual);
    let mut source = super::open_save_file(&original).unwrap();
    let dest = f.workspace.0.join("output.zip");
    let err = publish_legacy_snapshot(
        &mut source,
        &dest,
        Err(io::ErrorKind::PermissionDenied.into()),
    )
    .unwrap_err();
    assert!(err.contains("查询迁移目标"), "{err}");
    assert_eq!(source.stream_position().unwrap(), 0);
    assert!(!dest.try_exists().unwrap());

    let temp = f.workspace.0.join("export.part");
    fs::write(&temp, b"snapshot").unwrap();
    fs::write(&dest, b"new arrival").unwrap();
    let err = publish_export(&temp, &dest, None).unwrap_err();
    assert!(err.contains("导出冲突"), "{err}");
    assert_eq!(fs::read(dest).unwrap(), b"new arrival");
}

fn hold_against_rename(path: &Path) -> fs::File {
    use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .open(path)
        .unwrap()
}

fn pending_zip(original: &Path) -> PathBuf {
    assert!(!original.try_exists().unwrap());
    let files: Vec<_> = fs::read_dir(original.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(".deleting.")
        })
        .collect();
    assert_eq!(files.len(), 1);
    files[0].clone()
}

#[test]
fn snapshot_delete_renames_before_database_and_compensates_on_failure() {
    let mut env = SnapshotFixture::new(&[]);
    let (meta, zip) = env.snapshot(SnapshotKind::Manual);
    let original = fs::read(&zip).unwrap();
    let sql = rusqlite::Connection::open(env.vault.db_path()).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER stop_deletion BEFORE DELETE ON snapshots
        BEGIN SELECT RAISE(ABORT, '模拟索引删除失败'); END;",
    )
    .unwrap();
    let err = delete_snapshot_in_vault(&env.vault, &mut env.db, &meta.game_id, &meta.snapshot_id)
        .unwrap_err();
    assert!(err.contains("模拟索引删除失败"), "{err}");
    assert_eq!(fs::read(&zip).unwrap(), original);
    assert_eq!(fs::read_dir(zip.parent().unwrap()).unwrap().count(), 1);
    assert!(
        env.db
            .get_snapshot(&meta.game_id, &meta.snapshot_id)
            .unwrap()
            .is_some()
    );

    // 模拟回滚时原位置已不可用，错误必须保留两次失败及可找回文件的位置。
    let mut stranded = PathBuf::new();
    let err = delete_stored_snapshot(&env.vault, &meta, |id| {
        stranded = pending_zip(&zip);
        fs::create_dir(&zip).unwrap();
        env.db.delete_snapshot(id)
    })
    .unwrap_err();
    assert!(
        err.contains("模拟索引删除失败")
            && err.contains("回滚改名")
            && err.contains(&stranded.display().to_string()),
        "{err}"
    );
    assert_eq!(fs::read(&stranded).unwrap(), original);
}

#[test]
fn long_snapshot_paths_roll_back_without_replacing_a_new_occupant() {
    let mut env = SnapshotFixture::new(&[]);
    let (meta, original) = env.snapshot(SnapshotKind::Manual);
    let vault = VaultLayout::new(env.vault.root().join(r"deep-snapshots-01\".repeat(16))).unwrap();
    let zip = stored_snapshot_path(&vault, &meta).unwrap();
    assert!(zip.to_str().unwrap().encode_utf16().count() > 260);
    fs::create_dir_all(zip.parent().unwrap()).unwrap();
    let data = fs::read(original).unwrap();
    fs::write(&zip, &data).unwrap();
    let mut pending = PathBuf::new();
    for occupied in [false, true] {
        let err = delete_stored_snapshot(&vault, &meta, |_| {
            pending = pending_zip(&zip);
            if occupied {
                fs::write(&zip, b"new").unwrap();
            }
            Err("模拟索引删除失败".into())
        })
        .unwrap_err();
        assert!(err.contains("模拟索引删除失败"), "{err}");
        if occupied {
            assert!(err.contains("拒绝覆盖"), "{err}");
            assert_eq!(fs::read(&zip).unwrap(), b"new");
            assert_eq!(fs::read(&pending).unwrap(), data);
        } else {
            assert_eq!(fs::read(&zip).unwrap(), data);
            assert!(!pending.try_exists().unwrap());
        }
    }
}

#[test]
fn rollback_refuses_to_replace_a_new_regular_zip() {
    let mut env = SnapshotFixture::new(&[]);
    let (meta, zip) = env.snapshot(SnapshotKind::Manual);
    let original = fs::read(&zip).unwrap();
    let mut stranded = PathBuf::new();
    let err = delete_stored_snapshot(&env.vault, &meta, |_| {
        stranded = pending_zip(&zip);
        fs::write(&zip, b"new occupant").unwrap();
        Err("模拟索引删除失败".into())
    })
    .unwrap_err();
    for part in [
        "模拟索引删除失败",
        "回滚",
        "冲突",
        stranded.to_str().unwrap(),
    ] {
        assert!(err.contains(part), "{err}");
    }
    assert_eq!(fs::read(zip).unwrap(), b"new occupant");
    assert_eq!(fs::read(stranded).unwrap(), original);
    assert!(
        env.db
            .get_snapshot(&meta.game_id, &meta.snapshot_id)
            .unwrap()
            .is_some()
    );
}

#[test]
fn manual_delete_succeeds_when_committed_pending_zip_is_locked() {
    let mut env = SnapshotFixture::new(&[]);
    let (meta, zip) = env.snapshot(SnapshotKind::Manual);
    let original = fs::read(&zip).unwrap();
    // 通过独立写事务让删除等待，确保能在改名和提交之间锁住待删文件。
    let writer = rusqlite::Connection::open(env.vault.db_path()).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (pending, lock) = std::thread::scope(|scope| {
        let deleting = scope.spawn(|| {
            delete_snapshot_in_vault(&env.vault, &mut env.db, &meta.game_id, &meta.snapshot_id)
        });
        let start = std::time::Instant::now();
        while zip.try_exists().unwrap() {
            assert!(start.elapsed() < std::time::Duration::from_secs(4));
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let pending = pending_zip(&zip);
        // 原名消失时改名句柄可能尚未关闭。只重试共享冲突，仍不共享删除权限。
        use windows::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        let lock = loop {
            match fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .open(&pending)
            {
                Ok(file) => break file,
                Err(e)
                    if e.raw_os_error() == Some(32)
                        && start.elapsed() < std::time::Duration::from_secs(4) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(3));
                }
                Err(e) => panic!("锁定待删快照失败：{e}"),
            }
        };
        writer.execute_batch("COMMIT").unwrap();
        deleting.join().unwrap().unwrap();
        (pending, lock)
    });
    assert!(
        env.db
            .get_snapshot(&meta.game_id, &meta.snapshot_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(fs::read(&pending).unwrap(), original);
    drop(lock);
}

#[test]
fn snapshot_rename_failure_keeps_index_and_missing_zip_allows_orphan_cleanup() {
    let mut env = SnapshotFixture::new(&[]);
    let (meta, zip) = env.snapshot(SnapshotKind::Manual);
    let lock = hold_against_rename(&zip);
    let err = delete_snapshot_in_vault(&env.vault, &mut env.db, &meta.game_id, &meta.snapshot_id)
        .unwrap_err();
    assert!(err.contains("改名") && err.contains("保留索引"), "{err}");
    assert!(
        env.db
            .get_snapshot(&meta.game_id, &meta.snapshot_id)
            .unwrap()
            .is_some()
    );
    assert!(zip.is_file());
    drop(lock);
    fs::remove_file(&zip).unwrap();
    delete_snapshot_in_vault(&env.vault, &mut env.db, &meta.game_id, &meta.snapshot_id).unwrap();
    assert!(
        env.db
            .get_snapshot(&meta.game_id, &meta.snapshot_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn committed_deletion_reports_pending_cleanup_without_restoring_the_index() {
    let mut env = SnapshotFixture::new(&[]);
    let (meta, zip) = env.snapshot(SnapshotKind::Manual);
    let mut lock = None;
    let warning = delete_stored_snapshot(&env.vault, &meta, |id| {
        lock = Some(hold_against_rename(&pending_zip(&zip)));
        env.db.delete_snapshot(id)
    })
    .unwrap()
    .unwrap();
    let pending = pending_zip(&zip);
    assert!(
        warning.contains("索引已删除") && warning.contains(&pending.display().to_string()),
        "{warning}"
    );
    assert!(
        env.db
            .get_snapshot(&meta.game_id, &meta.snapshot_id)
            .unwrap()
            .is_none()
    );
    drop(lock);
    fs::remove_file(pending).unwrap();
}

#[test]
fn created_auto_snapshot_survives_prune_failure_and_retry_counts_only_committed_deletions() {
    let mut env = SnapshotFixture::new(&[]);
    let (old, zip) = env.snapshot(SnapshotKind::Auto);
    for _ in 1..MAX_AUTO_SNAPSHOTS_PER_GAME {
        env.snapshot(SnapshotKind::Auto);
    }
    let lock = hold_against_rename(&zip);
    let (new, new_zip) = env.snapshot(SnapshotKind::Auto);
    let (record, hash) = env
        .db
        .get_snapshot_with_sha256(&new.game_id, &new.snapshot_id)
        .unwrap()
        .unwrap();
    assert_eq!(record, new);
    assert_eq!(super::compute_file_sha256(&new_zip).unwrap(), hash);
    assert!(zip.is_file());
    assert!(
        env.db
            .get_snapshot(&old.game_id, &old.snapshot_id)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        env.db
            .list_auto_snapshots_oldest_first(&new.game_id)
            .unwrap()
            .len(),
        MAX_AUTO_SNAPSHOTS_PER_GAME + 1
    );
    drop(lock);
    assert_eq!(
        prune_excess_auto_snapshots(&env.vault, &mut env.db, &new.game_id).unwrap(),
        1
    );
    assert!(!zip.exists());
    assert!(
        env.db
            .get_snapshot(&old.game_id, &old.snapshot_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(super::compute_file_sha256(&new_zip).unwrap(), hash);
}

#[test]
fn read_only_game_files_do_not_consume_standard_save_budget() {
    let mut env = SnapshotFixture::new(&["Slots"]);
    env.game.policy.game_dir_read_only = true;
    env.db.update_game(&env.game).unwrap();
    let local = env.vault.game_dir(&env.game.game_id).unwrap().join("Slots");
    fs::create_dir_all(&local).unwrap();
    let large = local.join("huge.dat");
    fs::File::create(&large)
        .unwrap()
        .set_len(super::MAX_RESTORE_ENTRY_BYTES + 1)
        .unwrap();
    let incoming = env.workspace.0.join("incoming");
    fs::create_dir(&incoming).unwrap();
    fs::write(incoming.join("new.sav"), b"new").unwrap();
    for slot in [
        ExternalSaveTargetSlot::Documents,
        ExternalSaveTargetSlot::AppDataRoaming,
    ] {
        let req = ImportExternalSaveRequest {
            game_id: env.game.game_id.clone(),
            source_path: incoming.clone(),
            target_slot: slot,
            replace_existing: false,
        };
        let result = import_save_with_limits(
            &env.vault,
            &mut env.db,
            &env.game,
            &req,
            env.game.created_at.clone(),
            SaveLimits::default(),
            |_| Ok(()),
        )
        .unwrap();
        assert_eq!(
            fs::read(result.target_path.join("new.sav")).unwrap(),
            b"new"
        );
        assert_eq!(
            fs::metadata(&large).unwrap().len(),
            super::MAX_RESTORE_ENTRY_BYTES + 1
        );
    }
}

#[test]
fn merged_long_names_obey_zip_central_directory_budget_before_switching() {
    let mut env = SnapshotFixture::new(&["Slots"]);
    let id = &env.game.game_id;
    let target = env.vault.saves_dir(id).unwrap().join("Documents");
    let incoming = env.workspace.0.join("incoming");
    fs::create_dir(&incoming).unwrap();
    fs::create_dir(env.vault.game_dir(id).unwrap().join("Slots")).unwrap();
    fs::write(target.join("old.sav"), b"old").unwrap();
    let name = format!("{}.sav", "长路径".repeat(26));
    fs::write(incoming.join(&name), b"new").unwrap();
    // 用真实保护快照的条目名校准旧布局，再精确注入差一个字节的合并限额。
    let (_, prior) = env.snapshot(SnapshotKind::Manual);
    let archive = zip::ZipArchive::new(fs::File::open(prior).unwrap()).unwrap();
    let old: u64 = archive.file_names().map(|n| 46 + n.len() as u64).sum();
    let path = format!("Saves/Documents/{name}");
    let combined = old + 46 + path.len() as u64;
    let req = ImportExternalSaveRequest {
        game_id: env.game.game_id.clone(),
        source_path: incoming,
        target_slot: ExternalSaveTargetSlot::Documents,
        replace_existing: false,
    };
    let mut import = |limit| {
        import_save_with_limits(
            &env.vault,
            &mut env.db,
            &env.game,
            &req,
            env.game.created_at.clone(),
            SaveLimits {
                central_directory_bytes: limit,
                ..SaveLimits::default()
            },
            |_| Ok(()),
        )
    };
    let err = import(combined - 1).unwrap_err();
    assert!(
        err.contains("中央目录") && err.contains("已中止导入"),
        "{err}"
    );
    assert_eq!(fs::read(target.join("old.sav")).unwrap(), b"old");
    assert!(!target.join(&name).exists());
    import(combined).unwrap();
    assert_eq!(fs::read(target.join(&name)).unwrap(), b"new");
    let (_, after) = env.snapshot(SnapshotKind::Manual);
    let bytes = fs::read(after).unwrap();
    let eocd = bytes.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
    assert_eq!(
        u32::from_le_bytes(bytes[eocd + 12..eocd + 16].try_into().unwrap()) as u64,
        combined
    );

    let mut full = super::SaveBudget::default();
    assert_eq!(full.limits.central_directory_bytes, 64 * 1024 * 1024);
    let long_name = "a".repeat(4096 - 46);
    for _ in 0..16_384 {
        // 模拟近上限的长路径布局，无需在磁盘创建两万个文件。
        full.check_zip_entry(&long_name, false, 0).unwrap();
    }
    assert!(
        full.check_zip_entry(&path, false, 0)
            .unwrap_err()
            .contains("中央目录")
    );
}

#[test]
fn merged_import_checks_the_whole_layout_before_switching_and_counts_overwrites_once() {
    for (slot, declarations) in [
        (ExternalSaveTargetSlot::Documents, vec!["Slots", "Other"]),
        (
            ExternalSaveTargetSlot::LocalSaveSubdir {
                relative_path: "slots".into(),
            },
            vec!["Slots", "Other"],
        ),
        (
            ExternalSaveTargetSlot::LocalSaveSubdir {
                relative_path: "Slots/Nested".into(),
            },
            vec!["Slots", "Slots/Nested", "Other"],
        ),
    ] {
        let mut env = SnapshotFixture::new(&declarations);
        let vault = &env.vault;
        let id = &env.game.game_id;
        let saves = vault.saves_dir(id).unwrap();
        let root = vault.game_dir(id).unwrap();
        let target = match &slot {
            ExternalSaveTargetSlot::Documents => saves.join("Documents"),
            ExternalSaveTargetSlot::LocalSaveSubdir { relative_path } => root.join(relative_path),
            _ => unreachable!(),
        };
        let source = env.workspace.0.join("incoming");
        for dir in [&target, &source, &root.join("Other"), &root.join("Slots")] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(target.join("old.sav"), b"old").unwrap();
        fs::write(saves.join("SavedGames/keep.sav"), b"1").unwrap();
        fs::write(saves.join("root.sav"), b"12").unwrap();
        fs::write(
            vault.registry_dir(id).unwrap().join("game_hkcu.reg"),
            b"123",
        )
        .unwrap();
        fs::write(root.join("Slots/keep.sav"), b"1234").unwrap();
        fs::write(root.join("Other/keep.sav"), b"12345").unwrap();
        fs::write(source.join("new.sav"), b"new").unwrap();
        let req = ImportExternalSaveRequest {
            game_id: id.clone(),
            source_path: source.clone(),
            target_slot: slot,
            replace_existing: false,
        };
        let import = |db: &mut VaultDb, limits, expect_switch: bool| {
            import_save_with_limits(
                vault,
                db,
                &env.game,
                &req,
                env.game.created_at.clone(),
                limits,
                |_| {
                    assert!(expect_switch, "预算失败时不能执行目录切换后的验证");
                    Ok(())
                },
            )
        };
        // 旧布局共 18 字节。单独导入 3 字节未超限，合并后为 21 字节。
        let mut limits = SaveLimits {
            total_bytes: 18,
            ..SaveLimits::default()
        };
        let err = import(&mut env.db, limits, false).unwrap_err();
        assert!(
            err.contains("总字节") && err.contains("已中止导入"),
            "{err}"
        );
        assert_eq!(fs::read(target.join("old.sav")).unwrap(), b"old");
        assert!(!target.join("new.sav").exists());
        // 直接以保护快照实际生成的条目数作为上限，覆盖空槽和嵌套本体声明。
        let backup = env.db.list_snapshots(id).unwrap().pop().unwrap();
        let zip =
            fs::File::open(vault.game_snapshots_dir(id).unwrap().join(backup.file_name)).unwrap();
        limits.entries = zip::ZipArchive::new(zip).unwrap().len();
        limits.total_bytes = 21;
        let err = import(&mut env.db, limits, false).unwrap_err();
        assert!(err.contains("条目数"), "{err}");
        assert_eq!(fs::read(target.join("old.sav")).unwrap(), b"old");
        assert!(!target.join("new.sav").exists());

        fs::rename(source.join("new.sav"), source.join("old.sav")).unwrap();
        limits.total_bytes = 18;
        // 未切换的 Other 目录中仍有一个 5 字节文件。
        limits.entry_bytes = 4;
        let err = import(&mut env.db, limits, false).unwrap_err();
        assert!(err.contains("单文件") && err.contains("Other"), "{err}");
        assert_eq!(fs::read(target.join("old.sav")).unwrap(), b"old");
        limits.entry_bytes = 5;
        let result = import(&mut env.db, limits, true).unwrap();
        assert_eq!(result.imported_bytes, 3);
        assert_eq!(fs::read(target.join("old.sav")).unwrap(), b"new");
        assert_eq!(fs::read(root.join("Other/keep.sav")).unwrap(), b"12345");
    }
}

#[test]
fn first_nested_import_counts_new_local_root_and_replaces_empty_ancestor_entry() {
    for existing_parent in [false, true] {
        let mut env = SnapshotFixture::new(&["Player", "Player/Data/Slot"]);
        let parent = env
            .vault
            .game_dir(&env.game.game_id)
            .unwrap()
            .join("Player/Data");
        if existing_parent {
            fs::create_dir_all(&parent).unwrap();
        }
        let source = env.workspace.0.join("incoming");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("state.sav"), b"state").unwrap();
        let req = ImportExternalSaveRequest {
            game_id: env.game.game_id.clone(),
            source_path: source,
            target_slot: ExternalSaveTargetSlot::LocalSaveSubdir {
                relative_path: "Player/Data/Slot".into(),
            },
            replace_existing: true,
        };
        // 五个空标准槽位、本体根和一个文件。切换后中间目录已非空。
        for entries in [6, 7] {
            let result = import_save_with_limits(
                &env.vault,
                &mut env.db,
                &env.game,
                &req,
                env.game.created_at.clone(),
                SaveLimits {
                    entries,
                    ..SaveLimits::default()
                },
                |_| Ok(()),
            );
            if entries == 6 {
                assert!(result.unwrap_err().contains("条目数"));
                assert_eq!(parent.try_exists().unwrap(), existing_parent);
                assert!(!parent.join("Slot").exists());
            } else {
                result.unwrap();
                assert_eq!(fs::read(parent.join("Slot/state.sav")).unwrap(), b"state");
            }
        }
    }
}

#[test]
fn committed_switch_collects_all_locked_backups_and_the_first_file_error() {
    let f = SnapshotFixture::new(&[]);
    let base = &f.workspace.0;
    let mut swaps = Vec::new();
    for name in ["first", "second", "free"] {
        let live = base.join(name);
        let stage = base.join(format!("stage-{name}"));
        fs::create_dir(&live).unwrap();
        fs::create_dir(&stage).unwrap();
        fs::write(live.join(format!("{name}.sav")), b"old").unwrap();
        fs::write(stage.join("slot.sav"), b"new").unwrap();
        swaps.push(SaveDirSwap::new(live, Some(stage), base));
    }
    let backups: Vec<_> = swaps.iter().map(|swap| swap.backup.clone()).collect();
    let mut locks = Vec::new();
    let cleanup = switch_save_dirs(
        &mut swaps,
        || {
            locks.push(hold_against_rename(&backups[0].join("first.sav")));
            locks.push(hold_against_rename(&backups[1].join("second.sav")));
            Ok(())
        },
        |from, to| fs::rename(from, to),
    )
    .unwrap();
    assert_eq!(cleanup.residual_dirs, backups[..2]);
    let first = cleanup.first_error.unwrap();
    assert!(
        first.contains("first.sav") && first.contains("清理文件"),
        "{first}"
    );
    assert!(!backups[2].exists());
    for name in ["first", "second", "free"] {
        assert_eq!(fs::read(base.join(name).join("slot.sav")).unwrap(), b"new");
    }
    drop(locks);
    assert!(
        super::cleanup_committed_dirs(cleanup.residual_dirs.iter().map(PathBuf::as_path))
            .residual_dirs
            .is_empty()
    );
}

#[test]
fn failed_snapshot_switch_restores_live_data_or_keeps_backup_on_fatal_error() {
    for restore_fails in [false, true] {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .canonicalize()
            .unwrap()
            .join(format!("restore-compensation-{}", Uuid::new_v4()));
        let profile = base.join("profile");
        let stage = base.join("stage");
        let game_local = base.join("game/saves");
        for (root, data) in [(&profile, b"original"), (&stage, b"snapshot")] {
            for which in ["Saves", "Registry"] {
                let dir = root.join(which);
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("data"), data).unwrap();
            }
        }
        fs::create_dir_all(&game_local).unwrap();
        fs::write(game_local.join("data"), b"original local").unwrap();
        fs::create_dir(stage.join("GameLocal")).unwrap();
        fs::write(stage.join("GameLocal/data"), b"snapshot local").unwrap();
        let mut dirs = [
            SaveDirSwap::new(profile.join("Saves"), Some(stage.join("Saves")), &base),
            SaveDirSwap::new(
                profile.join("Registry"),
                Some(stage.join("Registry")),
                &base,
            ),
            SaveDirSwap::new(game_local.clone(), Some(stage.join("GameLocal")), &base),
        ];
        let backup = dirs[0].backup.clone();

        let err = switch_save_dirs(
            &mut dirs,
            || Ok(()),
            |from, to| {
                if from == stage.join("GameLocal") || (restore_fails && from == backup) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                fs::rename(from, to)
            },
        )
        .unwrap_err();
        assert!(err.contains("应用存档目录"), "{err}");
        assert_eq!(
            fs::read(game_local.join("data")).unwrap(),
            b"original local"
        );
        assert_eq!(
            fs::read(profile.join("Registry/data")).unwrap(),
            b"original"
        );
        if restore_fails {
            assert!(
                err.contains("致命错误")
                    && err.contains(backup.file_name().unwrap().to_str().unwrap()),
                "{err}"
            );
            assert_eq!(fs::read(backup.join("data")).unwrap(), b"original");

            // 后续成功回滚只清理它自己的备份。
            fs::create_dir(profile.join("Saves")).unwrap();
            let mut retry = [
                SaveDirSwap::new(profile.join("Saves"), Some(stage.join("Saves")), &base),
                SaveDirSwap::new(
                    profile.join("Registry"),
                    Some(stage.join("Registry")),
                    &base,
                ),
                SaveDirSwap::new(game_local, Some(stage.join("GameLocal")), &base),
            ];
            let cleanup =
                switch_save_dirs(&mut retry, || Ok(()), |from, to| fs::rename(from, to)).unwrap();
            assert!(cleanup.residual_dirs.is_empty());
            assert!(remove_dir_all_force(&backup).unwrap_err().contains("保留"));
            assert!(remove_dir_all_force(&base).unwrap_err().contains("保留"));
            assert_eq!(fs::read(backup.join("data")).unwrap(), b"original");
            // 仅在测试结束时手动移除已核对的模拟备份。
            fs::remove_file(backup.join("data")).unwrap();
            fs::remove_dir(&backup).unwrap();
        } else {
            assert_eq!(fs::read(profile.join("Saves/data")).unwrap(), b"original");
            assert!(!backup.exists());
            assert!(stage.join("GameLocal/data").exists());
        }
        remove_dir_all_force(&base).unwrap();
    }
}
