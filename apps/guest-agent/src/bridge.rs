//! 存档目录「分层混合桥接方案（Hybrid Save Bridge）」实现（严格对齐 `ADR-0002` 决策三）。
//!
//! ## 三层协同机制
//! 1. **注册表 Shell API 重定向**：仅重定向三个无锁目录，Roaming 与 Local 留在客体原生路径。
//! 2. **无锁目录整目录联接（Junction）**：对 `Documents`、`Saved Games`、`AppData\LocalLow`，先将非系统初始内容迁入存档仓，
//!    再将原目录备份为 `*_orig_bak` 并建立整目录联接；
//! 3. **系统锁目录按厂商子目录联接和增量归档**：启动前为已有厂商目录建立联接并记录基线，
//!    运行期和退出时归档新增厂商目录及顶层散档。

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use galvault_core::model::SYSTEM_APPDATA_RUNTIME_NOISE_DIRS;
use galvault_core::{
    ensure_no_reparse_points_in_path, ensure_not_reparse_point, is_reparse_point_meta,
    validate_safe_relative_path,
};

use crate::logging::DebugLogger;
use crate::paths::{AgentPaths, next_unique_nonce};
use crate::win32::{
    FILE_ATTRIBUTE_SYSTEM, compare_windows_names, create_directory_junction, is_reparse_point,
    same_windows_path, set_hkcu_string_value,
};

const USER_SHELL_FOLDERS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
const SHELL_FOLDERS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders";

const SHELL_FOLDER_MAPPINGS: [(&str, &str); 3] = [
    ("Personal", "Documents"),
    ("{A520A1A4-1780-4FF6-BD18-167343C5AF16}", "AppData_LocalLow"),
    ("{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}", "SavedGames"),
];

/// 启动前采集的 Roaming 与 Local 顶层基线，包括原生文件与目录。
#[derive(Debug, Default)]
pub struct LockedAppDataSnapshot {
    roaming: LockedBucket,
    local: LockedBucket,
    // 与 Roaming、Local 同序。仅跟踪成功回填的散档和本会话新建的归档副本。
    archived_files: Mutex<[HashSet<PathBuf>; 2]>,
}

#[derive(Debug, Default)]
struct LockedBucket {
    baseline_lower: HashSet<String>,
    linked: Vec<std::ffi::OsString>,
    issues: Vec<String>,
}

impl LockedAppDataSnapshot {
    pub fn ensure_game_ready(&self) -> Result<(), String> {
        if let Some(detail) = self.issue_summary() {
            return Err(format!("为保护历史存档，已阻止游戏启动。{detail}"));
        }
        Ok(())
    }

    pub fn issue_summary(&self) -> Option<String> {
        let count = self.roaming.issues.len() + self.local.issues.len();
        let first = self
            .roaming
            .issues
            .first()
            .or_else(|| self.local.issues.first())?;
        Some(format!(
            "AppData 桥接存在 {count} 项未解决问题，首项：{first}"
        ))
    }
}

fn verify_junction_target(link: &Path, expected: &Path) -> Result<(), String> {
    let actual = fs::read_link(link).map_err(|e| format!("无法读取联接目标 {link:?}：{e}"))?;
    if !same_windows_path(&actual, expected)
        .map_err(|e| format!("无法核对联接目标 {link:?}：{e}"))?
    {
        return Err(format!(
            "联接目标冲突：{link:?} 指向 {actual:?}，预期为 {expected:?}"
        ));
    }
    let meta = fs::symlink_metadata(expected)
        .map_err(|e| format!("无法查询联接目标 {expected:?} 的元数据：{e}"))?;
    if !meta.is_dir() || is_reparse_point_meta(&meta) {
        return Err(format!("联接目标不是普通目录：{expected:?}"));
    }
    Ok(())
}

fn query_reparse_point(path: &Path) -> Result<bool, String> {
    is_reparse_point(path).map_err(|e| format!("查询重解析点 {path:?} 失败：{e}"))
}

/// 执行启动前存档桥接，返回供运行期和退出时比对的目录基线。
pub fn setup_hybrid_save_bridge(
    paths: &AgentPaths,
    logger: &DebugLogger,
) -> Result<LockedAppDataSnapshot, String> {
    paths.ensure_profile_skeleton()?;
    apply_shell_folders_redirect(paths, logger)?;
    setup_unlocked_directory_junctions(paths, logger)?;
    prepare_locked_appdata_bridge(paths, logger)
}

pub struct ScreenshotBaseline(Vec<ScreenshotFile>);

struct ScreenshotFile {
    name: Vec<u16>,
    len: u64,
    modified: SystemTime,
}

/// 截图目录联接成功后，立即记录直接常规文件的元数据。
pub fn setup_screenshot_bridge(
    paths: &AgentPaths,
    logger: &DebugLogger,
) -> Result<ScreenshotBaseline, String> {
    let user_dir = paths.user_profile_dir.join("Pictures").join("Screenshots");
    let target = paths.profile_dir.join("Screenshots");
    ensure_no_reparse_points_in_path(&target).map_err(|e| e.to_string())?;
    let pictures = user_dir.parent().expect("截图目录有父目录");
    ensure_no_reparse_points_in_path(pictures).map_err(|e| e.to_string())?;
    if query_reparse_point(&user_dir)? {
        verify_junction_target(&user_dir, &target)?;
    } else {
        ensure_no_reparse_points_in_path(&user_dir).map_err(|e| e.to_string())?;
        bridge_single_unlocked_dir(&user_dir, &target, logger)?;
    }
    let mut files =
        read_screenshot_files(&target).map_err(|err| format!("读取截图目录基线失败：{err}"))?;
    files.sort_unstable_by(|left, right| compare_windows_names(&left.name, &right.name));
    Ok(ScreenshotBaseline(files))
}

pub fn count_screenshot_changes(
    dir: &Path,
    baseline: Option<&ScreenshotBaseline>,
) -> Result<u32, String> {
    let Some(ScreenshotBaseline(baseline)) = baseline else {
        return Ok(0);
    };
    let mut count = 0u32;
    for file in read_screenshot_files(dir)? {
        let unchanged = baseline
            .binary_search_by(|initial| compare_windows_names(&initial.name, &file.name))
            .is_ok_and(|index| {
                let initial = &baseline[index];
                file.len == initial.len && file.modified == initial.modified
            });
        if !unchanged {
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

fn read_screenshot_files(dir: &Path) -> Result<Vec<ScreenshotFile>, String> {
    ensure_no_reparse_points_in_path(dir).map_err(|e| e.to_string())?;
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.to_string()),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.to_string()),
        };
        if meta.is_file() && !is_reparse_point_meta(&meta) {
            files.push(ScreenshotFile {
                name: entry.file_name().encode_wide().collect(),
                len: meta.len(),
                modified: meta.modified().map_err(|e| e.to_string())?,
            });
        }
    }
    Ok(files)
}

/// 只改无锁目录，避免 Explorer 等桌面进程直接写入挂载仓。
pub fn apply_shell_folders_redirect(
    paths: &AgentPaths,
    logger: &DebugLogger,
) -> Result<(), String> {
    for (value_name, bucket) in SHELL_FOLDER_MAPPINGS {
        let target_str = paths.save_subdir(bucket).display().to_string();
        set_hkcu_string_value(USER_SHELL_FOLDERS_SUBKEY, value_name, &target_str, true)?;
        set_hkcu_string_value(SHELL_FOLDERS_SUBKEY, value_name, &target_str, false)?;
    }

    logger.info("已重定向 Documents、LocalLow 和 Saved Games，Roaming 与 Local 保留原生路径");
    Ok(())
}

/// 对无锁目录 `Documents`、`Saved Games`、`AppData\LocalLow` 建立整目录联接。
pub fn setup_unlocked_directory_junctions(
    paths: &AgentPaths,
    logger: &DebugLogger,
) -> Result<(), String> {
    let pairs: [(PathBuf, PathBuf); 3] = [
        (
            paths.user_profile_dir.join("Documents"),
            paths.save_subdir("Documents"),
        ),
        (
            paths.user_profile_dir.join("Saved Games"),
            paths.save_subdir("SavedGames"),
        ),
        (
            paths.user_profile_dir.join("AppData").join("LocalLow"),
            paths.save_subdir("AppData_LocalLow"),
        ),
    ];

    for (user_dir, save_dir) in &pairs {
        bridge_single_unlocked_dir(user_dir, save_dir, logger)?;
    }
    Ok(())
}

/// 将单个无锁用户目录桥接至挂载存档仓目录（支持幂等重入）。
pub fn bridge_single_unlocked_dir(
    user_dir: &Path,
    save_dir: &Path,
    logger: &DebugLogger,
) -> Result<(), String> {
    bridge_unlocked_dir_with(user_dir, save_dir, logger, create_directory_junction)
}

fn is_transient_dir_rename_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(32))
}

fn rename_dir_with_transient_retry(
    mut rename_op: impl FnMut() -> io::Result<()>,
    max_retries: usize,
    backoff: std::time::Duration,
) -> io::Result<usize> {
    let mut retries = 0;
    loop {
        match rename_op() {
            Ok(()) => return Ok(retries),
            Err(err) if retries < max_retries && is_transient_dir_rename_error(&err) => {
                retries += 1;
                if !backoff.is_zero() {
                    std::thread::sleep(backoff);
                }
            }
            Err(err) => return Err(err),
        }
    }
}

pub(crate) fn bridge_unlocked_dir_with(
    user_dir: &Path,
    save_dir: &Path,
    logger: &DebugLogger,
    create_junction: impl FnOnce(&Path, &Path) -> Result<(), String>,
) -> Result<(), String> {
    std::fs::create_dir_all(save_dir)
        .map_err(|e| format!("创建目标存档子目录 {:?} 失败：{}", save_dir, e))?;

    if query_reparse_point(user_dir)? {
        verify_junction_target(user_dir, save_dir)?;
        logger.info(format!("已核对并复用目录联接 {user_dir:?}"));
        return Ok(());
    }

    let backup_dir = if user_dir
        .try_exists()
        .map_err(|e| format!("查询用户目录 {user_dir:?} 失败：{e}"))?
    {
        copy_initial_non_system_contents(user_dir, save_dir, logger)?;
        let backup_dir = resolve_backup_path(user_dir)?;
        let retries = rename_dir_with_transient_retry(
            || std::fs::rename(user_dir, &backup_dir),
            20,
            std::time::Duration::from_millis(150),
        )
        .map_err(|e| {
            format!(
                "备份原用户目录 {:?} -> {:?} 失败：{}",
                user_dir, backup_dir, e
            )
        })?;
        if retries > 0 {
            logger.info(format!(
                "原无锁目录 {:?} 遇瞬时占锁，重试 {} 次后成功备份 -> {:?}",
                user_dir, retries, backup_dir
            ));
        } else {
            logger.info(format!(
                "已备份原无锁目录 {:?} -> {:?}",
                user_dir, backup_dir
            ));
        }
        Some(backup_dir)
    } else {
        if let Some(parent) = user_dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建用户父目录 {:?} 失败：{}", parent, e))?;
        }
        None
    };

    if let Err(err) = create_junction(user_dir, save_dir) {
        // 原生联接函数只清理本次创建的目录。若有其它进程占用原名，保留备份并报告。
        if let Some(backup_dir) = backup_dir {
            rename_dir_with_transient_retry(
                || std::fs::rename(&backup_dir, user_dir),
                10,
                std::time::Duration::from_millis(100),
            )
            .map_err(|restore_err| {
                format!("{err}；恢复原目录 {backup_dir:?} -> {user_dir:?} 失败：{restore_err}")
            })?;
            logger.warn(format!("目录联接失败，已恢复原目录 {user_dir:?}：{err}"));
        }
        return Err(err);
    }
    logger.info(format!(
        "已建立无锁整目录联接 {:?} -> {:?}",
        user_dir, save_dir
    ));
    Ok(())
}

/// 处理系统锁目录 `AppData\Roaming` 与 `AppData\Local`：
/// 采集原生基线，为已有厂商目录建立联接，并回填顶层普通文件。
pub fn prepare_locked_appdata_bridge(
    paths: &AgentPaths,
    logger: &DebugLogger,
) -> Result<LockedAppDataSnapshot, String> {
    let roaming_user_dir = paths.user_profile_dir.join("AppData").join("Roaming");
    let local_user_dir = paths.user_profile_dir.join("AppData").join("Local");
    let roaming_save_dir = paths.save_subdir("AppData_Roaming");
    let local_save_dir = paths.save_subdir("AppData_Local");

    // Profile 本身是沙盒映射点，只检查其下的 Saves 和各桶。
    for dir in [
        &paths.user_profile_dir,
        &paths.user_profile_dir.join("AppData"),
        &paths.saves_dir,
    ] {
        ensure_not_reparse_point(dir).map_err(|e| e.to_string())?;
    }
    std::fs::create_dir_all(&roaming_user_dir)
        .map_err(|e| format!("确保 {:?} 存在失败：{}", roaming_user_dir, e))?;
    std::fs::create_dir_all(&local_user_dir)
        .map_err(|e| format!("确保 {:?} 存在失败：{}", local_user_dir, e))?;

    let (roaming, roaming_files) =
        prepare_locked_bucket(&roaming_user_dir, &roaming_save_dir, logger)?;
    let (local, local_files) = prepare_locked_bucket(&local_user_dir, &local_save_dir, logger)?;

    logger.info(format!(
        "已采集 AppData 基线（Roaming {} 项，Local {} 项，联接成功 {} 项，未解决 {} 项）",
        roaming.baseline_lower.len(),
        local.baseline_lower.len(),
        roaming.linked.len() + local.linked.len(),
        roaming.issues.len() + local.issues.len()
    ));

    Ok(LockedAppDataSnapshot {
        roaming,
        local,
        archived_files: Mutex::new([roaming_files, local_files]),
    })
}

/// 归档新增厂商目录和新增或回填的散档。回执中的迁移目录列表仍只记录目录。
#[cfg(test)]
pub fn archive_new_appdata_dirs(
    paths: &AgentPaths,
    snapshot: &LockedAppDataSnapshot,
    force_verify: bool,
    logger: &DebugLogger,
) -> (Vec<String>, bool) {
    let (migrated, reason) = archive_appdata(paths, snapshot, force_verify, logger);
    (migrated, reason.is_none())
}

fn warn_archive(logger: &DebugLogger, failure: &mut Option<String>, detail: String) {
    logger.warn(&detail);
    failure.get_or_insert_with(|| detail.chars().take(512).collect());
}

pub fn archive_appdata(
    paths: &AgentPaths,
    snapshot: &LockedAppDataSnapshot,
    force_verify: bool,
    logger: &DebugLogger,
) -> (Vec<String>, Option<String>) {
    let mut migrated = Vec::new();
    let mut failure = snapshot.issue_summary();

    let buckets = [
        (
            "AppData_Roaming",
            paths.user_profile_dir.join("AppData").join("Roaming"),
            paths.save_subdir("AppData_Roaming"),
            &snapshot.roaming,
        ),
        (
            "AppData_Local",
            paths.user_profile_dir.join("AppData").join("Local"),
            paths.save_subdir("AppData_Local"),
            &snapshot.local,
        ),
    ];

    let mut tracked = snapshot
        .archived_files
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for ((bucket_label, user_appdata_dir, save_bucket_dir, bucket), files) in
        buckets.iter().zip(tracked.iter_mut())
    {
        // 注意：`paths.profile_dir`（`C:\GalVault\Profile`）在真实 Windows Sandbox 中本身是宿主机
        // 映射挂载点，天然带有重解析点属性，因此仅校验其内部目录与用户 AppData 路径本身。
        if let Err(e) = [
            &paths.user_profile_dir,
            &paths.user_profile_dir.join("AppData"),
            &paths.saves_dir,
            save_bucket_dir,
        ]
        .into_iter()
        .try_for_each(|dir| ensure_not_reparse_point(dir))
        {
            warn_archive(
                logger,
                &mut failure,
                format!("核验 AppData 归档路径失败，跳过 {bucket_label}：{e}"),
            );
            continue;
        }
        let mut pass = AppDataArchivePass {
            destination_root: save_bucket_dir,
            tracked: files,
            force_verify,
            logger,
        };
        let entries = match read_appdata_bucket(user_appdata_dir) {
            Ok(entries) => entries,
            Err(e) => {
                warn_archive(
                    logger,
                    &mut failure,
                    format!(
                        "扫描 AppData 根目录 {user_appdata_dir:?} 失败，本轮保留已归档副本：{e}"
                    ),
                );
                continue;
            }
        };

        for name in &bucket.linked {
            if let Err(e) =
                verify_junction_target(&user_appdata_dir.join(name), &save_bucket_dir.join(name))
            {
                warn_archive(logger, &mut failure, e);
            }
        }

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    warn_archive(
                        logger,
                        &mut failure,
                        format!("读取 {:?} 目录项失败，跳过：{}", user_appdata_dir, e),
                    );
                    continue;
                }
            };
            let entry_path = entry.path();
            let meta = match fs::symlink_metadata(&entry_path) {
                Ok(meta) => meta,
                Err(e) => {
                    warn_archive(
                        logger,
                        &mut failure,
                        format!("读取 AppData 条目 {entry_path:?} 失败：{e}"),
                    );
                    continue;
                }
            };
            let name = entry.file_name();
            let label = name.to_string_lossy();
            if bucket.baseline_lower.contains(&label.to_lowercase()) {
                continue;
            }

            let dest = save_bucket_dir.join(&name);
            if is_appdata_loose_file(&name, &meta) {
                if let Err(e) = pass.copy_file(&entry_path, &dest, &meta) {
                    warn_archive(
                        logger,
                        &mut failure,
                        format!("归档 AppData 顶层文件 {entry_path:?} 失败：{e}"),
                    );
                }
                continue;
            }
            if !is_appdata_vendor_dir(&name, &meta) {
                continue;
            }
            match pass.copy_directory(&entry_path, &dest, &mut failure) {
                Ok(true) => migrated.push(format!(r"{bucket_label}\{label}")),
                Ok(false) => (),
                Err(e) => {
                    warn_archive(
                        logger,
                        &mut failure,
                        format!("归档 AppData 目录 {entry_path:?} 失败，跳过：{e}"),
                    );
                }
            }
        }
    }

    // 复制可能耗时，开始清扫前再次确认两个源目录均可用。
    if failure.is_none() {
        for (_, source, _, _) in &buckets {
            if let Err(e) = read_appdata_bucket(source) {
                warn_archive(
                    logger,
                    &mut failure,
                    format!("清扫前核验 AppData 根目录 {source:?} 失败，保留副本：{e}"),
                );
            }
        }
    }

    // 两个存档桶均复制成功后才清理旧副本，保留改名文件的上次完整归档。
    for ((_, source, destination, _), files) in buckets.iter().zip(tracked.iter_mut()) {
        if failure.is_some() {
            break;
        }
        files.retain(|relative| {
            if failure.is_some() {
                return true;
            }
            match remove_missing_archive(source, destination, relative) {
                Ok(removed) => !removed,
                Err(e) => {
                    warn_archive(
                        logger,
                        &mut failure,
                        format!("清理已归档 AppData 文件 {relative:?} 失败：{e}"),
                    );
                    true
                }
            }
        });
    }

    migrated.sort();
    (migrated, failure)
}

fn is_appdata_vendor_dir(name: &OsStr, meta: &Metadata) -> bool {
    let name = name.to_string_lossy();
    meta.is_dir()
        && !is_reparse_point_meta(meta)
        && meta.file_attributes() & FILE_ATTRIBUTE_SYSTEM == 0
        && !name.contains(['/', '\\'])
        && validate_safe_relative_path(&name).is_ok()
        && !SYSTEM_APPDATA_RUNTIME_NOISE_DIRS.contains(&name.to_ascii_lowercase().as_str())
}

fn is_appdata_loose_file(name: &OsStr, meta: &Metadata) -> bool {
    meta.is_file()
        && !is_reparse_point_meta(meta)
        && meta.file_attributes() & FILE_ATTRIBUTE_SYSTEM == 0
        && name.to_str().is_some_and(|name| {
            !is_ignored_noise_filename(name)
                && !name.eq_ignore_ascii_case("iconcache.db")
                && !name.eq_ignore_ascii_case("gdipfontcachev1.dat")
                && validate_safe_relative_path(name).is_ok()
        })
}

#[cfg(test)]
#[test]
fn transient_dir_rename_retry_recovers_locked_dir_and_stops_on_fatal_error() {
    let mut attempts = 0usize;
    let retries = rename_dir_with_transient_retry(
        || {
            attempts += 1;
            match attempts {
                1 => Err(io::Error::from_raw_os_error(5)),
                2 => Err(io::Error::from_raw_os_error(32)),
                _ => Ok(()),
            }
        },
        5,
        std::time::Duration::ZERO,
    )
    .expect("瞬时拒绝访问与共享冲突应在有限重试后恢复");
    assert_eq!(retries, 2);
    assert_eq!(attempts, 3);

    let mut fatal_attempts = 0usize;
    let err = rename_dir_with_transient_retry(
        || {
            fatal_attempts += 1;
            Err(io::Error::new(io::ErrorKind::NotFound, "missing"))
        },
        5,
        std::time::Duration::ZERO,
    )
    .expect_err("非瞬时错误不应空等重试");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(fatal_attempts, 1);
}

#[cfg(test)]
#[test]
fn unreadable_history_metadata_blocks_game_before_launch() {
    let mut snapshot = LockedAppDataSnapshot::default();
    snapshot
        .roaming
        .issues
        .push("无法查询持久化目录项 Vendor 的元数据".into());
    let error = snapshot.ensure_game_ready().unwrap_err();
    assert!(error.contains("阻止游戏启动") && error.contains("Vendor") && error.contains("元数据"));
}

#[cfg(test)]
#[test]
fn shell_folder_redirects_only_the_three_unlocked_folders() {
    assert_eq!(
        SHELL_FOLDER_MAPPINGS,
        [
            ("Personal", "Documents"),
            ("{A520A1A4-1780-4FF6-BD18-167343C5AF16}", "AppData_LocalLow"),
            ("{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}", "SavedGames"),
        ]
    );
}

#[cfg(test)]
#[test]
fn appdata_archives_then_links_vendors_but_never_links_legacy_desktop_noise() {
    let temp = crate::tests::TempSandboxDir::new("appdata-vendors");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let user = paths.user_profile_dir.join(r"AppData\Roaming");
    let saves = paths.save_subdir("AppData_Roaming");
    let vendors = ["Leaf", "MyElectronGame", ".renpy"];
    let noise = ["Microsoft", "Packages"];
    for dir in noise {
        fs::create_dir(saves.join(dir)).unwrap();
        fs::write(saves.join(dir).join("legacy.dat"), b"legacy").unwrap();
    }
    let first = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    for dir in vendors.into_iter().chain(noise) {
        let path = user.join(dir);
        assert!(!path.exists());
        fs::create_dir(&path).unwrap();
        fs::write(path.join("save.json"), b"one").unwrap();
    }
    let (migrated, complete) = archive_new_appdata_dirs(&paths, &first, false, &logger);
    assert!(complete);
    assert_eq!(migrated.len(), vendors.len());
    fs::remove_dir_all(&user).unwrap();
    let second = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    assert!(second.issue_summary().is_none());
    for dir in vendors {
        assert!(is_reparse_point(&user.join(dir)).unwrap());
        let slot = user.join(dir).join("save.json");
        assert_eq!(fs::read(&slot).unwrap(), b"one");
        fs::write(slot, b"two").unwrap();
        assert_eq!(fs::read(saves.join(dir).join("save.json")).unwrap(), b"two");
    }
    for dir in noise {
        assert!(!user.join(dir).exists());
        assert!(!saves.join(dir).join("save.json").exists());
        assert_eq!(
            fs::read(saves.join(dir).join("legacy.dat")).unwrap(),
            b"legacy"
        );
    }
}

#[cfg(test)]
#[test]
fn loose_appdata_files_round_trip_without_native_or_system_files() {
    let write_system_file = |path: PathBuf| {
        fs::write(&path, b"system").unwrap();
        assert!(
            crate::win32::hidden_command("attrib.exe")
                .arg("+S")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        assert_ne!(
            fs::symlink_metadata(path).unwrap().file_attributes() & FILE_ATTRIBUTE_SYSTEM,
            0
        );
    };
    for bucket in ["Roaming", "Local"] {
        let temp = crate::tests::TempSandboxDir::new("appdata-loose");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let user = paths.user_profile_dir.join("AppData").join(bucket);
        let saves = paths.save_subdir(&format!("AppData_{bucket}"));
        fs::create_dir_all(&user).unwrap();
        fs::write(user.join("native.dat"), b"native").unwrap();
        fs::write(saves.join("save.dat"), b"one").unwrap();
        write_system_file(saves.join("old-system.dat"));
        let noise = [
            "Desktop.INI",
            "thumbs.db",
            "IconCache.db",
            "gdipfontcachev1.dat",
        ];
        for file in noise {
            fs::write(saves.join(file), b"old").unwrap();
        }
        let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
        assert!(snapshot.issue_summary().is_none());
        assert_eq!(fs::read(user.join("save.dat")).unwrap(), b"one");
        assert!(!user.join("old-system.dat").exists());
        write_system_file(user.join("new-system.dat"));
        for file in noise {
            assert!(!user.join(file).exists());
            fs::remove_file(saves.join(file)).unwrap();
            fs::write(user.join(file), b"ignore").unwrap();
        }
        fs::write(user.join("native.dat"), b"changed").unwrap();
        fs::write(user.join("save.dat"), b"second").unwrap();
        fs::write(user.join("new.dat"), b"new").unwrap();
        let sync = |force| archive_new_appdata_dirs(&paths, &snapshot, force, &logger);
        assert_eq!(sync(false), (vec![], true));
        assert_eq!(fs::read(saves.join("save.dat")).unwrap(), b"second");
        assert_eq!(fs::read(saves.join("new.dat")).unwrap(), b"new");
        assert!(!saves.join("native.dat").exists());
        assert!(!saves.join("new-system.dat").exists());
        for file in noise {
            assert!(!saves.join(file).exists());
        }
        fs::remove_file(user.join("save.dat")).unwrap();
        fs::write(user.join("new.dat"), b"end").unwrap();
        assert_eq!(sync(true), (vec![], true));
        assert!(!saves.join("save.dat").exists());
        assert_eq!(fs::read(saves.join("new.dat")).unwrap(), b"end");
    }
}

#[cfg(test)]
#[test]
fn loose_appdata_conflict_aborts_bridge_and_keeps_both_files() {
    let temp = crate::tests::TempSandboxDir::new("appdata-conflict");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let user = paths.user_profile_dir.join(r"AppData\Local");
    let saved = paths.save_subdir("AppData_Local").join("slot.dat");
    fs::create_dir_all(&user).unwrap();
    fs::write(user.join("SLOT.dat"), b"native").unwrap();
    fs::write(&saved, b"save").unwrap();
    let err = prepare_locked_appdata_bridge(&paths, &logger).unwrap_err();
    assert!(
        err.contains("同名原生条目冲突") && err.contains("slot.dat"),
        "{err}"
    );
    assert_eq!(fs::read(user.join("SLOT.dat")).unwrap(), b"native");
    assert_eq!(fs::read(saved).unwrap(), b"save");
}

#[cfg(test)]
#[test]
fn loose_appdata_copy_failure_aborts_before_launch_and_preserves_history() {
    use std::os::windows::fs::OpenOptionsExt;

    let temp = crate::tests::TempSandboxDir::new("appdata-locked-save");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let user = paths.user_profile_dir.join(r"AppData\Roaming");
    let saves = paths.save_subdir("AppData_Roaming");
    let saved = saves.join("slot.dat");
    fs::create_dir_all(&user).unwrap();
    fs::write(user.join("native.dat"), b"native").unwrap();
    fs::write(&saved, b"save").unwrap();
    let lock = fs::File::options()
        .read(true)
        .share_mode(0)
        .open(&saved)
        .unwrap();
    for err in [
        prepare_locked_bucket(&user, &saves, &logger).unwrap_err(),
        prepare_locked_appdata_bridge(&paths, &logger).unwrap_err(),
    ] {
        assert!(err.contains("回填") && err.contains("slot.dat"), "{err}");
    }
    drop(lock);
    assert_eq!(fs::read(&saved).unwrap(), b"save");
    assert_eq!(fs::read(user.join("native.dat")).unwrap(), b"native");
    assert!(!user.join("slot.dat").try_exists().unwrap());
}

#[cfg(test)]
#[test]
fn unavailable_appdata_bucket_preserves_copies_until_individual_deletion_is_confirmed() {
    for name in ["Local", "Roaming"] {
        let temp = crate::tests::TempSandboxDir::new("bucket-offline");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
        let root = paths.user_profile_dir.join("AppData").join(name);
        let offline = root.with_file_name("offline");
        let archive = paths.save_subdir(&format!("AppData_{name}"));
        let slot = Path::new(r"Vendor\Game\slot.sav");
        let other = Path::new(r"Vendor\config.dat");
        fs::create_dir_all(root.join(r"Vendor\Game")).unwrap();
        fs::write(root.join(slot), b"slot").unwrap();
        fs::write(root.join(other), b"config").unwrap();
        let sync = || archive_new_appdata_dirs(&paths, &snapshot, true, &logger).1;
        assert!(sync());
        let check_copies = || {
            assert_eq!(fs::read(archive.join(slot)).unwrap(), b"slot");
            assert_eq!(fs::read(archive.join(other)).unwrap(), b"config");
        };
        check_copies();

        fs::rename(&root, &offline).unwrap();
        assert!(!sync());
        assert!(
            fs::read_to_string(&paths.debug_log_file)
                .unwrap()
                .contains("扫描 AppData 根目录")
        );
        // 直接进入清扫，模拟扫描成功之后才丢失根目录。
        assert!(remove_missing_archive(&root, &archive, slot).is_err());
        check_copies();
        fs::write(&root, b"file").unwrap();
        assert!(!sync());
        assert!(remove_missing_archive(&root, &archive, slot).is_err());
        check_copies();
        fs::remove_file(&root).unwrap();
        create_directory_junction(&root, &offline).unwrap();
        assert!(!sync());
        assert!(remove_missing_archive(&root, &archive, slot).is_err());
        check_copies();

        fs::remove_dir(&root).unwrap();
        fs::rename(&offline, &root).unwrap();
        fs::remove_file(root.join(slot)).unwrap();
        assert!(sync());
        assert!(!archive.join(slot).try_exists().unwrap());
        assert_eq!(fs::read(archive.join(other)).unwrap(), b"config");
    }
}

#[cfg(test)]
#[test]
fn appdata_vendor_filter_accepts_dot_directories_and_rejects_unsafe_names() {
    let temp = crate::tests::TempSandboxDir::new("vendor-filter");
    let meta = fs::symlink_metadata(temp.path()).unwrap();
    for name in [".renpy", ".myapp", ".%GALVAULT_VENDOR%"] {
        assert!(is_appdata_vendor_dir(OsStr::new(name), &meta), "{name}");
    }
    for name in [
        "",
        ".",
        "..",
        "mIcRoSoFt",
        "Packages",
        "Temp",
        "NUL",
        "a:b",
        "a/b",
        "a\\b",
        "a.",
    ] {
        assert!(!is_appdata_vendor_dir(OsStr::new(name), &meta), "{name}");
    }
}

#[cfg(test)]
#[test]
fn appdata_vendor_filter_rejects_system_attributes_on_unlisted_directories() {
    let temp = crate::tests::TempSandboxDir::new("vendor-attributes");
    let directory = temp.path().join(".renpy");
    fs::create_dir(&directory).unwrap();
    let name = directory.file_name().unwrap();
    let meta = fs::symlink_metadata(&directory).unwrap();
    assert!(is_appdata_vendor_dir(name, &meta));

    let status = crate::win32::hidden_command("attrib.exe")
        .arg("+S")
        .arg(&directory)
        .status()
        .unwrap();
    assert!(status.success());
    let meta = fs::symlink_metadata(&directory).unwrap();
    assert_ne!(meta.file_attributes() & FILE_ATTRIBUTE_SYSTEM, 0);
    assert!(!is_appdata_vendor_dir(name, &meta));
}

fn is_ignored_noise_filename(name: &str) -> bool {
    name.eq_ignore_ascii_case("desktop.ini") || name.eq_ignore_ascii_case("thumbs.db")
}

fn resolve_backup_path(original_dir: &Path) -> Result<PathBuf, String> {
    let base_name = original_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("无法提取目录名称：{:?}", original_dir))?;
    let primary = original_dir.with_file_name(format!("{}_orig_bak", base_name));
    if !query_reparse_point(&primary)?
        && !primary
            .try_exists()
            .map_err(|e| format!("查询备份目录失败：{e}"))?
    {
        return Ok(primary);
    }
    for seq in 1..=99u32 {
        let candidate = original_dir.with_file_name(format!("{}_orig_bak_{}", base_name, seq));
        if !query_reparse_point(&candidate)?
            && !candidate
                .try_exists()
                .map_err(|e| format!("查询备份目录失败：{e}"))?
        {
            return Ok(candidate);
        }
    }
    Err(format!("备份目录名耗尽：{:?}", original_dir))
}

fn prepare_locked_bucket(
    user_dir: &Path,
    save_dir: &Path,
    logger: &DebugLogger,
) -> Result<(LockedBucket, HashSet<PathBuf>), String> {
    let mut bucket = LockedBucket::default();
    let mut restored = HashSet::new();
    let entries = read_appdata_bucket(user_dir)
        .map_err(|e| format!("枚举初始目录 {user_dir:?} 失败：{e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取初始目录 {user_dir:?} 条目失败：{e}"))?;
        // 按名称保护全部原生条目，即使后来类型发生变化也不归档。
        bucket
            .baseline_lower
            .insert(entry.file_name().to_string_lossy().to_lowercase());
    }

    let entries = read_appdata_bucket(save_dir)
        .map_err(|e| format!("枚举持久化目录 {save_dir:?} 失败：{e}"))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取持久化目录 {save_dir:?} 条目失败：{e}"))?;
        let target = entry.path();
        let name = entry.file_name();
        let key = name.to_string_lossy().to_lowercase();
        let meta = match fs::symlink_metadata(&target) {
            Ok(meta) => meta,
            Err(e) => {
                bucket.baseline_lower.insert(key);
                bucket
                    .issues
                    .push(format!("无法查询持久化目录项 {target:?} 的元数据：{e}"));
                continue;
            }
        };
        let link = user_dir.join(&name);
        if is_appdata_loose_file(&name, &meta) {
            // 回填失败必须阻止启动，否则基线会让本局的同名进度永远跳过归档。
            if bucket.baseline_lower.contains(&key) {
                return Err(format!(
                    "回填 AppData 顶层文件 {target:?} 失败：同名原生条目冲突 {link:?}"
                ));
            }
            restore_loose_file(&target, &link)
                .map_err(|e| format!("回填 AppData 顶层文件 {target:?} 到 {link:?} 失败：{e}"))?;
            restored.insert(PathBuf::from(name));
            continue;
        }
        // 未回填的历史条目均受保护，防止同名新文件覆盖系统条目或重解析点。
        bucket.baseline_lower.insert(key);
        if !is_appdata_vendor_dir(&name, &meta) {
            continue;
        }
        let result = match fs::symlink_metadata(&link) {
            Ok(meta) if is_reparse_point_meta(&meta) => verify_junction_target(&link, &target),
            Ok(_) => Err(format!(
                "同名目录冲突，已保护客体原目录 {link:?}，未联接至 {target:?}"
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create_directory_junction(&link, &target)?;
                Ok(())
            }
            Err(e) => Err(format!("无法查询厂商目录 {link:?} 的元数据：{e}")),
        };
        match result {
            Ok(()) => {
                logger.info(format!("已接通 AppData 厂商目录 {link:?} -> {target:?}"));
                bucket.linked.push(name);
            }
            Err(issue) => bucket.issues.push(issue),
        }
    }
    for issue in &bucket.issues {
        logger.warn(issue);
    }
    Ok((bucket, restored))
}

fn restore_loose_file(src: &Path, dst: &Path) -> io::Result<()> {
    let mut source = fs::File::open(src)?;
    // 原子排他创建，基线采集后才出现的原生条目也不能被覆盖。
    let mut destination = fs::File::create_new(dst)?;
    io::copy(&mut source, &mut destination)?;
    destination.set_modified(source.metadata()?.modified()?)
}

/// 将无锁目录中初始存在的非系统文件拷入存档仓（绝不覆盖存档仓内已有同名历史存档，跳过系统隐藏项与重解析点）。
fn copy_initial_non_system_contents(
    src_dir: &Path,
    dst_dir: &Path,
    logger: &DebugLogger,
) -> Result<(), String> {
    let entries = match std::fs::read_dir(src_dir) {
        Ok(it) => it,
        Err(e) => {
            logger.warn(format!(
                "读取初始目录 {:?} 失败，跳过初始拷贝：{}",
                src_dir, e
            ));
            return Ok(());
        }
    };

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let src_path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_ignored_noise_filename(&name_str) {
            continue;
        }

        let meta = fs::symlink_metadata(&src_path)
            .map_err(|e| format!("查询初始目录项 {src_path:?} 元数据失败：{e}"))?;
        if is_reparse_point_meta(&meta) || meta.file_attributes() & FILE_ATTRIBUTE_SYSTEM != 0 {
            continue;
        }
        let dst_path = dst_dir.join(&name);
        ensure_not_reparse_point(&dst_path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            std::fs::create_dir_all(&dst_path)
                .map_err(|e| format!("创建子目录 {:?} 失败：{}", dst_path, e))?;
            copy_initial_non_system_contents(&src_path, &dst_path, logger)?;
        } else if meta.is_file() && !dst_path.exists() {
            std::fs::copy(&src_path, &dst_path).map_err(|e| {
                format!(
                    "拷贝初始非系统文件 {:?} -> {:?} 失败：{}",
                    src_path, dst_path, e
                )
            })?;
        }
    }
    Ok(())
}

struct AppDataArchivePass<'a> {
    destination_root: &'a Path,
    tracked: &'a mut HashSet<PathBuf>,
    force_verify: bool,
    logger: &'a DebugLogger,
}

impl AppDataArchivePass<'_> {
    fn copy_file(&mut self, src: &Path, dst: &Path, meta: &Metadata) -> io::Result<()> {
        if copy_archive_file(src, dst, meta, self.force_verify)? {
            let relative = dst
                .strip_prefix(self.destination_root)
                .expect("归档文件位于当前存档桶");
            self.tracked.insert(relative.to_path_buf());
        }
        Ok(())
    }

    /// 单个目录或文件失败时记录告警，继续处理同级目录项。
    fn copy_directory(
        &mut self,
        src_dir: &Path,
        dst_dir: &Path,
        failure: &mut Option<String>,
    ) -> io::Result<bool> {
        match archive_destination_meta(dst_dir)? {
            Some(meta) if !meta.is_dir() => return Err(io::Error::other("归档目标不是目录")),
            Some(_) => (),
            None => fs::create_dir_all(dst_dir)?,
        }

        let mut complete = true;
        for entry in fs::read_dir(src_dir)? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    warn_archive(
                        self.logger,
                        failure,
                        format!("读取待归档目录 {src_dir:?} 的条目失败，跳过：{e}"),
                    );
                    complete = false;
                    continue;
                }
            };
            let src_path = entry.path();
            let name = entry.file_name();
            if is_ignored_noise_filename(&name.to_string_lossy()) {
                continue;
            }
            let dst_path = dst_dir.join(&name);
            let result = fs::symlink_metadata(&src_path).and_then(|meta| {
                if galvault_core::is_reparse_point_meta(&meta) {
                    return Ok(true);
                }
                if meta.is_dir() {
                    return self.copy_directory(&src_path, &dst_path, failure);
                }
                if meta.is_file() {
                    self.copy_file(&src_path, &dst_path, &meta)?;
                }
                Ok(true)
            });
            match result {
                Ok(done) => complete &= done,
                Err(e) => {
                    warn_archive(
                        self.logger,
                        failure,
                        format!("归档条目 {src_path:?} -> {dst_path:?} 失败，跳过：{e}"),
                    );
                    complete = false;
                }
            }
        }
        Ok(complete)
    }
}

fn read_appdata_bucket(root: &Path) -> io::Result<fs::ReadDir> {
    let meta = fs::symlink_metadata(root)?;
    if !meta.is_dir() || is_reparse_point_meta(&meta) {
        return Err(io::Error::other("AppData 根目录不是普通目录或为重解析点"));
    }
    fs::read_dir(root)
}

/// 逐级核验。重解析点和访问失败都不能当成源文件已删除。
fn archive_relative_meta(root: &Path, relative: &Path) -> io::Result<Option<Metadata>> {
    let mut path = root.to_path_buf();
    for part in relative.iter() {
        match archive_destination_meta(&path)? {
            Some(meta) if meta.is_dir() => path.push(part),
            _ if path == root => {
                return Err(io::Error::other(format!(
                    "归档根目录 {root:?} 缺失或类型异常"
                )));
            }
            _ => return Ok(None),
        }
    }
    archive_destination_meta(&path)
}

fn remove_missing_archive(source: &Path, destination: &Path, relative: &Path) -> io::Result<bool> {
    if archive_relative_meta(source, relative)?.is_some() {
        return Ok(false);
    }
    let Some(meta) = archive_relative_meta(destination, relative)? else {
        return Ok(true);
    };
    if !meta.is_file() {
        return Ok(true);
    }
    let path = destination.join(relative);
    // 逐级查询期间源目录可能消失，删除副本前再次核实整桶仍可枚举。
    read_appdata_bucket(source)?;
    fs::remove_file(&path)?;
    for parent in path.ancestors().skip(1).take_while(|p| *p != destination) {
        if fs::remove_dir(parent).is_err() {
            break;
        }
    }
    Ok(true)
}

fn archive_destination_meta(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if galvault_core::is_reparse_point_meta(&meta) => {
            Err(io::Error::other("归档目标为重解析点"))
        }
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn copy_archive_file(
    src: &Path,
    dst: &Path,
    src_meta: &Metadata,
    force_verify: bool,
) -> io::Result<bool> {
    let dst_meta = archive_destination_meta(dst)?;
    if let Some(meta) = &dst_meta {
        if !meta.is_file() {
            return Err(io::Error::other("归档目标不是普通文件"));
        }
        if meta.file_size() == src_meta.file_size()
            && meta.last_write_time() == src_meta.last_write_time()
            && (!force_verify || archive_file_contents_match(src, dst)?)
        {
            return Ok(false);
        }
    }

    // 先复制到同级临时文件，强停或复制失败时保护上次完整存档。
    let tmp = dst.with_file_name(format!(
        ".galvault-archive-{}-{}.tmp",
        std::process::id(),
        next_unique_nonce()
    ));
    let result = (|| {
        fs::copy(src, &tmp)?;
        clear_readonly(&tmp, fs::metadata(&tmp)?.permissions())?;
        if let Some(meta) = &dst_meta {
            clear_readonly(dst, meta.permissions())?;
        }
        if let Err(err) = fs::rename(&tmp, dst) {
            if let Some(meta) = &dst_meta
                && meta.permissions().readonly()
            {
                let _ = fs::set_permissions(dst, meta.permissions());
            }
            return Err(err);
        }
        Ok(())
    })();
    if result.is_err() {
        if let Ok(meta) = fs::metadata(&tmp) {
            let _ = clear_readonly(&tmp, meta.permissions());
        }
        let _ = fs::remove_file(&tmp);
    }
    result.map(|()| dst_meta.is_none())
}

fn archive_file_contents_match(src: &Path, dst: &Path) -> io::Result<bool> {
    let (mut src, mut dst) = (fs::File::open(src)?, fs::File::open(dst)?);
    let (mut src_bytes, mut dst_bytes) = ([0; 8192], [0; 8192]);
    loop {
        let src_len = src.read(&mut src_bytes)?;
        let dst_len = dst.read(&mut dst_bytes)?;
        if src_bytes[..src_len] != dst_bytes[..dst_len] {
            return Ok(false);
        }
        if src_len == 0 {
            return Ok(true);
        }
    }
}

#[allow(clippy::permissions_set_readonly_false)] // 客体代理仅支持 Windows，此处清除文件的只读属性。
fn clear_readonly(path: &Path, mut permissions: fs::Permissions) -> io::Result<()> {
    if permissions.readonly() {
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}
