//! 存档仓异常可执行文件/脚本安全哨兵与物理零覆写粉碎器（`sentinel.rs`）。
//!
//! ## 核心安全红线
//! 1. **宿主机零执行**：全程仅通过目录遍历、`symlink_metadata()` 与字节覆写操作处理文件，宿主机**严禁**执行或打开运行任何可疑文件；
//! 2. **防符号链接/重解析点逃逸**：统一调用 `galvault_core::is_reparse_point_meta` 检测重解析点，绝不递归跟随重解析点遍历宿主机外部目录，
//!    若发现指向目标目录外部（或悬空不可解析）的可疑重解析点，直接纳入告警并在粉碎时仅移除重解析点本身而不触碰外部目标；
//! 3. **防 NTFS 尾部句点/空格截断绕过与完整高危扩展名覆盖**：统一调用 `galvault_core::is_suspicious_profile_file` /
//!    `is_allowed_profile_registry_file`，覆盖 [`galvault_core::SUSPICIOUS_SAVE_EXTENSIONS`] 中的 34 项高危扩展名，
//!    并精确放行合法注册表存档 `Registry/game_hkcu.reg`；
//! 4. **干净快照审查**：回滚前静态扫描快照 `.zip` 归档目录项（同句柄支持），拦截超条目数上限、符号链接、路径穿越或任何可疑扩展名文件。

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use galvault_core::{
    CoreError, GameProfile, MAX_ZIP_ENTRIES, PreflightedZipReader, SnapshotMeta,
    SuspiciousFileEntry, WIN_FILE_ATTRIBUTE_REPARSE_POINT, ensure_child_path,
    ensure_no_reparse_points_in_path, ensure_not_reparse_point, extract_suspicious_extension,
    is_allowed_profile_registry_file, is_reparse_point_meta, is_suspicious_profile_file,
    is_suspicious_save_file, validate_local_save_subdirs, validate_safe_relative_path,
};
use serde::{Deserialize, Serialize};
use zip::ZipArchive;
use zip::read::{HasZipMetadata, ZipFile};

use crate::screenshot_archive::{incoming_path, inspect_image, read_dir_if_exists};
use crate::snapshot_manager::raw_game_root;

mod appdata;
#[cfg(test)]
pub(crate) use appdata::SkipReason;
pub(crate) use appdata::sanitize_legacy_windows_appdata_noise;

pub(crate) fn log_cleanup_skips(game_id: &str, skipped: &[appdata::CleanupSkip]) {
    if !skipped.is_empty()
        && let Ok(json) = serde_json::to_string(skipped)
    {
        eprintln!("游戏 [{game_id}] 旧版 AppData 清理跳过记录：{json}");
    }
}

/// 物理粉碎覆写分块缓冲区大小（64 KiB）。
const SHRED_ZERO_CHUNK_BYTES: usize = 64 * 1024;

/// 「一键粉碎可疑文件」执行结果 DTO（与前端 `camelCase` 100% 严格对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredResult {
    pub game_id: String,
    pub shredded_files: Vec<String>,
    pub resolved_alert_count: usize,
    pub updated_profile: GameProfile,
}

/// 「回滚至上一份干净快照」执行结果 DTO（与前端 `camelCase` 100% 严格对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRollbackResult {
    pub game_id: String,
    pub restored_snapshot: SnapshotMeta,
    pub resolved_alert_count: usize,
    pub updated_profile: GameProfile,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ScanScope {
    Saves,
    Registry,
    Screenshots,
    GameLocal(String),
    ProfileOther,
}

impl ScanScope {
    fn prefix(&self) -> &str {
        match self {
            Self::Saves => "Saves",
            Self::Registry => "Registry",
            Self::Screenshots => "Screenshots",
            Self::GameLocal(label) => label,
            Self::ProfileOther => ".",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ObjectKind {
    File,
    Directory,
    ReparsePoint,
    Unreadable,
}

impl ObjectKind {
    fn from_meta(meta: &fs::Metadata) -> Self {
        if is_reparse_point_meta(meta) {
            Self::ReparsePoint
        } else if meta.is_dir() {
            Self::Directory
        } else {
            Self::File
        }
    }
}

/// 展示路径只用于回显，清理始终使用扫描时取得的磁盘路径并重新校验边界。
struct LocatedSuspiciousTarget {
    scope: ScanScope,
    raw_path: String,
    kind: ObjectKind,
    root: PathBuf,
    entry_path: PathBuf,
    extension: String,
    size_bytes: u64,
}

impl LocatedSuspiciousTarget {
    fn display_path(&self) -> String {
        if self.raw_path.is_empty() {
            if self.scope == ScanScope::Saves {
                return ".".into();
            }
            if self.scope == ScanScope::Screenshots && self.entry_path.parent() != Some(&self.root)
            {
                return format!("Screenshots（上级路径 {:?}）", self.entry_path);
            }
            return self.scope.prefix().into();
        }
        match self.scope {
            ScanScope::Saves | ScanScope::ProfileOther => self.raw_path.clone(),
            _ => format!("{}/{}", self.scope.prefix(), self.raw_path),
        }
    }
}

/// 先保留有来源前缀的路径，再处理省略前缀的存档和档案散项。结果与输入一一对应。
fn display_paths(targets: &[LocatedSuspiciousTarget]) -> Vec<String> {
    let mut paths: Vec<_> = targets.iter().map(|target| target.display_path()).collect();
    let mut order: Vec<_> = (0..targets.len()).collect();
    order.sort_by_key(|&i| match targets[i].scope {
        ScanScope::ProfileOther => (2, 0),
        ScanScope::Saves => (1, paths[i].len()),
        _ => (0, 0),
    });
    let mut used = HashMap::<String, usize>::new();
    for i in order {
        let scope = &targets[i].scope;
        let key = paths[i].to_lowercase();
        // 补上来源后也可能碰到更深一层的同名存档路径，按从短到长的顺序逐一消歧。
        if let Some(&other) = used.get(&key)
            && (targets[other].scope != *scope
                || targets[other].raw_path.to_lowercase() != targets[i].raw_path.to_lowercase())
        {
            paths[i] = match scope {
                ScanScope::GameLocal(label) => format!("{label}（子目录）/{}", targets[i].raw_path),
                _ => format!("{}/{}", scope.prefix(), paths[i]),
            };
        }
        used.insert(paths[i].to_lowercase(), i);
    }
    paths
}

pub(crate) struct SentinelScan {
    pub entries: Vec<SuspiciousFileEntry>,
    pub cleanup_skips: Vec<appdata::CleanupSkip>,
    directories: Vec<String>,
}

impl SentinelScan {
    fn new(mut targets: Vec<LocatedSuspiciousTarget>, detected_at: &str) -> Self {
        let mut seen = HashSet::new();
        targets.retain(|t| seen.insert((t.scope.clone(), t.raw_path.to_lowercase(), t.kind)));
        let paths = display_paths(&targets);
        let mut directories = Vec::new();
        let mut entries = Vec::with_capacity(targets.len());
        for (target, relative_path) in targets.into_iter().zip(paths) {
            if target.kind == ObjectKind::Directory {
                directories.push(relative_path.clone());
            }
            entries.push(SuspiciousFileEntry {
                relative_path,
                extension: target.extension,
                size_bytes: target.size_bytes,
                detected_at: detected_at.to_string(),
            });
        }
        entries.sort_by_cached_key(|entry| entry.relative_path.to_lowercase());
        Self {
            entries,
            cleanup_skips: Vec::new(),
            directories,
        }
    }

    pub(crate) fn verify_shred(&self) -> Result<(), String> {
        if self.entries.is_empty() {
            return Ok(());
        }
        let mut message = format!(
            "粉碎后仍检测到 {} 项可疑条目，安全告警未解除",
            self.entries.len()
        );
        if !self.directories.is_empty() {
            message.push_str(&format!(
                "。以下异常目录已保留，需人工核查：{}",
                self.directories.join("、")
            ));
        }
        Err(message)
    }
}

pub(crate) fn shred_error(mut message: String, shredded: &[String]) -> String {
    if !shredded.is_empty() {
        message.push_str(&format!("。已清理：{}", shredded.join("、")));
    }
    message
}

/// 返回相对于存档根目录的告警路径，保留历史展示格式。
pub fn scan_saves_directory(
    saves_dir: &Path,
    detected_at: &str,
) -> Result<Vec<SuspiciousFileEntry>, String> {
    Ok(SentinelScan::new(
        scan_profile_subdir(saves_dir, ScanScope::Saves)?,
        detected_at,
    )
    .entries)
}

/// 仅放行合法的注册表存档 Registry/game_hkcu.reg。
pub fn scan_registry_directory(
    registry_dir: &Path,
    detected_at: &str,
) -> Result<Vec<SuspiciousFileEntry>, String> {
    Ok(SentinelScan::new(
        scan_profile_subdir(registry_dir, ScanScope::Registry)?,
        detected_at,
    )
    .entries)
}

fn profile_targets(
    saves_dir: &Path,
    registry_dir: &Path,
) -> Result<Vec<LocatedSuspiciousTarget>, String> {
    let mut targets = scan_profile_subdir(saves_dir, ScanScope::Saves)?;
    targets.extend(scan_profile_subdir(registry_dir, ScanScope::Registry)?);
    Ok(targets)
}

pub fn scan_profile_suspicious_files(
    saves_dir: &Path,
    registry_dir: &Path,
    detected_at: &str,
) -> Result<Vec<SuspiciousFileEntry>, String> {
    Ok(SentinelScan::new(profile_targets(saves_dir, registry_dir)?, detected_at).entries)
}

/// 存档切换或回滚后的校验只读文件，不能改变已验收的内容和数量。
pub(crate) fn scan_game_suspicious_files(
    vault: &galvault_core::VaultLayout,
    game: &GameProfile,
    detected_at: &str,
) -> Result<Vec<SuspiciousFileEntry>, String> {
    Ok(scan_game_alerts(vault, game, detected_at)?.entries)
}

pub(crate) fn scan_game_alerts(
    vault: &galvault_core::VaultLayout,
    game: &GameProfile,
    detected_at: &str,
) -> Result<SentinelScan, String> {
    Ok(SentinelScan::new(game_targets(vault, game)?, detected_at))
}

/// 仅限持有游戏操作权的独立复扫和退出结算。跳过记录不参与可疑文件计数和粉碎。
pub(crate) fn cleanup_and_scan_game(
    vault: &galvault_core::VaultLayout,
    game: &GameProfile,
    detected_at: &str,
) -> Result<SentinelScan, String> {
    galvault_core::validate_game_id(&game.game_id).map_err(|err| err.to_string())?;
    let profile = vault.profiles_dir().join(&game.game_id);
    let skipped = sanitize_legacy_windows_appdata_noise(&profile);
    log_cleanup_skips(&game.game_id, &skipped);
    let mut scan = scan_game_alerts(vault, game, detected_at)?;
    scan.cleanup_skips = skipped;
    Ok(scan)
}

fn game_targets(
    vault: &galvault_core::VaultLayout,
    game: &GameProfile,
) -> Result<Vec<LocatedSuspiciousTarget>, String> {
    let mut entries = scan_screenshot_handoff(vault, &game.game_id)?;
    let profile = vault.profiles_dir().join(&game.game_id);
    match ensure_no_reparse_points_in_path(&profile) {
        Ok(()) => {}
        Err(CoreError::ReparsePointDetected { .. }) => return Ok(entries),
        Err(err) => return Err(err.to_string()),
    }
    let saves = vault.saves_dir(&game.game_id).map_err(|e| e.to_string())?;
    let registry = vault
        .registry_dir(&game.game_id)
        .map_err(|e| e.to_string())?;
    entries.extend(profile_targets(&saves, &registry)?);
    // 补丁沙盒会以读写方式挂载游戏本体，即使日常游戏挂载为只读。
    let root = raw_game_root(vault, game);
    let subdirs =
        validate_local_save_subdirs(&game.policy.local_save_subdirs).map_err(|e| e.to_string())?;
    // 嵌套声明共享一个游戏根。展示消歧与清理使用相同的去重结果。
    let mut local_seen = HashMap::<_, usize>::new();
    for sub in subdirs {
        let relative = validate_safe_relative_path(&sub).map_err(|e| e.to_string())?;
        let target = root.join(relative);
        let scope = ScanScope::GameLocal(format!("GameLocal/{}", sub.replace('\\', "/")));
        let targets = match ensure_no_reparse_points_in_path(&target) {
            Ok(()) => scan_profile_subdir(&target, scope)?,
            Err(CoreError::ReparsePointDetected { path }) => {
                vec![LocatedSuspiciousTarget {
                    scope,
                    raw_path: String::new(),
                    kind: ObjectKind::ReparsePoint,
                    root: target.clone(),
                    entry_path: target,
                    extension: "reparse".to_string(),
                    size_bytes: fs::symlink_metadata(path).map_or(0, |meta| meta.len()),
                }]
            }
            Err(err) => return Err(err.to_string()),
        };
        for item in targets {
            let relative = relative_slash_path(&root, &item.entry_path)?;
            let key = (relative.to_lowercase(), item.kind);
            if let Some(&index) = local_seen.get(&key) {
                // 联接作为声明根时只能告警。优先保留从父目录发现、可复核边界的条目。
                if entries[index].raw_path.is_empty() && !item.raw_path.is_empty() {
                    entries[index] = item;
                }
            } else {
                local_seen.insert(key, entries.len());
                entries.push(item);
            }
        }
    }
    collect_remaining_profile_targets(&profile, &mut entries)?;
    Ok(entries)
}

fn collect_remaining_profile_targets(
    profile: &Path,
    targets: &mut Vec<LocatedSuspiciousTarget>,
) -> Result<(), String> {
    let root = to_verbatim_path(profile);
    let mut pending = vec![root.clone()];
    while let Some(directory) = pending.pop() {
        let Some(meta) = symlink_metadata_with_verbatim(&directory)? else {
            continue;
        };
        if !meta.is_dir() || is_reparse_point_meta(&meta) {
            continue;
        }
        let entries = fs::read_dir(&directory)
            .map_err(|err| format!("扫描档案目录 {directory:?} 失败：{err}"))?;
        for entry in entries {
            let entry = entry.map_err(|err| format!("读取档案目录项失败：{err}"))?;
            let name = entry.file_name();
            if directory == root
                && (name.eq_ignore_ascii_case("Saves") || name.eq_ignore_ascii_case("Registry"))
            {
                continue;
            }
            let path = entry.path();
            let meta = entry
                .metadata()
                .map_err(|err| format!("读取档案条目 {path:?} 失败：{err}"))?;
            let reparse = is_reparse_point_meta(&meta);
            if !reparse && meta.is_dir() {
                pending.push(path.clone());
            }
            // 截图中转专用扫描负责截图目录本身及直接条目。普通目录里的更深条目仍由此处覆盖。
            if (directory == root && name.eq_ignore_ascii_case("Screenshots"))
                || (directory.parent() == Some(root.as_path())
                    && directory
                        .file_name()
                        .is_some_and(|name| name.eq_ignore_ascii_case("Screenshots")))
            {
                continue;
            }
            let extension = if reparse {
                Some("reparse".to_string())
            } else if meta.is_file() {
                extract_suspicious_extension(&path)
            } else {
                None
            };
            if let Some(extension) = extension {
                targets.push(LocatedSuspiciousTarget {
                    scope: ScanScope::ProfileOther,
                    raw_path: relative_slash_path(&root, &path)?,
                    kind: ObjectKind::from_meta(&meta),
                    root: root.clone(),
                    entry_path: path,
                    extension,
                    size_bytes: meta.len(),
                });
            }
        }
    }
    Ok(())
}

fn scan_screenshot_handoff(
    vault: &galvault_core::VaultLayout,
    game_id: &str,
) -> Result<Vec<LocatedSuspiciousTarget>, String> {
    let profile = vault.profiles_dir().join(game_id);
    let root_alert = |path: PathBuf, kind, extension: &str, size_bytes| LocatedSuspiciousTarget {
        scope: ScanScope::Screenshots,
        raw_path: String::new(),
        kind,
        root: profile.clone(),
        entry_path: path,
        extension: extension.into(),
        size_bytes,
    };
    let directory = match incoming_path(vault, game_id) {
        Ok(path) => path,
        Err(CoreError::ReparsePointDetected { path }) => {
            return Ok(vec![root_alert(
                path,
                ObjectKind::ReparsePoint,
                "reparse",
                0,
            )]);
        }
        Err(err) => return Err(err.to_string()),
    };
    let Some(meta) = symlink_metadata_with_verbatim(&directory)? else {
        return Ok(Vec::new());
    };
    if is_reparse_point_meta(&meta) {
        return Ok(vec![root_alert(
            directory,
            ObjectKind::ReparsePoint,
            "reparse",
            0,
        )]);
    }
    if !meta.is_dir() {
        return Ok(vec![root_alert(
            directory,
            ObjectKind::File,
            "invalidScreenshotEntry",
            meta.len(),
        )]);
    }
    let mut alerts = Vec::new();
    if let Some(entries) = read_dir_if_exists(&directory)? {
        for entry in entries {
            let entry = entry.map_err(|e| format!("读取截图中转条目失败：{e}"))?;
            let path = entry.path();
            let (kind, extension, size_bytes) = match entry.metadata() {
                Ok(meta) => {
                    let Err(reason) = inspect_image(&path, &meta) else {
                        continue;
                    };
                    let extension = if reason == "reparse" {
                        None
                    } else {
                        extract_suspicious_extension(&path)
                    };
                    (
                        ObjectKind::from_meta(&meta),
                        extension.unwrap_or_else(|| reason.into()),
                        meta.len(),
                    )
                }
                Err(_) => (ObjectKind::Unreadable, "unreadableScreenshot".into(), 0),
            };
            alerts.push(LocatedSuspiciousTarget {
                scope: ScanScope::Screenshots,
                raw_path: entry.file_name().to_string_lossy().into_owned(),
                kind,
                root: directory.clone(),
                entry_path: path,
                extension,
                size_bytes,
            });
        }
    }
    Ok(alerts)
}

/// 供外部存档和本体存档复用，不适用 Profile 的注册表例外。
pub(crate) fn check_save_entry(name: &str, reparse: bool) -> Result<(), String> {
    if reparse {
        return Err(format!(
            "安全拦截：存档条目包含重解析点或符号链接：{name:?}"
        ));
    }
    if name
        .split(['/', '\\'])
        .any(|part| is_suspicious_save_file(Path::new(part)))
    {
        return Err(format!("安全拦截：存档包含可疑可执行或脚本条目：{name:?}"));
    }
    Ok(())
}

fn scan_profile_subdir(
    target_root: &Path,
    scope: ScanScope,
) -> Result<Vec<LocatedSuspiciousTarget>, String> {
    let Some(root_meta) = symlink_metadata_with_verbatim(target_root)? else {
        return Ok(Vec::new());
    };
    if is_reparse_point_meta(&root_meta) {
        return Ok(vec![LocatedSuspiciousTarget {
            scope,
            raw_path: String::new(),
            kind: ObjectKind::ReparsePoint,
            root: target_root.to_owned(),
            entry_path: target_root.to_owned(),
            extension: "reparse".into(),
            size_bytes: root_meta.len(),
        }]);
    }
    if !root_meta.is_dir() {
        return Ok(Vec::new());
    }

    let mut targets = Vec::new();
    let local = matches!(scope, ScanScope::GameLocal(_));
    let mut pending = vec![target_root.to_owned()];
    while let Some(directory) = pending.pop() {
        let entries = fs::read_dir(accessible_disk_path(&directory))
            .map_err(|e| format!("扫描存档目录 {directory:?} 失败：{e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("读取存档目录项失败：{e}"))?;
            let path = directory.join(entry.file_name());
            let Some(meta) = symlink_metadata_with_verbatim(&path)? else {
                continue;
            };
            let raw_path = relative_slash_path(target_root, &path)?;
            let profile_rel = format!("{}/{raw_path}", scope.prefix());
            let profile_path = Path::new(&profile_rel);
            let kind = ObjectKind::from_meta(&meta);
            let extension = match kind {
                ObjectKind::ReparsePoint => {
                    // 链接即使与合法注册表同名也要告警，绝不进入链接目录。
                    if is_suspicious_profile_file(profile_path) {
                        extract_suspicious_extension(&path).or_else(|| Some("reparse".into()))
                    } else if local
                        || (scope == ScanScope::Saves && appdata::is_noise_or_bucket(&raw_path))
                        || is_reparse_escaping_root(target_root, &path)
                        || is_allowed_profile_registry_file(profile_path)
                    {
                        Some("reparse".into())
                    } else {
                        None
                    }
                }
                ObjectKind::Directory => {
                    pending.push(path.clone());
                    if !local {
                        continue;
                    }
                    extract_suspicious_extension(&path)
                }
                ObjectKind::File if is_suspicious_profile_file(profile_path) => {
                    extract_suspicious_extension(&path)
                }
                _ => None,
            };
            if let Some(extension) = extension {
                targets.push(LocatedSuspiciousTarget {
                    scope: scope.clone(),
                    raw_path,
                    kind,
                    root: target_root.to_owned(),
                    entry_path: path,
                    extension,
                    size_bytes: if kind == ObjectKind::Directory {
                        0
                    } else {
                        meta.len()
                    },
                });
            }
        }
    }
    Ok(targets)
}

/// 仅处理已定位的可疑文件及链接，普通目录留给用户核查。
fn shred_targets(
    targets: Vec<LocatedSuspiciousTarget>,
    shredded: &mut Vec<String>,
) -> Result<(), String> {
    let paths = display_paths(&targets);
    let mut processed = HashSet::new();
    for (target, label) in targets.into_iter().zip(paths) {
        let path = &target.entry_path;
        let root = &target.root;
        if target.raw_path.is_empty() {
            // 只允许摘除档案目录正下方的截图链接，不能移除存档根或它的上级目录。
            if target.scope != ScanScope::Screenshots
                || target.kind != ObjectKind::ReparsePoint
                || path.parent() != Some(root)
            {
                continue;
            }
            ensure_no_reparse_points_in_path(root).map_err(|e| e.to_string())?;
        }
        if target.kind == ObjectKind::Directory
            || target.kind == ObjectKind::Unreadable
            || target.extension == "unreadableScreenshot"
        {
            continue;
        }
        // 嵌套声明的本体存档可能多次命中同一磁盘条目，只执行一次删除。
        if !processed.insert(path.clone()) {
            continue;
        }
        if target.kind == ObjectKind::ReparsePoint {
            let parent = path.parent().ok_or("可疑重解析点缺少父目录")?;
            ensure_no_reparse_points_in_path(parent).map_err(|err| err.to_string())?;
            verify_reparse_link_itself_inside_root(root, path)?;
            remove_reparse_point_only(path)?;
        } else {
            ensure_no_reparse_points_in_path(path).map_err(|err| err.to_string())?;
            ensure_child_path(root, path).map_err(|err| err.to_string())?;
            zero_overwrite_and_remove_file(path)?;
        }
        shredded.push(label);
    }
    Ok(())
}

pub(crate) fn shred_game_suspicious_files(
    vault: &galvault_core::VaultLayout,
    game: &GameProfile,
    shredded: &mut Vec<String>,
) -> Result<(), String> {
    shred_targets(game_targets(vault, game)?, shredded)
}

pub fn shred_suspicious_files_in_saves(saves_dir: &Path) -> Result<Vec<String>, String> {
    shred_suspicious_files_in_subdir(saves_dir, ScanScope::Saves)
}

pub fn shred_suspicious_files_in_registry(registry_dir: &Path) -> Result<Vec<String>, String> {
    shred_suspicious_files_in_subdir(registry_dir, ScanScope::Registry)
}

fn shred_suspicious_files_in_subdir(root: &Path, scope: ScanScope) -> Result<Vec<String>, String> {
    shred_and_verify(|| scan_profile_subdir(root, scope.clone()))
}

pub fn shred_suspicious_files_in_profile(
    saves_dir: &Path,
    registry_dir: &Path,
) -> Result<Vec<String>, String> {
    shred_and_verify(|| profile_targets(saves_dir, registry_dir))
}

fn shred_and_verify(
    scan: impl Fn() -> Result<Vec<LocatedSuspiciousTarget>, String>,
) -> Result<Vec<String>, String> {
    let mut shredded = Vec::new();
    shred_targets(scan()?, &mut shredded)
        .and_then(|()| SentinelScan::new(scan()?, "").verify_shred())
        .map_err(|err| shred_error(err, &shredded))?;
    shredded.sort();
    Ok(shredded)
}

/// 静态检查已打开的快照 `ZipArchive` 内部是否完全干净：
/// - 校验条目总数不超过 [`MAX_ZIP_ENTRIES`]（20_000）；
/// - 拦截任何符号链接条目、空路径或非法路径穿越条目；
/// - 精确放行合法注册表存档 `Registry/game_hkcu.reg`（通过 `is_allowed_profile_registry_file`）；
/// - 拦截其余命中 [`galvault_core::SUSPICIOUS_SAVE_EXTENSIONS`] 的文件或中间路径段。
pub fn inspect_zip_archive_is_clean<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
) -> Result<bool, String> {
    if archive.len() > MAX_ZIP_ENTRIES {
        return Ok(false);
    }

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| format!("读取快照第 {idx} 个条目元数据失败：{e}"))?;

        if check_zip_save_entry(&entry, true, true).is_err() {
            return Ok(false);
        }
    }

    Ok(true)
}

pub(crate) fn check_zip_save_entry(
    entry: &ZipFile<'_, impl Read>,
    profile_registry_exception: bool,
    require_clean: bool,
) -> Result<(PathBuf, bool), String> {
    let name = entry.name();
    let is_dir = entry.is_dir() || name.ends_with(['/', '\\']);
    let relative = name.strip_suffix(['/', '\\']).unwrap_or(name);
    let attributes = entry.get_metadata().external_attributes;
    let reparse = entry.is_symlink()
        || attributes & WIN_FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (attributes >> 16) & 0o170000 == 0o120000;
    if reparse {
        check_save_entry(name, true)?;
    }
    if require_clean
        && !(profile_registry_exception
            && !is_dir
            && is_allowed_profile_registry_file(Path::new(relative)))
    {
        check_save_entry(relative, false)?;
    }
    let path = validate_safe_relative_path(relative)
        .map_err(|err| format!("安全拦截：ZIP 条目 {name:?} 触发路径安全防御（{err}）"))?;
    Ok((path, is_dir))
}

/// 静态检查指定快照 ZIP 压缩包内部是否完全干净（不含重解析点、符号链接、路径穿越、超限条目或任何可疑扩展名文件）。
pub fn inspect_snapshot_zip_is_clean(zip_path: &Path) -> Result<bool, String> {
    ensure_not_reparse_point(zip_path)
        .map_err(|e| format!("安全拦截：待审查快照路径为重解析点：{e}"))?;
    let file = File::open(zip_path)
        .map_err(|e| format!("打开待审查快照压缩包 {:?} 失败：{e}", zip_path))?;
    let mut archive =
        open_save_zip(file).map_err(|e| format!("审查快照 ZIP {:?} 失败：{e}", zip_path))?;
    inspect_zip_archive_is_clean(&mut archive)
}

/// 打开时只向 ZIP 解析器暴露已预检的元数据，成功后才允许读取本地文件头和内容。
pub(crate) fn open_preflighted_zip<R: Read + Seek>(
    reader: R,
    max_entries: usize,
) -> Result<ZipArchive<impl Read + Seek>, String> {
    let (reader, unlock) = PreflightedZipReader::new(reader, max_entries)
        .map_err(|e| format!("安全拦截：ZIP 中央目录预检未通过：{e}"))?;
    let archive = ZipArchive::new(reader).map_err(|e| match e {
        zip::result::ZipError::Io(source) => format!("读取 ZIP 中央目录失败：{source}"),
        other => format!("解析 ZIP 中央目录失败：{other}"),
    })?;
    unlock().map_err(|e| format!("解析 ZIP 中央目录失败：{e}"))?;
    Ok(archive)
}

/// ZIP 库按名称去重。核对中央目录原始条目数，避免同名条目绕过全量扫描。
pub(crate) fn open_save_zip(mut file: File) -> Result<ZipArchive<impl Read + Seek>, String> {
    let offset = galvault_core::validate_zip_central_directory_limits_with_byte_limit(
        &mut file,
        MAX_ZIP_ENTRIES,
        galvault_core::MAX_ZIP_CENTRAL_DIRECTORY_BYTES,
    )
    .map_err(|e| e.to_string())?;
    let raw_count = (|| -> io::Result<usize> {
        file.seek(SeekFrom::Start(offset))?;
        for count in 0..=MAX_ZIP_ENTRIES {
            let mut signature = [0; 4];
            file.read_exact(&mut signature)?;
            if signature != *b"PK\x01\x02" {
                return Ok(count);
            }
            // 已经通过 core 预检的中央目录。跳到条目名称、扩展区和注释长度。
            file.seek_relative(24)?;
            let mut lengths = [0; 6];
            file.read_exact(&mut lengths)?;
            let variable: i64 = lengths
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| i64::from(u16::from_le_bytes(pair)))
                .sum();
            file.seek_relative(12 + variable)?;
        }
        Err(io::Error::other("ZIP 条目超限"))
    })()
    .map_err(|e| format!("核对 ZIP 中央目录条目失败：{e}"))?;
    let archive = open_preflighted_zip(file, MAX_ZIP_ENTRIES)?;
    if archive.len() != raw_count {
        return Err("安全拦截：ZIP 中含有重复名称的条目".to_string());
    }
    Ok(archive)
}

/// 递归清理目录（兼容含尾部句点/空格的畸形文件名，供回滚备份清理兜底使用）。
pub fn remove_dir_tree_verbatim_safe(dir: &Path) {
    let Ok(Some(meta)) = symlink_metadata_with_verbatim(dir) else {
        return;
    };
    let disk_path = accessible_disk_path(dir);

    if is_reparse_point_meta(&meta) {
        let _ = clear_readonly_on_disk_path(&disk_path);
        let _ = fs::remove_dir(&disk_path).or_else(|_| fs::remove_file(&disk_path));
        return;
    }

    if meta.is_dir() {
        if let Ok(entries) = fs::read_dir(&disk_path) {
            for entry in entries.flatten() {
                remove_dir_tree_verbatim_safe(&dir.join(entry.file_name()));
            }
        }
        let _ = clear_readonly_on_disk_path(&disk_path);
        let _ = fs::remove_dir(&disk_path);
    } else {
        let _ = clear_readonly_on_disk_path(&disk_path);
        let _ = fs::remove_file(&disk_path);
    }
}

#[allow(unsafe_code)]
fn regular_file_link_count(file: &File) -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // 借用的文件句柄在调用期间有效，输出指针指向独占的本地结构体。
    unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.ok()?;
    let excluded = WIN_FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY.0;
    (info.dwFileAttributes & excluded == 0).then_some(info.nNumberOfLinks)
}

pub(crate) fn zero_overwrite_and_remove_file(checked_path: &Path) -> Result<(), String> {
    shred_with_link_count(checked_path, regular_file_link_count)
}

fn shred_with_link_count(
    checked_path: &Path,
    link_count: impl Fn(&File) -> Option<u32>,
) -> Result<(), String> {
    let disk_path = accessible_disk_path(checked_path);
    let meta = fs::symlink_metadata(&disk_path)
        .map_err(|e| format!("读取待粉碎文件 {checked_path:?} 元数据失败：{e}"))?;
    if is_reparse_point_meta(&meta) {
        return remove_reparse_point_only(checked_path);
    }
    if !meta.is_file() {
        return Err(format!(
            "待粉碎路径 {checked_path:?} 不是普通文件，拒绝自动删除"
        ));
    }

    if !overwrite_if_single_link(&disk_path, link_count)? {
        return fs::remove_file(&disk_path).map_err(|e| {
            format!("无法确认 {checked_path:?} 为单链接文件，未覆写内容。仅移除当前目录项失败，请检查只读属性或占用状态：{e}")
        });
    }
    fs::remove_file(&disk_path)
        .map_err(|e| format!("可疑文件 {checked_path:?} 已覆写，但删除失败：{e}"))
}

fn overwrite_if_single_link(
    path: &Path,
    link_count: impl Fn(&File) -> Option<u32>,
) -> Result<bool, String> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FILE_WRITE_ATTRIBUTES,
    };

    // 只读文件不能直接打开数据写句柄。先用属性句柄核实链接数，禁止共享删除。
    let Ok(attributes) = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
    else {
        return Ok(false);
    };
    if link_count(&attributes) != Some(1) {
        return Ok(false);
    }
    let meta = attributes
        .metadata()
        .map_err(|e| format!("读取可疑文件 {path:?} 属性失败：{e}"))?;
    if let Some(permissions) = writable_permissions(&meta) {
        attributes
            .set_permissions(permissions)
            .map_err(|e| format!("清除可疑文件 {path:?} 只读属性失败：{e}"))?;
    }

    // 直接复核实际覆写的独占句柄，禁止跟随被替换的链接。
    let mut file = OpenOptions::new()
        .write(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|e| format!("独占打开可疑文件 {path:?} 失败：{e}"))?;
    if link_count(&file) != Some(1) {
        return Ok(false);
    }
    let mut remaining = file
        .metadata()
        .map_err(|e| format!("读取待粉碎文件 {path:?} 长度失败：{e}"))?
        .len();
    let zero_buf = [0u8; SHRED_ZERO_CHUNK_BYTES];
    while remaining > 0 {
        let chunk = remaining.min(SHRED_ZERO_CHUNK_BYTES as u64) as usize;
        file.write_all(&zero_buf[..chunk])
            .map_err(|e| format!("向可疑文件 {path:?} 覆写全零字节失败：{e}"))?;
        remaining -= chunk as u64;
    }
    file.flush()
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("同步刷新已覆写文件 {path:?} 到磁盘失败：{e}"))?;
    Ok(true)
}

fn verify_reparse_link_itself_inside_root(root_dir: &Path, link_path: &Path) -> Result<(), String> {
    let parent = link_path
        .parent()
        .ok_or_else(|| format!("可疑重解析点缺少父目录：{:?}", link_path))?;

    let canon_root = fs::canonicalize(root_dir)
        .map_err(|e| format!("规范化目标根目录 {:?} 失败：{e}", root_dir))?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("规范化重解析点父目录 {:?} 失败：{e}", parent))?;

    if canon_parent != canon_root {
        ensure_child_path(root_dir, parent)
            .map_err(|e| format!("安全拦截：重解析点父目录越出允许边界：{e}"))?;
    }

    let name = link_path
        .file_name()
        .ok_or_else(|| format!("重解析点路径非法：{:?}", link_path))?;
    if name == "." || name == ".." {
        return Err(format!("非法的重解析点名称：{:?}", link_path));
    }
    Ok(())
}

fn remove_reparse_point_only(link_path: &Path) -> Result<(), String> {
    let disk_path = to_verbatim_path(link_path);
    let meta = fs::symlink_metadata(&disk_path)
        .map_err(|e| format!("复核可疑链接 {link_path:?} 失败：{e}"))?;
    if !is_reparse_point_meta(&meta) {
        return Err(format!("可疑链接 {link_path:?} 已变更，拒绝自动删除"));
    }

    let res = if meta.is_dir() {
        fs::remove_dir(&disk_path).or_else(|_| fs::remove_file(&disk_path))
    } else {
        fs::remove_file(&disk_path).or_else(|_| fs::remove_dir(&disk_path))
    };

    res.map_err(|e| format!("移除存档仓内可疑重解析点 {:?} 失败：{e}", link_path))
}

fn is_reparse_escaping_root(root_dir: &Path, reparse_path: &Path) -> bool {
    let Ok(target_canon) = fs::canonicalize(reparse_path) else {
        // 悬空或指向宿主机不存在的沙盒路径，一律视为异常重解析点
        return true;
    };
    ensure_child_path(root_dir, &target_canon).is_err()
}

fn writable_permissions(meta: &fs::Metadata) -> Option<fs::Permissions> {
    let mut perms = meta.permissions();
    if is_reparse_point_meta(meta) || !perms.readonly() {
        return None;
    }
    // 此处仅在 Windows 上清除只读文件属性。
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    Some(perms)
}

fn clear_readonly_on_disk_path(disk_path: &Path) -> io::Result<()> {
    if let Some(perms) = writable_permissions(&fs::symlink_metadata(disk_path)?) {
        fs::set_permissions(disk_path, perms)?;
    }
    Ok(())
}

fn symlink_metadata_with_verbatim(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let verb = to_verbatim_path(path);
            if verb != path {
                match fs::symlink_metadata(&verb) {
                    Ok(m) => return Ok(Some(m)),
                    Err(ve) if ve.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(ve) => {
                        return Err(format!("读取路径元数据 {:?} 失败：{ve}", path));
                    }
                }
            }
            Ok(None)
        }
        Err(e) => Err(format!("读取路径元数据 {:?} 失败：{e}", path)),
    }
}

fn accessible_disk_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.ends_with('.') || raw.ends_with(' ') || fs::symlink_metadata(path).is_err() {
        let verb = to_verbatim_path(path);
        if fs::symlink_metadata(&verb).is_ok() {
            return verb;
        }
    }
    path.to_path_buf()
}

/// 只转换已校验的路径，不解析链接，也不要求目标已存在。
pub(crate) fn win32_path(path: &Path) -> windows::core::HSTRING {
    windows::core::HSTRING::from(to_verbatim_path(path).as_path())
}

pub(crate) fn to_verbatim_path(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::Prefix;

    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return path.to_owned();
    };
    let (start, skip) = match prefix.kind() {
        Prefix::Disk(_) if path.has_root() => (r"\\?\", 0),
        Prefix::UNC(..) => (r"\\?\UNC\", 2),
        _ => return path.to_owned(),
    };
    let tail = path
        .as_os_str()
        .encode_wide()
        .skip(skip)
        .map(|c| if c == b'/' as u16 { b'\\' as u16 } else { c });
    let wide: Vec<_> = start.encode_utf16().chain(tail).collect();
    PathBuf::from(OsString::from_wide(&wide))
}

fn relative_slash_path(root: &Path, child: &Path) -> Result<String, String> {
    let rel = child
        .strip_prefix(root)
        .map_err(|_| format!("计算存档子路径 {:?} 相对于 {:?} 失败", child, root))?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Cursor;

    #[test]
    fn win32_paths_extend_drive_and_unc_names_once() {
        for (path, expected) in [
            (r"C:/Games/存档", r"\\?\C:\Games\存档"),
            (r"\\server\share/Games", r"\\?\UNC\server\share\Games"),
        ] {
            assert_eq!(win32_path(Path::new(path)).to_string_lossy(), expected);
            assert_eq!(win32_path(Path::new(expected)).to_string_lossy(), expected);
        }
    }

    fn shred_fixture() -> PathBuf {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .canonicalize()
            .unwrap()
            .join(format!("sentinel-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn shred_shared_or_unconfirmed_file_only_unlinks_the_selected_name() {
        let root = shred_fixture();
        let original = root.join("original.sav");
        let selected = root.join("selected.exe");
        let content = b"\0\xff\x80\x01\x02";
        fs::write(&original, content).unwrap();
        for unknown in [false, true] {
            fs::hard_link(&original, &selected).unwrap();
            assert_eq!(
                regular_file_link_count(&File::open(&selected).unwrap()),
                Some(2)
            );
            if unknown {
                let queried = Cell::new(false);
                shred_with_link_count(&selected, |_| {
                    queried.set(true);
                    None
                })
                .unwrap();
                assert!(queried.get());
            } else {
                zero_overwrite_and_remove_file(&selected).unwrap();
            }
            assert!(!selected.try_exists().unwrap());
            assert_eq!(fs::read(&original).unwrap(), content);
        }
        fs::remove_file(original).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn shred_never_clears_shared_readonly_attributes() {
        let root = shred_fixture();
        let original = root.join("original.sav");
        let selected = root.join("selected.exe");
        fs::write(&original, b"original").unwrap();
        fs::hard_link(&original, &selected).unwrap();
        let mut permissions = fs::metadata(&original).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&original, permissions).unwrap();

        let result = zero_overwrite_and_remove_file(&selected);
        assert_eq!(fs::read(&original).unwrap(), b"original");
        assert!(fs::metadata(&original).unwrap().permissions().readonly());
        if let Err(err) = result {
            assert!(err.contains("只读") && err.contains("未覆写"), "{err}");
            assert!(selected.is_file());
        } else {
            assert!(!selected.try_exists().unwrap());
        }
        clear_readonly_on_disk_path(&original).unwrap();
        if selected.try_exists().unwrap() {
            fs::remove_file(selected).unwrap();
        }
        fs::remove_file(original).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn shred_single_link_overwrites_all_chunks_before_removing() {
        let root = shred_fixture();
        let selected = root.join("single.exe");
        let content = vec![0x55; SHRED_ZERO_CHUNK_BYTES + 3];
        fs::write(&selected, &content).unwrap();
        let mut permissions = fs::metadata(&selected).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&selected, permissions).unwrap();
        assert!(overwrite_if_single_link(&selected, regular_file_link_count).unwrap());
        assert_eq!(fs::read(&selected).unwrap(), vec![0; content.len()]);
        fs::write(&selected, content).unwrap();
        zero_overwrite_and_remove_file(&selected).unwrap();
        assert!(!selected.try_exists().unwrap());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn malformed_extra_field_stops_at_central_directory_barrier() {
        // 前半段放一份 100% 完整可独立解析的备用 ZIP（内含危险可执行文件），
        // 后半段接一份“末尾中央目录固定头与长度布局合法、但条目 extra field 损坏”的 ZIP。
        let mut fallback_writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        fallback_writer
            .start_file("Saves/fallback_evil.exe", stored)
            .unwrap();
        fallback_writer.write_all(b"MZ_FALLBACK").unwrap();
        let fallback_zip = fallback_writer.finish().unwrap().into_inner();
        let prefix_len = fallback_zip.len() as u32;

        let mut tail_writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        tail_writer.start_file("Saves/slot.sav", stored).unwrap();
        let mut tail_zip = tail_writer.finish().unwrap().into_inner();

        let tail_eocd = tail_zip.len() - 22;
        let tail_cd_offset =
            u32::from_le_bytes(tail_zip[tail_eocd + 16..tail_eocd + 20].try_into().unwrap())
                as usize;
        // 将第二份 ZIP 拼接到备用 ZIP 之后，同步修正其 LFH 相对偏移与 EOCD cd_offset，使其完全通过预检。
        let abs_lfh_offset = prefix_len
            + u32::from_le_bytes(
                tail_zip[tail_cd_offset + 42..tail_cd_offset + 46]
                    .try_into()
                    .unwrap(),
            );
        tail_zip[tail_cd_offset + 42..tail_cd_offset + 46]
            .copy_from_slice(&abs_lfh_offset.to_le_bytes());

        // 保持固定头与长度布局 100% 合规，但 ZIP64 extra 声明 0 字节却需要读取 64 位 uncompressed_size，
        // 使 zip 2.6.1 在解析该末尾目录条目时失败并试图回退到前面藏着的完整备用 EOCD + 中央目录。
        let extra = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let comment = b"metadata marker: PK\x05\x06";
        tail_zip[tail_cd_offset + 24..tail_cd_offset + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        tail_zip[tail_cd_offset + 30..tail_cd_offset + 32]
            .copy_from_slice(&(extra.len() as u16).to_le_bytes());
        tail_zip[tail_cd_offset + 32..tail_cd_offset + 34]
            .copy_from_slice(&(comment.len() as u16).to_le_bytes());
        let cd_size = (tail_eocd - tail_cd_offset + extra.len() + comment.len()) as u32;
        tail_zip[tail_eocd + 12..tail_eocd + 16].copy_from_slice(&cd_size.to_le_bytes());
        let abs_cd_offset = prefix_len + tail_cd_offset as u32;
        tail_zip[tail_eocd + 16..tail_eocd + 20].copy_from_slice(&abs_cd_offset.to_le_bytes());
        tail_zip.splice(
            tail_eocd..tail_eocd,
            extra.into_iter().chain(comment.iter().copied()),
        );

        let mut polyglot = fallback_zip;
        polyglot.extend_from_slice(&tail_zip);

        // 1. 实锤证明：裸 zip 2.6.1 会静默回退到前面藏着的第二份完整目录并打开出 fallback_evil.exe！
        let mut raw_archive = ZipArchive::new(Cursor::new(&polyglot))
            .expect("裸 zip 2.6.1 解析末尾目录失败后会回退打开前置备用目录");
        assert_eq!(
            raw_archive.by_index(0).unwrap().name(),
            "Saves/fallback_evil.exe"
        );

        // 2. 预检自身确认末尾目录固定头合规，随后双相位读屏障必须物理阻止回退并立即报错拒绝！
        galvault_core::validate_zip_central_directory_limits(&mut Cursor::new(&polyglot), 1)
            .unwrap();
        let err = open_preflighted_zip(Cursor::new(polyglot), 1)
            .err()
            .unwrap();
        assert!(err.contains("中央目录解析禁止回溯或跳转"), "{err}");
    }

    struct CountingReader<'a> {
        inner: Cursor<&'a [u8]>,
        bytes_read: &'a Cell<u64>,
    }

    impl Read for CountingReader<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let read = self.inner.read(buffer)?;
            self.bytes_read.set(self.bytes_read.get() + read as u64);
            Ok(read)
        }
    }

    impl Seek for CountingReader<'_> {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.inner.seek(position)
        }
    }

    fn zip_with_signature_noise(entries: usize, comment: &[u8]) -> (Vec<u8>, u64) {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for index in 0..entries {
            writer
                .start_file(format!("slot{index:04}.sav"), stored)
                .unwrap();
        }
        let bytes = writer.finish().unwrap().into_inner();
        let eocd = bytes.len() - 22;
        let cd_offset =
            u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let mut output = Vec::with_capacity(bytes.len() + (entries + 1) * comment.len());
        output.extend_from_slice(&bytes[..cd_offset]);
        let entry_len = (eocd - cd_offset) / entries;
        for entry in bytes[cd_offset..eocd].chunks_exact(entry_len) {
            output.extend_from_slice(entry);
            let field = output.len() - entry.len() + 32;
            output[field..field + 2].copy_from_slice(&(comment.len() as u16).to_le_bytes());
            output.extend_from_slice(comment);
        }
        let cd_size = (output.len() - cd_offset) as u32;
        let mut footer = bytes[eocd..].to_vec();
        footer[12..16].copy_from_slice(&cd_size.to_le_bytes());
        footer[20..22].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        output.extend_from_slice(&footer);
        output.extend_from_slice(comment);
        (output, cd_size.into())
    }

    #[test]
    fn zip_preflight_and_open_read_linearly_with_dense_signatures() {
        let mut comment = b"PK\x05\x06PK\x06\x07".repeat(8191);
        comment.resize(u16::MAX as usize, 0);
        let tail_len = 22 + comment.len() as u64;
        for entries in [4, 16] {
            let (bytes, cd_size) = zip_with_signature_noise(entries, &comment);
            let count = Cell::new(0);
            let reader = || CountingReader {
                inner: Cursor::new(bytes.as_slice()),
                bytes_read: &count,
            };
            galvault_core::validate_zip_central_directory_limits(&mut reader(), entries).unwrap();
            let preflight = count.replace(0);
            let preflight_limit = tail_len + 46 * entries as u64;
            assert!(
                preflight <= preflight_limit,
                "{preflight} > {preflight_limit}"
            );

            let archive = open_preflighted_zip(reader(), entries).unwrap();
            assert_eq!(archive.len(), entries);
            assert_eq!(archive.comment(), comment);
            let opened = count.get();
            let open_limit = preflight_limit + cd_size + tail_len;
            assert!(opened <= open_limit, "{opened} > {open_limit}");
            println!("entries={entries} cd_bytes={cd_size} preflight={preflight} open={opened}");
        }
    }

    #[test]
    fn zip_open_rejects_central_directory_over_64_mib() {
        let (bytes, cd_size) = zip_with_signature_noise(1024, &vec![b'x'; u16::MAX as usize]);
        assert!(cd_size > galvault_core::MAX_ZIP_CENTRAL_DIRECTORY_BYTES);
        let err = open_preflighted_zip(Cursor::new(bytes), MAX_ZIP_ENTRIES)
            .err()
            .unwrap();
        assert!(err.contains("中央目录体积"), "{err}");
    }

    #[test]
    fn nested_zip_save_file_passes_preflight_and_extracts_cleanly() {
        // 模拟 Ren'Py `.save` 等本身为 ZIP 的合法游戏存档（内含 EOCD 签名），打包为快照后必须正常通过预检与回滚读取
        let mut inner_writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        inner_writer.start_file("extra_info", stored).unwrap();
        inner_writer.write_all(b"chapter-1").unwrap();
        let inner_zip_bytes = inner_writer.finish().unwrap().into_inner();

        let mut outer_writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        outer_writer
            .start_file("Saves/1-1-LT1.save", stored)
            .unwrap();
        outer_writer.write_all(&inner_zip_bytes).unwrap();
        let outer_zip_bytes = outer_writer.finish().unwrap().into_inner();

        let mut archive = open_preflighted_zip(Cursor::new(outer_zip_bytes), 4)
            .expect("含嵌套 ZIP 存档文件的合法快照必须通过预检");
        assert!(inspect_zip_archive_is_clean(&mut archive).unwrap());
        let mut extracted = Vec::new();
        archive
            .by_name("Saves/1-1-LT1.save")
            .unwrap()
            .read_to_end(&mut extracted)
            .unwrap();
        assert_eq!(extracted, inner_zip_bytes);
    }
}
