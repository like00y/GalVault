//! 旧版曾把 Windows 桌面重定向到存档仓。仅在挂载前或持有游戏操作权扫描时清理。

use std::fs::{self, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use galvault_core::model::{SYSTEM_APPDATA_RUNTIME_NOISE_DIRS, is_suspicious_save_file};
use galvault_core::{
    ensure_no_reparse_points_in_path, is_reparse_point_meta, validate_safe_relative_path,
};
use serde::Serialize;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
};

use super::{regular_file_link_count, to_verbatim_path, writable_permissions};

const ROAMING: &str = "AppData_Roaming";
const LOCAL: &str = "AppData_Local";
const BUCKETS: [&str; 2] = [ROAMING, LOCAL];
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 10_000;

// 客体跳过桥接的顶层目录仍可能包含存档。宿主只清理下列旧版桌面重定向子树。
const ROAMING_TREES: &[&str] = &[
    r"Microsoft\Windows\Themes",
    r"Microsoft\Windows\Libraries",
    r"Microsoft\Windows\Start Menu",
    r"Microsoft\Windows\SendTo",
    r"Microsoft\Windows\Recent",
    r"Microsoft\Windows\Network Shortcuts",
    r"Microsoft\Windows\AccountPictures",
    r"Microsoft\Internet Explorer\Quick Launch",
];
const LOCAL_TREES: &[&str] = &[
    r"Microsoft\Windows\WebCache",
    r"Microsoft\Windows\Explorer",
    r"Microsoft\Windows\INetCache",
    r"Microsoft\Windows\INetCookies",
    r"Microsoft\Windows\Caches",
    r"Microsoft\Windows\Themes",
    r"Comms\UnistoreDB",
];

fn noise_name(name: &str) -> bool {
    SYSTEM_APPDATA_RUNTIME_NOISE_DIRS.contains(&name.to_ascii_lowercase().as_str())
}

/// 即便链接目标仍在 Saves 内，桶入口和噪音树中的链接也必须告警，不解析其目标。
pub(super) fn is_noise_or_bucket(relative: &str) -> bool {
    let mut parts = relative.split('/');
    let bucket = parts.next().unwrap_or_default();
    BUCKETS.iter().any(|name| bucket.eq_ignore_ascii_case(name))
        && parts.next().is_none_or(noise_name)
}

/// 仅保留旧版已识别的快捷方式与库文件特例，不参与哨兵或快照的放行判断。
fn legacy_shell_link(bucket: &Path, file: &Path) -> bool {
    if !bucket.ends_with(ROAMING) {
        return false;
    }
    let Some(relative) = file.strip_prefix(bucket).ok().and_then(Path::to_str) else {
        return false;
    };
    let lower = relative.to_ascii_lowercase();
    let path = Path::new(&lower);
    let Some(parent) = path.parent() else {
        return false;
    };
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("library-ms") => parent == Path::new(r"microsoft\windows\libraries"),
        Some("lnk") => {
            parent == Path::new(r"microsoft\windows\sendto")
                || [
                    r"microsoft\windows\start menu",
                    r"microsoft\windows\recent",
                    r"microsoft\windows\network shortcuts",
                    r"microsoft\internet explorer\quick launch",
                ]
                .iter()
                .any(|dir| parent.starts_with(dir))
        }
        _ => false,
    }
}

fn explorer_cache(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".db") else {
        return false;
    };
    ["thumbcache", "iconcache"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "" | "_idx"
                    | "_sr"
                    | "_wide"
                    | "_wide_alternate"
                    | "_custom_stream"
                    | "_exif"
                    | "_exif_alternate"
            ) || suffix
                .strip_prefix('_')
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
    })
}

// 只接受对应数据库的检查点、预留日志和编号日志，不按 .log 或 .jrs 通配。
fn ese_log(name: &str, prefix: &str) -> bool {
    let Some(tail) = name.strip_prefix(prefix) else {
        return false;
    };
    matches!(
        tail,
        ".chk" | ".log" | "tmp.log" | "res00001.jrs" | "res00002.jrs"
    ) || tail
        .strip_suffix(".log")
        .is_some_and(|n| matches!(n.len(), 5 | 8) && n.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// 只在预定的 15 棵树内匹配相对路径。未知存档、文档和同后缀普通文件保留整树。
fn known_desktop_file(root: &Path, file: &Path) -> bool {
    let Some(relative) = file.strip_prefix(root).ok().and_then(Path::to_str) else {
        return false;
    };
    let lower = relative.to_ascii_lowercase();
    let (parent, name) = lower.rsplit_once('\\').unwrap_or(("", &lower));
    if matches!(name, "desktop.ini" | "thumbs.db") {
        return true;
    }
    match (root.file_name().and_then(|s| s.to_str()), parent) {
        (Some("Themes"), "") => matches!(
            name,
            "transcodedwallpaper"
                | "slideshow.ini"
                | "wallpaper.jpg"
                | "custom.theme"
                | "roamed.theme"
        ),
        (Some("Themes"), "cachedfiles") => name
            .strip_prefix("cachedimage_")
            .and_then(|s| s.strip_suffix(".jpg"))
            .and_then(|s| s.split_once("_pos"))
            .is_some_and(|(size, pos)| {
                let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
                number(pos)
                    && size
                        .split_once('_')
                        .is_some_and(|(w, h)| number(w) && number(h))
            }),
        (Some("AccountPictures"), "") => {
            name == "picture.png" || name.ends_with(".accountpicture-ms")
        }
        (Some("Recent"), "automaticdestinations") => name.ends_with(".automaticdestinations-ms"),
        (Some("Recent"), "customdestinations") => name.ends_with(".customdestinations-ms"),
        (Some("SendTo"), "") => matches!(
            name,
            "desktop (create shortcut).desklink"
                | "compressed (zipped) folder.zfsendtotarget"
                | "mail recipient.mapimail"
        ),
        (Some("WebCache"), "") => {
            matches!(
                name,
                "webcachev01.dat" | "webcachev01.jfm" | "webcachev24.dat" | "webcachelock.dat"
            ) || ese_log(name, "v01")
                || ese_log(name, "v24")
        }
        (Some("Explorer"), "") => explorer_cache(name) || name == "explorerstartup.log",
        (Some("INetCache"), r"edge\cache\cache_data" | r"microsoftedge\cache") => {
            matches!(name, "index" | "data_0" | "data_1" | "data_2" | "data_3")
                || name
                    .strip_prefix("f_")
                    .is_some_and(|n| n.len() == 6 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        (Some("INetCache"), "" | "ie" | "low" | "content.ie5") => {
            matches!(name, "index.dat" | "cache.dat" | "container.dat")
        }
        (Some("INetCookies"), "" | "low") => {
            matches!(name, "index.dat" | "cookie.dat" | "container.dat")
        }
        (Some("Caches"), "") => {
            matches!(
                name,
                "cache.dat" | "cversions.1.db" | "cversions.3.db" | "cversions.4.db"
            ) || name
                .strip_suffix(".db")
                .is_some_and(|stem| stem.starts_with('{') && uuid::Uuid::parse_str(stem).is_ok())
        }
        (Some("Caches"), "cloudstore") => matches!(
            name,
            "cloudstore.dat"
                | "cloudstore.dat.log1"
                | "cloudstore.dat.log2"
                | "settings.dat"
                | "settings.dat.log1"
                | "settings.dat.log2"
        ),
        (Some("Caches"), "connecteddevicesplatform") => matches!(
            name,
            "activitiescache.db" | "activitiescache.db-shm" | "activitiescache.db-wal"
        ),
        (Some("Caches"), "d3dscache") => name.strip_suffix(".bin").is_some_and(|stem| {
            matches!(stem.len(), 32 | 64) && stem.bytes().all(|b| b.is_ascii_hexdigit())
        }),
        (Some("UnistoreDB"), "") => {
            matches!(
                name,
                "store.jrs" | "store.vol" | "store.jfm" | "store.vol.jfm"
            ) || ese_log(name, "uss")
        }
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) enum SkipReason {
    #[serde(rename = "硬链接保护")]
    HardLink,
    #[serde(rename = "未知普通文件")]
    UnknownFile,
    #[serde(rename = "非白名单高危文件")]
    SuspiciousFile,
    #[serde(rename = "路径或操作不安全")]
    Unsafe(String),
}

#[derive(Debug, Serialize)]
pub(crate) struct CleanupSkip {
    pub path: PathBuf,
    pub reason: SkipReason,
}

impl CleanupSkip {
    fn unsafe_path(path: &Path, err: impl ToString) -> Self {
        Self {
            path: path.to_owned(),
            reason: SkipReason::Unsafe(err.to_string()),
        }
    }
}

/// 先只读检查整棵树。任何一项不安全或不可读都丢弃本目录的清单，保留给正常哨兵。
fn preflight(
    bucket: &Path,
    root: &Path,
    path: &Path,
    depth: usize,
    checked: &mut Vec<(PathBuf, bool)>,
) -> Result<(), CleanupSkip> {
    let failure = |err: io::Error| CleanupSkip::unsafe_path(path, err);
    if depth > MAX_DEPTH || checked.len() >= MAX_ENTRIES {
        return Err(CleanupSkip::unsafe_path(path, "超过噪音目录遍历上限"));
    }
    let meta = match fs::symlink_metadata(path) {
        Err(err) if depth == 0 && err.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result.map_err(failure)?,
    };
    if is_reparse_point_meta(&meta) {
        return Err(CleanupSkip::unsafe_path(path, "发现重解析点"));
    }
    checked.push((path.to_owned(), meta.is_dir()));
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(failure)? {
            let entry = entry.map_err(failure)?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| CleanupSkip::unsafe_path(path, "无法识别文件名"))?;
            validate_safe_relative_path(name)
                .map_err(|err| CleanupSkip::unsafe_path(&entry.path(), err))?;
            preflight(bucket, root, &entry.path(), depth + 1, checked)?;
        }
    } else if depth == 0 || !meta.is_file() {
        return Err(CleanupSkip::unsafe_path(path, "目录或文件类型异常"));
    } else {
        let handle = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES.0)
            .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(path)
            .map_err(failure)?;
        if is_reparse_point_meta(&handle.metadata().map_err(failure)?) {
            return Err(CleanupSkip::unsafe_path(path, "打开后发现重解析点"));
        }
        let reason = if regular_file_link_count(&handle) != Some(1) {
            SkipReason::HardLink
        } else if is_suspicious_save_file(path) {
            if legacy_shell_link(bucket, path) {
                return Ok(());
            }
            SkipReason::SuspiciousFile
        } else if !known_desktop_file(root, path) {
            SkipReason::UnknownFile
        } else {
            return Ok(());
        };
        return Err(CleanupSkip {
            path: path.to_owned(),
            reason,
        });
    }
    Ok(())
}

fn remove_checked_tree(
    bucket: &Path,
    root: &Path,
    checked: Vec<(PathBuf, bool)>,
) -> io::Result<()> {
    // 仅逆序移除已验过的条目。新增文件会使空目录删除失败，绝不递归补删。
    for (path, directory) in checked.into_iter().rev() {
        ensure_no_reparse_points_in_path(&path).map_err(io::Error::other)?;
        let meta = fs::symlink_metadata(&path)?;
        if is_reparse_point_meta(&meta) || meta.is_dir() != directory {
            return Err(io::Error::other("预检后目录项发生变化"));
        }
        if let Some(permissions) = writable_permissions(&meta) {
            // 不通过共享硬链接修改其他目录中的文件属性。
            let handle = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES.0 | FILE_WRITE_ATTRIBUTES.0)
                .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(&path)?;
            if is_reparse_point_meta(&handle.metadata()?)
                || (!directory && regular_file_link_count(&handle) != Some(1))
            {
                return Err(io::Error::other("无法安全清除只读属性"));
            }
            handle.set_permissions(permissions)?;
        }
        if directory {
            fs::remove_dir(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    // 只回收本次清理留下的空父目录，遇到同级存档或桶边界立即停止。
    for parent in root.ancestors().skip(1) {
        if parent == bucket
            || ensure_no_reparse_points_in_path(parent).is_err()
            || !fs::read_dir(parent).is_ok_and(|mut entries| entries.next().is_none())
            || fs::remove_dir(parent).is_err()
        {
            break;
        }
    }
    Ok(())
}

pub(crate) fn sanitize_legacy_windows_appdata_noise(profile_dir: &Path) -> Vec<CleanupSkip> {
    let saves = to_verbatim_path(&profile_dir.join("Saves"));
    let mut skipped = Vec::new();
    for (name, trees) in [(ROAMING, ROAMING_TREES), (LOCAL, LOCAL_TREES)] {
        let bucket = saves.join(name);
        for tree in trees {
            let root = bucket.join(tree);
            let result = (|| {
                ensure_no_reparse_points_in_path(&root)
                    .map_err(|err| CleanupSkip::unsafe_path(&root, err))?;
                let mut checked = Vec::new();
                preflight(&bucket, &root, &root, 0, &mut checked)?;
                if checked.is_empty() {
                    return Ok(());
                }
                remove_checked_tree(&bucket, &root, checked)
                    .map_err(|err| CleanupSkip::unsafe_path(&root, err))
            })();
            if let Err(mut skip) = result {
                skip.path = skip
                    .path
                    .strip_prefix(&saves)
                    .unwrap_or(&skip.path)
                    .to_owned();
                skipped.push(skip);
            }
        }
    }
    skipped
}
