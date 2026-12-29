//! 宿主机与守护程序共用的运行库目录探测。

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use crate::is_reparse_point_meta;

/// 按目录层级和路径名确定首个可用安装目录，跳过重解析点。
pub fn find_runtime_root(root: &Path, matches_root: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() || is_reparse_point_meta(&meta) {
        return None;
    }
    let mut pending = VecDeque::from([root.to_path_buf()]);
    while let Some(dir) = pending.pop_front() {
        if matches_root(&dir) {
            return Some(dir);
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            let mut children: Vec<_> = entries
                .flatten()
                .filter_map(|entry| {
                    let path = entry.path();
                    let meta = fs::symlink_metadata(&path).ok()?;
                    (meta.is_dir() && !is_reparse_point_meta(&meta)).then_some(path)
                })
                .collect();
            children.sort();
            pending.extend(children);
        }
    }
    None
}

/// 宿主发布和客体注册必须选中同一棵素材树。
pub fn find_rtp_root(root: &Path) -> Option<PathBuf> {
    find_runtime_root(root, is_rtp_root)
}

fn is_rtp_root(dir: &Path) -> bool {
    ["Graphics", "Audio"].into_iter().any(|name| {
        let path = dir.join(name);
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir() && !is_reparse_point_meta(&meta))
            && fs::read_dir(path).is_ok_and(|mut entries| entries.any(|entry| entry.is_ok()))
    }) || fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let path = entry.path();
            path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "rgssad" | "rgss2a" | "rgss3a"
                )
            }) && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
    })
}
