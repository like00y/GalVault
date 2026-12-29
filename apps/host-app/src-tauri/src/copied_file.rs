use std::fs::{self, Metadata};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use galvault_core::{ensure_no_reparse_points_in_path, is_reparse_point_meta};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CopiedFile {
    pub(crate) path: PathBuf,
    len: u64,
    modified: u64,
}

impl CopiedFile {
    pub(crate) fn record(path: PathBuf, before_copy: &Metadata, copied_bytes: u64) -> Option<Self> {
        if before_copy.len() == copied_bytes {
            return Some(Self {
                path,
                len: copied_bytes,
                // Windows FILETIME 可直接保存，兼容早于 Unix 纪元的修改时间。
                modified: before_copy.last_write_time(),
            });
        }
        eprintln!("复制时源文件 {path:?} 的大小发生变化，将保留源文件");
        None
    }

    pub(crate) fn remove_if_unchanged(&self, path: &Path) -> Result<(), String> {
        ensure_no_reparse_points_in_path(path)
            .map_err(|e| format!("源文件 {path:?} 路径不安全：{e}"))?;
        let meta =
            fs::symlink_metadata(path).map_err(|e| format!("无法核验源文件 {path:?}：{e}"))?;
        if !meta.is_file()
            || is_reparse_point_meta(&meta)
            || meta.len() != self.len
            || meta.last_write_time() != self.modified
        {
            return Err(format!("源文件 {path:?} 已变化，已保留"));
        }
        fs::remove_file(path).map_err(|e| format!("删除原文件 {path:?} 失败：{e}"))
    }
}
