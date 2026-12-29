use std::fs::{self, File, Metadata, OpenOptions, ReadDir};
use std::io::{self, Read, Seek};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use galvault_core::{
    CoreError, VaultLayout, ensure_no_reparse_points_in_path, is_reparse_point_meta,
    validate_game_id, validate_safe_relative_path,
};
use serde::Serialize;
use uuid::Uuid;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, MoveFileW,
};
use windows::core::PCWSTR;

use crate::cover_archive::{MAX_IMAGE_BYTES, image_extension, image_mime};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GameScreenshot {
    pub file_name: String,
    pub file_path: PathBuf,
    pub size_bytes: u64,
    pub captured_at: DateTime<Utc>,
}

pub(crate) fn validate_file_name(name: &str) -> Result<(), String> {
    if name.contains(['/', '\\']) {
        return Err("文件名必须为单段".into());
    }
    validate_safe_relative_path(name).map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) fn incoming_path(vault: &VaultLayout, game_id: &str) -> Result<PathBuf, CoreError> {
    validate_game_id(game_id)?;
    let path = vault.profiles_dir().join(game_id).join("Screenshots");
    ensure_no_reparse_points_in_path(&path)?;
    vault.profile_screenshots_dir(game_id)
}

fn album_path(vault: &VaultLayout, game_id: &str) -> Result<PathBuf, String> {
    ensure_no_reparse_points_in_path(vault.root()).map_err(|e| e.to_string())?;
    vault
        .game_screenshots_dir(game_id)
        .map_err(|e| e.to_string())
}

pub(crate) fn read_dir_if_exists(path: &Path) -> Result<Option<ReadDir>, String> {
    match fs::read_dir(path) {
        Ok(entries) => Ok(Some(entries)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("读取目录 {path:?} 失败：{err}")),
    }
}

fn check_image_size(meta: &Metadata) -> Result<(), &'static str> {
    if is_reparse_point_meta(meta) {
        return Err("reparse");
    }
    if !meta.is_file() {
        return Err("invalidScreenshotEntry");
    }
    if meta.len() == 0 || meta.len() > MAX_IMAGE_BYTES {
        return Err("invalidScreenshotSize");
    }
    Ok(())
}

pub(crate) fn inspect_image(
    path: &Path,
    meta: &Metadata,
) -> Result<(File, Metadata, &'static str), &'static str> {
    if is_reparse_point_meta(meta) || !meta.is_file() {
        check_image_size(meta)?;
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or("invalidScreenshotName")?;
    validate_file_name(name).map_err(|_| "invalidScreenshotName")?;
    let extension = match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("png") => "png",
        Some("jpg" | "jpeg") => "jpg",
        Some("webp") => "webp",
        _ => return Err("invalidScreenshotExtension"),
    };
    check_image_size(meta)?;
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|_| "unreadableScreenshot")?;
    let meta = file.metadata().map_err(|_| "unreadableScreenshot")?;
    check_image_size(&meta)?;
    if image_extension(&mut file, meta.len()).map_err(|_| "unreadableScreenshot")?
        != Some(extension)
    {
        return Err("invalidScreenshotHeader");
    }
    Ok((file, meta, extension))
}

pub(crate) fn archive_screenshots(vault: &VaultLayout, game_id: &str) -> Result<(), String> {
    let source = match incoming_path(vault, game_id) {
        Ok(path) => path,
        // 目录异常由哨兵记录，这里不访问其下级路径。
        Err(CoreError::ReparsePointDetected { .. }) => return Ok(()),
        Err(err) => return Err(err.to_string()),
    };
    match fs::symlink_metadata(&source) {
        Ok(meta) if !meta.is_dir() => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(format!("检查截图中转目录失败：{err}")),
        Ok(_) => {}
    }
    let Some(entries) = read_dir_if_exists(&source)? else {
        return Ok(());
    };
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取截图中转条目失败：{e}"))?;
        let path = entry.path();
        let meta = entry
            .metadata()
            .map_err(|e| format!("检查截图条目 {path:?} 失败：{e}"))?;
        let Ok((file, _, extension)) = inspect_image(&path, &meta) else {
            continue;
        };
        let directory = album_path(vault, game_id)?;
        fs::create_dir_all(&directory).map_err(|e| format!("创建宿主机截图仓失败：{e}"))?;
        let target = album_path(vault, game_id)?.join(format!("{}.{extension}", Uuid::new_v4()));
        // 已持有游戏独占槽，或已确认沙盒销毁。关闭只读句柄后在同卷内无覆盖移动，保留修改时间。
        drop(file);
        move_new_file(&path, &target)?;
    }
    Ok(())
}

#[allow(unsafe_code)]
fn move_new_file(source: &Path, target: &Path) -> Result<(), String> {
    let source_w: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target_w: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: 两个路径缓冲区以 NUL 结尾，调用期间保持有效。MoveFileW 拒绝覆盖现有目标。
    unsafe { MoveFileW(PCWSTR(source_w.as_ptr()), PCWSTR(target_w.as_ptr())) }
        .map_err(|e| format!("将截图 {source:?} 移入宿主机截图仓失败：{e}"))
}

pub(crate) fn list_screenshots(
    vault: &VaultLayout,
    game_id: &str,
) -> Result<Vec<GameScreenshot>, String> {
    let mut screenshots = Vec::new();
    let directory = album_path(vault, game_id)?;
    if let Some(entries) = read_dir_if_exists(&directory)? {
        for entry in entries {
            let entry = entry.map_err(|e| format!("读取相册条目失败：{e}"))?;
            let path = entry.path();
            let meta = entry
                .metadata()
                .map_err(|e| format!("检查相册条目失败：{e}"))?;
            if let Ok((_, meta, _)) = inspect_image(&path, &meta) {
                screenshots.push(GameScreenshot {
                    file_name: entry.file_name().to_string_lossy().into_owned(),
                    file_path: path,
                    size_bytes: meta.len(),
                    captured_at: meta
                        .modified()
                        .map_err(|e| format!("读取截图修改时间失败：{e}"))?
                        .into(),
                });
            }
        }
    }
    screenshots.sort_unstable_by(|a, b| {
        b.captured_at
            .cmp(&a.captured_at)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });
    Ok(screenshots)
}

pub(crate) fn delete_screenshot(
    vault: &VaultLayout,
    game_id: &str,
    file_name: &str,
) -> Result<(), String> {
    validate_file_name(file_name)?;
    let path = album_path(vault, game_id)?.join(file_name);
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| format!("无法访问待删除的截图 {file_name:?}：{e}"))?;
    let (file, _, _) = inspect_image(&path, &meta)
        .map_err(|_| "待删除的文件不是受支持的有效截图，已保留原文件".to_string())?;
    drop(file);
    fs::remove_file(&path).map_err(|e| format!("删除截图失败：{e}"))
}

pub(crate) fn read_screenshot_asset(path: &Path) -> Result<(Vec<u8>, &'static str), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let (mut file, meta, extension) = inspect_image(path, &meta).map_err(str::to_owned)?;
    file.rewind().map_err(|e| e.to_string())?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 != meta.len() {
        return Err("截图文件大小已变化".into());
    }
    Ok((bytes, image_mime(extension)))
}
