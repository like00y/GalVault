use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use galvault_core::{
    VaultLayout, ensure_no_reparse_points_in_path, is_reparse_point_meta, normalize_host_path,
    validate_game_id, validate_safe_relative_path,
};
use sha2::{Digest, Sha256};
use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

use crate::db::VaultDb;

pub(crate) const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn decode_asset_path(url_path: &str) -> Option<PathBuf> {
    let mut encoded = url_path.strip_prefix('/')?.bytes();
    let mut decoded = Vec::with_capacity(encoded.len());
    while let Some(byte) = encoded.next() {
        let byte = if byte == b'%' {
            let hi = char::from(encoded.next()?).to_digit(16)?;
            let lo = char::from(encoded.next()?).to_digit(16)?;
            ((hi << 4) | lo) as u8
        } else {
            byte
        };
        decoded.push(byte);
    }
    String::from_utf8(decoded).ok().map(PathBuf::from)
}

#[cfg(test)]
#[test]
fn asset_path_decodes_unicode_spaces_and_literal_percent_exactly_once() {
    assert_eq!(
        decode_asset_path("/C%3A%5CVault%5CCovers%5C%E5%B0%81%E9%9D%A2%201%2520.png"),
        Some(PathBuf::from(r"C:\Vault\Covers\封面 1%20.png")),
    );
    assert!(decode_asset_path("/C%3").is_none());
    assert!(decode_asset_path("/%FF").is_none());
}

pub(crate) struct ArchivedCover {
    path: String,
    created: Option<PathBuf>,
}

impl ArchivedCover {
    pub(crate) fn path(&self) -> String {
        self.path.clone()
    }

    pub(crate) fn commit(mut self) {
        self.created = None;
    }
}

impl Drop for ArchivedCover {
    fn drop(&mut self) {
        if let Some(path) = &self.created {
            remove_cover_file(path);
        }
    }
}

pub(crate) fn archive_cover(
    vault: &VaultLayout,
    game_id: &str,
    source: Option<&str>,
) -> Result<Option<ArchivedCover>, String> {
    let Some(source) = source.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    validate_game_id(game_id).map_err(|e| e.to_string())?;
    let (bytes, extension) = read_image(Path::new(source))?;
    let digest = Sha256::digest(&bytes);
    let hash = format!("{digest:x}");
    let covers = vault.covers_dir();
    ensure_no_reparse_points_in_path(&covers).map_err(|e| format!("封面仓路径不安全：{e}"))?;
    fs::create_dir_all(&covers).map_err(|e| format!("创建封面仓失败：{e}"))?;
    let covers = normalize_host_path(&covers).map_err(|e| e.to_string())?;
    let target = covers.join(format!("{game_id}_{}.{extension}", &hash[..16]));
    let mut archive = ArchivedCover {
        path: target.to_string_lossy().into_owned(),
        created: None,
    };
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
    {
        Ok(mut file) => {
            archive.created = Some(target);
            file.write_all(&bytes)
                .map_err(|e| format!("写入归档封面失败：{e}"))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            if read_image(&target)?.0 != bytes {
                return Err("归档封面文件已存在且内容不一致".to_string());
            }
        }
        Err(err) => return Err(format!("创建归档封面失败：{err}")),
    }
    Ok(Some(archive))
}

pub(crate) fn migrate_legacy_covers(vault: &VaultLayout, db: &mut VaultDb) -> Result<(), String> {
    for (game_id, source) in db.list_cover_paths()? {
        let old_path = Path::new(&source);
        if is_archived_cover(vault, &game_id, old_path) {
            continue;
        }
        let result = (|| {
            let recovered = recover_moved_cover(vault, &game_id, old_path);
            if let Some((path, extension)) = &recovered
                && archived_cover_hash(path, &game_id).is_some()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(extension))
            {
                return db.update_cover_path(&game_id, &path.to_string_lossy());
            }
            // 旧命名的本地封面沿用现有归档格式，供书架的封面协议读取。
            let local_source = recovered.as_ref().map(|(path, _)| path.to_string_lossy());
            let image_source = local_source.as_deref().unwrap_or(&source);
            if let Some(cover) = archive_cover(vault, &game_id, Some(image_source))? {
                db.update_cover_path(&game_id, &cover.path)?;
                cover.commit();
            }
            Ok::<(), String>(())
        })();
        if let Err(err) = result {
            eprintln!("保留游戏 {game_id} 的旧封面记录：{err}");
        }
    }
    Ok(())
}

fn recover_moved_cover(
    vault: &VaultLayout,
    game_id: &str,
    old_path: &Path,
) -> Option<(PathBuf, &'static str)> {
    if !old_path.is_absolute()
        || old_path
            .components()
            .any(|part| part == Component::ParentDir)
        || is_direct_cover_path(vault, old_path)
    {
        return None;
    }
    let name = old_path.file_name()?.to_str()?;
    let safe_name = validate_safe_relative_path(name).ok()?;
    if safe_name.as_os_str() != name {
        return None;
    }
    let stem = safe_name.file_stem()?.to_str()?;
    let hash = stem.rsplit_once('_').and_then(|(_, suffix)| {
        (suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())).then_some(suffix)
    });
    let matches_game = archived_cover_hash(old_path, game_id).is_some();
    let from_covers = old_path
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|parent| parent.eq_ignore_ascii_case("Covers"));
    if !matches_game && !from_covers {
        return None;
    }
    let covers = vault.covers_dir();
    ensure_no_reparse_points_in_path(&covers).ok()?;
    let candidate = normalize_host_path(&covers).ok()?.join(&safe_name);
    let (bytes, extension) = read_image(&candidate).ok()?;
    if let Some(hash) = hash
        && !format!("{:x}", Sha256::digest(&bytes))[..16].eq_ignore_ascii_case(hash)
    {
        return None;
    }
    Some((candidate, extension))
}

pub(crate) fn cleanup_cover(vault: &VaultLayout, db: &VaultDb, game_id: &str, path: Option<&str>) {
    if let Some(path) = path
        && is_archived_cover(vault, game_id, Path::new(path))
        && matches!(db.is_cover_referenced(path), Ok(false))
    {
        remove_cover_file(Path::new(path));
    }
}

fn is_archived_cover(vault: &VaultLayout, game_id: &str, path: &Path) -> bool {
    is_direct_cover_path(vault, path) && archived_cover_hash(path, game_id).is_some()
}

fn archived_cover_hash<'a>(path: &'a Path, game_id: &str) -> Option<&'a str> {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| stem.strip_prefix(game_id)?.strip_prefix('_'))
        .filter(|hash| hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_direct_cover_path(vault: &VaultLayout, path: &Path) -> bool {
    let covers = vault.covers_dir();
    if ensure_no_reparse_points_in_path(&covers).is_err() {
        return false;
    }
    let Ok(covers) = normalize_host_path(&covers) else {
        return false;
    };
    path.parent()
        .is_some_and(|parent| parent.as_os_str().eq_ignore_ascii_case(covers.as_os_str()))
}

fn remove_cover_file(path: &Path) {
    if ensure_no_reparse_points_in_path(path).is_ok()
        && let Err(err) = fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("清理归档封面 {path:?} 失败：{err}");
    }
}

pub(crate) fn read_cover_asset(path: &Path) -> Result<(Vec<u8>, &'static str), String> {
    let (bytes, extension) = read_image(path)?;
    Ok((bytes, image_mime(extension)))
}

pub(crate) enum VaultAssetKind {
    Cover,
    Screenshot,
}

pub(crate) fn validate_vault_asset_path(
    vault: &VaultLayout,
    path: &Path,
) -> Result<VaultAssetKind, String> {
    let rejected = || "请求路径不是当前保险库的直接封面或截图文件".to_string();
    let raw = path.to_str().ok_or_else(rejected)?;
    if !path.is_absolute()
        || raw.ends_with(['/', '\\'])
        || raw
            .split(['/', '\\'])
            .any(|part| matches!(part, "." | ".."))
    {
        return Err(rejected());
    }
    crate::screenshot_archive::validate_file_name(
        path.file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(rejected)?,
    )?;
    ensure_no_reparse_points_in_path(vault.root()).map_err(|e| e.to_string())?;
    let normalized_root = normalize_host_path(vault.root()).map_err(|e| e.to_string())?;
    let is_vault_root = |candidate: &Path| {
        [vault.root(), normalized_root.as_path()]
            .iter()
            .any(|root| root.as_os_str().eq_ignore_ascii_case(candidate.as_os_str()))
    };
    let parent = path.parent().ok_or_else(rejected)?;
    let container = parent.parent().ok_or_else(rejected)?;
    let is_named = |path: &Path, name: &str| {
        path.file_name()
            .is_some_and(|part| part.eq_ignore_ascii_case(name))
    };
    let kind = if is_named(parent, "Covers") && is_vault_root(container) {
        VaultAssetKind::Cover
    } else if is_named(container, "Screenshots") && container.parent().is_some_and(is_vault_root) {
        validate_game_id(
            parent
                .file_name()
                .and_then(|id| id.to_str())
                .ok_or_else(rejected)?,
        )
        .map_err(|e| e.to_string())?;
        VaultAssetKind::Screenshot
    } else {
        return Err(rejected());
    };
    ensure_no_reparse_points_in_path(path).map_err(|e| e.to_string())?;
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || is_reparse_point_meta(&meta) {
        return Err(rejected());
    }
    Ok(kind)
}

pub(crate) fn image_mime(extension: &str) -> &'static str {
    match extension {
        "png" => "image/png",
        "jpg" => "image/jpeg",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "gif" => "image/gif",
        _ => "image/x-icon",
    }
}

const MAX_IMAGE_DIMENSION: u32 = 32768;

fn valid_dimensions(width: u32, height: u32) -> bool {
    (1..=MAX_IMAGE_DIMENSION).contains(&width) && (1..=MAX_IMAGE_DIMENSION).contains(&height)
}

/// 只沿段边界查找帧头和扫描头，跳过 APP、EXIF 等内容，不能在元数据内搜索伪 SOF。
fn valid_jpeg(file: &mut (impl Read + Seek), len: u64) -> io::Result<bool> {
    if len < 28 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-2))?;
    let mut pair = [0; 2];
    file.read_exact(&mut pair)?;
    if pair != [0xff, 0xd9] {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(2))?;
    let mut reader = BufReader::new(file);
    let mut remaining = len - 4;
    let mut components = 0;
    while remaining >= 4 {
        reader.read_exact(&mut pair)?;
        remaining -= 2;
        if pair[0] != 0xff {
            return Ok(false);
        }
        while pair[1] == 0xff && remaining > 2 {
            reader.read_exact(&mut pair[1..])?;
            remaining -= 1;
        }
        let marker = pair[1];
        if !matches!(marker, 0xc0..=0xcf | 0xda..=0xfe) {
            return Ok(false);
        }
        reader.read_exact(&mut pair)?;
        let size = u64::from(u16::from_be_bytes(pair));
        if size < 2 || size > remaining {
            return Ok(false);
        }
        remaining -= size;
        let mut skip = size - 2;
        if matches!(marker, 0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf) {
            if size < 11 || components != 0 {
                return Ok(false);
            }
            let mut frame = [0; 6];
            reader.read_exact(&mut frame)?;
            let [precision, h1, h2, w1, w2, count] = frame;
            components = count;
            if !(2..=16).contains(&precision)
                || size != 8 + 3 * u64::from(count)
                || !valid_dimensions(
                    u16::from_be_bytes([w1, w2]).into(),
                    u16::from_be_bytes([h1, h2]).into(),
                )
            {
                return Ok(false);
            }
            skip -= 6;
        } else if marker == 0xda {
            if size < 8 || components == 0 || remaining == 0 {
                return Ok(false);
            }
            let mut count = [0];
            reader.read_exact(&mut count)?;
            return Ok(
                (1..=components.min(4)).contains(&count[0]) && size == 6 + 2 * u64::from(count[0])
            );
        }
        reader.seek_relative(skip as i64)?;
    }
    Ok(false)
}

fn webp_dimensions(header: &[u8], len: u64) -> Option<(u32, u32)> {
    let riff = u32::from_le_bytes(header.get(4..8)?.try_into().ok()?);
    let size = u32::from_le_bytes(header.get(16..20)?.try_into().ok()?);
    if u64::from(riff) + 8 != len || 20 + u64::from(size) + u64::from(size % 2) > len {
        return None;
    }
    let data = &header[20..];
    match &header[12..16] {
        b"VP8 " if size >= 10 && data[0] & 1 == 0 && data[3..6] == [0x9d, 1, 0x2a] => {
            let dim = |i: usize| u32::from(u16::from_le_bytes([data[i], data[i + 1]]) & 0x3fff);
            Some((dim(6), dim(8)))
        }
        b"VP8L" if size >= 5 && data[0] == 0x2f && data[4] & 0xe0 == 0 => {
            let packed = u32::from_le_bytes(data[1..5].try_into().ok()?);
            Some(((packed & 0x3fff) + 1, ((packed >> 14) & 0x3fff) + 1))
        }
        b"VP8X" if size == 10 => {
            let dim = |i: usize| u32::from_le_bytes([data[i], data[i + 1], data[i + 2], 0]) + 1;
            Some((dim(4), dim(7)))
        }
        _ => None,
    }
}

/// 封面和截图共用基础结构检查，列相册时无需读入或解码整张图片。
pub(crate) fn image_extension(
    file: &mut (impl Read + Seek),
    len: u64,
) -> io::Result<Option<&'static str>> {
    let mut buf = [0; 54];
    let h = &mut buf[..len.min(54) as usize];
    file.read_exact(h)?;
    if h.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Ok(
            crate::pe_icon::png_dimensions_with_limit(h, MAX_IMAGE_DIMENSION).map(|_| "png"),
        );
    }
    if h.starts_with(&[0xff, 0xd8, 0xff]) {
        return Ok(valid_jpeg(file, len)?.then_some("jpg"));
    }
    let le16 = |i: usize| u32::from(u16::from_le_bytes([h[i], h[i + 1]]));
    let le32 = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]);
    let extension = match h {
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => webp_dimensions(h, len)
            .filter(|&(w, h)| valid_dimensions(w, h))
            .map(|_| "webp"),
        [b'B', b'M', ..] if len >= 26 => {
            let dib = le32(14);
            let offset = u64::from(le32(10));
            let dimensions_ok = match dib {
                12 => le16(22) == 1 && valid_dimensions(le16(18), le16(20)),
                40 | 52 | 56 | 108 | 124 if len >= 54 => {
                    le16(26) == 1 && valid_dimensions(le32(18), (le32(22) as i32).unsigned_abs())
                }
                _ => false,
            };
            (dimensions_ok
                && offset >= 14 + u64::from(dib)
                && offset < u64::from(le32(2))
                && u64::from(le32(2)) <= len)
                .then_some("bmp")
        }
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] if len >= 14 => {
            let palette = if h[10] & 0x80 != 0 {
                6u64 << (h[10] & 7)
            } else {
                0
            };
            (len > 13 + palette && valid_dimensions(le16(6), le16(8))).then_some("gif")
        }
        [0, 0, 1, 0, ..] if len >= 22 && le16(4) > 0 && 6 + u64::from(le16(4)) * 16 <= len => {
            Some("ico")
        }
        _ => None,
    };
    Ok(extension)
}

fn read_image(path: &Path) -> Result<(Vec<u8>, &'static str), String> {
    ensure_no_reparse_points_in_path(path).map_err(|e| format!("封面路径不安全：{e}"))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|e| format!("打开封面文件 {path:?} 失败：{e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取封面属性失败：{e}"))?;
    if !meta.is_file() || is_reparse_point_meta(&meta) {
        return Err("封面必须是普通图片文件".to_string());
    }
    if meta.len() > MAX_IMAGE_BYTES {
        return Err("封面图片大小不得超过 16 MiB".to_string());
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    File::take(file, MAX_IMAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("读取封面图片失败：{e}"))?;
    if bytes.len() as u64 > MAX_IMAGE_BYTES {
        return Err("封面图片大小不得超过 16 MiB".to_string());
    }
    let extension = image_extension(&mut Cursor::new(&bytes), bytes.len() as u64)
        .map_err(|e| format!("解析封面图片失败：{e}"))?
        .ok_or("封面文件头无效，仅支持 PNG、JPEG、WebP、BMP、GIF 和 ICO 图片")?;
    Ok((bytes, extension))
}
