//! 宿主机零执行 `.exe` 静态 PE `.rsrc` 高清图标提取、主色调分析与老版 RPG Maker RTP 精简包检测（`pe_icon.rs`）。
//!
//! 安全红线保证：
//! - **100% 宿主机零执行 & 零 `unsafe`**：直接按字节偏移与节表 RVA 静态解析 PE32 / PE32+ `.rsrc` 资源树
//!   （`RT_GROUP_ICON = 14` 与 `RT_ICON = 3`），严禁运行目标 `.exe` 或调用普通 `LoadLibraryW`；
//! - 支持原生内嵌 PNG 图标帧（`\x89PNG\r\n\x1a\n`）直提与像素解码，以及传统 Windows BMP/DIB 图标帧
//!   （32-bit BGRA / 24-bit BGR / 16-bit / 8-bit / 4-bit / 1-bit + 1-bit AND 透明掩码）解码并使用 `flate2` 重编码为标准 PNG；
//! - 基于色相桶与饱和度/明度审美限幅提取适合深色磨砂盒面渐变的 `#RRGGBB` 主色调；
//! - 增强 `Game.ini` / `RPG_RT.ini` 原始字节多编码（UTF-8 / Shift-JIS / GBK / UTF-16LE）容错解析，精准区分精简裸包与自带完整素材包。

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use galvault_core::{RtpKind, ensure_no_reparse_points_in_path, is_reparse_point_meta};

/// 标准 PNG 文件 8 字节魔数签名。
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Win32 标准资源类型常量：`RT_ICON = 3`。
pub const RT_ICON: u32 = 3;

/// Win32 标准资源类型常量：`RT_GROUP_ICON = 14`。
pub const RT_GROUP_ICON: u32 = 14;

/// 单帧图标资源最大读取字节上限（16 MiB，防止畸形 PE 声明超大资源耗尽内存）。
const MAX_SINGLE_ICON_BYTES: u32 = 16 * 1024 * 1024;
const MAX_PE_ICON_BUDGET: usize = 32 * 1024 * 1024;
const ZLIB_WORKSPACE_BUDGET: usize = 1024 * 1024;

/// 图标允许的最大边长像素上限（1024 px）。
const MAX_ICON_DIMENSION: u32 = 1024;

/// 从 `.exe` 静态提取得到的视觉元数据结果。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtractedExeVisuals {
    /// 标准合法 PNG 图像的 Base64 字符串（不含 `data:image/png;base64,` 前缀，与 `GameProfile.icon_png_base64` 对齐）。
    pub icon_png_base64: Option<String>,
    /// 适合深色磨砂盒面渐变的十六进制主色调（格式 `#RRGGBB`）。
    pub theme_color_hex: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct PeSection {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

struct CandidateIconFrame {
    resource_index: usize,
    byte_len: usize,
    is_png: bool,
    width: u32,
    height: u32,
    bit_count: u16,
}

impl CandidateIconFrame {
    fn quality_key(&self) -> (u64, u16, u8, usize) {
        let clamped_w = u64::from(self.width.min(512));
        let clamped_h = u64::from(self.height.min(512));
        let area = clamped_w * clamped_h;
        let png_bonus = u8::from(self.is_png);
        (area, self.bit_count, png_bonus, self.byte_len)
    }
}

struct PeIcons {
    resources: Vec<(u32, Vec<u8>)>,
    frames: Vec<CandidateIconFrame>,
}

#[derive(Default)]
struct IconBudget {
    used: usize,
    exceeded: bool,
}

impl IconBudget {
    fn charge(&mut self, bytes: usize) -> Option<()> {
        if self.exceeded || bytes > MAX_PE_ICON_BUDGET - self.used {
            self.exceeded = true;
            return None;
        }
        self.used += bytes;
        Some(())
    }

    fn check(&self) -> Result<(), String> {
        if self.exceeded {
            Err("PE 图标解析超出累计读取与分配上限 32 MiB".to_string())
        } else {
            Ok(())
        }
    }
}

struct PeReader<'a, R> {
    input: &'a mut R,
    budget: &'a mut IconBudget,
}

/// 零执行从宿主机 `.exe` 文件静态提取最高分辨率高清图标（PNG Base64）与 `#RRGGBB` 主色调。
///
/// 若文件非合法 PE、无资源节或无图标资源，优雅返回全 `None` 的默认结构，绝不报错中断入库流程；
/// 无法打开文件或累计解析超出内存预算时返回 `Err`。
pub fn extract_exe_visuals(exe_path: &Path) -> Result<ExtractedExeVisuals, String> {
    let mut file = File::open(exe_path)
        .map_err(|e| format!("无法以只读方式打开目标程序 {:?}：{e}", exe_path))?;

    extract_visuals_from_pe_reader(&mut file)
}

/// 从任意支持 `Read + Seek` 的 PE 字节流中提取最佳图标与主色调（纯静态解析，零代码执行）。
pub fn extract_visuals_from_pe_reader<R: Read + Seek>(
    reader: &mut R,
) -> Result<ExtractedExeVisuals, String> {
    let mut budget = IconBudget::default();
    let icons = collect_pe_icon_candidates(&mut PeReader {
        input: reader,
        budget: &mut budget,
    });
    budget.check()?;
    let Some(PeIcons {
        resources,
        mut frames,
    }) = icons
    else {
        return Ok(ExtractedExeVisuals::default());
    };

    // 按分辨率面积、色深、原生 PNG 优先级从高到低排序，依次尝试解码直至成功
    frames.sort_unstable_by_key(|frame| std::cmp::Reverse(frame.quality_key()));

    for frame in frames {
        let bytes = &resources[frame.resource_index].1;
        let pixels = if frame.is_png {
            decode_png_with_budget(bytes, &mut budget)
        } else {
            decode_dib_with_budget(bytes, &mut budget)
        };
        budget.check()?;
        let Some((w, h, rgba)) = pixels else { continue };
        let compressed_limit = png_compressed_capacity(rgba.len(), h);
        budget.charge(2 * compressed_limit + 64 + ZLIB_WORKSPACE_BUDGET);
        budget.check()?;
        let png = encode_rgba_png_deflate(w, h, &rgba)?;
        budget.charge(png.len().div_ceil(3) * 4);
        budget.check()?;
        return Ok(ExtractedExeVisuals {
            icon_png_base64: Some(BASE64_STANDARD.encode(png)),
            theme_color_hex: compute_dominant_theme_hex(&rgba),
        });
    }

    Ok(ExtractedExeVisuals::default())
}

fn png_compressed_capacity(rgba_len: usize, height: u32) -> usize {
    let filtered_len = rgba_len + height as usize;
    // 给不可压缩扫描线的 DEFLATE 块和 zlib 头尾预留空间。
    filtered_len + filtered_len.div_ceil(100) + 64
}

/// 使用 `flate2` Zlib Deflate 将直通 8-bit RGBA 像素矩阵编码为标准合法 PNG 二进制流。
pub fn encode_rgba_png_deflate(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION {
        return Err(format!("非法的图标尺寸：{width}x{height}"));
    }
    let expected_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "图标像素缓冲区大小溢出".to_string())?;
    if rgba.len() != expected_len {
        return Err(format!(
            "RGBA 像素长度不匹配：期望 {expected_len} 字节，实际 {} 字节",
            rgba.len()
        ));
    }

    let row_bytes = (width as usize) * 4;
    let mut encoder = ZlibEncoder::new(
        Vec::with_capacity(png_compressed_capacity(rgba.len(), height)),
        Compression::default(),
    );
    for y in 0..height as usize {
        encoder
            .write_all(&[0u8]) // Filter = 0 (None)
            .map_err(|e| format!("写入 PNG 扫描线滤波头失败：{e}"))?;
        let start = y * row_bytes;
        encoder
            .write_all(&rgba[start..start + row_bytes])
            .map_err(|e| format!("压缩 PNG 扫描线数据失败：{e}"))?;
    }
    let compressed_idat = encoder
        .finish()
        .map_err(|e| format!("完成 PNG Zlib 压缩流失败：{e}"))?;

    let mut png = Vec::with_capacity(compressed_idat.len() + 64);
    png.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // Bit depth = 8
    ihdr[9] = 6; // Color type = 6 (RGBA)
    ihdr[10] = 0; // Compression = Deflate
    ihdr[11] = 0; // Filter = Adaptive
    ihdr[12] = 0; // Interlace = None
    append_png_chunk(&mut png, b"IHDR", &ihdr);
    append_png_chunk(&mut png, b"IDAT", &compressed_idat);
    append_png_chunk(&mut png, b"IEND", &[]);

    Ok(png)
}

fn append_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

// =============================================================================
// 静态 PE32 / PE32+ `.rsrc` 资源表解析器（纯安全字节读取）
// =============================================================================

fn collect_pe_icon_candidates<R: Read + Seek>(reader: &mut PeReader<'_, R>) -> Option<PeIcons> {
    // 1. DOS Header (64 bytes)
    let dos = read_at_exact(reader, 0, 64)?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let pe_offset = u64::from(u32::from_le_bytes(dos[0x3C..0x40].try_into().ok()?));

    // 2. NT Signature (4) + COFF FileHeader (20)
    let nt_head = read_at_exact(reader, pe_offset, 24)?;
    if &nt_head[0..4] != b"PE\0\0" {
        return None;
    }
    let num_sections = u16::from_le_bytes(nt_head[6..8].try_into().ok()?) as usize;
    if num_sections == 0 || num_sections > 96 {
        return None;
    }
    let opt_header_size = u16::from_le_bytes(nt_head[20..22].try_into().ok()?) as usize;
    if !(96..=4096).contains(&opt_header_size) {
        return None;
    }

    // 3. Optional Header（识别 PE32 0x010B 与 PE32+ 0x020B，定位 DataDirectory[2] Resource Table）
    let opt_offset = pe_offset.checked_add(24)?;
    let opt = read_at_exact(reader, opt_offset, opt_header_size)?;
    let magic = u16::from_le_bytes(opt[0..2].try_into().ok()?);

    let (num_rva_off, dd_base_off) = match magic {
        0x010B => (92usize, 96usize),   // PE32 (32-bit)
        0x020B => (108usize, 112usize), // PE32+ (64-bit)
        _ => return None,
    };

    if opt.len() < dd_base_off + 24 {
        return None;
    }
    let num_rva_and_sizes =
        u32::from_le_bytes(opt[num_rva_off..num_rva_off + 4].try_into().ok()?) as usize;
    if num_rva_and_sizes <= 2 {
        return None;
    }

    let rsrc_dd_off = dd_base_off + 2 * 8;
    let rsrc_rva = u32::from_le_bytes(opt[rsrc_dd_off..rsrc_dd_off + 4].try_into().ok()?);
    let rsrc_size = u32::from_le_bytes(opt[rsrc_dd_off + 4..rsrc_dd_off + 8].try_into().ok()?);
    if rsrc_rva == 0 || rsrc_size == 0 {
        return None;
    }

    // 4. Section Table
    let sec_table_off = opt_offset.checked_add(opt_header_size as u64)?;
    let sec_bytes = read_at_exact(reader, sec_table_off, num_sections * 40)?;
    reader
        .budget
        .charge(num_sections * std::mem::size_of::<PeSection>())?;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let base = i * 40;
        let virtual_size = u32::from_le_bytes(sec_bytes[base + 8..base + 12].try_into().ok()?);
        let virtual_address = u32::from_le_bytes(sec_bytes[base + 12..base + 16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(sec_bytes[base + 16..base + 20].try_into().ok()?);
        let raw_offset = u32::from_le_bytes(sec_bytes[base + 20..base + 24].try_into().ok()?);
        sections.push(PeSection {
            virtual_address,
            virtual_size,
            raw_offset,
            raw_size,
        });
    }

    // 5. 解析第 1 层资源类型目录（寻找 RT_GROUP_ICON = 14 与 RT_ICON = 3）
    let root_entries = read_resource_dir_entries(reader, &sections, rsrc_rva, 0)?;

    let mut group_dir_offset: Option<u32> = None;
    let mut icon_dir_offset: Option<u32> = None;

    for (name_or_id, offset_or_dir) in root_entries {
        let is_named = (name_or_id & 0x8000_0000) != 0;
        let is_subdir = (offset_or_dir & 0x8000_0000) != 0;
        if is_named || !is_subdir {
            continue;
        }
        let type_id = name_or_id & 0xFFFF;
        let sub_off = offset_or_dir & 0x7FFF_FFFF;
        if type_id == RT_GROUP_ICON && group_dir_offset.is_none() {
            group_dir_offset = Some(sub_off);
        } else if type_id == RT_ICON && icon_dir_offset.is_none() {
            icon_dir_offset = Some(sub_off);
        }
    }

    let icon_type_off = icon_dir_offset?;

    // 收集所有 RT_ICON (第 2 层整数 ID -> 第 3 层首个语言叶子的数据字节)
    let icon_id_entries = read_resource_dir_entries(reader, &sections, rsrc_rva, icon_type_off)?;
    let icon_count = icon_id_entries.len().min(256);
    reader
        .budget
        .charge(icon_count * std::mem::size_of::<(u32, Vec<u8>)>())?;
    let mut icon_map = Vec::with_capacity(icon_count);

    for (name_or_id, offset_or_dir) in icon_id_entries.into_iter().take(icon_count) {
        let icon_id = name_or_id & 0x7FFF_FFFF;
        if let Some(leaf_bytes) =
            resolve_first_resource_leaf(reader, &sections, rsrc_rva, offset_or_dir)
        {
            icon_map.push((icon_id, leaf_bytes));
        }
        if reader.budget.exceeded {
            return None;
        }
    }

    if icon_map.is_empty() {
        return None;
    }

    // 优先解析第一个有效的 RT_GROUP_ICON (14) 图标组目录，与 Windows Explorer 图标选取行为一致
    let mut chosen_frames = Vec::new();
    if let Some(grp_off) = group_dir_offset
        && let Some(group_entries) = read_resource_dir_entries(reader, &sections, rsrc_rva, grp_off)
    {
        for (_grp_name_or_id, grp_sub_or_leaf) in group_entries.into_iter().take(32) {
            let group = resolve_first_resource_leaf(reader, &sections, rsrc_rva, grp_sub_or_leaf);
            if reader.budget.exceeded {
                return None;
            }
            let Some(grp_bytes) = group else {
                continue;
            };
            let parsed_group = parse_grp_icon_dir(&grp_bytes, &icon_map, reader.budget)?;
            if !parsed_group.is_empty() {
                chosen_frames = parsed_group;
                break;
            }
        }
    }

    // 若无 RT_GROUP_ICON 或组表为空，回退扫描全部已收集的 RT_ICON 原始帧
    if chosen_frames.is_empty() {
        reader
            .budget
            .charge(icon_map.len() * std::mem::size_of::<CandidateIconFrame>())?;
        chosen_frames.reserve_exact(icon_map.len());
        for (index, (_id, raw_bytes)) in icon_map.iter().enumerate() {
            if let Some(cand) = inspect_raw_icon_frame(index, raw_bytes, None, None, None) {
                chosen_frames.push(cand);
            }
        }
    }

    Some(PeIcons {
        resources: icon_map,
        frames: chosen_frames,
    })
}

/// 解析 `GRPICONDIR`（6 字节头 + N * 14 字节 `GRPICONDIRENTRY`）并关联对应的 `RT_ICON` 数据帧。
fn parse_grp_icon_dir(
    grp_bytes: &[u8],
    icon_map: &[(u32, Vec<u8>)],
    budget: &mut IconBudget,
) -> Option<Vec<CandidateIconFrame>> {
    if grp_bytes.len() < 6 {
        return Some(Vec::new());
    }
    let id_type = u16::from_le_bytes([grp_bytes[2], grp_bytes[3]]);
    let count = u16::from_le_bytes([grp_bytes[4], grp_bytes[5]]) as usize;
    if id_type != 1 || count == 0 || count > 128 {
        return Some(Vec::new());
    }

    budget.charge(count * std::mem::size_of::<CandidateIconFrame>())?;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 6 + idx * 14;
        if base + 14 > grp_bytes.len() {
            break;
        }
        let b_width = grp_bytes[base];
        let b_height = grp_bytes[base + 1];
        let bit_count = u16::from_le_bytes([grp_bytes[base + 6], grp_bytes[base + 7]]);
        let n_id = u32::from(u16::from_le_bytes([
            grp_bytes[base + 12],
            grp_bytes[base + 13],
        ]));

        let hint_w = if b_width == 0 {
            256
        } else {
            u32::from(b_width)
        };
        let hint_h = if b_height == 0 {
            256
        } else {
            u32::from(b_height)
        };

        if let Some((index, (_, raw))) =
            icon_map.iter().enumerate().find(|(_, (id, _))| *id == n_id)
            && let Some(cand) =
                inspect_raw_icon_frame(index, raw, Some(hint_w), Some(hint_h), Some(bit_count))
        {
            out.push(cand);
        }
    }
    Some(out)
}

fn inspect_raw_icon_frame(
    resource_index: usize,
    raw_bytes: &[u8],
    hint_w: Option<u32>,
    hint_h: Option<u32>,
    hint_bpp: Option<u16>,
) -> Option<CandidateIconFrame> {
    if raw_bytes.len() >= PNG_SIGNATURE.len() && raw_bytes[0..8] == PNG_SIGNATURE {
        let (w, h) = parse_png_ihdr_dimensions(raw_bytes)?;
        return Some(CandidateIconFrame {
            resource_index,
            byte_len: raw_bytes.len(),
            is_png: true,
            width: w,
            height: h,
            bit_count: hint_bpp.unwrap_or(32).max(32),
        });
    }

    if raw_bytes.len() >= 40 {
        let bi_size = u32::from_le_bytes(raw_bytes[0..4].try_into().ok()?) as usize;
        if (40..=256).contains(&bi_size) && raw_bytes.len() >= bi_size {
            let w_i32 = i32::from_le_bytes(raw_bytes[4..8].try_into().ok()?);
            let h_i32 = i32::from_le_bytes(raw_bytes[8..12].try_into().ok()?);
            let bpp = u16::from_le_bytes(raw_bytes[14..16].try_into().ok()?);
            if w_i32 > 0 && h_i32 != 0 {
                let w = w_i32 as u32;
                let abs_h = h_i32.unsigned_abs();
                let h = if abs_h == w * 2 || abs_h >= 2 {
                    abs_h / 2
                } else {
                    abs_h
                };
                if w <= MAX_ICON_DIMENSION && h <= MAX_ICON_DIMENSION {
                    return Some(CandidateIconFrame {
                        resource_index,
                        byte_len: raw_bytes.len(),
                        is_png: false,
                        width: hint_w.unwrap_or(w).max(w),
                        height: hint_h.unwrap_or(h).max(h),
                        bit_count: if bpp > 0 { bpp } else { hint_bpp.unwrap_or(32) },
                    });
                }
            }
        }
    }

    None
}

fn read_resource_dir_entries<R: Read + Seek>(
    reader: &mut PeReader<'_, R>,
    sections: &[PeSection],
    rsrc_rva: u32,
    dir_rel_offset: u32,
) -> Option<Vec<(u32, u32)>> {
    let dir_rva = rsrc_rva.checked_add(dir_rel_offset)?;
    let header = read_rva_bytes(reader, sections, dir_rva, 16)?;
    let named_count = u16::from_le_bytes([header[12], header[13]]) as usize;
    let id_count = u16::from_le_bytes([header[14], header[15]]) as usize;
    let total = named_count.checked_add(id_count)?;
    if total > 1024 {
        return None;
    }
    if total == 0 {
        return Some(Vec::new());
    }

    let entries_rva = dir_rva.checked_add(16)?;
    let entries_raw = read_rva_bytes(reader, sections, entries_rva, (total * 8) as u32)?;
    reader
        .budget
        .charge(total * std::mem::size_of::<(u32, u32)>())?;
    let mut out = Vec::with_capacity(total);
    for i in 0..total {
        let base = i * 8;
        let name_or_id = u32::from_le_bytes(entries_raw[base..base + 4].try_into().ok()?);
        let offset_or_dir = u32::from_le_bytes(entries_raw[base + 4..base + 8].try_into().ok()?);
        out.push((name_or_id, offset_or_dir));
    }
    Some(out)
}

fn resolve_first_resource_leaf<R: Read + Seek>(
    reader: &mut PeReader<'_, R>,
    sections: &[PeSection],
    rsrc_rva: u32,
    entry_offset_field: u32,
) -> Option<Vec<u8>> {
    let data_entry_rel = if (entry_offset_field & 0x8000_0000) != 0 {
        // 第 3 层（语言目录）：取首个语言条目
        let lang_dir_off = entry_offset_field & 0x7FFF_FFFF;
        let lang_entries = read_resource_dir_entries(reader, sections, rsrc_rva, lang_dir_off)?;
        let &(_lang_id, leaf_field) = lang_entries.first()?;
        if (leaf_field & 0x8000_0000) != 0 {
            return None;
        }
        leaf_field
    } else {
        entry_offset_field
    };

    let data_entry_rva = rsrc_rva.checked_add(data_entry_rel)?;
    let data_entry = read_rva_bytes(reader, sections, data_entry_rva, 16)?;
    let payload_rva = u32::from_le_bytes(data_entry[0..4].try_into().ok()?);
    let payload_size = u32::from_le_bytes(data_entry[4..8].try_into().ok()?);
    if payload_size == 0 || payload_size > MAX_SINGLE_ICON_BYTES {
        return None;
    }

    read_rva_bytes(reader, sections, payload_rva, payload_size)
}

fn read_rva_bytes<R: Read + Seek>(
    reader: &mut PeReader<'_, R>,
    sections: &[PeSection],
    rva: u32,
    size: u32,
) -> Option<Vec<u8>> {
    if size == 0 || size > MAX_SINGLE_ICON_BYTES {
        return None;
    }
    for sec in sections {
        let span = sec.virtual_size.max(sec.raw_size);
        let sec_end = sec.virtual_address.saturating_add(span);
        if rva >= sec.virtual_address && rva < sec_end {
            let delta = rva - sec.virtual_address;
            if delta >= sec.raw_size {
                return None;
            }
            let avail_in_sec = sec.raw_size - delta;
            if size > avail_in_sec {
                return None;
            }
            let file_off = u64::from(sec.raw_offset).checked_add(u64::from(delta))?;
            return read_at_exact(reader, file_off, size as usize);
        }
    }
    None
}

fn read_at_exact<R: Read + Seek>(
    reader: &mut PeReader<'_, R>,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    reader.budget.charge(len)?;
    reader.input.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    reader.input.read_exact(&mut buf).ok()?;
    Some(buf)
}

// =============================================================================
// BMP / DIB 图标帧与内嵌 PNG 帧像素解码器
// =============================================================================

/// 解码 Windows `.ico` / `RT_ICON` 内部的 DIB 位图帧（支持 32/24/16/8/4/1-bit + 1-bit AND 透明掩码），返回 `(width, height, rgba)`。
pub fn decode_dib_icon_to_rgba(dib: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    decode_dib_with_budget(dib, &mut IconBudget::default())
}

fn decode_dib_with_budget(dib: &[u8], budget: &mut IconBudget) -> Option<(u32, u32, Vec<u8>)> {
    if dib.len() < 40 {
        return None;
    }
    let bi_size = u32::from_le_bytes(dib[0..4].try_into().ok()?) as usize;
    if !(40..=256).contains(&bi_size) || dib.len() < bi_size {
        return None;
    }

    let width_i32 = i32::from_le_bytes(dib[4..8].try_into().ok()?);
    let raw_height_i32 = i32::from_le_bytes(dib[8..12].try_into().ok()?);
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    let clr_used = u32::from_le_bytes(dib[32..36].try_into().ok()?) as usize;

    if width_i32 <= 0 || raw_height_i32 == 0 {
        return None;
    }
    // 仅允许 BI_RGB (0) 或 BI_BITFIELDS (3)
    if compression != 0 && compression != 3 {
        return None;
    }

    let width = width_i32 as u32;
    let top_down = raw_height_i32 < 0;
    let abs_h = raw_height_i32.unsigned_abs();
    let height = if abs_h >= 2 { abs_h / 2 } else { abs_h };

    if width == 0 || height == 0 || width > MAX_ICON_DIMENSION || height > MAX_ICON_DIMENSION {
        return None;
    }

    let w_usize = width as usize;
    let h_usize = height as usize;

    let palette_entries = match bit_count {
        1 | 4 | 8 => {
            let max_entries = 1usize << bit_count;
            if clr_used > 0 && clr_used <= max_entries {
                clr_used
            } else {
                max_entries
            }
        }
        16 | 24 | 32 => 0,
        _ => return None,
    };

    let bitfields_extra = if compression == 3 && bi_size == 40 {
        12usize
    } else {
        0usize
    };

    let palette_offset = bi_size + bitfields_extra;
    let palette_bytes_len = palette_entries * 4;
    let xor_offset = palette_offset.checked_add(palette_bytes_len)?;
    if dib.len() < xor_offset {
        return None;
    }
    let palette = &dib[palette_offset..xor_offset];

    let xor_stride = (w_usize.checked_mul(bit_count as usize)?).div_ceil(32) * 4;
    let xor_total = xor_stride.checked_mul(h_usize)?;
    let and_offset = xor_offset.checked_add(xor_total)?;
    if dib.len() < and_offset {
        return None;
    }
    let xor_data = &dib[xor_offset..and_offset];

    let and_stride = w_usize.div_ceil(32) * 4;
    let and_total = and_stride.checked_mul(h_usize)?;
    let and_data = if dib.len() >= and_offset + and_total {
        Some(&dib[and_offset..and_offset + and_total])
    } else {
        None
    };

    // 检查 32-bit BGRA 是否包含真实非零 Alpha 通道（兼容早期全 0 Alpha + AND 掩码伪 32 位图标）
    let has_nonzero_alpha_32 = if bit_count == 32 {
        (0..h_usize).any(|row| {
            let row_slice = &xor_data[row * xor_stride..row * xor_stride + w_usize * 4];
            row_slice.as_chunks::<4>().0.iter().any(|bgra| bgra[3] != 0)
        })
    } else {
        false
    };

    let rgba_len = w_usize * h_usize * 4;
    budget.charge(rgba_len)?;
    let mut rgba = vec![0u8; rgba_len];

    for out_y in 0..h_usize {
        let src_row = if top_down { out_y } else { h_usize - 1 - out_y };
        let xor_row = &xor_data[src_row * xor_stride..(src_row + 1) * xor_stride];
        let and_row = and_data.map(|ad| &ad[src_row * and_stride..(src_row + 1) * and_stride]);

        for x in 0..w_usize {
            let is_masked_transparent = and_row
                .map(|ar| ((ar[x / 8] >> (7 - (x % 8))) & 1) != 0)
                .unwrap_or(false);

            let (r, g, b, a) = match bit_count {
                32 => {
                    let p = x * 4;
                    let b = xor_row[p];
                    let g = xor_row[p + 1];
                    let r = xor_row[p + 2];
                    let raw_a = xor_row[p + 3];
                    let a = if has_nonzero_alpha_32 {
                        raw_a
                    } else if is_masked_transparent {
                        0
                    } else {
                        255
                    };
                    (r, g, b, a)
                }
                24 => {
                    let p = x * 3;
                    let b = xor_row[p];
                    let g = xor_row[p + 1];
                    let r = xor_row[p + 2];
                    let a = if is_masked_transparent { 0 } else { 255 };
                    (r, g, b, a)
                }
                16 => {
                    let p = x * 2;
                    let v = u16::from_le_bytes([xor_row[p], xor_row[p + 1]]);
                    // 默认 5-5-5 RGB
                    let r5 = ((v >> 10) & 0x1F) as u8;
                    let g5 = ((v >> 5) & 0x1F) as u8;
                    let b5 = (v & 0x1F) as u8;
                    let r = (r5 << 3) | (r5 >> 2);
                    let g = (g5 << 3) | (g5 >> 2);
                    let b = (b5 << 3) | (b5 >> 2);
                    let a = if is_masked_transparent { 0 } else { 255 };
                    (r, g, b, a)
                }
                8 => {
                    let idx = xor_row[x] as usize;
                    let (r, g, b) = lookup_palette_bgr(palette, idx);
                    let a = if is_masked_transparent { 0 } else { 255 };
                    (r, g, b, a)
                }
                4 => {
                    let byte = xor_row[x / 2];
                    let idx = if x % 2 == 0 {
                        (byte >> 4) & 0x0F
                    } else {
                        byte & 0x0F
                    } as usize;
                    let (r, g, b) = lookup_palette_bgr(palette, idx);
                    let a = if is_masked_transparent { 0 } else { 255 };
                    (r, g, b, a)
                }
                1 => {
                    let bit = (xor_row[x / 8] >> (7 - (x % 8))) & 1;
                    let (r, g, b) = lookup_palette_bgr(palette, bit as usize);
                    let a = if is_masked_transparent { 0 } else { 255 };
                    (r, g, b, a)
                }
                _ => return None,
            };

            let dst = (out_y * w_usize + x) * 4;
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = a;
        }
    }

    Some((width, height, rgba))
}

fn lookup_palette_bgr(palette: &[u8], index: usize) -> (u8, u8, u8) {
    let off = index.saturating_mul(4);
    if off + 3 <= palette.len() {
        (palette[off + 2], palette[off + 1], palette[off])
    } else {
        (0, 0, 0)
    }
}

/// 快速解析 PNG 字节流的 `IHDR` 宽高。
pub fn parse_png_ihdr_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    png_dimensions_with_limit(png, MAX_ICON_DIMENSION)
}

pub(crate) fn png_dimensions_with_limit(png: &[u8], limit: u32) -> Option<(u32, u32)> {
    if png.len() < 33 || png[0..8] != PNG_SIGNATURE {
        return None;
    }
    let chunk_len = u32::from_be_bytes(png[8..12].try_into().ok()?) as usize;
    if chunk_len != 13 || &png[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(png[20..24].try_into().ok()?);
    if w == 0 || h == 0 || w > limit || h > limit {
        return None;
    }
    Some((w, h))
}

/// 纯 Rust 轻量 PNG 解码器（覆盖 RGBA8/16、RGB8/16、调色板 PLTE+tRNS、灰阶及全部 5 种 PNG 行滤波器），返回 `(width, height, rgba)`。
pub fn decode_png_to_rgba(png: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    decode_png_with_budget(png, &mut IconBudget::default())
}

fn decode_png_with_budget(png: &[u8], budget: &mut IconBudget) -> Option<(u32, u32, Vec<u8>)> {
    if png.len() < 33 || png[0..8] != PNG_SIGNATURE {
        return None;
    }

    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut saw_iend = false;

    budget.charge(png.len() + 256 * 4)?;
    let mut plte: Vec<[u8; 3]> = Vec::with_capacity(256);
    let mut trns: Vec<u8> = Vec::with_capacity(256);
    let mut idat_compressed = Vec::with_capacity(png.len());

    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes(png[pos..pos + 4].try_into().ok()?) as usize;
        let ctype = &png[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        let chunk_end = data_end.checked_add(4)?;
        if chunk_end > png.len() {
            break;
        }
        let chunk_data = &png[data_start..data_end];

        match ctype {
            b"IHDR" => {
                if pos != 8 || chunk_data.len() != 13 {
                    return None;
                }
                width = u32::from_be_bytes(chunk_data[0..4].try_into().ok()?);
                height = u32::from_be_bytes(chunk_data[4..8].try_into().ok()?);
                bit_depth = chunk_data[8];
                color_type = chunk_data[9];
                let compression = chunk_data[10];
                let filter_method = chunk_data[11];
                let interlace = chunk_data[12];
                if compression != 0 || filter_method != 0 || interlace != 0 {
                    return None;
                }
                if width == 0
                    || height == 0
                    || width > MAX_ICON_DIMENSION
                    || height > MAX_ICON_DIMENSION
                {
                    return None;
                }
                saw_ihdr = true;
            }
            b"PLTE" => {
                if !plte.is_empty() || chunk_data.len() > 256 * 3 {
                    return None;
                }
                for &rgb in chunk_data.as_chunks::<3>().0 {
                    plte.push(rgb);
                }
            }
            b"tRNS" => {
                if !trns.is_empty() || chunk_data.len() > 256 {
                    return None;
                }
                trns.extend_from_slice(chunk_data);
            }
            b"IDAT" => {
                idat_compressed.extend_from_slice(chunk_data);
            }
            b"IEND" => {
                saw_iend = chunk_data.is_empty();
                break;
            }
            _ => {}
        }

        pos = chunk_end;
    }

    if !saw_ihdr || !saw_iend || idat_compressed.is_empty() {
        return None;
    }

    let channels: usize = match color_type {
        0 => 1, // Grayscale
        2 => 3, // Truecolor RGB
        3 => 1, // Indexed Palette
        4 => 2, // Grayscale + Alpha
        6 => 4, // Truecolor RGBA
        _ => return None,
    };

    let bits_per_pixel = channels.checked_mul(bit_depth as usize)?;
    let w_usize = width as usize;
    let h_usize = height as usize;
    let stride = (w_usize.checked_mul(bits_per_pixel)?).div_ceil(8);
    let bpp_filter_step = bits_per_pixel.div_ceil(8).max(1);
    let expected_raw_len = (stride + 1).checked_mul(h_usize)?;
    let rgba_len = w_usize * h_usize * 4;
    budget.charge(expected_raw_len + 2 * stride + rgba_len + ZLIB_WORKSPACE_BUDGET)?;

    let mut decoder = ZlibDecoder::new(idat_compressed.as_slice());
    let mut raw_filtered = vec![0u8; expected_raw_len];
    decoder.read_exact(&mut raw_filtered).ok()?;
    if decoder.read(&mut [0]).ok()? != 0 {
        return None;
    }

    let mut prev_row = vec![0u8; stride];
    let mut curr_row = vec![0u8; stride];
    let mut rgba = vec![0u8; rgba_len];

    for y in 0..h_usize {
        let row_start = y * (stride + 1);
        let filter_type = raw_filtered[row_start];
        let src = &raw_filtered[row_start + 1..row_start + 1 + stride];

        unfilter_png_scanline(filter_type, bpp_filter_step, src, &prev_row, &mut curr_row)?;

        for x in 0..w_usize {
            let (r, g, b, a) = match (color_type, bit_depth) {
                (6, 8) => {
                    let i = x * 4;
                    (
                        curr_row[i],
                        curr_row[i + 1],
                        curr_row[i + 2],
                        curr_row[i + 3],
                    )
                }
                (6, 16) => {
                    let i = x * 8;
                    (
                        curr_row[i],
                        curr_row[i + 2],
                        curr_row[i + 4],
                        curr_row[i + 6],
                    )
                }
                (2, 8) => {
                    let i = x * 3;
                    let (r, g, b) = (curr_row[i], curr_row[i + 1], curr_row[i + 2]);
                    let a = if trns.len() >= 6 && r == trns[1] && g == trns[3] && b == trns[5] {
                        0
                    } else {
                        255
                    };
                    (r, g, b, a)
                }
                (2, 16) => {
                    let i = x * 6;
                    (curr_row[i], curr_row[i + 2], curr_row[i + 4], 255)
                }
                (3, 1 | 2 | 4 | 8) => {
                    let idx = unpack_subbyte_sample(&curr_row, x, bit_depth) as usize;
                    let [r, g, b] = plte.get(idx).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(idx).copied().unwrap_or(255);
                    (r, g, b, a)
                }
                (4, 8) => {
                    let i = x * 2;
                    let v = curr_row[i];
                    (v, v, v, curr_row[i + 1])
                }
                (4, 16) => {
                    let i = x * 4;
                    let v = curr_row[i];
                    (v, v, v, curr_row[i + 2])
                }
                (0, 1 | 2 | 4 | 8) => {
                    let sample = unpack_subbyte_sample(&curr_row, x, bit_depth);
                    let max_val = ((1u16 << bit_depth) - 1) as u8;
                    let v = ((u16::from(sample) * 255) / u16::from(max_val)) as u8;
                    let a = if trns.len() >= 2 && sample == trns[1] {
                        0
                    } else {
                        255
                    };
                    (v, v, v, a)
                }
                (0, 16) => {
                    let v = curr_row[x * 2];
                    (v, v, v, 255)
                }
                _ => return None,
            };

            let dst = (y * w_usize + x) * 4;
            rgba[dst] = r;
            rgba[dst + 1] = g;
            rgba[dst + 2] = b;
            rgba[dst + 3] = a;
        }

        std::mem::swap(&mut prev_row, &mut curr_row);
    }

    Some((width, height, rgba))
}

fn unpack_subbyte_sample(row: &[u8], x: usize, bit_depth: u8) -> u8 {
    match bit_depth {
        8 => row[x],
        4 => {
            let b = row[x / 2];
            if x.is_multiple_of(2) {
                (b >> 4) & 0x0F
            } else {
                b & 0x0F
            }
        }
        2 => {
            let b = row[x / 4];
            let shift = 6 - (x % 4) * 2;
            (b >> shift) & 0x03
        }
        1 => {
            let b = row[x / 8];
            let shift = 7 - (x % 8);
            (b >> shift) & 0x01
        }
        _ => 0,
    }
}

fn unfilter_png_scanline(
    filter_type: u8,
    bpp: usize,
    src: &[u8],
    prev: &[u8],
    dst: &mut [u8],
) -> Option<()> {
    match filter_type {
        0 => dst.copy_from_slice(src),
        1 => {
            for i in 0..src.len() {
                let a = if i >= bpp { dst[i - bpp] } else { 0 };
                dst[i] = src[i].wrapping_add(a);
            }
        }
        2 => {
            for i in 0..src.len() {
                dst[i] = src[i].wrapping_add(prev[i]);
            }
        }
        3 => {
            for i in 0..src.len() {
                let a = if i >= bpp { u16::from(dst[i - bpp]) } else { 0 };
                let b = u16::from(prev[i]);
                dst[i] = src[i].wrapping_add(((a + b) / 2) as u8);
            }
        }
        4 => {
            for i in 0..src.len() {
                let a = if i >= bpp { dst[i - bpp] } else { 0 };
                let b = prev[i];
                let c = if i >= bpp { prev[i - bpp] } else { 0 };
                dst[i] = src[i].wrapping_add(paeth_predictor(a, b, c));
            }
        }
        _ => return None,
    }
    Some(())
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a_i = i32::from(a);
    let b_i = i32::from(b);
    let c_i = i32::from(c);
    let p = a_i + b_i - c_i;
    let pa = (p - a_i).abs();
    let pb = (p - b_i).abs();
    let pc = (p - c_i).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

// =============================================================================
// 磨砂盒面主色调提取算法（色相桶聚类 + HSL 明度/饱和度柔和限幅）
// =============================================================================

/// 统计 RGBA 像素矩阵中的色彩分布（过滤透明与极端死黑/纯白像素），输出适合深色磨砂盒面渐变的 `#RRGGBB` 十六进制主色调。
pub fn compute_dominant_theme_hex(rgba: &[u8]) -> Option<String> {
    const HUE_BUCKETS: usize = 24;
    let mut bucket_weight = [0.0_f64; HUE_BUCKETS];
    let mut bucket_rgb = [[0.0_f64; 3]; HUE_BUCKETS];

    let mut neutral_weight = 0.0_f64;
    let mut neutral_rgb = [0.0_f64; 3];
    let mut any_opaque_count = 0usize;

    for &[r, g, b, a] in rgba.as_chunks::<4>().0 {
        if a < 80 {
            continue;
        }
        any_opaque_count += 1;

        let max_c = r.max(g).max(b);
        let min_c = r.min(g).min(b);
        let chroma = max_c - min_c;

        // 过滤极端死黑（< 22）与刺眼高光纯白（min > 236 且接近无色）
        if max_c < 22 || (min_c > 236 && chroma < 18) {
            continue;
        }

        let alpha_w = f64::from(a) / 255.0;
        let sat_v = if max_c > 0 {
            f64::from(chroma) / f64::from(max_c)
        } else {
            0.0
        };

        if sat_v >= 0.14 && chroma >= 14 {
            let hue = rgb_to_hue_degrees(r, g, b);
            let idx = ((hue / 15.0).floor() as usize).min(HUE_BUCKETS - 1);
            // 赋予饱和度适度加权，使图标视觉焦点色彩胜出背景阴影
            let w = alpha_w * (0.35 + 0.65 * sat_v);
            bucket_weight[idx] += w;
            bucket_rgb[idx][0] += f64::from(r) * w;
            bucket_rgb[idx][1] += f64::from(g) * w;
            bucket_rgb[idx][2] += f64::from(b) * w;
        } else {
            neutral_weight += alpha_w;
            neutral_rgb[0] += f64::from(r) * alpha_w;
            neutral_rgb[1] += f64::from(g) * alpha_w;
            neutral_rgb[2] += f64::from(b) * alpha_w;
        }
    }

    if any_opaque_count == 0 {
        return None;
    }

    // 选出权重最高的色相桶（融合左右紧邻色相桶使过渡自然）
    let mut best_idx = 0usize;
    let mut best_w = 0.0_f64;
    for (i, &w) in bucket_weight.iter().enumerate() {
        if w > best_w {
            best_w = w;
            best_idx = i;
        }
    }

    let (avg_r, avg_g, avg_b, is_chromatic) = if best_w > 0.0 {
        let prev_idx = (best_idx + HUE_BUCKETS - 1) % HUE_BUCKETS;
        let next_idx = (best_idx + 1) % HUE_BUCKETS;
        let total_w = bucket_weight[best_idx]
            + bucket_weight[prev_idx] * 0.35
            + bucket_weight[next_idx] * 0.35;
        let sum_r = bucket_rgb[best_idx][0]
            + bucket_rgb[prev_idx][0] * 0.35
            + bucket_rgb[next_idx][0] * 0.35;
        let sum_g = bucket_rgb[best_idx][1]
            + bucket_rgb[prev_idx][1] * 0.35
            + bucket_rgb[next_idx][1] * 0.35;
        let sum_b = bucket_rgb[best_idx][2]
            + bucket_rgb[prev_idx][2] * 0.35
            + bucket_rgb[next_idx][2] * 0.35;
        (sum_r / total_w, sum_g / total_w, sum_b / total_w, true)
    } else if neutral_weight > 0.0 {
        (
            neutral_rgb[0] / neutral_weight,
            neutral_rgb[1] / neutral_weight,
            neutral_rgb[2] / neutral_weight,
            false,
        )
    } else {
        // 图标完全由纯黑或纯白像素组成时，提供沉稳深石板蓝灰兜底色
        return Some("#475569".to_string());
    };

    let (h, s, l) = rgb_to_hsl(avg_r / 255.0, avg_g / 255.0, avg_b / 255.0);
    let (tuned_s, tuned_l) = if is_chromatic {
        (s.clamp(0.32, 0.78), l.clamp(0.36, 0.58))
    } else {
        (s.clamp(0.08, 0.22), l.clamp(0.36, 0.50))
    };

    let (out_r, out_g, out_b) = hsl_to_rgb(h, tuned_s, tuned_l);
    Some(format!("#{out_r:02X}{out_g:02X}{out_b:02X}"))
}

fn rgb_to_hue_degrees(r: u8, g: u8, b: u8) -> f64 {
    let rf = f64::from(r) / 255.0;
    let gf = f64::from(g) / 255.0;
    let bf = f64::from(b) / 255.0;
    let max_c = rf.max(gf).max(bf);
    let min_c = rf.min(gf).min(bf);
    let delta = max_c - min_c;
    if delta <= 1e-6 {
        return 0.0;
    }
    let raw_h = if (max_c - rf).abs() < 1e-6 {
        ((gf - bf) / delta).rem_euclid(6.0)
    } else if (max_c - gf).abs() < 1e-6 {
        ((bf - rf) / delta) + 2.0
    } else {
        ((rf - gf) / delta) + 4.0
    };
    (raw_h * 60.0).rem_euclid(360.0)
}

fn rgb_to_hsl(r: f64, g: f64, b: f64) -> (f64, f64, f64) {
    let max_c = r.max(g).max(b);
    let min_c = r.min(g).min(b);
    let l = (max_c + min_c) * 0.5;
    let delta = max_c - min_c;
    if delta <= 1e-6 {
        return (0.0, 0.0, l);
    }
    let s = delta / (1.0 - (2.0 * l - 1.0).abs()).max(1e-6);
    let h_deg = if (max_c - r).abs() < 1e-6 {
        ((g - b) / delta).rem_euclid(6.0) * 60.0
    } else if (max_c - g).abs() < 1e-6 {
        (((b - r) / delta) + 2.0) * 60.0
    } else {
        (((r - g) / delta) + 4.0) * 60.0
    };
    (
        h_deg.rem_euclid(360.0),
        s.clamp(0.0, 1.0),
        l.clamp(0.0, 1.0),
    )
}

fn hsl_to_rgb(h_deg: f64, s: f64, l: f64) -> (u8, u8, u8) {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let h_prime = (h_deg.rem_euclid(360.0)) / 60.0;
    let x = c * (1.0 - (h_prime.rem_euclid(2.0) - 1.0).abs());
    let (r1, g1, b1) = if h_prime < 1.0 {
        (c, x, 0.0)
    } else if h_prime < 2.0 {
        (x, c, 0.0)
    } else if h_prime < 3.0 {
        (0.0, c, x)
    } else if h_prime < 4.0 {
        (0.0, x, c)
    } else if h_prime < 5.0 {
        (x, 0.0, c)
    } else {
        (c, 0.0, x)
    };
    let m = l - c * 0.5;
    let to_u8 = |v: f64| ((v + m).clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
    (to_u8(r1), to_u8(g1), to_u8(b1))
}

// =============================================================================
// 增强版老版 RPG Maker RTP 精简裸包多编码容错识别器
// =============================================================================

/// 在游戏根目录（受限深度内）扫描 `Game.ini` 与 `RPG_RT.ini`，识别是否属于缺失外部 RTP 的精简裸包。
pub fn detect_rpg_maker_rtp_in_dir(game_root: &Path, max_depth: usize) -> Option<RtpKind> {
    let root_meta = fs::symlink_metadata(game_root).ok()?;
    if is_reparse_point_meta(&root_meta) || !root_meta.is_dir() {
        return None;
    }
    detect_rtp_recursive(game_root, 1, max_depth)
}

fn detect_rtp_recursive(dir: &Path, depth: usize, max_depth: usize) -> Option<RtpKind> {
    if depth > max_depth {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    let mut game_ini_path: Option<std::path::PathBuf> = None;
    let mut rpg_rt_ini_path: Option<std::path::PathBuf> = None;

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.is_file() {
            if name_str.eq_ignore_ascii_case("Game.ini") {
                game_ini_path = Some(path);
            } else if name_str.eq_ignore_ascii_case("RPG_RT.ini") {
                rpg_rt_ini_path = Some(path);
            }
        } else if meta.is_dir() && depth < max_depth {
            subdirs.push(path);
        }
    }

    if let Some(ini) = game_ini_path
        && let Some(kind) = detect_rtp_from_game_ini_enhanced(&ini)
    {
        return Some(kind);
    }
    if let Some(ini) = rpg_rt_ini_path
        && let Some(kind) = detect_rtp_from_rpg_rt_ini_enhanced(&ini)
    {
        return Some(kind);
    }

    subdirs.sort();
    for sub in subdirs {
        if let Some(found) = detect_rtp_recursive(&sub, depth + 1, max_depth) {
            return Some(found);
        }
    }
    None
}

/// 原始字节多编码容错（UTF-8 / Shift-JIS / GBK / UTF-16LE）解析 `Game.ini`，
/// 并结合本地 `Graphics` / `Audio` 核心 RTP 素材存在性区分「精简裸包」与「自带完整素材包」。
pub fn detect_rtp_from_game_ini_enhanced(ini_path: &Path) -> Option<RtpKind> {
    let raw = read_prefix_bytes(ini_path, 32 * 1024)?;
    let kvs = parse_ini_ascii_kv_pairs(&raw);

    let mut rtp_val: Option<String> = None;
    let mut rtp_slots: Vec<String> = Vec::new();
    let mut library_val: Option<String> = None;
    let mut full_package = false;

    for (key, val) in kvs {
        match key.as_str() {
            "fullpackageflag" if val == "1" || val == "true" => {
                full_package = true;
            }
            "rtp" => {
                rtp_val = Some(val);
            }
            "rtp1" | "rtp2" | "rtp3" if !val.is_empty() => {
                rtp_slots.push(val);
            }
            "library" => {
                library_val = Some(val);
            }
            _ => {}
        }
    }

    if full_package {
        return None;
    }

    let declared_kind = if let Some(rtp) = &rtp_val {
        if rtp.is_empty() && rtp_slots.is_empty() {
            // 显式置空 `RTP=` 且无 `RTP1=`，属于标准独立完整包
            return None;
        }
        classify_rtp_token(rtp).or_else(|| rtp_slots.iter().find_map(|s| classify_rtp_token(s)))
    } else if !rtp_slots.is_empty() {
        rtp_slots
            .iter()
            .find_map(|s| classify_rtp_token(s))
            .or(Some(RtpKind::RpgMakerXp))
    } else if let Some(lib) = &library_val {
        if lib.contains("rgss3") {
            Some(RtpKind::RpgMakerVxAce)
        } else if lib.contains("rgss2") {
            Some(RtpKind::RpgMakerVx)
        } else if lib.contains("rgss1") {
            Some(RtpKind::RpgMakerXp)
        } else {
            None
        }
    } else {
        None
    }?;

    // 检查游戏同级目录是否已内置完整的对应代际 RTP 核心标准素材（若已拷入本地素材则无需外部 RTP）
    if let Some(base_dir) = ini_path.parent()
        && has_bundled_rgss_rtp_assets(base_dir, declared_kind)
    {
        return None;
    }

    Some(declared_kind)
}

/// 原始字节多编码容错解析 `RPG_RT.ini`（RM2000 / RM2003）：
/// 若 `FullPackageFlag=1` 或本地已包含完整标准 RTP 素材目录，则返回 `None`。
pub fn detect_rtp_from_rpg_rt_ini_enhanced(ini_path: &Path) -> Option<RtpKind> {
    let raw = read_prefix_bytes(ini_path, 32 * 1024)?;
    let kvs = parse_ini_ascii_kv_pairs(&raw);

    for (key, val) in &kvs {
        if key == "fullpackageflag" && (val == "1" || val == "true") {
            return None;
        }
    }

    if let Some(base_dir) = ini_path.parent()
        && has_bundled_rm2k_rtp_assets(base_dir)
    {
        return None;
    }

    let ascii_lower: String = decode_ini_bytes_to_ascii_friendly(&raw).to_ascii_lowercase();
    if ascii_lower.contains("2003") {
        Some(RtpKind::RpgMaker2003)
    } else {
        Some(RtpKind::RpgMaker2000)
    }
}

fn classify_rtp_token(val_lower: &str) -> Option<RtpKind> {
    if val_lower.contains("rpgvxace") || val_lower.contains("vxace") || val_lower.contains("vx ace")
    {
        Some(RtpKind::RpgMakerVxAce)
    } else if val_lower.contains("rpgvx") || val_lower == "vx" {
        Some(RtpKind::RpgMakerVx)
    } else if val_lower == "standard" || val_lower.contains("xp") {
        Some(RtpKind::RpgMakerXp)
    } else {
        None
    }
}

/// 判断 RMXP / RMVX / RMVXAce 游戏目录是否已将标准 RTP 基础素材完整拷入本地。
fn has_bundled_rgss_rtp_assets(base_dir: &Path, kind: RtpKind) -> bool {
    let required_subdirs: &[&str] = match kind {
        RtpKind::RpgMakerXp => &[
            r"Graphics\Windowskins",
            r"Graphics\Tilesets",
            r"Graphics\Characters",
            r"Audio\BGM",
            r"Audio\SE",
        ],
        RtpKind::RpgMakerVx | RtpKind::RpgMakerVxAce => &[
            r"Graphics\System",
            r"Graphics\Characters",
            r"Audio\BGM",
            r"Audio\SE",
        ],
        RtpKind::RpgMaker2000 | RtpKind::RpgMaker2003 => return false,
    };

    let all_non_empty = required_subdirs
        .iter()
        .all(|rel| dir_has_any_file(&base_dir.join(rel)));

    if !all_non_empty {
        return false;
    }

    // VX / VXAce 进一步核验标准系统基础图（Window.png / IconSet.png）或 Tilesets/Parallaxes
    if matches!(kind, RtpKind::RpgMakerVx | RtpKind::RpgMakerVxAce) {
        let sys_dir = base_dir.join(r"Graphics\System");
        return sys_dir.join("Window.png").is_file()
            || dir_has_any_file(&base_dir.join(r"Graphics\Tilesets"));
    }

    true
}

/// 判断 RM2000 / RM2003 游戏目录是否已完整内置核心 RTP 素材集。
fn has_bundled_rm2k_rtp_assets(base_dir: &Path) -> bool {
    let required = ["CharSet", "ChipSet", "System", "Title", "Battle", "Sound"];
    required
        .iter()
        .all(|sub| dir_has_any_file(&base_dir.join(sub)))
}

fn dir_has_any_file(dir: &Path) -> bool {
    if ensure_no_reparse_points_in_path(dir).is_err() {
        return false;
    }
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if is_reparse_point_meta(&dir_meta) || !dir_meta.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|e| {
        fs::symlink_metadata(e.path())
            .map(|m| !is_reparse_point_meta(&m) && m.is_file())
            .unwrap_or(false)
    })
}

fn read_prefix_bytes(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    file.take(max_bytes as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// 支持 UTF-16LE / UTF-16BE / UTF-8 BOM / Shift-JIS / GBK 原始字节的 `.ini` 键值提取器。
///
/// 在 Shift-JIS 与 GBK 双字节编码中，尾字节范围均为 `>= 0x40`，因此单字节 `0x0D` (`\r`)、`0x0A` (`\n`)、
/// `0x3D` (`=`)、`0x3B` (`;`)、`0x23` (`#`) 永远不会与汉字或假名双字节尾字节冲突，可直接安全按字节切分。
fn parse_ini_ascii_kv_pairs(raw: &[u8]) -> Vec<(String, String)> {
    let text = decode_ini_bytes_to_ascii_friendly(raw);
    let mut out = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('[')
            || trimmed.starts_with(';')
            || trimmed.starts_with('#')
        {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().trim_start_matches('\u{FEFF}').to_ascii_lowercase();
        // 剥离行尾可能附带的分号注释与包裹引号
        let val_no_quote = v.trim().trim_matches('"').trim_matches('\'').trim();
        let val = val_no_quote.to_ascii_lowercase();
        if !key.is_empty() {
            out.push((key, val));
        }
    }

    out
}

fn decode_ini_bytes_to_ascii_friendly(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        // UTF-16LE BOM
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_le_bytes(c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        // UTF-16BE BOM
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let body = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);

    // 将 ASCII 可见字符与换行原样保留，非 ASCII（Shift-JIS / GBK 双字节区）映射为占位字符 '_'，
    // 彻底避免无效 UTF-8 序列合并吞掉紧随其后的换行符或 '='。
    let mut s = String::with_capacity(body.len());
    for &b in body {
        if b < 0x80 {
            s.push(b as char);
        } else {
            s.push('_');
        }
    }
    s
}
