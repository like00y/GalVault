//! 纯 Rust 构建兜底图标。正式 PNG 与多尺寸 ICO 由 scripts/build-app-icons.ps1 生成。

use std::fs;
use std::io;
use std::path::Path;

/// 应用所需的标准图标文件清单。
pub const REQUIRED_ICON_FILES: [&str; 6] = [
    "32x32.png",
    "64x64.png",
    "128x128.png",
    "128x128@2x.png",
    "icon.png",
    "icon.ico",
];

/// 确保目标 `icons_dir` 下所有必需的 PNG 与 `.ico` 图标文件均已生成就绪。
/// 若文件已存在且非空则跳过重写，避免触发构建脚本时间戳循环重编。
pub fn ensure_app_icons(icons_dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    for name in REQUIRED_ICON_FILES {
        match icons_dir.join(name).metadata() {
            Ok(m) if m.is_file() && m.len() > 0 => continue,
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => missing.push(name),
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    generate_icons(icons_dir, &missing)
}

/// 强制重新生成全套 PNG 与多尺寸 `.ico` 图标并写入指定目录。
pub fn generate_all_icons(icons_dir: &Path) -> io::Result<()> {
    generate_icons(icons_dir, &REQUIRED_ICON_FILES)
}

fn generate_icons(icons_dir: &Path, files: &[&str]) -> io::Result<()> {
    fs::create_dir_all(icons_dir)?;
    let write = |name: &str, bytes: &[u8]| -> io::Result<()> {
        if files.contains(&name) {
            fs::write(icons_dir.join(name), bytes)?;
        }
        Ok(())
    };

    let rgba_16 = render_icon_rgba(16);
    let rgba_24 = render_icon_rgba(24);
    let rgba_32 = render_icon_rgba(32);
    let rgba_48 = render_icon_rgba(48);
    let rgba_64 = render_icon_rgba(64);
    let rgba_128 = render_icon_rgba(128);
    let rgba_256 = render_icon_rgba(256);

    let png_32 = encode_rgba_png(32, 32, &rgba_32);
    let png_64 = encode_rgba_png(64, 64, &rgba_64);
    let png_128 = encode_rgba_png(128, 128, &rgba_128);
    let png_256 = encode_rgba_png(256, 256, &rgba_256);

    write("32x32.png", &png_32)?;
    write("64x64.png", &png_64)?;
    write("128x128.png", &png_128)?;
    write("128x128@2x.png", &png_256)?;
    if files.contains(&"icon.png") {
        let png_512 = encode_rgba_png(512, 512, &render_icon_rgba(512));
        fs::write(icons_dir.join("icon.png"), png_512)?;
    }

    if !files.contains(&"icon.ico") {
        return Ok(());
    }

    let ico_bytes = encode_multi_size_ico(&[
        IcoFrameSpec::BgraDib {
            size: 16,
            rgba: &rgba_16,
        },
        IcoFrameSpec::BgraDib {
            size: 24,
            rgba: &rgba_24,
        },
        IcoFrameSpec::BgraDib {
            size: 32,
            rgba: &rgba_32,
        },
        IcoFrameSpec::BgraDib {
            size: 48,
            rgba: &rgba_48,
        },
        IcoFrameSpec::BgraDib {
            size: 64,
            rgba: &rgba_64,
        },
        IcoFrameSpec::Png {
            size: 128,
            png_data: &png_128,
        },
        IcoFrameSpec::Png {
            size: 256,
            png_data: &png_256,
        },
    ]);
    fs::write(icons_dir.join("icon.ico"), ico_bytes)
}

/// 使用 2x2 超采样抗锯齿（SSAA）渲染深石板青金盾牌典藏盒几何图标，输出 `size * size * 4` RGBA 字节。
pub fn render_icon_rgba(size: u32) -> Vec<u8> {
    let mut buf = Vec::with_capacity((size * size * 4) as usize);
    let inv = 1.0 / (size as f32);

    for py in 0..size {
        for px in 0..size {
            let mut acc = [0.0_f32; 4];
            for sy in 0..2 {
                for sx in 0..2 {
                    let u = ((px as f32) + ((sx as f32) + 0.5) * 0.5) * inv * 2.0 - 1.0;
                    let v = ((py as f32) + ((sy as f32) + 0.5) * 0.5) * inv * 2.0 - 1.0;
                    let sample = sample_emblem(u, v);
                    for i in 0..4 {
                        acc[i] += sample[i];
                    }
                }
            }

            let a = (acc[3] * 0.25).clamp(0.0, 1.0);
            let (r, g, b) = if a > 1e-4 {
                // 还原预乘 Alpha 至直通 RGBA
                (
                    (acc[0] * 0.25 / a).clamp(0.0, 1.0),
                    (acc[1] * 0.25 / a).clamp(0.0, 1.0),
                    (acc[2] * 0.25 / a).clamp(0.0, 1.0),
                )
            } else {
                (0.0, 0.0, 0.0)
            };

            buf.push((r * 255.0 + 0.5) as u8);
            buf.push((g * 255.0 + 0.5) as u8);
            buf.push((b * 255.0 + 0.5) as u8);
            buf.push((a * 255.0 + 0.5) as u8);
        }
    }

    buf
}

/// 在归一化坐标系 `u, v in [-1, 1]` 采样单个超采样点（返回预乘 Alpha 的 `[r, g, b, a]`）。
fn sample_emblem(u: f32, v: f32) -> [f32; 4] {
    // 1. 圆角深石板底座（圆角矩形 SDF）
    let half_ext = 0.88_f32;
    let radius = 0.22_f32;
    let qx = u.abs() - (half_ext - radius);
    let qy = v.abs() - (half_ext - radius);
    let outer_dist = (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - radius;

    if outer_dist > 0.015 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    let bg_alpha = smooth_coverage(outer_dist, 0.012);

    // 深石板底色渐变：左上 #1E293B -> 右下 #0B1120
    let grad_t = ((u + v) * 0.35 + 0.5).clamp(0.0, 1.0);
    let mut col = lerp_rgb([0.118, 0.161, 0.231], [0.043, 0.067, 0.125], grad_t);

    // 外框微光青金描边
    let border_band = (outer_dist + 0.035).abs();
    if border_band < 0.035 {
        let rim = (1.0 - border_band / 0.035).clamp(0.0, 1.0) * 0.55;
        col = lerp_rgb(col, [0.176, 0.831, 0.749], rim);
    }

    // 2. 几何盾牌轮廓（守护安全沙盒语义）
    let shield_d = shield_sdf(u, v);
    if shield_d < 0.015 {
        let cov = smooth_coverage(shield_d, 0.012);
        // 青金石渐变：#0F766E -> #0EA5E9 / #2DD4BF
        let st = ((v + 0.58) / 1.18).clamp(0.0, 1.0);
        let mut shield_col = lerp_rgb([0.176, 0.831, 0.749], [0.055, 0.455, 0.565], st);
        // 左半盾面高光折面
        if u < 0.0 {
            shield_col = lerp_rgb(shield_col, [0.35, 0.92, 0.86], 0.18);
        }
        // 盾牌金色内缘细边
        let inner_rim = (shield_d + 0.045).abs();
        if inner_rim < 0.028 {
            let gold_t = (1.0 - inner_rim / 0.028).clamp(0.0, 1.0) * 0.75;
            shield_col = lerp_rgb(shield_col, [0.961, 0.745, 0.145], gold_t);
        }
        col = lerp_rgb(col, shield_col, cov);
    }

    // 3. 中央立体典藏游戏盒剪影（琥珀金书脊 + 象牙石板白盒面）
    // 倾斜透视微调 y 偏移营造立体抽盒感
    let spine_left = -0.23_f32;
    let spine_right = -0.09_f32;
    let cover_right = 0.24_f32;

    // 书脊面（琥珀暖金 #F59E0B -> #D97706）
    let spine_top = -0.30 + (u - spine_left) * 0.25;
    let spine_bot = 0.26 + (u - spine_left) * 0.25;
    if u >= spine_left && u <= spine_right && v >= spine_top && v <= spine_bot {
        let bt = ((v - spine_top) / (spine_bot - spine_top)).clamp(0.0, 1.0);
        let spine_col = lerp_rgb([0.984, 0.749, 0.141], [0.851, 0.467, 0.024], bt);
        col = spine_col;
    }

    // 正面盒封（清透冷白 #F8FAFC -> #CBD5E1）
    let cover_top = -0.265 - (u - spine_right) * 0.18;
    let cover_bot = 0.295 - (u - spine_right) * 0.18;
    if u > spine_right && u <= cover_right && v >= cover_top && v <= cover_bot {
        let ct = ((v - cover_top) / (cover_bot - cover_top)).clamp(0.0, 1.0);
        let mut cover_col = lerp_rgb([0.973, 0.980, 0.988], [0.796, 0.835, 0.882], ct);
        // 盒封上的翠绿安全呼吸灯圆点
        let dot_dx = u - 0.08;
        let dot_dy = v - 0.02;
        let dot_r = (dot_dx * dot_dx + dot_dy * dot_dy).sqrt();
        if dot_r < 0.065 {
            let dot_cov = smooth_coverage(dot_r - 0.055, 0.01);
            cover_col = lerp_rgb(cover_col, [0.063, 0.725, 0.506], dot_cov);
        }
        col = cover_col;
    }

    [
        col[0] * bg_alpha,
        col[1] * bg_alpha,
        col[2] * bg_alpha,
        bg_alpha,
    ]
}

/// 几何六角尖底盾牌有向距离近似。
fn shield_sdf(u: f32, v: f32) -> f32 {
    let ax = u.abs();
    // 顶部边界 v >= -0.58，两侧上段略收，下段斜向收拢至底尖 (0, 0.62)
    let top_d = -0.58 - v;
    let upper_side_d = ax - (0.56 - (v + 0.58).max(0.0) * 0.08);
    let lower_taper_d = (ax * 0.88 + (v - 0.02) * 0.72) - 0.45;
    top_d.max(upper_side_d).max(lower_taper_d)
}

fn smooth_coverage(dist: f32, half_width: f32) -> f32 {
    let t = ((half_width - dist) / (2.0 * half_width)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn lerp_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

/// 将 8-bit 直通 RGBA 像素缓冲区编码为符合 PNG 规范的二进制字节流（color_type = 6）。
pub fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    assert_eq!(rgba.len(), (width * height * 4) as usize);

    // 构造每行带 Filter=0 前缀的原始扫描线
    let row_len = (width * 4) as usize;
    let mut raw_scanlines = Vec::with_capacity(((row_len + 1) * height as usize) + 16);
    for y in 0..height as usize {
        raw_scanlines.push(0u8); // Filter type 0 (None)
        let start = y * row_len;
        raw_scanlines.extend_from_slice(&rgba[start..start + row_len]);
    }

    let zlib_stream = encode_zlib_stored(&raw_scanlines);

    let mut out = Vec::with_capacity(zlib_stream.len() + 128);
    // PNG Magic Signature
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

    // IHDR Chunk
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth = 8
    ihdr[9] = 6; // color type = 6 (RGBA)
    ihdr[10] = 0; // compression = deflate
    ihdr[11] = 0; // filter = adaptive
    ihdr[12] = 0; // interlace = none
    write_png_chunk(&mut out, b"IHDR", &ihdr);

    // IDAT Chunk
    write_png_chunk(&mut out, b"IDAT", &zlib_stream);

    // IEND Chunk
    write_png_chunk(&mut out, b"IEND", &[]);

    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_png(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// 编码合法的 RFC 1950 Zlib 包装无损存储块流（Stored Deflate Blocks + Adler-32）。
fn encode_zlib_stored(raw: &[u8]) -> Vec<u8> {
    let max_block = 65_535_usize;
    let num_blocks = if raw.is_empty() {
        1
    } else {
        raw.len().div_ceil(max_block)
    };
    let mut z = Vec::with_capacity(2 + num_blocks * 5 + raw.len() + 4);

    // Zlib Header: CMF=0x78 (Deflate, 32K window), FLG=0x01 (check bits: 0x7801 % 31 == 0)
    z.push(0x78);
    z.push(0x01);

    if raw.is_empty() {
        z.push(0x01); // BFINAL=1, BTYPE=00
        z.extend_from_slice(&0u16.to_le_bytes());
        z.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let chunks: Vec<&[u8]> = raw.chunks(max_block).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let is_last = idx + 1 == chunks.len();
            z.push(if is_last { 0x01 } else { 0x00 });
            let len = chunk.len() as u16;
            let nlen = !len;
            z.extend_from_slice(&len.to_le_bytes());
            z.extend_from_slice(&nlen.to_le_bytes());
            z.extend_from_slice(chunk);
        }
    }

    z.extend_from_slice(&adler32(raw).to_be_bytes());
    z
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn crc32_png(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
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

/// `.ico` 单帧输入描述。
pub enum IcoFrameSpec<'a> {
    /// 传统 32-bit BGRA DIB 位图帧（适用于 16/32/48px，最高兼容 Win32 资源编译器）。
    BgraDib { size: u16, rgba: &'a [u8] },
    /// 高清内嵌 PNG 帧（适用于 256px）。
    Png { size: u16, png_data: &'a [u8] },
}

/// 编码标准多尺寸 Windows `.ico` 二进制文件。
pub fn encode_multi_size_ico(frames: &[IcoFrameSpec<'_>]) -> Vec<u8> {
    let mut payloads: Vec<(u16, Vec<u8>)> = Vec::with_capacity(frames.len());
    for frame in frames {
        match frame {
            IcoFrameSpec::BgraDib { size, rgba } => {
                payloads.push((*size, encode_bgra_dib_frame(u32::from(*size), rgba)));
            }
            IcoFrameSpec::Png { size, png_data } => {
                payloads.push((*size, png_data.to_vec()));
            }
        }
    }

    let header_size = 6 + payloads.len() * 16;
    let total_payload: usize = payloads.iter().map(|(_, p)| p.len()).sum();
    let mut ico = Vec::with_capacity(header_size + total_payload);

    // ICONDIR
    ico.extend_from_slice(&0u16.to_le_bytes()); // Reserved = 0
    ico.extend_from_slice(&1u16.to_le_bytes()); // Type = 1 (Icon)
    ico.extend_from_slice(&(payloads.len() as u16).to_le_bytes());

    let mut current_offset = header_size as u32;
    for (size, payload) in &payloads {
        let dim_byte = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dim_byte); // bWidth
        ico.push(dim_byte); // bHeight
        ico.push(0); // bColorCount
        ico.push(0); // bReserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // wPlanes = 1
        ico.extend_from_slice(&32u16.to_le_bytes()); // wBitCount = 32
        ico.extend_from_slice(&(payload.len() as u32).to_le_bytes()); // dwBytesInRes
        ico.extend_from_slice(&current_offset.to_le_bytes()); // dwImageOffset
        current_offset += payload.len() as u32;
    }

    for (_, payload) in payloads {
        ico.extend_from_slice(&payload);
    }

    ico
}

/// 将 `size * size` RGBA 像素编码为 `.ico` 内部的标准 `BITMAPINFOHEADER` + 自底向上 BGRA XOR 位图 + 1-bit AND 掩码。
fn encode_bgra_dib_frame(size: u32, rgba: &[u8]) -> Vec<u8> {
    assert_eq!(rgba.len(), (size * size * 4) as usize);
    let mask_row_bytes = (size.div_ceil(32) * 4) as usize;
    let xor_bytes_len = (size * size * 4) as usize;
    let and_bytes_len = mask_row_bytes * (size as usize);

    let mut dib = Vec::with_capacity(40 + xor_bytes_len + and_bytes_len);

    // BITMAPINFOHEADER (40 bytes)
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight = 2 * height (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    dib.extend_from_slice(&((xor_bytes_len + and_bytes_len) as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    // 自底向上写入 BGRA XOR 像素
    for y in (0..size as usize).rev() {
        for x in 0..size as usize {
            let idx = (y * (size as usize) + x) * 4;
            dib.push(rgba[idx + 2]); // B
            dib.push(rgba[idx + 1]); // G
            dib.push(rgba[idx]); // R
            dib.push(rgba[idx + 3]); // A
        }
    }

    // 自底向上写入 1-bit AND 透明掩码（每行 4 字节对齐，alpha == 0 时置 1）
    for y in (0..size as usize).rev() {
        let mut row = vec![0u8; mask_row_bytes];
        for x in 0..size as usize {
            let alpha = rgba[(y * (size as usize) + x) * 4 + 3];
            if alpha == 0 {
                row[x / 8] |= 1 << (7 - (x % 8));
            }
        }
        dib.extend_from_slice(&row);
    }

    dib
}
