//! 内嵌单卷归档的有界静态探测。格式不符继续搜索，文件读取错误向上传递。

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

use super::DetectedArchive;

const FRONT_LIMIT: u64 = 8 * 1024 * 1024;
const CHUNK: usize = 128 * 1024;
const OVERLAP: usize = 7;
const MAX_CANDIDATES: usize = 256;
const MAX_HEADER_BYTES: usize = 2 * 1024 * 1024;
const MAX_ZIP_TAIL_SCAN: u64 = 2 * 1024 * 1024;
// 预留一次尾部校验，足够读取 ZIP64 定位窗口、首目录项的最大扩展区和固定头。
const ZIP_RESERVE: usize = 72 * 1024;
const SEVEN_ZIP: &[u8] = b"7z\xbc\xaf'\x1c";
const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";

fn read_at(file: &mut File, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(bytes)
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// IEEE 802.3 反射多项式。首段传 0，后续段传上一段结果。
fn crc32(previous: u32, bytes: &[u8]) -> u32 {
    let mut crc = !previous;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}

fn valid_7z(file: &mut File, pos: u64, file_len: u64) -> io::Result<bool> {
    let Some(start) = pos.checked_add(32).filter(|&end| end <= file_len) else {
        return Ok(false);
    };
    let mut header = [0; 32];
    read_at(file, pos, &mut header)?;
    if header[6] != 0 || crc32(0, &header[12..]) != le32(&header, 8) {
        return Ok(false);
    }
    let offset = le64(&header, 12);
    let size = le64(&header, 20);
    Ok(start
        .checked_add(offset)
        .and_then(|next| next.checked_add(size))
        .is_some_and(|end| end <= file_len))
}

/// RAR5 的无符号小端变长整数，最多 10 字节，第 10 字节只能贡献最高位。
fn vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0;
    for (i, &byte) in bytes.iter().take(10).enumerate() {
        if i == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

fn take_vint(bytes: &mut &[u8]) -> Option<u64> {
    let (value, width) = vint(bytes)?;
    *bytes = &bytes[width..];
    Some(value)
}

/// 首块必需字段都在头部前缀内，不能借用尾部扩展区或后续块的字节。
fn rar5_fields(prefix: &[u8], body_len: usize) -> Option<()> {
    let mut fields = prefix;
    let kind = take_vint(&mut fields)?;
    let flags = take_vint(&mut fields)?;
    if flags & 1 != 0 {
        let extra = usize::try_from(take_vint(&mut fields)?).ok()?;
        let fields_end = body_len.checked_sub(extra)?.min(prefix.len());
        fields = prefix.get(prefix.len() - fields.len()..fields_end)?;
    }
    if flags & 2 != 0 {
        take_vint(&mut fields)?; // DataSize
    }
    match kind {
        1 => {
            if take_vint(&mut fields)? & 2 != 0 {
                take_vint(&mut fields)?; // VolumeNumber
            }
        }
        4 => {
            if take_vint(&mut fields)? != 0 {
                return None;
            }
            let check_len = if take_vint(&mut fields)? & 1 != 0 {
                12
            } else {
                0
            };
            fields.get(..1 + 16 + check_len)?; // KDF、盐和可选的密码校验值
        }
        _ => return None,
    }
    Some(())
}

/// 预算耗尽后停止前部校验，仍独立探测尾部 ZIP。
fn charge(remaining: &mut usize, bytes: usize) -> bool {
    let enough = bytes <= *remaining;
    *remaining = remaining.saturating_sub(bytes);
    enough
}

fn valid_rar(
    file: &mut File,
    start: u64,
    file_len: u64,
    rar5: bool,
    budget: &mut usize,
) -> io::Result<bool> {
    // CRC + HeaderSize + 至多六个 vint + KDF、盐和校验值。其余数据流式校验 CRC。
    let mut head = [0; 4 + 3 + 6 * 10 + 1 + 16 + 12];
    let available = file_len.saturating_sub(start).min(head.len() as u64) as usize;
    if available < 7 || !charge(budget, available) {
        return Ok(false);
    }
    read_at(file, start, &mut head[..available])?;
    let (skip, crc_end, expected, mask) = if rar5 {
        let Some((len, width)) = vint(&head[4..7]) else {
            return Ok(false);
        };
        if !(3..=2 * 1024 * 1024).contains(&len) {
            return Ok(false);
        }
        let type_start = 4 + width;
        let size = type_start + len as usize;
        if size as u64 > file_len - start
            || rar5_fields(&head[type_start..available.min(size)], len as usize).is_none()
        {
            return Ok(false);
        }
        (4, size, le32(&head, 0), u32::MAX)
    } else {
        let len = usize::from(le16(&head, 5));
        if head[2] != 0x73 || len < 13 || len as u64 > file_len - start {
            return Ok(false);
        }
        // MHD_COMMENT 的旧式内嵌注释属于 HEAD_SIZE，但不计入主头 CRC。
        let end = if le16(&head, 3) & 2 != 0 { 13 } else { len };
        (2, end, u32::from(le16(&head, 0)), 0xffff)
    };
    let used = available.min(crc_end);
    let mut remaining = crc_end - used;
    if !charge(budget, remaining) {
        return Ok(false);
    }
    let mut crc = crc32(0, &head[skip..used]);
    let mut buffer = [0; 8192];
    while remaining > 0 {
        let n = remaining.min(buffer.len());
        file.read_exact(&mut buffer[..n])?;
        crc = crc32(crc, &buffer[..n]);
        remaining -= n;
    }
    Ok(crc & mask == expected)
}

pub(super) fn detect_embedded(
    file: &mut File,
    file_len: u64,
) -> io::Result<Option<DetectedArchive>> {
    // 最短的 RAR5 签名、CRC、头长与主头至少 16 字节，另需非空前缀。
    if file_len < 17 {
        return Ok(None);
    }
    let limit = file_len.min(FRONT_LIMIT + OVERLAP as u64);
    let mut attempts = MAX_CANDIDATES - 1;
    let mut budget = MAX_HEADER_BYTES - ZIP_RESERVE;
    let mut front_hit = None;
    let mut buffer = vec![0; CHUNK + OVERLAP];
    let mut consumed = 0;
    let mut tail = 0;
    'scan: while consumed < limit && attempts > 0 && budget > 0 {
        let count = (limit - consumed).min(CHUNK as u64) as usize;
        // 头校验可能改变文件游标，每一块都从绝对位置开始。
        read_at(file, consumed, &mut buffer[tail..tail + count])?;
        let base = consumed - tail as u64;
        consumed += count as u64;
        let data = &buffer[..tail + count];
        tail = if consumed < limit { OVERLAP } else { 0 };
        for (index, &first) in data[..data.len() - tail].iter().enumerate() {
            if !matches!(first, b'7' | b'R') {
                continue;
            }
            let pos = base + index as u64;
            if pos >= FRONT_LIMIT || attempts == 0 || budget == 0 {
                break 'scan;
            }
            let bytes = &data[index..];
            let format = if bytes.starts_with(SEVEN_ZIP) {
                attempts -= 1;
                if !charge(&mut budget, 32) || !valid_7z(file, pos, file_len)? {
                    continue;
                }
                "7z"
            } else {
                let rar5 = bytes.starts_with(RAR5);
                if !rar5 && !bytes.starts_with(RAR4) {
                    continue;
                }
                attempts -= 1;
                let start = pos + if rar5 { 8 } else { 7 };
                if !valid_rar(file, start, file_len, rar5, &mut budget)? {
                    continue;
                }
                "rar"
            };
            front_hit = Some(DetectedArchive {
                format,
                payload_offset: pos,
                payload_length: None,
            });
            break 'scan;
        }
        let end = data.len();
        buffer.copy_within(end - tail..end, 0);
    }
    // Store 条目可以完整保留内层签名，外层按实际起点判定。
    if let Some(zip) = embedded_zip(file, file_len, attempts + 1, budget + ZIP_RESERVE)?
        && front_hit.is_none_or(|hit| zip.payload_offset <= hit.payload_offset)
    {
        return Ok(Some(zip));
    }
    Ok(front_hit)
}

const EOCD_SIZE: usize = 22;
const CD_HEADER_SIZE: usize = 46;
const ZIP64_EOCD_SIZE: usize = 56;

/// 已有 ZIP 文件头时只查尾部，不能用 Store 条目里的内层归档替换外层。
pub(super) fn zip_length_at_start(file: &mut File, file_len: u64) -> io::Result<Option<u64>> {
    Ok(
        embedded_zip(file, file_len, MAX_CANDIDATES, MAX_HEADER_BYTES)?
            .filter(|zip| zip.payload_offset == 0)
            .and_then(|zip| zip.payload_length),
    )
}

pub(super) fn embedded_zip(
    file: &mut File,
    file_len: u64,
    mut attempts: usize,
    mut budget: usize,
) -> io::Result<Option<DetectedArchive>> {
    if file_len < EOCD_SIZE as u64 {
        return Ok(None);
    }
    let len = file_len.min(MAX_ZIP_TAIL_SCAN) as usize;
    let start = file_len - len as u64;
    let mut tail = vec![0; len];
    read_at(file, start, &mut tail)?;
    for i in (0..=len - EOCD_SIZE).rev() {
        let eocd = &tail[i..];
        if !eocd.starts_with(b"PK\x05\x06") {
            continue;
        }
        let record_len = EOCD_SIZE + usize::from(le16(eocd, 20));
        if record_len > eocd.len() {
            continue;
        }
        if attempts == 0 || budget == 0 {
            break;
        }
        attempts -= 1;
        let eocd_abs = start + i as u64;
        // 注释已完整落入尾窗，且下方核验的本地头一定早于中央目录。
        let eocd_end = eocd_abs + record_len as u64;
        let zip = |payload_offset| DetectedArchive {
            format: "zip",
            payload_offset,
            payload_length: (eocd_end < file_len).then_some(eocd_end - payload_offset),
        };
        let disk = le16(eocd, 4);
        let cd_disk = le16(eocd, 6);
        if !matches!(disk, 0 | u16::MAX) || !matches!(cd_disk, 0 | u16::MAX) {
            continue;
        }
        let disk_entries = le16(eocd, 8);
        let entries = le16(eocd, 10);
        let requires_zip64 = [disk, cd_disk, disk_entries, entries].contains(&u16::MAX)
            || le32(eocd, 12) == u32::MAX
            || le32(eocd, 16) == u32::MAX;
        // 小型 ZIP64 可以不写哨兵。普通 ZIP 的目录注释也可能撞上定位符签名。
        let locator_signature = i >= 20 && tail[i - 20..i].starts_with(b"PK\x06\x07");
        if requires_zip64 || locator_signature {
            if let Some(offset) = zip64_payload(file, eocd_abs, eocd, &mut budget)? {
                return Ok(Some(zip(offset)));
            }
            if requires_zip64 {
                continue;
            }
        }
        let cd_size = u64::from(le32(eocd, 12));
        let recorded = u64::from(le32(eocd, 16));
        if disk_entries != entries
            || entries == 0
            || cd_size < u64::from(entries) * CD_HEADER_SIZE as u64
        {
            continue;
        }
        let Some(actual) = eocd_abs.checked_sub(cd_size) else {
            continue;
        };
        if recorded > actual {
            continue;
        }
        // 先核验紧贴 EOCD 的目录。直接拼接时目录和本地头都缺少相同的前缀长度。
        if let Some(offset) = zip_payload(
            file,
            actual,
            cd_size,
            u64::from(entries),
            actual - recorded,
            &mut budget,
        )? {
            return Ok(Some(zip(offset)));
        }
        // 已改写偏移时允许目录与 EOCD 间有空隙，但不能据此跳过损坏的 ZIP64 定位符。
        if actual > recorded
            && !locator_signature
            && let Some(offset) =
                zip_payload(file, recorded, cd_size, u64::from(entries), 0, &mut budget)?
        {
            return Ok(Some(zip(offset)));
        }
    }
    Ok(None)
}

fn zip64_payload(
    file: &mut File,
    eocd_abs: u64,
    eocd: &[u8],
    budget: &mut usize,
) -> io::Result<Option<u64>> {
    let Some(locator_pos) = eocd_abs.checked_sub(20) else {
        return Ok(None);
    };
    let mut locator = [0; 20];
    if !charge(budget, locator.len()) {
        return Ok(None);
    }
    read_at(file, locator_pos, &mut locator)?;
    if !locator.starts_with(b"PK\x06\x07") || le32(&locator, 4) != 0 || le32(&locator, 16) != 1 {
        return Ok(None);
    }
    let recorded = le64(&locator, 8);
    let span = locator_pos.saturating_sub(recorded);
    if span < ZIP64_EOCD_SIZE as u64 {
        return Ok(None);
    }

    // 直接拼接时记录必须紧贴 locator。仅向前搜索 4 KiB，含可选扩展数据。
    let len = span.min(4096) as usize;
    let start = locator_pos - len as u64;
    let mut window = [0; 4096];
    if !charge(budget, len) {
        return Ok(None);
    }
    read_at(file, start, &mut window[..len])?;
    for i in (0..=len - ZIP64_EOCD_SIZE).rev() {
        let record = &window[i..len];
        let actual = start + i as u64;
        if actual > recorded
            && record.starts_with(b"PK\x06\x06")
            && le64(record, 4) == (record.len() - 12) as u64
            && let Some(offset) =
                zip64_directory(file, eocd, record, actual, actual - recorded, budget)?
        {
            return Ok(Some(offset));
        }
    }
    // 已调整的绝对偏移可以超出搜索窗口，记录末尾与 locator 之间也可留有空隙。
    let mut record = [0; ZIP64_EOCD_SIZE];
    if !charge(budget, record.len()) {
        return Ok(None);
    }
    read_at(file, recorded, &mut record)?;
    if !record.starts_with(b"PK\x06\x06") || !(44..=span - 12).contains(&le64(&record, 4)) {
        return Ok(None);
    }
    zip64_directory(file, eocd, &record, recorded, 0, budget)
}

fn zip64_directory(
    file: &mut File,
    eocd: &[u8],
    record: &[u8],
    actual: u64,
    prefix: u64,
    budget: &mut usize,
) -> io::Result<Option<u64>> {
    let entries = le64(record, 32);
    let size = le64(record, 40);
    let offset = le64(record, 48);
    if le32(record, 16) != 0
        || le32(record, 20) != 0
        || le64(record, 24) != entries
        || entries == 0
        || entries > size / CD_HEADER_SIZE as u64
    {
        return Ok(None);
    }
    // 普通 EOCD 中未使用哨兵的字段仍须与 ZIP64 一致。
    if [8, 10]
        .into_iter()
        .any(|i| le16(eocd, i) != u16::MAX && u64::from(le16(eocd, i)) != entries)
        || (le32(eocd, 12) != u32::MAX && u64::from(le32(eocd, 12)) != size)
        || (le32(eocd, 16) != u32::MAX && u64::from(le32(eocd, 16)) != offset)
    {
        return Ok(None);
    }
    let Some(cd) = prefix.checked_add(offset) else {
        return Ok(None);
    };
    if cd.checked_add(size).is_none_or(|end| end > actual) {
        return Ok(None);
    }
    zip_payload(file, cd, size, entries, prefix, budget)
}

/// ZIP64 扩展只按固定顺序存放被哨兵替代的字段，不能把文件长度误作偏移。
fn zip64_local_offset(entry: &[u8], mut extra: &[u8]) -> Option<u64> {
    while !extra.is_empty() {
        let (header, rest) = extra.split_at_checked(4)?;
        let (data, next) = rest.split_at_checked(usize::from(le16(header, 2)))?;
        extra = next;
        if le16(header, 0) != 1 {
            continue;
        }
        let mut fields = data;
        for i in [24, 20] {
            if le32(entry, i) == u32::MAX {
                fields = fields.get(8..)?;
            }
        }
        let local = if le32(entry, 42) == u32::MAX {
            let (offset, rest) = fields.split_at_checked(8)?;
            fields = rest;
            le64(offset, 0)
        } else {
            u64::from(le32(entry, 42))
        };
        if le16(entry, 34) == u16::MAX && le32(fields.get(..4)?, 0) != 0 {
            return None;
        }
        return Some(local);
    }
    None
}

fn zip_payload(
    file: &mut File,
    cd: u64,
    cd_size: u64,
    entries: u64,
    prefix: u64,
    budget: &mut usize,
) -> io::Result<Option<u64>> {
    let Some(cd_end) = cd.checked_add(cd_size) else {
        return Ok(None);
    };
    let mut header = [0; 30];
    if !charge(budget, header.len()) {
        return Ok(None);
    }
    let mut cursor = cd;
    let mut min_local: Option<u64> = None;
    let mut entry = [0; CD_HEADER_SIZE];
    // 最早本地头只决定归档起点。即使起点已知，截尾前也必须完整核验目录。
    for _ in 0..entries {
        if !charge(budget, entry.len()) {
            return Ok(None);
        }
        if cursor
            .checked_add(CD_HEADER_SIZE as u64)
            .is_none_or(|end| end > cd_end)
        {
            return Ok(None);
        }
        read_at(file, cursor, &mut entry)?;
        if !entry.starts_with(b"PK\x01\x02") || !matches!(le16(&entry, 34), 0 | u16::MAX) {
            return Ok(None);
        }
        let name_len = u64::from(le16(&entry, 28));
        let extra_len = usize::from(le16(&entry, 30));
        let comment_len = u64::from(le16(&entry, 32));
        let Some(next_cursor) = cursor
            .checked_add(CD_HEADER_SIZE as u64)
            .and_then(|pos| pos.checked_add(name_len))
            .and_then(|pos| pos.checked_add(extra_len as u64))
            .and_then(|pos| pos.checked_add(comment_len))
            .filter(|&end| end <= cd_end)
        else {
            return Ok(None);
        };
        let recorded = if le32(&entry, 42) == u32::MAX || le16(&entry, 34) == u16::MAX {
            if !charge(budget, extra_len) {
                return Ok(None);
            }
            let mut extra = vec![0; extra_len];
            // 整个变长区已由 cd_end 上界约束。
            let extra_pos = cursor + CD_HEADER_SIZE as u64 + name_len;
            read_at(file, extra_pos, &mut extra)?;
            let Some(offset) = zip64_local_offset(&entry, &extra) else {
                return Ok(None);
            };
            offset
        } else {
            u64::from(le32(&entry, 42))
        };
        let Some(local) = prefix.checked_add(recorded) else {
            return Ok(None);
        };
        if local
            .checked_add(header.len() as u64)
            .is_none_or(|end| end > cd)
        {
            return Ok(None);
        }
        min_local = Some(min_local.map_or(local, |current| current.min(local)));
        cursor = next_cursor;
    }
    if cursor != cd_end {
        return Ok(None);
    }
    let Some(local) = min_local else {
        return Ok(None);
    };
    let Some(fixed_end) = local
        .checked_add(header.len() as u64)
        .filter(|&end| end <= cd)
    else {
        return Ok(None);
    };
    read_at(file, local, &mut header)?;
    if !header.starts_with(b"PK\x03\x04")
        || fixed_end
            .checked_add(u64::from(le16(&header, 26)))
            .and_then(|end| end.checked_add(u64::from(le16(&header, 28))))
            .is_none_or(|end| end > cd)
    {
        return Ok(None);
    }
    Ok(Some(if prefix > 0 { prefix } else { local }))
}

#[test]
fn crc32_matches_ieee_check_value_across_chunks() {
    assert_eq!(crc32(0, b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xcbf4_3926);
}
