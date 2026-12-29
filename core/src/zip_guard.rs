//! 在 ZIP 解析器分配目录条目之前，校验原始中央目录的大小、边界和条目数。

use std::cell::Cell;
use std::io::{self, Read, Seek, SeekFrom};
use std::rc::Rc;

use crate::error::{CoreError, CoreResult};

const EOCD_SIG: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR_SIG: [u8; 4] = *b"PK\x06\x07";
const ZIP64_RECORD_SIG: [u8; 4] = *b"PK\x06\x06";
const CD_ENTRY_SIG: [u8; 4] = *b"PK\x01\x02";
const EOCD_LEN: usize = 22;
const EOCD_TAIL_LEN: usize = EOCD_LEN + u16::MAX as usize;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_RECORD_LEN: usize = 56;
const MAX_ZIP64_EXTENSIBLE_DATA_BYTES: u64 = 64 * 1024;
const CD_HEADER_LEN: usize = 46;

/// 单个 ZIP 归档允许的原始中央目录大小上限（64 MiB）。
pub const MAX_ZIP_CENTRAL_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
struct ValidatedZipLayout {
    file_len: u64,
    cd_offset: u64,
    cd_size: u64,
    cd_end: u64,
    eocd_offset: u64,
    total_entries: u64,
}

struct Directory {
    offset: u64,
    size: u64,
    end: u64,
    total_entries: u64,
}

/// 校验原始中央目录的字节大小与未去重条目数，成功后将读取指针复位到 0。
pub fn validate_zip_central_directory_limits(
    reader: &mut (impl Read + Seek),
    max_entries: usize,
) -> CoreResult<()> {
    validate_zip_layout(reader, max_entries, MAX_ZIP_CENTRAL_DIRECTORY_BYTES).map(|_| ())
}

/// 允许调低中央目录字节上限，成功时返回已校验的中央目录起始偏移。
pub fn validate_zip_central_directory_limits_with_byte_limit(
    reader: &mut (impl Read + Seek),
    max_entries: usize,
    max_bytes: u64,
) -> CoreResult<u64> {
    validate_zip_layout(reader, max_entries, max_bytes).map(|layout| layout.cd_offset)
}

fn validate_zip_layout(
    reader: &mut (impl Read + Seek),
    max_entries: usize,
    max_bytes: u64,
) -> CoreResult<ValidatedZipLayout> {
    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|e| CoreError::io("定位 ZIP 文件尾失败", e))?;
    let tail_len = file_len.min(EOCD_TAIL_LEN as u64);
    let tail_start = file_len - tail_len;
    let mut tail = vec![0; tail_len as usize];
    read_at(reader, tail_start, &mut tail)?;
    let (index, eocd) = tail
        .windows(EOCD_LEN)
        .enumerate()
        .rev()
        .find(|&(i, record)| {
            record.starts_with(&EOCD_SIG)
                && i + EOCD_LEN + usize::from(le_u16(record, 20)) == tail.len()
        })
        .ok_or_else(|| invalid_zip("缺少注释精确抵达文件尾的 ZIP EOCD"))?;
    let eocd_offset = tail_start + index as u64;
    let Directory {
        offset: cd_offset,
        size: cd_size,
        end: cd_end,
        total_entries,
    } = read_directory(reader, eocd_offset, eocd)?;

    if total_entries > max_entries as u64 {
        return Err(invalid_zip(format!(
            "ZIP 中央目录声明的原始条目总数 {total_entries} 超过允许上限 {max_entries}"
        )));
    }
    let max_bytes = max_bytes.min(MAX_ZIP_CENTRAL_DIRECTORY_BYTES);
    if cd_size > max_bytes {
        return Err(invalid_zip(format!(
            "ZIP 中央目录体积（{cd_size} 字节）超过安全上限（{max_bytes} 字节）"
        )));
    }
    if cd_offset.checked_add(cd_size) != Some(cd_end) {
        return Err(invalid_zip("ZIP 中央目录未与 EOCD 紧密衔接"));
    }

    reader
        .seek(SeekFrom::Start(cd_offset))
        .map_err(|e| CoreError::io("定位 ZIP 中央目录失败", e))?;
    let mut remaining = cd_size;
    let mut header = [0; CD_HEADER_LEN];
    for _ in 0..total_entries {
        if remaining < CD_HEADER_LEN as u64 {
            return Err(invalid_zip(
                "ZIP 中央目录固定头被截断或条目数与 EOCD 不一致",
            ));
        }
        reader
            .read_exact(&mut header)
            .map_err(|e| CoreError::io("读取 ZIP 中央目录记录头失败", e))?;
        if !header.starts_with(&CD_ENTRY_SIG) {
            return Err(invalid_zip("ZIP 中央目录记录头签名非法"));
        }
        let variable_len = u64::from(le_u16(&header, 28))
            + u64::from(le_u16(&header, 30))
            + u64::from(le_u16(&header, 32));
        remaining = remaining
            .checked_sub(CD_HEADER_LEN as u64 + variable_len)
            .ok_or_else(|| invalid_zip("ZIP 中央目录条目变长区越界"))?;
        if variable_len != 0 {
            reader
                .seek_relative(variable_len as i64)
                .map_err(|e| CoreError::io("跳过 ZIP 中央目录变长字段失败", e))?;
        }
    }
    if remaining != 0 {
        return Err(invalid_zip("ZIP 中央目录原始条目总数与 EOCD 不一致"));
    }

    reader
        .rewind()
        .map_err(|e| CoreError::io("ZIP 中央目录预检后复位失败", e))?;
    Ok(ValidatedZipLayout {
        file_len,
        cd_offset,
        cd_size,
        cd_end,
        eocd_offset,
        total_entries,
    })
}

fn read_directory(
    reader: &mut (impl Read + Seek),
    eocd_offset: u64,
    eocd: &[u8],
) -> CoreResult<Directory> {
    let disk = le_u16(eocd, 4);
    let cd_disk = le_u16(eocd, 6);
    let disk_entries = le_u16(eocd, 8);
    let entries = le_u16(eocd, 10);
    let size = le_u32(eocd, 12);
    let offset = le_u32(eocd, 16);
    // zip 2.6.1 只根据这两个字段决定是否读取 ZIP64 Locator。
    let zip64 = entries == u16::MAX || offset == u32::MAX;

    if !zip64 {
        if u64::from(offset) + u64::from(size) != eocd_offset
            && let Some(locator_offset) = eocd_offset.checked_sub(ZIP64_LOCATOR_LEN as u64)
        {
            let mut signature = [0; ZIP64_LOCATOR_SIG.len()];
            read_at(reader, locator_offset, &mut signature)?;
            if signature == ZIP64_LOCATOR_SIG {
                return Err(invalid_zip("ZIP64 Locator 缺少标准 EOCD 的 ZIP64 标记"));
            }
        }
        if disk != 0 || cd_disk != 0 || disk_entries != entries {
            return Err(invalid_zip("拒绝多卷 ZIP 或分卷条目数不一致的归档"));
        }
        return Ok(Directory {
            offset: offset.into(),
            size: size.into(),
            end: eocd_offset,
            total_entries: entries.into(),
        });
    }

    let directory = read_zip64_directory(reader, eocd_offset)?;
    if !matches!(disk, 0 | u16::MAX)
        || !matches!(cd_disk, 0 | u16::MAX)
        || (disk_entries != u16::MAX && u64::from(disk_entries) != directory.total_entries)
        || (entries != u16::MAX && u64::from(entries) != directory.total_entries)
        || (size != u32::MAX && u64::from(size) != directory.size)
        || (offset != u32::MAX && u64::from(offset) != directory.offset)
    {
        return Err(invalid_zip("标准 EOCD 与 ZIP64 EOCD 字段不一致"));
    }
    Ok(directory)
}

fn read_zip64_directory(
    reader: &mut (impl Read + Seek),
    eocd_offset: u64,
) -> CoreResult<Directory> {
    let locator_offset = eocd_offset
        .checked_sub(ZIP64_LOCATOR_LEN as u64)
        .ok_or_else(|| invalid_zip("缺少 ZIP64 EOCD Locator"))?;
    let mut locator = [0; ZIP64_LOCATOR_LEN];
    read_at(reader, locator_offset, &mut locator)?;
    if !locator.starts_with(&ZIP64_LOCATOR_SIG)
        || le_u32(&locator, 4) != 0
        || le_u32(&locator, 16) != 1
    {
        return Err(invalid_zip("ZIP64 EOCD Locator 非法或指向多卷归档"));
    }
    let record_offset = le_u64(&locator, 8);
    let extension_len = locator_offset
        .checked_sub(record_offset)
        .and_then(|len| len.checked_sub(ZIP64_RECORD_LEN as u64))
        .ok_or_else(|| invalid_zip("ZIP64 EOCD Record 偏移越界"))?;
    if extension_len > MAX_ZIP64_EXTENSIBLE_DATA_BYTES {
        return Err(invalid_zip("ZIP64 EOCD 扩展数据区超过 64 KiB 上限"));
    }

    let mut footer = vec![0; (eocd_offset - record_offset) as usize];
    let record_len = footer.len() - ZIP64_LOCATOR_LEN;
    read_at(reader, record_offset, &mut footer[..record_len])?;
    footer[record_len..].copy_from_slice(&locator);
    if !footer.starts_with(&ZIP64_RECORD_SIG) || le_u64(&footer, 4) != 44 + extension_len {
        return Err(invalid_zip("ZIP64 EOCD Record 签名或长度非法"));
    }
    if le_u16(&footer, 14) > le_u16(&footer, 12)
        || le_u32(&footer, 16) != 0
        || le_u32(&footer, 20) != 0
        || le_u64(&footer, 24) != le_u64(&footer, 32)
    {
        return Err(invalid_zip("ZIP64 EOCD Record 版本或分卷字段不一致"));
    }
    if footer
        .windows(EOCD_SIG.len())
        .any(|bytes| bytes == EOCD_SIG)
    {
        return Err(invalid_zip("ZIP64 尾部包含额外 EOCD 签名"));
    }

    Ok(Directory {
        offset: le_u64(&footer, 48),
        size: le_u64(&footer, 40),
        end: record_offset,
        total_entries: le_u64(&footer, 32),
    })
}

fn read_at(reader: &mut (impl Read + Seek), position: u64, buffer: &mut [u8]) -> CoreResult<()> {
    reader
        .seek(SeekFrom::Start(position))
        .and_then(|_| reader.read_exact(buffer))
        .map_err(|e| CoreError::io("读取 ZIP 尾部元数据失败", e))
}

fn le_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn le_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn invalid_zip(reason: impl Into<String>) -> CoreError {
    CoreError::InvalidArgument {
        field: "zip_archive",
        reason: reason.into(),
    }
}

#[derive(Clone, Copy)]
enum ReadPhase {
    FindFooter { seen: bool },
    Footer { probe_zip32: bool },
    CentralDir { remaining: u64 },
    Unlocked,
}

/// 将 ZIP 解析限制在预检选定的尾部和中央目录。适配 zip 2.6.1 的定位顺序。
pub struct PreflightedZipReader<R> {
    inner: R,
    layout: ValidatedZipLayout,
    phase: Rc<Cell<ReadPhase>>,
    position: u64,
    footer_budget: u64,
}

impl<R: Read + Seek> PreflightedZipReader<R> {
    /// 预检并返回读屏障及解锁函数。仅在 `ZipArchive::new` 成功后调用解锁函数。
    pub fn new(
        mut reader: R,
        max_entries: usize,
    ) -> CoreResult<(Self, impl FnOnce() -> io::Result<()>)> {
        let layout =
            validate_zip_layout(&mut reader, max_entries, MAX_ZIP_CENTRAL_DIRECTORY_BYTES)?;
        let footer_budget = (layout.file_len.saturating_sub(layout.cd_end))
            .saturating_mul(4)
            .saturating_add(128 * 1024);
        let phase = Rc::new(Cell::new(ReadPhase::FindFooter { seen: false }));
        let open_phase = Rc::clone(&phase);
        let unlock = move || {
            if !matches!(open_phase.get(), ReadPhase::CentralDir { remaining: 0 }) {
                return Err(io::Error::other("ZIP 解析未完整消费已预检的中央目录"));
            }
            open_phase.set(ReadPhase::Unlocked);
            Ok(())
        };
        Ok((
            Self {
                inner: reader,
                layout,
                phase,
                position: 0,
                footer_budget,
            },
            unlock,
        ))
    }
}

impl<R: Read> Read for PreflightedZipReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let phase = self.phase.get();
        let at = self.position;
        let n = match phase {
            ReadPhase::Unlocked => return self.inner.read(buffer),
            ReadPhase::CentralDir { remaining } => {
                let len = remaining.min(buffer.len() as u64) as usize;
                let n = self.inner.read(&mut buffer[..len])?;
                self.phase.set(ReadPhase::CentralDir {
                    remaining: remaining - n as u64,
                });
                n
            }
            ReadPhase::FindFooter { .. } | ReadPhase::Footer { .. } => {
                let len = self
                    .layout
                    .file_len
                    .saturating_sub(at)
                    .min(buffer.len() as u64) as usize;
                if len as u64 > self.footer_budget {
                    return Err(io::Error::other("ZIP 尾部解析超出读取预算"));
                }
                let buffer = &mut buffer[..len];
                let n = match phase {
                    ReadPhase::FindFooter { seen } => {
                        // 尾部搜索只看见预检选中的签名。选中后，注释按原字节读取。
                        let found =
                            mask_except_signature(buffer, at, self.layout.eocd_offset, EOCD_SIG);
                        self.phase.set(ReadPhase::FindFooter {
                            seen: seen || found,
                        });
                        len
                    }
                    _ if at < self.layout.cd_end => {
                        // ZIP32 的第一趟四字节探测只需要预检确认的 CDFH 签名。
                        mask_except_signature(buffer, at, self.layout.cd_offset, CD_ENTRY_SIG);
                        len
                    }
                    _ => self.inner.read(buffer)?,
                };
                self.footer_budget -= n as u64;
                n
            }
        };
        self.position += n as u64;
        Ok(n)
    }
}

impl<R: Seek> Seek for PreflightedZipReader<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        match self.phase.get() {
            ReadPhase::Unlocked => return self.inner.seek(position),
            ReadPhase::CentralDir { .. } => match position {
                SeekFrom::Current(0) => return Ok(self.position),
                SeekFrom::Start(pos) if pos == self.position => return Ok(pos),
                _ => return Err(io::Error::other("ZIP 中央目录解析禁止回溯或跳转")),
            },
            ReadPhase::FindFooter { seen } => {
                let pos = match position {
                    SeekFrom::End(0) => self.layout.file_len,
                    SeekFrom::Start(pos) if pos <= self.layout.file_len => pos,
                    _ => return Err(io::Error::other("ZIP 尾部搜索定位越界")),
                };
                if seen && pos == self.layout.eocd_offset {
                    self.inner.seek(SeekFrom::Start(pos))?;
                    self.phase.set(ReadPhase::Footer {
                        probe_zip32: self.layout.cd_end == self.layout.eocd_offset
                            && self.layout.total_entries != 0,
                    });
                }
                self.position = pos;
            }
            ReadPhase::Footer { probe_zip32 } => {
                let SeekFrom::Start(pos) = position else {
                    return Err(io::Error::other("ZIP 尾部解析定位越界"));
                };
                if pos == self.layout.cd_offset {
                    // 空 ZIP64 的 Record 与空目录同址。解析完 Record 后才锁定目录。
                    let probing_empty_zip64 = self.layout.cd_size == 0
                        && self.layout.cd_end < self.layout.eocd_offset
                        && self.position != self.layout.eocd_offset - ZIP64_LOCATOR_LEN as u64;
                    if probe_zip32 {
                        self.phase.set(ReadPhase::Footer { probe_zip32: false });
                        self.position = pos;
                        return Ok(pos);
                    }
                    if !probing_empty_zip64 {
                        self.position = self.inner.seek(SeekFrom::Start(pos))?;
                        self.phase.set(ReadPhase::CentralDir {
                            remaining: self.layout.cd_size,
                        });
                        return Ok(self.position);
                    }
                } else if !(self.layout.cd_end..=self.layout.file_len).contains(&pos) {
                    return Err(io::Error::other("ZIP 尾部解析定位越界"));
                }
                self.position = self.inner.seek(SeekFrom::Start(pos))?;
            }
        }
        Ok(self.position)
    }
}

fn mask_except_signature(buffer: &mut [u8], at: u64, offset: u64, signature: [u8; 4]) -> bool {
    buffer.fill(0);
    let start = at.max(offset);
    let end = (at + buffer.len() as u64).min(offset + signature.len() as u64);
    if start >= end {
        return false;
    }
    buffer[(start - at) as usize..(end - at) as usize]
        .copy_from_slice(&signature[(start - offset) as usize..(end - offset) as usize]);
    // 仅当完整 4 字节签名落入本次读取窗口时才视为已发现，防止跨 2048B 窗尾部分重叠提前解锁 Footer
    start == offset && end == offset + signature.len() as u64
}
