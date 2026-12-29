//! PE32+（64 位 Windows 可执行文件）头部与导入表（Import Directory Table）静态解析校验工具（仅供单元测试使用）。

#[derive(Debug, Clone)]
pub struct PeInspection {
    pub subsystem: u16,
    pub imported_dlls: Vec<String>,
}

/// Windows GUI 子系统常量（`IMAGE_SUBSYSTEM_WINDOWS_GUI`），确保进程启动零控制台黑框。
pub const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;

/// 解析 64 位 PE 可执行文件的 Subsystem 字段及全部静态导入 DLL 列表。
pub fn inspect_pe64_binary(bytes: &[u8]) -> Result<PeInspection, String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err("不是有效的 DOS MZ 可执行文件头".to_string());
    }

    let pe_offset = read_u32_le(bytes, 0x3C)? as usize;
    if pe_offset + 24 > bytes.len() || &bytes[pe_offset..pe_offset + 4] != b"PE\0\0" {
        return Err("未找到有效的 PE\\0\\0 签名头".to_string());
    }

    let coff_offset = pe_offset + 4;
    let num_sections = read_u16_le(bytes, coff_offset + 2)? as usize;
    let size_of_optional_header = read_u16_le(bytes, coff_offset + 16)? as usize;

    let opt_offset = coff_offset + 20;
    if opt_offset + size_of_optional_header > bytes.len() {
        return Err("OptionalHeader 超出文件边界".to_string());
    }

    let magic = read_u16_le(bytes, opt_offset)?;
    if magic != 0x020B {
        return Err(format!(
            "期望 PE32+ (0x020B) 格式，实际 Magic=0x{:04X}",
            magic
        ));
    }

    // PE32+ OptionalHeader 中 Subsystem 位于偏移 68，NumberOfRvaAndSizes 位于偏移 108，DataDirectory 位于偏移 112
    let subsystem = read_u16_le(bytes, opt_offset + 68)?;
    let num_data_dirs = read_u32_le(bytes, opt_offset + 108)? as usize;

    let sections_offset = opt_offset + size_of_optional_header;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let sec_off = sections_offset + i * 40;
        if sec_off + 40 > bytes.len() {
            return Err("节表（Section Header）超出文件边界".to_string());
        }
        let virtual_size = read_u32_le(bytes, sec_off + 8)?;
        let virtual_address = read_u32_le(bytes, sec_off + 12)?;
        let size_of_raw_data = read_u32_le(bytes, sec_off + 16)?;
        let pointer_to_raw_data = read_u32_le(bytes, sec_off + 20)?;
        sections.push(SectionRange {
            virtual_address,
            virtual_span: virtual_size.max(size_of_raw_data),
            size_of_raw_data,
            pointer_to_raw_data,
        });
    }

    let mut imported_dlls = Vec::new();
    // DataDirectory[1] 为 IMAGE_DIRECTORY_ENTRY_IMPORT（偏移 = 112 + 1 * 8 = 120）
    if num_data_dirs > 1 {
        let import_rva = read_u32_le(bytes, opt_offset + 120)?;
        let import_size = read_u32_le(bytes, opt_offset + 124)?;
        if import_rva != 0 && import_size != 0 {
            let mut desc_file_off = rva_to_file_offset(import_rva, &sections)
                .ok_or_else(|| format!("无法将导入表 RVA 0x{:X} 映射为文件偏移", import_rva))?;

            loop {
                if desc_file_off + 20 > bytes.len() {
                    return Err("IMAGE_IMPORT_DESCRIPTOR 超出文件边界".to_string());
                }
                let orig_first_thunk = read_u32_le(bytes, desc_file_off)?;
                let name_rva = read_u32_le(bytes, desc_file_off + 12)?;
                let first_thunk = read_u32_le(bytes, desc_file_off + 16)?;

                // 全零描述符代表导入表结束
                if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
                    break;
                }

                if name_rva != 0 {
                    let name_off = rva_to_file_offset(name_rva, &sections).ok_or_else(|| {
                        format!("无法将导入 DLL 名称 RVA 0x{:X} 映射为文件偏移", name_rva)
                    })?;
                    let dll_name = read_c_string(bytes, name_off)?;
                    imported_dlls.push(dll_name);
                }

                desc_file_off += 20;
            }
        }
    }

    Ok(PeInspection {
        subsystem,
        imported_dlls,
    })
}

/// 检查二进制中是否包含指定的 ASCII 子串（大小写不敏感）。
pub fn contains_ascii_case_insensitive(haystack: &[u8], needle: &str) -> bool {
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() || haystack.len() < needle_bytes.len() {
        return false;
    }
    haystack
        .windows(needle_bytes.len())
        .any(|win| win.eq_ignore_ascii_case(needle_bytes))
}

#[derive(Debug, Clone, Copy)]
struct SectionRange {
    virtual_address: u32,
    virtual_span: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

fn rva_to_file_offset(rva: u32, sections: &[SectionRange]) -> Option<usize> {
    for sec in sections {
        let end_va = sec.virtual_address.saturating_add(sec.virtual_span);
        if rva >= sec.virtual_address && rva < end_va {
            let delta = rva - sec.virtual_address;
            if delta < sec.size_of_raw_data {
                return Some((sec.pointer_to_raw_data + delta) as usize);
            }
        }
    }
    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, String> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| format!("读取 u16 越界（offset={}）", offset))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| format!("读取 u32 越界（offset={}）", offset))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_c_string(bytes: &[u8], offset: usize) -> Result<String, String> {
    if offset >= bytes.len() {
        return Err(format!("读取 C 字符串偏移越界（offset={}）", offset));
    }
    let tail = &bytes[offset..];
    let nul_pos = tail
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("偏移 {} 处的导入 DLL 名称缺少结尾 NUL 字节", offset))?;
    Ok(String::from_utf8_lossy(&tail[..nul_pos]).into_owned())
}
