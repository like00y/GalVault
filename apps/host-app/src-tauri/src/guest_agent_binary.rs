use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// 构建与运行时共用的 PE 头校验，只读取固定长度的头部。
pub(super) fn validate_guest_agent_binary(path: &Path) -> Result<(), String> {
    check_pe_header(path).map_err(|e| {
        format!(
            "拒绝沙盒守护程序 {}：{e}。请运行 scripts/build-guest-agent.ps1 重新构建",
            path.display()
        )
    })
}

fn check_pe_header(path: &Path) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "文件为占位文件或缺少有效 Windows PE 可执行文件头",
        )
    };
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    if size < 512 {
        return Err(invalid());
    }

    let mut dos_header = [0; 64];
    file.read_exact(&mut dos_header)?;
    let pe_offset = u64::from(u32::from_le_bytes(dos_header[60..64].try_into().unwrap()));
    let mut pe_header = [0; 26];
    if &dos_header[..2] != b"MZ"
        || pe_offset < dos_header.len() as u64
        || pe_offset + pe_header.len() as u64 > size
    {
        return Err(invalid());
    }

    file.seek(SeekFrom::Start(pe_offset))?;
    file.read_exact(&mut pe_header)?;
    let sections = u64::from(u16::from_le_bytes([pe_header[6], pe_header[7]]));
    let optional_size = u64::from(u16::from_le_bytes([pe_header[20], pe_header[21]]));
    let characteristics = u16::from_le_bytes([pe_header[22], pe_header[23]]);
    let min_optional_size = match u16::from_le_bytes([pe_header[24], pe_header[25]]) {
        0x10b => 96,  // PE32
        0x20b => 112, // PE32+
        _ => return Err(invalid()),
    };
    if &pe_header[..4] != b"PE\0\0"
        || sections == 0
        || characteristics & 0x0002 == 0 // IMAGE_FILE_EXECUTABLE_IMAGE
        || characteristics & 0x2000 != 0 // IMAGE_FILE_DLL
        || optional_size < min_optional_size
        || pe_offset + 24 + optional_size + sections * 40 > size
    {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_placeholders_and_non_pe_files_and_accepts_a_real_pe() {
        let fixture =
            std::env::temp_dir().join(format!("galvault-agent-pe-{}.exe", uuid::Uuid::new_v4()));
        let mut invalid_offset = vec![0; 512];
        invalid_offset[..2].copy_from_slice(b"MZ");
        invalid_offset[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        let failures: Vec<_> = [
            &b"MZ-DEV-PLACEHOLDER"[..],
            &[b'x'; 1024],
            invalid_offset.as_slice(),
        ]
        .into_iter()
        .map(|bytes| {
            fs::write(&fixture, bytes).unwrap();
            validate_guest_agent_binary(&fixture)
        })
        .collect();
        fs::remove_file(fixture).unwrap();

        for failure in failures {
            assert!(failure.unwrap_err().contains("有效 Windows PE"));
        }
        validate_guest_agent_binary(&std::env::current_exe().unwrap()).unwrap();
    }
}
