//! 读取 Windows PE 的 COFF Machine 字段。

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArchitecture {
    X86,
    X64,
}

impl PeArchitecture {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::read(&mut File::open(path)?)
    }

    /// 只读核对 COFF 的 DLL 标志，避免将改名的普通程序当成运行库。
    pub fn from_dll_file(path: &Path) -> io::Result<Self> {
        let (arch, flags) = Self::read_coff(&mut File::open(path)?)?;
        if flags & 0x2000 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "缺少 PE 动态库标志",
            ));
        }
        Ok(arch)
    }

    pub const fn subdir(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
        }
    }

    fn read(reader: &mut (impl Read + Seek)) -> io::Result<Self> {
        Self::read_coff(reader).map(|(arch, _)| arch)
    }

    fn read_coff(reader: &mut (impl Read + Seek)) -> io::Result<(Self, u16)> {
        let mut dos_header = [0; 64];
        reader.read_exact(&mut dos_header)?;
        if &dos_header[..2] != b"MZ" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "缺少 MZ 签名"));
        }
        let offset = i32::from_le_bytes(dos_header[60..64].try_into().unwrap());
        if offset < dos_header.len() as i32 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "PE 头偏移无效"));
        }
        reader.seek(SeekFrom::Start(offset as u64))?;
        let mut coff_header = [0; 24];
        reader.read_exact(&mut coff_header)?;
        if &coff_header[..4] != b"PE\0\0" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "缺少 PE 签名"));
        }
        let arch = match u16::from_le_bytes([coff_header[4], coff_header[5]]) {
            0x014c => Self::X86,
            0x8664 => Self::X64,
            machine => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("不支持的 PE Machine 0x{machine:04X}"),
                ));
            }
        };
        Ok((arch, u16::from_le_bytes([coff_header[22], coff_header[23]])))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn pe_header(machine: u16) -> [u8; 88] {
        let mut bytes = [0; 88];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&machine.to_le_bytes());
        bytes
    }

    #[test]
    fn identifies_x86_and_x64_machine() {
        for (machine, arch) in [(0x014c, PeArchitecture::X86), (0x8664, PeArchitecture::X64)] {
            assert_eq!(
                PeArchitecture::read(&mut Cursor::new(pe_header(machine))).unwrap(),
                arch
            );
        }
    }

    #[test]
    fn rejects_unsupported_and_invalid_pe_headers() {
        let mut invalid_mz = pe_header(0x014c);
        invalid_mz[0] = 0;
        let mut invalid_signature = pe_header(0x014c);
        invalid_signature[64] = 0;
        let mut invalid_offset = pe_header(0x014c);
        invalid_offset[60] = 0;
        for bytes in [
            pe_header(0xaa64).as_slice(),
            &pe_header(0x014c)[..70],
            &invalid_mz,
            &invalid_signature,
            &invalid_offset,
        ] {
            assert!(PeArchitecture::read(&mut Cursor::new(bytes)).is_err());
        }
    }
}
