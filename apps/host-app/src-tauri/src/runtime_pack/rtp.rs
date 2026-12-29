//! 离线 RTP 只读验收。目录探测和注册表映射必须使用同一个素材根。

use std::fs::File;
use std::io::Read;
use std::path::Path;

use galvault_core::RuntimeModuleId;
use galvault_core::pe::PeArchitecture;
use galvault_core::runtime_layout::find_rtp_root;

use super::{RuntimeFileDigest, RuntimeVerificationState};

pub(super) fn validate_output(
    module_dir: &Path,
    module: RuntimeModuleId,
    files: &[RuntimeFileDigest],
    state: RuntimeVerificationState,
) -> Result<(), String> {
    if !module.is_rpg_maker_rtp() {
        return Ok(());
    }
    let root =
        find_rtp_root(module_dir).ok_or("RTP 产物缺少客体可识别的素材目录，无法注册运行库")?;
    if state != RuntimeVerificationState::UnverifiedLocal {
        return Ok(());
    }
    for file in files {
        let path = module_dir.join(&file.relative_path);
        let relative = path.strip_prefix(&root).ok();
        // 注册表目录可能带外层包装，系统目录收回的 RGSS 则会放在模块顶层。
        let allowed = if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
        {
            let at_root = path.parent() == Some(module_dir)
                || relative.and_then(Path::parent).is_some_and(|p| {
                    p.as_os_str().is_empty() || p.as_os_str().eq_ignore_ascii_case("System")
                });
            at_root && is_rgss_library(&path)
        } else {
            relative.is_some_and(|rel| is_resource(module, rel, &path))
        };
        if !allowed {
            return Err(format!(
                "本地未验证 RTP 产物不符合目录、文件名或文件头要求：{:?}",
                file.relative_path
            ));
        }
    }
    Ok(())
}

fn is_rgss_library(path: &Path) -> bool {
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = stem.to_ascii_lowercase();
    let Some(version) = lower.strip_prefix("rgss") else {
        return false;
    };
    // 兼容 RGSS.dll、RGSS102E.dll、RGSS202J.dll 和 RGSS301.dll 等标准名称。
    let digits = version.strip_suffix(['e', 'j']).unwrap_or(version);
    (version.is_empty() || matches!(digits.as_bytes(), [b'1'..=b'3', b'0'..=b'9', b'0'..=b'9']))
        && matches!(PeArchitecture::from_dll_file(path), Ok(PeArchitecture::X86))
}

fn is_resource(module: RuntimeModuleId, relative: &Path, path: &Path) -> bool {
    let lower = relative
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let Some((category, rest)) = lower.split_once('/') else {
        return false;
    };
    let Some((stem, ext)) = rest.rsplit_once('.') else {
        return false;
    };
    // 只读取短文件头，不解析图片、音频或 Ruby 对象，也不加载任何库。
    let mut header = [0; 16];
    let Ok(n) = File::open(path).and_then(|mut file| file.read(&mut header)) else {
        return false;
    };
    let bytes = &header[..n];
    match (category, ext) {
        ("graphics", "png") => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        ("graphics", "jpg" | "jpeg") => bytes.starts_with(b"\xff\xd8\xff"),
        ("graphics", "bmp") => bytes.starts_with(b"BM"),
        ("audio", "ogg") => bytes.starts_with(b"OggS"),
        ("audio", "wav") => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE"),
        ("audio", "mid" | "midi") => bytes.starts_with(b"MThd"),
        ("audio", "mp3") => bytes.starts_with(b"ID3") || matches!(bytes, [0xff, 0xe0..=0xff, ..]),
        ("audio", "wma") => bytes.starts_with(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"),
        ("fonts", "ttf" | "otf" | "ttc") => {
            bytes.starts_with(b"\0\x01\0\0")
                || bytes.starts_with(b"OTTO")
                || bytes.starts_with(b"ttcf")
        }
        ("data", _) => {
            let format = matches!(
                (module, ext),
                (RuntimeModuleId::RpgMakerXpRtp, "rxdata")
                    | (RuntimeModuleId::RpgMakerVxRtp, "rvdata")
                    | (RuntimeModuleId::RpgMakerVxAceRtp, "rvdata2")
            );
            // 不放行脚本集合或任意同后缀二进制。
            let standard = matches!(
                stem,
                "actors"
                    | "animations"
                    | "armors"
                    | "classes"
                    | "commonevents"
                    | "enemies"
                    | "items"
                    | "mapinfos"
                    | "skills"
                    | "states"
                    | "system"
                    | "tilesets"
                    | "troops"
                    | "weapons"
            ) || stem
                .strip_prefix("map")
                .is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()));
            format && standard && bytes.starts_with(b"\x04\x08")
        }
        _ => false,
    }
}
