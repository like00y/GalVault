//! 导入来源、同组分卷和安装参数解析，以及隔离暂存目录的静态候选扫描。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use galvault_core::protocol::{validate_installer_args, validate_seven_zip_password};
use galvault_core::{
    ALLOWED_ARCHIVE_FORMAT_HINTS, ensure_child_path, ensure_no_reparse_points_in_path,
    ensure_not_reparse_point, is_reparse_point_meta, normalize_host_path,
    validate_safe_relative_path,
};
use serde::{Deserialize, Serialize};
use windows::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

use super::staging::{STAGE_META_FILE_NAME, validate_staging_id};

mod signature;
#[cfg(test)]
mod tests;

/// 第一阶段：断网沙盒全隔离拆包/安装暂存请求 DTO（`camelCase` JSON 契约）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StageIsolatedImportRequest {
    pub source_path: String,
    pub password: Option<String>,
    pub installer_args: Vec<String>,
}

impl StageIsolatedImportRequest {
    pub(super) fn validate_args(&self) -> Result<(), String> {
        validate_archive_password(self.password.as_deref())?;
        validate_installer_args(Path::new(self.source_path.trim()), &self.installer_args)
            .map_err(|e| format!("安装参数不合法：{e}"))
    }
}

/// 两种来源都沿用协议层的 7-Zip 双引号与控制字符校验。
pub(super) fn validate_archive_password(password: Option<&str>) -> Result<(), String> {
    password.map_or(Ok(()), validate_seven_zip_password)
}

fn deserialize_installer_args<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum InstallerArgs {
        Text(String),
        List(Vec<String>),
    }
    match InstallerArgs::deserialize(deserializer)? {
        InstallerArgs::Text(text) => split_installer_args(&text).map_err(serde::de::Error::custom),
        InstallerArgs::List(args) => Ok(args),
    }
}

impl<'de> Deserialize<'de> for StageIsolatedImportRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Request {
            source_path: String,
            password: Option<String>,
            #[serde(default, deserialize_with = "deserialize_installer_args")]
            installer_args: Vec<String>,
        }
        let input = Request::deserialize(deserializer)?;
        let request = Self {
            source_path: input.source_path,
            password: input.password,
            installer_args: input.installer_args,
        };
        request.validate_args().map_err(D::Error::custom)?;
        Ok(request)
    }
}

/// 用户明确选定的暂存区内层文件。本层密码和安装参数不从上层继承。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContinueIsolatedImportRequest {
    pub staging_id: String,
    pub relative_path: String,
    pub action_kind: NestedRelayActionKind,
    pub password: Option<String>,
    pub installer_args: Vec<String>,
}

impl ContinueIsolatedImportRequest {
    pub(super) fn validate_args(&self) -> Result<PathBuf, String> {
        validate_staging_id(&self.staging_id)?;
        let relative = validate_safe_relative_path(&self.relative_path)
            .map_err(|e| format!("接力文件相对路径不合法：{e}"))?;
        validate_archive_password(self.password.as_deref())?;
        match self.action_kind {
            NestedRelayActionKind::ExtractArchive => {
                if !self.installer_args.is_empty() {
                    return Err("接力解压不能携带安装参数".into());
                }
            }
            NestedRelayActionKind::RunInstaller => {
                if self.password.as_deref().is_some_and(|s| !s.is_empty()) {
                    return Err("接力安装不能携带解压密码".into());
                }
                validate_installer_args(Path::new(&self.relative_path), &self.installer_args)
                    .map_err(|e| format!("安装参数不合法：{e}"))?;
            }
        }
        Ok(relative)
    }
}

impl<'de> Deserialize<'de> for ContinueIsolatedImportRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Request {
            staging_id: String,
            relative_path: String,
            action_kind: NestedRelayActionKind,
            password: Option<String>,
            #[serde(default, deserialize_with = "deserialize_installer_args")]
            installer_args: Vec<String>,
        }
        let input = Request::deserialize(deserializer)?;
        let request = Self {
            staging_id: input.staging_id,
            relative_path: input.relative_path,
            action_kind: input.action_kind,
            password: input.password,
            installer_args: input.installer_args,
        };
        request.validate_args().map_err(D::Error::custom)?;
        Ok(request)
    }
}

pub(super) fn parse_patch_installer_args(
    installer_path: &Path,
    text: &str,
) -> Result<Vec<String>, String> {
    let installer_args = split_installer_args(text)?;
    // 协议通过 split_msi_property 识别 MSI 属性并校验其中的 Tab。
    validate_installer_args(installer_path, &installer_args)
        .map_err(|e| format!("补丁安装器参数不合法：{e}"))?;
    Ok(installer_args)
}

fn split_installer_args(text: &str) -> Result<Vec<String>, String> {
    // 控制字符必须留给协议校验。其中未引用的 Tab 是 Windows 命令行分隔符。
    let is_separator = |ch: char| matches!(ch, ' ' | '\t');
    let mut chars = text.chars().peekable();
    let mut args = Vec::new();
    while chars.peek().is_some() {
        if chars.next_if(|ch| is_separator(*ch)).is_some() {
            continue;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while let Some(&ch) = chars.peek() {
            if !quoted && is_separator(ch) {
                break;
            }
            let mut slashes = 0;
            while chars.next_if_eq(&'\\').is_some() {
                slashes += 1;
            }
            if chars.next_if_eq(&'"').is_some() {
                arg.extend(std::iter::repeat_n('\\', slashes / 2));
                if slashes % 2 != 0 || (quoted && chars.next_if_eq(&'"').is_some()) {
                    arg.push('"');
                } else {
                    quoted = !quoted;
                }
            } else {
                arg.extend(std::iter::repeat_n('\\', slashes));
                if let Some(c) = chars.next_if(|c| quoted || !is_separator(*c)) {
                    arg.push(c);
                }
            }
        }
        if quoted {
            return Err("安装参数中存在未闭合的双引号".to_string());
        }
        args.push(arg);
    }
    Ok(args)
}

#[cfg(test)]
#[test]
fn relay_request_validates_action_and_parses_both_installer_arg_forms() {
    use serde_json::json;
    let parse = |value| serde_json::from_value::<ContinueIsolatedImportRequest>(value);
    let installer = json!({
        "stagingId": "test-stage", "relativePath": "安装/setup.exe",
        "actionKind": "runInstaller", "password": "",
        "installerArgs": "/S /D=\"游戏 目录\""
    });
    let decoded = parse(installer.clone()).unwrap();
    assert_eq!(decoded.installer_args, ["/S", "/D=游戏 目录"]);
    assert_eq!(
        parse(serde_json::to_value(&decoded).unwrap()).unwrap(),
        decoded
    );
    let archive = json!({
        "stagingId": "test-stage", "relativePath": "inner.zip", "actionKind": "extractArchive"
    });
    assert!(parse(archive.clone()).unwrap().installer_args.is_empty());
    for (base, key, value, expected) in [
        (&archive, "stagingId", json!("../外部"), "标识符"),
        (&archive, "relativePath", json!(r"..\越界.zip"), "相对路径"),
        (&archive, "password", json!("非法\n密码"), "控制字符"),
        (&archive, "installerArgs", json!(["/S"]), "安装参数"),
        (&installer, "password", json!(" "), "解压密码"),
        (&installer, "installerArgs", json!("\"未闭合"), "未闭合"),
        (&installer, "installerArgs", json!(["/S\n"]), "控制字符"),
    ] {
        let mut input = base.clone();
        input[key] = value;
        let error = parse(input).unwrap_err().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[cfg(test)]
#[test]
fn installer_text_preserves_quoted_values_and_rejects_bad_input() {
    let input = r#"/S /D="C:\Program Files\My Game" "" KEY="a\"b" "C:\some path\\""#;
    let decoded: StageIsolatedImportRequest = serde_json::from_value(serde_json::json!({
        "sourcePath": "示例.msi",
        "installerArgs": input
    }))
    .unwrap();
    assert_eq!(
        decoded.installer_args,
        [
            "/S",
            r"/D=C:\Program Files\My Game",
            "",
            "KEY=a\"b",
            r"C:\some path\"
        ]
    );
    assert_eq!(
        split_installer_args(r" /S   C:\unquoted\ ").unwrap(),
        ["/S", r"C:\unquoted\"]
    );
    assert!(
        split_installer_args(r#"/D="未闭合"#)
            .unwrap_err()
            .contains("未闭合")
    );
    assert!(
        serde_json::from_value::<StageIsolatedImportRequest>(serde_json::json!({
            "sourcePath": "示例.exe",
            "installerArgs": "/S\n/quiet"
        }))
        .unwrap_err()
        .to_string()
        .contains("控制字符")
    );
    let legacy: StageIsolatedImportRequest = serde_json::from_value(serde_json::json!({
        "sourcePath": "示例.exe",
        "installerArgs": ["/S", "/D=C:\\Program Files"]
    }))
    .unwrap();
    assert_eq!(legacy.installer_args, ["/S", r"/D=C:\Program Files"]);
}

#[cfg(test)]
#[test]
fn installer_inputs_share_the_same_budget_and_keep_non_ascii_spaces() {
    use serde_json::json;
    let parse = |source: &str, args: serde_json::Value| {
        serde_json::from_value::<StageIsolatedImportRequest>(json!({
            "sourcePath": source, "installerArgs": args
        }))
    };
    let input = "/S\t/D=游戏　目录";
    let expected = ["/S", "/D=游戏　目录"];
    assert_eq!(
        parse("setup.exe", json!(input)).unwrap().installer_args,
        expected
    );
    assert_eq!(
        parse_patch_installer_args(Path::new("fix.exe"), input).unwrap(),
        expected
    );
    for args in [
        vec!["a".to_owned(); 33],
        vec!["a".repeat(513)],
        vec!["界".repeat(410); 5],
    ] {
        for input in [json!(args), json!(args.join(" "))] {
            assert!(parse("setup.exe", input).is_err());
        }
    }
    for input in [json!("NAME=\"甲\t乙\""), json!(["NAME=甲\t乙"])] {
        assert_eq!(
            parse("setup.msi", input.clone()).unwrap().installer_args,
            ["NAME=甲\t乙"]
        );
        assert!(parse("setup.exe", input).is_err());
    }
}

/// 导入源路径静态分类识别结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassifiedImportSource {
    /// 已解压文件夹（走常规文件夹快速入库流）。
    ExtractedFolder {
        folder_path: PathBuf,
        suggested_title: String,
    },
    /// 压缩归档文件或同组多卷分卷包（须经断网沙盒隔离拆包）。
    Archive {
        /// 传给沙盒内解压器的主入口归档（如 `.001` / `.part1.rar` / `.zip` / `.7z`）。
        primary_archive: PathBuf,
        /// 需要一并纯字节流只读拷入隔离输入仓的全部同组分卷文件列表。
        volume_files: Vec<PathBuf>,
        /// 仅扩展名与探测结果不冲突的普通单卷 ZIP 可回退到系统工具。
        requires_seven_zip_format: bool,
        format_hint: Option<String>,
        payload_offset: u64,
        payload_length: Option<u64>,
        suggested_title: String,
    },
    /// Windows 安装向导程序（`setup.exe` 等，须经断网沙盒交互安装）。
    Installer {
        installer_path: PathBuf,
        /// 按名称自动发现的安装器伴随文件，仅供复制，不能据此删除原件。
        companion_files: Vec<PathBuf>,
        suggested_title: String,
    },
}

/// 魔数探测和只读复制都要复核打开的句柄，防止检查后文件被换成重解析点。
pub(super) fn open_import_file(path: &Path) -> Result<(fs::File, fs::Metadata), String> {
    ensure_no_reparse_points_in_path(path).map_err(|e| format!("待导入文件路径不安全：{e}"))?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("读取待导入文件 {path:?} 属性失败：{e}"))?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(format!("只允许导入非重解析点的常规文件：{path:?}"));
    }

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
        .map_err(|e| format!("只读打开待导入文件 {path:?} 失败：{e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("复核文件 {path:?} 属性失败：{e}"))?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(format!("拒绝读取重解析点或非常规文件：{path:?}"));
    }
    Ok((file, meta))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DetectedArchive {
    pub format: &'static str,
    pub payload_offset: u64,
    pub payload_length: Option<u64>,
}

/// 只在分类、准备和复制之间传递，不改变公开分类结果或暂存元数据。
#[derive(Debug, PartialEq, Eq)]
pub(super) struct ProbedSource {
    pub kind: ClassifiedImportSource,
    pub primary: Option<FileSnapshot>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct FileSnapshot {
    pub path: PathBuf,
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl FileSnapshot {
    fn new(path: &Path, meta: &fs::Metadata) -> Self {
        Self {
            path: path.to_owned(),
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }

    pub fn matches(&self, meta: &fs::Metadata) -> bool {
        self.len == meta.len() && self.modified == meta.modified().ok()
    }

    fn verify_after_probe(&self, file: &fs::File) -> Result<(), String> {
        let after = file
            .metadata()
            .map_err(|e| format!("复核探测文件 {:?} 属性失败：{e}", self.path))?;
        if !self.matches(&after) {
            return Err("探测期间源文件发生变化，请重新导入".into());
        }
        Ok(())
    }
}

/// 对真正的分卷只探测主卷起点，禁止把卷内字节当作单卷拼接包。
fn detect_archive_magic(path: &Path) -> Result<Option<&'static str>, String> {
    Ok(probe_archive(path, false)?.0.map(|hit| hit.format))
}

fn valid_tar_header(header: &[u8; 512]) -> bool {
    if !matches!(&header[257..263], b"ustar\0" | b"ustar ") {
        return false;
    }
    let Ok(field) = std::str::from_utf8(&header[148..156]) else {
        return false;
    };
    let digits = field.trim_start_matches(' ').trim_end_matches(['\0', ' ']);
    if !digits.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return false;
    }
    // POSIX/GNU TAR 计算首块无符号字节和时，校验字段按八个空格计。
    let sum = header[..148]
        .iter()
        .chain(&header[156..])
        .map(|&byte| u32::from(byte))
        .sum::<u32>()
        + 8 * u32::from(b' ');
    u32::from_str_radix(digits, 8) == Ok(sum)
}

fn read_archive_magic(
    file: &mut fs::File,
    file_len: u64,
    path: &Path,
) -> Result<Option<&'static str>, String> {
    let mut header = [0; 512];
    let len = file_len.min(header.len() as u64) as usize;
    file.read_exact(&mut header[..len])
        .map_err(|e| format!("读取文件头 {path:?} 失败：{e}"))?;
    match &header[..len] {
        [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, ..] => return Ok(Some("7z")),
        [0x50, 0x4b, 0x03, 0x04, ..]
        | [0x50, 0x4b, 0x05, 0x06, ..]
        | [0x50, 0x4b, 0x07, 0x08, ..] => return Ok(Some("zip")),
        [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00, ..]
        | [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00, ..] => return Ok(Some("rar")),
        _ => {}
    }
    if len == header.len() && valid_tar_header(&header) {
        return Ok(Some("tar"));
    }
    for offset in [0x8001, 0x8801, 0x9001] {
        if file_len < offset + 5 {
            break;
        }
        let mut identifier = [0; 5];
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(&mut identifier))
            .map_err(|e| format!("读取 {path:?} 的 ISO 标识失败：{e}"))?;
        if &identifier == b"CD001" {
            return Ok(Some("iso"));
        }
    }
    Ok(None)
}

pub(crate) fn detect_archive_signature(path: &Path) -> Result<Option<DetectedArchive>, String> {
    Ok(probe_archive(path, true)?.0)
}

fn probe_archive(
    path: &Path,
    allow_embedded: bool,
) -> Result<(Option<DetectedArchive>, FileSnapshot), String> {
    let (mut file, meta) = open_import_file(path)?;
    let before = FileSnapshot::new(path, &meta);
    let result = read_archive_magic(&mut file, meta.len(), path).and_then(|magic| {
        let scan_embedded = allow_embedded
            && !path.extension().is_some_and(|ext| {
                ["exe", "dll", "msi", "sys", "com", "scr", "ocx", "cpl"]
                    .iter()
                    .any(|blocked| ext.eq_ignore_ascii_case(blocked))
            });
        if let Some(format) = magic {
            let payload_length = if format == "zip" && scan_embedded {
                signature::zip_length_at_start(&mut file, meta.len())
                    .map_err(|e| format!("静态读取 ZIP 尾部 {path:?} 失败：{e}"))?
            } else {
                None
            };
            return Ok(Some(DetectedArchive {
                format,
                payload_offset: 0,
                payload_length,
            }));
        }
        if !scan_embedded {
            return Ok(None);
        }
        signature::detect_embedded(&mut file, meta.len())
            .map_err(|e| format!("静态读取拼接归档 {path:?} 失败：{e}"))
    });
    // 即使读取中途被截断，也优先给出明确的重新导入提示。
    before.verify_after_probe(&file)?;
    Ok((result?, before))
}

fn archive_extension(path: &Path) -> Option<&'static str> {
    let ext = path.extension()?.to_str()?;
    ALLOWED_ARCHIVE_FORMAT_HINTS
        .into_iter()
        .find(|fmt| ext.eq_ignore_ascii_case(fmt))
}

/// 顶层和暂存区共用单卷规则。签名缺失时保留标准扩展名，冲突时以签名为准。
fn single_archive_format(
    path: &Path,
    signature: Option<DetectedArchive>,
) -> Option<(DetectedArchive, bool)> {
    let extension = archive_extension(path);
    signature
        .or_else(|| {
            extension.map(|format| DetectedArchive {
                format,
                payload_offset: 0,
                payload_length: None,
            })
        })
        .map(|detected| {
            let disguised = detected.payload_offset > 0 || Some(detected.format) != extension;
            (detected, disguised)
        })
}

/// 静态识别文件夹、安装程序、单卷归档及同目录分卷，拒绝重解析点。
pub fn classify_import_source(path: &Path) -> Result<ClassifiedImportSource, String> {
    Ok(classify_source(path, false)?.kind)
}

pub(super) fn classify_source(
    path: &Path,
    allow_manual_extract: bool,
) -> Result<ProbedSource, String> {
    let raw_lossy = path.to_string_lossy();
    if raw_lossy.trim().is_empty() || raw_lossy.contains('\0') {
        return Err("导入源路径为空或包含非法字符".to_string());
    }
    ensure_no_reparse_points_in_path(path)
        .map_err(|e| format!("导入源路径非法或包含重解析点：{e}"))?;
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("无法访问待导入路径 {:?}：{e}", path))?;
    if is_reparse_point_meta(&meta) {
        return Err(format!(
            "安全拦截：拒绝直接导入符号链接或重解析点路径 {:?}",
            path
        ));
    }

    let normalized = normalize_host_path(path).map_err(|e| format!("规范化导入源路径失败：{e}"))?;
    let path = normalized.as_path();
    if meta.is_dir() {
        let suggested_title = path
            .file_name()
            .map(|n| n.to_string_lossy().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "未命名游戏".to_string());
        return Ok(ProbedSource {
            kind: ClassifiedImportSource::ExtractedFolder {
                folder_path: path.to_path_buf(),
                suggested_title,
            },
            primary: None,
        });
    }

    if !meta.is_file() {
        return Err(format!("路径 {:?} 不是有效的文件夹或常规文件", path));
    }

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("无法提取文件名：{:?}", path))?;
    let lower_name = file_name.to_ascii_lowercase();
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name.as_str(), |(stem, _)| stem);
    let parent_dir = path
        .parent()
        .ok_or_else(|| format!("无法定位文件所在父目录：{:?}", path))?;

    // 1. 识别安装包，仅 EXE 查找 Inno Setup 分卷。
    if lower_name.ends_with(".exe") || lower_name.ends_with(".msi") {
        let suggested_title = derive_installer_title(stem, parent_dir);
        let companion_files = if lower_name.ends_with(".exe") {
            collect_inno_setup_companion_bins(parent_dir, stem)
        } else {
            Vec::new()
        };
        return Ok(ProbedSource {
            kind: ClassifiedImportSource::Installer {
                installer_path: path.to_path_buf(),
                companion_files,
                suggested_title,
            },
            primary: None,
        });
    }

    // 数字卷和两种 RAR 分卷以第一卷为入口，传统 ZIP 以主索引卷为入口。
    if let Some((base, format, _)) = volume_format(&file_name) {
        let (primary_archive, volume_files) = find_volume_group(parent_dir, base, format)?;
        if format.is_split(volume_files.len()) {
            let (_, primary_meta) = open_import_file(&primary_archive)?;
            return Ok(ProbedSource {
                primary: Some(FileSnapshot::new(&primary_archive, &primary_meta)),
                kind: ClassifiedImportSource::Archive {
                    primary_archive,
                    volume_files,
                    requires_seven_zip_format: true,
                    format_hint: None,
                    payload_offset: 0,
                    payload_length: None,
                    suggested_title: clean_archive_stem_title(base),
                },
            });
        }
    }

    let (signature, snapshot) = probe_archive(path, true)?;
    let format = single_archive_format(path, signature);
    let (requires_seven_zip_format, format_hint, payload_offset, payload_length) = match format {
        Some((detected, disguised)) => {
            let force_format =
                disguised || detected.payload_length.is_some() || detected.format == "tar";
            (
                detected.format != "zip" || force_format,
                force_format.then(|| detected.format.to_owned()),
                detected.payload_offset,
                detected.payload_length,
            )
        }
        // 只有受检的接力单文件可在未知格式时交给 7-Zip 自动识别。
        None if allow_manual_extract => (true, None, 0, None),
        None => {
            return Err(format!(
                "不支持的导入文件格式 {:?}（支持已解压文件夹、.zip、.7z、.rar、.iso、.tar、分卷归档及 .exe、.msi 安装程序）",
                file_name
            ));
        }
    };
    Ok(ProbedSource {
        primary: Some(snapshot),
        kind: ClassifiedImportSource::Archive {
            primary_archive: path.to_path_buf(),
            volume_files: vec![path.to_path_buf()],
            requires_seven_zip_format,
            format_hint,
            payload_offset,
            payload_length,
            suggested_title: clean_archive_stem_title(stem),
        },
    })
}

pub(super) fn extract_safe_single_filename(path: &Path) -> Result<String, String> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("无法提取文件名：{:?}", path))?;
    let safe_rel = validate_safe_relative_path(&name)
        .map_err(|e| format!("源文件名 {:?} 包含不安全路径字符：{e}", name))?;
    if safe_rel.components().count() != 1 {
        return Err(format!("源文件名必须为单层文件名：{name:?}"));
    }
    Ok(name)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum VolumeFormat {
    Numeric,
    PartRar,
    LegacyRar,
    Zip,
}

impl VolumeFormat {
    fn is_split(self, count: usize) -> bool {
        count > 1 || matches!(self, Self::Numeric | Self::PartRar)
    }
}

fn decimal_suffix(digits: &str, min_len: usize) -> bool {
    digits.len() >= min_len && digits.bytes().all(|b| b.is_ascii_digit())
}

/// 归组和点击入口共用同一套后缀规则，避免只识别其中一种补零形式。
fn volume_format(name: &str) -> Option<(&str, VolumeFormat, Option<&str>)> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    if decimal_suffix(ext, 2) {
        return Some((stem, VolumeFormat::Numeric, Some(ext)));
    }
    if ext.eq_ignore_ascii_case("rar")
        && let Some((base, part)) = stem.rsplit_once('.')
        && let Some((prefix, digits)) = part.split_at_checked(4)
        && !base.is_empty()
        && prefix.eq_ignore_ascii_case("part")
        && decimal_suffix(digits, 1)
    {
        return Some((base, VolumeFormat::PartRar, Some(digits)));
    }
    if ext.eq_ignore_ascii_case("rar") {
        return Some((stem, VolumeFormat::LegacyRar, None));
    }
    if ext.eq_ignore_ascii_case("zip") {
        return Some((stem, VolumeFormat::Zip, None));
    }
    let (prefix, digits) = ext.split_at_checked(1)?;
    if !decimal_suffix(digits, 2) {
        return None;
    }
    match prefix {
        "r" | "R" => Some((stem, VolumeFormat::LegacyRar, Some(digits))),
        "z" | "Z" if digits.len() <= 3 => Some((stem, VolumeFormat::Zip, Some(digits))),
        _ => None,
    }
}

fn find_volume_group(
    parent_dir: &Path,
    base: &str,
    format: VolumeFormat,
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let entries = fs::read_dir(parent_dir)
        .map_err(|e| format!("读取分卷所在目录 {parent_dir:?} 失败：{e}"))?;
    let mut parts = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("读取分卷目录 {parent_dir:?} 的条目失败：{e}"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some((stem, kind, digits)) = volume_format(name) else {
            continue;
        };
        if kind != format || !stem.eq_ignore_ascii_case(base) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取分卷 {path:?} 元数据失败：{e}"))?;
        if is_reparse_point_meta(&meta) || !meta.is_file() {
            continue;
        }
        parts.push((digits.map(str::to_owned), path));
    }
    collect_volume_group(base, format, parts)
}

/// 只归组已匹配的同目录文件，避免嵌套扫描为每组分卷重新遍历目录。
fn collect_volume_group(
    base: &str,
    format: VolumeFormat,
    parts: Vec<(Option<String>, PathBuf)>,
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let mut primary = None;
    let mut numbered = Vec::new();
    for (digits, path) in parts {
        let Some(digits) = digits else {
            if primary.replace(path).is_some() {
                return Err(format!("分卷归档 {base:?} 存在重复主卷"));
            }
            continue;
        };
        let number = digits
            .parse::<u32>()
            .map_err(|_| format!("分卷编号过大：{path:?}"))?;
        numbered.push((number, path));
    }

    if primary.is_none() {
        match format {
            VolumeFormat::LegacyRar => return Err(format!("旧式 RAR 分卷缺少主卷 {base}.rar")),
            VolumeFormat::Zip => return Err(format!("分卷 ZIP 缺少主索引卷 {base}.zip")),
            _ => {}
        }
    }
    numbered.sort_by_key(|(n, _)| *n);
    let start = if format == VolumeFormat::LegacyRar {
        0
    } else {
        1
    };
    if let Some((n, _)) = numbered.first()
        && *n != start
    {
        return Err(format!(
            "分卷归档 {base:?} 起始卷号应为 {start}，实际为 {n}"
        ));
    }
    for ((prev, left), (next, right)) in numbered.iter().zip(numbered.iter().skip(1)) {
        if prev == next {
            return Err(format!("分卷编号 {prev} 重复：{left:?} 与 {right:?}"));
        }
        if next - prev != 1 {
            return Err(format!("分卷归档 {base:?} 缺少编号为 {} 的分卷", prev + 1));
        }
    }
    let mut files: Vec<_> = numbered.into_iter().map(|(_, path)| path).collect();
    let primary = match primary {
        Some(path) => {
            if format == VolumeFormat::Zip {
                files.push(path.clone());
            } else {
                files.insert(0, path.clone());
            }
            path
        }
        None => files
            .first()
            .cloned()
            .ok_or_else(|| format!("未找到 {base:?} 的起始分卷"))?,
    };
    Ok((primary, files))
}

#[cfg(test)]
#[test]
fn volumes_require_unique_consecutive_numbers_and_their_primary() {
    let root = std::env::temp_dir().join(format!("galvault-volumes-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    let classify = |files: &[&str]| {
        for file in files {
            fs::write(root.join(file), []).unwrap();
        }
        classify_import_source(&root.join(files.last().unwrap()))
    };
    for files in [
        &["a.001", "a.003"][..],
        &["b.part1.rar", "b.part3.rar"],
        &["c.rar", "c.r00", "c.r02"],
        &["d.zip", "d.z01", "d.z03"],
    ] {
        assert!(classify(files).unwrap_err().contains("缺少编号"));
    }
    for files in [
        &["e.001", "e.01"][..],
        &["f.part1.rar", "f.part01.rar"],
        &["g.rar", "g.r00", "g.r000"],
    ] {
        assert!(classify(files).unwrap_err().contains("重复"));
    }
    for files in [&["h.002"][..], &["i.part2.rar"], &["j.rar", "j.r01"]] {
        assert!(classify(files).unwrap_err().contains("起始卷号"));
    }
    assert!(classify(&["k.r00"]).unwrap_err().contains("缺少主卷"));
    for files in [
        &["l.7z.001", "l.7z.002"][..],
        &["m.part01.rar", "m.part02.rar"],
        &["n.rar", "n.r00", "n.r01"],
        &["Story.Part1.zip"],
    ] {
        let ClassifiedImportSource::Archive {
            primary_archive,
            volume_files,
            requires_seven_zip_format,
            ..
        } = classify(files).unwrap()
        else {
            panic!("应识别为归档")
        };
        assert!(primary_archive.ends_with(files[0]));
        assert_eq!(volume_files.len(), files.len());
        assert_eq!(requires_seven_zip_format, files.len() > 1);
    }
    fs::remove_dir_all(&root).unwrap();
    assert!(
        find_volume_group(&root, "a", VolumeFormat::Numeric)
            .unwrap_err()
            .contains("读取分卷")
    );
}

fn inno_bin_parts(name: &str) -> Option<(&str, &str)> {
    let (stem, ext) = name.rsplit_once('.')?;
    let (base, suffix) = stem.rsplit_once('-')?;
    (ext.eq_ignore_ascii_case("bin")
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some((base, suffix))
}

fn collect_inno_setup_companion_bins(parent_dir: &Path, installer_stem: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(parent_dir) else {
        return Vec::new();
    };
    let mut bins = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) || !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if inno_bin_parts(&name).is_some_and(|(stem, _)| stem.eq_ignore_ascii_case(installer_stem))
        {
            bins.push(path);
        }
    }
    bins.sort();
    bins
}

fn clean_archive_stem_title(raw_stem: &str) -> String {
    let mut s = raw_stem.trim();
    for inner_ext in ALLOWED_ARCHIVE_FORMAT_HINTS {
        if let Some((stem, ext)) = s.rsplit_once('.')
            && !stem.is_empty()
            && ext.eq_ignore_ascii_case(inner_ext)
        {
            s = stem.trim();
        }
    }
    if s.is_empty() {
        "新入库游戏".to_string()
    } else {
        s.to_string()
    }
}

fn derive_installer_title(installer_stem: &str, parent_dir: &Path) -> String {
    let trimmed = installer_stem.trim();
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "setup" | "install" | "installer" | "autorun"
    ) {
        if let Some(parent_name) = parent_dir
            .file_name()
            .map(|n| n.to_string_lossy().trim().to_string())
            .filter(|p| {
                !p.is_empty()
                    && !matches!(
                        p.to_ascii_lowercase().as_str(),
                        "downloads" | "desktop" | "temp" | "tmp"
                    )
            })
        {
            return parent_name;
        }
        return "新安装游戏".to_string();
    }

    for suffix in ["_setup", "-setup", " setup", "_installer", "-installer"] {
        if let Some(stem) = lower.strip_suffix(suffix)
            && let Some(stripped) = trimmed.get(..stem.len())
        {
            let stripped = stripped.trim();
            if !stripped.is_empty() {
                return stripped.to_string();
            }
        }
    }

    if trimmed.is_empty() {
        "新安装游戏".to_string()
    } else {
        trimmed.to_string()
    }
}

const MAX_NESTED_SCAN_DEPTH: usize = 4;
const MAX_NESTED_SCAN_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NestedRelayActionKind {
    ExtractArchive,
    RunInstaller,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedImportCandidate {
    pub relative_path: String,
    pub kind: NestedRelayActionKind,
    pub detected_format: Option<String>,
    pub disguised_extension: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedded_offset: Option<u64>,
    pub part_count: usize,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagingFileCandidate {
    pub relative_path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Default)]
pub(super) struct StagingNestedCandidates {
    pub archives: Vec<NestedImportCandidate>,
    pub installers: Vec<NestedImportCandidate>,
}

/// 暂存根为第零层。所有目录共用预算，子目录和元数据文件也计入条目数。
fn visit_staging_directories(
    staging_root: &Path,
    mut visit: impl FnMut(Vec<(PathBuf, u64)>) -> Result<(), String>,
) -> Result<(), String> {
    let mut pending = VecDeque::from([(staging_root.to_path_buf(), 0)]);
    let mut remaining = MAX_NESTED_SCAN_ENTRIES;
    while let Some((dir, depth)) = pending.pop_front() {
        if remaining == 0 {
            break;
        }
        ensure_no_reparse_points_in_path(&dir)
            .map_err(|e| format!("安全拦截：暂存目录路径不安全：{e}"))?;
        let meta = fs::symlink_metadata(&dir)
            .map_err(|e| format!("读取暂存目录 {dir:?} 属性失败：{e}"))?;
        if is_reparse_point_meta(&meta) || !meta.is_dir() {
            return Err(format!("安全拦截：暂存路径为重解析点或不是目录：{dir:?}"));
        }
        let entries = fs::read_dir(&dir).map_err(|e| format!("读取暂存目录 {dir:?} 失败：{e}"))?;
        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for entry in entries.take(remaining) {
            remaining -= 1;
            let path = entry
                .map_err(|e| format!("读取暂存目录项失败：{e}"))?
                .path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("读取暂存目录项 {path:?} 属性失败：{e}"))?;
            if is_reparse_point_meta(&meta) {
                return Err(format!("安全拦截：暂存区中检出重解析点 {path:?}"));
            }
            if meta.is_dir() {
                if depth < MAX_NESTED_SCAN_DEPTH {
                    subdirs.push(path);
                }
            } else if meta.is_file()
                && !path
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case(STAGE_META_FILE_NAME))
            {
                files.push((path, meta.len()));
            }
        }
        visit(files)?;
        subdirs.sort();
        pending.extend(subdirs.into_iter().map(|path| (path, depth + 1)));
    }
    Ok(())
}

pub(super) fn scan_staging_files(staging_root: &Path) -> Result<Vec<StagingFileCandidate>, String> {
    let mut result = Vec::new();
    visit_staging_directories(staging_root, |files| {
        for (path, size_bytes) in files {
            if path.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("msi")
            }) {
                continue;
            }
            result.push(StagingFileCandidate {
                relative_path: nested_relative_path(staging_root, &path)?,
                size_bytes,
            });
        }
        Ok(())
    })?;
    result.sort_by_cached_key(|file| {
        (
            std::cmp::Reverse(file.size_bytes),
            file.relative_path.to_lowercase(),
            file.relative_path.clone(),
        )
    });
    result.truncate(64);
    Ok(result)
}

pub(super) fn scan_staging_nested_candidates(
    staging_root: &Path,
) -> Result<StagingNestedCandidates, String> {
    let mut result = StagingNestedCandidates::default();
    visit_staging_directories(staging_root, |files| {
        result.collect_directory(staging_root, files)
    })?;
    for candidates in [&mut result.archives, &mut result.installers] {
        candidates.sort_by_cached_key(|item| {
            let path = &item.relative_path;
            (
                Path::new(path).components().count(),
                path.to_lowercase(),
                path.clone(),
            )
        });
    }
    Ok(result)
}

fn nested_relative_path(root: &Path, path: &Path) -> Result<String, String> {
    let raw = path
        .strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| format!("无法取得暂存区相对路径：{path:?}"))?;
    let safe = validate_safe_relative_path(raw).map_err(|e| format!("暂存候选路径不安全：{e}"))?;
    Ok(safe.to_string_lossy().into_owned())
}

impl StagingNestedCandidates {
    /// 分卷和伴随文件仅在本目录已扫描的常规文件中查找。
    fn collect_directory(&mut self, root: &Path, files: Vec<(PathBuf, u64)>) -> Result<(), String> {
        let mut groups = HashMap::new();
        let mut bins = HashMap::<String, (usize, u64)>::new();
        let mut singles = Vec::new();
        for (path, size) in files {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| format!("暂存文件名无效：{path:?}"))?;
            if let Some((base, format, digits)) = volume_format(name) {
                let (parts, total) = groups
                    .entry((base.to_ascii_lowercase(), format))
                    .or_insert_with(|| (Vec::new(), 0_u64));
                parts.push((digits.map(str::to_owned), path));
                *total = total.saturating_add(size);
                continue;
            }
            // 顶层复制保留原有宽匹配，嵌套识别只认编号卷，避免 Game-data.bin 误报游戏主程序。
            if let Some((base, suffix)) = inno_bin_parts(name)
                && suffix.starts_with(|ch: char| ch.is_ascii_digit())
            {
                let (count, total) = bins.entry(base.to_ascii_lowercase()).or_default();
                *count += 1;
                *total = total.saturating_add(size);
            }
            singles.push((path, size));
        }

        for ((base, format), (parts, size_bytes)) in groups {
            // 游戏资源也可能带有 .02 等编号。仅跳过编号缺失或重复的组，安全检查错误仍向上传递。
            let Ok((primary, volumes)) = collect_volume_group(&base, format, parts) else {
                continue;
            };
            if !format.is_split(volumes.len()) {
                singles.push((primary, size_bytes));
                continue;
            }
            let detected_format = match format {
                VolumeFormat::Zip => Some("zip"),
                VolumeFormat::PartRar | VolumeFormat::LegacyRar => Some("rar"),
                VolumeFormat::Numeric => match archive_extension(Path::new(&base)) {
                    Some(fmt) => Some(fmt),
                    None => detect_archive_magic(&primary)?,
                },
            };
            // 单个纯数字后缀文件若既无归档内层后缀也无归档魔数（如游戏资源 chapter.01），不误报为内层归档。
            if format == VolumeFormat::Numeric && volumes.len() == 1 && detected_format.is_none() {
                continue;
            }
            self.archives.push(NestedImportCandidate {
                relative_path: nested_relative_path(root, &primary)?,
                kind: NestedRelayActionKind::ExtractArchive,
                detected_format: detected_format.map(str::to_owned),
                disguised_extension: false,
                embedded_offset: None,
                part_count: volumes.len(),
                size_bytes,
            });
        }

        for (path, size) in singles {
            let relative_path = nested_relative_path(root, &path)?;
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if ext == "exe" || ext == "msi" {
                let (count, extra) = if ext == "exe" {
                    let stem = path
                        .file_stem()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_ascii_lowercase();
                    let companions = bins.get(&stem).copied().unwrap_or_default();
                    if !is_nested_installer(&stem, companions.0 > 0) {
                        continue;
                    }
                    companions
                } else {
                    (0, 0)
                };
                self.installers.push(NestedImportCandidate {
                    relative_path,
                    kind: NestedRelayActionKind::RunInstaller,
                    detected_format: Some(ext),
                    disguised_extension: false,
                    embedded_offset: None,
                    part_count: 1 + count,
                    size_bytes: size.saturating_add(extra),
                });
            } else if let Some((detected, disguised_extension)) =
                single_archive_format(&path, detect_archive_signature(&path)?)
            {
                self.archives.push(NestedImportCandidate {
                    relative_path,
                    kind: NestedRelayActionKind::ExtractArchive,
                    detected_format: Some(detected.format.into()),
                    disguised_extension,
                    embedded_offset: (detected.payload_offset > 0)
                        .then_some(detected.payload_offset),
                    part_count: 1,
                    size_bytes: size,
                });
            }
        }
        Ok(())
    }
}

fn is_nested_installer(stem: &str, has_bins: bool) -> bool {
    !is_auxiliary_exe(stem)
        && !stem.starts_with("oalinst")
        && (has_bins
            || stem == "autorun"
            || ["setup", "install", "installer"]
                .iter()
                .any(|part| stem.starts_with(part) || stem.ends_with(part)))
}

pub(crate) fn reject_reparse_points_in_tree(root: &Path) -> Result<(), String> {
    ensure_not_reparse_point(root)
        .map_err(|e| format!("安全拦截：目录根 {:?} 为符号链接或重解析点：{e}", root))?;
    let entries = fs::read_dir(root).map_err(|e| format!("遍历目录 {root:?} 失败：{e}"))?;
    for item in entries {
        let entry = item.map_err(|e| format!("读取目录项失败：{e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("检查路径 {path:?} 元数据失败：{e}"))?;
        if is_reparse_point_meta(&meta) {
            return Err(format!("安全拦截：目录中检出符号链接或重解析点 {:?}", path));
        }
        if meta.is_dir() {
            reject_reparse_points_in_tree(&path)?;
        }
    }
    Ok(())
}

pub(super) fn scan_and_merge_staging_exe_candidates(
    staging_root: &Path,
    suggested_title: &str,
    receipt_candidates: &[String],
) -> Result<Vec<String>, String> {
    ensure_not_reparse_point(staging_root).map_err(|e| {
        format!(
            "安全拦截：待扫描暂存根目录 {:?} 包含重解析点：{e}",
            staging_root
        )
    })?;
    let single_wrapper = detect_single_wrapper_subdir(staging_root);
    // 主程序扫描按路径分量计数，额外计入文件名和可选的包裹目录。
    let max_depth = MAX_NESTED_SCAN_DEPTH + 1 + usize::from(single_wrapper.is_some());
    let preferred_stem_lower = single_wrapper
        .unwrap_or_else(|| suggested_title.to_string())
        .to_ascii_lowercase();

    let mut discovered: Vec<(usize, String)> = Vec::new();
    let mut seen_lower: HashSet<String> = HashSet::new();

    // 1. 先核验并纳入沙盒内 guest-agent 回执上报的候选路径
    for raw_rel in receipt_candidates {
        if let Ok(safe_rel) = validate_safe_relative_path(raw_rel)
            && let Ok(full) = ensure_child_path(staging_root, &staging_root.join(&safe_rel))
            && full.is_file()
        {
            let norm_rel = safe_rel.to_string_lossy().into_owned();
            let depth = safe_rel.components().count();
            if seen_lower.insert(norm_rel.to_ascii_lowercase()) {
                discovered.push((depth, norm_rel));
            }
        }
    }

    // 2. 宿主机侧纯静态补充扫描，确保即使回执省略也能 100% 发现所有候选主程序
    scan_host_exe_recursive(
        staging_root,
        staging_root,
        1,
        max_depth,
        &mut seen_lower,
        &mut discovered,
    )?;

    discovered.sort_by(|(da, ra), (db, rb)| {
        let ka = host_exe_sort_key(*da, ra, &preferred_stem_lower);
        let kb = host_exe_sort_key(*db, rb, &preferred_stem_lower);
        ka.cmp(&kb)
    });

    Ok(discovered.into_iter().map(|(_, r)| r).collect())
}

fn detect_single_wrapper_subdir(root: &Path) -> Option<String> {
    let entries = fs::read_dir(root).ok()?;
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return None;
        }
        if meta.is_dir() {
            dirs.push(name);
        }
    }
    if dirs.len() == 1 {
        dirs.into_iter().next()
    } else {
        None
    }
}

fn scan_host_exe_recursive(
    root: &Path,
    current: &Path,
    depth: usize,
    max_depth: usize,
    seen_lower: &mut HashSet<String>,
    out: &mut Vec<(usize, String)>,
) -> Result<(), String> {
    if depth > max_depth {
        return Ok(());
    }
    let entries = fs::read_dir(current).map_err(|e| format!("读取目录 {:?} 失败：{e}", current))?;
    let mut subdirs = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_dir() {
            if depth < max_depth {
                subdirs.push(path);
            }
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && let Ok(rel) = path.strip_prefix(root)
            && let Ok(safe_rel) = validate_safe_relative_path(&rel.to_string_lossy())
        {
            let norm_str = safe_rel.to_string_lossy().into_owned();
            if seen_lower.insert(norm_str.to_ascii_lowercase()) {
                out.push((depth, norm_str));
            }
        }
    }

    subdirs.sort();
    for sub in subdirs {
        scan_host_exe_recursive(root, &sub, depth + 1, max_depth, seen_lower, out)?;
    }
    Ok(())
}

fn is_auxiliary_exe(stem: &str) -> bool {
    stem.starts_with("unins")
        || stem.starts_with("unitycrashhandler")
        || stem.starts_with("ueprereqsetup")
        || stem.starts_with("ue4prereqsetup")
        || stem.starts_with("vcredist")
        || stem.starts_with("vc_redist")
        || stem.starts_with("dxsetup")
        || stem.starts_with("crashreport")
        || stem.starts_with("crashhandler")
        || stem == "notification_helper"
        || stem == "createdump"
}

fn host_exe_sort_key(
    depth: usize,
    rel_path: &str,
    preferred_stem_lower: &str,
) -> (u8, usize, u8, String) {
    let lower_rel = rel_path.to_ascii_lowercase();
    let file_name = lower_rel.rsplit(['/', '\\']).next().unwrap_or(&lower_rel);
    let stem = file_name.strip_suffix(".exe").unwrap_or(file_name);

    let is_demoted_helper = is_auxiliary_exe(stem)
        || stem == "oalinst"
        || galvault_core::engine_detect::is_updater_path(rel_path);
    let is_secondary_config = matches!(stem, "config" | "settings" | "setup" | "keyconfig");

    let noise_tier = if is_demoted_helper {
        2u8
    } else if is_secondary_config {
        1u8
    } else {
        0u8
    };

    let prefer_rank = if !preferred_stem_lower.is_empty() && stem == preferred_stem_lower {
        0u8
    } else if matches!(
        stem,
        "game" | "start" | "rpg_rt" | "bgi" | "siglusengine" | "play"
    ) {
        1u8
    } else {
        2u8
    };

    (noise_tier, depth, prefer_rank, lower_rel)
}
