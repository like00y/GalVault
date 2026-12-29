//! 官方来源与签名校验、流式下载及运行库文件清理。

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use galvault_core::{
    RuntimeModuleId, VaultLayout, ensure_child_path, ensure_no_reparse_points_under_root,
    ensure_not_reparse_point, is_reparse_point_meta, validate_safe_relative_path,
};
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use windows::Win32::Foundation::{HANDLE, HWND, INVALID_HANDLE_VALUE};
use windows::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA_PROVIDER_FLAGS,
    WINTRUST_DATA_REVOCATION_CHECKS, WINTRUST_DATA_STATE_ACTION, WINTRUST_DATA_UICHOICE,
    WINTRUST_DATA_UICONTEXT, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WinVerifyTrust,
};
use windows::core::{GUID, PCWSTR, PWSTR};

/// 运行库下载与装配实时进度广播的 Tauri 事件名。
pub const EVENT_RUNTIME_DOWNLOAD_PROGRESS: &str = "galvault://runtime-download-progress";

/// 运行库下载与装配实时进度事件 DTO（前后端 `camelCase` 对齐）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeDownloadProgressEvent {
    pub module_id: RuntimeModuleId,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<f32>,
    /// `"downloading"` | `"verifying"` | `"extracting"` | `"completed"`。
    pub phase: String,
}

/// 运行库下载进度回调接收器抽象（解耦 Tauri `AppHandle::emit` 与纯离线单测）。
pub trait RuntimeProgressSink: Send + Sync {
    fn on_progress(&self, event: RuntimeDownloadProgressEvent);
}

/// 微软官方资产预期 Authenticode 叶证书签名者组织主体（X.509 Subject `O=`）。
pub const MICROSOFT_PUBLISHER_ORG: &str = "Microsoft Corporation";

/// 官方下载来源族（用于按来源族严格约束重定向目标主机，防止跨来源族劫持或降级）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadSourceFamily {
    /// 微软官方下载域（`microsoft.com` / `download.microsoft.com` / `builds.dotnet.microsoft.com` / `aka.ms/vs/*`）。
    Microsoft,
    /// GitHub 官方 Releases（精确绑定到白名单内的单个 `owner/repo` 仓库）。
    GitHubRelease(String),
    /// RPG Maker 日本官方 CDN，仅允许 /updata/rtp/ 目录下的单层 ZIP 文件。
    RpgMakerOfficial,
}

/// 流式哈希计算与拷贝使用的缓冲区大小（64 KiB）。
pub(super) const STREAM_BUFFER_BYTES: usize = 64 * 1024;

/// 实时流式下载进度事件的节流推送最小间隔（60ms）。
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(60);

/// 官方来源允许清单中的 GitHub 仓库（全部小写 `owner/repo`）。
const ALLOWED_GITHUB_REPOS: [&str; 6] = [
    "nevcairiel/lavfilters",
    "xupefei/locale-emulator",
    "notofonts/noto-cjk",
    "kcat/openal-soft",
    "ip7z/7zip",
    "adoptium/temurin21-binaries",
];

/// 官方来源允许清单中的微软下载主机名（全部小写）。
const ALLOWED_MICROSOFT_HOSTS: [&str; 5] = [
    "microsoft.com",
    "www.microsoft.com",
    "download.microsoft.com",
    "builds.dotnet.microsoft.com",
    "download.visualstudio.microsoft.com",
];

/// 从安装包提取或导入时必须剔除的危险自启动与脚本扩展名列表（全部小写，不含前导点）。
const DANGEROUS_RUNTIME_SCRIPT_EXTENSIONS: [&str; 15] = [
    "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "wsh", "hta", "scr", "lnk", "pif", "com",
    "msi", "reg",
];

/// 流式分块计算指定文件的小写十六进制 SHA-256 摘要（64 字符）。
pub fn compute_file_sha256_hex(path: &Path) -> Result<String, String> {
    let mut file =
        File::open(path).map_err(|e| format!("打开文件 {:?} 计算 SHA-256 失败：{e}", path))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];

    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("读取文件 {:?} 计算 SHA-256 失败：{e}", path))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

pub(super) fn combine_sha256_digests(digests: &[&str]) -> String {
    if digests.len() == 1 {
        return digests[0].trim().to_ascii_lowercase();
    }
    let mut hasher = Sha256::new();
    for (idx, item) in digests.iter().enumerate() {
        if idx > 0 {
            hasher.update(b"+");
        }
        hasher.update(item.trim().to_ascii_lowercase().as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// 与 Windows SDK `WINTRUST_DATA`（`WTD_CHOICE_FILE` 分支）二进制 ABI 100% 一致的 `#[repr(C)]` 结构。
///
/// 说明：`windows` 0.58 将 `WINTRUST_DATA` 门控在 `Win32_Security_Cryptography` feature 下，
/// 为严守不改动 `Cargo.toml` 的零冲突边界，此处直接按官方 Win32 ABI 声明文件校验结构并传给 `WinVerifyTrust`。
#[repr(C)]
struct WinTrustDataFileRepr {
    cb_struct: u32,
    p_policy_callback_data: *mut core::ffi::c_void,
    p_sip_client_data: *mut core::ffi::c_void,
    dw_ui_choice: WINTRUST_DATA_UICHOICE,
    fdw_revocation_checks: WINTRUST_DATA_REVOCATION_CHECKS,
    dw_union_choice: WINTRUST_DATA_UNION_CHOICE,
    p_file: *mut WINTRUST_FILE_INFO,
    dw_state_action: WINTRUST_DATA_STATE_ACTION,
    h_wvt_state_data: HANDLE,
    pwsz_url_reference: PWSTR,
    dw_prov_flags: WINTRUST_DATA_PROVIDER_FLAGS,
    dw_ui_context: WINTRUST_DATA_UICONTEXT,
    p_signature_settings: *mut core::ffi::c_void,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<WinTrustDataFileRepr>() == 88);

/// Windows SDK `CRYPT_PROVIDER_CERT` 的前两个 ABI 固定字段（`cbStruct` 与叶证书指针 `pCert`）。
#[repr(C)]
struct CryptProviderCertPrefix {
    cb_struct: u32,
    p_cert: *const core::ffi::c_void,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<CryptProviderCertPrefix>() == 16);

/// `CertGetNameStringW`：按指定 OID 提取证书属性（用于精确提取 X.509 Subject Organization `O=`）。
const CERT_NAME_ATTR_TYPE: u32 = 3;

/// `CertGetNameStringW`：提取证书简单显示名（辅助诊断字段）。
const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;

/// X.509 Subject Organization Name OID (`szOID_ORGANIZATION_NAME`)。
const SZ_OID_ORGANIZATION_NAME: &[u8] = b"2.5.4.10\0";

#[allow(unsafe_code)]
#[link(name = "wintrust")]
unsafe extern "system" {
    fn WTHelperProvDataFromStateData(h_state_data: HANDLE) -> *mut core::ffi::c_void;
    fn WTHelperGetProvSignerFromChain(
        p_prov_data: *mut core::ffi::c_void,
        idx_signer: u32,
        f_counter_signer: i32,
        idx_counter_signer: u32,
    ) -> *mut core::ffi::c_void;
    fn WTHelperGetProvCertFromChain(
        p_sgnr: *mut core::ffi::c_void,
        idx_cert: u32,
    ) -> *mut CryptProviderCertPrefix;
}

#[allow(unsafe_code)]
#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertGetNameStringW(
        p_cert_context: *const core::ffi::c_void,
        dw_type: u32,
        dw_flags: u32,
        pv_type_para: *const core::ffi::c_void,
        psz_name_string: *mut u16,
        cch_name_string: u32,
    ) -> u32;
}

/// Authenticode 数字签名及叶证书签名者主体解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticodeVerification {
    /// `WinVerifyTrust == 0`（信任链有效且文件未被篡改）。
    pub trusted: bool,
    /// 叶签名证书 Subject 的组织名称（`O=`，如 `"Microsoft Corporation"`）。
    pub signer_organization: Option<String>,
    /// 叶签名证书的简单显示名（`CN` / 展示名，供诊断与错误提示使用）。
    pub signer_display_name: Option<String>,
}

/// 返回指定运行库组件所绑定的预期 Authenticode 签名发布者组织主体。
///
/// 仅微软官方组件（`VcRedistDx9`、`DotNetXna`）绑定 `"Microsoft Corporation"`；
/// 非微软组件不把任意第三方受信签名当作官方 `Verified` 依据，返回 `None`（依赖清单精确 SHA-256 锁定）。
pub fn expected_authenticode_publisher_for_module(
    module_id: RuntimeModuleId,
) -> Option<&'static str> {
    match module_id {
        RuntimeModuleId::VcRedistDx9 | RuntimeModuleId::DotNetXna => Some(MICROSOFT_PUBLISHER_ORG),
        RuntimeModuleId::LavFilters
        | RuntimeModuleId::LocaleEmulator
        | RuntimeModuleId::NotoCjkJpFonts
        | RuntimeModuleId::OpenAlSoft
        | RuntimeModuleId::SevenZipCli
        | RuntimeModuleId::AdoptiumOpenJdk
        | RuntimeModuleId::RpgMakerXpRtp
        | RuntimeModuleId::RpgMakerVxRtp
        | RuntimeModuleId::RpgMakerVxAceRtp => None,
    }
}

#[allow(unsafe_code)]
unsafe fn extract_cert_name_string_w(
    p_cert: *const core::ffi::c_void,
    dw_type: u32,
    pv_type_para: *const core::ffi::c_void,
) -> Option<String> {
    if p_cert.is_null() {
        return None;
    }
    // SAFETY: `p_cert` 为 `WTHelperGetProvCertFromChain` 返回的同一状态句柄内只读 `PCCERT_CONTEXT`，
    // 在调用 `WTD_STATEACTION_CLOSE` 之前始终有效；首次调用传入 null 缓冲查询所需 UTF-16 字符数（含 NUL）。
    let required_len =
        unsafe { CertGetNameStringW(p_cert, dw_type, 0, pv_type_para, std::ptr::null_mut(), 0) };
    if required_len <= 1 {
        return None;
    }

    let mut buf = vec![0u16; required_len as usize];
    // SAFETY: 缓冲区长度精确等于 `required_len`，且 `p_cert` 与 `pv_type_para` 有效。
    let written = unsafe {
        CertGetNameStringW(
            p_cert,
            dw_type,
            0,
            pv_type_para,
            buf.as_mut_ptr(),
            required_len,
        )
    };
    if written <= 1 {
        return None;
    }

    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let text = String::from_utf16_lossy(&buf[..nul_pos]).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

/// 从 `WinVerifyTrust` 返回的同一 `h_wvt_state_data` 状态句柄中提取签名者叶证书组织主体与显示名（零 TOCTOU）。
#[allow(unsafe_code)]
unsafe fn extract_leaf_signer_from_state_data(
    state_data: HANDLE,
) -> (Option<String>, Option<String>) {
    if state_data.is_invalid() || state_data.0.is_null() {
        return (None, None);
    }
    // SAFETY: `state_data` 是本次 `WTD_STATEACTION_VERIFY` 成功返回的内部状态句柄，尚未关闭。
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return (None, None);
    }
    // SAFETY: `prov_data` 非空，取主签名者（`idxSigner = 0`, `fCounterSigner = FALSE`）。
    let prov_sgnr = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
    if prov_sgnr.is_null() {
        return (None, None);
    }
    // SAFETY: `prov_sgnr` 非空，取证书链底端叶签名证书（`idxCert = 0`）。
    let prov_cert = unsafe { WTHelperGetProvCertFromChain(prov_sgnr, 0) };
    if prov_cert.is_null() {
        return (None, None);
    }
    // SAFETY: `prov_cert` 为 WinTrust 返回的有效 `CRYPT_PROVIDER_CERT` 结构体指针，先核对 `cbStruct` 长度。
    let cert_prefix = unsafe { &*prov_cert };
    if (cert_prefix.cb_struct as usize) < std::mem::size_of::<CryptProviderCertPrefix>()
        || cert_prefix.p_cert.is_null()
    {
        return (None, None);
    }

    // SAFETY: `cert_prefix.p_cert` 为有效的 `PCCERT_CONTEXT`，`SZ_OID_ORGANIZATION_NAME` 以 NUL 结尾。
    let org = unsafe {
        extract_cert_name_string_w(
            cert_prefix.p_cert,
            CERT_NAME_ATTR_TYPE,
            SZ_OID_ORGANIZATION_NAME.as_ptr().cast(),
        )
    };
    let display = unsafe {
        extract_cert_name_string_w(
            cert_prefix.p_cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            std::ptr::null(),
        )
    };
    (org, display)
}

/// 使用 Win32 `WinVerifyTrust` 校验 Authenticode 数字签名，并在同一状态句柄内提取叶签名证书的组织主体（`O=`）。
#[allow(unsafe_code)]
pub fn inspect_authenticode_signature(path: &Path) -> Result<AuthenticodeVerification, String> {
    ensure_not_reparse_point(path)
        .map_err(|e| format!("安全拦截：待校验数字签名路径包含重解析点：{e}"))?;
    if !path.is_file() {
        return Err(format!(
            "待校验数字签名的目标文件不存在或不是常规文件：{:?}",
            path
        ));
    }

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide_path.contains(&0) {
        return Err(format!("待校验文件路径包含非法 NUL 字符：{:?}", path));
    }
    wide_path.push(0);

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        ..Default::default()
    };

    let mut trust_data = WinTrustDataFileRepr {
        cb_struct: std::mem::size_of::<WinTrustDataFileRepr>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: WTD_UI_NONE,
        fdw_revocation_checks: WTD_REVOKE_NONE,
        dw_union_choice: WTD_CHOICE_FILE,
        p_file: &mut file_info,
        dw_state_action: WTD_STATEACTION_VERIFY,
        h_wvt_state_data: HANDLE::default(),
        pwsz_url_reference: PWSTR::null(),
        dw_prov_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dw_ui_context: WINTRUST_DATA_UICONTEXT(0),
        p_signature_settings: std::ptr::null_mut(),
    };

    let mut action_guid: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let non_interactive_hwnd = HWND(INVALID_HANDLE_VALUE.0);

    // SAFETY:
    // 1. `wide_path` 是以 NUL 结尾的有效 UTF-16 缓冲区，在 `WTD_STATEACTION_CLOSE` 完成前始终存活且不移动；
    // 2. `file_info` 与 `trust_data` 均在栈上按 Win32 ABI 精确初始化了 `cbStruct`，且全程无别名并发访问；
    // 3. `WTD_UI_NONE` 配合 `INVALID_HANDLE_VALUE` 保证零弹窗，最后必定执行 `WTD_STATEACTION_CLOSE` 释放状态句柄。
    let verify_status = unsafe {
        WinVerifyTrust(
            non_interactive_hwnd,
            &mut action_guid,
            std::ptr::from_mut(&mut trust_data).cast(),
        )
    };

    let (signer_organization, signer_display_name) = if verify_status == 0 {
        // SAFETY: 必须在 `WTD_STATEACTION_CLOSE` 之前从同一验证状态句柄中提取叶证书主体，避免 TOCTOU。
        unsafe { extract_leaf_signer_from_state_data(trust_data.h_wvt_state_data) }
    } else {
        (None, None)
    };

    trust_data.dw_state_action = WTD_STATEACTION_CLOSE;
    // SAFETY: 释放上一步 `WTD_STATEACTION_VERIFY` 分配的 `h_wvt_state_data` 内部加密上下文句柄。
    let _ = unsafe {
        WinVerifyTrust(
            non_interactive_hwnd,
            &mut action_guid,
            std::ptr::from_mut(&mut trust_data).cast(),
        )
    };

    Ok(AuthenticodeVerification {
        trusted: verify_status == 0,
        signer_organization,
        signer_display_name,
    })
}

/// 校验 `.exe` / `.dll` / `.msi` 的 Authenticode 数字签名并核对叶证书签名者组织主体（`O=`）。
///
/// - 当 `expected_publisher_org` 为 `Some(org)` 时（例如微软资产传 `Some("Microsoft Corporation")`），
///   必须同时满足 `WinVerifyTrust == 0` 且叶证书组织主体大小写不敏感精确等于 `org`；
/// - 当 `expected_publisher_org` 为 `None` 时，要求 `WinVerifyTrust == 0` 且能提取到非空叶证书组织或显示名；
/// - 返回 `Err(...)` 仅表示路径非法、包含重解析点或非普通文件。
pub fn verify_authenticode_signature(
    path: &Path,
    expected_publisher_org: Option<&str>,
) -> Result<bool, String> {
    let info = inspect_authenticode_signature(path)?;
    if !info.trusted {
        return Ok(false);
    }

    match expected_publisher_org {
        Some(expected_org) => {
            let clean_expected = expected_org.trim();
            if clean_expected.is_empty() {
                return Ok(false);
            }
            Ok(info
                .signer_organization
                .as_deref()
                .is_some_and(|org| org.trim().eq_ignore_ascii_case(clean_expected)))
        }
        None => Ok(info.signer_organization.is_some() || info.signer_display_name.is_some()),
    }
}

/// 官方下载直链硬门禁：
/// - 强制 `https://` 协议；
/// - 拦截 `@` 用户信息欺骗、非 443 自定义端口、`\` 反斜杠与 `..` 路径回退绕过；
/// - 主机名与仓库路径前缀必须严格命中 `docs/PRD.md` 第四.4 节的官方来源允许清单。
pub fn validate_official_download_url(url: &str) -> Result<(), String> {
    classify_official_download_source_family(url).map(|_| ())
}

/// 校验官方下载直链并识别其所属的官方来源族（用于按来源族严格约束后续 HTTP 重定向目标）。
pub fn classify_official_download_source_family(url: &str) -> Result<DownloadSourceFamily, String> {
    let parsed = parse_strict_https_url(url)?;

    if ALLOWED_MICROSOFT_HOSTS.contains(&parsed.host_lower.as_str()) {
        if parsed.path.len() <= 1 {
            return Err(format!("微软官方下载链接缺少具体文件路径：{url}"));
        }
        return Ok(DownloadSourceFamily::Microsoft);
    }

    if parsed.host_lower == "aka.ms" {
        let lower_path = parsed.path.to_ascii_lowercase();
        if lower_path.starts_with("/vs/") && parsed.path.len() > 4 {
            return Ok(DownloadSourceFamily::Microsoft);
        }
        return Err(format!("拦截路径不符合 /vs/ 规则的 aka.ms 短链：{url}"));
    }

    if parsed.host_lower == "cdn.tkool.jp" {
        if !url.contains(['?', '#'])
            && let Some(file_name) = parsed.path.strip_prefix("/updata/rtp/")
            && file_name.len() > 4
            && file_name.ends_with(".zip")
            && file_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            && validate_safe_relative_path(file_name)
                .is_ok_and(|path| path.components().count() == 1)
        {
            return Ok(DownloadSourceFamily::RpgMakerOfficial);
        }
        return Err(format!(
            "安全拦截：cdn.tkool.jp 仅允许 /updata/rtp/ 下单段安全文件名的 .zip 直链：{url}"
        ));
    }

    if parsed.host_lower == "github.com" {
        let segments: Vec<&str> = parsed.path.split('/').skip(1).collect();
        if segments.len() >= 6 {
            let repo_key = format!(
                "{}/{}",
                segments[0].to_ascii_lowercase(),
                segments[1].to_ascii_lowercase()
            );
            let is_release_download = segments[2].eq_ignore_ascii_case("releases")
                && segments[3].eq_ignore_ascii_case("download")
                && !segments[4].is_empty()
                && segments[5..].iter().all(|part| !part.is_empty());

            if ALLOWED_GITHUB_REPOS.contains(&repo_key.as_str()) && is_release_download {
                return Ok(DownloadSourceFamily::GitHubRelease(repo_key));
            }
        }
        return Err(format!(
            "拦截未列入官方来源允许清单的 GitHub 仓库或非 Releases 下载路径：{url}"
        ));
    }

    Err(format!(
        "供应链安全硬门禁拦截：域名 {:?} 不在 GalVault 官方来源允许清单内（URL: {url}）",
        parsed.host_lower
    ))
}

struct ParsedHttpsUrl<'a> {
    host_lower: String,
    path: &'a str,
}

fn parse_strict_https_url(url: &str) -> Result<ParsedHttpsUrl<'_>, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed != url {
        return Err(format!("URL 不能为空或携带首尾空白字符：{url:?}"));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("URL 包含控制字符或未编码空格：{url:?}"));
    }

    if !trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
    {
        return Err(format!("供应链安全门禁仅允许 https:// 加密链接：{url}"));
    }
    let rest = &trimmed[8..];

    if !rest.is_ascii() {
        return Err("URL 中的非 ASCII 字符须先进行百分号编码".to_string());
    }
    if rest.contains('\\') {
        return Err(format!("URL 不允许包含反斜杠字符：{url}"));
    }

    let (authority, path_with_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return Err(format!("URL 缺少有效主机名：{url}"));
    }
    if authority.contains('@') {
        return Err(format!("安全门禁拦截携带 '@' 凭证伪造的 URL：{url}"));
    }

    let host = if let Some((h, port)) = authority.rsplit_once(':') {
        if port != "443" {
            return Err(format!("安全门禁拦截非标准 HTTPS 端口（:{port}）：{url}"));
        }
        h
    } else {
        authority
    };

    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err(format!("URL 主机名格式不合法：{url}"));
    }

    let path_only = path_with_query
        .split(['?', '#'])
        .next()
        .unwrap_or(path_with_query);

    let decoded_probe = path_only.to_ascii_lowercase();
    if decoded_probe.contains("%2e")
        || decoded_probe.contains("%2f")
        || decoded_probe.contains("%5c")
    {
        return Err(format!("安全门禁拦截含编码路径穿越序列的 URL：{url}"));
    }

    for seg in path_only.split('/') {
        if seg == "." || seg == ".." {
            return Err(format!("安全门禁拦截含 '.' 或 '..' 路径穿越的 URL：{url}"));
        }
    }

    Ok(ParsedHttpsUrl {
        host_lower: host.to_ascii_lowercase(),
        path: path_only,
    })
}

pub(super) fn validate_official_page_url(url: &str) -> Result<(), String> {
    let parsed = parse_strict_https_url(url)?;
    let host = parsed.host_lower.as_str();
    let allowed = ALLOWED_MICROSOFT_HOSTS.contains(&host)
        || host == "learn.microsoft.com"
        || host == "dotnet.microsoft.com"
        || host == "github.com"
        || host == "tkool.jp"
        || host == "www.tkool.jp"
        || host == "rpgmakerofficial.com"
        || host == "www.rpgmakerofficial.com"
        || host == "rpgmakerweb.com"
        || host == "www.rpgmakerweb.com";

    if !allowed {
        return Err(format!("官方指引页域名不在官方来源允许清单内：{url}"));
    }
    Ok(())
}

/// 按初始官方下载 URL 的来源族严格校验重定向目标 URL：
/// - 微软官方资产仅允许在微软官方下载域内重定向，禁止跳转至 GitHub 或第三方域；
/// - RPG Maker 仅允许重定向至同一日本官方 CDN 目录内的安全 ZIP 直链；
/// - GitHub 官方 Releases 资产仅允许在同一授权仓库的 `/releases/download/...` 或 GitHub Releases 官方 CDN 域内重定向，
///   严禁跨仓库或跨来源族跳转（如 7-Zip 跳往 Adoptium 或微软域）。
pub fn is_allowed_redirect_for_origin(origin_url: &str, target_url: &str) -> bool {
    let Ok(origin_family) = classify_official_download_source_family(origin_url) else {
        return false;
    };
    let Ok(parsed) = parse_strict_https_url(target_url) else {
        return false;
    };
    let host = parsed.host_lower.as_str();

    match origin_family {
        DownloadSourceFamily::RpgMakerOfficial => matches!(
            classify_official_download_source_family(target_url),
            Ok(DownloadSourceFamily::RpgMakerOfficial)
        ),
        DownloadSourceFamily::Microsoft => {
            if parsed.path.len() <= 1 {
                return false;
            }
            if ALLOWED_MICROSOFT_HOSTS.contains(&host) {
                return true;
            }
            if host == "aka.ms" {
                return parsed.path.to_ascii_lowercase().starts_with("/vs/")
                    && parsed.path.len() > 4;
            }
            host.ends_with(".download.microsoft.com")
                || host.ends_with(".visualstudio.microsoft.com")
                || host.ends_with(".msecnd.net")
        }
        DownloadSourceFamily::GitHubRelease(origin_repo) => {
            if host == "github.com" {
                let Ok(DownloadSourceFamily::GitHubRelease(target_repo)) =
                    classify_official_download_source_family(target_url)
                else {
                    return false;
                };
                return target_repo == origin_repo;
            }
            matches!(
                host,
                "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
        }
    }
}

pub(super) fn validate_sha256_hex_format(sha: &str) -> Result<(), String> {
    let trimmed = sha.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "非法的 SHA-256 十六进制字符串（长度须为 64 位十六进制字符）：{sha:?}"
        ));
    }
    Ok(())
}

/// 核验已下载的临时文件（SHA-256 + 可选 Authenticode 数字签名及预期签名者组织主体）；
/// 校验失败时立即尝试删除，主错误中保留本次清理的真实结果。
pub fn verify_downloaded_temp_file(
    temp_file: &Path,
    expected_sha256: Option<&str>,
    require_authenticode: bool,
    expected_publisher_org: Option<&str>,
) -> Result<(String, bool), String> {
    check_downloaded_temp_file(
        temp_file,
        expected_sha256,
        require_authenticode,
        expected_publisher_org,
    )
    .map_err(|reason| match fs::remove_file(temp_file) {
        Ok(()) => format!("{reason}。临时文件已删除"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            format!("{reason}。临时文件已不存在")
        }
        Err(err) => format!(
            "{reason}。临时文件清理失败，残留路径「{}」：{err}",
            temp_file.display()
        ),
    })
}

fn check_downloaded_temp_file(
    temp_file: &Path,
    expected_sha256: Option<&str>,
    require_authenticode: bool,
    expected_publisher_org: Option<&str>,
) -> Result<(String, bool), String> {
    ensure_not_reparse_point(temp_file)
        .map_err(|e| format!("安全拦截：下载临时文件路径检查失败：{e}"))?;
    if let Some(exp) = expected_sha256 {
        validate_sha256_hex_format(exp)?;
    }
    let actual_sha256 = compute_file_sha256_hex(temp_file)?;

    if let Some(expected) = expected_sha256 {
        let normalized_expected = expected.trim().to_ascii_lowercase();
        if actual_sha256 != normalized_expected {
            return Err(format!(
                "SHA-256 校验失败（期望 {normalized_expected}，实际 {actual_sha256}）"
            ));
        }
    }

    let authenticode_verified = if require_authenticode {
        let Some(expected_org) = expected_publisher_org
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "Authenticode 安全配置异常：要求强制验签的资产未指定预期签名发布者组织主体"
                    .to_string(),
            );
        };
        match inspect_authenticode_signature(temp_file) {
            Ok(info) if info.trusted => {
                let matched = info
                    .signer_organization
                    .as_deref()
                    .is_some_and(|org| org.trim().eq_ignore_ascii_case(expected_org));
                if matched {
                    true
                } else {
                    let actual_org = info
                        .signer_organization
                        .as_deref()
                        .or(info.signer_display_name.as_deref())
                        .unwrap_or("<缺失>");
                    return Err(format!(
                        "Authenticode 签名发布者组织主体不匹配（期望 {expected_org:?}，实际 {actual_org:?}）"
                    ));
                }
            }
            Ok(_) => {
                return Err("Authenticode 官方数字签名校验不通过".to_string());
            }
            Err(err) => {
                return Err(format!("执行 Authenticode 数字签名校验出错：{err}"));
            }
        }
    } else if expected_publisher_org.is_some() && has_pe_or_msi_extension(temp_file) {
        verify_authenticode_signature(temp_file, expected_publisher_org).unwrap_or(false)
    } else {
        false
    };

    Ok((actual_sha256, authenticode_verified))
}

/// 网络包获取器抽象（生产环境使用 `ReqwestOfficialFetcher`，测试环境可注入本地零联网 Mock）。
pub trait PackageFetcher: Send + Sync {
    /// 将已通过官方白名单核验的 `url` 流式下载写入 `dest_file`，返回写入总字节数。
    fn fetch_to_path(&self, url: &str, dest_file: &Path) -> Result<u64, String>;

    /// 带实时流式进度回调的下载接口；默认调用 `fetch_to_path` 并在完成后回调一次满进度，保持离线测试替身兼容。
    fn fetch_to_path_with_progress(
        &self,
        url: &str,
        dest_file: &Path,
        on_progress: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<u64, String> {
        let bytes = self.fetch_to_path(url, dest_file)?;
        on_progress(bytes, Some(bytes));
        Ok(bytes)
    }
}

/// 基于 `reqwest::blocking` 与受控 HTTPS 重定向白名单的生产环境官方文件下载器。
pub struct ReqwestOfficialFetcher {
    client: reqwest::blocking::Client,
}

impl std::fmt::Debug for ReqwestOfficialFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqwestOfficialFetcher").finish()
    }
}

impl Default for ReqwestOfficialFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestOfficialFetcher {
    /// 创建带重定向域名门禁与 300 秒超时的官方下载客户端。
    pub fn new() -> Self {
        let redirect_policy = RedirectPolicy::custom(|attempt| {
            if attempt.previous().len() >= 8 {
                return attempt.error("官方下载重定向次数超过安全上限（8 次）");
            }
            let Some(origin_str) = attempt.previous().first().map(|u| u.as_str().to_string())
            else {
                return attempt.error("安全门禁拦截缺少初始官方源的重定向");
            };
            let next_str = attempt.url().as_str().to_string();
            if is_allowed_redirect_for_origin(&origin_str, &next_str) {
                attempt.follow()
            } else {
                attempt.error(format!(
                    "安全门禁拦截跨来源族或向非授信域名的重定向（初始源 {origin_str} -> 目标 {next_str}）"
                ))
            }
        });

        let client = reqwest::blocking::Client::builder()
            .redirect(redirect_policy)
            .timeout(Duration::from_secs(300))
            .user_agent(concat!("GalVault-RuntimePack/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("初始化 ReqwestOfficialFetcher HTTP 客户端失败");

        Self { client }
    }
}

impl PackageFetcher for ReqwestOfficialFetcher {
    fn fetch_to_path(&self, url: &str, dest_file: &Path) -> Result<u64, String> {
        self.fetch_to_path_with_progress(url, dest_file, &mut |_, _| {})
    }

    fn fetch_to_path_with_progress(
        &self,
        url: &str,
        dest_file: &Path,
        on_progress: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<u64, String> {
        validate_official_download_url(url)?;

        let resp = self
            .client
            .get(url)
            .send()
            .map_err(|e| format!("请求官方下载源 {url} 失败：{e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "官方下载源 {url} 返回非成功 HTTP 状态码：{}",
                resp.status()
            ));
        }

        let content_length = resp.content_length().filter(|&len| len > 0);
        save_download_limited(
            resp,
            content_length,
            dest_file,
            super::MAX_SINGLE_ASSET_DOWNLOAD_BYTES,
            on_progress,
        )
    }
}

pub(super) fn check_download_size(bytes: u64, limit: u64) -> Result<(), String> {
    if bytes > limit {
        return Err(format!(
            "单个运行库资产下载大小超过上限（{limit} 字节），已中止下载"
        ));
    }
    Ok(())
}

pub(super) fn save_download_limited(
    mut reader: impl Read,
    content_length: Option<u64>,
    dest_file: &Path,
    limit: u64,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<u64, String> {
    if let Some(len) = content_length {
        check_download_size(len, limit)?;
    }
    let mut out_file = File::create(dest_file)
        .map_err(|e| format!("创建临时下载文件 {:?} 失败：{e}", dest_file))?;
    let result = (|| {
        on_progress(0, content_length);
        let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
        let mut copied: u64 = 0;
        let mut last_emit = Instant::now();

        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("流式读取官方下载响应失败：{e}"))?;
            if n == 0 {
                break;
            }
            copied = copied.saturating_add(n as u64);
            check_download_size(copied, limit)?;
            out_file
                .write_all(&buf[..n])
                .map_err(|e| format!("流式写入临时下载文件失败：{e}"))?;

            if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
                on_progress(copied, content_length);
                last_emit = Instant::now();
            }
        }

        out_file
            .flush()
            .map_err(|e| format!("刷盘临时下载文件失败：{e}"))?;

        on_progress(copied, content_length.or(Some(copied)));
        Ok(copied)
    })();
    drop(out_file);
    result.map_err(|err| match fs::remove_file(dest_file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            format!("{err}，删除临时下载文件 {} 失败：{e}", dest_file.display())
        }
        _ => err,
    })
}

pub(super) fn resolve_module_dir(
    vault: &VaultLayout,
    module_id: RuntimeModuleId,
) -> Result<PathBuf, String> {
    let safe_sub = validate_safe_relative_path(module_id.subdir_name())
        .map_err(|e| format!("运行库子目录路径校验失败：{e}"))?;
    let rt_root = vault.runtime_pack_dir();
    let raw_target = rt_root.join(safe_sub);
    ensure_no_reparse_points_under_root(vault.root(), &raw_target)
        .map_err(|e| format!("运行库目录重解析点校验失败：{e}"))?;
    ensure_child_path(&rt_root, &raw_target).map_err(|e| format!("运行库目录越界校验失败：{e}"))
}

pub(super) const PENDING_UNINSTALL_PREFIX: &str = ".uninstall-";

pub(crate) fn cleanup_pending_uninstalls(vault: &VaultLayout) {
    let root = vault.runtime_pack_dir();
    if ensure_no_reparse_points_under_root(vault.root(), &root).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|name| name.strip_prefix(PENDING_UNINSTALL_PREFIX))
            .and_then(|suffix| {
                Uuid::parse_str(suffix)
                    .ok()
                    .filter(|id| id.to_string() == suffix)
            })
            .is_none()
        {
            continue;
        }
        let path = entry.path();
        if fs::symlink_metadata(&path)
            .is_ok_and(|meta| meta.is_dir() && !is_reparse_point_meta(&meta))
            && let Err(err) = crate::snapshot_manager::remove_dir_all_force(&path)
        {
            eprintln!("清理运行库卸载暂存目录失败：{err}");
        }
    }
}

pub(super) fn ensure_staging_subdir(vault: &VaultLayout, name: &str) -> Result<PathBuf, String> {
    let safe_name =
        validate_safe_relative_path(name).map_err(|e| format!("暂存子目录名称不安全：{e}"))?;
    let rt_root = vault.runtime_pack_dir();
    let raw_staging_root = rt_root.join(".staging");
    let raw_target = raw_staging_root.join(&safe_name);
    ensure_no_reparse_points_under_root(vault.root(), &raw_target)
        .map_err(|e| format!("暂存目录重解析点校验失败：{e}"))?;
    let staging_root = ensure_child_path(&rt_root, &raw_staging_root)
        .map_err(|e| format!("校验 .staging 目录边界失败：{e}"))?;
    let target = ensure_child_path(&staging_root, &staging_root.join(safe_name))
        .map_err(|e| format!("校验暂存工作目录边界失败：{e}"))?;
    fs::create_dir_all(&target).map_err(|e| format!("创建暂存目录 {:?} 失败：{e}", target))?;
    Ok(target)
}

pub(super) fn cleanup_empty_staging_root(vault: &VaultLayout) {
    let staging_root = vault.runtime_pack_dir().join(".staging");
    let downloads_dir = staging_root.join("downloads");
    if let Ok(mut dl_entries) = fs::read_dir(&downloads_dir)
        && dl_entries.next().is_none()
    {
        let _ = fs::remove_dir(&downloads_dir);
    }
    if let Ok(mut entries) = fs::read_dir(&staging_root)
        && entries.next().is_none()
    {
        let _ = fs::remove_dir(&staging_root);
    }
}

pub(super) fn validate_single_file_name(
    raw_name: &str,
    module_id: RuntimeModuleId,
) -> Result<PathBuf, String> {
    let safe = validate_safe_relative_path(raw_name).map_err(|e| {
        format!(
            "组件 {:?} 的 rawFileName {:?} 不安全：{e}",
            module_id, raw_name
        )
    })?;
    if safe.components().count() != 1 {
        return Err(format!(
            "组件 {:?} 的 rawFileName 必须为单层文件名：{raw_name}",
            module_id
        ));
    }
    Ok(safe)
}

pub(super) fn resolve_asset_extract_dir(
    base_dir: &Path,
    extract_subdir: Option<&str>,
) -> Result<PathBuf, String> {
    let Some(subdir) = extract_subdir else {
        return Ok(base_dir.to_path_buf());
    };
    let safe_sub = validate_safe_relative_path(subdir)
        .map_err(|e| format!("附加资产解压子目录 {:?} 校验失败：{e}", subdir))?;
    let out = ensure_child_path(base_dir, &base_dir.join(safe_sub))
        .map_err(|e| format!("附加资产解压子目录越界：{e}"))?;
    fs::create_dir_all(&out).map_err(|e| format!("创建附加资产解压子目录 {:?} 失败：{e}", out))?;
    Ok(out)
}

/// 将外部待导入常规文件以纯字节流拷贝至宿主机独占暂存路径（拒绝重解析点，防 TOCTOU）。
pub(super) fn copy_regular_file_stream_checked(
    src: &Path,
    dst: &Path,
    limit: u64,
) -> Result<u64, String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("读取本地运行库源文件 {:?} 元数据失败：{e}", src))?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(format!(
            "安全拦截：本地运行库源不是常规文件或包含重解析点 {:?}",
            src
        ));
    }
    check_asset_file_size(src, meta.len(), limit)?;
    ensure_not_reparse_point(dst)
        .map_err(|e| format!("安全拦截：暂存副本路径包含重解析点：{e}"))?;

    let reader =
        File::open(src).map_err(|e| format!("打开本地运行库源文件 {:?} 失败：{e}", src))?;
    let opened_meta = reader
        .metadata()
        .map_err(|e| format!("读取已打开源文件 {:?} 元数据失败：{e}", src))?;
    if !opened_meta.is_file() {
        return Err(format!("安全拦截：源文件 {:?} 打开后非普通文件", src));
    }

    check_asset_file_size(src, opened_meta.len(), limit)?;
    let mut writer =
        File::create_new(dst).map_err(|e| format!("创建独占暂存副本 {dst:?} 失败：{e}"))?;
    let result = copy_asset_stream(reader, &mut writer, src, limit);
    if result.is_err() {
        drop(writer);
        let _ = fs::remove_file(dst);
    }
    result
}

fn check_asset_file_size(path: &Path, bytes: u64, limit: u64) -> Result<(), String> {
    if bytes > limit {
        return Err(format!(
            "运行库单文件 {path:?} 超过上限（{limit} 字节），已中止复制"
        ));
    }
    Ok(())
}

pub(super) fn copy_asset_stream(
    mut reader: impl Read,
    mut writer: impl Write,
    src: &Path,
    limit: u64,
) -> Result<u64, String> {
    let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
    let mut copied = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("流式读取运行库文件 {src:?} 失败：{e}"))?;
        if n == 0 {
            break;
        }
        copied += n as u64;
        check_asset_file_size(src, copied, limit)?;
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("流式写入运行库暂存副本失败：{e}"))?;
    }
    writer
        .flush()
        .map_err(|e| format!("刷盘运行库暂存副本失败：{e}"))?;
    Ok(copied)
}

/// 递归扫描并剔除危险自启动文件（`autorun.inf`、各类脚本扩展名，以及纯素材 RTP 中的任何 `.exe` 安装/卸载残留），
/// 同时拒绝任何重解析点/符号链接以防目录逃逸。
pub fn sanitize_extracted_tree(
    root_dir: &Path,
    module_id: RuntimeModuleId,
) -> Result<usize, String> {
    ensure_not_reparse_point(root_dir)
        .map_err(|e| format!("安全拦截：待净化根目录 {:?} 包含重解析点：{e}", root_dir))?;
    let mut removed_count = 0usize;
    sanitize_dir_recursive(root_dir, root_dir, module_id, &mut removed_count)?;
    Ok(removed_count)
}

fn sanitize_dir_recursive(
    base_root: &Path,
    current_dir: &Path,
    module_id: RuntimeModuleId,
    removed_count: &mut usize,
) -> Result<(), String> {
    let entries = fs::read_dir(current_dir)
        .map_err(|e| format!("扫描暂存目录 {:?} 失败：{e}", current_dir))?;

    for item in entries {
        let entry = item.map_err(|e| format!("读取目录项失败：{e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取文件元数据 {:?} 失败：{e}", path))?;

        if is_reparse_point_meta(&meta) {
            return Err(format!(
                "安全拦截：拆解产物中检出符号链接或重解析点 {:?}",
                path
            ));
        }

        ensure_child_path(base_root, &path).map_err(|e| format!("拆解产物路径越界：{e}"))?;

        if meta.is_dir() {
            sanitize_dir_recursive(base_root, &path, module_id, removed_count)?;
            if let Ok(mut sub) = fs::read_dir(&path)
                && sub.next().is_none()
            {
                let _ = fs::remove_dir(&path);
            }
        } else if is_dangerous_runtime_file(&path, module_id) {
            fs::remove_file(&path)
                .map_err(|e| format!("剔除危险脚本或残留文件 {:?} 失败：{e}", path))?;
            *removed_count += 1;
        }
    }

    Ok(())
}

pub(super) fn is_dangerous_runtime_file(path: &Path, module_id: RuntimeModuleId) -> bool {
    let Some(name_os) = path.file_name() else {
        return false;
    };
    let raw_name = name_os.to_string_lossy();
    let trimmed = raw_name.trim_end_matches([' ', '.']);
    let lower_name = trimmed.to_ascii_lowercase();

    if lower_name == "autorun.inf" || lower_name == "desktop.ini" {
        return true;
    }

    let Some((_, ext)) = lower_name.rsplit_once('.') else {
        return false;
    };

    if DANGEROUS_RUNTIME_SCRIPT_EXTENSIONS.contains(&ext) {
        return true;
    }

    // 3 项老版 RPG Maker RTP 为纯素材与 RGSS DLL 库，严禁保留任何 .exe（如 unins000.exe 或木马可执行文件）
    if (module_id.is_rpg_maker_rtp() || module_id.requires_manual_import()) && ext == "exe" {
        return true;
    }

    false
}

pub(super) fn collect_files_by_name_ci(
    dir: &Path,
    target_name: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    ensure_not_reparse_point(dir)
        .map_err(|e| format!("安全拦截：扫描目录 {:?} 包含重解析点：{e}", dir))?;
    let entries = fs::read_dir(dir).map_err(|e| format!("读取目录 {:?} 失败：{e}", dir))?;
    for item in entries {
        let entry = item.map_err(|e| format!("遍历目录项失败：{e}"))?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("读取元数据失败：{e}"))?;
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_dir() {
            collect_files_by_name_ci(&p, target_name, out)?;
        } else if meta.is_file()
            && p.file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(target_name))
        {
            out.push(p);
        }
    }
    Ok(())
}

pub(super) fn module_slug(module_id: RuntimeModuleId) -> &'static str {
    match module_id {
        RuntimeModuleId::VcRedistDx9 => "vcredist-dx9",
        RuntimeModuleId::DotNetXna => "dotnet-xna",
        RuntimeModuleId::LavFilters => "lav-filters",
        RuntimeModuleId::LocaleEmulator => "locale-emulator",
        RuntimeModuleId::NotoCjkJpFonts => "noto-cjk-jp",
        RuntimeModuleId::OpenAlSoft => "openal-soft",
        RuntimeModuleId::SevenZipCli => "7zip-cli",
        RuntimeModuleId::AdoptiumOpenJdk => "adoptium-jdk",
        RuntimeModuleId::RpgMakerXpRtp => "rmxp-rtp",
        RuntimeModuleId::RpgMakerVxRtp => "rmvx-rtp",
        RuntimeModuleId::RpgMakerVxAceRtp => "rmvxace-rtp",
    }
}

pub(super) fn infer_url_file_name(url: &str) -> Option<String> {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let last = without_query.rsplit('/').next()?;
    if last.is_empty() {
        return None;
    }
    let clean = last.replace("%2B", "+").replace("%2b", "+");
    validate_safe_relative_path(&clean).ok()?;
    Some(clean)
}

pub(super) fn infer_url_file_extension(url: &str) -> Option<&str> {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let last = without_query.rsplit('/').next()?;
    let (_, ext) = last.rsplit_once('.')?;
    if ext.len() <= 8 && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(ext)
    } else {
        None
    }
}

pub(super) fn extract_lowercase_extension(path: &Path) -> Option<String> {
    let ext = path.extension()?.to_string_lossy();
    let trimmed = ext.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub(super) fn has_pe_or_msi_extension(path: &Path) -> bool {
    matches!(
        extract_lowercase_extension(path).as_deref(),
        Some("exe" | "dll" | "msi" | "ax")
    )
}

pub(super) fn has_any_entries(dir: &Path) -> Result<bool, String> {
    fs::read_dir(dir)
        .and_then(|mut it| it.next().transpose())
        .map(|first| first.is_some())
        .map_err(|err| format!("读取拆包输出目录「{}」失败：{err}", dir.display()))
}
