//! 内嵌运行库清单、回执数据模型与组件校验状态。

use std::collections::HashSet;

use galvault_core::{RuntimeModuleId, validate_safe_relative_path};
use serde::{Deserialize, Serialize};

use super::verify_download::{
    combine_sha256_digests, expected_authenticode_publisher_for_module,
    validate_official_download_url, validate_official_page_url, validate_sha256_hex_format,
    validate_single_file_name,
};

/// 编译期内嵌的官方运行库白名单配方清单 JSON。
pub const EMBEDDED_MANIFEST_JSON: &str = include_str!("../../../../../runtime-pack/manifest.json");

/// 每个已安装运行库子目录内的本地完整性回执文件名。
pub const RECEIPT_FILE_NAME: &str = ".galvault_receipt.json";

/// 运行库组件完整性校验状态枚举（与前端 `camelCase` 100% 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuntimeVerificationState {
    NotInstalled,
    Verified,
    UnverifiedLocal,
    Corrupted,
}

/// 面向前端展示的单个运行库组件实时状态 DTO（与前端 `camelCase` 100% 对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeModuleStatus {
    pub module_id: RuntimeModuleId,
    pub display_name: String,
    pub description: String,
    pub subdir_name: String,
    pub installed: bool,
    pub version: String,
    pub official_source_url: String,
    /// 清单白名单锁定的官方预期 SHA-256（动态滚动包或闭源 RTP 未固定时为 `None`，绝不回填自算哈希）。
    pub manifest_expected_sha256: Option<String>,
    /// 本机实际已安装源包的实测 SHA-256（来自 `.galvault_receipt.json`，未安装或缺失回执时为 `None`）。
    pub installed_source_sha256: Option<String>,
    pub requires_manual_import: bool,
    pub installed_bytes: u64,
    pub verification_state: RuntimeVerificationState,
    #[serde(default)]
    pub needs_dual_arch_upgrade: bool,
}

/// 运行库分发包归档格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuntimeArchiveFormat {
    Zip,
    RawFile,
    SandboxInstaller,
}

/// `runtime-pack/manifest.json` 中单个组件的附加官方资产定义（用于 x86/x64 双架构或多包合并装配）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeAdditionalAsset {
    pub download_url: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub require_authenticode: bool,
    pub archive_format: RuntimeArchiveFormat,
    #[serde(default)]
    pub extract_subdir: Option<String>,
    #[serde(default)]
    pub raw_file_name: Option<String>,
}

/// `runtime-pack/manifest.json` 中的单个组件白名单配方定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeModuleManifestEntry {
    pub module_id: RuntimeModuleId,
    pub version: String,
    pub official_page_url: String,
    pub download_url: Option<String>,
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub require_authenticode: bool,
    pub archive_format: RuntimeArchiveFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_subdir: Option<String>,
    #[serde(default)]
    pub raw_file_name: Option<String>,
    #[serde(default)]
    pub additional_assets: Vec<RuntimeAdditionalAsset>,
    #[serde(default)]
    pub silent_install_args: Vec<String>,
    pub key_sentinel_files: Vec<String>,
    pub verification_note: String,
}

/// 完整的运行库白名单配方清单模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimePackManifest {
    pub schema_version: u32,
    pub modules: Vec<RuntimeModuleManifestEntry>,
}

fn validate_download_verification(
    id: RuntimeModuleId,
    expected_sha256: Option<&str>,
    require_authenticode: bool,
) -> Result<(), String> {
    if let Some(sha) = expected_sha256 {
        validate_sha256_hex_format(sha)?;
    }
    // 与实际下载验签共用发布者白名单，不能仅凭验签开关放行。
    if require_authenticode {
        if expected_authenticode_publisher_for_module(id).is_none_or(|org| org.trim().is_empty()) {
            return Err("要求强制验签但未配置预期发布者".into());
        }
    } else if expected_sha256.is_none() {
        return Err("自动下载资产须提供固定 SHA-256 或强制验证预期发布者签名".into());
    }
    Ok(())
}

impl RuntimePackManifest {
    /// 解析并严格校验配方清单：确认覆盖 `RuntimeModuleId::ALL` 全部 11 项且所有链接符合白名单安全规范。
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let manifest: Self = serde_json::from_str(raw)
            .map_err(|e| format!("解析运行库白名单清单 manifest.json 失败：{e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// 校验清单完整性、无重复性、SHA-256 格式与官方 URL 白名单约束。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err(format!(
                "不支持的 manifest schemaVersion={}（当前期望 1）",
                self.schema_version
            ));
        }

        let mut seen = HashSet::with_capacity(self.modules.len());
        for entry in &self.modules {
            if !seen.insert(entry.module_id) {
                return Err(format!(
                    "manifest.json 存在重复的运行库条目：{:?}",
                    entry.module_id
                ));
            }
            if entry.version.trim().is_empty() {
                return Err(format!("组件 {:?} 的版本号不能为空", entry.module_id));
            }
            validate_official_page_url(&entry.official_page_url)?;

            if entry.module_id.requires_manual_import() {
                if entry.download_url.is_some() || !entry.additional_assets.is_empty() {
                    return Err(format!(
                        "闭源协议组件 {:?} 必须将 downloadUrl 设为 null、清空 additionalAssets 并仅允许人工引导导入",
                        entry.module_id
                    ));
                }
                if let Some(sha) = &entry.expected_sha256 {
                    validate_sha256_hex_format(sha)?;
                }
            } else if let Some(url) = &entry.download_url {
                validate_official_download_url(url)?;
                validate_download_verification(
                    entry.module_id,
                    entry.expected_sha256.as_deref(),
                    entry.require_authenticode,
                )
                .map_err(|e| format!("组件 {:?} 主资产校验配置无效：{e}", entry.module_id))?;
            } else {
                return Err(format!(
                    "非手动导入组件 {:?} 缺少官方 downloadUrl",
                    entry.module_id
                ));
            }

            if entry.key_sentinel_files.is_empty() {
                return Err(format!(
                    "组件 {:?} 的 keySentinelFiles 标志文件列表不能为空",
                    entry.module_id
                ));
            }
            for sentinel in &entry.key_sentinel_files {
                validate_safe_relative_path(sentinel).map_err(|e| {
                    format!(
                        "组件 {:?} 的标志文件路径 {:?} 不安全：{e}",
                        entry.module_id, sentinel
                    )
                })?;
            }

            if let Some(raw_name) = &entry.raw_file_name {
                validate_single_file_name(raw_name, entry.module_id)?;
            }
            if let Some(subdir) = &entry.extract_subdir {
                validate_safe_relative_path(subdir).map_err(|e| {
                    format!(
                        "组件 {:?} 的 extractSubdir {:?} 不安全：{e}",
                        entry.module_id, subdir
                    )
                })?;
            }

            for (asset_idx, asset) in entry.additional_assets.iter().enumerate() {
                validate_official_download_url(&asset.download_url).map_err(|e| {
                    format!(
                        "组件 {:?} 的 additionalAssets[{asset_idx}] 下载链接未通过安全门禁：{e}",
                        entry.module_id
                    )
                })?;
                validate_download_verification(
                    entry.module_id,
                    asset.expected_sha256.as_deref(),
                    asset.require_authenticode,
                )
                .map_err(|e| {
                    format!(
                        "组件 {:?} 的 additionalAssets[{asset_idx}] 校验配置无效：{e}",
                        entry.module_id
                    )
                })?;
                if let Some(subdir) = &asset.extract_subdir {
                    validate_safe_relative_path(subdir).map_err(|e| {
                        format!(
                            "组件 {:?} 的 additionalAssets[{asset_idx}] extractSubdir {:?} 不安全：{e}",
                            entry.module_id, subdir
                        )
                    })?;
                }
                if let Some(raw_name) = &asset.raw_file_name {
                    validate_single_file_name(raw_name, entry.module_id)?;
                }
            }
        }

        for required_id in RuntimeModuleId::ALL {
            if !seen.contains(&required_id) {
                return Err(format!(
                    "manifest.json 缺少必选运行库白名单组件：{:?}",
                    required_id
                ));
            }
        }

        Ok(())
    }

    /// 查找指定组件的配方定义。
    pub fn find_entry(
        &self,
        module_id: RuntimeModuleId,
    ) -> Result<&RuntimeModuleManifestEntry, String> {
        self.modules
            .iter()
            .find(|item| item.module_id == module_id)
            .ok_or_else(|| format!("白名单清单中未找到组件：{:?}", module_id))
    }
}

/// 加载并校验编译期内嵌的默认官方白名单配方清单。
pub fn load_embedded_manifest() -> Result<RuntimePackManifest, String> {
    RuntimePackManifest::from_json_str(EMBEDDED_MANIFEST_JSON)
}

/// 组件安装来源分类（决定回执校验通过后呈现 `Verified` 还是 `UnverifiedLocal`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RuntimeInstallOrigin {
    OfficialDownload,
    LocalImportVerified,
    LocalImportUnverified,
}

/// 模块目录内单个落盘文件的哈希记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeFileDigest {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

/// 持久化于 `<Vault>\RuntimePack\<subdir>\.galvault_receipt.json` 的本地完整性锁定回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeModuleReceipt {
    pub module_id: RuntimeModuleId,
    pub version: String,
    pub installed_at: String,
    pub origin: RuntimeInstallOrigin,
    pub source_package_sha256: String,
    pub authenticode_verified: bool,
    /// 通过 Authenticode 验签时提取到的叶证书签名者组织主体（如 `"Microsoft Corporation"`）。
    #[serde(default)]
    pub authenticode_publisher: Option<String>,
    pub files: Vec<RuntimeFileDigest>,
}

/// 返回组件白名单清单中锁定的官方预期 SHA-256（单资产直接返回 `expected_sha256`；
/// 多资产仅当主包与全部附加包均固定了官方 SHA-256 时返回确定性聚合预期摘要，动态未固定包返回 `None`）。
fn expected_manifest_source_sha256(entry: &RuntimeModuleManifestEntry) -> Option<String> {
    let primary = entry.expected_sha256.as_deref()?;
    if entry.additional_assets.is_empty() {
        return Some(primary.trim().to_ascii_lowercase());
    }
    let mut all = Vec::with_capacity(1 + entry.additional_assets.len());
    all.push(primary);
    for extra in &entry.additional_assets {
        all.push(extra.expected_sha256.as_deref()?);
    }
    Some(combine_sha256_digests(&all))
}

/// 判断给定实测源包 SHA-256 是否精确命中清单白名单（整组组合哈希、主资产哈希或任一附加资产哈希）。
fn receipt_matches_manifest_sha256(
    entry: &RuntimeModuleManifestEntry,
    source_sha256: &str,
) -> bool {
    let normalized = source_sha256.trim();
    if normalized.is_empty() {
        return false;
    }
    if expected_manifest_source_sha256(entry)
        .as_deref()
        .is_some_and(|exp| exp.eq_ignore_ascii_case(normalized))
    {
        return true;
    }
    if entry
        .expected_sha256
        .as_deref()
        .is_some_and(|exp| exp.trim().eq_ignore_ascii_case(normalized))
    {
        return true;
    }
    entry.additional_assets.iter().any(|asset| {
        asset
            .expected_sha256
            .as_deref()
            .is_some_and(|exp| exp.trim().eq_ignore_ascii_case(normalized))
    })
}

/// 依据真实清单哈希命中或预期发布者组织签名核验判定完整性状态，严禁仅凭 `OfficialDownload` 或缺少发布者字段的历史回执标绿 `Verified`。
pub(super) fn evaluate_receipt_verification_state(
    entry: &RuntimeModuleManifestEntry,
    receipt: &RuntimeModuleReceipt,
) -> RuntimeVerificationState {
    let expected_publisher = expected_authenticode_publisher_for_module(entry.module_id);
    let verified = if entry.require_authenticode || expected_publisher.is_some() {
        // .NET 的 ZIP 本身没有 Authenticode，发布者核验针对解包后的 dotnet.exe。
        expected_publisher.is_some_and(|expected_org| {
            receipt.authenticode_verified
                && receipt
                    .authenticode_publisher
                    .as_deref()
                    .is_some_and(|p| p.trim().eq_ignore_ascii_case(expected_org))
        })
    } else {
        receipt_matches_manifest_sha256(entry, &receipt.source_package_sha256)
    };
    if verified {
        RuntimeVerificationState::Verified
    } else {
        RuntimeVerificationState::UnverifiedLocal
    }
}

pub(super) fn build_status_dto(
    entry: &RuntimeModuleManifestEntry,
    receipt: Option<&RuntimeModuleReceipt>,
    installed_bytes: u64,
    verification_state: RuntimeVerificationState,
) -> RuntimeModuleStatus {
    let installed = matches!(
        verification_state,
        RuntimeVerificationState::Verified | RuntimeVerificationState::UnverifiedLocal
    );
    let version = receipt
        .map(|r| r.version.clone())
        .unwrap_or_else(|| entry.version.clone());
    let manifest_expected_sha256 = expected_manifest_source_sha256(entry);
    let installed_source_sha256 = receipt.map(|r| r.source_package_sha256.clone());

    RuntimeModuleStatus {
        module_id: entry.module_id,
        display_name: entry.module_id.display_name().to_string(),
        description: entry.module_id.description().to_string(),
        subdir_name: entry.module_id.subdir_name().to_string(),
        installed,
        version,
        official_source_url: entry.official_page_url.clone(),
        manifest_expected_sha256,
        installed_source_sha256,
        requires_manual_import: entry.module_id.requires_manual_import(),
        installed_bytes: if installed || verification_state == RuntimeVerificationState::Corrupted {
            installed_bytes
        } else {
            0
        },
        verification_state,
        needs_dual_arch_upgrade: false,
    }
}
