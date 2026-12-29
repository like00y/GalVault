//! 纯绿色只读 `RuntimePack` 官方白名单校验、下载与隔离拆包管理器（`runtime_pack.rs`）。
//!
//! ## 核心安全与宿主机零污染防线
//! 1. **宿主机零执行**：严禁在宿主机直接执行任何 `.exe` / `.msi` 安装包，严禁写入宿主机系统目录或注册表；
//!    凡 `.exe` / `.msi` 安装包一律复制单文件至隔离输入暂存区，送入强制断网（`Networking=Disabled`）的沙盒静默拆解；
//! 2. **官方域名硬门禁**：仅放行微软官方域名、6 个 GitHub 官方仓库 Releases 与 RPG Maker 日本官方 CDN 的 RTP ZIP，
//!    拦截 `http://`、子域伪造、`@` 凭证欺骗、路径回退（`..`）及非授信重定向；
//! 3. **双重校验与清理**：核验 SHA-256 与 Authenticode 签名，失败时尝试删除临时文件并报告结果；
//! 4. **懒检查原则**：`list_status` 与 `verify_module` 在目录未创建时绝不在磁盘创建 `<Vault>` 或 `RuntimePack` 目录。

mod archive_dotnet;
mod manifest;
mod rtp;
mod sandbox_install;
mod verify_download;

pub use archive_dotnet::extract_zip_safely_with_limits;
pub use manifest::{
    EMBEDDED_MANIFEST_JSON, RECEIPT_FILE_NAME, RuntimeAdditionalAsset, RuntimeArchiveFormat,
    RuntimeFileDigest, RuntimeInstallOrigin, RuntimeModuleManifestEntry, RuntimeModuleReceipt,
    RuntimeModuleStatus, RuntimePackManifest, RuntimeVerificationState, load_embedded_manifest,
};
pub(crate) use verify_download::cleanup_pending_uninstalls;
pub use verify_download::{
    AuthenticodeVerification, DownloadSourceFamily, EVENT_RUNTIME_DOWNLOAD_PROGRESS,
    MICROSOFT_PUBLISHER_ORG, PackageFetcher, ReqwestOfficialFetcher, RuntimeDownloadProgressEvent,
    RuntimeProgressSink, classify_official_download_source_family, compute_file_sha256_hex,
    expected_authenticode_publisher_for_module, inspect_authenticode_signature,
    is_allowed_redirect_for_origin, sanitize_extracted_tree, validate_official_download_url,
    verify_authenticode_signature, verify_downloaded_temp_file,
};

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, TryLockError};

use galvault_core::{
    MAX_ZIP_ENTRIES, RuntimeModuleId, SandboxProvider, VaultLayout, is_reparse_point_meta,
    is_reparse_point_path, validate_zip_central_directory_limits,
};
use uuid::Uuid;

use crate::sandbox_lifecycle::{SandboxCoordinator, SandboxTaskKind};
use archive_dotnet::{
    extract_zip_safely, preserve_existing_dotnet_peer_arch, stage_raw_file_safely,
};
use manifest::build_status_dto;
use sandbox_install::{
    InstallSource, StagedInstallerInput, StagingRootCleanupGuard, TempPathGuard,
    extract_installers_in_offline_sandbox, inspect_entry_readonly, post_process_and_commit_module,
};
use verify_download::{
    PENDING_UNINSTALL_PREFIX, check_download_size, combine_sha256_digests,
    copy_regular_file_stream_checked, ensure_staging_subdir, extract_lowercase_extension,
    has_pe_or_msi_extension, infer_url_file_extension, infer_url_file_name, module_slug,
    resolve_asset_extract_dir, resolve_module_dir, validate_single_file_name,
};

const MAX_SINGLE_ASSET_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RUNTIME_RECEIPT_BYTES: u64 = 16 * 1024 * 1024;

/// 纯绿色只读 `RuntimePack` 配件箱核心管理器。
pub struct RuntimePackManager {
    coordinator: Arc<SandboxCoordinator>,
    manifest: RuntimePackManifest,
    fetcher: Arc<dyn PackageFetcher>,
    modules: HashMap<RuntimeModuleId, ModuleLocks>,
}

#[derive(Default)]
struct ModuleLocks {
    // 同组件写任务从暂存开始互斥，正式目录仅在发布、回滚和卸载期间独占。
    writer: Mutex<()>,
    installed: RwLock<()>,
}

impl std::fmt::Debug for RuntimePackManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimePackManager")
            .field("schema_version", &self.manifest.schema_version)
            .field("module_count", &self.manifest.modules.len())
            .finish()
    }
}

impl Default for RuntimePackManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimePackManager {
    /// 使用编译期内嵌默认白名单清单与生产 `ReqwestOfficialFetcher` 创建管理器实例。
    pub fn new() -> Self {
        Self::with_fetcher(Arc::new(ReqwestOfficialFetcher::new()))
    }

    /// 使用编译期内嵌默认白名单清单与自定义 `PackageFetcher` 创建实例（供离线单测注入）。
    pub fn with_fetcher(fetcher: Arc<dyn PackageFetcher>) -> Self {
        let manifest =
            load_embedded_manifest().expect("编译期内嵌 runtime-pack/manifest.json 必须合法");
        Self::from_validated_manifest(manifest, fetcher)
    }

    /// 使用指定清单与自定义 `PackageFetcher` 创建实例。
    pub fn with_fetcher_and_manifest(
        manifest: RuntimePackManifest,
        fetcher: Arc<dyn PackageFetcher>,
    ) -> Result<Self, String> {
        manifest.validate()?;
        Ok(Self::from_validated_manifest(manifest, fetcher))
    }

    fn from_validated_manifest(
        manifest: RuntimePackManifest,
        fetcher: Arc<dyn PackageFetcher>,
    ) -> Self {
        Self {
            coordinator: Arc::default(),
            manifest,
            fetcher,
            modules: RuntimeModuleId::ALL
                .into_iter()
                .map(|id| (id, ModuleLocks::default()))
                .collect(),
        }
    }

    pub(crate) fn with_coordinator(mut self, coordinator: Arc<SandboxCoordinator>) -> Self {
        self.coordinator = coordinator;
        self
    }

    fn reserve_module(&self, id: RuntimeModuleId) -> Result<MutexGuard<'_, ()>, String> {
        match self.modules[&id].writer.try_lock() {
            Ok(guard) => Ok(guard),
            Err(TryLockError::Poisoned(err)) => Ok(err.into_inner()),
            Err(TryLockError::WouldBlock) => Err(format!(
                "运行库组件「{}」正在处理中，请稍后重试",
                id.display_name()
            )),
        }
    }

    // 进度回调也可能查询状态，发布期间立即报忙，避免同线程重入等待。
    fn read_installed(&self, id: RuntimeModuleId) -> Result<RwLockReadGuard<'_, ()>, String> {
        self.modules[&id].installed.try_read().map_err(|_| {
            format!(
                "运行库组件「{}」正在切换或切换异常，请稍后重新核验",
                id.display_name()
            )
        })
    }

    /// 返回当前生效的白名单配方清单引用。
    pub fn manifest(&self) -> &RuntimePackManifest {
        &self.manifest
    }

    /// 列举全部 11 项运行库组件的实时状态（严格懒检查：若 `<Vault>\RuntimePack` 尚不存在，
    /// 绝不在磁盘创建任何目录，直接返回全部 `NotInstalled`）。
    pub fn list_status(&self, vault: &VaultLayout) -> Result<Vec<RuntimeModuleStatus>, String> {
        let rt_root = vault.runtime_pack_dir();
        if is_reparse_point_path(&rt_root)
            .map_err(|e| format!("检查 RuntimePack 根目录重解析点失败：{e}"))?
        {
            return Err(format!(
                "安全拦截：RuntimePack 根目录 {:?} 为符号链接或重解析点",
                rt_root
            ));
        }
        if !rt_root.exists() {
            return Ok(self
                .manifest
                .modules
                .iter()
                .map(|entry| {
                    build_status_dto(entry, None, 0, RuntimeVerificationState::NotInstalled)
                })
                .collect());
        }

        let mut statuses = Vec::with_capacity(self.manifest.modules.len());
        for entry in &self.manifest.modules {
            let _read = self.read_installed(entry.module_id)?;
            statuses.push(inspect_entry_readonly(vault, entry)?);
        }
        Ok(statuses)
    }

    /// 核对指定组件 `<Vault>\RuntimePack\<subdir>` 下的 `.galvault_receipt.json` 记录的各文件 SHA-256
    /// 与核心标志文件是否存在；若文件缺失、哈希被篡改、目录被替换为重解析点或夹带未登记文件则返回 `Corrupted`（纯只读懒检查）。
    pub fn verify_module(
        &self,
        vault: &VaultLayout,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        let _read = self.read_installed(module_id)?;
        self.verify_module_locked(vault, module_id)
    }

    fn verify_module_locked(
        &self,
        vault: &VaultLayout,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        let entry = self.manifest.find_entry(module_id)?;
        let rt_root = vault.runtime_pack_dir();
        if is_reparse_point_path(&rt_root)
            .map_err(|e| format!("检查 RuntimePack 根目录重解析点失败：{e}"))?
        {
            return Err(format!(
                "安全拦截：RuntimePack 根目录 {:?} 为符号链接或重解析点",
                rt_root
            ));
        }
        if !rt_root
            .try_exists()
            .map_err(|e| format!("检查运行库根目录失败：{e}"))?
        {
            return Ok(build_status_dto(
                entry,
                None,
                0,
                RuntimeVerificationState::NotInstalled,
            ));
        }
        inspect_entry_readonly(vault, entry)
    }

    /// 官方白名单按需下载并安全入库：
    /// 1. 核对组件下载资格，并对每项资产执行 `validate_official_download_url` 硬门禁；
    /// 2. 流式下载至 `<Vault>\RuntimePack\.staging` 下的独占工作目录；
    /// 3. 立即核验摘要与数字签名，失败时尝试删除临时文件并报告结果；
    /// 4. 纯绿色 `.zip` 防穿越解压（或对 `sandboxInstaller` 启动一次性断网沙盒拆解提取并剔除危险脚本）；
    /// 5. 写入 `.galvault_receipt.json` 并原子落位 `<Vault>\RuntimePack\<subdir>`。
    pub fn download_and_install_module(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        self.download_and_install_module_with_progress(vault, provider, module_id, None)
    }

    /// 带实时进度事件推送的官方白名单按需下载并安全入库（支持主包 + `additionalAssets` 双架构合并装配）。
    pub fn download_and_install_module_with_progress(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        module_id: RuntimeModuleId,
        progress_sink: Option<&dyn RuntimeProgressSink>,
    ) -> Result<RuntimeModuleStatus, String> {
        let _module = self.reserve_module(module_id)?;
        let entry = self.manifest.find_entry(module_id)?;
        if entry.module_id.requires_manual_import() {
            return Err(format!(
                "组件「{}」受官方许可协议约束不支持自动直链下载，请先前往官方页面（{}）下载本地安装包后再调用本地校验导入",
                entry.module_id.display_name(),
                entry.official_page_url
            ));
        }

        let primary_url = entry
            .download_url
            .as_deref()
            .ok_or_else(|| format!("组件 {:?} 未配置官方下载直链", module_id))?;

        let mut planned_assets = Vec::with_capacity(1 + entry.additional_assets.len());
        planned_assets.push(PlannedAssetSpec {
            download_url: primary_url,
            expected_sha256: entry.expected_sha256.as_deref(),
            require_authenticode: entry.require_authenticode,
            archive_format: entry.archive_format,
            extract_subdir: entry.extract_subdir.as_deref(),
            raw_file_name: entry.raw_file_name.as_deref(),
        });
        for extra in &entry.additional_assets {
            planned_assets.push(PlannedAssetSpec {
                download_url: extra.download_url.as_str(),
                expected_sha256: extra.expected_sha256.as_deref(),
                require_authenticode: extra.require_authenticode,
                archive_format: extra.archive_format,
                extract_subdir: extra.extract_subdir.as_deref(),
                raw_file_name: extra.raw_file_name.as_deref(),
            });
        }

        let lease = planned_assets
            .iter()
            .any(|asset| asset.archive_format == RuntimeArchiveFormat::SandboxInstaller)
            .then(|| {
                self.coordinator
                    .reserve(SandboxTaskKind::RuntimeExtraction, None)
            })
            .transpose()?;

        for spec in &planned_assets {
            validate_official_download_url(spec.download_url)?;
            if let Some(raw_name) = spec.raw_file_name {
                validate_single_file_name(raw_name, module_id)?;
            }
        }

        let emit_progress =
            |phase: &str, downloaded_bytes: u64, total_bytes: Option<u64>, percent: Option<f32>| {
                if let Some(sink) = progress_sink {
                    sink.on_progress(RuntimeDownloadProgressEvent {
                        module_id,
                        downloaded_bytes,
                        total_bytes,
                        percent: percent.map(|p| p.clamp(0.0, 100.0)),
                        phase: phase.to_string(),
                    });
                }
            };

        let _staging_cleanup = StagingRootCleanupGuard::new(vault, lease.as_ref());
        let job_dir = ensure_staging_subdir(vault, &format!("install-{}", Uuid::new_v4()))?;
        let _job_guard = TempPathGuard::job(job_dir.clone(), lease.as_ref());
        let expected_publisher = expected_authenticode_publisher_for_module(module_id);
        let asset_count = planned_assets.len();
        let mut temp_guards = Vec::with_capacity(asset_count);
        let mut verified_assets = Vec::with_capacity(asset_count);
        let mut cumulative_downloaded: u64 = 0;

        emit_progress("downloading", 0, None, Some(0.0));

        for (idx, spec) in planned_assets.iter().copied().enumerate() {
            let url_ext = infer_url_file_extension(spec.download_url).unwrap_or("pkg");
            let temp_file_path = job_dir.join(format!(
                "dl-{}-{}-{}.{}",
                module_slug(module_id),
                idx,
                Uuid::new_v4(),
                url_ext
            ));
            temp_guards.push(TempPathGuard::file(temp_file_path.clone()));

            let slice_start = (idx as f32 / asset_count as f32) * 82.0;
            let slice_span = 82.0 / asset_count as f32;
            let completed_before = cumulative_downloaded;
            let is_last_asset = idx + 1 == asset_count;

            let fetched_bytes = self.fetcher.fetch_to_path_with_progress(
                spec.download_url,
                &temp_file_path,
                &mut |cur_bytes, cur_total| {
                    let agg_downloaded = completed_before.saturating_add(cur_bytes);
                    let agg_total = if is_last_asset {
                        cur_total.map(|t| completed_before.saturating_add(t))
                    } else {
                        None
                    };
                    let pct = match cur_total {
                        Some(t) if t > 0 => {
                            let ratio = (cur_bytes as f64 / t as f64).clamp(0.0, 1.0) as f32;
                            slice_start + ratio * slice_span
                        }
                        _ => slice_start,
                    };
                    emit_progress("downloading", agg_downloaded, agg_total, Some(pct));
                },
            )?;

            // 自定义下载器报告的字节数和实际落盘大小都必须受限。
            check_download_size(fetched_bytes, MAX_SINGLE_ASSET_DOWNLOAD_BYTES)?;
            let file_bytes = fs::metadata(&temp_file_path)
                .map_err(|e| format!("读取临时下载文件大小失败：{e}"))?
                .len();
            check_download_size(file_bytes, MAX_SINGLE_ASSET_DOWNLOAD_BYTES)?;
            cumulative_downloaded = cumulative_downloaded.saturating_add(fetched_bytes);

            if is_last_asset {
                emit_progress(
                    "verifying",
                    cumulative_downloaded,
                    Some(cumulative_downloaded),
                    Some(86.0),
                );
            }

            let (sha256, authenticode_ok) = verify_downloaded_temp_file(
                &temp_file_path,
                spec.expected_sha256,
                spec.require_authenticode,
                expected_publisher,
            )?;

            verified_assets.push(VerifiedDownloadedAsset {
                spec,
                temp_path: temp_file_path,
                url_ext: url_ext.to_string(),
                sha256,
                authenticode_verified: authenticode_ok,
            });
        }

        let source_sha256 = combine_source_package_sha256(&verified_assets);
        let any_signed = verified_assets.iter().any(|a| a.authenticode_verified);
        let all_required_or_pe_signed = verified_assets.iter().all(|a| {
            if a.spec.require_authenticode || has_pe_or_msi_extension(&a.temp_path) {
                a.authenticode_verified
            } else {
                true
            }
        });
        let authenticode_verified =
            expected_publisher.is_some() && any_signed && all_required_or_pe_signed;
        let authenticode_publisher = if authenticode_verified {
            expected_publisher.map(ToOwned::to_owned)
        } else {
            None
        };

        emit_progress(
            "extracting",
            cumulative_downloaded,
            Some(cumulative_downloaded),
            Some(92.0),
        );

        let staged_content_dir = job_dir.join("content");
        fs::create_dir_all(&staged_content_dir)
            .map_err(|e| format!("创建暂存内容目录失败：{e}"))?;

        let mut installer_inputs = Vec::new();
        let mut used_installer_names = HashSet::new();

        for (idx, asset) in verified_assets.iter().enumerate() {
            match asset.spec.archive_format {
                RuntimeArchiveFormat::Zip => {
                    let target_dir =
                        resolve_asset_extract_dir(&staged_content_dir, asset.spec.extract_subdir)?;
                    extract_zip_safely(&asset.temp_path, &target_dir)?;
                }
                RuntimeArchiveFormat::RawFile => {
                    let target_dir =
                        resolve_asset_extract_dir(&staged_content_dir, asset.spec.extract_subdir)?;
                    let file_name = asset
                        .spec
                        .raw_file_name
                        .map(ToOwned::to_owned)
                        .or_else(|| infer_url_file_name(asset.spec.download_url))
                        .ok_or_else(|| format!("组件 {:?} 缺少目标文件名", module_id))?;
                    stage_raw_file_safely(&asset.temp_path, &target_dir, &file_name)?;
                }
                RuntimeArchiveFormat::SandboxInstaller => {
                    if asset.url_ext.eq_ignore_ascii_case("zip") {
                        preflight_sandbox_zip(&asset.temp_path)?;
                    }
                    let base_name = asset
                        .spec
                        .raw_file_name
                        .map(ToOwned::to_owned)
                        .or_else(|| infer_url_file_name(asset.spec.download_url))
                        .unwrap_or_else(|| {
                            format!("{}_setup_{}.{}", module_slug(module_id), idx, asset.url_ext)
                        });
                    let unique_name = if used_installer_names.insert(base_name.to_ascii_lowercase())
                    {
                        base_name
                    } else {
                        let deduped = format!("{idx}_{base_name}");
                        used_installer_names.insert(deduped.to_ascii_lowercase());
                        deduped
                    };
                    installer_inputs.push(StagedInstallerInput {
                        host_file: &asset.temp_path,
                        sandbox_file_name: unique_name,
                    });
                }
            }
        }

        if !installer_inputs.is_empty() {
            extract_installers_in_offline_sandbox(
                lease.as_ref().expect("沙盒拆包必须持有独占槽"),
                provider,
                &installer_inputs,
                entry,
                &job_dir,
                &staged_content_dir,
            )?;
        }

        // 提取后立即由文件守卫清理并记录失败，目录守卫仍会在任务结束时重试。
        drop(temp_guards);

        let final_status = post_process_and_commit_module(
            self,
            lease.as_ref(),
            vault,
            entry,
            &staged_content_dir,
            InstallSource {
                origin: RuntimeInstallOrigin::OfficialDownload,
                source_package_sha256: source_sha256,
                authenticode_verified,
                authenticode_publisher,
            },
            || {
                emit_progress(
                    "verifying",
                    cumulative_downloaded,
                    Some(cumulative_downloaded),
                    Some(98.0),
                );
            },
        )?;

        drop(_job_guard);
        drop(_staging_cleanup);
        emit_progress(
            "completed",
            cumulative_downloaded,
            Some(cumulative_downloaded),
            Some(100.0),
        );
        Ok(final_status)
    }

    /// 导入用户本地提供的官方 `.zip` 绿色包或 `.exe` / `.msi` 官方安装程序：
    /// 1. **防 TOCTOU**：先以纯字节流将源包复制到宿主机独占暂存区，此后哈希计算、签名核验与拆包全部操作独占副本；
    /// 2. **准入门禁**：
    ///    - 未命中清单官方 SHA-256 的 `.zip` 严禁在宿主机无条件解压或入库；
    ///    - 固定哈希组件严格以清单哈希命中为准，非微软组件绝不将任意受信第三方签名视为官方 `Verified`；
    ///    - 微软动态包（如 `vcRedistDx9`）必须通过 `Microsoft Corporation` Authenticode 组织主体核验；
    ///    - RTP 的 `.zip`/`.exe`/`.msi` 均须经断网沙盒拆解并剔除脚本与 `.exe` 残留，未命中哈希时标为 `UnverifiedLocal`；
    /// 3. **双架构保护**：本地导入单架构 `.NET` 包时保留目标目录内已有的另一架构文件，绝不整体覆写已有完整双架构目录。
    pub fn import_local_package(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        module_id: RuntimeModuleId,
        source_path: &Path,
    ) -> Result<RuntimeModuleStatus, String> {
        let _module = self.reserve_module(module_id)?;
        let entry = self.manifest.find_entry(module_id)?;
        let raw_source_lossy = source_path.to_string_lossy();
        if raw_source_lossy.trim().is_empty() || raw_source_lossy.contains('\0') {
            return Err("本地导入路径为空或包含非法 NUL 字符".to_string());
        }

        let src_meta = fs::symlink_metadata(source_path).map_err(|e| {
            format!(
                "待导入的本地运行库包不存在或无法访问 {:?}：{e}",
                source_path
            )
        })?;
        if is_reparse_point_meta(&src_meta) {
            return Err(format!(
                "安全拦截：拒绝直接导入符号链接或重解析点文件 {:?}",
                source_path
            ));
        }
        if !src_meta.is_file() {
            return Err(format!(
                "待导入的本地运行库包不是有效常规文件：{:?}",
                source_path
            ));
        }

        let ext_lower = extract_lowercase_extension(source_path).ok_or_else(|| {
            format!(
                "不支持的无扩展名本地文件 {:?}（仅支持官方 .zip、.exe 或 .msi 包）",
                source_path
            )
        })?;

        if !matches!(ext_lower.as_str(), "zip" | "exe" | "msi") {
            return Err(format!(
                "不支持的本地运行库包格式 .{ext_lower}（仅支持 .zip、.exe 或 .msi）"
            ));
        }

        let use_sandbox_for_import = entry.archive_format == RuntimeArchiveFormat::SandboxInstaller
            || ext_lower != "zip"
            || module_id.is_rpg_maker_rtp()
            || module_id.requires_manual_import();
        let lease = use_sandbox_for_import
            .then(|| {
                self.coordinator
                    .reserve(SandboxTaskKind::RuntimeExtraction, None)
            })
            .transpose()?;
        let _staging_cleanup = StagingRootCleanupGuard::new(vault, lease.as_ref());
        let job_dir = ensure_staging_subdir(vault, &format!("import-{}", Uuid::new_v4()))?;
        let _job_guard = TempPathGuard::job(job_dir.clone(), lease.as_ref());
        let staged_source_file = job_dir.join(format!("source.{ext_lower}"));
        copy_regular_file_stream_checked(
            source_path,
            &staged_source_file,
            MAX_SINGLE_ASSET_DOWNLOAD_BYTES,
        )?;

        // 此后全部校验与解压/拆包均严格只读宿主机独占副本 `staged_source_file`，彻底杜绝 TOCTOU
        let source_sha256 = compute_file_sha256_hex(&staged_source_file)?;
        let primary_sha_match = entry
            .expected_sha256
            .as_deref()
            .is_some_and(|exp| exp.trim().eq_ignore_ascii_case(&source_sha256));
        let matched_additional = entry.additional_assets.iter().find(|asset| {
            asset
                .expected_sha256
                .as_deref()
                .is_some_and(|exp| exp.trim().eq_ignore_ascii_case(&source_sha256))
        });
        let sha_matches_manifest = primary_sha_match || matched_additional.is_some();
        let allow_unverified_local_rtp =
            entry.module_id.is_rpg_maker_rtp() || entry.module_id.requires_manual_import();
        let manifest_has_pinned_sha = entry.expected_sha256.is_some()
            || entry
                .additional_assets
                .iter()
                .any(|asset| asset.expected_sha256.is_some());

        let expected_publisher = expected_authenticode_publisher_for_module(module_id);
        let mut authenticode_verified = false;
        let mut authenticode_publisher: Option<String> = None;

        if !allow_unverified_local_rtp
            && matches!(ext_lower.as_str(), "exe" | "msi")
            && let Some(expected_org) = expected_publisher
            && verify_authenticode_signature(&staged_source_file, Some(expected_org))?
        {
            authenticode_verified = true;
            authenticode_publisher = Some(expected_org.to_string());
        }

        // 只有隔离拆解的 RTP 可导入未匹配哈希的 ZIP。哈希命中也不能绕过沙盒。
        if ext_lower == "zip" {
            if !sha_matches_manifest && (!use_sandbox_for_import || !allow_unverified_local_rtp) {
                return Err(format!(
                    "供应链安全拦截：本地 ZIP 包未匹配「{}」的官方白名单 SHA-256（实测 {}），已拒绝入库",
                    entry.module_id.display_name(),
                    source_sha256
                ));
            }
            if use_sandbox_for_import {
                preflight_sandbox_zip(&staged_source_file)?;
            }
        } else if !allow_unverified_local_rtp {
            if manifest_has_pinned_sha && !sha_matches_manifest {
                return Err(format!(
                    "供应链安全拦截：固定版本组件「{}」的本地安装包未匹配官方白名单 SHA-256（实测 {}），已拒绝入库",
                    entry.module_id.display_name(),
                    source_sha256
                ));
            }
            if entry.require_authenticode && !authenticode_verified {
                let expected_label = expected_publisher.unwrap_or(MICROSOFT_PUBLISHER_ORG);
                return Err(format!(
                    "供应链安全拦截：「{}」本地安装包未通过 {expected_label:?} Authenticode 发布者组织签名校验，已拒绝入库",
                    entry.module_id.display_name()
                ));
            }
            if !sha_matches_manifest && !authenticode_verified {
                return Err(format!(
                    "供应链安全拦截：本地安装包既未匹配官方白名单 SHA-256（实测 {}），也未通过预期发布者组织签名核验，已拒绝入库",
                    source_sha256
                ));
            }
        }

        let staged_content_dir = job_dir.join("content");
        fs::create_dir_all(&staged_content_dir)
            .map_err(|e| format!("创建本地导入暂存目录失败：{e}"))?;

        if !use_sandbox_for_import {
            let extract_subdir = if primary_sha_match {
                entry.extract_subdir.as_deref()
            } else {
                matched_additional.and_then(|a| a.extract_subdir.as_deref())
            };
            let target_extract_dir =
                resolve_asset_extract_dir(&staged_content_dir, extract_subdir)?;
            extract_zip_safely(&staged_source_file, &target_extract_dir)?;
        } else {
            let safe_installer_name = format!("local_installer.{ext_lower}");
            let single_input = [StagedInstallerInput {
                host_file: &staged_source_file,
                sandbox_file_name: safe_installer_name,
            }];
            extract_installers_in_offline_sandbox(
                lease.as_ref().expect("沙盒拆包必须持有独占槽"),
                provider,
                &single_input,
                entry,
                &job_dir,
                &staged_content_dir,
            )?;
        }

        // 单架构 .NET 导入先复制另一架构，再用旧回执校验将要入库的暂存副本。
        if entry.module_id == RuntimeModuleId::DotNetXna {
            preserve_existing_dotnet_peer_arch(vault, entry, &staged_content_dir)?;
        }

        let origin = if sha_matches_manifest || authenticode_verified {
            RuntimeInstallOrigin::LocalImportVerified
        } else {
            RuntimeInstallOrigin::LocalImportUnverified
        };

        post_process_and_commit_module(
            self,
            lease.as_ref(),
            vault,
            entry,
            &staged_content_dir,
            InstallSource {
                origin,
                source_package_sha256: source_sha256,
                authenticode_verified,
                authenticode_publisher,
            },
            || {},
        )
    }

    /// 卸载指定运行库，等待用户结束可能正使用该目录的沙盒会话后才允许操作。
    pub fn uninstall_module(
        &self,
        vault: &VaultLayout,
        module_id: RuntimeModuleId,
    ) -> Result<RuntimeModuleStatus, String> {
        let _module = self.reserve_module(module_id)?;
        let entry = self.manifest.find_entry(module_id)?;
        let _write = self.modules[&module_id]
            .installed
            .write()
            .map_err(|_| "运行库组件上次切换异常，无法卸载".to_string())?;
        let _lease = self
            .coordinator
            .reserve(SandboxTaskKind::RuntimeExtraction, None)?;
        let installed = resolve_module_dir(vault, module_id)?;
        if installed
            .try_exists()
            .map_err(|e| format!("检查运行库目录失败：{e}"))?
        {
            let pending = vault
                .runtime_pack_dir()
                .join(format!("{PENDING_UNINSTALL_PREFIX}{}", Uuid::new_v4()));
            fs::rename(&installed, &pending).map_err(|e| {
                format!(
                    "无法将运行库「{}」移出正式目录：{e}",
                    module_id.display_name()
                )
            })?;
            crate::snapshot_manager::remove_dir_all_force(&pending).map_err(|e| {
                format!(
                    "运行库「{}」已移出正式目录，但清理暂存失败：{e}。释放占用后重新打开该保险库可重试清理。",
                    module_id.display_name()
                )
            })?;
        }
        Ok(build_status_dto(
            entry,
            None,
            0,
            RuntimeVerificationState::NotInstalled,
        ))
    }
}

fn preflight_sandbox_zip(path: &Path) -> Result<(), String> {
    let mut zip_probe =
        File::open(path).map_err(|e| format!("打开待隔离拆解的 ZIP 副本失败：{e}"))?;
    validate_zip_central_directory_limits(&mut zip_probe, MAX_ZIP_ENTRIES)
        .map_err(|e| format!("安全拦截：ZIP 包中央目录预检未通过（已阻止进入沙盒拆解）：{e}"))
}

#[derive(Clone, Copy)]
struct PlannedAssetSpec<'a> {
    download_url: &'a str,
    expected_sha256: Option<&'a str>,
    require_authenticode: bool,
    archive_format: RuntimeArchiveFormat,
    extract_subdir: Option<&'a str>,
    raw_file_name: Option<&'a str>,
}

struct VerifiedDownloadedAsset<'a> {
    spec: PlannedAssetSpec<'a>,
    temp_path: PathBuf,
    url_ext: String,
    sha256: String,
    authenticode_verified: bool,
}

/// 将单包或多包下载源的 SHA-256 指纹确定性汇总为 64 位十六进制摘要（单包原样保留，多包按序计算聚合 SHA-256）。
fn combine_source_package_sha256(assets: &[VerifiedDownloadedAsset<'_>]) -> String {
    let slices: Vec<&str> = assets.iter().map(|item| item.sha256.as_str()).collect();
    combine_sha256_digests(&slices)
}

#[cfg(test)]
use sandbox_install::build_sandbox_extraction_command;

#[cfg(test)]
mod tests;
