//! 纯绿色 `RuntimePack` 官方白名单校验管理管线完备集成单测。
//!
//! 直接引用 `galvault_host::runtime_pack`，且全程使用本地隔离临时目录与
//! `MockSandboxProvider`，绝不调用真实 `wsb.exe`、绝不发起公网大体积下载、绝不触碰 `D:\GalVaultData`。

mod common;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use galvault_core::{
    CoreError, CoreResult, GpuMode, MAX_ZIP_ENTRIES, MappedFolderSpec, NetworkMode,
    RuntimeModuleId, SANDBOX_INPUT_DIR, SANDBOX_PROFILE_DIR, SandboxExecRequest, SandboxProvider,
    SandboxRunAs, SandboxStartConfig, VaultLayout, build_wsb_inline_xml, validate_mapped_folder,
};
use galvault_host::runtime_pack::{
    DownloadSourceFamily, EMBEDDED_MANIFEST_JSON, MICROSOFT_PUBLISHER_ORG, PackageFetcher,
    RECEIPT_FILE_NAME, RuntimeAdditionalAsset, RuntimeArchiveFormat, RuntimeDownloadProgressEvent,
    RuntimeInstallOrigin, RuntimeModuleReceipt, RuntimeModuleStatus, RuntimePackManager,
    RuntimeProgressSink, RuntimeVerificationState, classify_official_download_source_family,
    compute_file_sha256_hex, extract_zip_safely_with_limits, inspect_authenticode_signature,
    is_allowed_redirect_for_origin, load_embedded_manifest, sanitize_extracted_tree,
    validate_official_download_url, verify_authenticode_signature, verify_downloaded_temp_file,
};
use uuid::Uuid;
use zip::write::SimpleFileOptions;

/// 自动清理的隔离临时测试仓守卫（严格置于 `%TEMP%\galvault-rtpack-test-<uuid>\vault`）。
struct IsolatedTestVault {
    base_dir: PathBuf,
    vault: VaultLayout,
}

impl IsolatedTestVault {
    fn new(tag: &str) -> Self {
        let base_dir =
            std::env::temp_dir().join(format!("galvault-rtpack-test-{}-{}", tag, Uuid::new_v4()));
        let vault_root = base_dir.join("vault");
        let vault = VaultLayout::new(&vault_root).expect("构造隔离临时 VaultLayout 应成功");
        Self { base_dir, vault }
    }
}

impl Drop for IsolatedTestVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

/// 内存态零联网官方下载模拟器。
#[derive(Default)]
struct InMemoryPackageFetcher {
    payloads_by_url: Mutex<HashMap<String, Vec<u8>>>,
    requested_urls: Mutex<Vec<String>>,
}

impl InMemoryPackageFetcher {
    fn register(&self, url: &str, bytes: Vec<u8>) {
        self.payloads_by_url
            .lock()
            .unwrap()
            .insert(url.to_string(), bytes);
    }

    fn calls(&self) -> Vec<String> {
        self.requested_urls.lock().unwrap().clone()
    }
}

impl PackageFetcher for InMemoryPackageFetcher {
    fn fetch_to_path(&self, url: &str, dest_file: &Path) -> Result<u64, String> {
        validate_official_download_url(url)?;
        self.requested_urls.lock().unwrap().push(url.to_string());
        let bytes = self
            .payloads_by_url
            .lock()
            .unwrap()
            .get(url)
            .cloned()
            .ok_or_else(|| format!("Mock 下载器未注册 URL 载荷：{url}"))?;
        fs::write(dest_file, &bytes).map_err(|e| format!("写入 Mock 临时文件失败：{e}"))?;
        Ok(bytes.len() as u64)
    }
}

type ExecHandler =
    Box<dyn Fn(&SandboxStartConfig, &SandboxExecRequest) -> CoreResult<i32> + Send + Sync>;

/// 可记录全部启动配置与执行命令的 `MockSandboxProvider`，验证宿主机零执行与强制断网策略。
struct RecordingMockSandboxProvider {
    active_ids: Mutex<Vec<String>>,
    recorded_starts: Mutex<Vec<SandboxStartConfig>>,
    recorded_execs: Mutex<Vec<SandboxExecRequest>>,
    exec_timeouts: Mutex<Vec<Duration>>,
    last_config: Mutex<Option<SandboxStartConfig>>,
    on_exec: ExecHandler,
    fail_stop: bool,
}

impl RecordingMockSandboxProvider {
    fn new<F>(handler: F) -> Self
    where
        F: Fn(&SandboxStartConfig, &SandboxExecRequest) -> CoreResult<i32> + Send + Sync + 'static,
    {
        Self {
            active_ids: Mutex::new(Vec::new()),
            recorded_starts: Mutex::new(Vec::new()),
            recorded_execs: Mutex::new(Vec::new()),
            exec_timeouts: Mutex::new(Vec::new()),
            last_config: Mutex::new(None),
            on_exec: Box::new(handler),
            fail_stop: false,
        }
    }

    fn noop_panic() -> Self {
        Self::new(|_, _| {
            Err(CoreError::SandboxProvider {
                operation: "exec",
                exit_code: Some(1),
                message: "纯绿色 ZIP 流程不应触发沙盒启动".to_string(),
            })
        })
    }
}

impl SandboxProvider for RecordingMockSandboxProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        // 真实调用 core 层的挂载红线与 XML 实体转义校验！
        let _xml = build_wsb_inline_xml(config)?;
        self.recorded_starts.lock().unwrap().push(config.clone());
        *self.last_config.lock().unwrap() = Some(config.clone());
        let id = format!("mock-rt-sbx-{}", Uuid::new_v4());
        self.active_ids.lock().unwrap().push(id.clone());
        Ok(id)
    }

    fn connect(&self, _sandbox_id: &str) -> CoreResult<()> {
        Ok(())
    }

    fn exec(&self, _sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.recorded_execs.lock().unwrap().push(request.clone());
        let cfg = self
            .last_config
            .lock()
            .unwrap()
            .clone()
            .expect("exec 前必须已调用 start");
        (self.on_exec)(&cfg, request)
    }

    fn exec_with_timeout(
        &self,
        sandbox_id: &str,
        request: &SandboxExecRequest,
        timeout: Duration,
    ) -> CoreResult<i32> {
        self.exec_timeouts.lock().unwrap().push(timeout);
        self.exec(sandbox_id, request)
    }

    fn share(&self, _sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        validate_mapped_folder(folder)?;
        Ok(())
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        Ok(self.active_ids.lock().unwrap().clone())
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        if self.fail_stop {
            return Err(CoreError::SandboxProvider {
                operation: "stop",
                exit_code: Some(1),
                message: "模拟沙盒停止失败".to_string(),
            });
        }
        self.active_ids
            .lock()
            .unwrap()
            .retain(|existing| existing != sandbox_id);
        Ok(())
    }
}

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = std::io::Cursor::new(Vec::new());
    let mut writer = zip::ZipWriter::new(cursor);
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    for (name, content) in entries {
        if name.ends_with('/') {
            writer
                .add_directory(*name, opts)
                .expect("写入测试 ZIP 目录应成功");
        } else {
            writer
                .start_file(*name, opts)
                .expect("写入测试 ZIP 文件头应成功");
            writer
                .write_all(content)
                .expect("写入测试 ZIP 文件内容应成功");
        }
    }

    writer
        .finish()
        .expect("完成测试 ZIP 构建应成功")
        .into_inner()
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn first_archive_import_prepares_seven_zip_before_reserving_import_sandbox() {
    use galvault_core::{SANDBOX_GAME_DIR, SANDBOX_PROFILE_DIR};
    use galvault_host::{
        AppSettings, GalVaultService, NoopSessionEventSink, SessionOrchestratorTuning,
        SettingsStore, StageIsolatedImportRequest, SystemTimeSource,
    };

    let ctx = IsolatedTestVault::new("first-archive");
    let settings = SettingsStore::new(ctx.base_dir.join("config"));
    settings
        .save(&AppSettings {
            vault_path: ctx.vault.root().to_string_lossy().into_owned(),
            ..AppSettings::default()
        })
        .unwrap();
    let source = ctx.base_dir.join("Game.7z");
    fs::write(&source, b"mock archive").unwrap();
    let agent = ctx.base_dir.join("galvault-guest-agent.exe");
    fs::write(&agent, common::guest_agent_pe_fixture(b"7zip")).unwrap();
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let mut manifest = load_embedded_manifest().unwrap();
    let seven_zip = manifest
        .modules
        .iter_mut()
        .find(|entry| entry.module_id == RuntimeModuleId::SevenZipCli)
        .unwrap();
    assert_eq!(
        seven_zip.archive_format,
        RuntimeArchiveFormat::SandboxInstaller
    );
    let package = b"mock signed-by-hash installer";
    seven_zip.expected_sha256 = Some(sha256_bytes_hex(package));
    fetcher.register(seven_zip.download_url.as_deref().unwrap(), package.to_vec());
    let output_root = ctx.vault.runtime_pack_dir().join("7zip");
    let provider = Arc::new(RecordingMockSandboxProvider::new(move |config, request| {
        if let Some(game) = config
            .mapped_folders
            .iter()
            .find(|folder| folder.sandbox_folder == SANDBOX_GAME_DIR)
        {
            assert!(output_root.join("7z.exe").is_file());
            if request.command.contains("--phase launch-game") {
                fs::write(game.host_folder.join("Game.exe"), b"mock game").unwrap();
                common::write_mock_completed(config);
            }
        } else {
            let output = config
                .mapped_folders
                .iter()
                .find(|folder| folder.sandbox_folder == SANDBOX_PROFILE_DIR)
                .unwrap();
            fs::write(output.host_folder.join("extracted/7z.exe"), b"mock 7zip").unwrap();
        }
        Ok(0)
    }));
    let service = GalVaultService::new(settings, provider.clone(), Arc::new(NoopSessionEventSink))
        .unwrap()
        .with_test_options(
            SessionOrchestratorTuning::default(),
            Arc::new(SystemTimeSource),
            Some(agent),
        )
        .with_runtime_pack_manager(
            RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap(),
        );
    assert!(!ctx.vault.runtime_pack_dir().exists());
    let stage = service
        .stage_isolated_import(StageIsolatedImportRequest {
            source_path: source.to_string_lossy().into_owned(),
            password: None,
            installer_args: vec![],
        })
        .unwrap();
    assert_eq!(stage.exe_candidates, ["Game.exe"]);
    assert_eq!(fetcher.calls().len(), 1);
    let starts = provider.recorded_starts.lock().unwrap();
    assert_eq!(starts.len(), 2);
    assert!(
        !starts[0]
            .mapped_folders
            .iter()
            .any(|folder| folder.sandbox_folder == SANDBOX_GAME_DIR)
    );
    assert!(
        starts[1]
            .mapped_folders
            .iter()
            .any(|folder| folder.sandbox_folder == SANDBOX_GAME_DIR)
    );
    assert!(provider.list().unwrap().is_empty());
}

#[test]
fn t01_manifest_covers_all_11_modules_and_matches_disk_file() {
    let manifest_disk_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../runtime-pack/manifest.json");
    let disk_raw = fs::read_to_string(&manifest_disk_path).expect("读取磁盘 manifest.json 应成功");
    assert_eq!(
        disk_raw.replace("\r\n", "\n"),
        EMBEDDED_MANIFEST_JSON.replace("\r\n", "\n"),
        "编译期内嵌清单必须与 runtime-pack/manifest.json 完全一致"
    );

    let manifest = load_embedded_manifest().expect("解析并校验全部 11 项配方清单应成功");
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.modules.len(), RuntimeModuleId::ALL.len());

    for module_id in RuntimeModuleId::ALL {
        let entry = manifest
            .find_entry(module_id)
            .expect("每个白名单枚举均须存在");
        assert!(!entry.version.is_empty());
        assert!(entry.official_page_url.starts_with("https://"));
        assert!(!entry.key_sentinel_files.is_empty());

        assert!(!module_id.requires_manual_import());
        let dl = entry
            .download_url
            .as_deref()
            .expect("所有组件均应有官方直链");
        validate_official_download_url(dl).expect("清单内所有直链必须通过官方白名单门禁");
        for extra in &entry.additional_assets {
            validate_official_download_url(&extra.download_url)
                .expect("清单内所有 additionalAssets 直链同样必须通过官方白名单门禁");
        }
    }

    for (id, version, url, sha, sentinel) in [
        (
            RuntimeModuleId::RpgMakerXpRtp,
            "1.03",
            "https://cdn.tkool.jp/updata/rtp/xp_rtp103.zip",
            "96f00a114c541f527171b4f581cba1b3aa321468e3417e68e6cd6edecb95736f",
            "001-Blue01.png",
        ),
        (
            RuntimeModuleId::RpgMakerVxRtp,
            "2.02",
            "https://cdn.tkool.jp/updata/rtp/vx_rtp202.zip",
            "ac668cd1ea09abd6fcd66fc67f8203a2ae8a0c4e696389241549973dcdde42d0",
            "Window.png",
        ),
        (
            RuntimeModuleId::RpgMakerVxAceRtp,
            "1.00",
            "https://cdn.tkool.jp/updata/rtp/vxace_rtp100.zip",
            "b3dad56dc143ed3ccd911f73a706a5707484e70c89dca67a55a70c3fabe00730",
            "Window.png",
        ),
    ] {
        let entry = manifest.find_entry(id).unwrap();
        assert_eq!(entry.version, version);
        assert_eq!(
            entry.official_page_url,
            "https://rpgmakerofficial.com/support/rtp/"
        );
        assert_eq!(entry.download_url.as_deref(), Some(url));
        assert_eq!(entry.expected_sha256.as_deref(), Some(sha));
        assert!(!entry.require_authenticode);
        assert_eq!(entry.archive_format, RuntimeArchiveFormat::SandboxInstaller);
        assert_eq!(entry.key_sentinel_files, [sentinel]);
        assert_eq!(
            entry.silent_install_args,
            ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"]
        );
        assert!(entry.additional_assets.is_empty());
        assert_eq!(
            classify_official_download_source_family(url).unwrap(),
            DownloadSourceFamily::RpgMakerOfficial
        );
    }

    let vc_entry = manifest.find_entry(RuntimeModuleId::VcRedistDx9).unwrap();
    assert_eq!(vc_entry.version, "14.42+DX9c-x86_x64");
    assert_eq!(vc_entry.additional_assets.len(), 2);
    assert!(vc_entry.expected_sha256.is_none());
    assert!(vc_entry.require_authenticode);

    let lav_entry = manifest.find_entry(RuntimeModuleId::LavFilters).unwrap();
    assert_eq!(lav_entry.extract_subdir.as_deref(), Some("x64"));
    let [lav_x86] = lav_entry.additional_assets.as_slice() else {
        panic!("LAV 必须有一份附加 x86 归档");
    };
    assert_eq!(lav_x86.extract_subdir.as_deref(), Some("x86"));
    assert_eq!(
        lav_x86.download_url,
        "https://github.com/Nevcairiel/LAVFilters/releases/download/0.79.2/LAVFilters-0.79.2-x86.zip"
    );
    assert_eq!(
        lav_x86.expected_sha256.as_deref(),
        Some("489fa876fd160f7ebaf7f0f3d776bac37e510ca8db1a051ce604eea08b2cebae")
    );

    let dotnet_entry = manifest.find_entry(RuntimeModuleId::DotNetXna).unwrap();
    assert_eq!(dotnet_entry.version, "8.0.11-Desktop-x86_x64");
    assert_eq!(dotnet_entry.additional_assets.len(), 1);
    assert_eq!(
        dotnet_entry.additional_assets[0].extract_subdir.as_deref(),
        Some("x86")
    );
    assert_eq!(
        dotnet_entry.expected_sha256.as_deref(),
        Some("869bd9b98e383f8901fa773f2ade92b883ea7869718caebf8fa4138d0db70b8f")
    );
    assert_eq!(
        dotnet_entry.additional_assets[0].expected_sha256.as_deref(),
        Some("bca49471d453228a895403fd94b21d4b4983259a3489d282641c11f7879ca044")
    );

    // 其余固定版本的官方主资产也须锁定精确 SHA-256。
    for (id, expected_sha) in [
        (
            RuntimeModuleId::LavFilters,
            "b48b8d1cff22cdf5ad0730aefc53c595aa4068cd76649725b5b008d1dd073c02",
        ),
        (
            RuntimeModuleId::LocaleEmulator,
            "808ff584426d52cc775ad6406da00622f454be95bd4c8fbca42eef4b7235ad5c",
        ),
        (
            RuntimeModuleId::NotoCjkJpFonts,
            "bf5b26feb83ee02533d4eb4a127bd90ed9d42bdd7ca7cb6e4030b2f21ef55cc5",
        ),
        (
            RuntimeModuleId::OpenAlSoft,
            "03c8c0c0bcdba9d3fb54b0d3c2f9a565f81b3e2a19a538dd394f9b8cb6caaa22",
        ),
        (
            RuntimeModuleId::SevenZipCli,
            "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec",
        ),
        (
            RuntimeModuleId::AdoptiumOpenJdk,
            "1749b36cfac273cee11802bf3e90caada5062de6a3fef1a3814c0568b25fd654",
        ),
    ] {
        let entry = manifest.find_entry(id).unwrap();
        assert_eq!(
            entry.expected_sha256.as_deref(),
            Some(expected_sha),
            "固定版本官方组件 {:?} 必须锁定精确 SHA-256",
            id
        );
    }
}

#[test]
fn t02_official_url_allowlist_accepts_trusted_and_blocks_spoofed_or_http_links() {
    let trusted_urls = [
        "https://aka.ms/vs/17/release/vc_redist.x64.exe",
        "https://download.microsoft.com/download/1/7/1/dxwebsetup.exe",
        "https://builds.dotnet.microsoft.com/dotnet/Runtime/8.0.11/dotnet-runtime-8.0.11-win-x64.zip",
        "https://github.com/Nevcairiel/LAVFilters/releases/download/0.79.2/LAVFilters-0.79.2-x64.zip",
        "https://github.com/xupefei/Locale-Emulator/releases/download/v2.5.0.1/Locale.Emulator.2.5.0.1.zip",
        "https://github.com/notofonts/noto-cjk/releases/download/Sans2.004/06_NotoSansCJKjp.zip",
        "https://github.com/kcat/openal-soft/releases/download/1.24.3/openal-soft-1.24.3-bin.zip",
        "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe",
        "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.5%2B11/OpenJDK21U-jre_x64_windows_hotspot_21.0.5_11.zip",
    ];
    for ok_url in trusted_urls {
        assert!(
            validate_official_download_url(ok_url).is_ok(),
            "官方来源允许清单内的 HTTPS 链接应放行：{ok_url}"
        );
    }

    let malicious_urls = [
        // 1. 明文 HTTP 降级攻击
        "http://download.microsoft.com/download/vc_redist.x64.exe",
        "http://github.com/Nevcairiel/LAVFilters/releases/download/0.79.2/LAVFilters-0.79.2-x64.zip",
        // 2. 第三方网盘与野站镜像
        "https://pan.baidu.com/s/1abcDEF_runtime_pack.zip",
        "https://mega.nz/file/evil_lavfilters.zip",
        "https://sourceforge.net/projects/random-repack/files/dx9.exe",
        // 3. 子域名欺骗与后缀伪造
        "https://download.microsoft.com.evil-mirror.org/vc_redist.x64.exe",
        "https://evilmicrosoft.com/vc_redist.x64.exe",
        // 4. URL Authority '@' 凭证欺骗
        "https://download.microsoft.com@evil.example.com/vc_redist.x64.exe",
        // 5. 非白名单个人 GitHub 仓库或源码分支伪装
        "https://github.com/evil-forker/LAVFilters/releases/download/0.79.2/LAVFilters-0.79.2-x64.zip",
        "https://github.com/Nevcairiel/LAVFilters/archive/refs/heads/master.zip",
        // 6. 路径回退穿越至其他仓库（`..` 与 URL 编码 `%2e%2e`）
        "https://github.com/Nevcairiel/LAVFilters/releases/download/../../../../evil/repo/releases/download/v1/trojan.zip",
        "https://github.com/Nevcairiel/LAVFilters/releases/download/%2e%2e/trojan.zip",
        // 7. 未授权 aka.ms 任意短链与非标准端口
        "https://aka.ms/arbitrary-thirdparty-shortlink",
        "https://download.microsoft.com:8443/vc_redist.x64.exe",
        // 8. 协议前缀截断多字节字符，或发布链接缺少标签、文件名及中间路径段
        "这是一个非法链接",
        "http://中文测试",
        "https://github.com/ip7z/7zip/releases/download/26.06/中文测试.exe",
        "https://github.com/ip7z/7zip/releases/download/26.06",
        "https://github.com/ip7z/7zip/releases/download/26.06/",
        "https://github.com/ip7z/7zip/releases/download/26.06/?file=7zip.exe",
        "https://github.com/ip7z/7zip/releases/download//7zip.exe",
        "https://github.com/ip7z/7zip/releases/download/26.06//7zip.exe",
        "https://github.com/ip7z/7zip/releases/download/26.06/7zip.exe/",
        "https://github.com//ip7z/7zip/releases/download/26.06/7zip.exe",
    ];
    for bad_url in malicious_urls {
        assert!(
            validate_official_download_url(bad_url).is_err(),
            "非白名单或伪造链接必须被硬门禁拦截：{bad_url}"
        );
    }
}

#[test]
fn rtp_guide_download_and_redirects_are_limited_to_the_official_hosts_and_path() {
    let mut manifest = load_embedded_manifest().unwrap();
    let index = manifest
        .modules
        .iter()
        .position(|entry| entry.module_id.is_rpg_maker_rtp())
        .unwrap();
    manifest.modules[index].official_page_url =
        "https://www.rpgmakerofficial.com/support/rtp/".into();
    manifest.validate().unwrap();
    manifest.modules[index].official_page_url =
        "https://evil.rpgmakerofficial.com/support/rtp/".into();
    assert!(manifest.validate().is_err());

    let origin = "https://cdn.tkool.jp/updata/rtp/xp_rtp103.zip";
    assert!(is_allowed_redirect_for_origin(
        origin,
        "https://cdn.tkool.jp/updata/rtp/RTP_1.0-ja.zip"
    ));
    for url in [
        "https://cdn.tkool.jp/updata/rtp/sub/a.zip",
        "https://cdn.tkool.jp/updata/rtp/xp_rtp103.exe",
        "https://cdn.tkool.jp/updata/rtp/xp_rtp103.msi",
        "https://cdn.tkool.jp/updata/rtp/xp_rtp103.ZIP",
        "https://cdn.tkool.jp/other/xp_rtp103.zip",
        "https://cdn.tkool.jp/UPDATA/rtp/xp_rtp103.zip",
        "https://cdn.tkool.jp/updata/rtp/",
        "https://cdn.tkool.jp/updata/rtp/.zip",
        "https://cdn.tkool.jp/updata/rtp/NUL.zip",
        "https://cdn.tkool.jp/updata/rtp/a+b.zip",
        "https://cdn.tkool.jp/updata/rtp/a%2fb.zip",
        "https://cdn.tkool.jp/updata/rtp/a.zip?file=b.exe",
        "https://cdn.tkool.jp/updata/rtp/a.zip#fragment",
        "https://evil.cdn.tkool.jp/updata/rtp/a.zip",
        "http://cdn.tkool.jp/updata/rtp/a.zip",
    ] {
        assert!(validate_official_download_url(url).is_err(), "{url}");
        assert!(!is_allowed_redirect_for_origin(origin, url), "{url}");
    }
    for foreign in [
        "https://download.microsoft.com/download/a.zip",
        "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe",
        "https://objects.githubusercontent.com/a.zip",
    ] {
        assert!(
            !is_allowed_redirect_for_origin(origin, foreign),
            "{foreign}"
        );
        assert!(
            !is_allowed_redirect_for_origin(foreign, origin),
            "{foreign}"
        );
    }
}

#[test]
fn t03_sha256_streaming_and_mismatch_deletes_temp_file_immediately() {
    let ctx = IsolatedTestVault::new("sha256");
    fs::create_dir_all(&ctx.base_dir).unwrap();

    // 标准向量 "abc" -> ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
    let ok_temp = ctx.base_dir.join("ok_sample.tmp");
    fs::write(&ok_temp, b"abc").unwrap();
    let expected_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    let computed = compute_file_sha256_hex(&ok_temp).unwrap();
    assert_eq!(computed, expected_abc);

    // 1. SHA-256 大小写不敏感匹配放行，保留临时文件
    let (verified_sha, sig) = verify_downloaded_temp_file(
        &ok_temp,
        Some(&expected_abc.to_ascii_uppercase()),
        false,
        None,
    )
    .expect("SHA-256 匹配应放行");
    assert_eq!(verified_sha, expected_abc);
    assert!(!sig);
    assert!(ok_temp.exists(), "校验通过时临时文件应保留供后续拆包使用");

    // 2. SHA-256 不匹配：必须立即删除临时文件并返回错误
    let bad_temp = ctx.base_dir.join("tampered_download.tmp");
    fs::write(&bad_temp, b"tampered-binary-payload").unwrap();
    assert!(bad_temp.exists());

    let err = verify_downloaded_temp_file(
        &bad_temp,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        false,
        None,
    )
    .expect_err("SHA-256 不匹配必须报错中止");
    assert!(err.contains("SHA-256 校验失败"));
    assert!(
        !bad_temp.exists(),
        "SHA-256 校验失败后必须立即调用 fs::remove_file 删除临时文件"
    );
}

fn find_microsoft_signed_system_binary() -> PathBuf {
    let embedded_signed_candidates = [
        r"C:\Windows\System32\appverif.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ];
    embedded_signed_candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| {
            p.is_file()
                && verify_authenticode_signature(p, Some(MICROSOFT_PUBLISHER_ORG)).unwrap_or(false)
        })
        .expect("宿主 Windows 系统应存在由 Microsoft Corporation 内嵌签名的二进制")
}

#[test]
fn t04_win_verify_trust_authenticode_publisher_org_and_tamper_detection() {
    let ctx = IsolatedTestVault::new("wintrust");
    fs::create_dir_all(&ctx.base_dir).unwrap();

    let signed_system_bin = find_microsoft_signed_system_binary();
    let inspected = inspect_authenticode_signature(&signed_system_bin)
        .expect("解析微软签名二进制叶证书主体不应出错");
    assert!(inspected.trusted);
    assert_eq!(
        inspected.signer_organization.as_deref(),
        Some(MICROSOFT_PUBLISHER_ORG),
        "必须从叶证书准确提取出 Microsoft Corporation 组织主体"
    );

    assert!(
        verify_authenticode_signature(&signed_system_bin, Some(MICROSOFT_PUBLISHER_ORG)).unwrap(),
        "带 Microsoft Corporation 内嵌 Authenticode 签名的系统二进制必须通过校验"
    );

    // 即使 WinVerifyTrust == 0，只要期望的组织主体不匹配也必须被拒绝！
    assert!(
        !verify_authenticode_signature(&signed_system_bin, Some("Contoso Fake Publisher")).unwrap(),
        "叶证书组织主体不匹配期望发布者时必须返回 false"
    );

    // 若本机存在由非微软组织（如 Autodesk）有效签名的系统二进制，验证其同样被 Microsoft 门禁拒绝
    let third_party_bin = Path::new(r"C:\Windows\System32\AcSignOpt.exe");
    if third_party_bin.is_file() {
        let third_info = inspect_authenticode_signature(third_party_bin).unwrap();
        if third_info.trusted
            && third_info
                .signer_organization
                .as_deref()
                .is_some_and(|o| !o.eq_ignore_ascii_case(MICROSOFT_PUBLISHER_ORG))
        {
            assert!(
                !verify_authenticode_signature(third_party_bin, Some(MICROSOFT_PUBLISHER_ORG))
                    .unwrap(),
                "有效第三方签名绝不能冒充 Microsoft Corporation 签名通过"
            );
        }
    }

    // verify_downloaded_temp_file 遇到发布者主体不匹配时必须报错并立即删除临时副本
    let wrong_org_copy = ctx.base_dir.join("ms_signed_wrong_org.exe");
    fs::copy(&signed_system_bin, &wrong_org_copy).unwrap();
    let org_err =
        verify_downloaded_temp_file(&wrong_org_copy, None, true, Some("Unrelated Corp Ltd"))
            .expect_err("发布者组织主体不匹配必须报错中止");
    assert!(org_err.contains("发布者组织主体不匹配"));
    assert!(
        !wrong_org_copy.exists(),
        "发布者组织不匹配后必须立即销毁临时文件"
    );

    // 进一步验证防篡改能力：复制合法签名二进制并翻转中间 1 个字节，WinVerifyTrust 必须检出摘要破坏并返回 false
    let mut tampered_bytes = fs::read(&signed_system_bin).unwrap();
    let mid = tampered_bytes.len() / 2;
    tampered_bytes[mid] ^= 0xFF;
    let tampered_copy = ctx.base_dir.join("tampered_signed_copy.exe");
    fs::write(&tampered_copy, &tampered_bytes).unwrap();
    assert!(
        !verify_authenticode_signature(&tampered_copy, Some(MICROSOFT_PUBLISHER_ORG)).unwrap(),
        "篡改 1 个字节后的签名二进制必须被 WinVerifyTrust 拒绝"
    );

    // 本地构造的无签名伪 PE 临时文件必须返回 Ok(false)，且在要求签名时自动删除临时文件
    let unsigned_exe = ctx.base_dir.join("unsigned_dummy.exe");
    fs::write(
        &unsigned_exe,
        b"MZ\x90\x00\x03\x00\x00\x00unsigned-test-stub",
    )
    .unwrap();

    let unsigned_res =
        verify_authenticode_signature(&unsigned_exe, Some(MICROSOFT_PUBLISHER_ORG)).unwrap();
    assert!(!unsigned_res, "无签名临时文件绝对不能通过 WinVerifyTrust");

    let verify_err =
        verify_downloaded_temp_file(&unsigned_exe, None, true, Some(MICROSOFT_PUBLISHER_ORG))
            .expect_err("要求 Authenticode 签名时无签名文件必须被拒绝");
    assert!(verify_err.contains("Authenticode"));
    assert!(
        !unsigned_exe.exists(),
        "Authenticode 校验失败后必须立即删除无签名临时文件"
    );
}

#[test]
fn t05_lazy_list_status_and_verify_never_create_directories_on_disk() {
    let ctx = IsolatedTestVault::new("lazy");
    assert!(!ctx.vault.root().exists());

    let manager = RuntimePackManager::new();
    let statuses = manager
        .list_status(&ctx.vault)
        .expect("懒查询全部运行库状态应成功");
    assert_eq!(statuses.len(), 11);
    for st in &statuses {
        assert!(!st.installed);
        assert_eq!(st.installed_bytes, 0);
        assert_eq!(
            st.verification_state,
            RuntimeVerificationState::NotInstalled
        );
    }

    let single = manager
        .verify_module(&ctx.vault, RuntimeModuleId::LavFilters)
        .expect("懒校验单模块应成功");
    assert_eq!(
        single.verification_state,
        RuntimeVerificationState::NotInstalled
    );

    assert!(
        !ctx.vault.root().exists() && !ctx.vault.runtime_pack_dir().exists(),
        "list_status 与 verify_module 严禁在磁盘上创建尚不存在的 Vault 或 RuntimePack 目录"
    );
}

// 模拟官方 2.5.0.1 的文件布局，内容均为无害占位数据。
const LE_2501_FILES: &[(&str, &[u8])] = &[
    ("LEProc.exe", b"le-proc"),
    ("LoaderDll.dll", b"le-loader"),
    ("LocaleEmulator.dll", b"le-locale"),
    ("LEGUI.exe", b"le-gui"),
    ("LEInstaller.exe", b"le-installer"),
    ("LEUpdater.exe", b"le-updater"),
    ("LEVersion.xml", b"<version/>"),
    ("Lang/zh-CN.xml", b"<lang/>"),
];

#[test]
fn t06_download_pipeline_enforces_sha256_and_installs_verified_zip() {
    let ctx = IsolatedTestVault::new("dl-pipeline");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    let mut manifest = load_embedded_manifest().unwrap();
    let le_url = manifest
        .find_entry(RuntimeModuleId::LocaleEmulator)
        .unwrap()
        .download_url
        .clone()
        .unwrap();

    // 阶段 A：注入损坏载荷，测试下载管线因 SHA-256 不匹配中止并清空 .staging 临时文件
    fetcher.register(&le_url, b"corrupted-zip-stream".to_vec());
    let bad_mgr =
        RuntimePackManager::with_fetcher_and_manifest(manifest.clone(), fetcher.clone()).unwrap();
    let err = bad_mgr
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::LocaleEmulator)
        .expect_err("损坏下载包必须因 SHA-256 不匹配报错");
    assert!(err.contains("SHA-256 校验失败"));
    assert!(
        !ctx.vault
            .runtime_pack_dir()
            .join(RuntimeModuleId::LocaleEmulator.subdir_name())
            .exists(),
        "校验失败后不得创建目标运行库子目录"
    );
    let staging_downloads = ctx
        .vault
        .runtime_pack_dir()
        .join(".staging")
        .join("downloads");
    if staging_downloads.exists() {
        assert_eq!(
            fs::read_dir(&staging_downloads).unwrap().count(),
            0,
            "下载暂存目录不得残留未通过校验的临时文件"
        );
    }

    // 阶段 B：注册合法 ZIP 载荷并配置匹配 SHA-256，验证完整官方下载 -> 解压 -> Verified 闭环
    let valid_le_zip = build_zip_bytes(LE_2501_FILES);
    let valid_sha = sha256_bytes_hex(&valid_le_zip);
    for m in &mut manifest.modules {
        if m.module_id == RuntimeModuleId::LocaleEmulator {
            m.expected_sha256 = Some(valid_sha.clone());
        }
    }
    fetcher.register(&le_url, valid_le_zip);

    let ok_mgr = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap();
    let status = ok_mgr
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::LocaleEmulator)
        .expect("SHA-256 匹配的官方 ZIP 应成功解压入库");

    assert!(status.installed);
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        status.manifest_expected_sha256.as_deref(),
        Some(valid_sha.as_str())
    );
    assert_eq!(
        status.installed_source_sha256.as_deref(),
        Some(valid_sha.as_str())
    );
    assert!(status.installed_bytes > 0);
    assert_eq!(fetcher.calls().len(), 2);

    let le_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::LocaleEmulator.subdir_name());
    for &(name, bytes) in LE_2501_FILES {
        assert_eq!(fs::read(le_dir.join(name)).unwrap(), bytes);
    }
    assert!(le_dir.join(RECEIPT_FILE_NAME).is_file());
}

#[test]
fn locale_emulator_2501_pins_official_hash_and_rejects_each_missing_sentinel() {
    let id = RuntimeModuleId::LocaleEmulator;
    let required = ["LEProc.exe", "LoaderDll.dll", "LocaleEmulator.dll"];
    let manifest = load_embedded_manifest().unwrap();
    let entry = manifest.find_entry(id).unwrap();
    assert_eq!(entry.key_sentinel_files, required);
    assert_eq!(
        entry.expected_sha256.as_deref(),
        Some("808ff584426d52cc775ad6406da00622f454be95bd4c8fbca42eef4b7235ad5c")
    );

    for missing in required {
        let ctx = IsolatedTestVault::new("le-missing");
        let provider = RecordingMockSandboxProvider::noop_panic();
        let fetcher = Arc::new(InMemoryPackageFetcher::default());
        let files: Vec<_> = LE_2501_FILES
            .iter()
            .copied()
            .filter(|(name, _)| *name != missing)
            .collect();
        let zip = build_zip_bytes(&files);
        // 只在内存清单中匹配模拟包的哈希，确保实际到达标志文件校验。
        let mut mock = manifest.clone();
        mock.modules
            .iter_mut()
            .find(|m| m.module_id == id)
            .unwrap()
            .expected_sha256 = Some(sha256_bytes_hex(&zip));
        fetcher.register(entry.download_url.as_deref().unwrap(), zip);
        let manager = RuntimePackManager::with_fetcher_and_manifest(mock, fetcher).unwrap();
        let err = manager
            .download_and_install_module(&ctx.vault, &provider, id)
            .unwrap_err();
        assert!(
            err.contains("缺少核心标志文件") && err.contains(missing),
            "{err}"
        );
        assert!(!ctx.vault.runtime_pack_dir().join(id.subdir_name()).exists());
    }
}

#[test]
fn locale_emulator_requires_root_files_for_import_and_legacy_directories() {
    let ctx = IsolatedTestVault::new("le-root");
    let id = RuntimeModuleId::LocaleEmulator;
    let files: &[(&str, &[u8])] = &[
        ("LEProc.exe", b"proc"),
        ("nested/LoaderDll.dll", b"loader"),
        ("LocaleEmulator.dll", b"locale"),
    ];
    let zip = build_zip_bytes(files);
    let mut manifest = load_embedded_manifest().unwrap();
    manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == id)
        .unwrap()
        .expected_sha256 = Some(sha256_bytes_hex(&zip));
    let manager = RuntimePackManager::with_fetcher_and_manifest(
        manifest,
        Arc::new(InMemoryPackageFetcher::default()),
    )
    .unwrap();
    let provider = RecordingMockSandboxProvider::noop_panic();
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let source = ctx.base_dir.join("le.zip");
    fs::write(&source, zip).unwrap();
    let error = manager
        .import_local_package(&ctx.vault, &provider, id, &source)
        .unwrap_err();
    assert!(error.contains("缺少核心标志文件") && error.contains("LoaderDll.dll"));

    let dir = ctx.vault.runtime_pack_dir().join(id.subdir_name());
    assert!(!dir.exists());
    fs::create_dir_all(dir.join("nested")).unwrap();
    for &(name, bytes) in files {
        fs::write(dir.join(name), bytes).unwrap();
    }
    let status = manager.verify_module(&ctx.vault, id).unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Corrupted
    );
    assert!(!status.installed);
    fs::write(dir.join("loaderdll.DLL"), b"loader").unwrap();
    let status = manager.verify_module(&ctx.vault, id).unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );
}

#[test]
fn t07_local_zip_import_writes_receipt_and_detects_tampering_or_missing_as_corrupted() {
    let ctx = IsolatedTestVault::new("local-zip-tamper");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let provider = RecordingMockSandboxProvider::noop_panic();

    let lav_zip_bytes = build_zip_bytes(&[
        ("LAVVideo.ax", b"lav-video-filter-v0.79.2"),
        ("LAVAudio.ax", b"lav-audio-filter-v0.79.2"),
        ("LAVSplitter.ax", b"lav-splitter-filter-v0.79.2"),
        ("avcodec-lav-61.dll", b"ffmpeg-avcodec-payload"),
    ]);
    let lav_sha = sha256_bytes_hex(&lav_zip_bytes);
    let local_zip_path = ctx.base_dir.join("LAVFilters-0.79.2-x64.zip");
    fs::write(&local_zip_path, &lav_zip_bytes).unwrap();

    // 阶段 A：使用默认官方清单导入不匹配官方哈希的本地伪包 -> 必须直接被供应链门禁拒绝
    let default_mgr = RuntimePackManager::new();
    let mismatch_err = default_mgr
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::LavFilters,
            &local_zip_path,
        )
        .expect_err("未匹配官方白名单 SHA-256 的本地 ZIP 禁止直接解压入库");
    assert!(mismatch_err.contains("白名单 SHA-256"));

    // 阶段 B：使用清单锁定该测试包 SHA-256 后导入 -> 成功标为 Verified，随后篡改或投毒检出 Corrupted
    let mut manifest = load_embedded_manifest().unwrap();
    for m in &mut manifest.modules {
        if m.module_id == RuntimeModuleId::LavFilters {
            m.expected_sha256 = Some(lav_sha.clone());
        }
    }
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let manager = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();

    let imported = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::LavFilters,
            &local_zip_path,
        )
        .expect("命中白名单 SHA-256 的本地绿色 ZIP 导入应成功");

    assert!(imported.installed);
    assert_eq!(
        imported.verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        imported.manifest_expected_sha256.as_deref().map(str::len),
        Some(64)
    );
    assert_eq!(
        imported.installed_source_sha256.as_deref(),
        Some(lav_sha.as_str())
    );
    assert!(imported.installed_bytes > 0);

    let module_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::LavFilters.subdir_name());
    assert!(module_dir.join(RECEIPT_FILE_NAME).is_file());
    let lav_dir = module_dir.join("x64");

    // 未篡改前再次 verify_module 状态稳定保持一致
    let clean_check = manager
        .verify_module(&ctx.vault, RuntimeModuleId::LavFilters)
        .unwrap();
    assert_eq!(
        clean_check.verification_state,
        RuntimeVerificationState::Verified
    );

    // 篡改其中一个核心滤镜文件的 1 个字节 -> verify_module 必须立即检出 Corrupted！
    fs::write(lav_dir.join("LAVVideo.ax"), b"TAMPERED-MALICIOUS-FILTER").unwrap();
    let corrupted_check = manager
        .verify_module(&ctx.vault, RuntimeModuleId::LavFilters)
        .unwrap();
    assert!(!corrupted_check.installed);
    assert_eq!(
        corrupted_check.verification_state,
        RuntimeVerificationState::Corrupted
    );

    // 恢复原文件内容但往目录内偷偷塞入一个未登记的新文件 -> 同样必须检出 Corrupted！
    fs::write(lav_dir.join("LAVVideo.ax"), b"lav-video-filter-v0.79.2").unwrap();
    fs::write(lav_dir.join("untracked_injected.dll"), b"injected").unwrap();
    let injected_check = manager
        .verify_module(&ctx.vault, RuntimeModuleId::LavFilters)
        .unwrap();
    assert_eq!(
        injected_check.verification_state,
        RuntimeVerificationState::Corrupted
    );
}

#[test]
fn lav_download_keeps_both_architectures_and_verifies_legacy_receipts() {
    let ctx = IsolatedTestVault::new("lav-dual");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();
    let mut manifest = load_embedded_manifest().unwrap();
    let entry = manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::LavFilters)
        .unwrap();
    let names = [
        "LAVVideo.ax",
        "LAVAudio.ax",
        "LAVSplitter.ax",
        "avcodec-lav-61.dll",
    ];
    let x64_zip = build_zip_bytes(&names.map(|name| (name, b"x64".as_slice())));
    let x86_zip = build_zip_bytes(&names.map(|name| (name, b"x86".as_slice())));
    let x64_sha = sha256_bytes_hex(&x64_zip);
    entry.expected_sha256 = Some(x64_sha.clone());
    entry.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&x86_zip));
    fetcher.register(entry.download_url.as_deref().unwrap(), x64_zip);
    fetcher.register(&entry.additional_assets[0].download_url, x86_zip.clone());
    let manager = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap();
    let single_zip = ctx.base_dir.join("single-x86.zip");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    fs::write(&single_zip, x86_zip).unwrap();
    let single_x86 = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::LavFilters,
            &single_zip,
        )
        .unwrap();
    assert_eq!(
        single_x86.verification_state,
        RuntimeVerificationState::Verified
    );
    assert!(single_x86.needs_dual_arch_upgrade);

    let status = manager
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::LavFilters)
        .unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        status.manifest_expected_sha256,
        status.installed_source_sha256
    );
    assert_ne!(
        status.installed_source_sha256.as_deref(),
        Some(x64_sha.as_str())
    );
    assert!(!status.needs_dual_arch_upgrade);
    assert_eq!(fetcher.calls().len(), 2);

    let lav_dir = ctx.vault.runtime_pack_dir().join("lav_filters");
    for name in names {
        assert_eq!(fs::read(lav_dir.join("x64").join(name)).unwrap(), b"x64");
        assert_eq!(fs::read(lav_dir.join("x86").join(name)).unwrap(), b"x86");
        assert!(!lav_dir.join(name).exists());
    }
    let partial_import = manager.import_local_package(
        &ctx.vault,
        &provider,
        RuntimeModuleId::LavFilters,
        &single_zip,
    );
    assert!(partial_import.unwrap_err().contains("覆盖另一架构"));

    let receipt_path = lav_dir.join(RECEIPT_FILE_NAME);
    let mut receipt: RuntimeModuleReceipt =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    fs::remove_file(lav_dir.join("x86/avcodec-lav-61.dll")).unwrap();
    receipt
        .files
        .retain(|file| file.relative_path != "x86/avcodec-lav-61.dll");
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let incomplete = manager
        .verify_module(&ctx.vault, RuntimeModuleId::LavFilters)
        .unwrap();
    assert_eq!(
        incomplete.verification_state,
        RuntimeVerificationState::Corrupted
    );
    assert!(!incomplete.needs_dual_arch_upgrade);

    for name in names {
        fs::rename(lav_dir.join("x64").join(name), lav_dir.join(name)).unwrap();
        if name != "avcodec-lav-61.dll" {
            fs::remove_file(lav_dir.join("x86").join(name)).unwrap();
        }
    }
    receipt
        .files
        .retain(|file| file.relative_path.starts_with("x64/"));
    for file in &mut receipt.files {
        file.relative_path = file.relative_path.strip_prefix("x64/").unwrap().to_string();
    }
    receipt.source_package_sha256 = x64_sha;
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let legacy = manager
        .verify_module(&ctx.vault, RuntimeModuleId::LavFilters)
        .unwrap();
    assert_eq!(
        legacy.verification_state,
        RuntimeVerificationState::Verified
    );
    assert!(legacy.needs_dual_arch_upgrade);
    assert_eq!(
        serde_json::to_value(legacy).unwrap()["needsDualArchUpgrade"],
        true
    );

    let upgraded = manager
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::LavFilters)
        .unwrap();
    assert!(!upgraded.needs_dual_arch_upgrade);
    assert_eq!(
        upgraded.verification_state,
        RuntimeVerificationState::Verified
    );
}

#[test]
fn t08_local_zip_import_blocks_zip_slip_traversal_and_reserved_devices() {
    let ctx = IsolatedTestVault::new("zip-slip");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let provider = RecordingMockSandboxProvider::noop_panic();
    let fetcher = Arc::new(InMemoryPackageFetcher::default());

    for (case_name, malicious_entry) in [
        ("unix_parent_escape", "../../escaped_evil.dll"),
        ("win_parent_escape", r"sub\..\..\..\escaped_win.dll"),
        ("drive_prefix", r"C:\Windows\System32\evil.dll"),
        ("ntfs_ads", "LAVVideo.ax:$DATA"),
        ("reserved_device", "CON.dll"),
    ] {
        let zip_bytes = build_zip_bytes(&[
            ("LAVVideo.ax", b"ok1"),
            ("LAVAudio.ax", b"ok2"),
            ("LAVSplitter.ax", b"ok3"),
            (malicious_entry, b"malicious-escape-payload"),
        ]);
        let zip_sha = sha256_bytes_hex(&zip_bytes);
        let zip_path = ctx.base_dir.join(format!("malicious_{case_name}.zip"));
        fs::write(&zip_path, zip_bytes).unwrap();

        let mut manifest = load_embedded_manifest().unwrap();
        for m in &mut manifest.modules {
            if m.module_id == RuntimeModuleId::LavFilters {
                m.expected_sha256 = Some(zip_sha.clone());
            }
        }
        let manager =
            RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap();

        let res = manager.import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::LavFilters,
            &zip_path,
        );
        let err = res.expect_err(&format!(
            "必须拦截含恶意路径 {malicious_entry:?} 的 ZIP 归档"
        ));
        assert!(
            err.contains("Zip-Slip") || err.contains("安全拦截"),
            "应触发解压期路径穿越拦截，实际错误：{err}"
        );
    }

    assert!(
        !ctx.base_dir.join("escaped_evil.dll").exists()
            && !ctx.base_dir.join("escaped_win.dll").exists(),
        "Zip-Slip 防线拦截后绝不能有任何越界文件落地"
    );
}

#[test]
fn t09_openal_soft_nested_zip_auto_normalizes_soft_oal_to_openal32_dll() {
    let ctx = IsolatedTestVault::new("openal");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let provider = RecordingMockSandboxProvider::noop_panic();

    // 模拟官方 openal-soft-1.24.3-bin.zip 的真实嵌套目录结构
    let x86 = common::pe_machine_fixture(0x014c, b"x86");
    let x64 = common::pe_machine_fixture(0x8664, b"x64");
    let openal_zip = build_zip_bytes(&[
        ("openal-soft-1.24.3-bin/bin/Win32/soft_oal.dll", &x86),
        ("openal-soft-1.24.3-bin/bin/Win64/soft_oal.dll", &x64),
        ("OpenAL32.dll", &x64),
    ]);
    let openal_sha = sha256_bytes_hex(&openal_zip);
    let zip_path = ctx.base_dir.join("openal-soft-local.zip");
    fs::write(&zip_path, openal_zip).unwrap();

    let mut manifest = load_embedded_manifest().unwrap();
    for m in &mut manifest.modules {
        if m.module_id == RuntimeModuleId::OpenAlSoft {
            m.expected_sha256 = Some(openal_sha.clone());
        }
    }
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let manager = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();

    let status = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::OpenAlSoft,
            &zip_path,
        )
        .expect("OpenAL Soft 嵌套目录包导入应自动归一化成功");

    assert!(status.installed);
    let mod_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::OpenAlSoft.subdir_name());
    assert!(!mod_dir.join("OpenAL32.dll").exists());
    assert_eq!(
        fs::read(mod_dir.join("x64").join("OpenAL32.dll")).unwrap(),
        x64,
        "应同步提取 Win64 下的 soft_oal.dll 为 x64/OpenAL32.dll"
    );
    assert_eq!(
        fs::read(mod_dir.join("x86").join("OpenAL32.dll")).unwrap(),
        x86,
        "应同步提取 Win32 下的 soft_oal.dll 为 x86/OpenAL32.dll 兼顾 32 位老游戏"
    );

    let wrong_zip = build_zip_bytes(&[
        ("bin/Win32/soft_oal.dll", &x64),
        ("bin/Win64/soft_oal.dll", &x64),
    ]);
    let mut manifest = load_embedded_manifest().unwrap();
    manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::OpenAlSoft)
        .unwrap()
        .expected_sha256 = Some(sha256_bytes_hex(&wrong_zip));
    fs::write(&zip_path, wrong_zip).unwrap();
    let manager = RuntimePackManager::with_fetcher_and_manifest(
        manifest,
        Arc::new(InMemoryPackageFetcher::default()),
    )
    .unwrap();
    let err = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::OpenAlSoft,
            &zip_path,
        )
        .unwrap_err();
    assert!(err.contains("Win32/soft_oal.dll 位数不匹配"));
    assert_eq!(fs::read(mod_dir.join("x86/OpenAL32.dll")).unwrap(), x86);
}

#[test]
fn local_rtp_requires_guest_visible_assets_and_rejects_foreign_files_before_switch() {
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\nimage";
    let ctx = IsolatedTestVault::new("local-rtp-layout");
    let manager = RuntimePackManager::new();
    let id = RuntimeModuleId::RpgMakerVxAceRtp;
    let current = ctx.vault.runtime_pack_dir().join(id.subdir_name());
    fs::create_dir_all(&current).unwrap();
    fs::write(current.join("Window.png"), PNG).unwrap();
    // 即使标志文件名正确，旧目录缺少客体认可的结构也不能显示已安装。
    assert_eq!(
        manager
            .verify_module(&ctx.vault, id)
            .unwrap()
            .verification_state,
        RuntimeVerificationState::Corrupted
    );
    let source = ctx.base_dir.join("Setup.exe");
    fs::write(&source, b"mock").unwrap();
    for (extra, bytes) in [
        ("Window.png", PNG),
        ("readme.txt", b"unknown"),
        ("other/helper.dll", b"MZ"),
        ("RGSShelper.dll", b"MZ"),
        ("RGSS301.dll", b"MZ"),
        ("Graphics/System/plugin.dll", b"MZ"),
        ("Graphics/System/Other.png", b"MZ"),
        ("Audio/BGM/track.bin", b"OggS"),
        ("Data/Scripts.rvdata2", b"\x04\x08"),
        ("Fonts/picture.png", PNG),
        ("Other/Graphics/System/Second.png", PNG),
    ] {
        let provider = RecordingMockSandboxProvider::new(move |cfg, _| {
            let out = cfg
                .mapped_folders
                .iter()
                .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
                .unwrap()
                .host_folder
                .join("extracted");
            if extra != "Window.png" {
                fs::create_dir_all(out.join("Graphics/System")).unwrap();
                fs::write(out.join("Graphics/System/Window.png"), PNG).unwrap();
            }
            let file = out.join(extra);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            if extra == "RGSS301.dll" {
                // 文件名和架构均吻合，但 COFF 头只有可执行程序标志。
                fs::write(file, common::pe_machine_fixture(0x014c, b"renamed")).unwrap();
            } else {
                fs::write(file, bytes).unwrap();
            }
            Ok(0)
        });
        let err = manager
            .import_local_package(&ctx.vault, &provider, id, &source)
            .unwrap_err();
        assert!(
            err.contains(if extra == "Window.png" {
                "素材目录"
            } else {
                "未验证 RTP"
            }),
            "{extra}: {err}"
        );
        assert_eq!(fs::read(current.join("Window.png")).unwrap(), PNG);
        assert_eq!(fs::read_dir(&current).unwrap().count(), 1);
        for mount in &provider.recorded_starts.lock().unwrap()[0].mapped_folders {
            assert!(!mount.host_folder.exists(), "失败后必须清理暂存");
        }
    }
    let provider = RecordingMockSandboxProvider::new(|cfg, _| {
        let out = cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap()
            .host_folder
            .join("extracted/Enterbrain/RPGVXAce");
        for (name, bytes) in [
            ("Graphics/System/Window.png", PNG),
            ("Audio/SE/Effect.ogg", b"OggS"),
            ("Fonts/Example.ttf", b"\0\x01\0\0"),
            ("Data/Animations.rvdata2", b"\x04\x08"),
        ] {
            let file = out.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, bytes).unwrap();
        }
        Ok(0)
    });
    let status = manager
        .import_local_package(&ctx.vault, &provider, id, &source)
        .unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );
    assert_eq!(
        galvault_core::runtime_layout::find_rtp_root(&current),
        Some(current.join("Enterbrain/RPGVXAce"))
    );
    assert_eq!(manager.verify_module(&ctx.vault, id).unwrap(), status);
    fs::remove_file(current.join(RECEIPT_FILE_NAME)).unwrap();
    fs::write(current.join("foreign.bin"), b"unknown").unwrap();
    assert_eq!(
        manager
            .verify_module(&ctx.vault, id)
            .unwrap()
            .verification_state,
        RuntimeVerificationState::Corrupted
    );
}

#[test]
fn sandbox_output_root_junction_is_rejected_before_empty_fallback() {
    let ctx = IsolatedTestVault::new("rtp-output-root");
    let outside = ctx.base_dir.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let source = ctx.base_dir.join("setup.exe");
    fs::write(&source, b"mock").unwrap();
    let target = outside.clone();
    let provider = RecordingMockSandboxProvider::new(move |cfg, _| {
        let extracted = cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap()
            .host_folder
            .join("extracted");
        fs::remove_dir(&extracted).unwrap();
        create_ntfs_junction(&extracted, &target);
        Ok(0)
    });
    let err = RuntimePackManager::new()
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::RpgMakerXpRtp,
            &source,
        )
        .unwrap_err();
    assert!(err.contains("拆包输出根目录包含重解析点"), "{err}");
    assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
    assert!(provider.list().unwrap().is_empty());
}

#[test]
fn t10_local_exe_rtp_installer_uses_offline_sandbox_and_strips_dangerous_scripts() {
    let ctx = IsolatedTestVault::new("rtp-sandbox");
    // 模拟用户将下载的 RTP 安装包放在独立外部目录，其旁边还有一个宿主机敏感文件 secret_notes.txt
    let user_external_dir = ctx.base_dir.join("external_downloads");
    fs::create_dir_all(&user_external_dir).unwrap();
    fs::write(
        user_external_dir.join("secret_notes.txt"),
        b"DO-NOT-MOUNT-ME",
    )
    .unwrap();

    // 注意：该 .exe 内容并非真实可执行指令；若宿主机违背红线尝试直接 Command::new 执行它，必报错崩溃！
    let fake_rtp_installer = user_external_dir.join("RPGVXAce_RTP.exe");
    fs::write(
        &fake_rtp_installer,
        b"NOT-EXECUTABLE-ON-HOST-MUST-USE-SANDBOX",
    )
    .unwrap();

    let provider = RecordingMockSandboxProvider::new(|start_cfg, exec_req| {
        // 1. 断言强制断网与纯软件渲染最小攻击面
        assert_eq!(start_cfg.policy.network_mode, NetworkMode::Disabled);
        assert_eq!(start_cfg.policy.gpu_mode, GpuMode::SoftwareOnly);
        assert!(!start_cfg.policy.allow_clipboard);
        assert_eq!(exec_req.run_as, SandboxRunAs::System);

        // 2. 断言挂载点：Input 只读且仅包含单个副本文件（绝不泄露同目录的 secret_notes.txt！）
        let input_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_INPUT_DIR)
            .expect("必须存在 C:\\GalVault\\Input 只读挂载");
        assert!(input_mount.read_only, "C:\\GalVault\\Input 必须强制只读");
        assert!(
            !input_mount.host_folder.join("secret_notes.txt").exists(),
            "严禁将源文件所在的外部文件夹整体挂载暴露给沙盒"
        );

        let output_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .expect("必须存在 C:\\GalVault\\Profile 输出挂载");
        assert!(!output_mount.read_only);

        // 3. 模拟沙盒内拆包结果：写入合法 RTP 素材 + 故意夹带危险自启动脚本与残留卸载器 .exe
        let extracted = output_mount.host_folder.join("extracted");
        fs::create_dir_all(extracted.join("Graphics").join("System")).unwrap();
        fs::create_dir_all(extracted.join("Audio").join("BGM")).unwrap();
        fs::write(
            extracted.join("Graphics").join("System").join("Window.png"),
            b"\x89PNG\r\n\x1a\nRTP-WINDOW-SKIN",
        )
        .unwrap();
        fs::write(
            extracted.join("Audio").join("BGM").join("Theme1.ogg"),
            b"OggS-RTP-AUDIO",
        )
        .unwrap();
        let mut dll = common::pe_machine_fixture(0x014c, b"RGSS301");
        dll[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
        fs::write(extracted.join("RGSS301.dll"), dll).unwrap();

        // 夹带的恶意自启动与脚本文件（宿主机迁入前必须全部剔除！）
        fs::write(extracted.join("autorun.inf"), b"[autorun]\nopen=evil.exe").unwrap();
        fs::write(extracted.join("post_install.bat"), b"@echo off\ncalc.exe").unwrap();
        fs::write(extracted.join("backdoor.ps1"), b"Invoke-WebRequest evil").unwrap();
        fs::write(extracted.join("unins000.exe"), b"MZ-UNINSTALLER-RESIDUE").unwrap();

        Ok(0)
    });

    let manager = RuntimePackManager::new();
    let status = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::RpgMakerVxAceRtp,
            &fake_rtp_installer,
        )
        .expect("本地 RTP .exe 安装包应通过断网沙盒安全拆解入库");

    assert!(status.installed);
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );
    assert!(!status.requires_manual_import);
    assert_eq!(provider.recorded_starts.lock().unwrap().len(), 1);
    assert_eq!(provider.recorded_execs.lock().unwrap().len(), 1);
    assert!(
        provider.list().unwrap().is_empty(),
        "拆包完成后必须销毁一次性沙盒实例，严禁残留"
    );

    let rtp_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::RpgMakerVxAceRtp.subdir_name());
    assert!(rtp_dir.join("Graphics/System/Window.png").is_file());
    assert!(rtp_dir.join("Audio/BGM/Theme1.ogg").is_file());
    assert!(rtp_dir.join("RGSS301.dll").is_file());
    assert!(rtp_dir.join(RECEIPT_FILE_NAME).is_file());

    // 验证所有危险自启动脚本与多余 .exe 均已被彻底剔除！
    for forbidden in [
        "autorun.inf",
        "post_install.bat",
        "backdoor.ps1",
        "unins000.exe",
    ] {
        assert!(
            !rtp_dir.join(forbidden).exists(),
            "危险脚本或可执行残留 {forbidden} 必须在迁入 RuntimePack 前被剔除"
        );
    }

    // 再次调用 verify_module 核对回执完好通过
    let rechecked = manager
        .verify_module(&ctx.vault, RuntimeModuleId::RpgMakerVxAceRtp)
        .unwrap();
    assert_eq!(
        rechecked.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );
}

#[test]
fn sanitize_extracted_tree_removes_nested_exes_only_for_rtp() {
    let ctx = IsolatedTestVault::new("rtp-sanitize");
    for id in RuntimeModuleId::ALL {
        let root = ctx.base_dir.join(id.subdir_name());
        let nested = root.join("nested");
        fs::create_dir_all(&nested).unwrap();
        for name in ["unins000.exe", "tool.ExE", "setup.cmd", "RGSS.dll"] {
            fs::write(nested.join(name), b"mock").unwrap();
        }
        sanitize_extracted_tree(&root, id).unwrap();
        for name in ["unins000.exe", "tool.ExE"] {
            assert_eq!(
                nested.join(name).is_file(),
                !id.is_rpg_maker_rtp(),
                "{id:?}"
            );
        }
        assert!(!nested.join("setup.cmd").exists());
        assert!(nested.join("RGSS.dll").is_file());
    }
}

#[test]
fn t11_verified_rtp_download_and_local_zip_both_use_one_offline_sandbox() {
    let bytes = build_zip_bytes(&[
        ("RTP/Setup.exe", b"mock Inno Setup"),
        ("RTP/Setup-1.bin", b"mock data"),
    ]);
    let sha = sha256_bytes_hex(&bytes);
    for (id, key, value) in [
        (
            RuntimeModuleId::RpgMakerXpRtp,
            r"Enterbrain\RGSS\RTP",
            "Standard",
        ),
        (
            RuntimeModuleId::RpgMakerVxRtp,
            r"Enterbrain\RGSS2\RTP",
            "RPGVX",
        ),
        (
            RuntimeModuleId::RpgMakerVxAceRtp,
            r"Enterbrain\RGSS3\RTP",
            "RPGVXAce",
        ),
    ] {
        // 仅替换测试清单的摘要，沿用真实 URL、归档类型及素材标志文件。
        let mut manifest = load_embedded_manifest().unwrap();
        let entry = manifest
            .modules
            .iter_mut()
            .find(|m| m.module_id == id)
            .unwrap();
        entry.expected_sha256 = Some(sha.clone());
        let url = entry.download_url.clone().unwrap();
        let sentinel = format!("Graphics/System/{}", entry.key_sentinel_files[0]);
        let fetcher = Arc::new(InMemoryPackageFetcher::default());
        fetcher.register(&url, bytes.clone());
        let manager =
            RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap();

        for origin in [
            RuntimeInstallOrigin::OfficialDownload,
            RuntimeInstallOrigin::LocalImportVerified,
        ] {
            let ctx = IsolatedTestVault::new("rtp-verified");
            let input_name = if origin == RuntimeInstallOrigin::OfficialDownload {
                url.rsplit('/').next().unwrap()
            } else {
                "local_installer.zip"
            };
            let input_name = input_name.to_owned();
            let material = sentinel.clone();
            let expected = bytes.clone();
            let provider = RecordingMockSandboxProvider::new(move |cfg, req| {
                assert_eq!(cfg.policy.network_mode, NetworkMode::Disabled);
                assert_eq!(req.run_as, SandboxRunAs::System);
                assert!(req.command.contains(&format!(
                    "Expand-RtpZip '{SANDBOX_INPUT_DIR}\\{input_name}'"
                )));
                assert!(
                    req.command
                        .contains(&format!("$subkey = '{key}'; $valueName = '{value}'"))
                );
                assert!(req.command.contains("RGSS*.dll"));
                assert_eq!(req.command.matches('"').count(), 2);
                let input = cfg
                    .mapped_folders
                    .iter()
                    .find(|m| m.sandbox_folder == SANDBOX_INPUT_DIR)
                    .unwrap();
                assert!(input.read_only);
                assert_eq!(
                    fs::read(input.host_folder.join(&input_name)).unwrap(),
                    expected
                );
                let out = cfg
                    .mapped_folders
                    .iter()
                    .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
                    .unwrap()
                    .host_folder
                    .join("extracted");
                fs::create_dir_all(out.join("Graphics/System")).unwrap();
                fs::write(out.join(&material), b"image").unwrap();
                fs::write(out.join("RGSS.dll"), b"runtime").unwrap();
                fs::write(out.join("unins000.exe"), b"residue").unwrap();
                fs::write(out.join("Graphics/System/helper.EXE"), b"residue").unwrap();
                fs::write(out.join("install.ps1"), b"residue").unwrap();
                Ok(0)
            });
            let status = if origin == RuntimeInstallOrigin::OfficialDownload {
                manager
                    .download_and_install_module(&ctx.vault, &provider, id)
                    .unwrap()
            } else {
                fs::create_dir_all(&ctx.base_dir).unwrap();
                let source = ctx.base_dir.join("offline.ZIP");
                fs::write(&source, &bytes).unwrap();
                manager
                    .import_local_package(&ctx.vault, &provider, id, &source)
                    .unwrap()
            };
            assert_eq!(provider.recorded_starts.lock().unwrap().len(), 1);
            assert_eq!(provider.recorded_execs.lock().unwrap().len(), 1);
            assert!(provider.list().unwrap().is_empty());
            assert!(status.installed && !status.requires_manual_import);
            assert_eq!(
                status.verification_state,
                RuntimeVerificationState::Verified
            );
            assert_eq!(status.installed_source_sha256.as_ref(), Some(&sha));
            let root = ctx.vault.runtime_pack_dir().join(id.subdir_name());
            assert_eq!(fs::read(root.join(&sentinel)).unwrap(), b"image");
            assert!(root.join("RGSS.dll").is_file());
            for name in [
                "unins000.exe",
                "Graphics/System/helper.EXE",
                "install.ps1",
                "RTP/Setup-1.bin",
            ] {
                assert!(!root.join(name).exists(), "{id:?} 残留 {name}");
            }
            let receipt: RuntimeModuleReceipt =
                serde_json::from_slice(&fs::read(root.join(RECEIPT_FILE_NAME)).unwrap()).unwrap();
            assert_eq!(receipt.origin, origin);
            assert_eq!(receipt.source_package_sha256, sha);
            assert_eq!(receipt.files.len(), 2);
            assert_eq!(manager.verify_module(&ctx.vault, id).unwrap(), status);
        }
        assert_eq!(fetcher.calls(), [url]);
    }
}

#[test]
fn rtp_download_checks_hash_before_zip_preflight_and_never_starts_on_failure() {
    let ctx = IsolatedTestVault::new("rtp-rejected");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let id = RuntimeModuleId::RpgMakerXpRtp;
    let provider = RecordingMockSandboxProvider::noop_panic();
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let payload = b"not a zip";
    let mut manifest = load_embedded_manifest().unwrap();
    let entry = manifest
        .modules
        .iter_mut()
        .find(|e| e.module_id == id)
        .unwrap();
    fetcher.register(entry.download_url.as_deref().unwrap(), payload.to_vec());
    let manager = RuntimePackManager::with_fetcher(fetcher.clone());
    let err = manager
        .download_and_install_module(&ctx.vault, &provider, id)
        .unwrap_err();
    assert!(err.contains("SHA-256 校验失败"), "{err}");

    entry.expected_sha256 = Some(sha256_bytes_hex(payload));
    let manager = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();
    let source = ctx.base_dir.join("broken.zip");
    fs::write(&source, payload).unwrap();
    for result in [
        manager.download_and_install_module(&ctx.vault, &provider, id),
        manager.import_local_package(&ctx.vault, &provider, id, &source),
    ] {
        let err = result.unwrap_err();
        assert!(err.contains("中央目录预检未通过"), "{err}");
    }
    assert!(provider.recorded_starts.lock().unwrap().is_empty());
    assert!(!ctx.vault.runtime_pack_dir().join(id.subdir_name()).exists());
}

#[test]
fn t12_raw_file_format_and_frontend_camel_case_dto_contract() {
    let ctx = IsolatedTestVault::new("raw-dto");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    // 测试 RawFile 分发格式分支与精确 DTO JSON 字段契约
    let mut manifest = load_embedded_manifest().unwrap();
    let raw_payload = b"OTF-MOCK-FONT-DATA";
    let raw_sha = sha256_bytes_hex(raw_payload);
    let font_url = "https://github.com/notofonts/noto-cjk/releases/download/Sans2.004/NotoSansCJKjp-Regular.otf";

    for m in &mut manifest.modules {
        if m.module_id == RuntimeModuleId::NotoCjkJpFonts {
            m.download_url = Some(font_url.to_string());
            m.expected_sha256 = Some(raw_sha.clone());
            m.archive_format = RuntimeArchiveFormat::RawFile;
            m.raw_file_name = Some("NotoSansCJKjp-Regular.otf".to_string());
        }
    }
    fetcher.register(font_url, raw_payload.to_vec());

    let mgr = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();
    let status: RuntimeModuleStatus = mgr
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::NotoCjkJpFonts)
        .expect("RawFile 配方应成功入库");

    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Verified
    );
    let mut dummy_file = File::open(
        ctx.vault
            .runtime_pack_dir()
            .join("fonts")
            .join("NotoSansCJKjp-Regular.otf"),
    )
    .expect("RawFile 字体文件应已落盘");
    let mut check_buf = Vec::new();
    std::io::Read::read_to_end(&mut dummy_file, &mut check_buf).unwrap();
    assert_eq!(check_buf, raw_payload);

    // 验证 camelCase JSON 字段名 100% 对齐前端 TypeScript 契约（含拆分后的双 SHA-256 字段）
    let json_val = serde_json::to_value(&status).unwrap();
    assert_eq!(json_val["moduleId"], "notoCjkJpFonts");
    assert_eq!(json_val["subdirName"], "fonts");
    assert_eq!(json_val["installed"], true);
    assert_eq!(json_val["requiresManualImport"], false);
    assert_eq!(json_val["verificationState"], "verified");
    assert!(json_val.get("displayName").is_some());
    assert!(json_val.get("officialSourceUrl").is_some());
    assert_eq!(json_val["manifestExpectedSha256"], raw_sha);
    assert_eq!(json_val["installedSourceSha256"], raw_sha);
    assert!(json_val.get("expectedSha256").is_none());
    assert!(json_val.get("installedBytes").is_some());

    for (variant, expected_str) in [
        (RuntimeVerificationState::NotInstalled, "notInstalled"),
        (RuntimeVerificationState::Verified, "verified"),
        (RuntimeVerificationState::UnverifiedLocal, "unverifiedLocal"),
        (RuntimeVerificationState::Corrupted, "corrupted"),
    ] {
        assert_eq!(serde_json::to_value(variant).unwrap(), expected_str);
    }
}

#[test]
fn t13_galvault_service_runtime_pack_methods_e2e_contract() {
    use galvault_host::{AppSettings, GalVaultService, NoopSessionEventSink, SettingsStore};

    let ctx = IsolatedTestVault::new("svc-rtpack");
    let config_dir = ctx.base_dir.join("app_config");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = Arc::new(RecordingMockSandboxProvider::noop_panic());

    let mut manifest = load_embedded_manifest().unwrap();
    let le_url = manifest
        .find_entry(RuntimeModuleId::LocaleEmulator)
        .unwrap()
        .download_url
        .clone()
        .unwrap();
    let valid_le_zip = build_zip_bytes(LE_2501_FILES);
    let valid_sha = sha256_bytes_hex(&valid_le_zip);
    let openal_zip = build_zip_bytes(&[
        (
            "bin/Win32/soft_oal.dll",
            &common::pe_machine_fixture(0x014c, b"x86"),
        ),
        (
            "bin/Win64/soft_oal.dll",
            &common::pe_machine_fixture(0x8664, b"x64"),
        ),
    ]);
    let openal_sha = sha256_bytes_hex(&openal_zip);
    for m in &mut manifest.modules {
        if m.module_id == RuntimeModuleId::LocaleEmulator {
            m.expected_sha256 = Some(valid_sha.clone());
        } else if m.module_id == RuntimeModuleId::OpenAlSoft {
            m.expected_sha256 = Some(openal_sha.clone());
        }
    }
    fetcher.register(&le_url, valid_le_zip);

    let mgr = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();
    let settings_store = SettingsStore::new(&config_dir);
    let settings = AppSettings {
        vault_path: ctx.vault.root().to_string_lossy().into_owned(),
        theme_mode: "dark".to_string(),
        shelf_view_mode: "shelf3d".to_string(),
        ..AppSettings::default()
    };
    settings_store.save(&settings).unwrap();
    let service = GalVaultService::new(
        settings_store,
        provider as Arc<dyn SandboxProvider>,
        Arc::new(NoopSessionEventSink),
    )
    .unwrap()
    .with_runtime_pack_manager(mgr);

    let init_list = service.list_runtime_pack_status().unwrap();
    assert_eq!(init_list.len(), 11);
    assert!(
        init_list
            .iter()
            .all(|s| s.verification_state == RuntimeVerificationState::NotInstalled)
    );

    let dl_status = service
        .download_runtime_module(RuntimeModuleId::LocaleEmulator)
        .unwrap();
    assert!(dl_status.installed);
    assert_eq!(
        dl_status.verification_state,
        RuntimeVerificationState::Verified
    );

    let verified_status = service
        .verify_runtime_module(RuntimeModuleId::LocaleEmulator)
        .unwrap();
    assert_eq!(
        verified_status.verification_state,
        RuntimeVerificationState::Verified
    );

    let openal_zip_path = ctx.base_dir.join("openal_local.zip");
    fs::write(&openal_zip_path, openal_zip).unwrap();

    let local_status = service
        .import_local_runtime_package(
            RuntimeModuleId::OpenAlSoft,
            &openal_zip_path.to_string_lossy(),
        )
        .unwrap();
    assert!(local_status.installed);
    assert_eq!(
        local_status.verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        local_status.manifest_expected_sha256.as_deref(),
        Some(openal_sha.as_str())
    );
    assert_eq!(
        local_status.installed_source_sha256.as_deref(),
        Some(openal_sha.as_str())
    );
}

#[derive(Default)]
struct RecordingProgressSink {
    events: Mutex<Vec<RuntimeDownloadProgressEvent>>,
}

impl RuntimeProgressSink for RecordingProgressSink {
    fn on_progress(&self, event: RuntimeDownloadProgressEvent) {
        self.events.lock().unwrap().push(event);
    }
}

#[test]
fn custom_fetcher_cannot_report_more_than_the_single_asset_limit() {
    struct OversizedFetcher;
    impl PackageFetcher for OversizedFetcher {
        fn fetch_to_path(&self, _: &str, dest: &Path) -> Result<u64, String> {
            fs::write(dest, b"fixture").unwrap();
            Ok(512 * 1024 * 1024 + 1)
        }
    }
    let ctx = IsolatedTestVault::new("asset-limit");
    let manager = RuntimePackManager::with_fetcher(Arc::new(OversizedFetcher));
    let sink = RecordingProgressSink::default();
    let err = manager
        .download_and_install_module_with_progress(
            &ctx.vault,
            &RecordingMockSandboxProvider::noop_panic(),
            RuntimeModuleId::NotoCjkJpFonts,
            Some(&sink),
        )
        .unwrap_err();
    assert!(err.contains("超过上限"), "{err}");
    assert!(!ctx.vault.runtime_pack_dir().join(".staging").exists());
    assert!(
        sink.events
            .lock()
            .unwrap()
            .iter()
            .all(|e| e.phase == "downloading")
    );
}

fn check_download_replacement(corrupt: bool) {
    const FONT: &str = "NotoSansCJKjp-Regular.otf";
    let ctx = IsolatedTestVault::new("verify-commit");
    let id = RuntimeModuleId::NotoCjkJpFonts;
    let provider = RecordingMockSandboxProvider::noop_panic();
    let manager_for = |bytes: &[u8]| {
        let mut manifest = load_embedded_manifest().unwrap();
        let entry = manifest
            .modules
            .iter_mut()
            .find(|m| m.module_id == id)
            .unwrap();
        entry.archive_format = RuntimeArchiveFormat::RawFile;
        entry.raw_file_name = Some(FONT.into());
        entry.expected_sha256 = Some(sha256_bytes_hex(bytes));
        let fetcher = Arc::new(InMemoryPackageFetcher::default());
        fetcher.register(entry.download_url.as_deref().unwrap(), bytes.to_vec());
        RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap()
    };
    let old = manager_for(b"old");
    old.download_and_install_module(&ctx.vault, &provider, id)
        .unwrap();
    let target = ctx.vault.runtime_pack_dir().join(id.subdir_name());
    let old_receipt = fs::read(target.join(RECEIPT_FILE_NAME)).unwrap();

    struct Probe<'a> {
        target: &'a Path,
        corrupt: bool,
        phases: Mutex<Vec<String>>,
    }
    impl Probe<'_> {
        fn backup(&self) -> Option<PathBuf> {
            fs::read_dir(self.target.parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|p| {
                    p.file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with(".bak-")
                })
        }
    }
    impl RuntimeProgressSink for Probe<'_> {
        fn on_progress(&self, event: RuntimeDownloadProgressEvent) {
            let mut phases = self.phases.lock().unwrap();
            if event.phase == "verifying" && phases.iter().any(|p| p == "extracting") {
                assert_eq!(fs::read(self.backup().unwrap().join(FONT)).unwrap(), b"old");
                assert_eq!(fs::read(self.target.join(FONT)).unwrap(), b"new");
                if self.corrupt {
                    fs::write(self.target.join(FONT), b"bad").unwrap();
                }
            }
            if event.phase == "completed" {
                assert!(self.backup().is_none(), "发送完成事件时旧备份应已清理");
            }
            phases.push(event.phase);
        }
    }
    let probe = Probe {
        target: &target,
        corrupt,
        phases: Mutex::default(),
    };
    let result = manager_for(b"new").download_and_install_module_with_progress(
        &ctx.vault,
        &provider,
        id,
        Some(&probe),
    );
    let phases = probe.phases.lock().unwrap();
    assert!(phases.windows(2).any(|p| p == ["extracting", "verifying"]));
    assert!(probe.backup().is_none());
    assert!(!ctx.vault.runtime_pack_dir().join(".staging").exists());
    if corrupt {
        let err = result.unwrap_err();
        assert!(err.contains("损坏") && err.contains("已恢复"), "{err}");
        assert!(!phases.iter().any(|p| p == "completed"));
        assert_eq!(fs::read(target.join(FONT)).unwrap(), b"old");
        assert_eq!(
            fs::read(target.join(RECEIPT_FILE_NAME)).unwrap(),
            old_receipt
        );
        assert_eq!(
            old.verify_module(&ctx.vault, id)
                .unwrap()
                .verification_state,
            RuntimeVerificationState::Verified
        );
    } else {
        assert_eq!(
            result.unwrap().verification_state,
            RuntimeVerificationState::Verified
        );
        assert_eq!(fs::read(target.join(FONT)).unwrap(), b"new");
        assert_eq!(phases.iter().filter(|p| *p == "completed").count(), 1);
        assert_eq!(phases.last().unwrap(), "completed");
    }
}

#[test]
fn corrupted_after_migration_restores_previous_install_without_completion() {
    check_download_replacement(true);
}

#[test]
fn verified_replacement_cleans_backup_before_completion() {
    check_download_replacement(false);
}

#[test]
fn t14_vcredist_dx9_multi_asset_single_sandbox_extraction_x86_x64() {
    let ctx = IsolatedTestVault::new("vcredist-dx9-multi");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());

    let mut manifest = load_embedded_manifest().unwrap();
    let vc_x64_bytes = b"MOCK-VC-REDIST-X64-INSTALLER".to_vec();
    let vc_x86_bytes = b"MOCK-VC-REDIST-X86-INSTALLER".to_vec();
    let dx9_bytes = b"MOCK-DIRECTX-JUN2010-REDIST".to_vec();

    let vc_entry = manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::VcRedistDx9)
        .unwrap();
    assert_eq!(vc_entry.additional_assets.len(), 2);

    let url_x64 = vc_entry.download_url.clone().unwrap();
    let url_x86 = vc_entry.additional_assets[0].download_url.clone();
    let url_dx9 = vc_entry.additional_assets[1].download_url.clone();

    // 离线单测关闭微软 Authenticode 强制校验，改用精确 SHA-256 核验三份安装包
    vc_entry.require_authenticode = false;
    vc_entry.expected_sha256 = Some(sha256_bytes_hex(&vc_x64_bytes));
    vc_entry.additional_assets[0].require_authenticode = false;
    vc_entry.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&vc_x86_bytes));
    vc_entry.additional_assets[1].require_authenticode = false;
    vc_entry.additional_assets[1].expected_sha256 = Some(sha256_bytes_hex(&dx9_bytes));

    fetcher.register(&url_x64, vc_x64_bytes.clone());
    fetcher.register(&url_x86, vc_x86_bytes.clone());
    fetcher.register(&url_dx9, dx9_bytes.clone());

    let provider = RecordingMockSandboxProvider::new(move |start_cfg, exec_req| {
        assert_eq!(start_cfg.policy.network_mode, NetworkMode::Disabled);
        assert_eq!(start_cfg.policy.gpu_mode, GpuMode::SoftwareOnly);
        assert_eq!(exec_req.run_as, SandboxRunAs::System);

        // 验证三份安装包在同一个一次性断网沙盒会话内一并挂载进只读 Input 目录
        let input_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_INPUT_DIR)
            .expect("必须存在只读 Input 挂载");
        assert!(input_mount.read_only);
        assert_eq!(
            fs::read(input_mount.host_folder.join("vc_redist.x64.exe")).unwrap(),
            vc_x64_bytes
        );
        assert_eq!(
            fs::read(input_mount.host_folder.join("vc_redist.x86.exe")).unwrap(),
            vc_x86_bytes
        );
        assert_eq!(
            fs::read(input_mount.host_folder.join("directx_Jun2010_redist.exe")).unwrap(),
            dx9_bytes
        );

        // 验证静默拆解命令涵盖 x64/x86 VC++、DirectX 9.0c DXSETUP 以及 System32/SysWOW64 双架构提取
        let cmd = &exec_req.command;
        assert!(cmd.contains("vc_redist.x64.exe"));
        assert!(cmd.contains("vc_redist.x86.exe"));
        assert!(cmd.contains("directx_Jun2010_redist.exe"));
        assert!(cmd.contains(r"C:\Windows\Temp\gv_dx9"));
        assert!(cmd.contains("DXSETUP.exe"));
        assert!(cmd.contains(r"C:\Windows\System32"));
        assert!(cmd.contains(r"C:\Windows\SysWOW64"));
        assert!(cmd.contains("d3dx9_"));
        assert!(cmd.contains("xaudio2_"));
        assert!(cmd.contains("mfc140"));

        // 模拟沙盒向 extracted\x64 与 extracted\x86 输出双架构核心 DLL
        let out_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap();
        let out_x64 = out_mount.host_folder.join("extracted").join("x64");
        let out_x86 = out_mount.host_folder.join("extracted").join("x86");
        fs::create_dir_all(&out_x64).unwrap();
        fs::create_dir_all(&out_x86).unwrap();
        fs::write(out_x64.join("vcruntime140.dll"), b"x64-vcruntime").unwrap();
        fs::write(out_x64.join("msvcp140.dll"), b"x64-msvcp").unwrap();
        fs::write(out_x64.join("d3dx9_43.dll"), b"x64-d3dx9").unwrap();
        fs::write(out_x86.join("vcruntime140.dll"), b"x86-vcruntime").unwrap();
        fs::write(out_x86.join("msvcp140.dll"), b"x86-msvcp").unwrap();
        fs::write(out_x86.join("d3dx9_43.dll"), b"x86-d3dx9").unwrap();
        fs::write(out_x86.join("xinput1_3.dll"), b"x86-xinput").unwrap();

        Ok(0)
    });

    let sink = RecordingProgressSink::default();
    let mgr = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap();
    let status = mgr
        .download_and_install_module_with_progress(
            &ctx.vault,
            &provider,
            RuntimeModuleId::VcRedistDx9,
            Some(&sink),
        )
        .expect("vcRedistDx9 三包单沙盒合并拆解应成功入库");

    assert!(status.installed);
    assert_eq!(status.version, "14.42+DX9c-x86_x64");
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal,
        "模拟包仅检查了固定哈希，缺少微软发布者签名的回执必须降级"
    );
    assert_eq!(fetcher.calls().len(), 3, "必须依次请求主包与 2 个附加资产");
    assert_eq!(
        provider.recorded_starts.lock().unwrap().len(),
        1,
        "多包 SandboxInstaller 必须在同一个一次性断网沙盒会话内完成拆解"
    );
    assert_eq!(provider.recorded_execs.lock().unwrap().len(), 1);
    assert_eq!(
        *provider.exec_timeouts.lock().unwrap(),
        [Duration::from_secs(900)]
    );
    assert!(provider.list().unwrap().is_empty());

    let mod_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::VcRedistDx9.subdir_name());
    assert!(mod_dir.join("x64/vcruntime140.dll").is_file());
    assert!(mod_dir.join("x64/d3dx9_43.dll").is_file());
    assert!(mod_dir.join("x86/vcruntime140.dll").is_file());
    assert!(mod_dir.join("x86/d3dx9_43.dll").is_file());
    assert!(mod_dir.join("x86/xinput1_3.dll").is_file());
    assert!(mod_dir.join(RECEIPT_FILE_NAME).is_file());
}

#[test]
fn t15_dotnet_desktop_dual_arch_zip_merge_and_progress_sink_events() {
    let ctx = IsolatedTestVault::new("dotnet-dual-progress");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    // 使用宿主机自带的 Microsoft Corporation 内嵌签名二进制作为模拟 dotnet.exe，完整演练真实微软验签门禁
    let ms_signed_bytes = fs::read(find_microsoft_signed_system_binary()).unwrap();
    let zip_x64 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"MZ-hostfxr-x64"),
        (
            "shared/Microsoft.WindowsDesktop.App/8.0.11/System.Windows.Forms.dll",
            b"MZ-winforms-x64",
        ),
    ]);
    let zip_x86 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"MZ-hostfxr-x86"),
        (
            "shared/Microsoft.WindowsDesktop.App/8.0.11/PresentationFramework.dll",
            b"MZ-wpf-x86",
        ),
    ]);
    let sha_x64 = sha256_bytes_hex(&zip_x64);
    let sha_x86 = sha256_bytes_hex(&zip_x86);
    let expected_total_dl = (zip_x64.len() + zip_x86.len()) as u64;

    let mut manifest = load_embedded_manifest().unwrap();
    let dotnet_entry = manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::DotNetXna)
        .unwrap();
    let url_x64 = dotnet_entry.download_url.clone().unwrap();
    let url_x86 = dotnet_entry.additional_assets[0].download_url.clone();
    dotnet_entry.expected_sha256 = Some(sha_x64);
    dotnet_entry.additional_assets[0].expected_sha256 = Some(sha_x86);

    fetcher.register(&url_x64, zip_x64);
    fetcher.register(&url_x86, zip_x86);

    let sink = RecordingProgressSink::default();
    let mgr = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();
    let status = mgr
        .download_and_install_module_with_progress(
            &ctx.vault,
            &provider,
            RuntimeModuleId::DotNetXna,
            Some(&sink),
        )
        .expect("dotNetXna x64+x86 双架构归档合并安装应成功");

    assert!(status.installed);
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Verified
    );

    let dotnet_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::DotNetXna.subdir_name());
    assert_eq!(
        fs::read(dotnet_dir.join("dotnet.exe")).unwrap(),
        ms_signed_bytes
    );
    assert_eq!(
        fs::read(dotnet_dir.join("x86/dotnet.exe")).unwrap(),
        ms_signed_bytes
    );
    assert!(
        dotnet_dir
            .join("shared/Microsoft.WindowsDesktop.App/8.0.11/System.Windows.Forms.dll")
            .is_file()
    );
    assert!(
        dotnet_dir
            .join("x86/shared/Microsoft.WindowsDesktop.App/8.0.11/PresentationFramework.dll")
            .is_file()
    );

    // 断言实时进度事件序列：覆盖 downloading -> verifying -> extracting -> completed 且单调递增至 100%
    let events = sink.events.lock().unwrap().clone();
    assert!(events.len() >= 5, "进度接收器应收到完整的阶段流转事件");
    assert!(
        events
            .iter()
            .all(|e| e.module_id == RuntimeModuleId::DotNetXna)
    );
    assert_eq!(events.first().unwrap().phase, "downloading");
    assert!(events.iter().any(|e| e.phase == "verifying"));
    assert!(events.iter().any(|e| e.phase == "extracting"));
    let last = events.last().unwrap();
    assert_eq!(last.phase, "completed");
    assert_eq!(last.percent, Some(100.0));
    assert_eq!(last.downloaded_bytes, expected_total_dl);
    assert_eq!(last.total_bytes, Some(expected_total_dl));

    for pair in events.windows(2) {
        assert!(
            pair[1].downloaded_bytes >= pair[0].downloaded_bytes,
            "已下载字节数必须单调不减"
        );
        if let (Some(p0), Some(p1)) = (pair[0].percent, pair[1].percent) {
            assert!(p1 >= p0, "平滑进度百分比必须单调不减：{p0} -> {p1}");
        }
    }
}

#[test]
fn t16_manifest_additional_assets_security_gate_blocks_untrusted_or_traversal() {
    let base = load_embedded_manifest().unwrap();

    // 1. 拦截非白名单域名的附加资产链接
    let mut bad_url_manifest = base.clone();
    bad_url_manifest.modules[0]
        .additional_assets
        .push(RuntimeAdditionalAsset {
            download_url: "https://evil-mirror.example.org/vc_redist.x86.exe".to_string(),
            expected_sha256: None,
            require_authenticode: true,
            archive_format: RuntimeArchiveFormat::SandboxInstaller,
            extract_subdir: None,
            raw_file_name: Some("vc_redist.x86.exe".to_string()),
        });
    assert!(bad_url_manifest.validate().is_err());

    // 2. 拦截含 '..' 路径穿越的 extractSubdir
    let mut bad_subdir_manifest = base.clone();
    bad_subdir_manifest.modules[1].additional_assets[0].extract_subdir =
        Some("../escape".to_string());
    assert!(bad_subdir_manifest.validate().is_err());

    // 3. 拦截含子目录层级的 rawFileName
    let mut bad_raw_manifest = base;
    bad_raw_manifest.modules[0].additional_assets[0].raw_file_name =
        Some("sub/vc_redist.x86.exe".to_string());
    assert!(bad_raw_manifest.validate().is_err());
}

fn create_ntfs_junction(link_path: &Path, target_path: &Path) {
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link_path.to_string_lossy(),
            &target_path.to_string_lossy(),
        ])
        .output()
        .expect("执行 mklink /J 创建测试 Junction 应成功");
    assert!(
        status.status.success(),
        "创建 NTFS Junction 失败：{}",
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn t17_redirect_allowlist_enforces_strict_source_family_isolation() {
    let ms_origin = "https://aka.ms/vs/17/release/vc_redist.x64.exe";
    let dotnet_origin = "https://builds.dotnet.microsoft.com/dotnet/WindowsDesktop/8.0.11/windowsdesktop-runtime-8.0.11-win-x64.zip";
    let seven_zip_origin = "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe";
    let adoptium_origin = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.5%2B11/OpenJDK21U-jre_x64_windows_hotspot_21.0.5_11.zip";

    // 同来源族放行
    assert!(is_allowed_redirect_for_origin(
        ms_origin,
        "https://download.visualstudio.microsoft.com/download/pr/abc/VC_redist.x64.exe"
    ));
    assert!(is_allowed_redirect_for_origin(
        dotnet_origin,
        "https://download.microsoft.com/dotnet/8.0.11/pkg.zip"
    ));
    assert!(is_allowed_redirect_for_origin(
        seven_zip_origin,
        "https://release-assets.githubusercontent.com/github-production-release-asset/466446150/abc"
    ));
    assert!(is_allowed_redirect_for_origin(
        adoptium_origin,
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/abc"
    ));

    // 严禁跨来源族跳转与跨 GitHub 仓库跳转
    assert!(
        !is_allowed_redirect_for_origin(
            ms_origin,
            "https://release-assets.githubusercontent.com/github-production-release-asset/123/evil.exe"
        ),
        "微软来源族绝不允许重定向至 GitHub CDN"
    );
    assert!(
        !is_allowed_redirect_for_origin(
            ms_origin,
            "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe"
        ),
        "微软来源族绝不允许重定向至 github.com"
    );
    assert!(
        !is_allowed_redirect_for_origin(
            seven_zip_origin,
            "https://download.microsoft.com/download/anything.exe"
        ),
        "GitHub 来源族绝不允许重定向至微软域"
    );
    assert!(
        !is_allowed_redirect_for_origin(
            seven_zip_origin,
            "https://download.visualstudio.microsoft.com/download/pr/a/b.exe"
        ),
        "GitHub 来源族绝不允许重定向至 Visual Studio 域"
    );
    assert!(
        !is_allowed_redirect_for_origin(seven_zip_origin, adoptium_origin),
        "7-Zip 仓库下载绝不允许重定向至另一 GitHub 仓库（Adoptium）"
    );
    assert!(
        !is_allowed_redirect_for_origin(
            adoptium_origin,
            "http://release-assets.githubusercontent.com/downgrade.zip"
        ),
        "严禁 HTTP 明文降级重定向"
    );
    assert!(
        !is_allowed_redirect_for_origin(
            ms_origin,
            "https://evil-mirror.example.com/vc_redist.x64.exe"
        ),
        "严禁重定向至非白名单第三方域"
    );
}

#[test]
fn t18_dotnet_invalid_signature_aborts_and_cleans_real_install_staging_dir() {
    let ctx = IsolatedTestVault::new("dotnet-bad-sig-clean");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    // 故意构造无签名的伪 dotnet.exe，并让 ZIP SHA-256 匹配测试清单，从而精准触发解压后 dotnet.exe 验签门禁
    let bad_zip_x64 = build_zip_bytes(&[
        ("dotnet.exe", b"MZ-UNSIGNED-FAKE-DOTNET-X64"),
        ("hostfxr.dll", b"MZ-hostfxr-x64"),
    ]);
    let bad_zip_x86 = build_zip_bytes(&[
        ("dotnet.exe", b"MZ-UNSIGNED-FAKE-DOTNET-X86"),
        ("hostfxr.dll", b"MZ-hostfxr-x86"),
    ]);

    let mut manifest = load_embedded_manifest().unwrap();
    let dotnet_entry = manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::DotNetXna)
        .unwrap();
    let url_x64 = dotnet_entry.download_url.clone().unwrap();
    let url_x86 = dotnet_entry.additional_assets[0].download_url.clone();
    dotnet_entry.expected_sha256 = Some(sha256_bytes_hex(&bad_zip_x64));
    dotnet_entry.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&bad_zip_x86));

    fetcher.register(&url_x64, bad_zip_x64);
    fetcher.register(&url_x86, bad_zip_x86);

    let mgr = RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher).unwrap();
    let err = mgr
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::DotNetXna)
        .expect_err("无签名 dotnet.exe 必须被 Authenticode 门禁报错中止");
    assert!(
        err.contains(MICROSOFT_PUBLISHER_ORG) && err.contains("Authenticode"),
        "错误信息应明确指出微软签名校验失败：{err}"
    );

    let dotnet_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::DotNetXna.subdir_name());
    assert!(
        !dotnet_dir.exists(),
        "验签失败中止后绝不能生成正式 dotnet_xna 目录"
    );

    // 核对真实暂存前缀 `install-` 已被彻底清理，且 .staging 不得残留任何临时文件或子目录
    let staging_root = ctx.vault.runtime_pack_dir().join(".staging");
    if staging_root.exists() {
        let remaining: Vec<String> = fs::read_dir(&staging_root)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !remaining.iter().any(|name| name.starts_with("install-")),
            "验签失败后必须立即清理真实的 install-* 暂存目录，当前残留：{:?}",
            remaining
        );
        assert!(
            remaining.is_empty(),
            "验签失败后 .staging 不得残留任何临时子目录，当前残留：{:?}",
            remaining
        );
    }
}

#[test]
fn t19_status_separates_manifest_and_installed_sha_and_refuses_blind_official_verified() {
    let ctx = IsolatedTestVault::new("sha-separation");
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    // 无验证依据的清单在下载前拒绝。再以已换版清单检查旧版回执。
    let mut manifest = load_embedded_manifest().unwrap();
    let locale_entry = manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::LocaleEmulator)
        .unwrap();
    let locale_url = locale_entry.download_url.clone().unwrap();
    let current_sha = locale_entry.expected_sha256.take().unwrap();
    assert!(
        RuntimePackManager::with_fetcher_and_manifest(manifest.clone(), fetcher.clone()).is_err()
    );
    assert!(fetcher.calls().is_empty());

    let locale_zip = build_zip_bytes(LE_2501_FILES);
    let actual_sha = sha256_bytes_hex(&locale_zip);
    fetcher.register(&locale_url, locale_zip);

    manifest
        .modules
        .iter_mut()
        .find(|m| m.module_id == RuntimeModuleId::LocaleEmulator)
        .unwrap()
        .expected_sha256 = Some(actual_sha.clone());
    let installer =
        RuntimePackManager::with_fetcher_and_manifest(manifest, fetcher.clone()).unwrap();
    installer
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::LocaleEmulator)
        .expect("下载入库应完成");
    let mgr = RuntimePackManager::with_fetcher(fetcher);
    let status = mgr
        .verify_module(&ctx.vault, RuntimeModuleId::LocaleEmulator)
        .unwrap();

    assert_eq!(
        status.manifest_expected_sha256,
        Some(current_sha),
        "严禁把旧版实测哈希回填为当前清单预期值"
    );
    assert_eq!(
        status.installed_source_sha256.as_deref(),
        Some(actual_sha.as_str()),
        "installedSourceSha256 必须真实反映实测安装包 SHA-256"
    );
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal,
        "既未命中官方固定哈希又无预期签名主体核验时，严禁仅凭 OfficialDownload 一律标绿 Verified"
    );

    // 同步确认手工伪造回执中 origin=OfficialDownload + authenticodeVerified=true 对非微软组件同样不能伪造 Verified
    let locale_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::LocaleEmulator.subdir_name());
    let receipt_path = locale_dir.join(RECEIPT_FILE_NAME);
    let mut receipt: RuntimeModuleReceipt =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    receipt.origin = RuntimeInstallOrigin::OfficialDownload;
    receipt.authenticode_verified = true;
    receipt.authenticode_publisher = Some("Arbitrary Third-Party CA".to_string());
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .unwrap();

    let reverified = mgr
        .verify_module(&ctx.vault, RuntimeModuleId::LocaleEmulator)
        .unwrap();
    assert_eq!(
        reverified.verification_state,
        RuntimeVerificationState::UnverifiedLocal,
        "非微软组件绝不能把任意第三方签名当作官方 Verified"
    );
}

#[test]
fn t20_local_import_rejects_untrusted_packages_and_cleans_staging_copy() {
    let ctx = IsolatedTestVault::new("local-untrusted-reject");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let provider = RecordingMockSandboxProvider::noop_panic();
    let manager = RuntimePackManager::new();

    // 1. 固定哈希组件传入未匹配官方哈希的本地 .zip -> 拒绝在宿主机解压
    let rogue_zip = build_zip_bytes(&[("OpenAL32.dll", b"rogue-dll")]);
    let rogue_zip_path = ctx.base_dir.join("rogue_openal.zip");
    fs::write(&rogue_zip_path, rogue_zip).unwrap();
    for id in [RuntimeModuleId::OpenAlSoft, RuntimeModuleId::SevenZipCli] {
        let zip_err = manager
            .import_local_package(&ctx.vault, &provider, id, &rogue_zip_path)
            .expect_err("普通 ZIP 与沙盒安装包均须拒绝未匹配官方哈希的非 RTP ZIP");
        assert!(zip_err.contains("白名单 SHA-256"), "{zip_err}");
        assert!(!ctx.vault.runtime_pack_dir().join(id.subdir_name()).exists());
    }

    // 2. 固定哈希非微软组件（7-Zip）传入带系统有效签名但哈希不匹配的 .exe -> 必须拒绝（绝不把有效签名冒充官方 Verified）
    let signed_exe_copy = ctx.base_dir.join("not_7zip_but_signed.exe");
    fs::copy(find_microsoft_signed_system_binary(), &signed_exe_copy).unwrap();
    let seven_err = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::SevenZipCli,
            &signed_exe_copy,
        )
        .expect_err("固定哈希组件未命中清单 SHA-256 时即便带有效签名也必须拒绝");
    assert!(seven_err.contains("白名单 SHA-256"));

    // 3. 微软动态强签组件（vcRedistDx9）传入无签名 .exe 或未锁定 .zip -> 必须全部拒绝
    let unsigned_vc = ctx.base_dir.join("fake_vcredist.exe");
    fs::write(&unsigned_vc, b"MZ-UNSIGNED-FAKE-VC").unwrap();
    let vc_err = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::VcRedistDx9,
            &unsigned_vc,
        )
        .expect_err("无签名伪 VC++ 安装包必须被微软发布者签名门禁拒绝");
    assert!(vc_err.contains(MICROSOFT_PUBLISHER_ORG));

    // 4. 非手动微软动态强签组件（vcRedistDx9）传入未锁定哈希的本地 .zip -> 禁止宿主机无条件解压或入库
    let untrusted_vc_zip = ctx.base_dir.join("untrusted_vc.zip");
    fs::write(
        &untrusted_vc_zip,
        build_zip_bytes(&[("vcruntime140.dll", b"fake-dll")]),
    )
    .unwrap();
    let vc_zip_err = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::VcRedistDx9,
            &untrusted_vc_zip,
        )
        .expect_err("非手动组件传入未锁定官方哈希的本地 .zip 禁止宿主机无条件解压");
    assert!(vc_zip_err.contains("白名单 SHA-256"));
    assert!(provider.recorded_starts.lock().unwrap().is_empty());

    // 确认所有被拒导入均已彻底清理 import-* 独占暂存副本
    let staging_root = ctx.vault.runtime_pack_dir().join(".staging");
    if staging_root.exists() {
        assert_eq!(
            fs::read_dir(&staging_root).unwrap().count(),
            0,
            "导入被拒后不得残留任何 import-* 独占暂存目录"
        );
    }
}

#[test]
fn t21_local_dotnet_single_arch_import_preserves_existing_peer_architecture() {
    let ctx = IsolatedTestVault::new("dotnet-single-arch-preserve");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    let ms_signed_bytes = fs::read(find_microsoft_signed_system_binary()).unwrap();

    // 初始完整双架构包（x64 + x86）
    let zip_x64_v1 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x64-hostfxr-v1"),
        ("shared/x64_marker.txt", b"x64-v1-intact"),
    ]);
    let zip_x86_v1 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x86-hostfxr-v1"),
        ("shared/x86_marker.txt", b"x86-v1-intact"),
    ]);

    let mut manifest_init = load_embedded_manifest().unwrap();
    let url_x64;
    let url_x86;
    {
        let e = manifest_init
            .modules
            .iter_mut()
            .find(|m| m.module_id == RuntimeModuleId::DotNetXna)
            .unwrap();
        url_x64 = e.download_url.clone().unwrap();
        url_x86 = e.additional_assets[0].download_url.clone();
        e.expected_sha256 = Some(sha256_bytes_hex(&zip_x64_v1));
        e.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&zip_x86_v1));
    }
    fetcher.register(&url_x64, zip_x64_v1);
    fetcher.register(&url_x86, zip_x86_v1);

    let mgr_init =
        RuntimePackManager::with_fetcher_and_manifest(manifest_init, fetcher.clone()).unwrap();
    let init_st = mgr_init
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::DotNetXna)
        .expect("初始双架构 .NET 安装应成功");
    assert_eq!(
        init_st.verification_state,
        RuntimeVerificationState::Verified
    );

    // 场景 A：本地导入新版单架构 x86 包 -> 必须保留已有根目录 x64 文件！
    let zip_x86_v2 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x86-hostfxr-v2"),
        ("shared/x86_marker.txt", b"x86-v2-updated"),
    ]);
    let local_x86_path = ctx.base_dir.join("dotnet_x86_v2.zip");
    fs::write(&local_x86_path, &zip_x86_v2).unwrap();

    // 场景 B 的新版单架构 x64 包
    let zip_x64_v2 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x64-hostfxr-v2"),
        ("shared/x64_marker.txt", b"x64-v2-updated"),
    ]);
    let local_x64_path = ctx.base_dir.join("dotnet_x64_v2.zip");
    fs::write(&local_x64_path, &zip_x64_v2).unwrap();

    let mut manifest_v2 = load_embedded_manifest().unwrap();
    {
        let e = manifest_v2
            .modules
            .iter_mut()
            .find(|m| m.module_id == RuntimeModuleId::DotNetXna)
            .unwrap();
        e.expected_sha256 = Some(sha256_bytes_hex(&zip_x64_v2));
        e.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&zip_x86_v2));
    }
    let mgr_v2 = RuntimePackManager::with_fetcher_and_manifest(manifest_v2, fetcher).unwrap();

    let after_x86 = mgr_v2
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::DotNetXna,
            &local_x86_path,
        )
        .expect("本地导入单架构 x86 .NET 包应成功并保留 x64");
    assert_eq!(
        after_x86.verification_state,
        RuntimeVerificationState::Verified
    );

    let dotnet_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::DotNetXna.subdir_name());
    assert_eq!(
        fs::read(dotnet_dir.join("shared/x64_marker.txt")).unwrap(),
        b"x64-v1-intact",
        "导入单架构 x86 包后绝不能覆盖删掉已有的 x64 架构文件"
    );
    assert_eq!(
        fs::read(dotnet_dir.join("x86/shared/x86_marker.txt")).unwrap(),
        b"x86-v2-updated",
        "x86 子目录应更新为新导入版本"
    );

    // 场景 B：本地导入新版单架构 x64 包 -> 必须保留已有 x86/ 子目录！
    let after_x64 = mgr_v2
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::DotNetXna,
            &local_x64_path,
        )
        .expect("本地导入单架构 x64 .NET 包应成功并保留 x86");
    assert_eq!(
        after_x64.verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        fs::read(dotnet_dir.join("shared/x64_marker.txt")).unwrap(),
        b"x64-v2-updated"
    );
    assert_eq!(
        fs::read(dotnet_dir.join("x86/shared/x86_marker.txt")).unwrap(),
        b"x86-v2-updated",
        "导入单架构 x64 包后绝不能覆盖删掉已有的 x86 子目录"
    );
}

#[test]
fn t22_zip_extraction_enforces_20000_entry_limit_and_remaining_byte_budget() {
    let ctx = IsolatedTestVault::new("zip-limits");
    fs::create_dir_all(&ctx.base_dir).unwrap();

    // 1. 构造 20,001 个空条目的 ZIP，验证触达 MAX_ZIP_ENTRIES (20_000) 硬上限立即拦截
    let many_entries_zip = ctx.base_dir.join("entry_flood_20001.zip");
    {
        let file = File::create(&many_entries_zip).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for i in 0..=MAX_ZIP_ENTRIES {
            writer.start_file(format!("f_{i}.txt"), opts).unwrap();
        }
        writer.finish().unwrap();
    }
    let out_flood = ctx.base_dir.join("out_flood");
    fs::create_dir_all(&out_flood).unwrap();
    let flood_err = extract_zip_safely_with_limits(
        &many_entries_zip,
        &out_flood,
        MAX_ZIP_ENTRIES,
        64 * 1024 * 1024,
    )
    .expect_err("超过 20,000 条目的 ZIP 必须被条目泛洪防线拦截");
    assert!(flood_err.contains("条目总数") && flood_err.contains("20000"));
    assert_eq!(
        fs::read_dir(&out_flood).unwrap().count(),
        0,
        "条目超限拦截应在解压任何文件前中止"
    );

    // 2. 验证按剩余字节预算 `take(remaining + 1)` 拦截累计体积超限炸弹
    let bomb_zip = ctx.base_dir.join("budget_exceeded.zip");
    fs::write(
        &bomb_zip,
        build_zip_bytes(&[("part1.bin", &[b'A'; 1500]), ("part2.bin", &[b'B'; 1500])]),
    )
    .unwrap();
    let out_budget = ctx.base_dir.join("out_budget");
    fs::create_dir_all(&out_budget).unwrap();
    let budget_err = extract_zip_safely_with_limits(&bomb_zip, &out_budget, MAX_ZIP_ENTRIES, 2048)
        .expect_err("累计解压体积超出预算必须报错中止");
    assert!(budget_err.contains("预算") || budget_err.contains("安全上限"));
    assert!(
        !out_budget.join("part2.bin").exists(),
        "超出剩余字节预算的文件不得保留落盘"
    );
}

#[test]
fn t23_reparse_point_junction_blocked_in_runtime_pack_verify_and_sanitize() {
    let ctx = IsolatedTestVault::new("rtpack-junction");
    let outside_dir = ctx.base_dir.join("outside_secret");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(outside_dir.join("7z.exe"), b"MZ-outside-decoy").unwrap();
    fs::write(outside_dir.join("secret.txt"), b"DO-NOT-TOUCH").unwrap();

    // 场景 A：将 RuntimePack\7zip 自身替换为指向外部目录的 NTFS Junction -> verify_module 必须检出 Corrupted！
    let rt_root = ctx.vault.runtime_pack_dir();
    fs::create_dir_all(&rt_root).unwrap();
    let seven_zip_junction = rt_root.join("7zip");
    create_ntfs_junction(&seven_zip_junction, &outside_dir);

    let manager = RuntimePackManager::new();
    let status = manager
        .verify_module(&ctx.vault, RuntimeModuleId::SevenZipCli)
        .expect("verify_module 检查 Junction 子目录应返回状态而非崩溃");
    assert!(
        !status.installed && status.verification_state == RuntimeVerificationState::Corrupted,
        "NTFS Junction 伪装的模块目录必须被 FILE_ATTRIBUTE_REPARSE_POINT 检出为 Corrupted"
    );

    // 场景 B：暂存拆解目录内部包含 NTFS Junction -> sanitize_extracted_tree 必须拦截，且绝不触碰外部目标文件！
    let staged_tree = ctx.base_dir.join("staged_with_junction");
    fs::create_dir_all(&staged_tree).unwrap();
    let inner_junction = staged_tree.join("linked_sub");
    create_ntfs_junction(&inner_junction, &outside_dir);

    let sanitize_err = sanitize_extracted_tree(&staged_tree, RuntimeModuleId::RpgMakerVxAceRtp)
        .expect_err("拆解树内包含 NTFS Junction 必须被重解析点防线拦截");
    assert!(sanitize_err.contains("重解析点"));
    assert!(
        outside_dir.join("secret.txt").is_file(),
        "拦截重解析点时绝不能删改外部目标目录中的任何文件"
    );

    // 先解除 Junction 避免 Drop 清理异常
    let _ = fs::remove_dir(&seven_zip_junction);
    let _ = fs::remove_dir(&inner_junction);
}

#[test]
fn t24_local_import_stages_exclusive_copy_immune_to_external_source_toctou() {
    let ctx = IsolatedTestVault::new("local-toctou");
    fs::create_dir_all(&ctx.base_dir).unwrap();

    let original_payload = b"ORIGINAL-RTP-INSTALLER-BYTES-V1".to_vec();
    let expected_sha = sha256_bytes_hex(&original_payload);
    let external_pkg = ctx.base_dir.join("rmvxace_rtp_toctou.exe");
    fs::write(&external_pkg, &original_payload).unwrap();

    let external_pkg_for_hook = external_pkg.clone();
    let original_for_assert = original_payload.clone();
    let provider = RecordingMockSandboxProvider::new(move |start_cfg, _exec_req| {
        // 模拟攻击者在沙盒拆包窗口期并发篡改用户外部源文件：
        // 由于导入前已复制到宿主机独占暂存副本，沙盒 Input 中的安装包与入库回执哈希绝不受影响！
        fs::write(
            &external_pkg_for_hook,
            b"TAMPERED-EXTERNAL-SOURCE-AFTER-COPY",
        )
        .unwrap();

        let input_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_INPUT_DIR)
            .unwrap();
        let observed_installer = fs::read(input_mount.host_folder.join("local_installer.exe"))
            .expect("读取隔离输入仓安装包副本应成功");
        assert_eq!(
            observed_installer, original_for_assert,
            "沙盒输入仓中的安装包必须严格来自独占暂存副本，不受外部源文件并发篡改影响"
        );

        let out_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap();
        let extracted = out_mount.host_folder.join("extracted");
        fs::create_dir_all(extracted.join("Graphics/System")).unwrap();
        fs::write(
            extracted.join("Graphics/System/Window.png"),
            b"\x89PNG\r\n\x1a\nOK",
        )
        .unwrap();
        Ok(0)
    });

    let manager = RuntimePackManager::new();
    let status = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::RpgMakerVxAceRtp,
            &external_pkg,
        )
        .expect("独占暂存副本流程应顺利完成");

    assert_eq!(
        status.installed_source_sha256.as_deref(),
        Some(expected_sha.as_str()),
        "回执记录的源包 SHA-256 必须精确匹配独占副本原始哈希而非外部被篡改后的文件"
    );
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );
}

#[test]
fn t25_dotnet_single_arch_import_refuses_corrupted_peer_arch_without_laundering() {
    let ctx = IsolatedTestVault::new("dotnet-no-launder");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let fetcher = Arc::new(InMemoryPackageFetcher::default());
    let provider = RecordingMockSandboxProvider::noop_panic();

    let ms_signed_bytes = fs::read(find_microsoft_signed_system_binary()).unwrap();

    // 1. 先完整安装官方双架构 .NET（x64 + x86）
    let zip_x64_v1 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x64-hostfxr-original"),
    ]);
    let zip_x86_v1 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x86-hostfxr-original"),
    ]);
    let zip_x86_v2 = build_zip_bytes(&[
        ("dotnet.exe", &ms_signed_bytes),
        ("hostfxr.dll", b"x86-hostfxr-v2"),
    ]);
    let local_x86_v2 = ctx.base_dir.join("dotnet_x86_v2.zip");
    fs::write(&local_x86_v2, &zip_x86_v2).unwrap();

    let mut manifest_v1 = load_embedded_manifest().unwrap();
    let (url_x64, url_x86);
    {
        let e = manifest_v1
            .modules
            .iter_mut()
            .find(|m| m.module_id == RuntimeModuleId::DotNetXna)
            .unwrap();
        url_x64 = e.download_url.clone().unwrap();
        url_x86 = e.additional_assets[0].download_url.clone();
        e.expected_sha256 = Some(sha256_bytes_hex(&zip_x64_v1));
        e.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&zip_x86_v1));
    }
    fetcher.register(&url_x64, zip_x64_v1);
    fetcher.register(&url_x86, zip_x86_v1);

    let mgr_v1 =
        RuntimePackManager::with_fetcher_and_manifest(manifest_v1, fetcher.clone()).unwrap();
    let st_init = mgr_v1
        .download_and_install_module(&ctx.vault, &provider, RuntimeModuleId::DotNetXna)
        .expect("初始双架构 .NET 安装应成功");
    assert_eq!(
        st_init.verification_state,
        RuntimeVerificationState::Verified
    );

    // 2. 篡改已有 x64 的 hostfxr.dll，同时保持 x64 dotnet.exe 微软签名完好！
    let dotnet_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::DotNetXna.subdir_name());
    fs::write(
        dotnet_dir.join("hostfxr.dll"),
        b"TAMPERED-MALICIOUS-HOSTFXR",
    )
    .unwrap();

    let mut manifest_v2 = load_embedded_manifest().unwrap();
    {
        let e = manifest_v2
            .modules
            .iter_mut()
            .find(|m| m.module_id == RuntimeModuleId::DotNetXna)
            .unwrap();
        e.additional_assets[0].expected_sha256 = Some(sha256_bytes_hex(&zip_x86_v2));
    }
    let mgr_v2 = RuntimePackManager::with_fetcher_and_manifest(manifest_v2, fetcher).unwrap();

    let before_import = mgr_v2
        .verify_module(&ctx.vault, RuntimeModuleId::DotNetXna)
        .unwrap();
    assert_eq!(
        before_import.verification_state,
        RuntimeVerificationState::Corrupted
    );

    // 3. 导入官方 x86 .NET 包必须被拒绝，绝不能把已损坏的 x64 hostfxr.dll 洗白为 Verified！
    let merge_err = mgr_v2
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::DotNetXna,
            &local_x86_v2,
        )
        .expect_err("已有 x64 hostfxr.dll 损坏时，导入单架构 x86 .NET 必须被拒绝");
    assert!(
        merge_err.contains("摘要不符") || merge_err.contains("完整性校验失败"),
        "错误信息应明确指出已有架构校验不符：{merge_err}"
    );

    let after_rejected = mgr_v2
        .verify_module(&ctx.vault, RuntimeModuleId::DotNetXna)
        .unwrap();
    assert_eq!(
        after_rejected.verification_state,
        RuntimeVerificationState::Corrupted,
        "拒绝合并后原安装目录必须保持原样继续维持 Corrupted"
    );
    assert_eq!(
        fs::read(dotnet_dir.join("x86/hostfxr.dll")).unwrap(),
        b"x86-hostfxr-original",
        "合并中止后不得部分覆盖原有 x86 目录"
    );

    // 4. 恢复 hostfxr.dll 但塞入未登记的新增文件，或删除旧回执，同样必须拒绝合并
    fs::write(dotnet_dir.join("hostfxr.dll"), b"x64-hostfxr-original").unwrap();
    fs::write(dotnet_dir.join("rogue_extra.dll"), b"UNTRACKED").unwrap();
    assert!(
        mgr_v2
            .import_local_package(
                &ctx.vault,
                &provider,
                RuntimeModuleId::DotNetXna,
                &local_x86_v2,
            )
            .is_err(),
        "旧 x64 存在未登记文件时必须拒绝合并"
    );
    fs::remove_file(dotnet_dir.join("rogue_extra.dll")).unwrap();
    let original_receipt = fs::read(dotnet_dir.join(RECEIPT_FILE_NAME)).unwrap();
    fs::remove_file(dotnet_dir.join(RECEIPT_FILE_NAME)).unwrap();
    assert!(
        mgr_v2
            .import_local_package(
                &ctx.vault,
                &provider,
                RuntimeModuleId::DotNetXna,
                &local_x86_v2,
            )
            .is_err(),
        "旧 .NET 目录缺少回执时必须拒绝合并保留"
    );
    fs::write(dotnet_dir.join(RECEIPT_FILE_NAME), original_receipt).unwrap();
    let status = mgr_v2
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::DotNetXna,
            &local_x86_v2,
        )
        .unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Verified
    );
    assert_eq!(
        fs::read(dotnet_dir.join("hostfxr.dll")).unwrap(),
        b"x64-hostfxr-original"
    );
    assert_eq!(
        fs::read(dotnet_dir.join("x86/hostfxr.dll")).unwrap(),
        b"x86-hostfxr-v2"
    );
}

#[test]
fn t28_legacy_dotnet_fixed_hash_still_requires_microsoft_publisher() {
    let ctx = IsolatedTestVault::new("legacy-dotnet-receipt");
    let module_id = RuntimeModuleId::DotNetXna;
    let dotnet_dir = ctx.vault.runtime_pack_dir().join(module_id.subdir_name());
    fs::create_dir_all(&dotnet_dir).unwrap();
    let mut files = Vec::new();
    for relative_path in ["dotnet.exe", "hostfxr.dll"] {
        let bytes = relative_path.as_bytes();
        fs::write(dotnet_dir.join(relative_path), bytes).unwrap();
        files.push(serde_json::json!({
            "relativePath": relative_path,
            "sizeBytes": bytes.len(),
            "sha256": sha256_bytes_hex(bytes),
        }));
    }
    let manifest = load_embedded_manifest().unwrap();
    let entry = manifest.find_entry(module_id).unwrap();
    let mut receipt = serde_json::json!({
        "moduleId": module_id,
        "version": entry.version,
        "installedAt": "2026-10-01T00:00:00.000Z",
        "origin": "officialDownload",
        "sourcePackageSha256": entry.expected_sha256.as_deref().unwrap(),
        "authenticodeVerified": true,
        "files": files,
    });
    let receipt_path = dotnet_dir.join(RECEIPT_FILE_NAME);
    fs::write(&receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let manager = RuntimePackManager::new();
    let status = manager.verify_module(&ctx.vault, module_id).unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );

    receipt["authenticodePublisher"] = serde_json::json!(MICROSOFT_PUBLISHER_ORG);
    fs::write(receipt_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let status = manager.verify_module(&ctx.vault, module_id).unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::Verified
    );
}

#[test]
fn t29_manual_rtp_zip_stop_failure_prevents_import() {
    let ctx = IsolatedTestVault::new("manual-rtp-stop");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let source = ctx.base_dir.join("rtp.zip");
    fs::write(&source, build_zip_bytes(&[("Setup.exe", b"MOCK")])).unwrap();

    let mut provider = RecordingMockSandboxProvider::new(|start_cfg, _| {
        let output = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap()
            .host_folder
            .join("extracted/Graphics/System");
        fs::create_dir_all(&output).unwrap();
        fs::write(output.join("Window.png"), b"MOCK").unwrap();
        Ok(0)
    });
    provider.fail_stop = true;
    let module_id = RuntimeModuleId::RpgMakerVxAceRtp;
    let manager = RuntimePackManager::new();
    let err = manager
        .import_local_package(&ctx.vault, &provider, module_id, &source)
        .expect_err("沙盒停止失败时必须中止迁入");
    assert!(err.contains("停止断网拆包沙盒失败"), "{err}");
    assert_eq!(provider.recorded_execs.lock().unwrap().len(), 1);
    assert!(
        !ctx.vault
            .runtime_pack_dir()
            .join(module_id.subdir_name())
            .exists()
    );
}

#[test]
fn wsb_exec_with_timeout_reads_exit_code_and_reaps_stalled_mock_cli() {
    use galvault_host::WsbProvider;
    use std::process::Command;
    use std::time::Instant;

    // 仅运行测试自建的无害 CLI。它不执行命令参数，等待期间独占标记文件。
    let ctx = IsolatedTestVault::new("exec-cli");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let source = ctx.base_dir.join("mock_cli.rs");
    let binary = source.with_extension("exe");
    fs::write(
        &source,
        r#"
        use std::os::windows::fs::OpenOptionsExt;
        fn main() {
            let args: Vec<_> = std::env::args().skip(1).collect();
            assert_eq!(args[..6], ["exec", "--id", "mock", "-r", "System", "-c"]);
            assert_eq!(args[7], "--raw");
            if args[6] == "wait" {
                let path = std::env::current_exe().unwrap().with_extension("lock");
                let _lock = std::fs::File::options().write(true).create_new(true)
                    .share_mode(0).open(path).unwrap();
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
            println!("{{\"ExitCode\":37}}");
        }
        "#,
    )
    .unwrap();
    let built = Command::new("rustc")
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );

    let provider = WsbProvider::with_binary(&binary);
    let mut request = SandboxExecRequest {
        run_as: SandboxRunAs::System,
        command: "return".into(),
        working_directory: None,
    };
    let code = provider
        .exec_with_timeout("mock", &request, Duration::from_secs(5))
        .unwrap();
    assert_eq!(code, 37);

    request.command = "wait".into();
    let started = Instant::now();
    let err = provider
        .exec_with_timeout("mock", &request, Duration::from_secs(1))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("exec 命令超时") && err.contains("1 秒"),
        "{err}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    File::open(binary.with_extension("lock")).expect("超时返回时模拟进程应已释放独占句柄");
}

#[test]
fn extraction_timeout_stops_sandbox_and_preserves_existing_runtime() {
    let ctx = IsolatedTestVault::new("rtp-timeout");
    let id = RuntimeModuleId::RpgMakerVxAceRtp;
    let current = ctx.vault.runtime_pack_dir().join(id.subdir_name());
    fs::create_dir_all(current.join("Graphics/System")).unwrap();
    let asset = current.join("Graphics/System/Window.png");
    fs::write(&asset, b"original").unwrap();
    let source = ctx.base_dir.join("Setup.exe");
    fs::write(&source, b"mock").unwrap();
    let provider = RecordingMockSandboxProvider::new(|config, _| {
        let output = config
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap()
            .host_folder
            .join("extracted/Graphics/System");
        fs::create_dir_all(&output).unwrap();
        fs::write(output.join("Window.png"), b"partial").unwrap();
        Err(CoreError::SandboxProvider {
            operation: "exec",
            exit_code: None,
            message: "模拟拆包命令超时".to_string(),
        })
    });

    let err = RuntimePackManager::new()
        .import_local_package(&ctx.vault, &provider, id, &source)
        .unwrap_err();
    assert!(err.contains("模拟拆包命令超时"), "{err}");
    assert_eq!(
        *provider.exec_timeouts.lock().unwrap(),
        [Duration::from_secs(900)]
    );
    assert!(provider.list().unwrap().is_empty(), "超时后必须停止沙盒");
    assert_eq!(fs::read(asset).unwrap(), b"original");
    assert!(!current.join(RECEIPT_FILE_NAME).exists());
    let starts = provider.recorded_starts.lock().unwrap();
    assert_eq!(starts.len(), 1);
    for folder in &starts[0].mapped_folders {
        assert!(!folder.host_folder.exists(), "不得残留拆包暂存目录");
    }
}

#[test]
fn t30_manual_rtp_exe_nonzero_exit_rejects_partial_output() {
    let ctx = IsolatedTestVault::new("manual-rtp-exe-failure");
    fs::create_dir_all(&ctx.base_dir).unwrap();
    let source = ctx.base_dir.join("Setup.exe");
    fs::write(&source, b"MOCK").unwrap();

    let provider = RecordingMockSandboxProvider::new(|start_cfg, exec_req| {
        assert!(exec_req.command.contains("local_installer.exe"));
        assert!(exec_req.command.contains("-Wait -PassThru"));
        assert!(exec_req.command.contains("$code = $p.ExitCode"));
        assert!(
            exec_req
                .command
                .contains("if ($code -notin $acceptedCodes)")
        );
        assert!(exec_req.command.contains("exit $code"));
        assert!(exec_req.command.contains("@(0,3010)"));
        let output = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap()
            .host_folder
            .join("extracted/Graphics/System");
        fs::create_dir_all(&output).unwrap();
        fs::write(output.join("Window.png"), b"PARTIAL-RTP").unwrap();
        #[cfg(windows)]
        {
            let body = exec_req
                .command
                .split_once("-Command \"")
                .unwrap()
                .1
                .strip_suffix('"')
                .unwrap()
                .replace(
                    "[IO.File]::OpenRead($exePath)",
                    "[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes('Inno Setup'))",
                );
            assert!(!body.contains("[IO.File]"));
            let script = format!(
                "function New-Item {{ }}; function Start-Process {{ [pscustomobject]@{{ExitCode=1603}} }}; \
                 function Get-ItemProperty {{ throw '安装失败后不得读取注册表' }}; \
                 function Remove-Item {{ throw '安装失败后不得清理产物' }}; \
                 function Test-Path {{ throw '安装失败后不得扫描产物' }}; \
                 function Get-ChildItem {{ throw '安装失败后不得收集产物' }}; \
                 function Copy-Item {{ throw '安装失败后不得复制产物' }}; {body}"
            );
            let result = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(1603), "{result:?}");
            Ok(result.status.code().unwrap())
        }
        #[cfg(not(windows))]
        Ok(1603)
    });

    let module_id = RuntimeModuleId::RpgMakerVxAceRtp;
    let manager = RuntimePackManager::new();
    let err = manager
        .import_local_package(&ctx.vault, &provider, module_id, &source)
        .expect_err("安装器非零退出时必须拒绝迁入部分产物");
    assert!(err.contains("ExitCode=1603"), "{err}");
    assert!(provider.list().unwrap().is_empty());
    assert!(
        !ctx.vault
            .runtime_pack_dir()
            .join(module_id.subdir_name())
            .exists()
    );
}

#[test]
fn t26_legacy_microsoft_receipt_missing_publisher_cannot_be_verified() {
    let ctx = IsolatedTestVault::new("legacy-ms-receipt");
    let vc_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::VcRedistDx9.subdir_name());
    fs::create_dir_all(vc_dir.join("x64")).unwrap();

    let vc_bytes = b"LEGACY-VCRUNTIME-BYTES";
    let msvcp_bytes = b"LEGACY-MSVCP-BYTES";
    fs::write(vc_dir.join("x64/vcruntime140.dll"), vc_bytes).unwrap();
    fs::write(vc_dir.join("x64/msvcp140.dll"), msvcp_bytes).unwrap();

    // 构造旧版 VC++ 回执：仅有 authenticodeVerified=true，完全缺失 authenticodePublisher 字段
    let legacy_receipt_json = serde_json::json!({
        "moduleId": "vcRedistDx9",
        "version": "14.42+DX9c-x86_x64",
        "installedAt": "2026-10-01T00:00:00.000Z",
        "origin": "officialDownload",
        "sourcePackageSha256": "a".repeat(64),
        "authenticodeVerified": true,
        "files": [
            {
                "relativePath": "x64/msvcp140.dll",
                "sizeBytes": msvcp_bytes.len(),
                "sha256": sha256_bytes_hex(msvcp_bytes),
            },
            {
                "relativePath": "x64/vcruntime140.dll",
                "sizeBytes": vc_bytes.len(),
                "sha256": sha256_bytes_hex(vc_bytes),
            }
        ]
    });
    fs::write(
        vc_dir.join(RECEIPT_FILE_NAME),
        serde_json::to_string_pretty(&legacy_receipt_json).unwrap(),
    )
    .unwrap();

    let manager = RuntimePackManager::new();
    let status = manager
        .verify_module(&ctx.vault, RuntimeModuleId::VcRedistDx9)
        .expect("校验历史回执应返回有效状态");
    assert_eq!(
        status.manifest_expected_sha256, None,
        "未固定的资产不能回填实测摘要"
    );
    assert_eq!(status.installed_source_sha256, Some("a".repeat(64)));
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal,
        "缺少 authenticodePublisher 字段的旧版微软回执绝不得标绿 Verified"
    );

    // 填错第三方发布者同样不得标绿 Verified
    let mut wrong_pub = legacy_receipt_json.clone();
    wrong_pub["authenticodePublisher"] = serde_json::json!("Untrusted Vendor LLC");
    fs::write(
        vc_dir.join(RECEIPT_FILE_NAME),
        serde_json::to_string_pretty(&wrong_pub).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manager
            .verify_module(&ctx.vault, RuntimeModuleId::VcRedistDx9)
            .unwrap()
            .verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );

    // 仅当发布者精确为 Microsoft Corporation 时才标绿 Verified
    let mut valid_pub = legacy_receipt_json;
    valid_pub["authenticodePublisher"] = serde_json::json!(MICROSOFT_PUBLISHER_ORG);
    fs::write(
        vc_dir.join(RECEIPT_FILE_NAME),
        serde_json::to_string_pretty(&valid_pub).unwrap(),
    )
    .unwrap();
    assert_eq!(
        manager
            .verify_module(&ctx.vault, RuntimeModuleId::VcRedistDx9)
            .unwrap()
            .verification_state,
        RuntimeVerificationState::Verified
    );
}

#[test]
fn t27_manual_rtp_zip_routes_through_offline_sandbox_and_rejects_cd_flood() {
    let ctx = IsolatedTestVault::new("manual-rtp-zip");
    fs::create_dir_all(&ctx.base_dir).unwrap();

    // 1. 未命中官方哈希的本地 RTP ZIP 也必须隔离拆解并剔除 .exe 与脚本残留。
    let rtp_zip_bytes = build_zip_bytes(&[
        ("RTP100/Setup.exe", b"MZ-MOCK-RTP-INSTALLER"),
        ("RTP100/helper.exe", &[0; 1024]),
        ("RTP100/Readme.txt", b"RPGVXAce RTP"),
    ]);
    let rtp_zip_path = ctx.base_dir.join("vxace_rtp100.zip");
    fs::write(&rtp_zip_path, &rtp_zip_bytes).unwrap();

    let expected_bytes = rtp_zip_bytes.clone();
    let provider = RecordingMockSandboxProvider::new(move |start_cfg, exec_req| {
        assert_eq!(start_cfg.policy.network_mode, NetworkMode::Disabled);
        assert_eq!(start_cfg.policy.gpu_mode, GpuMode::SoftwareOnly);
        assert_eq!(exec_req.run_as, SandboxRunAs::System);
        assert!(
            exec_req.command.contains("Expand-RtpZip")
                && exec_req.command.contains("GetEncoding(932)")
                && exec_req.command.contains("local_installer.zip"),
            "本地 RTP ZIP 必须在断网沙盒内拆解，实际命令：{}",
            exec_req.command
        );
        assert!(exec_req.command.contains("$dq = [char]34"));
        assert!(exec_req.command.contains("($dq + $msi.FullName + $dq)"));
        assert!(exec_req.command.contains("('TARGETDIR=' + $dq + '"));
        assert!(exec_req.command.contains("extracted' + $dq)"));
        assert!(
            exec_req
                .command
                .contains("Sort-Object { $_.Name -match 'setup' }, Length -Descending")
        );
        #[cfg(windows)]
        {
            let (_, selection) = exec_req.command.split_once(" | Sort-Object ").unwrap();
            let (selection, _) = selection.split_once(';').unwrap();
            let script = format!(
                "([pscustomobject]@{{Name='helper.exe'; Length=1024}}, \
                 [pscustomobject]@{{Name='Setup.exe'; Length=21}} | Sort-Object {selection}).Name"
            );
            let result = std::process::Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), "Setup.exe");
        }
        assert_eq!(exec_req.command.matches("-Wait -PassThru").count(), 1);
        assert!(exec_req.command.contains("$code = $p.ExitCode"));
        assert!(exec_req.command.contains("exit $code"));
        assert!(
            exec_req
                .command
                .contains("Invoke-CheckedInstaller 'msiexec.exe'")
        );
        assert!(
            exec_req
                .command
                .contains("Invoke-RtpExeInstaller $exe.FullName $outDir")
        );
        assert!(exec_req.command.contains("Invoke-CheckedInstaller $exePath @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-') @(0,3010)"));

        let input_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_INPUT_DIR)
            .expect("必须只读挂载 Input");
        assert!(input_mount.read_only);
        assert_eq!(
            fs::read(input_mount.host_folder.join("local_installer.zip")).unwrap(),
            expected_bytes
        );

        let out_mount = start_cfg
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == SANDBOX_PROFILE_DIR)
            .unwrap();
        let extracted = out_mount.host_folder.join("extracted");
        fs::create_dir_all(extracted.join("Graphics/System")).unwrap();
        fs::write(
            extracted.join("Graphics/System/Window.png"),
            b"\x89PNG\r\n\x1a\nRTP-OK",
        )
        .unwrap();
        // 故意塞入残留 .exe 与脚本验证宿主机 sanitize_extracted_tree 必清除
        fs::write(extracted.join("Setup.exe"), b"MZ-SHOULD-BE-REMOVED").unwrap();
        fs::write(extracted.join("post.bat"), b"@echo bad").unwrap();
        Ok(0)
    });

    let manager = RuntimePackManager::new();
    let status = manager
        .import_local_package(
            &ctx.vault,
            &provider,
            RuntimeModuleId::RpgMakerVxAceRtp,
            &rtp_zip_path,
        )
        .expect("本地 RTP ZIP 经断网沙盒隔离拆解应成功入库");

    assert_eq!(
        provider.recorded_starts.lock().unwrap().len(),
        1,
        "必须启动一次性断网沙盒拆解未锁定哈希的 RTP .zip"
    );
    assert!(status.installed);
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::UnverifiedLocal
    );
    let rtp_dir = ctx
        .vault
        .runtime_pack_dir()
        .join(RuntimeModuleId::RpgMakerVxAceRtp.subdir_name());
    assert!(rtp_dir.join("Graphics/System/Window.png").is_file());
    assert!(
        !rtp_dir.join("Setup.exe").exists(),
        "纯素材 RTP 严禁残留任何 .exe"
    );
    assert!(
        !rtp_dir.join("post.bat").exists(),
        "纯素材 RTP 严禁残留任何脚本"
    );

    // 2. 构造含 20,001 条同名重复中央目录记录的恶意 RTP .zip -> 必须在启动沙盒前被中央目录预检直接拦截！
    let mut dup_zip = Vec::new();
    let name = b"Graphics/System/Window.png";
    let name_len = name.len() as u16;
    let count = MAX_ZIP_ENTRIES + 1;
    let mut offsets = Vec::with_capacity(count);
    for _ in 0..count {
        offsets.push(dup_zip.len() as u32);
        dup_zip.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        dup_zip.extend_from_slice(&20u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&name_len.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(name);
    }
    let cd_offset = dup_zip.len() as u32;
    for off in offsets {
        dup_zip.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        dup_zip.extend_from_slice(&20u16.to_le_bytes());
        dup_zip.extend_from_slice(&20u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&name_len.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u16.to_le_bytes());
        dup_zip.extend_from_slice(&0u32.to_le_bytes());
        dup_zip.extend_from_slice(&off.to_le_bytes());
        dup_zip.extend_from_slice(name);
    }
    let cd_size = dup_zip.len() as u32 - cd_offset;
    dup_zip.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    dup_zip.extend_from_slice(&0u16.to_le_bytes());
    dup_zip.extend_from_slice(&0u16.to_le_bytes());
    dup_zip.extend_from_slice(&(count as u16).to_le_bytes());
    dup_zip.extend_from_slice(&(count as u16).to_le_bytes());
    dup_zip.extend_from_slice(&cd_size.to_le_bytes());
    dup_zip.extend_from_slice(&cd_offset.to_le_bytes());
    dup_zip.extend_from_slice(&0u16.to_le_bytes());

    let flood_zip_path = ctx.base_dir.join("dup_flood_rtp.zip");
    fs::write(&flood_zip_path, &dup_zip).unwrap();

    // 先验证 zip::ZipArchive::new 会把 20,001 条同名记录去重为 1 条
    let dedup_len = zip::ZipArchive::new(std::io::Cursor::new(&dup_zip))
        .unwrap()
        .len();
    assert_eq!(dedup_len, 1);

    let noop_provider = RecordingMockSandboxProvider::noop_panic();
    let flood_err = manager
        .import_local_package(
            &ctx.vault,
            &noop_provider,
            RuntimeModuleId::RpgMakerVxAceRtp,
            &flood_zip_path,
        )
        .expect_err("20,001 条同名重复中央目录记录必须在启动沙盒前被预检拒绝");
    assert!(flood_err.contains("20000"));
    assert_eq!(noop_provider.recorded_starts.lock().unwrap().len(), 0);

    // 同步确认 extract_zip_safely_with_limits 也会在 ZipArchive::new 前直接拒绝同名重复泛洪包
    let out_dir = ctx.base_dir.join("out_dup_flood");
    fs::create_dir_all(&out_dir).unwrap();
    let extract_err = extract_zip_safely_with_limits(
        &flood_zip_path,
        &out_dir,
        MAX_ZIP_ENTRIES,
        64 * 1024 * 1024,
    )
    .expect_err("extract_zip_safely_with_limits 必须在 ZipArchive::new 前拒绝同名重复记录泛洪");
    assert!(extract_err.contains("20000"));
}
