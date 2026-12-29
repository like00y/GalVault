//! v1.2.8 真机冒烟。验收前用 scripts/build-guest-agent.ps1 构建当前分支的静态代理。
//! 两用例独占 Windows Sandbox，仅宿主准备官方 SevenZipCli 时需要联网。

use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use galvault_core::{
    AgentLifecycleState, AgentStatusReceipt, CoreError, CoreResult, DEFAULT_VAULT_PATH, GpuMode,
    LaunchSpec, MAX_AGENT_STATUS_BYTES, MappedFolderSpec, NetworkMode, RuntimeModuleId,
    SandboxExecRequest, SandboxPolicy, SandboxProvider, SandboxStartConfig, SecurityStatus,
    SnapshotKind, VaultLayout, ensure_no_reparse_points_in_path, read_json_limited,
};
use galvault_host::isolated_importer::{ClassifiedImportSource, classify_import_source};
use galvault_host::sentinel::remove_dir_tree_verbatim_safe;
use galvault_host::{
    AppSettings, ContinueIsolatedImportRequest, ENV_CONFIG_DIR, ENV_VAULT_PATH,
    FinalizeIsolatedImportRequest, GalVaultService, ImportGameFolderRequest, NestedRelayActionKind,
    NoopSessionEventSink, RuntimeVerificationState, SettingsStore, StageIsolatedImportRequest,
    VaultDb, WsbProvider,
};
use uuid::Uuid;

const NOISE_DIRS: [&str; 8] = [
    "AppData_Roaming/Microsoft",
    "AppData_Roaming/Microsoft/Windows/Themes",
    "AppData_Roaming/Microsoft/Windows/Libraries",
    "AppData_Local/Microsoft",
    "AppData_Local/Microsoft/Windows/WebCache",
    "AppData_Local/Microsoft/Windows/Explorer",
    "AppData_Local/Comms",
    "AppData_Local/Comms/UnistoreDB",
];

fn noise_dirs(saves: &Path) -> Vec<&'static str> {
    NOISE_DIRS
        .into_iter()
        .filter(|name| {
            // 路径不可读或存在悬空联接也不能认定为已清理。
            let meta = fs::symlink_metadata(saves.join(name));
            !meta.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        })
        .collect()
}

/// 所有操作均转发给真实引擎。记录实例归属，并在宿主退出扫描再次清理旧仓前观察桥接结果。
#[derive(Default)]
struct OfflineWsb {
    real: WsbProvider,
    started: Mutex<Vec<String>>,
    watched_saves: OnceLock<PathBuf>,
    observations: Mutex<Vec<(&'static str, Vec<&'static str>)>>,
}

impl OfflineWsb {
    fn assert_empty(&self) {
        let ids = self.list().expect("wsb list --raw");
        assert!(ids.is_empty(), "真机冒烟须独占沙盒，当前实例 {ids:?}");
    }

    fn count(&self) -> usize {
        self.started.lock().unwrap().len()
    }

    fn observe(&self, phase: &'static str) {
        if let Some(saves) = self.watched_saves.get() {
            let noise = noise_dirs(saves);
            self.observations.lock().unwrap().push((phase, noise));
        }
    }
}

impl SandboxProvider for OfflineWsb {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        assert_eq!(config.policy.network_mode, NetworkMode::Disabled);
        self.observe("挂载前");
        let id = self.real.start(config)?;
        self.started.lock().unwrap().push(id.clone());
        Ok(id)
    }

    fn connect(&self, id: &str) -> CoreResult<()> {
        self.real.connect(id)
    }

    fn exec(&self, id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.real.exec(id, request)
    }

    fn exec_with_timeout(
        &self,
        id: &str,
        request: &SandboxExecRequest,
        timeout: Duration,
    ) -> CoreResult<i32> {
        self.real.exec_with_timeout(id, request, timeout)
    }

    fn exec_system_setup(&self, id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.real.exec_system_setup(id, request)
    }

    fn share(&self, id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        self.real.share(id, folder)
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        self.real.list()
    }

    fn stop(&self, id: &str) -> CoreResult<()> {
        if !self
            .started
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.eq_ignore_ascii_case(id))
        {
            return Err(CoreError::SandboxProvider {
                operation: "stop",
                exit_code: None,
                message: format!("拒绝停止归属不明的沙盒 {id}"),
            });
        }
        self.real.stop(id)?;
        self.observe("退出扫描前");
        Ok(())
    }
}

struct SmokeGuard<'a> {
    root: &'a Path,
    service: Option<GalVaultService>,
}

impl Drop for SmokeGuard<'_> {
    fn drop(&mut self) {
        if let Some(service) = self.service.take() {
            for _ in 0..2 {
                let Ok(Some(session)) = service.get_active_session() else {
                    break;
                };
                if session.sandbox_id.trim().is_empty() || service.stop_active_game().is_ok() {
                    break;
                }
            }
            if !service.wait_for_session_idle(Duration::from_secs(10)) {
                eprintln!("临时 Vault 会话收尾超时");
            }
        }
        for _ in 0..20 {
            if fs::remove_dir_all(self.root).is_ok() || matches!(self.root.try_exists(), Ok(false))
            {
                return;
            }
            remove_dir_tree_verbatim_safe(self.root);
            thread::sleep(Duration::from_millis(250));
        }
        eprintln!("清理临时目录失败 {:?}", self.root);
    }
}

fn with_vault(case: &str, run: impl FnOnce(&GalVaultService, &VaultLayout, &Path, &OfflineWsb)) {
    static EXCLUSIVE: Mutex<()> = Mutex::new(());
    let _exclusive = EXCLUSIVE.lock().unwrap_or_else(|e| e.into_inner());
    let wsb = Arc::new(OfflineWsb::default());
    wsb.assert_empty();

    let temp = std::env::temp_dir();
    let normalized = temp
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    assert!(
        !Path::new(normalized.trim_start_matches(r"\\?\"))
            .starts_with(DEFAULT_VAULT_PATH.to_ascii_lowercase())
    );
    ensure_no_reparse_points_in_path(&temp).expect("临时目录不得经过联接");
    let root = temp.join(format!(
        "galvault-e2e-v128-{case}-{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir(&root).expect("创建本次冒烟独占目录");
    let mut guard = SmokeGuard {
        root: &root,
        service: None,
    };
    let config = root.join("config");
    let store = SettingsStore::new(&config);
    assert_eq!(
        store.effective_config_dir(),
        config,
        "禁止 {ENV_CONFIG_DIR} 覆盖"
    );
    assert!(
        std::env::var_os(ENV_VAULT_PATH).is_none(),
        "禁止 {ENV_VAULT_PATH} 覆盖"
    );
    let vault_dir = root.join("vault");
    let settings = store
        .save(&AppSettings {
            vault_path: vault_dir.to_str().unwrap().to_owned(),
            auto_hide_sandbox_taskbar: true,
            ..AppSettings::default()
        })
        .expect("先写入隔离配置再创建服务");
    let service = guard
        .service
        .insert(GalVaultService::new(store, wsb.clone(), Arc::new(NoopSessionEventSink)).unwrap());
    let vault = service
        .update_app_settings(settings)
        .unwrap()
        .vault_layout()
        .unwrap();
    assert_eq!(vault.root(), vault_dir);
    assert!(
        service
            .get_app_settings()
            .unwrap()
            .auto_hide_sandbox_taskbar
    );
    run(service, &vault, &root, &wsb);
    drop(guard);
    wsb.assert_empty();
    assert!(!root.try_exists().unwrap(), "临时目录未清理 {root:?}");
}

fn checked(command: &mut Command) {
    let output = command.output().expect("启动夹具构建工具");
    assert!(
        output.status.success(),
        "{:?} 退出状态 {}\n{}\n{}",
        command.get_program(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn compile_fixture(root: &Path, name: &str, source: &str) -> PathBuf {
    let game = root.join("game");
    fs::create_dir(&game).unwrap();
    fs::write(root.join("fixture.rs"), source).unwrap();
    checked(
        Command::new("rustc")
            .current_dir(root)
            .args([
                "--edition=2024",
                "-O",
                "-C",
                "target-feature=+crt-static",
                "-C",
                "link-arg=/SUBSYSTEM:WINDOWS",
                "-C",
                "link-arg=/ENTRY:mainCRTStartup",
                "fixture.rs",
                "-o",
            ])
            .arg(game.join(name)),
    );
    assert!(game.join(name).is_file());
    game
}

fn assert_clean(service: &GalVaultService, game_id: &str) {
    let game = service
        .list_games()
        .unwrap()
        .into_iter()
        .find(|g| g.game_id == game_id)
        .unwrap();
    assert_eq!(game.security_status, SecurityStatus::Clean);
    let alerts = service.list_security_alerts(Some(false)).unwrap();
    assert!(
        alerts.is_empty(),
        "临时 Vault 不应有任何哨兵记录 {alerts:?}"
    );
}

const INNER_PW: &str = "GalVault#Sandwich128";
const PREFIX_LEN: usize = 10 * 1024 * 1024;
const TAIL_LEN: usize = 17_426;
const VIDEO: &str = "video_sandwich.mp4";
const TAR: &str = "payload.tar";
const INNER: &str = "encrypted.7z";
const GAME: &str = "SandwichGame.exe";
const MARKER: &str = "tar_marker.txt";

/// 强制小文件走 ZIP64。所有偏移都从 ZIP 本地头起算，裁掉 MP4 前后缀后可直接解压。
fn zip64_store_tar(tar: &[u8]) -> Vec<u8> {
    let mut crc = flate2::Crc::new();
    crc.update(tar);
    let mut extra = vec![1, 0, 16, 0]; // ZIP64 extra，原始长度与 Store 长度相同
    extra.extend((tar.len() as u64).to_le_bytes());
    extra.extend((tar.len() as u64).to_le_bytes());

    let mut local = [0u8; 30];
    local[..4].copy_from_slice(b"PK\x03\x04");
    local[4] = 45;
    local[12] = 0x21; // DOS 日期 1980-01-01
    local[14..18].copy_from_slice(&crc.sum().to_le_bytes());
    local[18..26].fill(0xff);
    local[26..28].copy_from_slice(&(TAR.len() as u16).to_le_bytes());
    local[28..30].copy_from_slice(&(extra.len() as u16).to_le_bytes());
    let mut zip = local.to_vec();
    zip.extend_from_slice(TAR.as_bytes());
    zip.extend_from_slice(&extra);
    zip.extend_from_slice(tar);

    let cd_offset = zip.len() as u64;
    extra[2] = 24;
    extra.extend(0u64.to_le_bytes()); // 第三个 ZIP64 字段是本地头偏移
    let mut entry = [0u8; 46];
    entry[..4].copy_from_slice(b"PK\x01\x02");
    entry[4] = 45;
    entry[6..30].copy_from_slice(&local[4..28]);
    entry[30..32].copy_from_slice(&(extra.len() as u16).to_le_bytes());
    entry[42..46].fill(0xff);
    zip.extend(entry);
    zip.extend_from_slice(TAR.as_bytes());
    zip.extend(extra);

    let record_offset = zip.len() as u64;
    zip.extend_from_slice(b"PK\x06\x06");
    zip.extend(44u64.to_le_bytes());
    zip.extend([45, 0, 45, 0]);
    zip.extend([0; 8]); // 单盘
    zip.extend(1u64.to_le_bytes());
    zip.extend(1u64.to_le_bytes());
    zip.extend((record_offset - cd_offset).to_le_bytes());
    zip.extend(cd_offset.to_le_bytes());
    zip.extend_from_slice(b"PK\x06\x07");
    zip.extend(0u32.to_le_bytes());
    zip.extend(record_offset.to_le_bytes());
    zip.extend(1u32.to_le_bytes());
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend([0; 4]);
    zip.extend([0xff; 12]);
    zip.extend(211u16.to_le_bytes());
    zip.extend([b'!'; 211]);

    // 在拼接前独立校验目录、注释和 CRC，避免把夹具损坏误判成接力失败。
    let mut archive = zip::ZipArchive::new(Cursor::new(&zip)).unwrap();
    assert_eq!(archive.comment(), &[b'!'; 211]);
    let mut unpacked = Vec::new();
    archive
        .by_name(TAR)
        .unwrap()
        .read_to_end(&mut unpacked)
        .unwrap();
    assert!(unpacked == tar, "ZIP64 条目与原始 TAR 不一致");
    zip
}

fn sandwich_mp4(zip: &[u8]) -> Vec<u8> {
    let mut video = b"\0\0\0\x18ftypisom\0\0\x02\0isommp42".to_vec();
    // moov 中放一个 version 0 的 mvhd，时间基 1000，单位变换矩阵。
    video.extend_from_slice(b"\0\0\0\x74moov\0\0\0\x6cmvhd");
    let mut mvhd = [0u8; 100];
    mvhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd[21] = 1;
    mvhd[24] = 1;
    mvhd[37] = 1;
    mvhd[53] = 1;
    mvhd[68] = 0x40;
    mvhd[99] = 1;
    video.extend(mvhd);
    let free_size = PREFIX_LEN - video.len() - 8;
    video.extend((free_size as u32).to_be_bytes());
    video.extend_from_slice(b"free");
    video.resize(PREFIX_LEN - 8, 0);
    video[4096..4100].copy_from_slice(b"PK\x03\x04");

    // 第一个 mdat 包含 ZIP 和噪声，尾部另有一个独立的空 mdat。
    video.extend(
        u32::try_from(8 + zip.len() + (TAIL_LEN - 8))
            .unwrap()
            .to_be_bytes(),
    );
    video.extend_from_slice(b"mdat");
    assert_eq!(video.len(), PREFIX_LEN);
    video.extend_from_slice(zip);
    let mut tail = [0u8; TAIL_LEN];
    tail[16..20].copy_from_slice(b"PK\x03\x04");
    tail[100..104].copy_from_slice(b"PK\x05\x06");
    // 最靠后的伪 EOCD 将空 mdat 声明为注释，恰好抵达 EOF，却没有中央目录。
    tail[TAIL_LEN - 30..TAIL_LEN - 26].copy_from_slice(b"PK\x05\x06");
    tail[TAIL_LEN - 10] = 8;
    tail[TAIL_LEN - 8..].copy_from_slice(b"\0\0\0\x08mdat");
    video.extend(tail);
    video
}

fn build_sandwich(root: &Path, seven_zip: &Path) -> (PathBuf, usize) {
    let game = compile_fixture(root, GAME, "fn main() {}");
    fs::write(game.join(MARKER), b"GalVault v1.2.8 USTAR payload\n").unwrap();
    checked(
        Command::new(seven_zip)
            .current_dir(&game)
            .args(["a", "-t7z", "-mhe=on", "-y"])
            .arg(format!("-p{INNER_PW}"))
            .arg(root.join(INNER))
            .args([GAME, MARKER]),
    );
    checked(
        Command::new(seven_zip)
            .current_dir(root)
            .args(["a", "-ttar", "-y", TAR, INNER]),
    );
    let tar = fs::read(root.join(TAR)).unwrap();
    assert!(matches!(&tar[257..263], b"ustar\0" | b"ustar "));
    let zip = zip64_store_tar(&tar);
    fs::write(root.join(VIDEO), sandwich_mp4(&zip)).unwrap();
    let outer = root.join("OuterStore.zip");
    checked(
        Command::new(seven_zip)
            .current_dir(root)
            .args(["a", "-tzip", "-mx=0", "-y"])
            .arg(&outer)
            .arg(VIDEO),
    );
    let mut archive = zip::ZipArchive::new(fs::File::open(&outer).unwrap()).unwrap();
    assert_eq!(
        archive.by_name(VIDEO).unwrap().compression(),
        zip::CompressionMethod::Stored
    );
    (game, zip.len())
}

#[test]
#[ignore = "需独占真实 Windows Sandbox，宿主需联网下载并核验官方 SevenZipCli"]
fn v128_sandwich_zip64_tar_encrypted_relay_real_wsb_smoke() {
    with_vault("sandwich", |service, vault, root, wsb| {
        let module = RuntimeModuleId::SevenZipCli;
        let downloaded = service
            .download_runtime_module(module)
            .expect("下载官方 SevenZipCli");
        assert_eq!(
            downloaded.verification_state,
            RuntimeVerificationState::Verified
        );
        let verified = service.verify_runtime_module(module).unwrap();
        assert!(verified.installed && verified.manifest_expected_sha256.is_some());
        assert_eq!(
            verified.installed_source_sha256,
            verified.manifest_expected_sha256
        );
        assert_eq!(
            verified.verification_state,
            RuntimeVerificationState::Verified
        );
        let seven_zip = vault
            .runtime_pack_dir()
            .join(verified.subdir_name)
            .join("7z.exe");
        assert!(seven_zip.is_file(), "缺少已核验的 {seven_zip:?}");
        wsb.assert_empty();
        let (original, zip_len) = build_sandwich(root, &seven_zip);

        let before = wsb.count();
        let mut stage = service
            .stage_isolated_import(StageIsolatedImportRequest {
                source_path: root.join("OuterStore.zip").to_str().unwrap().to_owned(),
                password: None,
                installer_args: vec![],
            })
            .expect("第 0 层拆解 OuterStore.zip");
        let staging_id = stage.staging_id.clone();
        let staging = vault.games_dir().join(format!("_staging_{staging_id}"));
        for (depth, name, format, password) in [
            (0u8, VIDEO, "zip", None),
            (1, TAR, "tar", None),
            (2, INNER, "7z", Some(INNER_PW)),
        ] {
            wsb.assert_empty();
            assert_eq!(wsb.count(), before + usize::from(depth) + 1);
            assert_eq!(stage.staging_id, staging_id);
            assert_eq!(stage.relay_depth, depth);
            assert!(stage.exe_candidates.is_empty());
            assert_eq!(stage.nested_archive_candidates.len(), 1, "{stage:?}");
            let candidate = &stage.nested_archive_candidates[0];
            assert_eq!(candidate.relative_path, name);
            assert_eq!(candidate.kind, NestedRelayActionKind::ExtractArchive);
            assert_eq!(candidate.detected_format.as_deref(), Some(format));
            assert_eq!(candidate.disguised_extension, depth == 0);
            assert_eq!(
                candidate.embedded_offset,
                (depth == 0).then_some(PREFIX_LEN as u64)
            );
            if depth == 0 {
                let ClassifiedImportSource::Archive {
                    payload_offset,
                    payload_length,
                    format_hint,
                    ..
                } = classify_import_source(&staging.join(name)).unwrap()
                else {
                    panic!("暂存 MP4 未识别为归档");
                };
                assert_eq!(format_hint.as_deref(), Some("zip"));
                assert_eq!(payload_offset, PREFIX_LEN as u64);
                assert_eq!(
                    payload_length,
                    Some(zip_len as u64),
                    "裁剪必须保留 211 字节注释并排除整个混淆尾巴"
                );
            }
            stage = service
                .continue_isolated_import(ContinueIsolatedImportRequest {
                    staging_id: staging_id.clone(),
                    relative_path: candidate.relative_path.clone(),
                    action_kind: candidate.kind,
                    password: password.map(str::to_owned),
                    installer_args: vec![],
                })
                .unwrap_or_else(|e| panic!("接力拆解 {name} 失败 {e}"));
        }
        wsb.assert_empty();
        assert_eq!(wsb.count(), before + 4);
        assert_eq!(stage.staging_id, staging_id);
        assert_eq!(stage.relay_depth, 3);
        assert_eq!(stage.exe_candidates, [GAME]);
        assert!(stage.nested_archive_candidates.is_empty());
        let finalized = service
            .finalize_isolated_import(FinalizeIsolatedImportRequest {
                staging_id,
                title: "v1.2.8 ZIP64 TAR 接力".into(),
                exe_relative_path: stage.exe_candidates[0].clone(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
                delete_original_source: false,
            })
            .expect("隔离接力产物转正");
        assert_eq!(finalized.profile.security_status, SecurityStatus::Clean);
        assert_clean(service, &finalized.profile.game_id);
        let dir = vault.game_dir(&finalized.profile.game_id).unwrap();
        for name in [GAME, MARKER] {
            assert!(
                fs::read(dir.join(name)).unwrap() == fs::read(original.join(name)).unwrap(),
                "入库文件 {name} 与夹具不一致"
            );
        }
        assert!(!staging.try_exists().unwrap());
    });
}

const PROBE_EXE: &str = "MockAppDataProbe.exe";
const PROBE_SOURCE: &str = r##"#![windows_subsystem = "windows"]
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

fn taskbar_auto_hide() -> io::Result<bool> {
    let result = Command::new(r"C:\Windows\System32\reg.exe")
        .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StuckRects3",
               "/v", "Settings"])
        .creation_flags(0x08000000)
        .output()?;
    let output = String::from_utf8_lossy(&result.stdout);
    let state = output.split_ascii_whitespace()
        .find(|s| s.len() >= 18 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|s| u8::from_str_radix(&s[16..18], 16).ok());
    Ok(result.status.success() && state.is_some_and(|byte| byte & 1 != 0))
}

// 已有系统文件可能被 Explorer 独占。保留原件，在同目录写入同扩展名的探针杂物。
fn desktop_noise(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path.parent().unwrap())?;
    let mut file = match File::create_new(path) {
        Err(_) if path.is_file() => {
            let name = path.file_name().unwrap().to_string_lossy();
            File::create_new(path.with_file_name(format!("v128_{name}")))?
        }
        other => other?,
    };
    file.write_all(b"v128-sandbox-desktop")
}

fn main() -> io::Result<()> {
    let user = env::var("USERPROFILE").unwrap();
    assert!(user.eq_ignore_ascii_case(r"C:\Users\WDAGUtilityAccount"));
    let docs = Path::new(&user).join("Documents");
    let round = if docs.join("v128_probe_round1.txt").try_exists()? { 2 } else { 1 };
    let mut report = File::create_new(docs.join(format!("v128_probe_round{round}.txt")))?;
    let roaming = PathBuf::from(env::var_os("APPDATA").unwrap());
    let local = PathBuf::from(env::var_os("LOCALAPPDATA").unwrap());
    writeln!(report, "round={round}\nUSERPROFILE={user}")?;
    writeln!(report, "APPDATA={}\nLOCALAPPDATA={}", roaming.display(), local.display())?;
    writeln!(report, "taskbar_auto_hide={}", taskbar_auto_hide()?)?;

    let wallpaper = roaming.join(r"Microsoft\Windows\Themes\TranscodedWallpaper");
    match fs::metadata(&wallpaper) {
        Ok(meta) => {
            writeln!(report, "wallpaper_before={}", meta.len())?;
            if meta.len() == 0 {
                writeln!(report, "wallpaper_error=zero_bytes")?;
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            writeln!(report, "wallpaper_before=missing")?;
            fs::create_dir_all(wallpaper.parent().unwrap())?;
            File::create_new(&wallpaper)?.write_all(b"\xff\xd8\xff\xe0\x00\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0\xff\xd9")?;
        }
        Err(e) => return Err(e),
    }
    writeln!(report, "wallpaper_bytes={}", fs::metadata(&wallpaper)?.len())?;
    let legacy = fs::read_to_string(roaming.join(r"LegacyVendor\old_save.sav"))?;
    writeln!(report, "legacy={legacy}")?;

    let files: [(&str, PathBuf, &[u8], &[u8]); 3] = [
        ("slot", roaming.join(r"MockElectronGame\save_slot.json"), b"[1]", b",2]"),
        ("local", local.join(r"MockElectronGame\local_state.bin"), b"\0local-1\xff", b"\0local-2\xff"),
        ("loose", roaming.join("loose_save.dat"), b"loose-1\n", b"loose-2\n"),
    ];
    for (key, path, first, next) in files {
        if round == 1 {
            fs::create_dir_all(path.parent().unwrap())?;
            File::create_new(path)?.write_all(first)?;
        } else {
            let intact = fs::read(&path)? == first;
            writeln!(report, "{key}_round1_intact={intact}")?;
            if !intact {
                return Err(io::Error::other("round 1 save mismatch"));
            }
            let mut file = OpenOptions::new().write(true).open(&path)?;
            // JSON 追加一个数组元素，其余文件直接在 EOF 后追加。
            file.seek(SeekFrom::End(if key == "slot" { -1 } else { 0 }))?;
            file.write_all(next)?;
        }
    }
    if round == 1 {
        let release = docs.join("release_round1.ok");
        let deadline = Instant::now() + Duration::from_secs(25);
        while !release.try_exists()? {
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "round 1 archive not confirmed"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        writeln!(report, "round1_released=true")?;
    }
    desktop_noise(&roaming.join(r"Microsoft\Windows\Libraries\Pictures.library-ms"))?;
    desktop_noise(&local.join(r"Microsoft\Windows\WebCache\WebCacheV01.dat"))?;
    desktop_noise(&local.join(r"Microsoft\Windows\Explorer\v128_thumbcache.db"))?;
    desktop_noise(&local.join(r"Comms\UnistoreDB\store.jrs"))?;
    writeln!(report, "noise_written=true")
}
"##;

const UWP_SAVE: &str = "AppData_Local/Packages/LegitUwpGame/LocalState/slot.sav";

fn seed_legacy_saves(saves: &Path) {
    for (relative, data) in [
        (
            "AppData_Roaming/Microsoft/Windows/Themes/TranscodedWallpaper",
            "",
        ),
        (
            "AppData_Roaming/Microsoft/Windows/Libraries/Pictures.library-ms",
            "old-library",
        ),
        (
            "AppData_Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
            "old-cache",
        ),
        (
            "AppData_Local/Microsoft/Windows/Explorer/thumbcache.db",
            "old-explorer",
        ),
        ("AppData_Local/Comms/UnistoreDB/store.jrs", "old-comms"),
        (UWP_SAVE, "uwp-save-ok"),
        (
            "AppData_Roaming/LegacyVendor/old_save.sav",
            "legacy-save-ok",
        ),
    ] {
        let path = saves.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
    assert_eq!(noise_dirs(saves), NOISE_DIRS);
}

fn check_probe_report(report: &str, round: usize) {
    let fields: std::collections::BTreeMap<_, _> = report
        .lines()
        .map(|line| line.split_once('=').expect("探针报告格式为 key=value"))
        .collect();
    let field = |name: &str| {
        *fields
            .get(name)
            .unwrap_or_else(|| panic!("缺少 {name}\n{report}"))
    };
    assert_eq!(field("round"), round.to_string());
    let user = r"C:\Users\WDAGUtilityAccount";
    assert!(field("USERPROFILE").eq_ignore_ascii_case(user), "{report}");
    for (key, dir) in [("APPDATA", "Roaming"), ("LOCALAPPDATA", "Local")] {
        assert!(
            field(key).eq_ignore_ascii_case(&format!(r"{user}\AppData\{dir}")),
            "{report}"
        );
    }
    assert_eq!(field("taskbar_auto_hide"), "true", "{report}");
    assert_eq!(field("legacy"), "legacy-save-ok", "{report}");
    assert!(!fields.contains_key("wallpaper_error"), "{report}");
    let before = field("wallpaper_before");
    assert!(
        before == "missing" || before.parse::<u64>().unwrap() > 0,
        "{report}"
    );
    assert!(
        field("wallpaper_bytes").parse::<u64>().unwrap() > 0,
        "{report}"
    );
    if round == 1 {
        assert_eq!(field("round1_released"), "true", "{report}");
    } else {
        for key in [
            "slot_round1_intact",
            "local_round1_intact",
            "loose_round1_intact",
        ] {
            assert_eq!(field(key), "true", "{report}");
        }
    }
    assert_eq!(field("noise_written"), "true", "{report}");
}

const PROBE_SAVES: [(&str, &[u8], &[u8]); 3] = [
    (
        "AppData_Roaming/MockElectronGame/save_slot.json",
        b"[1]",
        b"[1,2]",
    ),
    (
        "AppData_Local/MockElectronGame/local_state.bin",
        b"\0local-1\xff",
        b"\0local-1\xff\0local-2\xff",
    ),
    (
        "AppData_Roaming/loose_save.dat",
        b"loose-1\n",
        b"loose-1\nloose-2\n",
    ),
];

fn check_persisted_saves(saves: &Path, round: usize) {
    assert_eq!(noise_dirs(saves), Vec::<&str>::new(), "第 {round} 局结算后");
    assert_eq!(fs::read(saves.join(UWP_SAVE)).unwrap(), b"uwp-save-ok");
    assert_eq!(
        fs::read(saves.join("AppData_Roaming/LegacyVendor/old_save.sav")).unwrap(),
        b"legacy-save-ok"
    );
    for (relative, first, second) in PROBE_SAVES {
        let bytes =
            fs::read(saves.join(relative)).unwrap_or_else(|e| panic!("读取 {relative} 失败 {e}"));
        assert_eq!(
            bytes,
            if round == 1 { first } else { second },
            "第 {round} 局 {relative}"
        );
    }
}

#[test]
#[ignore = "需独占真实 Windows Sandbox，连续两局验证原生 AppData 桥接和旧仓清理"]
fn v128_appdata_purification_and_legacy_heal_real_wsb_smoke() {
    with_vault("appdata", |service, vault, root, wsb| {
        let game = compile_fixture(root, PROBE_EXE, PROBE_SOURCE);
        let imported = service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: game.to_str().unwrap().to_owned(),
                title: "v1.2.8 AppData 双局探针".into(),
                exe_relative_path: PROBE_EXE.into(),
                storage_mode: "managedInVault".into(),
                policy: SandboxPolicy {
                    gpu_mode: GpuMode::SoftwareOnly,
                    network_mode: NetworkMode::Disabled,
                    auto_snapshot_on_exit: true,
                    ..SandboxPolicy::default()
                },
                tags: None,
                cover_image_path: None,
                detected_engine: None,
            })
            .expect("导入 AppData 探针");
        let id = &imported.game_id;
        let saves = vault.saves_dir(id).unwrap();
        seed_legacy_saves(&saves);
        wsb.watched_saves.set(saves.clone()).unwrap();
        for round in 1..=2 {
            let report_path = saves.join(format!("Documents/v128_probe_round{round}.txt"));
            assert!(!report_path.try_exists().unwrap(), "不得读取旧报告");
            let release = saves.join("Documents/release_round1.ok");
            if round == 1 {
                assert!(!release.try_exists().unwrap());
                for (relative, _, _) in PROBE_SAVES {
                    assert!(!saves.join(relative).try_exists().unwrap(), "{relative}");
                }
            }
            // launch_game 在后台线程执行客体，计时从发起启动算起，包含沙盒准备时间。
            let started = Instant::now();
            let session = service
                .launch_game(id, None)
                .unwrap_or_else(|e| panic!("第 {round} 局启动失败 {e}"));
            assert_eq!(&session.game_id, id);
            let spec: LaunchSpec = read_json_limited(
                &vault.launch_spec_path(id).unwrap(),
                MAX_AGENT_STATUS_BYTES,
                "读取本局启动清单",
            )
            .unwrap();
            assert!(spec.auto_hide_taskbar);
            if round == 1 {
                loop {
                    let active = service.get_active_session().unwrap().expect("探针提前退出");
                    assert_eq!(active.sandbox_id, session.sandbox_id);
                    let ready = active.phase == "running"
                        && PROBE_SAVES.iter().all(|(path, first, _)| {
                            fs::read(saves.join(path)).is_ok_and(|bytes| bytes == *first)
                        });
                    let elapsed = started.elapsed();
                    assert!(
                        elapsed < Duration::from_secs(20),
                        "首轮增量归档超时 {elapsed:?}"
                    );
                    if ready {
                        eprintln!("第 1 局探针运行中，三份存档已落盘，启动耗时 {elapsed:?}");
                        fs::write(&release, b"ok").unwrap();
                        break;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
            }
            assert!(
                service.wait_for_session_idle(Duration::from_secs(120)),
                "第 {round} 局未正常结束"
            );
            assert!(service.get_active_session().unwrap().is_none());
            wsb.assert_empty();
            assert_eq!(wsb.count(), round);

            let receipt: AgentStatusReceipt = read_json_limited(
                &vault.agent_status_path(id).unwrap(),
                MAX_AGENT_STATUS_BYTES,
                "读取本局客体回执",
            )
            .unwrap();
            assert_eq!(receipt.session_nonce, spec.session_nonce);
            let report = fs::read_to_string(&report_path)
                .unwrap_or_else(|e| panic!("读取 {report_path:?} 失败 {e}\n{receipt:?}"));
            assert_eq!(
                receipt.state,
                AgentLifecycleState::Completed,
                "{receipt:?}\n{report}"
            );
            assert_eq!(receipt.exit_code, Some(0), "{receipt:?}\n{report}");
            let sessions = VaultDb::open_if_exists(vault)
                .unwrap()
                .unwrap()
                .list_play_sessions(id)
                .unwrap();
            assert_eq!(sessions.len(), round);
            let settled = sessions
                .iter()
                .find(|s| s.sandbox_id == session.sandbox_id)
                .unwrap();
            assert_eq!(settled.exit_status, "completed");
            assert_eq!(settled.exit_code, Some(0));
            check_probe_report(&report, round);
            let observations = std::mem::take(&mut *wsb.observations.lock().unwrap());
            assert_eq!(
                observations,
                [("挂载前", vec![]), ("退出扫描前", vec![])],
                "第 {round} 局"
            );
            check_persisted_saves(&saves, round);
            assert_clean(service, id);

            let snapshots = service.list_snapshots(id).unwrap();
            let dir = vault.game_snapshots_dir(id).unwrap();
            let autos = snapshots
                .iter()
                .filter(|s| {
                    s.kind == SnapshotKind::Auto
                        && s.size_bytes > 0
                        && dir.join(&s.file_name).is_file()
                })
                .count();
            assert!(autos >= round, "第 {round} 局未生成自动快照 {snapshots:?}");
        }
    });
}
