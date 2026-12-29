//! 第三关第一路（`feat/sentinel-and-power`）：存档仓异常可执行文件安全哨兵与宿主机电源休眠刷盘保护完备测试套件。
//!
//! ## 测试红线遵守声明
//! 1. 全程使用 `MockSandboxProvider`，**严禁调用真实 `wsb.exe`**；
//! 2. 所有测试数据严格限制在工作区 `target/test-vault-sentinel-*` 隔离目录并在 `Drop` 时彻底清理，**严禁触碰 `D:\GalVaultData`**；
//! 3. **宿主机零执行**：所有模拟可疑文件（`.exe` / `.dll` / `.ps1` / `.bat.` 等）均为纯无害文本字节占位符，全程零执行。

mod common;

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use galvault_core::{
    CoreError, CoreResult, FlushAck, GameProfile, LaunchSpec, MAX_AGENT_STATUS_BYTES,
    MappedFolderSpec, NetworkMode, RuntimeModuleId, SANDBOX_GUEST_AGENT_EXE, SandboxExecRequest,
    SandboxPolicy, SandboxProvider, SandboxRunAs, SandboxStartConfig, SecurityStatus, SnapshotKind,
    SnapshotMeta, build_wsb_inline_xml, validate_mapped_folder,
};
use galvault_host::power_guard::{AC_LINE_STATUS_AC, AC_LINE_STATUS_BATTERY};
use galvault_host::sentinel::{inspect_snapshot_zip_is_clean, remove_dir_tree_verbatim_safe};
use galvault_host::{
    AlertRollbackResult, AppSettings, GalVaultService, ImportGameFolderRequest,
    NoopSessionEventSink, PBT_APMPOWERSTATUSCHANGE_CODE, PBT_APMQUERYSUSPEND_CODE,
    PBT_APMSUSPEND_CODE, PowerGuard, PowerGuardStatus, SessionOrchestratorTuning, SettingsStore,
    ShredResult, TimeSource, UpdateGameProfileRequest, VaultDb,
};
use uuid::Uuid;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    IsWindowVisible, SMTO_BLOCK, SendMessageTimeoutW, SendMessageW, WM_ENDSESSION,
    WM_POWERBROADCAST, WM_QUERYENDSESSION,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

// =============================================================================
// 隔离测试夹具与可控 Mock SandboxProvider
// =============================================================================

struct SentinelTestEnv {
    base_dir: PathBuf,
    config_dir: PathBuf,
    vault_dir: PathBuf,
    staging_dir: PathBuf,
    external_sensitive_dir: PathBuf,
    fake_agent_bin: PathBuf,
}

impl SentinelTestEnv {
    fn new(case_name: &str) -> Self {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("定位工作区根目录");

        let unique = format!(
            "test-vault-sentinel-{}-{}",
            case_name,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let base_dir = workspace_root.join("target").join(unique);
        let config_dir = base_dir.join("app-config");
        let vault_dir = base_dir.join("vault");
        let staging_dir = base_dir.join("staging");
        let external_sensitive_dir = base_dir.join("external-host-sensitive");

        fs::create_dir_all(&staging_dir).expect("创建 staging 目录");
        fs::create_dir_all(&external_sensitive_dir).expect("创建外部隔离目录");

        let fake_agent_bin = staging_dir.join("galvault-guest-agent.exe");
        fs::write(&fake_agent_bin, common::guest_agent_pe_fixture(b"sentinel"))
            .expect("写入模拟守护程序字节");

        Self {
            base_dir,
            config_dir,
            vault_dir,
            staging_dir,
            external_sensitive_dir,
            fake_agent_bin,
        }
    }

    fn create_service(
        &self,
        provider: Arc<dyn SandboxProvider>,
        clock: Arc<dyn TimeSource>,
    ) -> GalVaultService {
        fs::create_dir_all(&self.config_dir).expect("创建隔离配置目录");
        let settings_json = serde_json::to_string_pretty(&AppSettings {
            vault_path: self.vault_dir.to_string_lossy().into_owned(),
            theme_mode: "dark".to_string(),
            shelf_view_mode: "shelf3d".to_string(),
            ..AppSettings::default()
        })
        .unwrap();
        fs::write(self.config_dir.join("settings.json"), settings_json).unwrap();

        let tuning = SessionOrchestratorTuning {
            existing_login_poll_interval: Duration::from_millis(10),
            existing_login_timeout: Duration::from_secs(2),
            running_confirm_threshold: Duration::from_millis(20),
            list_monitor_interval: Duration::from_millis(15),
        };

        GalVaultService::new(
            SettingsStore::new(&self.config_dir),
            provider,
            Arc::new(NoopSessionEventSink),
        )
        .unwrap()
        .with_test_options(tuning, clock, Some(self.fake_agent_bin.clone()))
    }

    fn import_dummy_game(
        &self,
        service: &GalVaultService,
        title: &str,
        policy: SandboxPolicy,
    ) -> GameProfile {
        let src_game_dir = self.staging_dir.join(format!(
            "game_src_{}",
            &Uuid::new_v4().simple().to_string()[..6]
        ));
        fs::create_dir_all(&src_game_dir).unwrap();
        fs::write(src_game_dir.join("Game.exe"), b"DUMMY-PE-PLACEHOLDER").unwrap();

        service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: src_game_dir.to_string_lossy().into_owned(),
                title: title.to_string(),
                exe_relative_path: "Game.exe".to_string(),
                storage_mode: "managedInVault".to_string(),
                policy,
                tags: Some(vec!["SentinelTest".to_string()]),
                cover_image_path: None,
                detected_engine: None,
            })
            .expect("导入测试游戏应成功")
    }
}

impl Drop for SentinelTestEnv {
    fn drop(&mut self) {
        remove_dir_tree_verbatim_safe(&self.base_dir);
    }
}

#[test]
fn game_sentinel_covers_profile_root_and_custom_folders_without_following_junctions() {
    let env = SentinelTestEnv::new("whole-profile");
    let service = env.create_service(
        Arc::new(SentinelMockProvider::new()),
        Arc::new(TestClock::new(10)),
    );
    let game = env.import_dummy_game(&service, "当前游戏", SandboxPolicy::default());
    let other = env.import_dummy_game(&service, "另一款游戏", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let profile = vault.profiles_dir().join(&game.game_id);
    let other_profile = vault.profiles_dir().join(&other.game_id);
    for dir in ["custom/deep", "Snapshots", "Screenshots/nested"] {
        fs::create_dir_all(profile.join(dir)).unwrap();
    }
    for file in [
        "direct.ps1",
        "collision.exe",
        "Saves/collision.exe",
        "custom/deep/run.bat",
        "Snapshots/left.exe",
        "Screenshots/bad.cmd",
        "Screenshots/nested/deeper.ps1",
        "Registry/game_hkcu.reg",
        "Registry/baseline_keys.json",
        "agent_status.json",
        "flush_ack.json",
        "flush_now.signal",
        "custom/readme.txt",
    ] {
        fs::write(profile.join(file), b"fixture").unwrap();
    }
    fs::write(other_profile.join("neighbor_only.exe"), b"fixture").unwrap();
    let junction = profile.join("custom").join("junction");
    let result = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&other_profile)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "创建单游戏仓间的测试联接失败：{result:?}"
    );

    let result = service.scan_game_sentinel(&game.game_id);
    fs::remove_dir(junction).unwrap();
    let alert = result.unwrap().unwrap();
    let paths: Vec<_> = alert
        .entries
        .iter()
        .map(|entry| entry.relative_path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "./collision.exe",
            "collision.exe",
            "custom/deep/run.bat",
            "custom/junction",
            "direct.ps1",
            "Screenshots/bad.cmd",
            "Screenshots/nested",
            "Screenshots/nested/deeper.ps1",
            "Snapshots/left.exe",
        ]
    );
    assert!(
        alert
            .entries
            .iter()
            .any(|entry| entry.relative_path == "custom/junction" && entry.extension == "reparse")
    );
    assert_eq!(
        fs::read(other_profile.join("neighbor_only.exe")).unwrap(),
        b"fixture"
    );
}

#[test]
fn game_shred_clears_profile_root_and_custom_folders_without_following_junctions() {
    let env = SentinelTestEnv::new("shred-whole-profile");
    let service = env.create_service(
        Arc::new(SentinelMockProvider::new()),
        Arc::new(TestClock::new(10)),
    );
    let game = env.import_dummy_game(&service, "全仓粉碎", SandboxPolicy::default());
    let profile = service
        .current_vault_layout()
        .unwrap()
        .profile_dir(&game.game_id)
        .unwrap();
    fs::create_dir(profile.join("custom")).unwrap();
    fs::create_dir(profile.join("Snapshots")).unwrap();
    let scripts = [
        "run.cmd",
        "Saves/run.cmd",
        "custom/run.cmd",
        "Snapshots/evil.cmd",
    ];
    let metadata = [
        "Registry/game_hkcu.reg",
        "agent_status.json",
        "custom/readme.txt",
    ];
    for file in scripts.iter().chain(&metadata) {
        fs::write(profile.join(file), b"fixture").unwrap();
    }
    let outside_file = env.external_sensitive_dir.join("keep.cmd");
    fs::write(&outside_file, b"outside").unwrap();
    let link = profile.join("custom").join("link");
    let result = Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&env.external_sensitive_dir)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let alert = service.scan_game_sentinel(&game.game_id).unwrap().unwrap();
    assert_eq!(alert.entries.len(), scripts.len() + 1);

    let mut result = service
        .quarantine_shred_suspicious_files(&game.game_id)
        .unwrap();
    result.shredded_files.sort();
    assert_eq!(
        result.shredded_files,
        [
            "./run.cmd",
            "Snapshots/evil.cmd",
            "custom/link",
            "custom/run.cmd",
            "run.cmd"
        ]
    );
    assert_eq!(
        result.updated_profile.security_status,
        SecurityStatus::Clean
    );
    assert!(service.scan_game_sentinel(&game.game_id).unwrap().is_none());
    for file in scripts {
        assert!(!profile.join(file).exists(), "{file}");
    }
    assert!(fs::symlink_metadata(link).is_err());
    assert_eq!(fs::read(outside_file).unwrap(), b"outside");
    for file in metadata {
        assert_eq!(fs::read(profile.join(file)).unwrap(), b"fixture", "{file}");
    }
}

#[test]
fn game_shred_removes_screenshot_junction_and_profile_root_script() {
    let env = SentinelTestEnv::new("shred-screenshot-junction");
    let service = env.create_service(
        Arc::new(SentinelMockProvider::new()),
        Arc::new(TestClock::new(10)),
    );
    let game = env.import_dummy_game(&service, "截图中转联接", SandboxPolicy::default());
    let profile = service
        .current_vault_layout()
        .unwrap()
        .profile_dir(&game.game_id)
        .unwrap();
    let script = profile.join("run.cmd");
    let link = profile.join("Screenshots");
    let outside_file = env.external_sensitive_dir.join("keep.cmd");
    fs::write(&script, b"fixture").unwrap();
    fs::write(&outside_file, b"outside").unwrap();
    let junction = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&link)
        .arg(&env.external_sensitive_dir)
        .output()
        .unwrap();
    assert!(junction.status.success(), "{junction:?}");

    let alert = service.scan_game_sentinel(&game.game_id).unwrap().unwrap();
    let entries: Vec<_> = alert
        .entries
        .iter()
        .map(|entry| (entry.relative_path.as_str(), entry.extension.as_str()))
        .collect();
    assert_eq!(entries, [("run.cmd", "cmd"), ("Screenshots", "reparse")]);

    let result = service
        .quarantine_shred_suspicious_files(&game.game_id)
        .unwrap();
    assert_eq!(result.shredded_files, ["Screenshots", "run.cmd"]);
    assert_eq!(result.resolved_alert_count, 1);
    assert_eq!(
        result.updated_profile.security_status,
        SecurityStatus::Clean
    );
    for path in [link, script] {
        assert_eq!(
            fs::symlink_metadata(&path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound,
            "{path:?}"
        );
    }
    assert!(env.external_sensitive_dir.is_dir());
    assert_eq!(fs::read(outside_file).unwrap(), b"outside");
    assert!(service.scan_game_sentinel(&game.game_id).unwrap().is_none());
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
}

struct TestClock {
    seq: AtomicU64,
    elapsed: u64,
}

impl TestClock {
    fn new(elapsed: u64) -> Self {
        Self {
            seq: AtomicU64::new(1),
            elapsed,
        }
    }
}

impl TimeSource for TestClock {
    fn now_utc_rfc3339(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let hour = 14 + (n / 3600) % 8;
        let min = (n / 60) % 60;
        let sec = n % 60;
        format!("2026-11-27T{hour:02}:{min:02}:{sec:02}.000Z")
    }

    fn elapsed_seconds(&self, _started_instant: Instant) -> u64 {
        self.elapsed
    }
}

type OnLaunchHook = Box<dyn Fn() + Send + Sync>;

struct SentinelMockProvider {
    active_ids: Mutex<Vec<String>>,
    config: Mutex<Option<SandboxStartConfig>>,
    exec_history: Mutex<Vec<(String, SandboxRunAs, String)>>,
    hold_launch_until_stopped: AtomicBool,
    flush_exec_delay: Duration,
    on_launch_game: Mutex<Option<OnLaunchHook>>,
    seq: AtomicUsize,
}

impl SentinelMockProvider {
    fn new() -> Self {
        Self {
            active_ids: Mutex::new(Vec::new()),
            config: Mutex::new(None),
            exec_history: Mutex::new(Vec::new()),
            hold_launch_until_stopped: AtomicBool::new(false),
            flush_exec_delay: Duration::ZERO,
            on_launch_game: Mutex::new(None),
            seq: AtomicUsize::new(1),
        }
    }

    fn with_hold_until_stopped(mut self, hold: bool) -> Self {
        self.hold_launch_until_stopped = AtomicBool::new(hold);
        self
    }

    fn set_on_launch_hook<F>(&self, hook: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.on_launch_game.lock().unwrap() = Some(Box::new(hook));
    }

    fn exec_records(&self) -> Vec<(String, SandboxRunAs, String)> {
        self.exec_history.lock().unwrap().clone()
    }
}

impl SandboxProvider for SentinelMockProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        let _xml = build_wsb_inline_xml(config)?;
        *self.config.lock().unwrap() = Some(config.clone());
        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let id = format!("mock-sentinel-sb-{n:03}");
        self.active_ids.lock().unwrap().push(id.clone());
        Ok(id)
    }

    fn connect(&self, _sandbox_id: &str) -> CoreResult<()> {
        Ok(())
    }

    fn exec(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.exec_history.lock().unwrap().push((
            sandbox_id.to_string(),
            request.run_as,
            request.command.clone(),
        ));

        if request.run_as == SandboxRunAs::ExistingLogin {
            if request.command.contains("--phase flush-now") {
                if !self.flush_exec_delay.is_zero() {
                    std::thread::sleep(self.flush_exec_delay);
                }
                return Ok(0);
            }

            if request.command.contains("--phase launch-game") {
                if let Some(hook) = self.on_launch_game.lock().unwrap().as_ref() {
                    hook();
                }

                if self.hold_launch_until_stopped.load(Ordering::SeqCst) {
                    let (path, receipt) =
                        common::mock_launch_receipt(self.config.lock().unwrap().as_ref().unwrap());
                    fs::write(path, serde_json::to_vec(&receipt).unwrap()).unwrap();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < deadline {
                        if !self
                            .active_ids
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|x| x == sandbox_id)
                        {
                            return Ok(0);
                        }
                        std::thread::sleep(Duration::from_millis(15));
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(25));
                    common::write_mock_completed(self.config.lock().unwrap().as_ref().unwrap());
                }
            }
        }
        Ok(0)
    }

    fn share(&self, _sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        validate_mapped_folder(folder)?;
        Ok(())
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        Ok(self.active_ids.lock().unwrap().clone())
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        let mut guard = self.active_ids.lock().unwrap();
        if let Some(pos) = guard.iter().position(|x| x == sandbox_id) {
            guard.remove(pos);
            Ok(())
        } else {
            Err(CoreError::SandboxProvider {
                operation: "stop",
                exit_code: Some(1),
                message: "沙盒实例已停止".to_string(),
            })
        }
    }
}

/// 使用 `\\?\` Verbatim 路径在 NTFS 上真实创建末尾带句点的文件（例如 `stealth.bat.`），用于严苛检验绕过防御。
fn write_verbatim_trailing_dot_file(
    dir: &Path,
    literal_file_name: &str,
    content: &[u8],
) -> PathBuf {
    let normal_dir = fs::canonicalize(dir).expect("规范化父目录");
    let raw_dir = normal_dir.to_string_lossy();
    let verbatim_dir = if raw_dir.starts_with(r"\\?\") {
        raw_dir.into_owned()
    } else {
        format!(r"\\?\{raw_dir}")
    };
    let verbatim_file = PathBuf::from(format!(r"{verbatim_dir}\{literal_file_name}"));
    let mut f = File::create(&verbatim_file).expect("使用 Verbatim 路径创建尾部句点测试文件");
    f.write_all(content).unwrap();
    f.sync_all().unwrap();
    verbatim_file
}

// =============================================================================
// 单元与集成验收用例（10 项全覆盖）
// =============================================================================

#[test]
fn t01_exit_hook_blocks_poisoned_auto_snapshot_and_flags_red_alert() {
    let env = SentinelTestEnv::new("exit-hook");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(120));
    let service = env.create_service(provider.clone(), clock);

    let profile = env.import_dummy_game(&service, "Poisoned Exit Game", SandboxPolicy::default());
    assert!(profile.policy.auto_snapshot_on_exit);
    assert_eq!(profile.security_status, SecurityStatus::Clean);

    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();

    // 先跑一次干净会话退出，确认干净状态下正常生成 1 份 Auto 自动快照
    service.launch_game(&profile.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
    let clean_snaps = service.list_snapshots(&profile.game_id).unwrap();
    assert_eq!(clean_snaps.len(), 1);
    assert_eq!(clean_snaps[0].kind, SnapshotKind::Auto);

    // 第二次会话运行中：模拟沙盒内恶意程序向 Saves/ 投递 4 个高危文件（含 stealth.bat.）及 1 个正常存档
    let saves_for_hook = saves_dir.clone();
    provider.set_on_launch_hook(move || {
        fs::write(
            saves_for_hook.join("SavedGames").join("slot01.sav"),
            b"NORMAL_SAVE_DATA_V2",
        )
        .unwrap();
        fs::write(
            saves_for_hook.join("AppData_Roaming").join("dropper.exe"),
            b"FAKE_DROPPER_PAYLOAD",
        )
        .unwrap();
        fs::write(
            saves_for_hook.join("AppData_Local").join("hook.dll"),
            b"FAKE_HOOK_DLL",
        )
        .unwrap();
        fs::write(
            saves_for_hook.join("Documents").join("autorun.ps1"),
            b"Write-Host 'harmless'",
        )
        .unwrap();
        write_verbatim_trailing_dot_file(
            &saves_for_hook.join("SavedGames"),
            "stealth.bat.",
            b"@echo off",
        );
    });

    service.launch_game(&profile.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));

    // 黄金防毒时序核验 1：带毒会话退出严禁生成新的 Auto 快照覆盖干净历史快照（快照数仍保持 1 份！）
    let snaps_after_poison = service.list_snapshots(&profile.game_id).unwrap();
    assert_eq!(
        snaps_after_poison.len(),
        1,
        "检出可疑文件时必须拦截退出自动快照创建"
    );
    assert_eq!(
        snaps_after_poison[0].snapshot_id,
        clean_snaps[0].snapshot_id
    );

    // 黄金防毒时序核验 2：SecurityAlert 落库，resolved == false，准确包含 4 个可疑条目
    let unresolved = service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(unresolved.len(), 1);
    assert!(!unresolved[0].resolved);
    assert_eq!(unresolved[0].game_id, profile.game_id);
    assert_eq!(unresolved[0].entries.len(), 4);

    let mut exts: Vec<String> = unresolved[0]
        .entries
        .iter()
        .map(|e| e.extension.clone())
        .collect();
    exts.sort();
    assert_eq!(exts, vec!["bat", "dll", "exe", "ps1"]);

    // 黄金防毒时序核验 3：GameProfile.security_status 变为 SuspiciousAlert { count: 4 }
    let games = service.list_games().unwrap();
    assert_eq!(
        games[0].security_status,
        SecurityStatus::SuspiciousAlert { count: 4 }
    );

    // 幂等重扫核验：再次主动调用 scan_game_sentinel 刷新同一条未解决告警，绝不堆叠翻倍成 count: 8
    let rescanned = service
        .scan_game_sentinel(&profile.game_id)
        .unwrap()
        .expect("仍应检出未处理告警");
    assert_eq!(rescanned.alert_id, unresolved[0].alert_id);
    assert_eq!(rescanned.entries.len(), 4);
    assert_eq!(
        service.list_games().unwrap()[0].security_status,
        SecurityStatus::SuspiciousAlert { count: 4 }
    );
}

#[test]
fn t02_quarantine_shred_zero_wipes_suspicious_files_and_preserves_normal_saves() {
    let env = SentinelTestEnv::new("shred-files");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(60));
    let service = env.create_service(provider, clock);

    let profile = env.import_dummy_game(&service, "Shred Target Game", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();

    // 写入普通存档与配置文件
    let normal_sav = saves_dir.join("SavedGames").join("progress.sav");
    let normal_cfg = saves_dir.join("Documents").join("system.dat");
    fs::write(&normal_sav, b"PRECIOUS_PLAYER_SAVE_SLOT_99").unwrap();
    fs::write(&normal_cfg, b"VOLUME=80").unwrap();

    // 写入 4 个可疑文件，并将 hook.dll 设为只读属性验证去除只读后粉碎能力
    let dropper = saves_dir.join("AppData_Roaming").join("dropper.exe");
    let hook_dll = saves_dir.join("AppData_Local").join("hook.dll");
    let autorun_ps1 = saves_dir.join("Documents").join("autorun.ps1");
    fs::write(&dropper, vec![0xAAu8; 8192]).unwrap();
    fs::write(&hook_dll, vec![0xBBu8; 4096]).unwrap();
    fs::write(&autorun_ps1, b"Invoke-Expression 'bad'").unwrap();
    let verbatim_bat =
        write_verbatim_trailing_dot_file(&saves_dir.join("SavedGames"), "stealth.bat.", b"del *.*");

    let mut perms = fs::metadata(&hook_dll).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&hook_dll, perms).unwrap();

    // 先触发扫描亮红灯
    let alert = service
        .scan_game_sentinel(&profile.game_id)
        .unwrap()
        .expect("应检出 4 个可疑文件");
    assert_eq!(alert.entries.len(), 4);
    assert_eq!(
        service.list_games().unwrap()[0].security_status,
        SecurityStatus::SuspiciousAlert { count: 4 }
    );

    // 执行一键物理粉碎
    let shred_res = service
        .quarantine_shred_suspicious_files(&profile.game_id)
        .expect("一键粉碎可疑文件应成功");

    assert_eq!(shred_res.game_id, profile.game_id);
    assert_eq!(shred_res.shredded_files.len(), 4);
    assert_eq!(shred_res.resolved_alert_count, 1);
    assert_eq!(
        shred_res.updated_profile.security_status,
        SecurityStatus::Clean
    );

    // 验证 4 个可疑文件（含只读 DLL 与 Verbatim stealth.bat.）均已被彻底物理移除
    assert!(!dropper.exists());
    assert!(!hook_dll.exists());
    assert!(!autorun_ps1.exists());
    assert!(fs::symlink_metadata(&verbatim_bat).is_err());

    // 验证普通 .sav 与 .dat 存档字节分毫不差完好保留
    assert_eq!(
        fs::read(&normal_sav).unwrap(),
        b"PRECIOUS_PLAYER_SAVE_SLOT_99"
    );
    assert_eq!(fs::read(&normal_cfg).unwrap(), b"VOLUME=80");

    // 验证数据库未解决告警已清空，历史审计记录标为 resolved = true，游戏档案状态持久化恢复 Clean
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    let all_alerts = service.list_security_alerts(Some(false)).unwrap();
    assert_eq!(all_alerts.len(), 1);
    assert!(all_alerts[0].resolved);
    assert_eq!(
        service.list_games().unwrap()[0].security_status,
        SecurityStatus::Clean
    );
}

#[test]
fn t03_quarantine_shred_restores_networking_amber_status_when_network_enabled() {
    let env = SentinelTestEnv::new("shred-amber");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(30));
    let service = env.create_service(provider, clock);

    let net_policy = SandboxPolicy {
        network_mode: NetworkMode::Enabled,
        ..SandboxPolicy::default()
    };
    let profile = env.import_dummy_game(&service, "Networked VN", net_policy);
    assert_eq!(profile.security_status, SecurityStatus::NetworkingEnabled);

    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();
    fs::write(saves_dir.join("Documents").join("stager.cmd"), b"whoami").unwrap();
    fs::write(saves_dir.join("Documents").join("applet.hta"), b"<hta/>").unwrap();

    // 投毒后优先级：珊瑚红 > 琥珀黄
    service.scan_game_sentinel(&profile.game_id).unwrap();
    assert_eq!(
        service.list_games().unwrap()[0].security_status,
        SecurityStatus::SuspiciousAlert { count: 2 }
    );

    // 粉碎销警后，应恢复为 NetworkingEnabled（琥珀黄）
    let res = service
        .quarantine_shred_suspicious_files(&profile.game_id)
        .unwrap();
    assert_eq!(
        res.updated_profile.security_status,
        SecurityStatus::NetworkingEnabled
    );

    // 若再关闭联网策略，则恢复为 Clean（翠绿）
    let updated = service
        .update_game_profile(UpdateGameProfileRequest {
            game_id: profile.game_id.clone(),
            title: None,
            exe_relative_path: None,
            cover_image_path: None,
            clear_cover_image: None,
            tags: None,
            is_favorite: None,
            policy: Some(galvault_host::service::SandboxPolicyUpdate {
                network_mode: Some(NetworkMode::Disabled),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(updated.security_status, SecurityStatus::Clean);
}

#[test]
fn t04_rollback_alert_auto_picks_latest_clean_snapshot_and_purges_poison() {
    let env = SentinelTestEnv::new("rollback-clean");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(45));
    let service = env.create_service(provider, clock);

    let profile = env.import_dummy_game(&service, "Rollback Hero", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();
    let reg_file = vault.registry_file_path(&profile.game_id).unwrap();

    // 1. 创建第一份较早的干净快照
    let sav_file = saves_dir.join("SavedGames").join("route.sav");
    fs::write(&sav_file, b"CHAPTER_01_CLEAN").unwrap();
    fs::write(
        &reg_file,
        b"Windows Registry Editor Version 5.00\r\n; V1\r\n",
    )
    .unwrap();
    let _snap_v1 = service
        .create_manual_snapshot(&profile.game_id, Some("第一章干净存档".to_string()))
        .unwrap();

    // 2. 推进游戏进度并创建第二份最新干净快照
    fs::write(&sav_file, b"CHAPTER_02_CLEAN_LATEST").unwrap();
    fs::write(
        &reg_file,
        b"Windows Registry Editor Version 5.00\r\n; V2\r\n",
    )
    .unwrap();
    let snap_v2 = service
        .create_auto_snapshot(&profile.game_id, None)
        .unwrap();

    // 3. 模拟遭遇勒索破坏存档并投递多个可疑文件（含末尾句点 stealth.bat.）触发告警
    fs::write(&sav_file, b"CORRUPTED_BY_MALWARE").unwrap();
    fs::write(&reg_file, b"POISONED_REG").unwrap();
    let poison_scr = saves_dir.join("AppData_Roaming").join("screensaver.scr");
    let poison_lnk = saves_dir.join("Documents").join("shortcut.lnk");
    let poison_bat =
        write_verbatim_trailing_dot_file(&saves_dir.join("SavedGames"), "stealth.bat.", b"bad");
    fs::write(&poison_scr, b"MZ-SCR").unwrap();
    fs::write(&poison_lnk, b"LNK-BIN").unwrap();

    let detected = service
        .scan_game_sentinel(&profile.game_id)
        .unwrap()
        .expect("应触发安全哨兵告警");
    assert_eq!(detected.entries.len(), 3);

    // 4. 调用 rollback_alert_to_clean_snapshot(game_id, None) 自动挑选最近干净快照回滚
    let rollback_res = service
        .rollback_alert_to_clean_snapshot(&profile.game_id, None)
        .expect("自动挑选最近干净快照回滚应成功");

    assert_eq!(rollback_res.game_id, profile.game_id);
    assert_eq!(
        rollback_res.restored_snapshot.snapshot_id,
        snap_v2.snapshot_id
    );
    assert_eq!(rollback_res.resolved_alert_count, 1);
    assert_eq!(
        rollback_res.updated_profile.security_status,
        SecurityStatus::Clean
    );

    // 5. 验证毒文件全部清空，干净存档与注册表精准回到 V2 状态，且无残留 _bak_* 临时目录
    assert!(!poison_scr.exists());
    assert!(!poison_lnk.exists());
    assert!(fs::symlink_metadata(&poison_bat).is_err());
    assert_eq!(fs::read(&sav_file).unwrap(), b"CHAPTER_02_CLEAN_LATEST");
    assert_eq!(
        fs::read(&reg_file).unwrap(),
        b"Windows Registry Editor Version 5.00\r\n; V2\r\n"
    );
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    assert!(
        service
            .scan_game_sentinel(&profile.game_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn t05_rollback_alert_skips_tainted_zip_and_blocks_explicit_tainted_snapshot() {
    let env = SentinelTestEnv::new("skip-tainted-snap");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(50));
    let service = env.create_service(provider, clock);

    let profile = env.import_dummy_game(&service, "Tainted Snap Filter", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();
    let snapshots_dir = vault.snapshots_dir(&profile.game_id).unwrap();

    // 1. 先创建一份真正的干净快照
    let sav_path = saves_dir.join("SavedGames").join("clean.sav");
    fs::write(&sav_path, b"VERIFIED_CLEAN_STATE").unwrap();
    let clean_snap = service
        .create_manual_snapshot(&profile.game_id, Some("初始干净点".to_string()))
        .unwrap();

    // 2. 人工构造一份时间戳更新、但内部夹带 Saves/Documents/worm.vbs 的污染快照登记到数据库
    let tainted_id = "snap_tainted_9999";
    let tainted_file_name = format!("{tainted_id}.zip");
    let tainted_zip_path = snapshots_dir.join(&tainted_file_name);
    {
        let f = File::create(&tainted_zip_path).unwrap();
        let mut zip = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zip.start_file("Saves/SavedGames/clean.sav", opts).unwrap();
        zip.write_all(b"TAINTED_SAVE").unwrap();
        zip.start_file("Saves/Documents/worm.vbs", opts).unwrap();
        zip.write_all(b"MsgBox 1").unwrap();
        zip.finish().unwrap();
    }
    {
        let mut db = VaultDb::open(vault.db_path()).unwrap();
        db.insert_snapshot(&SnapshotMeta {
            snapshot_id: tainted_id.to_string(),
            game_id: profile.game_id.clone(),
            kind: SnapshotKind::Manual,
            note: Some("被污染的较新快照".to_string()),
            file_name: tainted_file_name,
            size_bytes: fs::metadata(&tainted_zip_path).unwrap().len(),
            created_at: "2099-12-31T23:59:59.000Z".to_string(),
        })
        .unwrap();
    }

    // 触发当前 Saves 告警
    fs::write(saves_dir.join("Documents").join("evil.wsf"), b"<job/>").unwrap();
    service.scan_game_sentinel(&profile.game_id).unwrap();

    // 3. 若显式指定污染快照 ID，必须报错拦截且告警保持未解决
    let explicit_err = service
        .rollback_alert_to_clean_snapshot(&profile.game_id, Some(tainted_id))
        .expect_err("显式回滚含可疑脚本的快照必须被安全拦截");
    assert!(explicit_err.contains("可疑"));
    assert_eq!(service.list_security_alerts(Some(true)).unwrap().len(), 1);

    // 4. 不传 snapshot_id 时，应自动跳过较新的污染快照，精准回滚至上一份干净快照 clean_snap！
    let auto_res = service
        .rollback_alert_to_clean_snapshot(&profile.game_id, None)
        .expect("应自动跳过污染快照并选中历史干净快照");
    assert_eq!(
        auto_res.restored_snapshot.snapshot_id,
        clean_snap.snapshot_id
    );
    assert_eq!(fs::read(&sav_path).unwrap(), b"VERIFIED_CLEAN_STATE");
    assert_eq!(
        auto_res.updated_profile.security_status,
        SecurityStatus::Clean
    );
}

#[test]
fn t06_sentinel_detects_external_junction_and_removes_link_without_wiping_host_target() {
    let env = SentinelTestEnv::new("reparse-escape");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(20));
    let service = env.create_service(provider, clock);

    let profile = env.import_dummy_game(&service, "Junction Escape Test", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();

    // 在 Vault 之外准备一个模拟宿主机敏感目录（内含 .exe 名称文件，验证绝不跨边界扫描或覆写外部文件）
    let host_important_file = env.external_sensitive_dir.join("host_tool.exe");
    fs::write(&host_important_file, b"HOST_SENSITIVE_BINARY_DO_NOT_TOUCH").unwrap();

    let junction_in_saves = saves_dir.join("Documents").join("escape_link");
    let out = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_in_saves.to_string_lossy(),
            &env.external_sensitive_dir.to_string_lossy(),
        ])
        .output()
        .expect("创建测试用 NTFS 目录联接");
    assert!(out.status.success(), "mklink /J 应执行成功");

    // 1. 扫描应识别出 escape_link 本身为越界重解析点，且绝不递归进去把外部 host_tool.exe 列进来
    let alert = service
        .scan_game_sentinel(&profile.game_id)
        .unwrap()
        .expect("越界目录联接应触发安全告警");
    assert_eq!(alert.entries.len(), 1);
    assert_eq!(alert.entries[0].relative_path, "Documents/escape_link");
    assert_eq!(alert.entries[0].extension, "reparse");

    // 2. 一键粉碎仅拆除 Saves 内的目录联接本身，宿主机外部文件 100% 毫发无损
    let shred_res = service
        .quarantine_shred_suspicious_files(&profile.game_id)
        .expect("移除越界重解析点应成功");
    assert_eq!(shred_res.shredded_files, vec!["Documents/escape_link"]);
    assert!(fs::symlink_metadata(&junction_in_saves).is_err());
    assert_eq!(
        fs::read(&host_important_file).unwrap(),
        b"HOST_SENSITIVE_BINARY_DO_NOT_TOUCH",
        "严禁跟随重解析点破坏宿主机外部文件"
    );
}

#[test]
fn t07_active_running_session_rejects_shred_and_alert_rollback() {
    let env = SentinelTestEnv::new("active-guard");
    let provider = Arc::new(SentinelMockProvider::new().with_hold_until_stopped(true));
    let clock = Arc::new(TestClock::new(15));
    let service = env.create_service(provider, clock);

    let profile = env.import_dummy_game(&service, "Running Lock Game", SandboxPolicy::default());
    let _snap = service
        .create_manual_snapshot(&profile.game_id, Some("基线".to_string()))
        .unwrap();

    service.launch_game(&profile.game_id, None).unwrap();
    assert!(service.get_active_session().unwrap().is_some());

    let shred_err = service
        .quarantine_shred_suspicious_files(&profile.game_id)
        .expect_err("游戏运行中必须拒绝粉碎操作");
    assert!(shred_err.contains("正在启动、运行、结算或执行独占操作"));

    let rb_err = service
        .rollback_alert_to_clean_snapshot(&profile.game_id, None)
        .expect_err("游戏运行中必须拒绝告警回滚");
    assert!(rb_err.contains("正在启动、运行、结算或执行独占操作"));

    service.stop_active_game().unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
}

#[test]
#[allow(unsafe_code)]
fn t08_real_win32_power_guard_window_handles_suspend_and_flushes_active_session() {
    let env = SentinelTestEnv::new("win32-power-guard");
    let provider = Arc::new(SentinelMockProvider::new().with_hold_until_stopped(true));
    let clock = Arc::new(TestClock::new(90));
    let service = Arc::new(
        env.create_service(provider.clone(), clock)
            .with_power_guard_tuning(Duration::from_millis(600), Duration::from_secs(30)),
    );

    // 启动前 listening == false
    let init_status = service.get_power_guard_status().unwrap();
    assert!(!init_status.listening);
    assert_eq!(init_status.suspend_events_handled, 0);
    assert!(init_status.last_emergency_flush_at.is_none());

    // 启动真实 Win32 隐藏顶层 WS_POPUP 广播监听窗口线程
    let guard =
        PowerGuard::start(Arc::clone(&service)).expect("启动 Win32 PowerGuard 窗口线程应成功");
    let hwnd = HWND(guard.hwnd_raw() as *mut c_void);
    assert!(!hwnd.0.is_null());

    // 确认窗口为隐藏无可见样式（不打扰用户桌面）且状态已切为 listening = true
    let visible = unsafe { IsWindowVisible(hwnd) };
    assert!(!visible.as_bool(), "电源广播窗口必须保持完全隐藏");
    assert!(service.get_power_guard_status().unwrap().listening);

    // 启动活跃沙盒游戏会话
    let profile = env.import_dummy_game(&service, "OCuLink DualGPU Game", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let signal_path = vault.flush_signal_path(&profile.game_id).unwrap();
    let ack_path = vault.flush_ack_path(&profile.game_id).unwrap();
    let spec_path = vault.launch_spec_path(&profile.game_id).unwrap();

    let session_info = service.launch_game(&profile.game_id, None).unwrap();
    assert!(!signal_path.exists());
    assert!(
        spec_path.is_file(),
        "只读 launch_spec.json 必须位于 Specs 目录"
    );
    let current_spec: LaunchSpec =
        serde_json::from_str(&fs::read_to_string(&spec_path).unwrap()).unwrap();

    // 信号路径被目录占用时，工作线程应报告运行期异常，继续监听下一次广播。
    fs::create_dir(&signal_path).unwrap();
    unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, WPARAM(0), LPARAM(0)) };
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let status = service.get_power_guard_status().unwrap();
        assert!(status.listening);
        if let Some(error) = status.last_error {
            assert!(
                error.contains("电源事件刷盘失败") && error.contains("普通文件"),
                "{error}"
            );
            break;
        }
        assert!(Instant::now() < deadline, "电源事件处理失败未上报");
        std::thread::sleep(Duration::from_millis(5));
    }
    fs::remove_dir(&signal_path).unwrap();

    // 1. 验证 WM_QUERYENDSESSION 在 WndProc 内非阻塞快速返回 TRUE(1)
    let t_qes = Instant::now();
    let r_query_end = unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, WPARAM(0), LPARAM(0)) };
    assert_eq!(r_query_end, LRESULT(1));
    assert!(
        t_qes.elapsed() < Duration::from_millis(250),
        "WM_QUERYENDSESSION 必须在 WndProc 内非阻塞立刻返回，实际耗时：{:?}",
        t_qes.elapsed()
    );

    // 等待后台工作线程写出 flush_now.signal，验证无重型 flush-now exec 调用且超前未确认时不误记时间戳
    let wait_sig_deadline = Instant::now() + Duration::from_secs(1);
    while !signal_path.is_file() && Instant::now() < wait_sig_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        signal_path.is_file(),
        "WM_QUERYENDSESSION 后台必须写出 flush_now.signal"
    );
    let qes_token = fs::read_to_string(&signal_path).unwrap().trim().to_string();
    assert!(!qes_token.is_empty());

    // 轻量刷盘的匹配回执也不能更新紧急刷盘时间戳。
    let ack = FlushAck {
        session_nonce: current_spec.session_nonce.clone(),
        token: qes_token,
        flushed_at: "2026-11-27T14:00:10.000Z".to_string(),
        registry_exported: true,
        synced_key_count: 2,
        source: Some("signal".to_string()),
        error: None,
    };
    fs::write(&ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();

    // 2. 向真实隐藏窗口发送 WM_POWERBROADCAST (PBT_APMSUSPEND = 0x0004)，验证 WndProc 非阻塞快速返回
    let t_susp = Instant::now();
    let lres_suspend: LRESULT = unsafe {
        SendMessageW(
            hwnd,
            WM_POWERBROADCAST,
            WPARAM(PBT_APMSUSPEND_CODE),
            LPARAM(0),
        )
    };
    assert_eq!(
        lres_suspend,
        LRESULT(1),
        "wndproc 必须返回 TRUE(1) 绝不阻挠系统进入睡眠"
    );
    assert!(
        t_susp.elapsed() < Duration::from_millis(250),
        "PBT_APMSUSPEND 必须在 WndProc 内非阻塞快速返回，实际耗时：{:?}",
        t_susp.elapsed()
    );

    // 等待后台写出新 token 信号，并在短宽限后验证兜底 exec(--phase flush-now --token <token>) 被触发（模拟主代理未及时响应）
    let expected_prefix = format!("{SANDBOX_GUEST_AGENT_EXE} --phase flush-now --token ");
    let wait_fallback_deadline = Instant::now() + Duration::from_secs(2);
    while !provider.exec_records().iter().any(|(sb_id, run_as, cmd)| {
        sb_id == &session_info.sandbox_id
            && *run_as == SandboxRunAs::ExistingLogin
            && cmd.starts_with(&expected_prefix)
    }) && Instant::now() < wait_fallback_deadline
    {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        signal_path.is_file(),
        "PBT_APMSUSPEND 必须优先写入 flush_now.signal"
    );
    let signal_token = std::fs::read_to_string(&signal_path)
        .expect("读取 PBT_APMSUSPEND 写出的 flush_now.signal 应成功")
        .trim()
        .to_string();
    assert!(
        !signal_token.is_empty(),
        "PBT_APMSUSPEND 写出的 flush_now.signal 令牌不能为空"
    );
    let expected_cmd = format!("{expected_prefix}{signal_token}");
    let exec_records = provider.exec_records();
    assert!(
        exec_records.iter().any(|(sb_id, run_as, cmd)| {
            sb_id == &session_info.sandbox_id
                && *run_as == SandboxRunAs::ExistingLogin
                && cmd == &expected_cmd
        }),
        "主代理宽限未确认时应兜底派生 `{expected_cmd}`，实际记录：{exec_records:?}"
    );
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_none()
    );

    // 3. 取消关机直接返回 0，活跃会话仍可正常运行。
    let r_query_suspend = unsafe {
        SendMessageW(
            hwnd,
            WM_POWERBROADCAST,
            WPARAM(PBT_APMQUERYSUSPEND_CODE),
            LPARAM(0),
        )
    };
    let r_power_change = unsafe {
        SendMessageW(
            hwnd,
            WM_POWERBROADCAST,
            WPARAM(PBT_APMPOWERSTATUSCHANGE_CODE),
            LPARAM(0),
        )
    };
    let r_end_cancelled = unsafe { SendMessageW(hwnd, WM_ENDSESSION, WPARAM(0), LPARAM(0)) };

    assert_eq!(r_query_suspend, LRESULT(1));
    assert_eq!(r_power_change, LRESULT(1));
    assert_eq!(r_end_cancelled, LRESULT(0));
    assert!(service.get_active_session().unwrap().is_some());
    assert_eq!(provider.list().unwrap(), [session_info.sandbox_id]);

    // 4. 确认关机应等完整刷盘宽限及会话落库，再从 WndProc 返回。
    let mut window_result = usize::MAX;
    let started = Instant::now();
    let delivered = unsafe {
        SendMessageTimeoutW(
            hwnd,
            WM_ENDSESSION,
            WPARAM(1),
            LPARAM(0),
            SMTO_BLOCK,
            5000,
            Some(&mut window_result),
        )
    };
    assert_ne!(delivered, LRESULT(0));
    assert_eq!(window_result, 0);
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert!(service.wait_for_session_idle(Duration::ZERO));
    assert!(service.get_active_session().unwrap().is_none());
    let sessions = VaultDb::open(vault.db_path())
        .unwrap()
        .list_play_sessions(&profile.game_id)
        .unwrap();
    assert_eq!(sessions[0].exit_status, "stoppedByUser");
    assert!(sessions[0].ended_at.is_some());
    assert!(
        service
            .launch_game(&profile.game_id, None)
            .unwrap_err()
            .contains("正在退出")
    );

    // 优雅停止守护线程（立即中断任何未结束等待窗）并回收会话
    guard.stop();
    assert!(!guard.is_listening());
    assert!(!service.get_power_guard_status().unwrap().listening);
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .suspend_events_handled
            >= 2,
        "电源守护事件计数应已正常累加"
    );
}

#[test]
#[allow(unsafe_code)]
fn t09_power_suspend_when_idle_increments_counter_without_exec_calls() {
    let env = SentinelTestEnv::new("power-idle");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(10));
    let service = Arc::new(env.create_service(provider.clone(), clock));

    let guard = PowerGuard::start(Arc::clone(&service)).unwrap();
    let hwnd = HWND(guard.hwnd_raw() as *mut c_void);

    // 当前无活跃沙盒会话，触发 PBT_APMSUSPEND
    let ret = unsafe {
        SendMessageW(
            hwnd,
            WM_POWERBROADCAST,
            WPARAM(PBT_APMSUSPEND_CODE),
            LPARAM(0),
        )
    };
    assert_eq!(ret, LRESULT(1));

    let deadline = Instant::now() + Duration::from_secs(1);
    while service
        .get_power_guard_status()
        .unwrap()
        .suspend_events_handled
        < 1
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }

    let st = service.get_power_guard_status().unwrap();
    assert_eq!(st.suspend_events_handled, 1);
    assert!(st.listening && st.last_error.is_none());
    assert!(
        st.last_emergency_flush_at.is_none(),
        "空闲态收到休眠事件不应写入紧急刷盘时间戳"
    );
    assert!(provider.exec_records().is_empty());

    guard.stop();
}

#[test]
fn t10_dto_camel_case_json_contracts_strictly_match_frontend_schema() {
    let env = SentinelTestEnv::new("dto-json");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(5));
    let service = env.create_service(provider, clock);
    let profile = env.import_dummy_game(&service, "DTO Schema Game", SandboxPolicy::default());
    let snap = service
        .create_manual_snapshot(&profile.game_id, Some("契约校验".to_string()))
        .unwrap();

    let shred_dto = ShredResult {
        game_id: profile.game_id.clone(),
        shredded_files: vec!["Documents/bad.exe".to_string()],
        resolved_alert_count: 1,
        updated_profile: profile.clone(),
    };
    let shred_val = serde_json::to_value(&shred_dto).unwrap();
    assert_eq!(shred_val["gameId"], profile.game_id);
    assert_eq!(shred_val["shreddedFiles"][0], "Documents/bad.exe");
    assert_eq!(shred_val["resolvedAlertCount"], 1);
    assert!(shred_val.get("updatedProfile").is_some());

    let rb_dto = AlertRollbackResult {
        game_id: profile.game_id.clone(),
        restored_snapshot: snap.clone(),
        resolved_alert_count: 2,
        updated_profile: profile,
    };
    let rb_val = serde_json::to_value(&rb_dto).unwrap();
    assert_eq!(rb_val["restoredSnapshot"]["snapshotId"], snap.snapshot_id);
    assert_eq!(rb_val["resolvedAlertCount"], 2);
    assert!(rb_val.get("updatedProfile").is_some());

    let pg_dto = PowerGuardStatus {
        listening: true,
        last_error: None,
        suspend_events_handled: 3,
        last_emergency_flush_at: Some("2026-11-27T15:00:00.000Z".to_string()),
        last_complete_flush_at: None,
    };
    let pg_val = serde_json::to_value(&pg_dto).unwrap();
    assert_eq!(pg_val["listening"], true);
    assert_eq!(pg_val["suspendEventsHandled"], 3);
    assert_eq!(pg_val["lastEmergencyFlushAt"], "2026-11-27T15:00:00.000Z");
    assert!(pg_val.get("lastCompleteFlushAt").is_none());
    assert!(pg_val.get("lastError").is_none());
    let mut decoded: PowerGuardStatus = serde_json::from_value(pg_val).unwrap();
    assert_eq!(decoded, pg_dto);
    decoded.last_complete_flush_at = decoded.last_emergency_flush_at.clone();
    assert_eq!(
        serde_json::to_value(decoded).unwrap()["lastCompleteFlushAt"],
        "2026-11-27T15:00:00.000Z"
    );
}

#[test]
fn t11_power_status_change_ac_to_battery_cooldown_and_no_wsb_exec() {
    let env = SentinelTestEnv::new("power-debounce");
    let provider = Arc::new(SentinelMockProvider::new().with_hold_until_stopped(true));
    let clock = Arc::new(TestClock::new(20));
    let service = env
        .create_service(provider.clone(), clock)
        .with_power_guard_tuning(Duration::from_millis(80), Duration::from_millis(180));

    let profile =
        env.import_dummy_game(&service, "Battery Debounce Game", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let signal_path = vault.flush_signal_path(&profile.game_id).unwrap();

    service.launch_game(&profile.game_id, None).unwrap();
    service.seed_power_ac_line_status(Some(AC_LINE_STATUS_AC));

    // 1. AC -> AC（无状态切换）不触发信号
    assert!(
        !service
            .handle_power_status_change(Some(AC_LINE_STATUS_AC))
            .unwrap()
    );
    assert!(!signal_path.exists());
    assert_eq!(
        service
            .get_power_guard_status()
            .unwrap()
            .suspend_events_handled,
        0
    );

    // 2. AC -> Battery（真实拔电切换）写入唯一 token 信号，且严禁派生任何 --phase flush-now exec
    assert!(
        service
            .handle_power_status_change(Some(AC_LINE_STATUS_BATTERY))
            .unwrap()
    );
    assert!(signal_path.is_file(), "AC 切电池必须写入 flush_now.signal");
    let first_token = fs::read_to_string(&signal_path).unwrap().trim().to_string();
    assert!(!first_token.is_empty());
    assert_eq!(
        service
            .get_power_guard_status()
            .unwrap()
            .suspend_events_handled,
        1
    );
    assert!(
        !provider
            .exec_records()
            .iter()
            .any(|(_, _, cmd)| cmd.contains("flush-now")),
        "PBT_APMPOWERSTATUSCHANGE 严禁派生重型 wsb exec"
    );

    // 3. Battery -> Battery（电量每降 1% 的重复广播）必须被忽略
    assert!(
        !service
            .handle_power_status_change(Some(AC_LINE_STATUS_BATTERY))
            .unwrap()
    );
    assert_eq!(
        fs::read_to_string(&signal_path).unwrap().trim(),
        first_token
    );
    assert_eq!(
        service
            .get_power_guard_status()
            .unwrap()
            .suspend_events_handled,
        1
    );

    // 4. 冷却期内快速插拔（Battery -> AC -> Battery）必须被冷却去抖拦截
    assert!(
        !service
            .handle_power_status_change(Some(AC_LINE_STATUS_AC))
            .unwrap()
    );
    assert!(
        !service
            .handle_power_status_change(Some(AC_LINE_STATUS_BATTERY))
            .unwrap()
    );
    assert_eq!(
        fs::read_to_string(&signal_path).unwrap().trim(),
        first_token,
        "冷却窗口内严禁重复写刷盘信号"
    );
    assert_eq!(
        service
            .get_power_guard_status()
            .unwrap()
            .suspend_events_handled,
        1
    );

    // 5. 等待超过冷却去抖窗口后再次 AC -> Battery，应写入全新唯一 token 且仍无 flush-now exec
    std::thread::sleep(Duration::from_millis(210));
    assert!(
        !service
            .handle_power_status_change(Some(AC_LINE_STATUS_AC))
            .unwrap()
    );
    let _ = service
        .handle_power_status_change(Some(AC_LINE_STATUS_BATTERY))
        .unwrap();
    let second_token = fs::read_to_string(&signal_path).unwrap().trim().to_string();
    assert_ne!(
        second_token, first_token,
        "冷却结束后应生成新的唯一刷盘令牌"
    );
    assert_eq!(
        service
            .get_power_guard_status()
            .unwrap()
            .suspend_events_handled,
        2
    );
    assert!(
        !provider
            .exec_records()
            .iter()
            .any(|(_, _, cmd)| cmd.contains("flush-now")),
        "PBT_APMPOWERSTATUSCHANGE 任何情况下都严禁派生 wsb exec"
    );

    service.stop_active_game().unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
}

#[test]
#[allow(unsafe_code)]
fn t14_query_end_session_without_ack_does_not_delay_suspend() {
    let env = SentinelTestEnv::new("light-flush-before-suspend");
    let provider = Arc::new(SentinelMockProvider::new().with_hold_until_stopped(true));
    let clock = Arc::new(TestClock::new(15));
    let service = Arc::new(
        env.create_service(provider, clock)
            .with_power_guard_tuning(Duration::from_millis(1500), Duration::from_secs(30)),
    );
    let guard = PowerGuard::start(Arc::clone(&service)).unwrap();
    let hwnd = HWND(guard.hwnd_raw() as *mut c_void);
    let game = env.import_dummy_game(&service, "Light Flush Game", SandboxPolicy::default());
    service.launch_game(&game.game_id, None).unwrap();
    let vault = service.current_vault_layout().unwrap();
    let signal = vault.flush_signal_path(&game.game_id).unwrap();
    let ack_path = vault.flush_ack_path(&game.game_id).unwrap();
    let spec: LaunchSpec =
        serde_json::from_slice(&fs::read(vault.launch_spec_path(&game.game_id).unwrap()).unwrap())
            .unwrap();

    let wait_for_token = |previous: &str, deadline: Instant| {
        loop {
            if let Ok(text) = fs::read_to_string(&signal) {
                let token = text.trim();
                if !token.is_empty() && token != previous {
                    break token.to_string();
                }
            }
            assert!(Instant::now() < deadline, "未及时收到新的刷盘信号");
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert_eq!(
        unsafe { SendMessageW(hwnd, WM_QUERYENDSESSION, WPARAM(0), LPARAM(0)) },
        LRESULT(1)
    );
    let query_token = wait_for_token("", Instant::now() + Duration::from_secs(1));
    assert!(!ack_path.exists());
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_none()
    );

    let deadline = Instant::now() + Duration::from_millis(900);
    assert_eq!(
        unsafe {
            SendMessageW(
                hwnd,
                WM_POWERBROADCAST,
                WPARAM(PBT_APMSUSPEND_CODE),
                LPARAM(0),
            )
        },
        LRESULT(1)
    );
    let suspend_token = wait_for_token(&query_token, deadline);
    let ack = FlushAck {
        session_nonce: spec.session_nonce,
        token: suspend_token,
        flushed_at: "2026-11-27T14:00:10.000Z".to_string(),
        registry_exported: true,
        synced_key_count: 1,
        source: Some("signal".to_string()),
        error: None,
    };
    fs::write(ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();
    while service
        .get_power_guard_status()
        .unwrap()
        .last_emergency_flush_at
        .is_none()
    {
        assert!(Instant::now() < deadline, "休眠事件未及时确认刷盘");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(Instant::now() < deadline);

    guard.stop();
    service.stop_active_game().unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
}

#[test]
fn t15_running_game_blocks_manual_rtp_zip_import() {
    let env = SentinelTestEnv::new("active-rtp-zip");
    let provider = Arc::new(SentinelMockProvider::new().with_hold_until_stopped(true));
    let service = env.create_service(provider.clone(), Arc::new(TestClock::new(15)));
    let game = env.import_dummy_game(&service, "Running RTP Game", SandboxPolicy::default());
    service.launch_game(&game.game_id, None).unwrap();
    let source = env.staging_dir.join("RTP Setup.ZIP");
    let mut zip = ZipWriter::new(File::create(&source).unwrap());
    zip.start_file("RTP Setup.msi", SimpleFileOptions::default())
        .unwrap();
    zip.write_all(b"MOCK").unwrap();
    zip.finish().unwrap();
    let starts = provider.seq.load(Ordering::SeqCst);
    let error = service
        .import_local_runtime_package(RuntimeModuleId::RpgMakerVxAceRtp, source.to_str().unwrap())
        .unwrap_err();
    assert!(error.contains("沙盒独占槽已被游戏会话占用"), "{error}");
    assert_eq!(provider.seq.load(Ordering::SeqCst), starts);

    service.stop_active_game().unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
}

#[test]
fn t12_power_suspend_timeout_and_invalid_flush_ack_never_fabricates_timestamp() {
    let env = SentinelTestEnv::new("power-ack-verify");
    let provider = Arc::new(SentinelMockProvider::new().with_hold_until_stopped(true));
    let clock = Arc::new(TestClock::new(20));
    let service = Arc::new(
        env.create_service(provider, clock)
            .with_power_guard_tuning(Duration::from_millis(120), Duration::from_secs(30)),
    );

    let profile = env.import_dummy_game(&service, "Ack Verify Game", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let signal_path = vault.flush_signal_path(&profile.game_id).unwrap();
    let ack_path = vault.flush_ack_path(&profile.game_id).unwrap();
    let spec_path = vault.launch_spec_path(&profile.game_id).unwrap();

    service.launch_game(&profile.game_id, None).unwrap();
    let current_spec: LaunchSpec =
        serde_json::from_str(&fs::read_to_string(&spec_path).unwrap()).unwrap();

    // 1. 超时完全无 flush_ack.json：返回 Ok(false)，且绝不误记 last_emergency_flush_at
    let confirmed_none = service.handle_system_power_suspend().unwrap();
    assert!(!confirmed_none);
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_none(),
        "未收到 flush_ack.json 超时绝不能误记 last_emergency_flush_at"
    );

    // 2. 写入 session_nonce 不匹配的伪造 flush_ack.json：拒绝确认
    let _ = fs::remove_file(&signal_path);
    let sig_for_bad = signal_path.clone();
    let ack_for_bad = ack_path.clone();
    let bad_writer = std::thread::spawn(move || {
        for _ in 0..40 {
            if let Ok(tok) = fs::read_to_string(&sig_for_bad) {
                let tok = tok.trim().to_string();
                if !tok.is_empty() {
                    let wrong_nonce = FlushAck {
                        session_nonce: "stale-session-nonce".to_string(),
                        token: tok,
                        flushed_at: "2026-11-27T14:00:00.000Z".to_string(),
                        registry_exported: true,
                        synced_key_count: 1,
                        source: Some("signal".to_string()),
                        error: None,
                    };
                    let _ = fs::write(&ack_for_bad, serde_json::to_vec(&wrong_nonce).unwrap());
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(!service.handle_system_power_suspend().unwrap());
    bad_writer.join().unwrap();
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_none()
    );

    // 3. 写入 registry_exported == false（如历史未导入拒绝覆盖）的 flush_ack.json：拒绝确认
    let _ = fs::remove_file(&signal_path);
    let _ = fs::remove_file(&ack_path);
    let sig_for_unexported = signal_path.clone();
    let ack_for_unexported = ack_path.clone();
    let nonce_for_unexported = current_spec.session_nonce.clone();
    let unexp_writer = std::thread::spawn(move || {
        for _ in 0..40 {
            if let Ok(tok) = fs::read_to_string(&sig_for_unexported) {
                let tok = tok.trim().to_string();
                if !tok.is_empty() {
                    let denied = FlushAck {
                        session_nonce: nonce_for_unexported,
                        token: tok,
                        flushed_at: "2026-11-27T14:00:01.000Z".to_string(),
                        registry_exported: false,
                        synced_key_count: 0,
                        source: Some("flush-now".to_string()),
                        error: Some("history not imported".to_string()),
                    };
                    let _ = fs::write(&ack_for_unexported, serde_json::to_vec(&denied).unwrap());
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(!service.handle_system_power_suspend().unwrap());
    unexp_writer.join().unwrap();
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_none()
    );

    // 4. 写入超过 256 KiB 的畸形 flush_ack.json：限量读拦截，拒绝确认
    let _ = fs::remove_file(&signal_path);
    let _ = fs::remove_file(&ack_path);
    let sig_for_big = signal_path.clone();
    let ack_for_big = ack_path.clone();
    let nonce_for_big = current_spec.session_nonce.clone();
    let big_writer = std::thread::spawn(move || {
        for _ in 0..40 {
            if let Ok(tok) = fs::read_to_string(&sig_for_big) {
                let tok = tok.trim().to_string();
                if !tok.is_empty() {
                    let bloated = FlushAck {
                        session_nonce: nonce_for_big,
                        token: tok,
                        flushed_at: "2026-11-27T14:00:02.000Z".to_string(),
                        registry_exported: true,
                        synced_key_count: 1,
                        source: Some("X".repeat((MAX_AGENT_STATUS_BYTES as usize) + 512)),
                        error: None,
                    };
                    let _ = fs::write(&ack_for_big, serde_json::to_vec(&bloated).unwrap());
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(!service.handle_system_power_suspend().unwrap());
    big_writer.join().unwrap();
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_none()
    );

    // 5. 写入合法匹配 session_nonce + token 且 registry_exported == true 的 flush_ack.json：准确确认并更新时间戳
    // 先清理上轮令牌，再启动写回执线程，避免它误读到上一轮信号。
    let _ = fs::remove_file(&signal_path);
    let _ = fs::remove_file(&ack_path);
    let sig_for_ok = signal_path.clone();
    let ack_for_ok = ack_path.clone();
    let nonce_for_ok = current_spec.session_nonce.clone();
    let ok_writer = std::thread::spawn(move || {
        for _ in 0..40 {
            if let Ok(tok) = fs::read_to_string(&sig_for_ok) {
                let tok = tok.trim().to_string();
                if !tok.is_empty() {
                    let valid = FlushAck {
                        session_nonce: nonce_for_ok,
                        token: tok,
                        flushed_at: "2026-11-27T14:00:03.000Z".to_string(),
                        registry_exported: true,
                        synced_key_count: 3,
                        source: Some("signal".to_string()),
                        error: None,
                    };
                    let _ = fs::write(&ack_for_ok, serde_json::to_vec(&valid).unwrap());
                    return;
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    assert!(service.handle_system_power_suspend().unwrap());
    ok_writer.join().unwrap();
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_emergency_flush_at
            .is_some()
    );

    service.stop_active_game().unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
}

#[test]
fn t13_sentinel_new_dangerous_extensions_and_exact_registry_allowlist() {
    let env = SentinelTestEnv::new("new-exts-reg");
    let provider = Arc::new(SentinelMockProvider::new());
    let clock = Arc::new(TestClock::new(15));
    let service = env.create_service(provider, clock);

    let profile = env.import_dummy_game(&service, "Ext Coverage Game", SandboxPolicy::default());
    let vault = service.current_vault_layout().unwrap();
    let saves_dir = vault.saves_dir(&profile.game_id).unwrap();
    let registry_dir = vault.registry_dir(&profile.game_id).unwrap();
    let legal_reg = vault.registry_file_path(&profile.game_id).unwrap();

    // 1. 合法注册表存档 Registry/game_hkcu.reg 必须 0 告警放行
    let reg_content =
        b"Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\SafeGame]\r\n";
    fs::write(&legal_reg, reg_content).unwrap();
    assert!(
        service
            .scan_game_sentinel(&profile.game_id)
            .unwrap()
            .is_none(),
        "合法 Registry/game_hkcu.reg 绝不能触发误报"
    );

    // 2. 在 Saves/ 投放补齐的 8 类新扩展名 + 伪装路径 Saves/Registry/game_hkcu.reg，
    //    在 Registry/ 投放非白名单 other.reg 与嵌套 sub/game_hkcu.reg
    let expected_bad_saves = [
        ("Documents/payload.js", "js"),
        ("Documents/encoded.jse", "jse"),
        ("Documents/runner.wsh", "wsh"),
        ("AppData_Local/patch.msp", "msp"),
        ("AppData_Roaming/legacy.pif", "pif"),
        ("SavedGames/evil.reg", "reg"),
        ("SavedGames/panel.cpl", "cpl"),
        ("SavedGames/console.msc", "msc"),
        ("Registry/game_hkcu.reg", "reg"), // 位于 Saves/ 下的同名文件绝不能误放行
    ];
    for (rel, _) in expected_bad_saves {
        let p = saves_dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b"HARMLESS_TEST_MARKER").unwrap();
    }

    let other_reg = registry_dir.join("other.reg");
    let nested_reg = registry_dir.join("sub").join("game_hkcu.reg");
    fs::create_dir_all(nested_reg.parent().unwrap()).unwrap();
    fs::write(&other_reg, b"EVIL_REG").unwrap();
    fs::write(&nested_reg, b"NESTED_EVIL_REG").unwrap();

    let alert = service
        .scan_game_sentinel(&profile.game_id)
        .unwrap()
        .expect("新增高危扩展名与非法 .reg 必须全部触发哨兵告警");
    assert_eq!(alert.entries.len(), 11);
    assert!(
        alert
            .entries
            .iter()
            .any(|e| e.relative_path == "Registry/other.reg"),
        "Registry/other.reg 必须被检出"
    );
    assert!(
        alert
            .entries
            .iter()
            .any(|e| e.relative_path == "Registry/sub/game_hkcu.reg"),
        "Registry/sub/game_hkcu.reg 必须被检出"
    );
    // 命中的 "Registry/game_hkcu.reg" 必须是 Saves/Registry/game_hkcu.reg（20 字节），绝非合法注册表存档（reg_content）
    let fake_save_reg_entries: Vec<_> = alert
        .entries
        .iter()
        .filter(|e| e.relative_path == "Registry/game_hkcu.reg")
        .collect();
    assert_eq!(fake_save_reg_entries.len(), 1);
    assert_eq!(
        fake_save_reg_entries[0].size_bytes,
        b"HARMLESS_TEST_MARKER".len() as u64,
        "合法 Registry/game_hkcu.reg 绝不能被误报，仅允许检出 Saves/Registry/game_hkcu.reg 伪装文件"
    );

    // 3. 一键粉碎后：全部 11 个异常文件消失，合法 Registry/game_hkcu.reg 完整保留！
    let shred = service
        .quarantine_shred_suspicious_files(&profile.game_id)
        .unwrap();
    assert_eq!(shred.shredded_files.len(), 11);
    assert_eq!(shred.updated_profile.security_status, SecurityStatus::Clean);
    assert_eq!(
        fs::read(&legal_reg).unwrap(),
        reg_content,
        "一键粉碎绝不能误删合法注册表存档 Registry/game_hkcu.reg"
    );
    assert!(!saves_dir.join("Registry/game_hkcu.reg").exists());
    assert!(!other_reg.exists());
    assert!(!nested_reg.exists());

    // 4. 验证快照 ZIP 扫描（inspect_snapshot_zip_is_clean）：精确放行 Registry/game_hkcu.reg，拦截所有新扩展名与其他 .reg
    let make_zip = |name: &str, entries: &[&str]| -> PathBuf {
        let path = env.staging_dir.join(name);
        let f = File::create(&path).unwrap();
        let mut zip = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &entry in entries {
            zip.start_file(entry, opts).unwrap();
            zip.write_all(b"DATA").unwrap();
        }
        zip.finish().unwrap();
        path
    };

    let clean_zip = make_zip(
        "clean_with_hkcu.zip",
        &["Saves/SavedGames/slot01.sav", "Registry/game_hkcu.reg"],
    );
    assert!(
        inspect_snapshot_zip_is_clean(&clean_zip).unwrap(),
        "包含合法 Registry/game_hkcu.reg 的快照必须判定为干净"
    );

    for (idx, bad_entry) in [
        "Saves/Documents/a.js",
        "Saves/Documents/a.jse",
        "Saves/Documents/a.wsh",
        "Saves/Documents/a.msp",
        "Saves/Documents/a.pif",
        "Saves/Documents/a.cpl",
        "Saves/Documents/a.msc",
        "Saves/Documents/evil.reg",
        "Saves/Registry/game_hkcu.reg",
        "Registry/other.reg",
        "Registry/sub/game_hkcu.reg",
        "evil.reg",
    ]
    .iter()
    .enumerate()
    {
        let tainted_zip = make_zip(
            &format!("tainted_ext_{idx}.zip"),
            &[
                "Saves/SavedGames/slot01.sav",
                "Registry/game_hkcu.reg",
                bad_entry,
            ],
        );
        assert!(
            !inspect_snapshot_zip_is_clean(&tainted_zip).unwrap(),
            "快照包含恶意条目 {bad_entry:?} 时必须被拦截判定为不干净"
        );
    }
}
