//! `galvault-host` 宿主机后端 MVP 完备单元与集成编排测试。
//!
//! 测试红线遵守声明：
//! - 全程注入 `MockSandboxProvider`，**严禁调用真实 `wsb.exe` 拉起沙盒**；
//! - 所有测试数据严格限制在工作区 `target/test-vault-backend-*` 隔离目录并在测试结束清理，**严禁触碰 `D:\GalVaultData`**。

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use galvault_core::{
    AgentLifecycleState, AgentPhase, AgentStatusReceipt, CoreError, CoreResult, GameStorageMode,
    GpuMode, LaunchSpec, MAX_AGENT_STATUS_BYTES, MappedFolderSpec, NetworkMode, RtpKind,
    SANDBOX_GAME_DIR, SANDBOX_GUEST_AGENT_EXE, SANDBOX_LAUNCH_SPEC_PATH, SANDBOX_RUNTIME_DIR,
    SandboxExecRequest, SandboxPolicy, SandboxProvider, SandboxRunAs, SandboxStartConfig,
    SecurityAlert, SecurityStatus, SnapshotKind, SnapshotMeta, SuspiciousFileEntry, VaultLayout,
    WSB_ERR_NO_SUCH_LOGON_SESSION, build_wsb_inline_xml, validate_mapped_folder,
};
use galvault_host::gpu::summarize_gpu_status;
use galvault_host::icon_gen::{REQUIRED_ICON_FILES, ensure_app_icons, generate_all_icons};
use galvault_host::wsb_provider::{
    build_wsb_exec_args, build_wsb_share_args, parse_wsb_exec_output, parse_wsb_list_output,
    parse_wsb_start_output,
};
use galvault_host::{
    ActiveSessionInfo, AppSettings, ENV_CONFIG_DIR, ENV_VAULT_PATH, GalVaultService,
    GpuAdapterInfo, ImportGameFolderRequest, NoopSessionEventSink, SessionEventSink,
    SessionOrchestratorTuning, SettingsStore, TimeSource, UpdateGameProfileRequest, VaultDb,
    classify_adapter_is_discrete, detect_host_gpu_status,
};
use uuid::Uuid;

/// 自动清理的工作区隔离测试沙箱目录（位于 `target/test-vault-<name>-<uuid>`，满足挂载安全白名单且绝不触碰 D 盘）。
struct TestWorkspaceSandbox {
    base_dir: PathBuf,
    config_dir: PathBuf,
    vault_dir: PathBuf,
    staging_dir: PathBuf,
    fake_agent_bin: PathBuf,
}

impl TestWorkspaceSandbox {
    fn new(case_name: &str) -> Self {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("定位工作区根目录");

        let unique = format!(
            "test-vault-{}-{}",
            case_name,
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let base_dir = workspace_root.join("target").join(unique);
        let config_dir = base_dir.join("app-config");
        let vault_dir = base_dir.join("vault");
        let staging_dir = base_dir.join("staging");
        fs::create_dir_all(&staging_dir).expect("创建 staging 临时目录");

        let fake_agent_bin = staging_dir.join("galvault-guest-agent.exe");
        fs::write(&fake_agent_bin, common::guest_agent_pe_fixture(b"backend"))
            .expect("写入模拟守护程序字节");

        Self {
            base_dir,
            config_dir,
            vault_dir,
            staging_dir,
            fake_agent_bin,
        }
    }

    /// 创建一套未落盘初始化的服务（`vault_dir` 此时尚不存在，仅将 `vaultPath` 写入 `settings.json` 以便与默认 `D:\GalVaultData` 隔离）。
    fn create_configured_service(
        &self,
        provider: Arc<dyn SandboxProvider>,
        sink: Arc<dyn SessionEventSink>,
        time_source: Arc<dyn TimeSource>,
    ) -> GalVaultService {
        fs::create_dir_all(&self.config_dir).expect("创建隔离配置目录");
        let settings_json = serde_json::to_string_pretty(&AppSettings {
            vault_path: self.vault_dir.to_string_lossy().into_owned(),
            theme_mode: "dark".to_string(),
            shelf_view_mode: "shelf3d".to_string(),
            default_gpu_mode: GpuMode::AutoVgpu,
            auto_hide_sandbox_taskbar: true,
        })
        .unwrap();
        fs::write(self.config_dir.join("settings.json"), settings_json).unwrap();

        let tuning = SessionOrchestratorTuning {
            existing_login_poll_interval: Duration::from_millis(15),
            existing_login_timeout: Duration::from_secs(2),
            running_confirm_threshold: Duration::from_millis(25),
            list_monitor_interval: Duration::from_millis(20),
        };

        let settings_store = SettingsStore::new(&self.config_dir);
        assert_eq!(
            settings_store.effective_config_dir(),
            self.config_dir,
            "{ENV_CONFIG_DIR} 不得覆盖测试临时配置目录，以免触碰外部配置"
        );
        assert!(
            std::env::var(ENV_VAULT_PATH)
                .ok()
                .is_none_or(|v| v.trim().is_empty()),
            "测试运行期间请勿设置 {ENV_VAULT_PATH} 环境变量"
        );

        GalVaultService::new(settings_store, provider, sink)
            .unwrap()
            .with_test_options(tuning, time_source, Some(self.fake_agent_bin.clone()))
    }
}

impl Drop for TestWorkspaceSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base_dir);
    }
}

/// 受控虚拟时钟源（精确验证游玩时长累加与最近游玩时间排序）。
struct FakeTimeSource {
    tick_counter: AtomicU64,
    next_elapsed_secs: AtomicU64,
}

impl FakeTimeSource {
    fn new(initial_elapsed_secs: u64) -> Self {
        Self {
            tick_counter: AtomicU64::new(1),
            next_elapsed_secs: AtomicU64::new(initial_elapsed_secs),
        }
    }

    fn set_next_elapsed(&self, secs: u64) {
        self.next_elapsed_secs.store(secs, Ordering::SeqCst);
    }
}

impl TimeSource for FakeTimeSource {
    fn now_utc_rfc3339(&self) -> String {
        let seq = self.tick_counter.fetch_add(1, Ordering::SeqCst);
        let mins = seq / 60;
        let secs = seq % 60;
        format!("2026-11-27T10:{mins:02}:{secs:02}.000Z")
    }

    fn elapsed_seconds(&self, _started_instant: Instant) -> u64 {
        self.next_elapsed_secs.load(Ordering::SeqCst)
    }
}

/// 收集会话事件广播的测试接收器。
#[derive(Default)]
struct RecordingEventSink {
    events: Mutex<Vec<Option<ActiveSessionInfo>>>,
}

impl RecordingEventSink {
    fn snapshot_events(&self) -> Vec<Option<ActiveSessionInfo>> {
        self.events.lock().unwrap().clone()
    }
}

impl SessionEventSink for RecordingEventSink {
    fn on_session_updated(&self, session: Option<ActiveSessionInfo>) {
        self.events.lock().unwrap().push(session);
    }
}

/// 支持模拟 `ExistingLogin` 未就绪重试、阻塞时长及用户手动关窗的 `MockSandboxProvider`。
struct MockSandboxProvider {
    active_ids: Mutex<Vec<String>>,
    config: Mutex<Option<SandboxStartConfig>>,
    recorded_ops: Mutex<Vec<String>>,
    not_ready_failures_remaining: AtomicUsize,
    launch_game_sleep: Duration,
    hang_until_sandbox_removed: bool,
    sandbox_seq: AtomicUsize,
}

impl Default for MockSandboxProvider {
    fn default() -> Self {
        Self {
            active_ids: Mutex::new(Vec::new()),
            config: Mutex::new(None),
            recorded_ops: Mutex::new(Vec::new()),
            not_ready_failures_remaining: AtomicUsize::new(0),
            launch_game_sleep: Duration::from_millis(40),
            hang_until_sandbox_removed: false,
            sandbox_seq: AtomicUsize::new(1),
        }
    }
}

impl MockSandboxProvider {
    fn simulate_user_closed_window(&self, sandbox_id: &str) {
        self.active_ids
            .lock()
            .unwrap()
            .retain(|id| id != sandbox_id);
    }

    fn ops(&self) -> Vec<String> {
        self.recorded_ops.lock().unwrap().clone()
    }
}

impl SandboxProvider for MockSandboxProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        let xml = build_wsb_inline_xml(config)?;
        assert!(xml.contains("<Configuration>"));
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
        let n = self.sandbox_seq.fetch_add(1, Ordering::SeqCst);
        *self.config.lock().unwrap() = Some(config.clone());
        let id = format!("mock-sb-{n:03}");
        self.active_ids.lock().unwrap().push(id.clone());
        self.recorded_ops
            .lock()
            .unwrap()
            .push(format!("start:{id}"));
        Ok(id)
    }

    fn connect(&self, sandbox_id: &str) -> CoreResult<()> {
        self.recorded_ops
            .lock()
            .unwrap()
            .push(format!("connect:{sandbox_id}"));
        Ok(())
    }

    fn exec(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        match request.run_as {
            SandboxRunAs::System => {
                self.recorded_ops
                    .lock()
                    .unwrap()
                    .push(format!("exec:System:{sandbox_id}:{}", request.command));
                Ok(0)
            }
            SandboxRunAs::ExistingLogin => {
                let prev = self.not_ready_failures_remaining.load(Ordering::SeqCst);
                if prev > 0 {
                    self.not_ready_failures_remaining
                        .fetch_sub(1, Ordering::SeqCst);
                    self.recorded_ops
                        .lock()
                        .unwrap()
                        .push(format!("exec:ExistingLogin:NotReady:{sandbox_id}"));
                    return Err(CoreError::SandboxProvider {
                        operation: "exec",
                        exit_code: Some(WSB_ERR_NO_SUCH_LOGON_SESSION),
                        message: "0x80070520: 指定的登录会话不存在".to_string(),
                    });
                }

                self.recorded_ops
                    .lock()
                    .unwrap()
                    .push(format!("exec:ExistingLogin:Run:{sandbox_id}"));

                if self.hang_until_sandbox_removed {
                    let (path, receipt) =
                        common::mock_launch_receipt(self.config.lock().unwrap().as_ref().unwrap());
                    fs::write(path, serde_json::to_vec(&receipt).unwrap()).unwrap();
                    // 模拟某些异常下 wsb exec 等待直到沙盒实例被销毁
                    let wait_deadline = Instant::now() + Duration::from_secs(3);
                    while Instant::now() < wait_deadline {
                        if !self
                            .active_ids
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|id| id == sandbox_id)
                        {
                            return Err(CoreError::SandboxProvider {
                                operation: "exec",
                                exit_code: Some(1),
                                message: "沙盒实例已关闭".to_string(),
                            });
                        }
                        std::thread::sleep(Duration::from_millis(15));
                    }
                } else {
                    std::thread::sleep(self.launch_game_sleep);
                    common::write_mock_completed(self.config.lock().unwrap().as_ref().unwrap());
                }
                Ok(0)
            }
        }
    }

    fn share(&self, sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        validate_mapped_folder(folder)?;
        self.recorded_ops
            .lock()
            .unwrap()
            .push(format!("share:{sandbox_id}"));
        Ok(())
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        Ok(self.active_ids.lock().unwrap().clone())
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        self.active_ids
            .lock()
            .unwrap()
            .retain(|id| id != sandbox_id);
        self.recorded_ops
            .lock()
            .unwrap()
            .push(format!("stop:{sandbox_id}"));
        Ok(())
    }
}

fn create_dummy_game_dir(parent: &Path, dir_name: &str, exe_rel: &str) -> PathBuf {
    let root = parent.join(dir_name);
    let exe_full = root.join(exe_rel);
    if let Some(p) = exe_full.parent() {
        fs::create_dir_all(p).unwrap();
    }
    // 仅写入普通无害字节供文件存在性校验，宿主机全程零执行
    fs::write(&exe_full, b"DUMMY_PE_PLACEHOLDER").unwrap();
    fs::write(root.join("data.xp3"), b"GAME_ARCHIVE_DATA").unwrap();
    root
}

#[test]
fn t01_lazy_initialization_never_creates_vault_on_readonly_queries() {
    let env = TestWorkspaceSandbox::new("lazy");
    let provider = Arc::new(MockSandboxProvider::default());
    let sink = Arc::new(NoopSessionEventSink);
    let clock = Arc::new(FakeTimeSource::new(0));
    let service = env.create_configured_service(provider, sink, clock);

    // 确认初始状态下隔离 Vault 目录根本不存在
    assert!(!env.vault_dir.exists());

    // 连续触发全部只读查询命令
    let settings = service.get_app_settings().unwrap();
    assert_eq!(settings.theme_mode, "dark");
    assert_eq!(settings.shelf_view_mode, "shelf3d");
    assert!(service.list_games().unwrap().is_empty());
    assert!(service.list_snapshots("game_01").unwrap().is_empty());
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    assert!(service.get_active_session().unwrap().is_none());

    // 懒初始化验证：只读查询后磁盘上依然不创建 Vault 目录与数据库
    assert!(
        !env.vault_dir.exists(),
        "首次纯读取查询严禁在磁盘提前创建 Vault 目录"
    );

    // 拒绝将 Vault 指向违规系统目录
    let bad_res = service.update_app_settings(AppSettings {
        vault_path: r"C:\Windows\System32\EvilVault".to_string(),
        theme_mode: "dark".to_string(),
        shelf_view_mode: "grid".to_string(),
        default_gpu_mode: GpuMode::AutoVgpu,
        auto_hide_sandbox_taskbar: true,
    });
    assert!(bad_res.is_err());

    // 显式保存合法设置后，初始化目录与 WAL 模式 SQLite 数据库
    let updated = service
        .update_app_settings(AppSettings {
            vault_path: env.vault_dir.to_string_lossy().into_owned(),
            theme_mode: "light".to_string(),
            shelf_view_mode: "grid".to_string(),
            default_gpu_mode: GpuMode::SoftwareOnly,
            auto_hide_sandbox_taskbar: true,
        })
        .unwrap();
    assert_eq!(updated.theme_mode, "light");
    assert_eq!(updated.default_gpu_mode, GpuMode::SoftwareOnly);
    assert!(env.vault_dir.join("galvault.db").is_file());

    let db = VaultDb::open(env.vault_dir.join("galvault.db")).unwrap();
    assert_eq!(db.journal_mode().unwrap(), "wal");
}

#[test]
fn t02_folder_scanner_sorts_helpers_last_and_detects_rpg_maker_rtp() {
    let env = TestWorkspaceSandbox::new("scan");
    let provider = Arc::new(MockSandboxProvider::default());
    let service = env.create_configured_service(
        provider,
        Arc::new(NoopSessionEventSink),
        Arc::new(FakeTimeSource::new(0)),
    );

    let game_dir = env.staging_dir.join("SorcerySaga");
    fs::create_dir_all(game_dir.join(r"bin\sub\too_deep")).unwrap();

    // 投放常见噪音程序、设置程序、真正主程序与超过深度 3 的深层文件
    for rel in [
        "unins000.exe",
        "UnityCrashHandler64.exe",
        r"Engine\Redist\UEPrereqSetup_x64.exe",
        "Config.exe",
        "Game.exe",
        r"bin\Launcher.exe",
        r"bin\sub\too_deep\DeepHidden.exe", // 深度 4，应被忽略
    ] {
        let p = game_dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, b"NO_EXEC_PLACEHOLDER").unwrap();
    }
    fs::write(
        game_dir.join("Game.ini"),
        "[Game]\r\nLibrary=System\\RGSS301.dll\r\nTitle=Demo\r\nRTP=RPGVXAce\r\n",
    )
    .unwrap();

    let scan = service
        .scan_folder_candidates(&game_dir.to_string_lossy())
        .unwrap();
    assert_eq!(scan.detected_rtp, Some(RtpKind::RpgMakerVxAce));
    assert!(
        !scan
            .exe_candidates
            .iter()
            .any(|c| c.contains("DeepHidden.exe")),
        "深度超过 3 层的可执行文件不应被纳入扫描结果"
    );

    // Game.exe（根目录主程序）必须排第一，3 个卸载/崩溃/运行库安装器必须排在最后三位
    assert_eq!(scan.exe_candidates.first().unwrap(), "Game.exe");
    let len = scan.exe_candidates.len();
    let tail3 = &scan.exe_candidates[len - 3..];
    assert!(tail3.iter().any(|p| p.contains("unins000.exe")));
    assert!(tail3.iter().any(|p| p.contains("UnityCrashHandler64.exe")));
    assert!(tail3.iter().any(|p| p.contains("UEPrereqSetup_x64.exe")));

    // 验证 RPG Maker 2000 精简包识别与 FullPackageFlag=1 免 RTP 识别
    let rm2k_dir = create_dummy_game_dir(&env.staging_dir, "Rm2kDemo", "RPG_RT.exe");
    fs::write(
        rm2k_dir.join("RPG_RT.ini"),
        "[RPG_RT]\r\nGameTitle=OldClassic\r\n",
    )
    .unwrap();
    let scan_rm2k = service
        .scan_folder_candidates(&rm2k_dir.to_string_lossy())
        .unwrap();
    assert_eq!(scan_rm2k.detected_rtp, Some(RtpKind::RpgMaker2000));

    fs::write(
        rm2k_dir.join("RPG_RT.ini"),
        "[RPG_RT]\r\nFullPackageFlag=1\r\n",
    )
    .unwrap();
    let scan_full = service
        .scan_folder_candidates(&rm2k_dir.to_string_lossy())
        .unwrap();
    assert_eq!(scan_full.detected_rtp, None);
}

#[test]
fn t03_dual_mode_import_serial_increment_crud_snapshots_and_alerts() {
    let env = TestWorkspaceSandbox::new("crud");
    let provider = Arc::new(MockSandboxProvider::default());
    let clock = Arc::new(FakeTimeSource::new(60));
    let service = env.create_configured_service(provider, Arc::new(NoopSessionEventSink), clock);

    // 1. 移入保险库托管模式（managedInVault）
    let src_managed = create_dummy_game_dir(&env.staging_dir, "ManagedVisualNovel", r"bin\VN.exe");
    let g1 = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_managed.to_string_lossy().into_owned(),
            title: "星空下的约定".to_string(),
            exe_relative_path: r"bin\VN.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(),
            tags: Some(vec![
                "Galgame".to_string(),
                " 纯爱 ".to_string(),
                "galgame".to_string(),
            ]),
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    assert_eq!(g1.serial_code, "GV-001");
    assert_eq!(g1.storage_mode, GameStorageMode::ManagedInVault);
    assert_eq!(g1.tags, vec!["Galgame".to_string(), "纯爱".to_string()]);
    assert!(
        !src_managed.exists(),
        "managedInVault 模式下源目录应已迁入保险库"
    );
    let managed_dir = env.vault_dir.join("Games").join(&g1.game_id);
    assert!(managed_dir.join(r"bin\VN.exe").is_file());
    assert!(
        env.vault_dir
            .join("Profiles")
            .join(&g1.game_id)
            .join(r"Saves\AppData_Roaming")
            .is_dir()
    );

    // 2. 原地引用模式（externalReference）
    let src_external = create_dummy_game_dir(&env.staging_dir, "ExternalIndie", "Indie.exe");
    let g2 = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_external.to_string_lossy().into_owned(),
            title: "边境旅人".to_string(),
            exe_relative_path: "Indie.exe".to_string(),
            storage_mode: "externalReference".to_string(),
            policy: SandboxPolicy {
                network_mode: NetworkMode::Enabled,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    assert_eq!(g2.serial_code, "GV-002");
    assert!(matches!(
        g2.storage_mode,
        GameStorageMode::ExternalReference { .. }
    ));
    assert_eq!(g2.security_status, SecurityStatus::NetworkingEnabled);
    assert!(
        src_external.join("Indie.exe").is_file(),
        "externalReference 模式下原路径文件必须保持不动"
    );

    // 3. 更新游戏档案与收藏/联网状态
    let g2_updated = service
        .update_game_profile(UpdateGameProfileRequest {
            game_id: g2.game_id.clone(),
            title: Some("边境旅人：重制版".to_string()),
            exe_relative_path: None,
            cover_image_path: None,
            clear_cover_image: None,
            tags: Some(vec!["RPG".to_string()]),
            is_favorite: Some(true),
            policy: Some(galvault_host::service::SandboxPolicyUpdate {
                network_mode: Some(NetworkMode::Disabled),
                ..Default::default()
            }), // 关闭联网
            ..Default::default()
        })
        .unwrap();
    assert_eq!(g2_updated.title, "边境旅人：重制版");
    assert!(g2_updated.is_favorite);
    assert_eq!(g2_updated.security_status, SecurityStatus::Clean);

    // 4. 验证 snapshots 与 security_alerts 表复用契约及安全红灯联动
    {
        let mut db = VaultDb::open(env.vault_dir.join("galvault.db")).unwrap();
        db.insert_snapshot(&SnapshotMeta {
            snapshot_id: "snap_01".to_string(),
            game_id: g1.game_id.clone(),
            kind: SnapshotKind::Manual,
            note: Some("第一章分歧点".to_string()),
            file_name: "snap_01.zip".to_string(),
            size_bytes: 20480,
            created_at: "2026-11-27T11:00:00Z".to_string(),
        })
        .unwrap();

        db.insert_security_alert(&SecurityAlert {
            alert_id: "alert_01".to_string(),
            game_id: g1.game_id.clone(),
            created_at: "2026-11-27T11:05:00Z".to_string(),
            resolved: false,
            entries: vec![SuspiciousFileEntry {
                relative_path: r"AppData_Roaming\dropper.exe".to_string(),
                extension: "exe".to_string(),
                size_bytes: 4096,
                detected_at: "2026-11-27T11:05:00Z".to_string(),
            }],
        })
        .unwrap();
    }

    let snaps = service.list_snapshots(&g1.game_id).unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].note.as_deref(), Some("第一章分歧点"));

    let unresolved_alerts = service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(unresolved_alerts.len(), 1);

    // 此时 g1 的安全呼吸灯状态必须自动升级为珊瑚红 SuspiciousAlert { count: 1 }
    let games = service.list_games().unwrap();
    let g1_now = games.iter().find(|g| g.game_id == g1.game_id).unwrap();
    assert_eq!(
        g1_now.security_status,
        SecurityStatus::SuspiciousAlert { count: 1 }
    );

    // 标记告警解决后恢复 Clean
    {
        let mut db = VaultDb::open(env.vault_dir.join("galvault.db")).unwrap();
        assert!(db.resolve_security_alert("alert_01").unwrap());
    }
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    assert_eq!(service.list_security_alerts(Some(false)).unwrap().len(), 1);

    // 5. 移除 g2（原地引用，delete_files = true）：清理专属 Profile，但外部游戏目录必须完好保留
    service.remove_game(&g2.game_id, true).unwrap();
    assert!(
        src_external.join("Indie.exe").is_file(),
        "移除原地引用游戏时严禁误删用户外部原目录"
    );
    assert!(!env.vault_dir.join("Profiles").join(&g2.game_id).exists());

    // 6. 移除后再次导入第 3 部游戏，馆藏编号必须单调递增为 GV-003（不回退撞号）
    let src_third = create_dummy_game_dir(&env.staging_dir, "ThirdGame", "Start.exe");
    let g3 = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src_third.to_string_lossy().into_owned(),
            title: "第三部馆藏".to_string(),
            exe_relative_path: "Start.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();
    assert_eq!(g3.serial_code, "GV-003");

    // 7. 移除托管游戏 g1（delete_files = true）：托管目录、档案仓与关联快照/告警级联删除无残留
    service.remove_game(&g1.game_id, true).unwrap();
    assert!(!managed_dir.exists());
    assert!(!env.vault_dir.join("Profiles").join(&g1.game_id).exists());
    assert!(service.list_snapshots(&g1.game_id).unwrap().is_empty());
    assert!(service.list_security_alerts(None).unwrap().is_empty());
}

#[test]
fn t04_session_orchestration_retries_existing_login_accumulates_playtime_and_sorts_recent() {
    let env = TestWorkspaceSandbox::new("session");
    let provider = Arc::new(MockSandboxProvider {
        // 模拟远程桌面登录初始化期间前 3 次探测返回 WSB_ERR_NO_SUCH_LOGON_SESSION (-2147023584)
        not_ready_failures_remaining: AtomicUsize::new(3),
        launch_game_sleep: Duration::from_millis(50),
        ..MockSandboxProvider::default()
    });
    let sink = Arc::new(RecordingEventSink::default());
    let clock = Arc::new(FakeTimeSource::new(125));

    let service = env.create_configured_service(
        Arc::clone(&provider) as Arc<dyn SandboxProvider>,
        Arc::clone(&sink) as Arc<dyn SessionEventSink>,
        Arc::clone(&clock) as Arc<dyn TimeSource>,
    );

    let g1_src = create_dummy_game_dir(&env.staging_dir, "GameOne", "One.exe");
    let g2_src = create_dummy_game_dir(&env.staging_dir, "GameTwo", r"bin\Two.exe");

    let g1 = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: g1_src.to_string_lossy().into_owned(),
            title: "第一作".to_string(),
            exe_relative_path: "One.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                launch_args: vec!["--windowed".into(), "日本語 設定".into()],
                memory_mb: Some(4096),
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();
    let g2 = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: g2_src.to_string_lossy().into_owned(),
            title: "第二作".to_string(),
            exe_relative_path: r"bin\Two.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    // 首次游玩 g1（模拟游玩 125 秒）
    let active_info = service.launch_game(&g1.game_id, None).unwrap();
    assert_eq!(active_info.game_id, g1.game_id);
    assert_eq!(active_info.sandbox_id, "mock-sb-001");
    assert_eq!(
        provider.config.lock().unwrap().as_ref().unwrap().memory_mb,
        Some(4096)
    );

    // 校验 galvault-guest-agent.exe 已被自动同步至只读 RuntimePack，且 launch_spec.json 写入只读 Specs/<GameID>/ 目录
    assert!(
        env.vault_dir
            .join(r"RuntimePack\galvault-guest-agent.exe")
            .is_file()
    );
    let spec_path = env
        .vault_dir
        .join("Specs")
        .join(&g1.game_id)
        .join("launch_spec.json");
    let spec: LaunchSpec = serde_json::from_slice(&fs::read(spec_path).unwrap()).unwrap();
    assert_eq!(spec.launch_args, g1.policy.launch_args);
    assert_eq!(spec.override_exe_relative_path, None);
    assert!(spec.capture_screenshots);
    assert!(
        !env.vault_dir
            .join("Profiles")
            .join(&g1.game_id)
            .join("launch_spec.json")
            .exists(),
        "严禁再将 launch_spec.json 写入沙盒可写的 Profiles/<GameID>/ 目录"
    );

    // 等待后台守护完成 3 次重试 + 运行完成 + 自动调用 stop 落库
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
    assert!(service.get_active_session().unwrap().is_none());
    assert!(provider.list().unwrap().is_empty());

    let ops = provider.ops();
    let not_ready_count = ops
        .iter()
        .filter(|op| op.starts_with("exec:ExistingLogin:NotReady:"))
        .count();
    assert_eq!(not_ready_count, 3, "必须精确经历 3 次未就绪退避重试");
    assert!(ops.iter().any(|op| op.starts_with("connect:mock-sb-001")));
    assert!(
        ops.iter()
            .any(|op| op.starts_with("exec:System:mock-sb-001:"))
    );
    assert!(
        ops.iter()
            .any(|op| op == "exec:ExistingLogin:Run:mock-sb-001")
    );
    assert!(ops.iter().any(|op| op == "stop:mock-sb-001"));

    // 第二次游玩 g1（模拟再玩 235 秒，累计应为 125 + 235 = 360 秒）
    clock.set_next_elapsed(235);
    let _ = service.launch_game(&g1.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));

    let games_after = service.list_games().unwrap();
    // g1 刚刚游玩过（last_played_at 非空），即使 g2 创建时间更晚，g1 也必须排在首位！
    assert_eq!(games_after[0].game_id, g1.game_id);
    assert_eq!(games_after[1].game_id, g2.game_id);
    assert_eq!(games_after[0].total_play_seconds, 360);
    assert!(games_after[0].last_played_at.is_some());

    let db = VaultDb::open(env.vault_dir.join("galvault.db")).unwrap();
    let sessions = db.list_play_sessions(&g1.game_id).unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].exit_status, "completed");
    assert_eq!(sessions[0].exit_code, Some(0));

    // 检查广播事件序列覆盖 starting -> running -> stopping -> None
    let events = sink.snapshot_events();
    assert!(
        events
            .iter()
            .any(|e| e.as_ref().is_some_and(|s| s.phase == "starting"))
    );
    assert!(
        events
            .iter()
            .any(|e| e.as_ref().is_some_and(|s| s.phase == "running"))
    );
    assert!(events.last().is_some_and(|e| e.is_none()));
}

#[test]
fn t05_manual_sandbox_window_close_and_force_stop_prevent_hanging() {
    let env = TestWorkspaceSandbox::new("winclose");
    let provider = Arc::new(MockSandboxProvider {
        hang_until_sandbox_removed: true,
        ..MockSandboxProvider::default()
    });
    let clock = Arc::new(FakeTimeSource::new(90));
    let service = env.create_configured_service(
        Arc::clone(&provider) as Arc<dyn SandboxProvider>,
        Arc::new(NoopSessionEventSink),
        clock,
    );

    let src = create_dummy_game_dir(&env.staging_dir, "HangGuardGame", "Play.exe");
    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src.to_string_lossy().into_owned(),
            title: "防悬挂测试作".to_string(),
            exe_relative_path: "Play.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    // 场景 A：玩家直接点击 Windows Sandbox 右上角关闭按钮（实例从 wsb list 消失）
    let info1 = service.launch_game(&game.game_id, None).unwrap();
    std::thread::sleep(Duration::from_millis(45));
    provider.simulate_user_closed_window(&info1.sandbox_id);

    assert!(
        service.wait_for_session_idle(Duration::from_secs(2)),
        "沙盒窗口关闭后监控器必须自动完成收尾解锁"
    );

    // 场景 B：玩家点击客户端「强制回收」按钮调用 stop_active_game()
    let _info2 = service.launch_game(&game.game_id, None).unwrap();
    std::thread::sleep(Duration::from_millis(45));
    service.stop_active_game().unwrap();
    assert!(service.get_active_session().unwrap().is_none());

    // 两次各 90 秒均已完好落库
    let refreshed = service.list_games().unwrap();
    assert_eq!(refreshed[0].total_play_seconds, 180);
}

#[test]
fn build_preserves_nonempty_icons_even_when_repairing_an_incomplete_set() {
    let env = TestWorkspaceSandbox::new("icons");
    let dir = &env.staging_dir;
    for name in REQUIRED_ICON_FILES {
        fs::write(dir.join(name), name).unwrap();
    }
    ensure_app_icons(dir).unwrap();
    for name in REQUIRED_ICON_FILES {
        assert_eq!(fs::read(dir.join(name)).unwrap(), name.as_bytes());
    }

    fs::remove_file(dir.join("64x64.png")).unwrap();
    fs::write(dir.join("icon.ico"), []).unwrap();
    ensure_app_icons(dir).unwrap();
    for name in REQUIRED_ICON_FILES {
        let data = fs::read(dir.join(name)).unwrap();
        if matches!(name, "64x64.png" | "icon.ico") {
            assert!(!data.is_empty());
        } else {
            assert_eq!(data, name.as_bytes());
        }
    }
}

#[test]
fn t06_wsb_provider_cli_parsers_icons_and_gpu_detection() {
    // 1. 验证自定义 PNG 与多尺寸 .ico 生成器输出合法头部与帧表
    let temp_icon_dir = std::env::temp_dir().join(format!(
        "galvault-icon-test-{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    generate_all_icons(&temp_icon_dir).unwrap();
    for file_name in REQUIRED_ICON_FILES {
        let p = temp_icon_dir.join(file_name);
        assert!(p.is_file(), "图标文件必须已生成: {file_name}");
    }
    let png_bytes = fs::read(temp_icon_dir.join("32x32.png")).unwrap();
    assert_eq!(
        &png_bytes[0..8],
        &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
    );
    assert_eq!(png_bytes[25], 6, "PNG 颜色类型必须为 6 (RGBA)");

    let ico_bytes = fs::read(temp_icon_dir.join("icon.ico")).unwrap();
    assert_eq!(
        &ico_bytes[0..6],
        &[0, 0, 1, 0, 7, 0],
        "ICO 必须包含 7 个多 DPI 尺寸帧 (16/24/32/48/64/128/256)"
    );
    assert_eq!(ico_bytes[6], 16);
    assert_eq!(ico_bytes[22], 24);
    assert_eq!(ico_bytes[38], 32);
    assert_eq!(ico_bytes[54], 48);
    assert_eq!(ico_bytes[70], 64);
    assert_eq!(ico_bytes[86], 128);
    assert_eq!(
        ico_bytes[102], 0,
        "256px 帧在 ICONDIRENTRY 中宽高字节应编码为 0"
    );
    let _ = fs::remove_dir_all(&temp_icon_dir);

    // 2. 验证 WsbProvider 命令拼装与 JSON / 0x80070520 错误码解析
    let exec_args = build_wsb_exec_args(
        "sb-123",
        &SandboxExecRequest {
            run_as: SandboxRunAs::ExistingLogin,
            command: format!(
                "{} --phase {} --spec {}",
                SANDBOX_GUEST_AGENT_EXE,
                AgentPhase::LaunchGame.as_cli_arg(),
                SANDBOX_LAUNCH_SPEC_PATH
            ),
            working_directory: Some(SANDBOX_GAME_DIR.to_string()),
        },
    )
    .unwrap();
    assert_eq!(
        exec_args,
        vec![
            "exec",
            "--id",
            "sb-123",
            "-r",
            "ExistingLogin",
            "-c",
            r"C:\GalVault\RuntimePack\galvault-guest-agent.exe --phase launch-game --spec C:\GalVault\Spec\launch_spec.json",
            "-d",
            r"C:\GalVault\Game",
            "--raw",
        ]
    );

    let share_ro = build_wsb_share_args(
        "sb-123",
        &MappedFolderSpec {
            host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\RuntimePack"),
            sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
            read_only: true,
        },
    )
    .unwrap();
    assert!(!share_ro.iter().any(|a| a == "-w"));

    let share_rw = build_wsb_share_args(
        "sb-123",
        &MappedFolderSpec {
            host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1"),
            sandbox_folder: SANDBOX_GAME_DIR.to_string(),
            read_only: false,
        },
    )
    .unwrap();
    assert!(share_rw.iter().any(|a| a == "-w"));

    // 构造模拟 std::process::Output 验证解析器（使用 cmd /c exit 仅生成本地测试 ExitStatus，不触碰 wsb.exe）
    let ok_status = std::process::Command::new("cmd.exe")
        .args(["/c", "exit 0"])
        .status()
        .unwrap();
    let not_ready_status = std::process::Command::new("cmd.exe")
        .args(["/c", "exit -2147023584"])
        .status()
        .unwrap();

    let parsed_id = parse_wsb_start_output(&std::process::Output {
        status: ok_status,
        stdout: br#"{"Id": "9a8b7c6d-0001-4abc-8123-0123456789ab"}"#.to_vec(),
        stderr: Vec::new(),
    })
    .unwrap();
    assert_eq!(parsed_id, "9a8b7c6d-0001-4abc-8123-0123456789ab");
    assert!(
        parse_wsb_start_output(&std::process::Output {
            status: ok_status,
            stdout: br#"{"Id": "unusable"}"#.to_vec(),
            stderr: Vec::new(),
        })
        .is_err()
    );

    let parsed_code = parse_wsb_exec_output(&std::process::Output {
        status: ok_status,
        stdout: br#"{"ExitCode": 42}"#.to_vec(),
        stderr: Vec::new(),
    })
    .unwrap();
    assert_eq!(parsed_code, 42);

    let not_ready_err = parse_wsb_exec_output(&std::process::Output {
        status: not_ready_status,
        stdout: Vec::new(),
        stderr: b"Error 0x80070520".to_vec(),
    })
    .unwrap_err();
    assert!(not_ready_err.is_session_not_ready());

    let list_ids = parse_wsb_list_output(&std::process::Output {
        status: ok_status,
        stdout: br#"{"WindowsSandboxEnvironments": [
            {"Id": "{9A8B7C6D-0001-4ABC-8123-0123456789AB}"},
            {"Id": "9a8b7c6d-0001-4abc-8123-0123456789ac"}
        ]}"#
        .to_vec(),
        stderr: Vec::new(),
    })
    .unwrap();
    assert_eq!(
        list_ids,
        [parsed_id.as_str(), "9a8b7c6d-0001-4abc-8123-0123456789ac"]
    );

    // 3. 验证外接 NVIDIA 独显与 Intel 核显的双显卡分类及本机 DXGI 在线查询
    assert!(classify_adapter_is_discrete(
        0x10DE,
        "NVIDIA GeForce RTX 4060",
        8 * 1024 * 1024 * 1024
    ));
    assert!(!classify_adapter_is_discrete(
        0x8086,
        "Intel(R) Integrated Graphics",
        128 * 1024 * 1024
    ));

    let dual = summarize_gpu_status(vec![
        GpuAdapterInfo {
            name: "NVIDIA GeForce RTX 4060".to_string(),
            is_discrete: true,
            driver_version: "32.0.15.7216".to_string(),
        },
        GpuAdapterInfo {
            name: "Intel(R) Integrated Graphics".to_string(),
            is_discrete: false,
            driver_version: "32.0.101.6078".to_string(),
        },
    ]);
    assert!(dual.has_dual_gpu);
    assert_eq!(dual.recommended_gpu_mode, GpuMode::AutoVgpu);

    let live_gpu = detect_host_gpu_status().expect("查询本机 DXGI 在线显卡应成功");
    assert_eq!(
        live_gpu.recommended_gpu_mode,
        if live_gpu.adapters.is_empty() {
            GpuMode::SoftwareOnly
        } else {
            GpuMode::AutoVgpu
        }
    );
}

#[test]
fn t07_readonly_spec_cleans_legacy_and_rejects_oversized_or_mismatched_nonce_receipt() {
    type LaunchHook = Box<dyn Fn(&Path) + Send + Sync>;

    struct ReceiptHookProvider {
        active_ids: Mutex<Vec<String>>,
        vault_dir: PathBuf,
        game_id: Mutex<String>,
        hook: Mutex<Option<LaunchHook>>,
        seq: AtomicUsize,
    }

    impl SandboxProvider for ReceiptHookProvider {
        fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
            let xml = build_wsb_inline_xml(config)?;
            assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
            assert!(
                xml.contains(r"<SandboxFolder>C:\GalVault\Spec</SandboxFolder>"),
                "启动 XML 必须以只读挂载 C:\\GalVault\\Spec"
            );
            let n = self.seq.fetch_add(1, Ordering::SeqCst);
            let id = format!("mock-receipt-sb-{n:03}");
            self.active_ids.lock().unwrap().push(id.clone());
            Ok(id)
        }

        fn connect(&self, _sandbox_id: &str) -> CoreResult<()> {
            Ok(())
        }

        fn exec(&self, _sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
            if request.run_as == SandboxRunAs::ExistingLogin {
                let gid = self.game_id.lock().unwrap().clone();
                let spec_path = self
                    .vault_dir
                    .join("Specs")
                    .join(&gid)
                    .join("launch_spec.json");
                if let Some(cb) = self.hook.lock().unwrap().as_ref() {
                    cb(&spec_path);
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
            self.active_ids
                .lock()
                .unwrap()
                .retain(|id| id != sandbox_id);
            Ok(())
        }
    }

    let env = TestWorkspaceSandbox::new("spec-receipt");
    let provider = Arc::new(ReceiptHookProvider {
        active_ids: Mutex::new(Vec::new()),
        vault_dir: env.vault_dir.clone(),
        game_id: Mutex::new(String::new()),
        hook: Mutex::new(None),
        seq: AtomicUsize::new(1),
    });
    let clock = Arc::new(FakeTimeSource::new(15));
    let service = env.create_configured_service(
        Arc::clone(&provider) as Arc<dyn SandboxProvider>,
        Arc::new(NoopSessionEventSink),
        clock,
    );

    let src = create_dummy_game_dir(&env.staging_dir, "SpecGame", "Game.exe");
    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: src.to_string_lossy().into_owned(),
            title: "只读清单校验作".to_string(),
            exe_relative_path: "Game.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();
    *provider.game_id.lock().unwrap() = game.game_id.clone();

    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let legacy_spec = vault.legacy_launch_spec_path(&game.game_id).unwrap();
    let status_path = vault.agent_status_path(&game.game_id).unwrap();

    // 1. 预置历史遗留的 Profiles/<GameID>/launch_spec.json，并模拟沙盒写入错误 session_nonce 的伪造回执（exit_code = 99）
    fs::write(&legacy_spec, b"{\"legacy\":true}").unwrap();
    let status_for_wrong_nonce = status_path.clone();
    *provider.hook.lock().unwrap() = Some(Box::new(move |_spec_path| {
        let forged = AgentStatusReceipt {
            session_nonce: "forged-wrong-nonce".to_string(),
            phase: AgentPhase::LaunchGame,
            state: AgentLifecycleState::Completed,
            game_pid: Some(1234),
            exit_code: Some(99),
            started_at_ms: 1,
            updated_at_ms: 2,
            finished_at_ms: Some(3),
            synced_registry_keys: Vec::new(),
            migrated_appdata_dirs: Vec::new(),
            candidate_executables: Vec::new(),
            message: None,
            diagnostics: None,
        };
        fs::write(
            &status_for_wrong_nonce,
            serde_json::to_vec(&forged).unwrap(),
        )
        .unwrap();
    }));

    service.launch_game(&game.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
    assert!(
        !legacy_spec.exists(),
        "启动前必须清理历史遗留在可写 Profile 中的旧版 launch_spec.json"
    );

    let db = VaultDb::open(vault.db_path()).unwrap();
    let sessions_1 = db.list_play_sessions(&game.game_id).unwrap();
    assert_eq!(
        (sessions_1[0].exit_status.as_str(), sessions_1[0].exit_code),
        ("failed", None),
        "session_nonce 不匹配的 agent_status.json 必须被拒绝"
    );

    // 2. 模拟沙盒塞入超限（> 256 KiB）的 agent_status.json，宿主机限量读取必须拒绝而不 OOM/采信
    let status_for_oversized = status_path.clone();
    *provider.hook.lock().unwrap() = Some(Box::new(move |spec_path| {
        let spec: LaunchSpec =
            serde_json::from_str(&fs::read_to_string(spec_path).unwrap()).unwrap();
        let bloated = AgentStatusReceipt {
            session_nonce: spec.session_nonce,
            phase: AgentPhase::LaunchGame,
            state: AgentLifecycleState::Completed,
            game_pid: Some(2345),
            exit_code: Some(77),
            started_at_ms: 1,
            updated_at_ms: 2,
            finished_at_ms: Some(3),
            synced_registry_keys: Vec::new(),
            migrated_appdata_dirs: Vec::new(),
            candidate_executables: Vec::new(),
            message: Some("A".repeat((MAX_AGENT_STATUS_BYTES as usize) + 1024)),
            diagnostics: None,
        };
        fs::write(&status_for_oversized, serde_json::to_vec(&bloated).unwrap()).unwrap();
    }));

    service.launch_game(&game.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
    let sessions_2 = db.list_play_sessions(&game.game_id).unwrap();
    assert_eq!(
        (sessions_2[0].exit_status.as_str(), sessions_2[0].exit_code),
        ("failed", None),
        "超过 256 KiB 字节上限的 agent_status.json 必须被限量读取拒绝"
    );

    // 3. 写入合法体积且匹配本次只读 launch_spec.json session_nonce 的回执（exit_code = 7），宿主机应准确采信
    let status_for_valid = status_path.clone();
    *provider.hook.lock().unwrap() = Some(Box::new(move |spec_path| {
        let spec: LaunchSpec =
            serde_json::from_str(&fs::read_to_string(spec_path).unwrap()).unwrap();
        let valid = AgentStatusReceipt {
            session_nonce: spec.session_nonce,
            phase: AgentPhase::LaunchGame,
            state: AgentLifecycleState::Completed,
            game_pid: Some(3456),
            exit_code: Some(7),
            started_at_ms: 1,
            updated_at_ms: 2,
            finished_at_ms: Some(3),
            synced_registry_keys: Vec::new(),
            migrated_appdata_dirs: Vec::new(),
            candidate_executables: Vec::new(),
            message: Some("ok".to_string()),
            diagnostics: None,
        };
        fs::write(&status_for_valid, serde_json::to_vec(&valid).unwrap()).unwrap();
    }));

    service.launch_game(&game.game_id, None).unwrap();
    assert!(service.wait_for_session_idle(Duration::from_secs(3)));
    let sessions_3 = db.list_play_sessions(&game.game_id).unwrap();
    assert_eq!(
        (sessions_3[0].exit_status.as_str(), sessions_3[0].exit_code),
        ("failed", Some(7)),
        "体积合法且匹配本次 session_nonce 的 agent_status.json 必须被正常采信"
    );
}

#[test]
fn t08_overlap_and_reparse_point_guards_block_both_import_and_launch() {
    let env = TestWorkspaceSandbox::new("overlap-reparse");
    let provider = Arc::new(MockSandboxProvider::default());
    let clock = Arc::new(FakeTimeSource::new(10));
    let service = env.create_configured_service(provider, Arc::new(NoopSessionEventSink), clock);

    // 初始化 Vault
    let init_src = create_dummy_game_dir(&env.staging_dir, "SeedGame", "Seed.exe");
    let seed_game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: init_src.to_string_lossy().into_owned(),
            title: "种子游戏".to_string(),
            exe_relative_path: "Seed.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    // 1. 双向拦截 Vault 重叠：Vault 祖先（env.base_dir）、Vault 根目录、以及 Vault 内部后代目录均必须拒绝入库
    fs::write(env.base_dir.join("RootExe.exe"), b"DUMMY").unwrap();
    assert!(
        service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: env.base_dir.to_string_lossy().into_owned(),
                title: "Vault祖先目录".to_string(),
                exe_relative_path: "RootExe.exe".to_string(),
                storage_mode: "externalReference".to_string(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
            })
            .is_err(),
        "必须拦截 Vault 祖先目录入库"
    );

    let inside_vault_dir = env.vault_dir.join("Games").join(&seed_game.game_id);
    assert!(
        service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: inside_vault_dir.to_string_lossy().into_owned(),
                title: "Vault后代目录".to_string(),
                exe_relative_path: "Seed.exe".to_string(),
                storage_mode: "externalReference".to_string(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
            })
            .is_err(),
        "必须双向拦截 Vault 后代子目录作为外部游戏入库"
    );

    // 2. 跨游戏外部引用目录防重叠：导入 Series/GameA 后，拒绝相同、子目录与父目录重叠，放行兄弟相似前缀 Series/GameA2
    let series_dir = env.staging_dir.join("Series");
    let game_a_dir = create_dummy_game_dir(&series_dir, "GameA", "A.exe");
    let game_a_sub_dir = create_dummy_game_dir(&game_a_dir, "SubDLC", "DLC.exe");
    let game_a2_dir = create_dummy_game_dir(&series_dir, "GameA2", "A2.exe");
    fs::write(series_dir.join("Launcher.exe"), b"DUMMY").unwrap();

    let ext_a = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: game_a_dir.to_string_lossy().into_owned(),
            title: "外部系列 A".to_string(),
            exe_relative_path: "A.exe".to_string(),
            storage_mode: "externalReference".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    // 相同目录
    assert!(
        service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: game_a_dir.to_string_lossy().into_owned(),
                title: "重复外部 A".to_string(),
                exe_relative_path: "A.exe".to_string(),
                storage_mode: "externalReference".to_string(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
            })
            .is_err()
    );
    // 子目录（被已登记游戏包含）
    assert!(
        service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: game_a_sub_dir.to_string_lossy().into_owned(),
                title: "子目录 DLC".to_string(),
                exe_relative_path: "DLC.exe".to_string(),
                storage_mode: "externalReference".to_string(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
            })
            .is_err()
    );
    // 父目录（包含已登记游戏）
    assert!(
        service
            .import_game_folder(ImportGameFolderRequest {
                source_folder_path: series_dir.to_string_lossy().into_owned(),
                title: "系列合集父目录".to_string(),
                exe_relative_path: "Launcher.exe".to_string(),
                storage_mode: "externalReference".to_string(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
            })
            .is_err()
    );
    // 兄弟前缀相似目录 GameA2 不重叠，必须放行
    let ext_a2 = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: game_a2_dir.to_string_lossy().into_owned(),
            title: "外部系列 A2".to_string(),
            exe_relative_path: "A2.exe".to_string(),
            storage_mode: "externalReference".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .unwrap();

    // 3. 启动入口防线（防坑清单 #3）：历史库中若已存在跨游戏外部目录重叠，launch_game 必须当场拦截
    {
        let mut db = VaultDb::open(env.vault_dir.join("galvault.db")).unwrap();
        let mut tampered_a2 = db.get_game(&ext_a2.game_id).unwrap().unwrap();
        tampered_a2.storage_mode = GameStorageMode::ExternalReference {
            root_dir: game_a_sub_dir.clone(),
        };
        tampered_a2.exe_relative_path = "DLC.exe".to_string();
        db.update_game(&tampered_a2).unwrap();
    }
    let launch_overlap_err = service
        .launch_game(&ext_a2.game_id, None)
        .expect_err("启动已存在跨游戏目录重叠的外部引用游戏必须被拦截");
    assert!(launch_overlap_err.contains("重叠"));

    // 4. 重解析点（NTFS Junction）防线：入库前拦截 Junction 源目录，启动前拦截 Profiles/<A> -> Profiles/<B> 同根 Junction
    let junction_src = env.staging_dir.join("JunctionExternal");
    let mklink_ext = std::process::Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_src.to_string_lossy(),
            &game_a2_dir.to_string_lossy(),
        ])
        .output()
        .expect("创建外部 Junction");
    assert!(mklink_ext.status.success());

    let import_junc_err = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: junction_src.to_string_lossy().into_owned(),
            title: "Junction 伪装游戏".to_string(),
            exe_relative_path: "A2.exe".to_string(),
            storage_mode: "externalReference".to_string(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .expect_err("入库必须拦截 NTFS Junction 源目录");
    assert!(import_junc_err.contains("重解析点"));
    let _ = fs::remove_dir(&junction_src);

    // 将 ext_a 的 Profiles/<ext_a> 替换为指向 seed_game 的 Profiles/<seed_game> 的同根 NTFS Junction
    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    let profile_a = vault.profile_dir(&ext_a.game_id).unwrap();
    let profile_seed = vault.profile_dir(&seed_game.game_id).unwrap();
    fs::remove_dir_all(&profile_a).unwrap();
    let mklink_prof = std::process::Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &profile_a.to_string_lossy(),
            &profile_seed.to_string_lossy(),
        ])
        .output()
        .expect("创建同根 Profile Junction");
    assert!(mklink_prof.status.success());

    let launch_junc_err = service
        .launch_game(&ext_a.game_id, None)
        .expect_err("launch_game 必须在 canonicalize 前拦截 Profiles/A -> Profiles/B 的重解析点");
    assert!(
        launch_junc_err.contains("重解析点"),
        "错误信息应指出重解析点拦截，实际：{launch_junc_err}"
    );
    let _ = fs::remove_dir(&profile_a);
}

#[test]
fn t09_concurrent_vault_db_open_migrates_legacy_snapshots_sha256_without_race() {
    use std::sync::Barrier;

    let env = TestWorkspaceSandbox::new("db-concurrent-mig");
    let vault = VaultLayout::new(&env.vault_dir).unwrap();
    vault.ensure_vault_dirs().unwrap();
    let db_path = vault.db_path();

    // 构造不含 snapshots.sha256 列的 v1.0.0 旧版 SQLite 数据库（保持默认非 WAL 模式模拟首次升级首屏并发）
    {
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        let mode: String = raw_conn
            .query_row("PRAGMA journal_mode = DELETE;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "delete", "并发测试必须从旧日志模式开始");
        raw_conn
            .execute_batch(
                "CREATE TABLE games (
                    game_id              TEXT PRIMARY KEY,
                    serial_code          TEXT NOT NULL UNIQUE,
                    title                TEXT NOT NULL,
                    storage_mode_json    TEXT NOT NULL,
                    exe_relative_path    TEXT NOT NULL,
                    cover_image_path     TEXT,
                    icon_png_base64      TEXT,
                    theme_color_hex      TEXT,
                    tags_json            TEXT NOT NULL,
                    is_favorite          INTEGER NOT NULL DEFAULT 0,
                    policy_json          TEXT NOT NULL,
                    detected_rtp_json    TEXT,
                    total_play_seconds   INTEGER NOT NULL DEFAULT 0,
                    last_played_at       TEXT,
                    created_at           TEXT NOT NULL,
                    security_status_json TEXT NOT NULL
                );
                CREATE TABLE snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    game_id     TEXT NOT NULL,
                    kind        TEXT NOT NULL,
                    note        TEXT,
                    file_name   TEXT NOT NULL,
                    size_bytes  INTEGER NOT NULL DEFAULT 0,
                    created_at  TEXT NOT NULL,
                    FOREIGN KEY (game_id) REFERENCES games(game_id) ON DELETE CASCADE
                );",
            )
            .unwrap();
    }

    // 旧连接持有读锁时，8 个并发连接同时尝试升级日志模式和迁移。
    let reader = rusqlite::Connection::open(&db_path).unwrap();
    reader
        .execute_batch("BEGIN; SELECT count(*) FROM snapshots;")
        .unwrap();
    const THREADS: usize = 8;
    let barrier = Arc::new(Barrier::new(THREADS + 1));
    let mut handles = Vec::with_capacity(THREADS);
    for idx in 0..THREADS {
        let b = Arc::clone(&barrier);
        let p = db_path.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            let db = VaultDb::open(&p)
                .unwrap_or_else(|e| panic!("并发线程 #{idx} 首次打开并迁移旧 SQLite 库失败：{e}"));
            assert_eq!(db.journal_mode().unwrap(), "wal");
            db.list_games().unwrap();
        }));
    }
    barrier.wait();
    std::thread::sleep(Duration::from_millis(75));
    reader.execute_batch("ROLLBACK;").unwrap();
    for h in handles {
        h.join().expect("并发迁移工作线程不应 panic");
    }

    // 验证迁移完成后可正常写入并读回 snapshots.sha256 列
    let mut db = VaultDb::open(&db_path).unwrap();
    let profile = galvault_core::GameProfile {
        game_id: "mig_game_01".to_string(),
        serial_code: "GV-001".to_string(),
        title: "并发迁移验证作".to_string(),
        storage_mode: GameStorageMode::ManagedInVault,
        exe_relative_path: "Game.exe".to_string(),
        cover_image_path: None,
        icon_png_base64: None,
        theme_color_hex: None,
        tags: Vec::new(),
        is_favorite: false,
        policy: SandboxPolicy::default(),
        detected_rtp: None,
        play_status: Default::default(),
        notes: None,
        detected_engine: None,
        total_play_seconds: 0,
        last_played_at: None,
        created_at: "2026-11-28T00:00:00.000Z".to_string(),
        security_status: SecurityStatus::Clean,
    };
    db.insert_game(&profile).unwrap();
    let expected_sha = "f".repeat(64);
    db.insert_snapshot_with_sha256(
        &SnapshotMeta {
            snapshot_id: "snap_mig_01".to_string(),
            game_id: "mig_game_01".to_string(),
            kind: SnapshotKind::Manual,
            note: Some("并发升级后快照".to_string()),
            file_name: "snap_mig_01.zip".to_string(),
            size_bytes: 128,
            created_at: "2026-11-28T00:01:00.000Z".to_string(),
        },
        &expected_sha,
    )
    .unwrap();
    let (_, actual_sha) = db
        .get_snapshot_with_sha256("mig_game_01", "snap_mig_01")
        .unwrap()
        .unwrap();
    assert_eq!(actual_sha, expected_sha);
}
