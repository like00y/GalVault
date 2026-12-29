use super::*;
use crate::isolated_importer::{ContinueIsolatedImportRequest, FinalizeIsolatedImportRequest};
use crate::snapshot_manager::{ExternalSaveTargetSlot, compute_file_sha256};
use galvault_core::{CoreResult, SANDBOX_GAME_DIR};
use std::os::windows::fs::OpenOptionsExt;
use std::sync::mpsc::{self, Receiver, Sender};

#[path = "../tests/common/mod.rs"]
mod common;

#[path = "service_patch_tests.rs"]
mod patch_tests;
#[path = "service_v11_host_features_tests.rs"]
mod v11_host_features_tests;

const TIMEOUT: Duration = Duration::from_secs(5);

struct Gate {
    reached: Sender<()>,
    release: Mutex<Receiver<()>>,
}

struct GateControl {
    reached: Receiver<()>,
    release: Sender<()>,
}

fn gate() -> (Gate, GateControl) {
    let (reached, observe) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    (
        Gate {
            reached,
            release: Mutex::new(resume),
        },
        GateControl {
            reached: observe,
            release,
        },
    )
}

impl Gate {
    fn block(&self) {
        self.reached.send(()).unwrap();
        self.release.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
    }
}

#[derive(Default)]
struct MockProvider {
    start_gate: Option<Gate>,
    exec_gate: Option<Gate>,
    stop_gate: Option<Gate>,
    exec_fails: bool,
    exec_panics: bool,
    exec_code: i32,
    start_error: Mutex<Option<(&'static str, Option<i32>)>>,
    receipt: MockReceipt,
    diagnostics: Option<RunDiagnosticsSummary>,
    stage_kirikiri: bool,
    stage_nested_zip: bool,
    patch_changes_game: bool,
    stop_fails: AtomicBool,
    stop_fails_once: AtomicBool,
    list_fails: AtomicBool,
    list_uppercase: bool,
    existing_ids: Vec<String>,
    external_ids: Mutex<Vec<String>>,
    wait_for_destruction: Option<Sender<()>>,
    current: Mutex<Option<(String, SandboxStartConfig)>>,
    stop_calls: Mutex<Vec<String>>,
    setup_calls: AtomicU64,
    flush_token_sent: Option<Sender<String>>,
    flush_gate: Option<Gate>,
    flush_result: Option<Result<i32, &'static str>>,
}

#[derive(Default)]
enum MockReceipt {
    #[default]
    Success,
    Missing,
    MissingNonce,
    WrongNonce,
    Oversized,
    Terminal(AgentLifecycleState, i32),
    AppDataIncomplete,
}

fn failure(operation: &'static str) -> CoreError {
    CoreError::SandboxProvider {
        operation,
        exit_code: Some(1),
        message: "测试注入失败".into(),
    }
}

impl SandboxProvider for MockProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        if let Some(gate) = &self.start_gate {
            gate.block();
        }
        let id = Uuid::new_v4().to_string();
        let mut current = self.current.lock().unwrap();
        assert!(current.is_none(), "三入口必须互斥启动");
        *current = Some((id.clone(), config.clone()));
        drop(current);
        if let Some((message, exit_code)) = self.start_error.lock().unwrap().take() {
            return crate::wsb_provider::confirm_failed_start(
                self,
                self.existing_ids.clone(),
                Err(CoreError::SandboxProvider {
                    operation: "start",
                    exit_code,
                    message: message.into(),
                }),
            );
        }
        Ok(id)
    }

    fn connect(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }

    fn exec_system_setup(&self, _: &str, _: &SandboxExecRequest) -> CoreResult<i32> {
        self.setup_calls.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    fn exec(&self, _: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        if let Some((_, token)) = request.command.split_once("--phase flush-now --token ") {
            if let Some(sent) = &self.flush_token_sent {
                sent.send(token.to_owned()).unwrap();
            }
            if let Some(gate) = &self.flush_gate {
                gate.block();
            }
            return self.flush_result.unwrap_or(Ok(0)).map_err(failure);
        }
        let config = self.current.lock().unwrap().as_ref().unwrap().1.clone();
        let launch_receipt = request
            .command
            .contains("--phase launch-game")
            .then(|| common::mock_launch_receipt(&config));
        if let Some((status_path, receipt)) = &launch_receipt
            && matches!(self.receipt, MockReceipt::Success)
            && !self.exec_fails
            && !self.exec_panics
        {
            fs::write(status_path, serde_json::to_vec(receipt).unwrap()).unwrap();
        }
        if let Some(gate) = &self.exec_gate {
            gate.block();
        }
        assert!(!self.exec_panics, "模拟沙盒执行线程 panic");
        if self.exec_fails {
            return Err(failure("exec"));
        }
        let current = self.current.lock().unwrap();
        if current.is_none() {
            return Ok(self.exec_code);
        }
        if let Some(output) = config.mapped_folders.iter().find(|folder| {
            folder.sandbox_folder == SANDBOX_GAME_DIR
                && folder
                    .host_folder
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("_import_output_"))
        }) {
            if self.stage_nested_zip
                && config.mapped_folders.iter().any(|m| {
                    m.sandbox_folder == galvault_core::SANDBOX_INPUT_DIR
                        && m.host_folder.join("Setup.zip").is_file()
                })
            {
                fs::write(output.host_folder.join("inner.zip"), b"mock archive").unwrap();
            } else {
                fs::write(output.host_folder.join("Game.exe"), b"mock output").unwrap();
            }
            if self.stage_kirikiri {
                fs::write(output.host_folder.join("data.xp3"), b"engine marker").unwrap();
            }
        }
        if self.patch_changes_game {
            assert!(config.mapped_folders.iter().any(|folder| {
                folder.sandbox_folder == crate::isolated_importer::SANDBOX_PATCH_STATUS_DIR
            }));
            let game = &config
                .mapped_folders
                .iter()
                .find(|folder| folder.sandbox_folder == SANDBOX_GAME_DIR)
                .unwrap()
                .host_folder;
            fs::remove_file(game.join("Game.exe")).unwrap();
            fs::write(game.join("Patched.exe"), b"mock patch output").unwrap();
            fs::write(game.join("data.xp3"), b"engine marker").unwrap();
            fs::create_dir(game.join("Slots")).unwrap();
            fs::write(game.join("Slots/alert.cmd"), b"mock save alert").unwrap();
        }
        if let Some(output) = config.mapped_folders.iter().find(|folder| {
            folder.sandbox_folder == galvault_core::SANDBOX_PROFILE_DIR
                && folder.host_folder.ends_with("sandbox_output")
        }) {
            assert_eq!(
                config.policy.network_mode,
                galvault_core::NetworkMode::Disabled
            );
            let root = output.host_folder.join("extracted");
            fs::create_dir_all(root.join("Graphics/Windowskins")).unwrap();
            fs::write(
                root.join("Graphics/Windowskins/001-Blue01.png"),
                b"\x89PNG\r\n\x1a\nmock",
            )
            .unwrap();
            fs::create_dir_all(root.join("Audio")).unwrap();
            fs::write(root.join("Audio/Theme.ogg"), b"OggSmock").unwrap();
            fs::write(root.join("unins000.exe"), b"residue").unwrap();
            fs::write(root.join("install.cmd"), b"residue").unwrap();
        }
        let Some((status_path, mut receipt)) = launch_receipt else {
            return Ok(self.exec_code);
        };
        receipt.state = AgentLifecycleState::Completed;
        receipt.exit_code = Some(self.exec_code);
        receipt.finished_at_ms = Some(3);
        receipt.diagnostics = self.diagnostics.clone();
        match self.receipt {
            MockReceipt::Success => {}
            MockReceipt::Missing => return Ok(self.exec_code),
            MockReceipt::MissingNonce => {
                let mut raw = serde_json::to_value(&receipt).unwrap();
                raw.as_object_mut().unwrap().remove("sessionNonce");
                fs::write(status_path, serde_json::to_vec(&raw).unwrap()).unwrap();
                return Ok(self.exec_code);
            }
            MockReceipt::WrongNonce => receipt.session_nonce = "old-session".into(),
            MockReceipt::Oversized => {
                fs::write(status_path, vec![b' '; MAX_AGENT_STATUS_BYTES as usize + 1]).unwrap();
                return Ok(self.exec_code);
            }
            MockReceipt::AppDataIncomplete => {
                receipt.state = AgentLifecycleState::Failed;
                receipt.message = Some("终态 AppData 归档不完整，详情见客体日志".into());
            }
            MockReceipt::Terminal(state, code) => {
                receipt.state = state;
                receipt.exit_code = Some(code);
                if state == AgentLifecycleState::Failed {
                    receipt.game_pid = None;
                    receipt.message = Some(format!("模拟启动失败，退出码 {code}"));
                }
            }
        }
        fs::write(status_path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        Ok(self.exec_code)
    }

    fn exec_until_gone(
        &self,
        id: &str,
        request: &SandboxExecRequest,
        confirmed_gone: &mut dyn FnMut() -> bool,
    ) -> CoreResult<i32> {
        let Some(entered) = &self.wait_for_destruction else {
            return self.exec(id, request);
        };
        entered.send(()).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        while !confirmed_gone() {
            assert!(Instant::now() < deadline, "沙盒销毁后外部命令仍被阻塞");
            std::thread::sleep(Duration::from_millis(5));
        }
        Err(failure("exec"))
    }

    fn share(&self, _: &str, _: &MappedFolderSpec) -> CoreResult<()> {
        Err(failure("share"))
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        if self.list_fails.load(Ordering::SeqCst) {
            return Err(failure("list"));
        }
        Ok(self
            .existing_ids
            .iter()
            .chain(self.external_ids.lock().unwrap().iter())
            .map(|id| id.to_ascii_uppercase())
            .chain(self.current.lock().unwrap().iter().map(|(id, _)| {
                if self.list_uppercase {
                    format!(" {{{}}} ", id.to_ascii_uppercase())
                } else {
                    id.clone()
                }
            }))
            .collect())
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        self.stop_calls.lock().unwrap().push(sandbox_id.to_owned());
        if let Some(gate) = &self.stop_gate {
            gate.block();
        }
        if self.stop_fails.load(Ordering::SeqCst)
            || self.stop_fails_once.swap(false, Ordering::SeqCst)
        {
            return Err(failure("stop"));
        }
        let current = self.current.lock().unwrap().take();
        assert_eq!(
            current.as_ref().map(|(id, _)| id.as_str()),
            Some(sandbox_id)
        );
        Ok(())
    }
}

struct Fixture {
    root: PathBuf,
    vault: VaultLayout,
    service: Arc<GalVaultService>,
    mock: Arc<MockProvider>,
    events: Arc<RecordedSessions>,
}

#[derive(Default)]
struct RecordedSessions(Mutex<Vec<Option<ActiveSessionInfo>>>);

impl SessionEventSink for RecordedSessions {
    fn on_session_updated(&self, session: Option<ActiveSessionInfo>) {
        self.0.lock().unwrap().push(session);
    }
}

impl Fixture {
    fn new(mock: MockProvider) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .canonicalize()
            .unwrap()
            .join(format!("lifecycle-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let config = root.join("config");
        let vault_path = root.join("vault");
        let settings = SettingsStore::new(&config);
        assert_eq!(
            settings.effective_config_dir(),
            config,
            "{} 不得覆盖测试临时配置目录，以免破坏外部配置文件",
            crate::settings::ENV_CONFIG_DIR
        );
        assert!(
            std::env::var(crate::settings::ENV_VAULT_PATH)
                .ok()
                .is_none_or(|v| v.trim().is_empty()),
            "测试运行期间请勿设置 {} 环境变量",
            crate::settings::ENV_VAULT_PATH
        );
        settings
            .save(&AppSettings {
                vault_path: vault_path.to_string_lossy().into_owned(),
                ..AppSettings::default()
            })
            .unwrap();
        let agent = root.join("galvault-guest-agent.exe");
        fs::write(&agent, common::guest_agent_pe_fixture(b"lifecycle")).unwrap();

        let mock = Arc::new(mock);
        let provider: Arc<dyn SandboxProvider> = mock.clone();
        let events = Arc::new(RecordedSessions::default());
        let service = GalVaultService::new(settings, provider, events.clone())
            .unwrap()
            .with_test_options(
                SessionOrchestratorTuning {
                    running_confirm_threshold: Duration::from_millis(20),
                    ..SessionOrchestratorTuning::default()
                },
                Arc::new(FixedElapsed),
                Some(agent),
            );
        let vault = service.current_vault_layout().unwrap();
        Self {
            root,
            vault,
            service: Arc::new(service),
            mock,
            events,
        }
    }

    fn game(&self) -> GameProfile {
        self.service
            .import_game_folder(self.game_request())
            .unwrap()
    }

    fn game_request(&self) -> ImportGameFolderRequest {
        let source = self.root.join("game");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("Game.exe"), b"mock game").unwrap();
        ImportGameFolderRequest {
            source_folder_path: source.to_string_lossy().into_owned(),
            title: "生命周期测试".into(),
            exe_relative_path: "Game.exe".into(),
            storage_mode: "managedInVault".into(),
            policy: SandboxPolicy {
                auto_snapshot_on_exit: true,
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        }
    }

    fn source(&self, ext: &str) -> PathBuf {
        let path = self.root.join(format!("Setup.{ext}"));
        fs::write(&path, b"mock source").unwrap();
        path
    }

    fn current_spec(&self) -> LaunchSpec {
        let (_, config) = self.mock.current.lock().unwrap().clone().unwrap();
        let mount = config
            .mapped_folders
            .iter()
            .find(|m| m.sandbox_folder == galvault_core::SANDBOX_SPEC_DIR)
            .unwrap();
        let path = mount.host_folder.join(galvault_core::LAUNCH_SPEC_FILENAME);
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    fn stage(&self, source: &Path) -> Result<IsolatedImportStagingResult, String> {
        self.service
            .stage_isolated_import(StageIsolatedImportRequest {
                source_path: source.to_string_lossy().into_owned(),
                password: None,
                installer_args: vec![],
            })
    }

    fn runtime(&self, source: &Path) -> Result<RuntimeModuleStatus, String> {
        self.service
            .import_local_runtime_package(RuntimeModuleId::RpgMakerXpRtp, &source.to_string_lossy())
    }
}

struct FixedElapsed;

impl TimeSource for FixedElapsed {
    fn elapsed_seconds(&self, _: Instant) -> u64 {
        90
    }

    fn now_utc_rfc3339(&self) -> String {
        SystemTimeSource.now_utc_rfc3339()
    }
}

#[test]
fn managed_import_rejects_invalid_policy_before_creating_vault_or_moving_source() {
    let fixture = Fixture::new(MockProvider::default());
    let request = fixture.game_request();
    let original = Path::new(&request.source_folder_path).join("Game.exe");
    for (policy, expected) in invalid_import_policies() {
        let mut req = request.clone();
        req.policy = policy;
        let error = fixture
            .service
            .import_game_folder_inner(req, |_, _| panic!("无效策略不能进入目录迁移或跨盘复制分支"))
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert_eq!(fs::read(&original).unwrap(), b"mock game");
        assert!(!fixture.vault.root().exists());
    }
}

fn invalid_import_policies() -> [(SandboxPolicy, &'static str); 2] {
    [
        (
            SandboxPolicy {
                memory_mb: Some(1024),
                ..SandboxPolicy::default()
            },
            "memory_mb",
        ),
        (
            SandboxPolicy {
                local_save_subdirs: vec![r"..\escape".into()],
                ..SandboxPolicy::default()
            },
            "目录穿越",
        ),
    ]
}

#[test]
fn managed_move_checks_nested_junction_before_rename() {
    let fixture = Fixture::new(MockProvider::default());
    let source = PathBuf::from(fixture.game_request().source_folder_path);
    let target = fixture.root.join("managed");
    let other = fixture.root.join("outside");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("keep.dat"), b"keep").unwrap();
    let link = source.join("nested/redirect");
    fs::create_dir_all(link.parent().unwrap()).unwrap();
    create_save_junction(&link, &other);
    let err = relocate_folder_into_vault::<()>(
        &source,
        &target,
        |_, _| panic!("预检失败时不得重命名"),
        || panic!("预检失败时不得注册"),
    )
    .unwrap_err();
    assert!(err.contains("重解析点"), "{err}");
    assert!(source.join("Game.exe").is_file() && !target.exists());
    fs::remove_dir(&link).unwrap();
    relocate_folder_into_vault(&source, &target, |from, to| fs::rename(from, to), || Ok(()))
        .unwrap();
    assert!(target.join("Game.exe").is_file() && !source.exists());
    assert_eq!(fs::read(other.join("keep.dat")).unwrap(), b"keep");
}

#[test]
fn cross_volume_copy_preserves_ntfs_streams_and_modified_time() {
    let fixture = Fixture::new(MockProvider::default());
    let source = PathBuf::from(fixture.game_request().source_folder_path);
    let target = fixture.root.join("managed");
    fs::write(source.join("file.dat"), b"main").unwrap();
    fs::write(source.join("file.dat:meta"), b"extra").unwrap();
    let modified = fs::metadata(source.join("file.dat"))
        .unwrap()
        .modified()
        .unwrap();
    relocate_folder_into_vault(
        &source,
        &target,
        |_, _| Err(std::io::ErrorKind::CrossesDevices.into()),
        || {
            for name in ["file.dat", "file.dat:meta"] {
                assert_eq!(
                    fs::read(source.join(name)).unwrap(),
                    fs::read(target.join(name)).unwrap()
                );
            }
            Ok(())
        },
    )
    .unwrap();
    assert!(!source.exists());
    assert_eq!(fs::read(target.join("file.dat:meta")).unwrap(), b"extra");
    assert_eq!(
        fs::metadata(target.join("file.dat"))
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
}

#[test]
fn managed_copy_and_atomic_signal_publish_support_long_paths() {
    let fixture = Fixture::new(MockProvider::default());
    let root = fixture.vault.root();
    let source = root.join("source");
    let target = root.join("managed");
    let deep = PathBuf::from(r"assets-0123456789\".repeat(16));
    fs::create_dir_all(source.join(&deep)).unwrap();
    let file = deep.join("存档.dat");
    assert!(file.to_str().unwrap().encode_utf16().count() > 260);
    fs::write(source.join(&file), b"long path").unwrap();
    relocate_folder_into_vault(
        &source,
        &target,
        |_, _| Err(std::io::ErrorKind::CrossesDevices.into()),
        || Ok(()),
    )
    .unwrap();
    assert_eq!(fs::read(target.join(file)).unwrap(), b"long path");
    let signal = target.join(deep).join("flush_now.signal");
    write_flush_signal_token(&signal, "first").unwrap();
    write_flush_signal_token(&signal, "next").unwrap();
    assert_eq!(fs::read(signal).unwrap(), b"next\n");
}

#[test]
fn cross_volume_name_conflicts_abort_before_registration_and_preserve_source() {
    for conflict in ["Game.exe", "Data"] {
        let fixture = Fixture::new(MockProvider::default());
        let source = PathBuf::from(fixture.game_request().source_folder_path);
        fs::create_dir(source.join("Data")).unwrap();
        fs::write(source.join("Data/script.dat"), b"script").unwrap();
        fs::write(source.join("extra.bin"), b"extra").unwrap();
        fs::write(source.join("Game.exe:meta"), b"stream").unwrap();
        let db = VaultDb::open_in_vault(&fixture.vault).unwrap();
        let target = fixture.vault.game_dir("game_conflict").unwrap();
        fs::create_dir(&target).unwrap();
        // 模拟新建的跨盘副本中已有一个同名条目，无需变更系统的目录大小写设置。
        if conflict == "Data" {
            fs::create_dir(target.join(conflict)).unwrap();
            fs::write(target.join("Data/other.dat"), b"other").unwrap();
        } else {
            fs::write(target.join(conflict), b"other").unwrap();
        }
        let err =
            super::library::populate_new_managed_dir(&source, &target, || -> Result<(), String> {
                panic!("目标冲突时不应尝试注册游戏")
            })
            .unwrap_err();
        assert!(err.contains("名称冲突") && err.contains(conflict), "{err}");
        assert!(!target.try_exists().unwrap());
        assert_eq!(fs::read(source.join("Game.exe")).unwrap(), b"mock game");
        assert_eq!(fs::read(source.join("Data/script.dat")).unwrap(), b"script");
        assert_eq!(fs::read(source.join("extra.bin")).unwrap(), b"extra");
        assert_eq!(fs::read(source.join("Game.exe:meta")).unwrap(), b"stream");
        assert!(db.list_games().unwrap().is_empty());
    }
}

#[test]
fn managed_import_commit_failure_preserves_source_for_move_and_copy() {
    for cross_volume in [false, true] {
        let fixture = Fixture::new(MockProvider::default());
        let request = fixture.game_request();
        let source = PathBuf::from(&request.source_folder_path);
        let original = source.join("Game.exe");
        let data = vec![0x5a; 256 * 1024 + 1];
        fs::create_dir_all(source.join("Data/空目录")).unwrap();
        fs::write(source.join("Data/script.dat"), &data).unwrap();
        fs::write(source.join("Data/empty"), []).unwrap();
        let db = VaultDb::open_in_vault(&fixture.vault).unwrap();
        let sql = rusqlite::Connection::open(fixture.vault.db_path()).unwrap();
        // 插入本身成功，递延外键在提交时才失败。
        sql.execute_batch(
            "CREATE TABLE commit_guard (
                 missing_game TEXT REFERENCES games(game_id) DEFERRABLE INITIALLY DEFERRED
             );
             CREATE TRIGGER fail_game_commit AFTER INSERT ON games
             BEGIN INSERT INTO commit_guard VALUES ('game_unregistered'); END;",
        )
        .unwrap();
        let rename = |from: &Path, to: &Path| {
            if cross_volume {
                Err(std::io::Error::from_raw_os_error(
                    windows::Win32::Foundation::ERROR_NOT_SAME_DEVICE.0 as i32,
                ))
            } else {
                fs::rename(from, to)
            }
        };

        let err = fixture
            .service
            .import_game_folder_inner(request.clone(), rename)
            .unwrap_err();
        assert!(err.contains("提交入库事务失败"), "{err}");
        assert_eq!(fs::read(&original).unwrap(), b"mock game");
        assert_eq!(fs::read(source.join("Data/script.dat")).unwrap(), data);
        assert!(fs::read(source.join("Data/empty")).unwrap().is_empty());
        assert!(source.join("Data/空目录").is_dir());
        assert!(db.list_games().unwrap().is_empty());
        for dir in [
            fixture.vault.games_dir(),
            fixture.vault.profiles_dir(),
            fixture.vault.snapshots_root(),
            fixture.vault.specs_root(),
        ] {
            assert!(fs::read_dir(dir).unwrap().next().is_none());
        }

        sql.execute_batch("DROP TRIGGER fail_game_commit").unwrap();
        let result = fixture
            .service
            .import_game_folder_inner(request, rename)
            .unwrap();
        assert!(result.cleanup_warning.is_none());
        let profile = result.profile;
        assert!(!source.exists());
        let target = fixture.vault.game_dir(&profile.game_id).unwrap();
        assert_eq!(fs::read(target.join("Game.exe")).unwrap(), b"mock game");
        assert_eq!(fs::read(target.join("Data/script.dat")).unwrap(), data);
        assert!(fs::read(target.join("Data/empty")).unwrap().is_empty());
        assert!(target.join("Data/空目录").is_dir());
        assert!(db.get_game(&profile.game_id).unwrap().is_some());
    }
}

#[test]
fn committed_cross_volume_import_returns_warning_for_locked_source() {
    let fixture = Fixture::new(MockProvider::default());
    let req = fixture.game_request();
    let source = Path::new(&req.source_folder_path).join("Game.exe");
    let held = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&source)
        .unwrap();
    let result = fixture
        .service
        .import_game_folder_inner(req, |_, _| Err(std::io::ErrorKind::CrossesDevices.into()))
        .unwrap();
    let wire = serde_json::to_value(&result).unwrap();
    assert_eq!(wire["gameId"], result.profile.game_id);
    assert!(
        wire["cleanupWarning"]
            .as_str()
            .unwrap()
            .contains("Game.exe")
    );
    assert!(source.is_file());
    assert!(
        fixture
            .vault
            .game_dir(&result.profile.game_id)
            .unwrap()
            .join("Game.exe")
            .is_file()
    );
    assert_eq!(fixture.service.list_games().unwrap(), [result.profile]);
    drop(held);
}

#[test]
fn managed_import_failed_move_back_reports_where_the_original_is_kept() {
    let fixture = Fixture::new(MockProvider::default());
    let request = fixture.game_request();
    let source = PathBuf::from(&request.source_folder_path);
    fixture.vault.ensure_vault_dirs().unwrap();
    let target = fixture.vault.game_dir("game_recovery").unwrap();

    let err = relocate_folder_into_vault(
        &source,
        &target,
        |from, to| fs::rename(from, to),
        || {
            fs::create_dir(&source).unwrap();
            fs::write(source.join("new.dat"), b"new occupant").unwrap();
            Err::<(), _>("模拟入库事务失败".to_string())
        },
    )
    .unwrap_err();
    assert!(
        err.contains("回迁") && err.contains(&format!("{target:?}")),
        "{err}"
    );
    assert_eq!(fs::read(target.join("Game.exe")).unwrap(), b"mock game");
    assert_eq!(fs::read(source.join("new.dat")).unwrap(), b"new occupant");
}

#[test]
fn committed_uninstall_reports_locked_directory_and_preserves_recovery_backup() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let managed = fixture.vault.game_dir(&game.game_id).unwrap();
    let parent = managed.parent().unwrap();
    let backup = format!("_save_backup_{}", Uuid::new_v4().simple());
    fs::create_dir(managed.join(&backup)).unwrap();
    fs::write(managed.join(&backup).join("slot.sav"), b"protected").unwrap();
    let mut db = VaultDb::open_in_vault(&fixture.vault).unwrap();
    let mut lock = None;
    let cleanup = library::stage_game_removal(std::slice::from_ref(&managed), || {
        let staged = fs::read_dir(parent)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        lock = Some(
            OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(staged.join("Game.exe"))
                .unwrap(),
        );
        assert!(db.delete_game(&game.game_id)?);
        Ok(())
    })
    .unwrap();
    assert!(db.get_game(&game.game_id).unwrap().is_none());
    assert!(!managed.exists());
    assert_eq!(cleanup.residual_dirs.len(), 1);
    let warning = cleanup.warning("游戏卸载").unwrap();
    assert!(warning.contains("游戏卸载已提交") && warning.contains("_remove_"));
    let staged = &cleanup.residual_dirs[0];
    assert!(
        staged.starts_with(parent)
            && staged
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("_remove_")
    );
    let err = cleanup.first_error.unwrap();
    assert!(err.contains("Game.exe") || err.contains(&backup), "{err}");
    drop(lock);
    assert!(staged.join("Game.exe").exists());
    assert_eq!(
        fs::read(staged.join(backup).join("slot.sav")).unwrap(),
        b"protected"
    );
}

#[test]
fn uninstall_lock_or_database_error_restores_staged_dirs_before_retry() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let game_id = &game.game_id;
    let vault = &fixture.vault;
    let service = &fixture.service;
    let [profile, snapshots, specs, ..] = game_data_dirs(vault, game_id).unwrap();
    let managed = vault.game_dir(game_id).unwrap();
    let snapshot = service.create_manual_snapshot(game_id, None).unwrap();
    for dir in [&profile, &snapshots, &specs, &managed] {
        fs::write(dir.join("original.dat"), b"keep").unwrap();
    }
    let db = VaultDb::open(vault.db_path()).unwrap();
    let assert_intact = || {
        assert!(db.get_game(game_id).unwrap().is_some());
        assert!(
            db.get_snapshot(game_id, &snapshot.snapshot_id)
                .unwrap()
                .is_some()
        );
        for dir in [&profile, &snapshots, &specs, &managed] {
            assert_eq!(fs::read(dir.join("original.dat")).unwrap(), b"keep");
        }
    };

    let locked = OpenOptions::new()
        .read(true)
        .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE，拒绝 DELETE。
        .custom_flags(0x02000000) // FILE_FLAG_BACKUP_SEMANTICS，允许打开目录。
        .open(&specs)
        .unwrap();
    let err = service.remove_game(game_id, true).unwrap_err();
    assert!(
        err.contains("暂存待卸载目录") && err.contains("Specs"),
        "{err}"
    );
    assert_intact();
    drop(locked);

    let sql = rusqlite::Connection::open(vault.db_path()).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER fail_delete BEFORE DELETE ON games
         BEGIN SELECT RAISE(ABORT, 'test delete failure'); END;",
    )
    .unwrap();
    assert!(
        service
            .remove_game(game_id, true)
            .unwrap_err()
            .contains("test delete failure")
    );
    assert_intact();
    sql.execute_batch("DROP TRIGGER fail_delete").unwrap();

    assert!(service.remove_game(game_id, true).unwrap().is_none());
    assert!(db.get_game(game_id).unwrap().is_none());
    assert!(db.list_snapshots(game_id).unwrap().is_empty());
    for dir in [&profile, &snapshots, &specs, &managed] {
        assert!(
            fs::read_dir(dir.parent().unwrap())
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[test]
fn remove_game_with_files_cleans_game_screenshots() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let screenshots = fixture.vault.game_screenshots_dir(&game.game_id).unwrap();
    fs::create_dir_all(&screenshots).unwrap();
    fs::write(screenshots.join("capture.png"), b"mock screenshot").unwrap();

    fixture.service.remove_game(&game.game_id, true).unwrap();

    assert!(!screenshots.try_exists().unwrap());
}

#[test]
fn failed_start_with_invalid_or_failed_receipt_skips_playtime_and_auto_snapshot() {
    for (receipt, expected_code) in [
        (MockReceipt::WrongNonce, None),
        (MockReceipt::MissingNonce, None),
        (MockReceipt::Missing, None),
        (
            MockReceipt::Terminal(AgentLifecycleState::Failed, 1),
            Some(1),
        ),
    ] {
        let diagnostics = RunDiagnosticsSummary {
            pe_arch: Some("x86".into()),
            exit_code: expected_code,
            ..Default::default()
        };
        let fixture = Fixture::new(MockProvider {
            receipt,
            diagnostics: Some(diagnostics.clone()),
            ..MockProvider::default()
        });
        let game = fixture.game();
        fixture.service.launch_game(&game.game_id, None).unwrap();
        assert!(fixture.service.wait_for_session_idle(TIMEOUT));

        let db = VaultDb::open(fixture.vault.db_path()).unwrap();
        let current = db.get_game(&game.game_id).unwrap().unwrap();
        let sessions = db.list_play_sessions(&game.game_id).unwrap();
        assert_eq!(sessions[0].exit_status, "failed");
        assert_eq!(sessions[0].exit_code, expected_code);
        assert_eq!(sessions[0].duration_seconds, 0);
        assert_eq!(current.total_play_seconds, 0);
        assert!(current.last_played_at.is_none());
        assert!(db.list_snapshots(&game.game_id).unwrap().is_empty());
        assert_eq!(
            fixture
                .service
                .get_last_run_diagnostics(&game.game_id)
                .unwrap(),
            expected_code.map(|_| diagnostics)
        );
    }
}

#[test]
fn incomplete_final_appdata_archive_keeps_playtime_and_skips_auto_snapshot() {
    let fixture = Fixture::new(MockProvider {
        receipt: MockReceipt::AppDataIncomplete,
        ..MockProvider::default()
    });
    let game = fixture.game();
    fixture.service.launch_game(&game.game_id, None).unwrap();
    assert!(fixture.service.wait_for_session_idle(TIMEOUT));

    let db = VaultDb::open(fixture.vault.db_path()).unwrap();
    let sessions = db.list_play_sessions(&game.game_id).unwrap();
    assert_eq!(sessions[0].exit_status, "failed");
    assert_eq!(sessions[0].exit_code, Some(0));
    assert_eq!(sessions[0].duration_seconds, 90);
    assert!(db.list_snapshots(&game.game_id).unwrap().is_empty());
    let diagnostics = db.get_last_run_diagnostics(&game.game_id).unwrap().unwrap();
    assert!(
        diagnostics
            .archive_error
            .unwrap()
            .contains("AppData 归档不完整")
    );
    assert_eq!(diagnostics.stop_flush_unconfirmed, None);
}

#[test]
fn unconfirmed_locale_wrapper_cannot_count_play_or_rotate_a_full_snapshot_history() {
    // 兼容旧回执：外层状态、包装器 PID 和退出码看似成功，只有诊断标明未确认。
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        diagnostics: Some(RunDiagnosticsSummary {
            le_status: Some("unconfirmed".into()),
            exit_code: Some(0),
            ..Default::default()
        }),
        ..Default::default()
    });
    let game = fixture.game();
    let id = &game.game_id;
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    for index in 0..galvault_core::MAX_AUTO_SNAPSHOTS_PER_GAME {
        create_snapshot_in_vault(
            &fixture.vault,
            &mut db,
            id,
            SnapshotKind::Auto,
            None,
            format!("2026-01-01T00:00:{index:02}Z"),
        )
        .unwrap();
    }
    let before = db.list_snapshots_with_sha256(id).unwrap();
    fixture.service.launch_game(id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    fixture.service.active_runtime().unwrap().mark_running();
    let save = fixture
        .vault
        .saves_dir(id)
        .unwrap()
        .join("Documents/slot.sav");
    let registry = fixture.vault.registry_file_path(id).unwrap();
    fs::create_dir_all(save.parent().unwrap()).unwrap();
    fs::write(&save, b"progress").unwrap();
    fs::write(&registry, b"registry").unwrap();
    exec.release.send(()).unwrap();
    assert!(fixture.service.wait_for_session_idle(TIMEOUT));
    let session = &db.list_play_sessions(id).unwrap()[0];
    assert_eq!(session.exit_status, "unconfirmed");
    assert_eq!(session.exit_code, None);
    assert_eq!(session.duration_seconds, 0);
    let game = db.get_game(id).unwrap().unwrap();
    assert!(game.last_played_at.is_none());
    assert_eq!(game.total_play_seconds, 0);
    assert_eq!(fs::read(save).unwrap(), b"progress");
    assert_eq!(fs::read(registry).unwrap(), b"registry");
    assert_eq!(db.list_snapshots_with_sha256(id).unwrap(), before);
    let report = fixture
        .service
        .get_last_run_diagnostics(id)
        .unwrap()
        .unwrap();
    assert_eq!(report.le_status.as_deref(), Some("unconfirmed"));
    assert_eq!(report.exit_code, None);
    assert!(report.runtime_results.iter().any(|item| {
        item.component == Some(RuntimeModuleId::LocaleEmulator)
            && item
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("跳过计时、自动快照"))
    }));
}

#[test]
fn confirmed_locale_game_keeps_normal_success_settlement() {
    let fixture = Fixture::new(MockProvider {
        diagnostics: Some(RunDiagnosticsSummary {
            le_status: Some("applied".into()),
            exit_code: Some(0),
            ..Default::default()
        }),
        ..Default::default()
    });
    let game = fixture.game();
    let id = &game.game_id;
    fixture.service.launch_game(id, None).unwrap();
    assert!(fixture.service.wait_for_session_idle(TIMEOUT));
    let db = VaultDb::open(fixture.vault.db_path()).unwrap();
    let session = &db.list_play_sessions(id).unwrap()[0];
    assert_eq!(session.exit_status, "completed");
    assert_eq!(session.duration_seconds, 90);
    assert_eq!(db.list_snapshots(id).unwrap().len(), 1);
}

#[test]
fn normal_completion_and_user_stop_are_distinct_and_keep_playtime() {
    for stopped in [false, true] {
        let (exec_gate, exec) = gate();
        let fixture = Fixture::new(MockProvider {
            exec_gate: Some(exec_gate),
            ..MockProvider::default()
        });
        let game = fixture.game();
        let service = &fixture.service;
        service.launch_game(&game.game_id, None).unwrap();
        exec.reached.recv_timeout(TIMEOUT).unwrap();
        if stopped {
            let runtime = service.active_runtime().unwrap();
            std::thread::scope(|scope| {
                let stop = scope.spawn(|| service.stop_active_game());
                let token = wait_for_stop_flush_token(&runtime);
                write_stop_flush_ack(&runtime, token, FLUSH_SOURCE_MAIN_AGENT);
                stop.join().unwrap().unwrap();
            });
        }
        exec.release.send(()).unwrap();
        assert!(service.wait_for_session_idle(TIMEOUT));

        let db = VaultDb::open(fixture.vault.db_path()).unwrap();
        let current = db.get_game(&game.game_id).unwrap().unwrap();
        let sessions = db.list_play_sessions(&game.game_id).unwrap();
        assert_eq!(
            sessions[0].exit_status,
            if stopped {
                "stoppedByUser"
            } else {
                "completed"
            }
        );
        assert_eq!(sessions[0].duration_seconds, 90);
        assert_eq!(current.total_play_seconds, 90);
        assert_eq!(db.list_snapshots(&game.game_id).unwrap().len(), 1);
    }
}

#[test]
fn run_game_uses_current_taskbar_setting_on_each_launch() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..Default::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    for setting in [Some(false), Some(true), None] {
        if let Some(enabled) = setting {
            service
                .update_app_settings(AppSettings {
                    auto_hide_sandbox_taskbar: enabled,
                    ..service.get_app_settings().unwrap()
                })
                .unwrap();
        } else {
            // 配置在运行期损坏时，跳过隐藏也应能继续启动。
            fs::write(service.settings_store.settings_file_path(), b"{").unwrap();
        }
        service.launch_game(&game.game_id, None).unwrap();
        exec.reached.recv_timeout(TIMEOUT).unwrap();
        let spec = fixture.current_spec();
        exec.release.send(()).unwrap();
        assert!(service.wait_for_session_idle(TIMEOUT));
        assert!(matches!(spec.action, LaunchAction::RunGame { .. }));
        assert_eq!(spec.auto_hide_taskbar, setting.unwrap_or(false));
    }
}

#[test]
fn isolated_imports_keep_taskbar_visible_when_auto_hide_is_enabled() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..Default::default()
    });
    assert!(
        fixture
            .service
            .get_app_settings()
            .unwrap()
            .auto_hide_sandbox_taskbar
    );
    for ext in ["zip", "exe"] {
        let source = fixture.source(ext);
        let (spec, staged) = std::thread::scope(|scope| {
            let stage = scope.spawn(|| fixture.stage(&source));
            exec.reached.recv_timeout(TIMEOUT).unwrap();
            let spec = fixture.current_spec();
            exec.release.send(()).unwrap();
            (spec, stage.join().unwrap().unwrap())
        });
        fixture
            .service
            .cancel_isolated_import(&staged.staging_id)
            .unwrap();
        assert!(matches!(
            (ext, spec.action),
            ("zip", LaunchAction::ExtractArchive { .. })
                | ("exe", LaunchAction::RunInstaller { .. })
        ));
        assert!(!spec.auto_hide_taskbar);
    }
}

#[test]
fn auxiliary_launch_validates_target_and_passes_guest_contract_without_changing_profile() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..Default::default()
    });
    let mut request = fixture.game_request();
    request.policy.launch_args = vec!["--windowed".into(), "profile name".into()];
    request.policy.memory_mb = Some(4096);
    let source = Path::new(&request.source_folder_path);
    fs::create_dir(source.join("Tools")).unwrap();
    fs::write(source.join("Tools/Config.EXE"), b"mock config").unwrap();
    fs::write(source.join("Tools/Config.txt"), b"not an executable").unwrap();
    fs::create_dir(source.join("Directory.exe")).unwrap();
    let game = fixture.service.import_game_folder(request).unwrap();
    let spec_path = fixture.vault.launch_spec_path(&game.game_id).unwrap();
    let service = &fixture.service;
    let outside = normalize_host_path(&fixture.root)
        .unwrap()
        .join("auxiliary-outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("Outside.exe"), b"mock outside game").unwrap();
    let junction = fixture
        .vault
        .game_dir(&game.game_id)
        .unwrap()
        .join("Junction");
    let output = std::process::Command::new("cmd")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    for (bad, expected) in [
        ("../outside.exe", "临时启动程序相对路径不合法"),
        ("C:/outside.exe", "临时启动程序相对路径不合法"),
        ("Tools/Config.txt", ".exe"),
        ("Tools/Missing.exe", "无法访问临时启动程序"),
        ("Directory.exe", "未找到有效的临时启动程序"),
        ("Junction/Outside.exe", "重解析点"),
    ] {
        let err = service
            .launch_game(&game.game_id, Some(bad.into()))
            .unwrap_err();
        assert!(err.contains(expected), "{err}");
        assert!(!spec_path.exists());
        assert!(fixture.mock.current.lock().unwrap().is_none());
    }
    fs::remove_dir(junction).unwrap();

    let auxiliary = "Tools/Config.EXE";
    service
        .launch_game(&game.game_id, Some(auxiliary.into()))
        .unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let spec: LaunchSpec = serde_json::from_slice(&fs::read(spec_path).unwrap()).unwrap();
    assert_eq!(spec.override_exe_relative_path.as_deref(), Some(auxiliary));
    assert_eq!(spec.launch_args, game.policy.launch_args);
    assert!(spec.capture_screenshots);
    assert!(matches!(
        spec.action,
        LaunchAction::RunGame { exe_relative_path, working_dir_relative: None, .. }
            if exe_relative_path == game.exe_relative_path
    ));
    assert_eq!(
        fixture
            .mock
            .current
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .1
            .memory_mb,
        Some(4096)
    );
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    assert_eq!(
        service.list_games().unwrap()[0].exe_relative_path,
        "Game.exe"
    );
}

#[test]
fn session_persists_diagnostics_and_a_write_failure_does_not_block_settlement() {
    let summary = RunDiagnosticsSummary {
        pe_arch: Some("x64".into()),
        fonts_loaded_count: 3,
        exit_code: Some(0),
        ..Default::default()
    };
    for fail_write in [false, true] {
        let fixture = Fixture::new(MockProvider {
            diagnostics: Some(summary.clone()),
            ..Default::default()
        });
        let game = fixture.game();
        let service = &fixture.service;
        assert_eq!(
            service.get_last_run_diagnostics(&game.game_id).unwrap(),
            None
        );
        if fail_write {
            rusqlite::Connection::open(fixture.vault.db_path()).unwrap().execute_batch(
                "CREATE TRIGGER reject_diagnostics BEFORE UPDATE OF last_diagnostics_json ON games
                 BEGIN SELECT RAISE(ABORT, '诊断写入失败'); END;",
            ).unwrap();
        }
        service.launch_game(&game.game_id, None).unwrap();
        assert!(service.wait_for_session_idle(TIMEOUT));
        let expected = (!fail_write).then_some(summary.clone());
        assert_eq!(
            service.get_last_run_diagnostics(&game.game_id).unwrap(),
            expected
        );
        service
            .update_game_profile(UpdateGameProfileRequest {
                notes: Some(Some("档案修改后仍可读取诊断".into())),
                ..profile_update(&game.game_id)
            })
            .unwrap();
        assert_eq!(
            service.get_last_run_diagnostics(&game.game_id).unwrap(),
            expected
        );
        let db = VaultDb::open(fixture.vault.db_path()).unwrap();
        assert_eq!(
            db.list_play_sessions(&game.game_id).unwrap()[0].exit_status,
            "completed"
        );
        assert_eq!(db.list_snapshots(&game.game_id).unwrap().len(), 1);
    }
}

#[test]
fn installer_requires_successful_provider_and_current_receipt_before_promotion() {
    for (exec_code, receipt, failure) in [
        (1603, MockReceipt::Success, Some("1603")),
        (
            1,
            MockReceipt::Terminal(AgentLifecycleState::Completed, 0),
            Some("1"),
        ),
        (
            0,
            MockReceipt::Terminal(AgentLifecycleState::Completed, 1603),
            Some("1603"),
        ),
        (
            0,
            MockReceipt::Terminal(AgentLifecycleState::Failed, 1),
            Some("1"),
        ),
        (
            0,
            MockReceipt::Terminal(AgentLifecycleState::Failed, 3010),
            Some("3010"),
        ),
        (0, MockReceipt::Missing, Some("缺少")),
        (0, MockReceipt::WrongNonce, Some("session_nonce")),
        (0, MockReceipt::Success, None),
        (3010, MockReceipt::Success, None),
        (
            0,
            MockReceipt::Terminal(AgentLifecycleState::Completed, 3010),
            None,
        ),
    ] {
        let fixture = Fixture::new(MockProvider {
            exec_code,
            receipt,
            ..MockProvider::default()
        });
        let source = fixture.source("exe");
        let volume = fixture.root.join("Setup-1.bin");
        let unrelated = fixture.root.join("Setup-backup.bin");
        fs::write(&volume, b"volume").unwrap();
        fs::write(&unrelated, b"unrelated").unwrap();
        let staged = fixture.stage(&source);
        if let Some(expected) = failure {
            let err = staged.unwrap_err();
            assert!(err.contains(expected), "{err}");
            assert_eq!(fs::read(&source).unwrap(), b"mock source");
            assert!(fixture.service.list_games().unwrap().is_empty());
            assert!(
                fs::read_dir(fixture.vault.games_dir())
                    .unwrap()
                    .next()
                    .is_none()
            );
        } else {
            let staged = staged.unwrap();
            assert!(source.is_file());
            let metadata = fixture
                .vault
                .games_dir()
                .join(format!("_staging_{}", staged.staging_id))
                .join(".galvault_stage_meta.json");
            let meta: serde_json::Value =
                serde_json::from_slice(&fs::read(metadata).unwrap()).unwrap();
            assert_eq!(meta["copiedSourceFiles"].as_array().unwrap().len(), 3);
            let deletable = meta["deletableSourceFiles"].as_array().unwrap();
            assert_eq!(deletable.len(), 1);
            assert!(Path::new(deletable[0]["path"].as_str().unwrap()).ends_with("Setup.exe"));
            let result = fixture
                .service
                .finalize_isolated_import(FinalizeIsolatedImportRequest {
                    staging_id: staged.staging_id,
                    title: "安装测试".into(),
                    exe_relative_path: "Game.exe".into(),
                    policy: SandboxPolicy::default(),
                    tags: None,
                    cover_image_path: None,
                    detected_engine: None,
                    delete_original_source: true,
                })
                .unwrap();
            assert!(!source.exists());
            assert!(result.source_deleted);
            let profile = result.profile;
            assert!(
                fixture
                    .vault
                    .game_dir(&profile.game_id)
                    .unwrap()
                    .join("Game.exe")
                    .is_file()
            );
        }
        assert_eq!(fs::read(&volume).unwrap(), b"volume");
        assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated");
    }
}

#[test]
fn installer_cancel_and_unchecked_finalize_preserve_all_source_bytes() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..MockProvider::default()
    });
    let source = fixture.source("exe");
    let volume = fixture.root.join("Setup-1a.bin");
    let unrelated = fixture.root.join("Setup-data.bin");
    fs::write(&volume, b"volume").unwrap();
    fs::write(&unrelated, b"unrelated").unwrap();
    for cancel in [true, false] {
        let staged = std::thread::scope(|scope| {
            let stage = scope.spawn(|| fixture.stage(&source));
            exec.reached.recv_timeout(TIMEOUT).unwrap();
            let (_, config) = fixture.mock.current.lock().unwrap().clone().unwrap();
            let input = config
                .mapped_folders
                .iter()
                .find(|folder| folder.sandbox_folder == galvault_core::SANDBOX_INPUT_DIR)
                .unwrap();
            assert!(input.read_only);
            for original in [&source, &volume, &unrelated] {
                let copy = input.host_folder.join(original.file_name().unwrap());
                assert_ne!(&copy, original);
                assert_eq!(fs::read(copy).unwrap(), fs::read(original).unwrap());
            }
            exec.release.send(()).unwrap();
            stage.join().unwrap().unwrap()
        });
        if cancel {
            fixture
                .service
                .cancel_isolated_import(&staged.staging_id)
                .unwrap();
        } else {
            let mut req = finalize_request(staged.staging_id);
            req.delete_original_source = false;
            let result = fixture.service.finalize_isolated_import(req).unwrap();
            assert!(!result.source_deleted);
            assert!(result.source_delete_warning.is_none());
        }
        assert_eq!(fs::read(&source).unwrap(), b"mock source");
        assert_eq!(fs::read(&volume).unwrap(), b"volume");
        assert_eq!(fs::read(&unrelated).unwrap(), b"unrelated");
    }
}

#[test]
fn restarted_import_only_deletes_volumes_with_an_explicit_deletion_list() {
    let fixture = Fixture::new(MockProvider::default());
    let mut db = VaultDb::open_in_vault(&fixture.vault).unwrap();
    let seven_zip = fixture.vault.runtime_pack_dir().join("7zip");
    fs::create_dir(&seven_zip).unwrap();
    fs::write(seven_zip.join("7z.exe"), b"mock").unwrap();
    let first = fixture.root.join("Game.7z.001");
    let second = fixture.root.join("Game.7z.002");
    fs::write(&first, b"first").unwrap();
    fs::write(&second, b"second").unwrap();
    for legacy in [true, false] {
        let staged = fixture.stage(&second).unwrap();
        {
            let path = fixture
                .vault
                .games_dir()
                .join(format!("_staging_{}", staged.staging_id))
                .join(".galvault_stage_meta.json");
            let mut meta: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(meta["copiedSourceFiles"].as_array().unwrap().len(), 2);
            assert_eq!(meta["deletableSourceFiles"].as_array().unwrap().len(), 1);
            assert_eq!(meta["deletableSourceFiles"][0]["path"], meta["sourcePath"]);
            if legacy {
                meta.as_object_mut().unwrap().remove("deletableSourceFiles");
            } else {
                // 模拟曾把全部分卷授权删除的旧暂存。
                meta["deletableSourceFiles"] = meta["copiedSourceFiles"].clone();
            }
            fs::write(path, serde_json::to_vec(&meta).unwrap()).unwrap();
        }
        let result = IsolatedImportManager::new()
            .finalize_import(&fixture.vault, &mut db, finalize_request(staged.staging_id))
            .unwrap();
        if legacy {
            assert!(!result.source_deleted);
            assert!(result.source_delete_warning.unwrap().contains("已保留原包"));
            assert_eq!(fs::read(&first).unwrap(), b"first");
            assert_eq!(fs::read(&second).unwrap(), b"second");
        } else {
            assert!(result.source_deleted);
            assert!(result.source_delete_warning.is_none());
            assert_eq!(fs::read(&first).unwrap(), b"first");
            assert!(!second.exists());
        }
    }
}

#[test]
fn idle_vault_switch_releases_old_lock_only_after_success() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let original = service.get_app_settings().unwrap();
    let config_path = service.settings_store.settings_file_path();
    let original_bytes = fs::read(&config_path).unwrap();
    let settings_for = |root: &Path| AppSettings {
        vault_path: root.to_string_lossy().into_owned(),
        theme_mode: "light".into(),
        ..original.clone()
    };
    let reopen = |settings: &AppSettings, config: &str| {
        let store = SettingsStore::new(fixture.root.join(config));
        store.save(settings).unwrap();
        GalVaultService::new(
            store,
            Arc::new(MockProvider::default()),
            Arc::new(NoopSessionEventSink),
        )
    };
    let assert_locked = |settings: &AppSettings, config| {
        let Err(err) = reopen(settings, config) else {
            panic!("Vault 应仍被另一个服务锁定");
        };
        assert!(err.contains("已有 GalVault 实例占用"), "{err}");
    };

    let destination = settings_for(&fixture.root.join("new-vault"));
    let occupied = reopen(&destination, "occupied-config").unwrap();
    assert!(
        service
            .update_app_settings(destination.clone())
            .unwrap_err()
            .contains("已有 GalVault 实例占用")
    );
    assert_eq!(service.get_app_settings().unwrap(), original);
    assert_eq!(fs::read(&config_path).unwrap(), original_bytes);
    assert_locked(&original, "reopen-config");
    drop(occupied);

    let broken = settings_for(&fixture.root.join("broken-vault"));
    // 让 SQLite 路径指向目录，触发目标库打开失败。
    let broken_db = broken.vault_layout().unwrap().db_path();
    fs::create_dir_all(&broken_db).unwrap();
    assert!(service.update_app_settings(broken.clone()).is_err());
    assert_eq!(service.get_app_settings().unwrap(), original);
    assert_eq!(fs::read(&config_path).unwrap(), original_bytes);
    assert_locked(&original, "reopen-config");
    fs::remove_dir(&broken_db).unwrap();
    assert!(reopen(&broken, "broken-config").is_ok());

    let config_lock = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&config_path)
        .unwrap();
    assert!(
        service
            .update_app_settings(destination.clone())
            .unwrap_err()
            .contains("原子保存")
    );
    assert_eq!(fs::read(&config_path).unwrap(), original_bytes);
    assert_eq!(service.get_app_settings().unwrap(), original);
    assert!(reopen(&destination, "ready-but-unsaved-config").is_ok());
    drop(config_lock);

    let saved = service.update_app_settings(destination.clone()).unwrap();
    assert_eq!(service.get_app_settings().unwrap(), saved);
    assert_eq!(
        service.current_vault_layout().unwrap().root(),
        Path::new(&saved.vault_path)
    );
    assert!(reopen(&original, "reopen-config").is_ok());
    assert_locked(&destination, "occupied-config");
}

#[test]
fn pinned_vault_rejects_switch_before_creating_target_or_saving_settings() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let current = service.get_app_settings().unwrap();
    let config = service.settings_store.settings_file_path();
    let original = fs::read(&config).unwrap();
    let target = fixture.root.join("pinned-vault-rejected");
    let err = service
        .update_app_settings_with_override(
            AppSettings {
                vault_path: target.to_string_lossy().into_owned(),
                theme_mode: "light".into(),
                ..current.clone()
            },
            Some(&current.vault_path),
        )
        .unwrap_err();
    assert!(
        err.contains("GALVAULT_VAULT_PATH") && err.contains("固定"),
        "{err}"
    );
    assert!(!target.exists());
    assert_eq!(fs::read(config).unwrap(), original);
    assert_eq!(service.get_app_settings().unwrap(), current);

    let same_vault = format!("{}\\", current.vault_path.to_uppercase());
    let saved = service
        .update_app_settings_with_override(
            AppSettings {
                vault_path: same_vault,
                theme_mode: "light".into(),
                ..current.clone()
            },
            Some(&current.vault_path),
        )
        .unwrap();
    assert_eq!(saved.vault_path, current.vault_path);
    assert_eq!(saved.theme_mode, "light");
}

#[test]
fn power_guard_start_failure_is_visible_until_listening_resumes() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let reason = "创建隐藏电源监听窗口失败，模拟访问被拒绝";
    let result = crate::PowerGuard::start_with(Arc::clone(service), |_| Err(reason.into()));
    assert!(matches!(result, Err(ref err) if err == reason));
    let status = service.get_power_guard_status().unwrap();
    assert!(!status.listening);
    assert_eq!(status.last_error.as_deref(), Some(reason));
    assert_eq!(serde_json::to_value(status).unwrap()["lastError"], reason);
    assert!(service.get_app_settings().is_ok());
    service.set_power_guard_listening(true);
    let status = service.get_power_guard_status().unwrap();
    assert!(status.listening && status.last_error.is_none());
}

#[test]
fn slow_asset_read_allows_vault_switch_and_discards_old_generation_even_after_switch_back() {
    use crate::cover_archive::{VaultAssetKind, read_cover_asset};
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let original = service.get_app_settings().unwrap();
    let next = AppSettings {
        vault_path: fixture.root.join("other").to_string_lossy().into_owned(),
        ..original.clone()
    };
    let cover = fixture.vault.covers_dir().join("cover.png");
    let bytes = cover_png([1, 2, 3, 255]);
    fs::create_dir_all(cover.parent().unwrap()).unwrap();
    fs::write(&cover, &bytes).unwrap();
    for switch_back in [false, true] {
        let (pause, control) = gate();
        std::thread::scope(|scope| {
            let pending = scope.spawn(|| {
                service.read_vault_asset_with(&cover, |kind| {
                    assert!(matches!(kind, VaultAssetKind::Cover));
                    pause.block();
                    read_cover_asset(&cover)
                })
            });
            control.reached.recv_timeout(TIMEOUT).unwrap();
            // 在旧请求仍被阻塞时完成切换，若读盘持有切库锁，测试会超时。
            service.update_app_settings(next.clone()).unwrap();
            assert!(service.read_vault_asset(&cover).is_err());
            if switch_back {
                service.update_app_settings(original.clone()).unwrap();
            }
            control.release.send(()).unwrap();
            let error = pending.join().unwrap().unwrap_err();
            assert!(error.contains("已丢弃旧图"), "{error}");
        });
        if !switch_back {
            service.update_app_settings(original.clone()).unwrap();
        }
        assert_eq!(service.read_vault_asset(&cover).unwrap().0, bytes);
    }
    // 保存同库设置不应使正在读取的截图失效。
    let shot = fixture.vault.root().join("Screenshots/game/shot.png");
    fs::create_dir_all(shot.parent().unwrap()).unwrap();
    fs::write(&shot, &bytes).unwrap();
    let image = service
        .read_vault_asset_with(&shot, |kind| {
            assert!(matches!(kind, VaultAssetKind::Screenshot));
            service.update_app_settings(original)?;
            crate::screenshot_archive::read_screenshot_asset(&shot)
        })
        .unwrap();
    assert_eq!(image.0, bytes);
}

#[test]
fn vault_switch_updates_cover_access_and_recovers_target_sessions() {
    let fixture = Fixture::new(MockProvider::default());
    let mut target = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let original_settings = service.get_app_settings().unwrap();
    let target_settings = target.service.get_app_settings().unwrap();
    let import = |fixture: &Fixture| {
        let mut request = fixture.game_request();
        let source = Path::new(&request.source_folder_path).join("封面 1.png");
        fs::write(&source, cover_png([1, 2, 3, 255])).unwrap();
        request.cover_image_path = Some(source.to_string_lossy().into_owned());
        fixture.service.import_game_folder(request).unwrap()
    };
    let original = import(&fixture);
    let target_game = target.game();
    let legacy_cover = target.root.join("原有封面.png");
    let legacy_bytes = cover_png([4, 5, 6, 255]);
    fs::write(&legacy_cover, &legacy_bytes).unwrap();
    let mut db = VaultDb::open_in_vault(&target.vault).unwrap();
    db.update_cover_path(&target_game.game_id, &legacy_cover.to_string_lossy())
        .unwrap();
    db.insert_play_session(&PlaySessionRecord {
        session_id: "abandoned-target-session".into(),
        game_id: target_game.game_id.clone(),
        sandbox_id: "gone".into(),
        started_at: "2026-01-01T00:00:00Z".into(),
        ended_at: None,
        duration_seconds: 0,
        exit_status: "running".into(),
        exit_code: None,
    })
    .unwrap();
    drop(db);
    drop(std::mem::replace(&mut target.service, Arc::clone(service)));
    let original_cover = Path::new(original.cover_image_path.as_deref().unwrap());
    assert!(service.read_vault_asset(original_cover).is_ok());
    assert!(service.read_vault_asset(&legacy_cover).is_err());
    assert!(service.read_vault_asset(&fixture.vault.db_path()).is_err());
    service.update_app_settings(target_settings).unwrap();
    assert!(service.read_vault_asset(original_cover).is_err());
    let migrated = service.list_games().unwrap().pop().unwrap();
    let target_cover = Path::new(migrated.cover_image_path.as_deref().unwrap());
    assert_eq!(
        target_cover.parent(),
        Some(
            normalize_host_path(&target.vault.covers_dir())
                .unwrap()
                .as_path()
        )
    );
    assert_eq!(
        service.read_vault_asset(target_cover).unwrap().0,
        legacy_bytes
    );
    assert!(legacy_cover.is_file());
    let db = VaultDb::open_in_vault(&target.vault).unwrap();
    assert_eq!(
        db.list_play_sessions(&target_game.game_id).unwrap()[0].exit_status,
        "interrupted"
    );
    drop(db);
    service.update_app_settings(original_settings).unwrap();
    assert!(service.read_vault_asset(original_cover).is_ok());
    assert!(service.read_vault_asset(target_cover).is_err());
}

#[test]
fn moved_vault_recovers_local_covers_and_rejects_invalid_moved_candidates() {
    for case in ["归档", "旧命名", "内容被改", "无效魔数"] {
        let fixture = Fixture::new(MockProvider::default());
        let service = &fixture.service;
        let mut request = fixture.game_request();
        let source = Path::new(&request.source_folder_path).join("封面.png");
        let bytes = cover_png([2, 4, 8, 255]);
        fs::write(&source, &bytes).unwrap();
        request.cover_image_path = Some(source.to_string_lossy().into_owned());
        let game = service.import_game_folder(request).unwrap();
        let archived = Path::new(game.cover_image_path.as_deref().unwrap());
        let old = if case == "旧命名" {
            let legacy = archived.with_file_name("旧封面.png");
            fs::rename(archived, &legacy).unwrap();
            let mut db = VaultDb::open_if_exists(&fixture.vault).unwrap().unwrap();
            db.update_cover_path(&game.game_id, &legacy.to_string_lossy())
                .unwrap();
            legacy
        } else {
            archived.to_owned()
        };
        let moved = fixture.root.join("moved-vault");
        fs::rename(fixture.vault.root(), &moved).unwrap();
        let candidate = moved.join("Covers").join(old.file_name().unwrap());
        if case == "内容被改" {
            fs::write(&candidate, cover_png([9, 4, 8, 255])).unwrap();
        } else if case == "无效魔数" {
            fs::write(&candidate, b"invalid image").unwrap();
        }
        assert!(!old.exists());
        service
            .update_app_settings(AppSettings {
                vault_path: moved.to_string_lossy().into_owned(),
                ..service.get_app_settings().unwrap()
            })
            .unwrap();

        let loaded = service.list_games().unwrap().pop().unwrap();
        let path = Path::new(loaded.cover_image_path.as_deref().unwrap());
        if matches!(case, "归档" | "旧命名") {
            assert_eq!(
                path,
                normalize_host_path(&moved)
                    .unwrap()
                    .join("Covers")
                    .join(archived.file_name().unwrap()),
                "{case}"
            );
            assert_eq!(service.read_vault_asset(path).unwrap().0, bytes, "{case}");
            assert!(candidate.is_file());
        } else {
            assert_eq!(path, old, "{case}");
            assert_eq!(fs::read_dir(moved.join("Covers")).unwrap().count(), 1);
        }
    }
}

#[test]
fn sentinel_removes_only_preflighted_legacy_appdata_noise() {
    let fixture = Fixture::new(MockProvider::default());
    let id = fixture.game().game_id;
    let saves = fixture.vault.saves_dir(&id).unwrap();
    for relative in [
        "AppData_Roaming/Microsoft/Windows/Themes/TranscodedWallpaper",
        "AppData_Roaming/Microsoft/Windows/Themes/CachedFiles/CachedImage_1920_1080_POS4.jpg",
        "AppData_Roaming/Microsoft/Windows/Libraries/Pictures.library-ms",
        "AppData_Roaming/Microsoft/Windows/Start Menu/Programs/tool.LNK",
        "AppData_Roaming/Microsoft/Windows/SendTo/Desktop.lnk",
        "AppData_Roaming/Microsoft/Windows/Recent/old/Item.lnk",
        "AppData_Roaming/Microsoft/Windows/Network Shortcuts/share/Link.lnk",
        "AppData_Roaming/Microsoft/Windows/AccountPictures/picture.png",
        "AppData_Roaming/Microsoft/Internet Explorer/Quick Launch/Launch.lnk",
        "AppData_Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
        "AppData_Local/Microsoft/Windows/WebCache/V01res00001.jrs",
        "AppData_Local/Microsoft/Windows/WebCache/V010000000F.log",
        "AppData_Local/Microsoft/Windows/Explorer/thumbcache.db",
        "AppData_Local/Microsoft/Windows/Explorer/ICONCACHE_256.DB",
        "AppData_Local/Microsoft/Windows/Explorer/thumbcache_idx.db",
        "AppData_Local/Microsoft/Windows/INetCache/cache.dat",
        "AppData_Local/Microsoft/Windows/INetCache/Edge/Cache/Cache_Data/f_00001a",
        "AppData_Local/Microsoft/Windows/INetCookies/cookie.dat",
        "AppData_Local/Microsoft/Windows/Caches/cache.dat",
        "AppData_Local/Microsoft/Windows/Caches/CloudStore/settings.dat.LOG1",
        "AppData_Local/Microsoft/Windows/Caches/ConnectedDevicesPlatform/ActivitiesCache.db-wal",
        "AppData_Local/Microsoft/Windows/Caches/D3DSCache/0123456789abcdef0123456789abcdef.bin",
        "AppData_Local/Microsoft/Windows/Themes/wallpaper.jpg",
        "AppData_Local/Comms/UnistoreDB/store.jrs",
    ] {
        let path = saves.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, []).unwrap();
    }
    let libraries = saves.join("AppData_Roaming/Microsoft/Windows/Libraries");
    for path in [libraries.join("Pictures.library-ms"), libraries] {
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(path, permissions).unwrap();
    }
    let good = [
        "AppData_Roaming/MyElectronGame/save.json",
        "AppData_Roaming/.renpy/Microsoft/slot.sav",
        "AppData_Local/Diagnostics/slot.sav",
        "AppData_Local/pAcKaGeS/foo/bar.dat",
        "AppData_Local/Temp/save.dat",
        "AppData_Local/CEF/save.dat",
        "AppData_Local/CrashDumps/save.dat",
        "AppData_LocalLow/Microsoft/keep.dat",
    ];
    for relative in good {
        let path = saves.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"game").unwrap();
    }
    assert!(fixture.service.scan_game_sentinel(&id).unwrap().is_none());
    for relative in [
        "AppData_Roaming/Microsoft",
        "AppData_Local/Microsoft",
        "AppData_Local/Comms",
    ] {
        assert!(!saves.join(relative).try_exists().unwrap(), "{relative}");
    }
    for relative in good {
        assert_eq!(fs::read(saves.join(relative)).unwrap(), b"game");
    }
    assert!(
        fixture
            .service
            .list_security_alerts(Some(true))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        fixture.service.list_games().unwrap()[0].security_status,
        SecurityStatus::Clean
    );
}

#[test]
fn appdata_unknown_files_protect_each_tree_without_masking_alerts() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let saves = fixture.vault.saves_dir(&game.game_id).unwrap();
    let unknown = [
        "AppData_Roaming/Microsoft/Windows/Themes/slot.sav",
        "AppData_Roaming/Microsoft/Windows/Libraries/notes.txt",
        "AppData_Roaming/Microsoft/Windows/AccountPictures/player.png",
        "AppData_Local/Microsoft/Windows/Explorer/thumbcache_game.db",
        "AppData_Local/Microsoft/Windows/WebCache/slot.dat",
        "AppData_Local/Microsoft/Windows/Caches/CloudStore/profile.dat",
        "AppData_Local/Microsoft/Windows/INetCache/vendor/cache.dat",
        "AppData_Local/Comms/UnistoreDB/progress.jrs",
    ];
    for name in unknown {
        let file = saves.join(name);
        let parent = file.parent().unwrap();
        fs::create_dir_all(parent).unwrap();
        fs::write(parent.join("desktop.ini"), b"shell").unwrap();
        fs::write(&file, b"save").unwrap();
    }
    let library = saves.join("AppData_Roaming/Microsoft/Windows/Libraries/Pictures.library-ms");
    fs::write(&library, b"library").unwrap();
    let scan = crate::sentinel::cleanup_and_scan_game(&fixture.vault, &game, "now").unwrap();
    assert_eq!(scan.entries.len(), 1);
    assert_eq!(scan.entries[0].extension, "library-ms");
    assert_eq!(scan.cleanup_skips.len(), unknown.len());
    for name in unknown {
        assert!(
            scan.cleanup_skips.iter().any(|s| s.path == Path::new(name)
                && s.reason == crate::sentinel::SkipReason::UnknownFile),
            "{name}"
        );
        let file = saves.join(name);
        assert_eq!(fs::read(&file).unwrap(), b"save");
        assert_eq!(
            fs::read(file.with_file_name("desktop.ini")).unwrap(),
            b"shell"
        );
    }
    assert!(library.is_file());
}

#[test]
fn appdata_import_and_both_restores_scan_without_deleting_known_noise() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let id = fixture.game().game_id;
    let relative = "Microsoft/Windows/Explorer/thumbcache.db";
    let source = fixture.root.join("incoming.zip");
    save_zip(
        &source,
        &[(relative, b"cache"), ("Vendor/slot.sav", b"save")],
    );
    let result = service
        .import_external_save(ImportExternalSaveRequest {
            game_id: id.clone(),
            source_path: source,
            target_slot: ExternalSaveTargetSlot::AppDataLocal,
            replace_existing: true,
        })
        .unwrap();
    let cache = result.target_path.join(relative);
    let slot = result.target_path.join("Vendor/slot.sav");
    assert_eq!((result.imported_file_count, result.imported_bytes), (2, 9));
    assert_eq!(fs::read(&cache).unwrap(), b"cache");
    assert_eq!(fs::read(&slot).unwrap(), b"save");
    // 文件夹合并只统计本次覆盖的文件，保留上一轮 ZIP 内的存档。
    let folder = fixture.root.join("incoming");
    let file = folder.join(relative);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, b"new").unwrap();
    let merged = service
        .import_external_save(ImportExternalSaveRequest {
            game_id: id.clone(),
            source_path: folder,
            target_slot: ExternalSaveTargetSlot::AppDataLocal,
            replace_existing: false,
        })
        .unwrap();
    assert_eq!((merged.imported_file_count, merged.imported_bytes), (1, 3));
    assert_eq!(fs::read(&cache).unwrap(), b"new");
    assert_eq!(fs::read(&slot).unwrap(), b"save");
    let snap = service.create_manual_snapshot(&id, None).unwrap();
    fs::remove_file(&cache).unwrap();
    let restored = service.restore_snapshot(&id, &snap.snapshot_id).unwrap();
    assert_eq!(restored, snap);
    assert_eq!(fs::read(&cache).unwrap(), b"new");
    fs::remove_file(&cache).unwrap();
    service
        .rollback_alert_to_clean_snapshot(&id, Some(&snap.snapshot_id))
        .unwrap();
    assert_eq!(fs::read(&cache).unwrap(), b"new");
    assert!(service.scan_game_sentinel(&id).unwrap().is_none());
    assert!(!cache.exists());
    assert_eq!(fs::read(&slot).unwrap(), b"save");
}

#[test]
fn appdata_game_saves_survive_import_legacy_cleanup_scan_and_restore() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let id = fixture.game().game_id;
    let profile = fixture.vault.profile_dir(&id).unwrap();
    let saves = profile.join("Saves");
    let local = "Packages/MyUwpGame/LocalState/slot.sav";
    let roaming = "Microsoft/CustomGame/save.dat";
    for (slot, relative, data) in [
        (
            ExternalSaveTargetSlot::AppDataLocal,
            local,
            &b"uwp-save"[..],
        ),
        (
            ExternalSaveTargetSlot::AppDataRoaming,
            roaming,
            b"custom-save",
        ),
    ] {
        let source = fixture.root.join("incoming.zip");
        save_zip(&source, &[(relative, data)]);
        service
            .import_external_save(ImportExternalSaveRequest {
                game_id: id.clone(),
                source_path: source,
                target_slot: slot,
                replace_existing: false,
            })
            .unwrap();
    }
    let uwp = saves.join("AppData_Local").join(local);
    let custom = saves.join("AppData_Roaming").join(roaming);
    let assert_intact = || {
        assert_eq!(fs::read(&uwp).unwrap(), b"uwp-save");
        assert_eq!(fs::read(&custom).unwrap(), b"custom-save");
    };
    assert_intact();
    let windows = saves.join("AppData_Roaming/Microsoft/Windows");
    let comms = saves.join("AppData_Local/Comms");
    fs::create_dir_all(windows.join("Themes")).unwrap();
    fs::create_dir_all(comms.join("UnistoreDB")).unwrap();
    fs::write(comms.join("business.dat"), b"keep").unwrap();
    assert!(sanitize_legacy_windows_appdata_noise(&profile).is_empty());
    assert!(!windows.try_exists().unwrap());
    assert!(!comms.join("UnistoreDB").try_exists().unwrap());
    assert_eq!(fs::read(comms.join("business.dat")).unwrap(), b"keep");
    assert_intact();
    assert!(service.scan_game_sentinel(&id).unwrap().is_none());
    assert_intact();

    let snapshot = service.create_manual_snapshot(&id, None).unwrap();
    fs::write(&uwp, b"changed").unwrap();
    fs::write(&custom, b"changed").unwrap();
    service
        .restore_snapshot(&id, &snapshot.snapshot_id)
        .unwrap();
    assert_intact();
}

#[test]
fn appdata_preflight_preserves_entire_themes_tree_with_writable_hard_link() {
    let fixture = Fixture::new(MockProvider::default());
    let profile = fixture.vault.profile_dir(&fixture.game().game_id).unwrap();
    let windows = profile.join("Saves/AppData_Roaming/Microsoft/Windows");
    let themes = windows.join("Themes");
    fs::create_dir_all(&themes).unwrap();
    let original = profile.join("Saves/Documents/slot.sav");
    let link = themes.join("linked.dat");
    let wallpaper = themes.join("TranscodedWallpaper");
    fs::write(&original, b"original").unwrap();
    fs::hard_link(&original, &link).unwrap();
    assert!(!fs::metadata(&link).unwrap().permissions().readonly());
    fs::write(&wallpaper, b"wallpaper").unwrap();
    fs::create_dir(windows.join("Libraries")).unwrap();
    fs::write(windows.join("Libraries/Pictures.library-ms"), b"old").unwrap();

    let skips = sanitize_legacy_windows_appdata_noise(&profile);
    assert_eq!(skips.len(), 1);
    assert_eq!(skips[0].reason, crate::sentinel::SkipReason::HardLink);
    assert_eq!(
        skips[0].path,
        link.strip_prefix(profile.join("Saves")).unwrap()
    );
    assert_eq!(fs::read(&original).unwrap(), b"original");
    assert_eq!(fs::read(&link).unwrap(), b"original");
    assert_eq!(fs::read(wallpaper).unwrap(), b"wallpaper");
    assert!(!windows.join("Libraries").try_exists().unwrap());
}

#[test]
fn sentinel_preserves_whole_noise_tree_and_flags_every_non_whitelisted_path() {
    let extensions = galvault_core::model::SUSPICIOUS_SAVE_EXTENSIONS;
    assert_eq!(extensions.len(), 34);
    assert!(extensions.contains(&"library-ms") && extensions.contains(&"lnk"));
    for relative in [
        "AppData_Roaming/Microsoft/Windows/Themes/evil.exe",
        "AppData_Roaming/Microsoft/Windows/Libraries/evil.ps1",
        "AppData_Roaming/Microsoft/Windows/Themes/fake.library-ms",
        "AppData_Local/Packages/dropper.dll",
        "AppData_Local/Microsoft/Windows/Libraries/Pictures.library-ms",
        "AppData_Roaming/Microsoft/Windows/Libraries/nested/fake.library-ms",
        "AppData_Roaming/Microsoft/Windows/SendTo/nested/fake.lnk",
        "AppData_Roaming/Microsoft/Windows/RecentPlus/fake.lnk",
        "AppData_Roaming/Microsoft/Windows/Start Menu/setup.reg",
    ] {
        let fixture = Fixture::new(MockProvider::default());
        let id = fixture.game().game_id;
        let saves = fixture.vault.saves_dir(&id).unwrap();
        let suspicious = saves.join(relative);
        let marker = suspicious.parent().unwrap().join("a.dat");
        fs::create_dir_all(suspicious.parent().unwrap()).unwrap();
        fs::write(&marker, b"untouched").unwrap();
        let mut permissions = fs::metadata(&marker).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&marker, permissions).unwrap();
        fs::write(&suspicious, b"inert").unwrap();
        fs::create_dir_all(saves.join("AppData_Local/Comms/UnistoreDB")).unwrap();
        let alert = fixture.service.scan_game_sentinel(&id).unwrap().unwrap();
        assert_eq!(alert.entries.len(), 1);
        assert_eq!(alert.entries[0].relative_path, relative);
        assert_eq!(fs::read(&suspicious).unwrap(), b"inert");
        assert_eq!(fs::read(&marker).unwrap(), b"untouched");
        assert!(fs::metadata(&marker).unwrap().permissions().readonly());
        assert!(!saves.join("AppData_Local/Comms").exists());
        assert_eq!(
            fixture.service.list_games().unwrap()[0].security_status,
            SecurityStatus::SuspiciousAlert { count: 1 }
        );
    }
}

#[test]
fn appdata_over_depth_keeps_the_whole_tree_and_does_not_exempt_libraries_from_rescan() {
    let fixture = Fixture::new(MockProvider::default());
    let id = fixture.game().game_id;
    let saves = fixture.vault.saves_dir(&id).unwrap();
    let root = saves.join("AppData_Roaming/Microsoft");
    let library = "AppData_Roaming/Microsoft/Windows/Libraries/Pictures.library-ms";
    fs::create_dir_all(root.join("Windows/Libraries")).unwrap();
    fs::write(saves.join(library), b"legacy").unwrap();
    let mut deep = root.join("Windows/Libraries");
    for _ in 0..33 {
        deep.push("x");
    }
    fs::create_dir_all(&deep).unwrap();
    let alert = fixture.service.scan_game_sentinel(&id).unwrap().unwrap();
    assert_eq!(alert.entries[0].relative_path, library);
    assert_eq!(fs::read(saves.join(library)).unwrap(), b"legacy");
    fs::remove_dir(deep).unwrap();
    assert!(fixture.service.scan_game_sentinel(&id).unwrap().is_none());
    assert!(!root.exists());
    assert_eq!(
        fixture.service.list_games().unwrap()[0].security_status,
        SecurityStatus::Clean
    );
}

#[test]
fn appdata_preflight_never_follows_bucket_root_or_nested_junctions() {
    let fixture = Fixture::new(MockProvider::default());
    let id = fixture.game().game_id;
    let saves = fixture.vault.saves_dir(&id).unwrap();
    let vendor = saves.join("AppData_Roaming/MyElectronGame");
    fs::create_dir_all(vendor.join("Microsoft")).unwrap();
    fs::write(vendor.join("Microsoft/save.dat"), b"game").unwrap();
    fs::create_dir(vendor.join("Themes")).unwrap();
    fs::write(vendor.join("Themes/slot.sav"), b"keep").unwrap();
    let noise = saves.join("AppData_Roaming/Microsoft");
    fs::create_dir(&noise).unwrap();
    fs::write(noise.join("keep.dat"), b"keep").unwrap();
    fs::remove_dir(saves.join("AppData_Local")).unwrap();
    let links = [
        "AppData_Local",
        "AppData_Roaming/Packages",
        "AppData_Roaming/Microsoft/inner",
        "AppData_Roaming/Microsoft/Windows",
    ];
    for relative in links {
        create_save_junction(&saves.join(relative), &vendor);
    }
    let alert = fixture.service.scan_game_sentinel(&id).unwrap().unwrap();
    assert_eq!(alert.entries.len(), links.len());
    for relative in links {
        assert!(
            alert
                .entries
                .iter()
                .any(|e| e.relative_path == relative && e.extension == "reparse")
        );
        fs::remove_dir(saves.join(relative)).unwrap();
    }
    assert_eq!(fs::read(noise.join("keep.dat")).unwrap(), b"keep");
    assert_eq!(fs::read(vendor.join("Themes/slot.sav")).unwrap(), b"keep");
    assert_eq!(
        fs::read(vendor.join("Microsoft/save.dat")).unwrap(),
        b"game"
    );
}

#[test]
fn legacy_noise_is_checked_before_mount_and_again_before_exit_snapshot() {
    let (start_gate, start) = gate();
    let fixture = Fixture::new(MockProvider {
        start_gate: Some(start_gate),
        ..MockProvider::default()
    });
    let id = fixture.game().game_id;
    let saves = fixture.vault.saves_dir(&id).unwrap();
    let library = saves.join("AppData_Roaming/Microsoft/Windows/Libraries/Pictures.library-ms");
    let add_noise = || {
        fs::create_dir_all(library.parent().unwrap()).unwrap();
        fs::write(&library, b"fixture").unwrap();
    };
    add_noise();
    std::thread::scope(|scope| {
        let launch = scope.spawn(|| fixture.service.launch_game(&id, None));
        start.reached.recv_timeout(TIMEOUT).unwrap();
        assert!(!library.exists());
        add_noise();
        start.release.send(()).unwrap();
        launch.join().unwrap().unwrap();
    });
    assert!(fixture.service.wait_for_session_idle(TIMEOUT));
    assert!(!library.exists());
    assert!(
        fixture
            .service
            .list_security_alerts(Some(true))
            .unwrap()
            .is_empty()
    );
    assert_eq!(fixture.service.list_snapshots(&id).unwrap().len(), 1);
}

#[test]
fn manual_sentinel_scan_updates_library_profile_and_alerts() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let service = &fixture.service;
    let saves = fixture.vault.saves_dir(&game.game_id).unwrap();
    fs::write(saves.join("测试标记.cmd"), b"inert marker").unwrap();
    let alert = service.scan_game_sentinel(&game.game_id).unwrap().unwrap();
    assert_eq!(
        service.list_security_alerts(Some(false)).unwrap()[0].game_id,
        alert.game_id
    );
    let updated = service.list_games().unwrap().pop().unwrap();
    assert!(matches!(
        updated.security_status,
        SecurityStatus::SuspiciousAlert { .. }
    ));
}

#[test]
fn runtime_uninstall_preserves_locked_directory_and_initialization_cleans_pending_deletes() {
    use crate::runtime_pack::RuntimeVerificationState;

    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let module = RuntimeModuleId::RpgMakerXpRtp;
    let root = fixture.vault.runtime_pack_dir();
    let installed = root.join(module.subdir_name());
    fs::create_dir_all(&installed).unwrap();
    for name in ["first.dll", "second.dll"] {
        fs::write(installed.join(name), name).unwrap();
    }
    let locked = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .custom_flags(0x02000000)
        .open(&installed)
        .unwrap();
    let err = service.uninstall_runtime_module(module).unwrap_err();
    assert!(err.contains("移出正式目录"), "{err}");
    assert_eq!(fs::read(installed.join("first.dll")).unwrap(), b"first.dll");
    assert_eq!(
        fs::read(installed.join("second.dll")).unwrap(),
        b"second.dll"
    );
    drop(locked);

    let status = service.uninstall_runtime_module(module).unwrap();
    assert_eq!(
        status.verification_state,
        RuntimeVerificationState::NotInstalled
    );
    assert!(!installed.exists());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);

    let pending = root.join(format!(".uninstall-{}", Uuid::new_v4()));
    let unrelated = root.join(".uninstall-文档");
    fs::create_dir(&pending).unwrap();
    fs::create_dir(&unrelated).unwrap();
    fs::write(pending.join("剩余.dll"), b"inert marker").unwrap();
    service.prepare_existing_vault(&fixture.vault).unwrap();
    assert!(!pending.exists());
    assert!(unrelated.exists());
    let actual = service
        .list_runtime_pack_status()
        .unwrap()
        .into_iter()
        .find(|status| status.module_id == module)
        .unwrap();
    assert_eq!(
        actual.verification_state,
        RuntimeVerificationState::NotInstalled
    );
}

fn profile_update(game_id: &str) -> UpdateGameProfileRequest {
    UpdateGameProfileRequest {
        game_id: game_id.into(),
        ..Default::default()
    }
}

#[test]
fn running_and_settling_block_startup_policy_changes_but_allow_metadata() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let game = fixture.game();
    let lease = service
        .coordinator
        .reserve(SandboxTaskKind::Game, Some(&game.game_id))
        .unwrap();
    let policy_request = UpdateGameProfileRequest {
        policy: Some(SandboxPolicyUpdate {
            network_mode: Some(NetworkMode::Enabled),
            ..Default::default()
        }),
        ..profile_update(&game.game_id)
    };
    lease.running();
    for policy in [
        policy_request.policy.clone().unwrap(),
        SandboxPolicyUpdate {
            launch_args: Some(vec!["--windowed".into()]),
            ..Default::default()
        },
        SandboxPolicyUpdate {
            memory_mb: Some(Some(4096)),
            ..Default::default()
        },
        SandboxPolicyUpdate {
            local_save_subdirs: Some(vec!["Save".into()]),
            ..Default::default()
        },
    ] {
        assert!(
            service
                .update_game_profile(UpdateGameProfileRequest {
                    policy: Some(policy),
                    ..profile_update(&game.game_id)
                })
                .unwrap_err()
                .contains("需重启沙盒")
        );
    }
    let metadata = service
        .update_game_profile(UpdateGameProfileRequest {
            play_status: Some(PlayStatus::Playing),
            notes: Some(Some("运行中仍可保存".into())),
            ..profile_update(&game.game_id)
        })
        .unwrap();
    assert_eq!(metadata.play_status, PlayStatus::Playing);
    assert_eq!(metadata.notes.as_deref(), Some("运行中仍可保存"));
    assert_eq!(metadata.policy, game.policy);
    lease.settling();
    assert!(
        service
            .update_game_profile(policy_request.clone())
            .unwrap_err()
            .contains("需重启沙盒")
    );
    let update = service
        .update_game_profile(UpdateGameProfileRequest {
            title: Some("修改标题".into()),
            policy: Some(SandboxPolicyUpdate {
                auto_snapshot_on_exit: Some(false),
                ..Default::default()
            }),
            ..profile_update(&game.game_id)
        })
        .unwrap();
    assert_eq!(update.title, "修改标题");
    assert!(!update.policy.auto_snapshot_on_exit);
    assert_eq!(update.policy.network_mode, game.policy.network_mode);
    drop(lease);
    assert_eq!(
        service.update_game_profile(policy_request).unwrap().policy,
        SandboxPolicy {
            network_mode: NetworkMode::Enabled,
            ..update.policy
        }
    );
}

#[test]
fn selected_main_exe_overrides_updater_during_import_and_profile_edit() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let mut request = fixture.game_request();
    let root = PathBuf::from(&request.source_folder_path);
    fs::remove_file(root.join("Game.exe")).unwrap();
    for file in [
        "Updater/Update.exe",
        "Updater/resources/app.asar",
        "Updater/LICENSE.electron.txt",
        "Disc/Game/Game.exe",
        "Disc/Game/nw.dll",
        "Disc/Other/Other.exe",
        "Disc/Other/resources/app.asar",
        "Disc/Other/LICENSE.electron.txt",
    ] {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"fixture").unwrap();
    }
    let scan = service
        .scan_folder_candidates(&request.source_folder_path)
        .unwrap();
    assert_eq!(
        Path::new(&scan.exe_candidates[0]),
        Path::new("Disc/Game/Game.exe")
    );
    assert!(scan.engine_detection.is_none());
    request.exe_relative_path = "Disc/Other/Other.exe".into();
    let game = service.import_game_folder(request).unwrap();
    assert_eq!(game.detected_engine, Some(GameEngineKind::Electron));
    let updated = service
        .update_game_profile(UpdateGameProfileRequest {
            exe_relative_path: Some("Disc/Game/Game.exe".into()),
            ..profile_update(&game.game_id)
        })
        .unwrap();
    assert_eq!(updated.detected_engine, None);
    assert_eq!(service.list_games().unwrap()[0].detected_engine, None);
}

#[test]
fn folder_scan_and_import_use_the_requested_root_each_time() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let mut request = fixture.game_request();
    let original = PathBuf::from(&request.source_folder_path);
    fs::write(original.join("data.xp3"), b"engine marker").unwrap();
    let other = fixture.root.join("另一目录");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("Other.exe"), "另一目录").unwrap();
    fs::write(other.join("UnityPlayer.dll"), b"engine marker").unwrap();
    for bad in [
        "  ",
        "relative",
        fixture.root.join("missing").to_str().unwrap(),
    ] {
        assert!(service.scan_folder_candidates(bad).is_err());
        let mut invalid = request.clone();
        invalid.source_folder_path = bad.into();
        assert!(service.import_game_folder(invalid).is_err());
    }
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            service
                .scan_folder_candidates(&request.source_folder_path)
                .unwrap()
        });
        let second = service
            .scan_folder_candidates(other.to_str().unwrap())
            .unwrap();
        (first.join().unwrap(), second)
    });
    assert_eq!(first.exe_candidates, ["Game.exe"]);
    assert_eq!(second.exe_candidates, ["Other.exe"]);
    assert_eq!(
        first.engine_detection.unwrap().engine,
        GameEngineKind::Kirikiri
    );
    assert_eq!(
        second.engine_detection.as_ref().unwrap().engine,
        GameEngineKind::Unity
    );
    assert_eq!(
        serde_json::to_value(&second).unwrap()["engineDetection"]["engine"],
        "unity"
    );
    assert_eq!(
        Path::new(&second.folder_path),
        normalize_host_path(&other).unwrap()
    );
    request.source_folder_path = second.folder_path;
    assert!(
        service
            .import_game_folder(request.clone())
            .unwrap_err()
            .contains("未找到指定的主程序")
    );
    assert!(service.list_games().unwrap().is_empty());
    assert!(original.join("Game.exe").is_file());
    request.exe_relative_path = "Other.exe".into();
    let imported = service.import_game_folder(request).unwrap();
    assert_eq!(imported.exe_relative_path, "Other.exe");
    assert_eq!(imported.detected_engine, Some(GameEngineKind::Unity));

    let explicit = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: original.to_string_lossy().into_owned(),
            title: "显式指定引擎".into(),
            exe_relative_path: "Game.exe".into(),
            storage_mode: "managedInVault".into(),
            policy: SandboxPolicy::default(),
            tags: None,
            cover_image_path: None,
            detected_engine: Some(GameEngineKind::Godot),
        })
        .unwrap();
    let games = service.list_games().unwrap();
    assert_eq!(explicit.detected_engine, Some(GameEngineKind::Godot));
    assert!(games.contains(&explicit));
    assert!(games.contains(&imported));
}

#[test]
fn service_continues_isolated_import_and_excludes_cancel_and_finalize_during_relay() {
    let (exec_gate, control) = gate();
    let fixture = Fixture::new(MockProvider {
        stage_nested_zip: true,
        exec_gate: Some(exec_gate),
        ..Default::default()
    });
    let source = fixture.source("zip");
    let service = &fixture.service;
    let staged = std::thread::scope(|scope| {
        let first = scope.spawn(|| fixture.stage(&source));
        control.reached.recv_timeout(TIMEOUT).unwrap();
        control.release.send(()).unwrap();
        let first = first.join().unwrap().unwrap();
        assert!(first.exe_candidates.is_empty());
        let candidate = &first.nested_archive_candidates[0];
        let request = ContinueIsolatedImportRequest {
            staging_id: first.staging_id.clone(),
            relative_path: candidate.relative_path.clone(),
            action_kind: candidate.kind,
            password: None,
            installer_args: vec![],
        };
        let relay = scope.spawn(move || service.continue_isolated_import(request));
        control.reached.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(service.coordinator.operation_count(), 1);
        assert!(service.cancel_isolated_import(&first.staging_id).is_err());
        assert!(
            service
                .finalize_isolated_import(finalize_request(first.staging_id.clone()))
                .is_err()
        );
        control.release.send(()).unwrap();
        let next = relay.join().unwrap().unwrap();
        assert_eq!(next.staging_id, first.staging_id);
        assert_eq!(next.relay_depth, 1);
        assert_eq!(next.exe_candidates, ["Game.exe"]);
        assert!(next.nested_archive_candidates.is_empty());
        next
    });
    assert_eq!(service.coordinator.operation_count(), 0);
    assert_eq!(fixture.mock.setup_calls.load(Ordering::Relaxed), 2);
    let result = service
        .finalize_isolated_import(finalize_request(staged.staging_id))
        .unwrap();
    assert!(result.source_deleted);
    assert!(!source.exists());
    assert!(service.list_games().unwrap().contains(&result.profile));
}

#[test]
fn relay_backup_survives_orphan_cleanup_and_recovers_on_next_relay() {
    let fixture = Fixture::new(MockProvider {
        stage_nested_zip: true,
        ..Default::default()
    });
    let source = fixture.source("zip");
    let first = fixture.stage(&source).unwrap();
    let stage_dir = fixture
        .vault
        .games_dir()
        .join(format!("_staging_{}", first.staging_id));
    let backup_dir = fixture
        .vault
        .games_dir()
        .join(format!("_relay_backup_{}_abcdef012345", first.staging_id));
    // 模拟接力切换发生双重改名失败后，原暂存滞留在受保护备份路径。
    fs::rename(&stage_dir, &backup_dir).unwrap();
    assert!(!stage_dir.exists() && backup_dir.is_dir());

    let cleanup = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!(cleanup.removed_count, 0);
    assert!(
        backup_dir.is_dir(),
        "受保护接力备份绝不可被孤立暂存清理误删"
    );

    let candidate = &first.nested_archive_candidates[0];
    let next = fixture
        .service
        .continue_isolated_import(ContinueIsolatedImportRequest {
            staging_id: first.staging_id.clone(),
            relative_path: candidate.relative_path.clone(),
            action_kind: candidate.kind,
            password: None,
            installer_args: vec![],
        })
        .unwrap();
    assert_eq!(next.relay_depth, 1);
    assert_eq!(next.exe_candidates, ["Game.exe"]);
    assert!(!backup_dir.exists());
    assert!(stage_dir.is_dir());
}

#[test]
fn staging_reports_engine_and_finalize_resolves_legacy_or_explicit_request() {
    let fixture = Fixture::new(MockProvider {
        stage_kirikiri: true,
        ..Default::default()
    });
    for engine in [None, Some(GameEngineKind::Godot)] {
        let staged = fixture.stage(&fixture.source("msi")).unwrap();
        assert_eq!(
            staged.engine_detection.as_ref().unwrap().engine,
            GameEngineKind::Kirikiri
        );
        assert_eq!(
            serde_json::to_value(&staged).unwrap()["engineDetection"]["engine"],
            "kirikiri"
        );
        let mut request = serde_json::json!({
            "stagingId": staged.staging_id,
            "title": "暂存引擎测试",
            "exeRelativePath": "Game.exe"
        });
        if let Some(engine) = engine {
            request["detectedEngine"] = serde_json::to_value(engine).unwrap();
        }
        let finalized = fixture
            .service
            .finalize_isolated_import(serde_json::from_value(request).unwrap())
            .unwrap();
        assert_eq!(
            finalized.profile.detected_engine,
            engine.or(Some(GameEngineKind::Kirikiri))
        );
        assert!(
            fixture
                .service
                .list_games()
                .unwrap()
                .contains(&finalized.profile)
        );
    }
}

#[test]
fn profile_updates_preserve_omitted_fields_and_validate_new_values() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let update = |mut request: serde_json::Value| {
        request["gameId"] = serde_json::json!(game.game_id);
        fixture
            .service
            .update_game_profile(serde_json::from_value(request).unwrap())
    };
    let notes = "记".repeat(2000);
    let stored = update(serde_json::json!({
        "playStatus": "completed",
        "notes": notes,
        "policy": {
            "launchArgs": ["--windowed"],
            "memoryMb": 4096,
            "localSaveSubdirs": ["Save"]
        }
    }))
    .unwrap();
    assert_eq!(stored.play_status, PlayStatus::Completed);
    assert_eq!(stored.notes.as_deref(), Some(notes.as_str()));
    assert_eq!(stored.policy.launch_args, ["--windowed"]);
    assert_eq!(stored.policy.memory_mb, Some(4096));
    assert_eq!(stored.policy.local_save_subdirs, ["Save"]);
    assert_eq!(
        stored.policy.game_dir_read_only,
        game.policy.game_dir_read_only
    );
    for (invalid, field) in [
        (serde_json::json!({"notes": "记".repeat(2001)}), "2000"),
        (
            serde_json::json!({"policy": {"launchArgs": ["bad\narg"]}}),
            "launch_args",
        ),
        (
            serde_json::json!({"policy": {"memoryMb": 1024}}),
            "memory_mb",
        ),
        (
            serde_json::json!({"policy": {"localSaveSubdirs": ["../Save"]}}),
            "../Save",
        ),
    ] {
        let err = update(invalid).unwrap_err();
        assert!(err.contains(field), "{err}");
    }
    assert_eq!(
        fixture.service.list_games().unwrap(),
        std::slice::from_ref(&stored)
    );
    let legacy = update(serde_json::json!({
        "title": "新标题",
        "policy": {"gpuMode": "softwareOnly"}
    }))
    .unwrap();
    assert_eq!(legacy.play_status, stored.play_status);
    assert_eq!(legacy.notes, stored.notes);
    assert_eq!(
        legacy.policy,
        SandboxPolicy {
            gpu_mode: GpuMode::SoftwareOnly,
            ..stored.policy
        }
    );
    for clear in [
        serde_json::json!(""),
        serde_json::json!(" \t\r\n　"),
        serde_json::Value::Null,
    ] {
        update(serde_json::json!({"notes": "待清空"})).unwrap();
        assert_eq!(
            update(serde_json::json!({"notes": clear})).unwrap().notes,
            None
        );
    }
    let cleared = update(serde_json::json!({
        "policy": {"memoryMb": null, "launchArgs": [], "localSaveSubdirs": []}
    }))
    .unwrap();
    assert_eq!(cleared.policy.memory_mb, None);
    assert!(cleared.policy.launch_args.is_empty());
    assert!(cleared.policy.local_save_subdirs.is_empty());
    assert_eq!(fixture.service.list_games().unwrap(), [cleared]);
}

fn cover_png(color: [u8; 4]) -> Vec<u8> {
    crate::pe_icon::encode_rgba_png_deflate(1, 1, &color).unwrap()
}

#[test]
fn managed_cover_is_archived_before_move_and_replacement_cleans_previous_cover() {
    let fixture = Fixture::new(MockProvider::default());
    let mut request = fixture.game_request();
    let source = PathBuf::from(&request.source_folder_path).join("cover.png");
    request.cover_image_path = Some(source.to_string_lossy().into_owned());
    fs::write(&source, b"not an image").unwrap();
    assert!(
        fixture
            .service
            .import_game_folder(request.clone())
            .unwrap_err()
            .contains("文件头")
    );
    assert!(source.is_file());
    assert_eq!(fs::read_dir(fixture.vault.covers_dir()).unwrap().count(), 0);
    let old_bytes = cover_png([3, 4, 5, 255]);
    fs::write(&source, &old_bytes).unwrap();
    let game = fixture.service.import_game_folder(request).unwrap();
    assert!(!source.exists());
    let old = PathBuf::from(game.cover_image_path.unwrap());
    assert_eq!(old.parent(), Some(fixture.vault.covers_dir().as_path()));
    assert_eq!(fs::read(&old).unwrap(), old_bytes);

    let external = fixture.root.join("external.jpg");
    let update = || UpdateGameProfileRequest {
        cover_image_path: Some(external.to_string_lossy().into_owned()),
        ..profile_update(&game.game_id)
    };
    fs::write(&external, &old_bytes).unwrap();
    let unchanged = fixture.service.update_game_profile(update()).unwrap();
    assert_eq!(
        Path::new(unchanged.cover_image_path.as_deref().unwrap()),
        old
    );
    let new_bytes = cover_png([5, 4, 3, 255]);
    fs::write(&external, &new_bytes).unwrap();
    let replaced = fixture.service.update_game_profile(update()).unwrap();
    let new = Path::new(replaced.cover_image_path.as_deref().unwrap());
    assert_ne!(new, old);
    assert!(!old.exists());
    assert_eq!(fs::read(new).unwrap(), new_bytes);
    assert_eq!(new.extension().unwrap(), "png");
    fixture.service.remove_game(&game.game_id, false).unwrap();
    assert!(!new.exists());
    assert!(external.exists());
}

#[test]
fn ordinary_rollback_rejects_pollution_then_rescans_and_resolves_alerts() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let game = fixture.game();
    let game_id = &game.game_id;
    let saves = fixture.vault.saves_dir(game_id).unwrap().join("Documents");
    let registry = fixture.vault.registry_dir(game_id).unwrap();
    let save = saves.join("save.dat");
    fs::write(&save, b"historical save").unwrap();
    fs::write(
        registry.join("game_hkcu.reg"),
        b"Windows Registry Editor Version 5.00\n",
    )
    .unwrap();
    let clean = service
        .create_manual_snapshot(game_id, Some("干净快照".into()))
        .unwrap();
    fs::write(&save, b"live save").unwrap();
    let suspicious_reg = registry.join("unapproved.reg");
    let suspicious_script = saves.join("unexpected.cmd");
    for (path, entry, id) in [
        (&suspicious_reg, "Registry/unapproved.reg", "legacy_reg"),
        (
            &suspicious_script,
            "Saves/Documents/unexpected.cmd",
            "legacy_script",
        ),
    ] {
        fs::write(path, b"inert marker").unwrap();
        let before = service.list_snapshots(game_id).unwrap();
        let err = service
            .create_manual_snapshot(game_id, Some("异常快照".into()))
            .unwrap_err();
        assert!(err.contains("恢复预检") && err.contains(entry), "{err}");
        assert_eq!(service.list_snapshots(game_id).unwrap(), before);

        // 新入口已拒绝异常内容。另造摘要正确的旧库记录，继续检验正式回滚的独立防线。
        let mut dirty = SnapshotMeta {
            snapshot_id: id.into(),
            file_name: format!("{id}.zip"),
            note: Some("旧版异常快照".into()),
            ..clean.clone()
        };
        let archive = snapshot_path(&fixture, &dirty);
        save_zip(
            &archive,
            &[
                ("Saves/Documents/save.dat", b"historical save"),
                (entry, b"inert marker"),
            ],
        );
        dirty.size_bytes = fs::metadata(&archive).unwrap().len();
        VaultDb::open_in_vault(&fixture.vault)
            .unwrap()
            .insert_snapshot_with_sha256(&dirty, &compute_file_sha256(&archive).unwrap())
            .unwrap();
        service.scan_game_sentinel(game_id).unwrap().unwrap();
        let err = service
            .restore_snapshot(game_id, &dirty.snapshot_id)
            .unwrap_err();
        assert!(err.contains("拒绝回滚") && err.contains(entry), "{err}");
        assert_eq!(fs::read(&save).unwrap(), b"live save");
        assert!(path.is_file());
        fs::remove_file(path).unwrap();
    }
    fs::write(&suspicious_script, b"inert marker").unwrap();
    service
        .restore_snapshot(game_id, &clean.snapshot_id)
        .unwrap();
    assert_eq!(fs::read(&save).unwrap(), b"historical save");
    assert!(!suspicious_script.exists());
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    assert_eq!(
        service.list_games().unwrap()[0].security_status,
        SecurityStatus::Clean
    );

    fs::write(&suspicious_script, b"inert marker").unwrap();
    service.scan_game_sentinel(game_id).unwrap().unwrap();
    let restored = service
        .rollback_alert_to_clean_snapshot(game_id, None)
        .unwrap();
    assert_eq!(restored.restored_snapshot.snapshot_id, clean.snapshot_id);
    assert_eq!(
        restored.updated_profile.security_status,
        SecurityStatus::Clean
    );
}

#[test]
fn same_vault_reopen_waits_for_first_service_before_interrupting_sessions() {
    let mut fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    db.insert_play_session(&PlaySessionRecord {
        session_id: "abandoned-session".into(),
        game_id: game.game_id.clone(),
        sandbox_id: "gone".into(),
        started_at: "2026-01-01T00:00:00Z".into(),
        ended_at: None,
        duration_seconds: 0,
        exit_status: "running".into(),
        exit_code: None,
    })
    .unwrap();
    drop(db);
    let db = VaultDb::open(fixture.vault.db_path()).unwrap();
    assert_eq!(
        db.list_play_sessions(&game.game_id).unwrap()[0].exit_status,
        "running"
    );
    let alias_settings = SettingsStore::new(fixture.root.join("alias-config"));
    alias_settings
        .save(&AppSettings {
            vault_path: fixture.vault.root().to_string_lossy().to_ascii_uppercase(),
            ..AppSettings::default()
        })
        .unwrap();
    let reopen = || {
        GalVaultService::new(
            alias_settings.clone(),
            Arc::new(MockProvider::default()),
            Arc::new(NoopSessionEventSink),
        )
    };
    let Err(err) = reopen() else {
        panic!("同一 Vault 的第二个服务必须被拒绝");
    };
    assert!(err.contains("已有 GalVault 实例占用"), "{err}");
    assert_eq!(
        db.list_play_sessions(&game.game_id).unwrap()[0].exit_status,
        "running"
    );
    let independent = Fixture::new(MockProvider::default());
    assert_ne!(independent.vault.root(), fixture.vault.root());
    assert!(
        independent
            .service
            .update_app_settings(AppSettings {
                vault_path: fixture.vault.root().to_string_lossy().into_owned(),
                ..AppSettings::default()
            })
            .unwrap_err()
            .contains("已有 GalVault 实例占用")
    );
    drop(std::mem::replace(
        &mut fixture.service,
        Arc::clone(&independent.service),
    ));
    let restarted = reopen().unwrap();
    let sessions = db.list_play_sessions(&game.game_id).unwrap();
    let session = &sessions[0];
    assert_eq!(session.exit_status, "interrupted");
    assert!(
        session
            .ended_at
            .as_ref()
            .is_some_and(|ended_at| ended_at >= &session.started_at)
    );
    assert_eq!(restarted.list_games().unwrap()[0].total_play_seconds, 0);
}

#[test]
fn manual_snapshot_reservation_blocks_same_game_launch_until_snapshot_finishes() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let service = &fixture.service;
    let db_guard = service.db_write_lock.lock().unwrap();
    std::thread::scope(|scope| {
        let snapshot = scope.spawn(|| service.create_manual_snapshot(&game.game_id, None));
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if service.reserve_game_operation(&game.game_id).is_err() {
                break;
            }
            if Instant::now() >= deadline {
                drop(db_guard);
                panic!("手动快照未取得独占操作");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let launch = service.launch_game(&game.game_id, None);
        drop(db_guard);
        assert!(launch.unwrap_err().contains("独占操作"));
        snapshot.join().unwrap().unwrap();
    });
    assert!(service.wait_for_session_idle(Duration::ZERO));
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn assert_game_operations_blocked(service: &GalVaultService, game_id: &str) {
    let snapshot_id = "8eb52ab0-a2ef-4b73-b927-993233a7ec5f";
    for error in [
        service.remove_game(game_id, true).unwrap_err(),
        service.create_manual_snapshot(game_id, None).unwrap_err(),
        service.restore_snapshot(game_id, snapshot_id).unwrap_err(),
        service.delete_snapshot(game_id, snapshot_id).unwrap_err(),
        service
            .export_game_snapshot(game_id, None, "unused.zip".to_string())
            .unwrap_err(),
        service
            .export_game_snapshot(
                game_id,
                Some(snapshot_id.to_string()),
                "unused.zip".to_string(),
            )
            .unwrap_err(),
        service
            .import_external_save(ImportExternalSaveRequest {
                game_id: game_id.to_string(),
                source_path: PathBuf::from("unused"),
                target_slot: ExternalSaveTargetSlot::Documents,
                replace_existing: false,
            })
            .unwrap_err(),
        service
            .quarantine_shred_suspicious_files(game_id)
            .unwrap_err(),
        service
            .rollback_alert_to_clean_snapshot(game_id, None)
            .unwrap_err(),
    ] {
        assert!(error.contains("独占操作"), "{error}");
    }
}

fn game_with_local_saves(fixture: &Fixture, subdirs: &[&str]) -> GameProfile {
    let mut req = fixture.game_request();
    req.policy.game_dir_read_only = false;
    req.policy.local_save_subdirs = subdirs.iter().map(|sub| sub.to_string()).collect();
    fixture.service.import_game_folder(req).unwrap()
}

#[test]
fn sentinel_keeps_conflicting_paths_across_roots_in_alerts_and_shred_results() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let profile = fixture.vault.profile_dir(id).unwrap();
    let local = fixture.vault.game_dir(id).unwrap().join("Slots/evil.exe");
    let paths = [
        profile.join("Saves/evil.exe"),
        profile.join("Saves/Registry/evil.exe"),
        profile.join("Saves/Saves/Registry/evil.exe"),
        profile.join("Registry/evil.exe"),
        profile.join("Saves/Screenshots/a.exe"),
        profile.join("Screenshots/a.exe"),
        profile.join("Saves/GameLocal/Slots/evil.exe"),
        local,
    ];
    for path in &paths {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"fixture").unwrap();
    }
    let mut expected = [
        "evil.exe",
        "Saves/Registry/evil.exe",
        "Saves/Saves/Registry/evil.exe",
        "Registry/evil.exe",
        "Saves/Screenshots/a.exe",
        "Screenshots/a.exe",
        "Saves/GameLocal/Slots/evil.exe",
        "GameLocal/Slots/evil.exe",
    ];
    expected.sort();
    let alert = fixture.service.scan_game_sentinel(id).unwrap().unwrap();
    let mut labels: Vec<_> = alert
        .entries
        .iter()
        .map(|e| e.relative_path.as_str())
        .collect();
    labels.sort();
    assert_eq!(labels, expected);
    let mut removed = fixture
        .service
        .quarantine_shred_suspicious_files(id)
        .unwrap()
        .shredded_files;
    removed.sort();
    assert_eq!(removed, expected);
    assert!(paths.iter().all(|path| !path.try_exists().unwrap()));
}

#[test]
fn nested_local_save_declarations_report_and_shred_each_object_once() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots", "Slots/Nested"]);
    let id = &game.game_id;
    let local = fixture.vault.game_dir(id).unwrap().join("Slots/Nested");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("bad.exe"), b"bad").unwrap();
    let alert = fixture.service.scan_game_sentinel(id).unwrap().unwrap();
    assert_eq!(alert.entries.len(), 1);
    let label = "GameLocal/Slots/Nested/bad.exe";
    assert_eq!(alert.entries[0].relative_path, label);
    let result = fixture
        .service
        .quarantine_shred_suspicious_files(id)
        .unwrap();
    assert_eq!(result.shredded_files, [label]);
    assert!(!local.join("bad.exe").exists());
}

#[test]
fn nested_local_junction_is_shredded_once_in_either_declaration_order() {
    for order in [["Slots/Nested", "Slots"], ["Slots", "Slots/Nested"]] {
        let fixture = Fixture::new(MockProvider::default());
        let game = game_with_local_saves(&fixture, &order);
        let id = &game.game_id;
        let slots = fixture.vault.game_dir(id).unwrap().join("Slots");
        let link = slots.join("Nested");
        let outside = fixture.root.join("outside");
        fs::create_dir(&slots).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("untouched.exe"), b"outside").unwrap();
        create_save_junction(&link, &outside);

        let alert = fixture.service.scan_game_sentinel(id).unwrap().unwrap();
        let label = "GameLocal/Slots/Nested";
        assert_eq!(alert.entries.len(), 1);
        assert_eq!(alert.entries[0].relative_path, label);
        assert_eq!(alert.entries[0].extension, "reparse");
        let result = fixture
            .service
            .quarantine_shred_suspicious_files(id)
            .unwrap();
        assert_eq!(result.shredded_files, [label]);
        assert_eq!(
            fs::symlink_metadata(&link).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(slots.is_dir());
        assert_eq!(fs::read(outside.join("untouched.exe")).unwrap(), b"outside");
        assert!(fixture.service.scan_game_sentinel(id).unwrap().is_none());
    }
}

#[test]
fn partial_shred_reports_removed_paths_and_retains_locked_alert() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let first = fixture.vault.saves_dir(id).unwrap().join("removed.exe");
    let local = fixture.vault.game_dir(id).unwrap().join("Slots");
    fs::create_dir_all(&local).unwrap();
    let last = local.join("locked.exe");
    fs::write(&first, b"remove").unwrap();
    fs::write(&last, b"locked").unwrap();
    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&last)
        .unwrap();
    let err = fixture
        .service
        .quarantine_shred_suspicious_files(id)
        .unwrap_err();
    drop(lock);
    for part in ["已清理", "removed.exe", "locked.exe", "失败"] {
        assert!(err.contains(part), "{err}");
    }
    assert!(!first.exists());
    assert_eq!(fs::read(last).unwrap(), b"locked");
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts[0].entries.len(), 1);
    assert_eq!(
        alerts[0].entries[0].relative_path,
        "GameLocal/Slots/locked.exe"
    );
}

#[test]
fn sentinel_keeps_abnormal_directories_and_reports_their_paths_after_shredding() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let local = fixture.vault.game_dir(id).unwrap().join("Slots");
    let inbox = fixture.vault.profile_screenshots_dir(id).unwrap();
    let directories = [local.join("archive.exe"), inbox.join("photos")];
    for dir in &directories {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("keep.sav"), b"save").unwrap();
    }
    fs::write(local.join("bad.exe"), b"fixture").unwrap();
    let err = fixture
        .service
        .quarantine_shred_suspicious_files(id)
        .unwrap_err();
    for part in [
        "异常目录",
        "人工核查",
        "GameLocal/Slots/archive.exe",
        "Screenshots/photos",
        "已清理",
        "GameLocal/Slots/bad.exe",
    ] {
        assert!(err.contains(part), "{err}");
    }
    assert!(!err.contains("占用"), "{err}");
    assert!(!local.join("bad.exe").exists());
    for dir in directories {
        assert_eq!(fs::read(dir.join("keep.sav")).unwrap(), b"save");
    }
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts[0].entries.len(), 2);
}

fn save_zip(path: &Path, entries: &[(&str, &[u8])]) {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(fs::File::create(path).unwrap());
    for (name, bytes) in entries {
        zip.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(bytes).unwrap();
    }
    zip.finish().unwrap();
}

#[test]
fn offline_rtp_alternatives_are_sanitized_and_stay_unverified_after_recheck() {
    use crate::runtime_pack::{
        RECEIPT_FILE_NAME, RuntimeInstallOrigin, RuntimeModuleReceipt, RuntimeVerificationState,
    };

    for ext in ["zip", "exe", "msi"] {
        let fixture = Fixture::new(MockProvider::default());
        let source = fixture.source(ext);
        if ext == "zip" {
            save_zip(&source, &[("Setup.exe", b"offline RTP")]);
        }
        let status = fixture.runtime(&source).unwrap();
        assert!(status.installed && !status.requires_manual_import);
        assert_eq!(
            status.official_source_url,
            "https://rpgmakerofficial.com/support/rtp/"
        );
        assert_eq!(
            status.verification_state,
            RuntimeVerificationState::UnverifiedLocal
        );
        assert_ne!(
            status.installed_source_sha256,
            status.manifest_expected_sha256
        );
        assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 1);
        let root = fixture
            .vault
            .runtime_pack_dir()
            .join(status.module_id.subdir_name());
        assert!(root.join("Graphics/Windowskins/001-Blue01.png").is_file());
        assert!(root.join("Audio/Theme.ogg").is_file());
        assert!(!root.join("unins000.exe").exists() && !root.join("install.cmd").exists());
        let receipt: RuntimeModuleReceipt =
            serde_json::from_slice(&fs::read(root.join(RECEIPT_FILE_NAME)).unwrap()).unwrap();
        assert_eq!(receipt.origin, RuntimeInstallOrigin::LocalImportUnverified);
        assert_eq!(
            fixture
                .service
                .verify_runtime_module(status.module_id)
                .unwrap(),
            status
        );
    }
}

#[test]
fn active_game_rejects_zip_publication_without_disturbing_installed_files() {
    use crate::runtime_pack::{
        PackageFetcher, RECEIPT_FILE_NAME, compute_file_sha256_hex, load_embedded_manifest,
    };
    struct LocalZip(PathBuf);
    impl PackageFetcher for LocalZip {
        fn fetch_to_path(&self, _: &str, dest: &Path) -> Result<u64, String> {
            fs::copy(&self.0, dest).map_err(|e| format!("复制测试包失败：{e}"))
        }
    }
    let (pause, control) = gate();
    let mut fixture = Fixture::new(MockProvider {
        exec_gate: Some(pause),
        ..Default::default()
    });
    let game = fixture.game();
    let id = RuntimeModuleId::NotoCjkJpFonts;
    let name = "NotoSansCJKjp-Regular.otf";
    let zip = fixture.root.join("fonts.zip");
    let configure = |service: &mut GalVaultService, bytes: &[u8]| {
        save_zip(&zip, &[(name, bytes)]);
        let mut manifest = load_embedded_manifest().unwrap();
        let entry = manifest
            .modules
            .iter_mut()
            .find(|entry| entry.module_id == id)
            .unwrap();
        entry.expected_sha256 = Some(compute_file_sha256_hex(&zip).unwrap());
        service.runtime_pack_manager = RuntimePackManager::with_fetcher_and_manifest(
            manifest,
            Arc::new(LocalZip(zip.clone())),
        )
        .unwrap()
        .with_coordinator(service.coordinator.clone());
    };
    let service = Arc::get_mut(&mut fixture.service).unwrap();
    configure(service, b"old");
    service.download_runtime_module(id).unwrap();
    let installed = fixture.vault.runtime_pack_dir().join(id.subdir_name());
    let receipt = installed.join(RECEIPT_FILE_NAME);
    let old_receipt = fs::read(&receipt).unwrap();
    configure(service, b"new");
    let service = &fixture.service;
    service.launch_game(&game.game_id, None).unwrap();
    control.reached.recv_timeout(TIMEOUT).unwrap();
    for result in [
        service.download_runtime_module(id),
        service.import_local_runtime_package(id, &zip.to_string_lossy()),
    ] {
        let err = result.unwrap_err();
        assert!(err.contains("发布") && err.contains("游戏会话"), "{err}");
        assert_eq!(fs::read(installed.join(name)).unwrap(), b"old");
        assert_eq!(fs::read(&receipt).unwrap(), old_receipt);
    }
    control.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    service.download_runtime_module(id).unwrap();
    assert_eq!(fs::read(installed.join(name)).unwrap(), b"new");
}

fn zip_files(path: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(fs::File::open(path).unwrap()).unwrap();
    (0..archive.len())
        .map(|index| {
            let mut entry = archive.by_index(index).unwrap();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            (entry.name().to_owned(), bytes)
        })
        .collect()
}

fn snapshot_path(fixture: &Fixture, snap: &SnapshotMeta) -> PathBuf {
    fixture
        .vault
        .game_snapshots_dir(&snap.game_id)
        .unwrap()
        .join(&snap.file_name)
}

fn create_save_junction(link: &Path, target: &Path) {
    let output = std::process::Command::new("cmd.exe")
        .args(["/D", "/C", "mklink", "/J"])
        .arg(normalize_host_path(link).unwrap())
        .arg(normalize_host_path(target).unwrap())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

fn no_save_staging(parent: &Path) {
    assert!(
        fs::read_dir(parent).unwrap().all(|entry| {
            let name = entry.unwrap().file_name();
            !name.to_string_lossy().starts_with("_save_")
                && !name.to_string_lossy().starts_with("_export_")
        }),
        "{parent:?}"
    );
}

#[test]
fn local_save_snapshot_roundtrip_restores_profile_and_clears_dirty_local_files() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(
        &fixture,
        &["User/Slots", r"User\Slots\Nested", "Empty", "Missing"],
    );
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    let slots = root.join("User/Slots");
    let profile = fixture.vault.profile_dir(id).unwrap();
    let save = profile.join("Saves/Documents/profile.sav");
    let registry = profile.join("Registry/game_hkcu.reg");
    fs::create_dir_all(slots.join("Nested")).unwrap();
    fs::create_dir(root.join("Empty")).unwrap();
    fs::write(slots.join("slot.sav"), b"original").unwrap();
    fs::write(slots.join("Nested/second.sav"), b"nested").unwrap();
    fs::write(&save, b"profile original").unwrap();
    fs::write(&registry, b"registry original").unwrap();
    let snap = fixture.service.create_manual_snapshot(id, None).unwrap();
    let files = zip_files(&snapshot_path(&fixture, &snap));
    assert_eq!(files["GameLocal/User/Slots/slot.sav"], b"original");
    assert_eq!(files["GameLocal/User/Slots/Nested/second.sav"], b"nested");
    assert_eq!(files["Saves/Documents/profile.sav"], b"profile original");
    assert_eq!(files["Registry/game_hkcu.reg"], b"registry original");
    assert!(files.contains_key("GameLocal/Empty/"));
    assert!(
        files
            .keys()
            .all(|name| !name.contains("Missing") && !name.contains('\\'))
    );

    fs::write(&save, b"new profile").unwrap();
    fs::write(&registry, b"new registry").unwrap();
    fs::write(slots.join("slot.sav"), b"new local").unwrap();
    fs::write(slots.join("unwanted.exe"), b"fixture only").unwrap();
    fs::write(root.join("Empty/new.sav"), b"new save").unwrap();
    fs::create_dir(root.join("Missing")).unwrap();
    fs::write(root.join("Missing/new.sav"), b"created after snapshot").unwrap();
    let alert = fixture.service.scan_game_sentinel(id).unwrap().unwrap();
    assert!(format!("{alert:?}").contains("GameLocal/User/Slots/unwanted.exe"));

    fixture
        .service
        .restore_snapshot(id, &snap.snapshot_id)
        .unwrap();
    assert_eq!(fs::read(save).unwrap(), b"profile original");
    assert_eq!(fs::read(registry).unwrap(), b"registry original");
    assert_eq!(fs::read(slots.join("slot.sav")).unwrap(), b"original");
    assert_eq!(
        fs::read(slots.join("Nested/second.sav")).unwrap(),
        b"nested"
    );
    assert!(!slots.join("unwanted.exe").exists());
    assert_eq!(fs::read_dir(root.join("Empty")).unwrap().count(), 0);
    assert!(!root.join("Missing").exists());
    assert_eq!(fs::read(root.join("Game.exe")).unwrap(), b"mock game");
    assert!(
        fixture
            .service
            .list_security_alerts(Some(true))
            .unwrap()
            .is_empty()
    );
    no_save_staging(&root);
    no_save_staging(&fixture.vault.profiles_dir());
}

#[test]
fn snapshot_with_missing_external_game_root_preserves_local_saves_on_restore() {
    let fixture = Fixture::new(MockProvider::default());
    let mut req = fixture.game_request();
    req.storage_mode = "externalReference".into();
    req.policy.game_dir_read_only = false;
    req.policy.local_save_subdirs = vec!["Slots".into()];
    let root = PathBuf::from(&req.source_folder_path);
    let game = fixture.service.import_game_folder(req).unwrap();
    let slot = root.join("Slots/state.sav");
    fs::create_dir(root.join("Slots")).unwrap();
    fs::write(&slot, b"external save").unwrap();
    let profile_save = fixture
        .vault
        .saves_dir(&game.game_id)
        .unwrap()
        .join("Documents/state.sav");
    fs::write(&profile_save, b"snapshot save").unwrap();

    let moved = fixture.root.join("game-unavailable");
    fs::rename(&root, &moved).unwrap();
    let snapshot = fixture
        .service
        .create_manual_snapshot(&game.game_id, None)
        .unwrap();
    fs::rename(&moved, &root).unwrap();
    fs::write(&profile_save, b"later save").unwrap();
    fixture
        .service
        .restore_snapshot(&game.game_id, &snapshot.snapshot_id)
        .unwrap();
    assert_eq!(fs::read(slot).unwrap(), b"external save");
    assert_eq!(fs::read(profile_save).unwrap(), b"snapshot save");
}

#[test]
fn local_save_auto_snapshot_and_exit_sentinel_are_wired_to_the_session() {
    for dirty in [false, true] {
        let fixture = Fixture::new(MockProvider::default());
        let game = game_with_local_saves(&fixture, &["Slots"]);
        let id = &game.game_id;
        let root = fixture.vault.game_dir(id).unwrap();
        fs::create_dir(root.join("Slots")).unwrap();
        fs::write(root.join("Slots/state.sav"), b"auto save").unwrap();
        if dirty {
            fs::write(root.join("Slots/abnormal.ps1"), b"fixture only").unwrap();
        }
        fixture.service.launch_game(id, None).unwrap();
        assert!(fixture.service.wait_for_session_idle(TIMEOUT));
        let snaps = fixture.service.list_snapshots(id).unwrap();
        if dirty {
            assert!(snaps.is_empty());
            let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
            assert_eq!(alerts.len(), 1);
            assert!(format!("{alerts:?}").contains("GameLocal/Slots/abnormal.ps1"));
        } else {
            assert_eq!(snaps.len(), 1);
            assert_eq!(snaps[0].kind, SnapshotKind::Auto);
            assert_eq!(
                zip_files(&snapshot_path(&fixture, &snaps[0]))["GameLocal/Slots/state.sav"],
                b"auto save"
            );
        }
    }
}

#[test]
fn game_local_rollback_rejects_out_of_scope_dirty_and_readonly_archives() {
    let fixture = Fixture::new(MockProvider::default());
    let mut game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    fs::create_dir(root.join("Slots")).unwrap();
    fs::write(root.join("Slots/live.sav"), b"current save").unwrap();
    let profile_save = fixture
        .vault
        .saves_dir(id)
        .unwrap()
        .join("Documents/live.sav");
    fs::write(&profile_save, b"current profile").unwrap();
    let valid = fixture.service.create_manual_snapshot(id, None).unwrap();
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    for (tag, entry, expected) in [
        (
            "traversal",
            "GameLocal/Slots/../outside.sav",
            "路径安全防御",
        ),
        ("undeclared", "GameLocal/Other/state.sav", "已声明"),
        ("dirty", "GameLocal/Slots/payload.exe", "可疑"),
    ] {
        let snap = SnapshotMeta {
            snapshot_id: format!("checkpoint_{tag}"),
            file_name: format!("checkpoint_{tag}.zip"),
            ..valid.clone()
        };
        let path = snapshot_path(&fixture, &snap);
        save_zip(
            &path,
            &[
                ("Saves/Documents/live.sav", b"different"),
                (entry, b"fixture only"),
            ],
        );
        db.insert_snapshot_with_sha256(&snap, &compute_file_sha256(&path).unwrap())
            .unwrap();
        let err = fixture
            .service
            .restore_snapshot(id, &snap.snapshot_id)
            .unwrap_err();
        assert!(err.contains(expected), "{err}");
    }
    let linked = SnapshotMeta {
        snapshot_id: "checkpoint_link".to_string(),
        file_name: "checkpoint_link.zip".to_string(),
        ..valid.clone()
    };
    let path = snapshot_path(&fixture, &linked);
    let mut zip = zip::ZipWriter::new(fs::File::create(&path).unwrap());
    zip.add_symlink(
        "GameLocal/Slots/link.sav",
        "live.sav",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.finish().unwrap();
    db.insert_snapshot_with_sha256(&linked, &compute_file_sha256(&path).unwrap())
        .unwrap();
    assert!(
        fixture
            .service
            .restore_snapshot(id, &linked.snapshot_id)
            .unwrap_err()
            .contains("重解析点")
    );

    game.policy.game_dir_read_only = true;
    db.update_game(&game).unwrap();
    let err = fixture
        .service
        .restore_snapshot(id, &valid.snapshot_id)
        .unwrap_err();
    assert!(err.contains("先关闭本体只读"), "{err}");
    assert!(
        fixture
            .service
            .rollback_alert_to_clean_snapshot(id, None)
            .unwrap_err()
            .contains("先关闭本体只读")
    );
    assert_eq!(fs::read(profile_save).unwrap(), b"current profile");
    assert_eq!(
        fs::read(root.join("Slots/live.sav")).unwrap(),
        b"current save"
    );
    assert!(!root.join("outside.sav").exists() && !root.join("Other").exists());
    no_save_staging(&fixture.vault.profiles_dir());
    no_save_staging(&root);
}

#[test]
fn game_local_junctions_are_reported_and_block_snapshot_creation_and_restore() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["User/Slots"]);
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    let slots = root.join("User/Slots");
    fs::create_dir_all(&slots).unwrap();
    fs::write(slots.join("live.sav"), b"current save").unwrap();
    let snapshot = fixture.service.create_manual_snapshot(id, None).unwrap();
    let outside = fixture.root.join("untouched");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("outside.sav"), b"outside").unwrap();
    create_save_junction(&slots.join("InnerLink"), &outside);
    let alert = fixture.service.scan_game_sentinel(id).unwrap().unwrap();
    assert!(format!("{alert:?}").contains("GameLocal/User/Slots/InnerLink"));
    assert!(
        fixture
            .service
            .create_manual_snapshot(id, None)
            .unwrap_err()
            .contains("重解析点")
    );
    fs::remove_dir(slots.join("InnerLink")).unwrap();
    fs::rename(root.join("User"), root.join("Original")).unwrap();
    create_save_junction(&root.join("User"), &outside);
    assert!(fixture.service.scan_game_sentinel(id).unwrap().is_some());
    assert!(
        fixture
            .service
            .create_manual_snapshot(id, None)
            .unwrap_err()
            .contains("重解析点")
    );
    assert!(
        fixture
            .service
            .restore_snapshot(id, &snapshot.snapshot_id)
            .unwrap_err()
            .contains("重解析点")
    );
    assert_eq!(
        fs::read(root.join("Original/Slots/live.sav")).unwrap(),
        b"current save"
    );
    assert_eq!(fs::read(outside.join("outside.sav")).unwrap(), b"outside");
    fs::remove_dir(root.join("User")).unwrap();
    no_save_staging(&root);
}

#[test]
fn legacy_snapshot_export_checks_crc_paths_and_cleanliness_before_replacing_output() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let snap = fixture.service.create_manual_snapshot(id, None).unwrap();
    rusqlite::Connection::open(fixture.vault.db_path())
        .unwrap()
        .execute(
            "UPDATE snapshots SET sha256 = '' WHERE snapshot_id = ?1",
            [&snap.snapshot_id],
        )
        .unwrap();
    let source = snapshot_path(&fixture, &snap);
    let output = fixture.root.join("备份.zip");
    fs::write(&output, b"previous").unwrap();
    let export = || {
        fixture.service.export_game_snapshot(
            id,
            Some(snap.snapshot_id.clone()),
            output.to_string_lossy().into_owned(),
        )
    };
    for name in [
        "Saves/../outside.sav",
        "Saves/Documents/unsafe.cmd",
        "Other/slot.sav",
    ] {
        save_zip(&source, &[(name, b"data")]);
        assert!(export().is_err(), "{name}");
        assert_eq!(fs::read(&output).unwrap(), b"previous");
    }
    save_zip(&source, &[("Saves/Documents/slot.sav", b"contents")]);
    let good = fs::read(&source).unwrap();
    let mut damaged = good.clone();
    // 仅损坏中央目录中的 CRC，文件头、路径与大小仍然正常。
    let central = damaged.windows(4).position(|s| s == b"PK\x01\x02").unwrap();
    damaged[central + 16] ^= 1;
    fs::write(&source, damaged).unwrap();
    assert!(export().is_err());
    assert_eq!(fs::read(&output).unwrap(), b"previous");
    fs::write(&source, &good).unwrap();
    export().unwrap();
    assert_eq!(fs::read(output).unwrap(), good);
}

#[test]
fn snapshot_list_defers_legacy_migration_during_exclusive_operation_and_settlement() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let game = fixture.game();
    let id = &game.game_id;
    let snap = service.create_manual_snapshot(id, None).unwrap();
    let target = snapshot_path(&fixture, &snap);
    let legacy = fixture.vault.legacy_game_snapshots_dir(id).unwrap();
    fs::create_dir_all(&legacy).unwrap();
    let source = legacy.join(&snap.file_name);
    fs::rename(&target, &source).unwrap();
    let check_busy = || {
        assert_eq!(
            service.list_snapshots(id).unwrap(),
            std::slice::from_ref(&snap)
        );
        assert!(source.is_file() && !target.exists());
    };
    let operation = service.reserve_game_operation(id).unwrap();
    check_busy();
    drop(operation);
    let lease = service
        .coordinator
        .reserve(SandboxTaskKind::Game, Some(id))
        .unwrap();
    lease.running();
    check_busy();
    lease.settling();
    check_busy();
    drop(lease);
    assert_eq!(service.list_snapshots(id).unwrap(), [snap]);
    assert!(target.is_file() && !source.exists());
}

#[test]
fn snapshot_export_overwrites_atomically_and_live_export_creates_no_history() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    fs::create_dir(root.join("Slots")).unwrap();
    let local = root.join("Slots/slot.sav");
    let profile = fixture.vault.profile_dir(id).unwrap();
    let save = profile.join("Saves/Documents/slot.sav");
    fs::write(&local, b"old local").unwrap();
    fs::write(&save, b"old profile").unwrap();
    let snap = fixture.service.create_manual_snapshot(id, None).unwrap();
    let path = fixture.root.join("output.ZIP");
    let path_arg = path.to_string_lossy().into_owned();
    fs::write(&path, b"existing file").unwrap();
    let result = fixture
        .service
        .export_game_snapshot(id, Some(snap.snapshot_id.clone()), path_arg.clone())
        .unwrap();
    assert_eq!(result.snapshot_id, Some(snap.snapshot_id.clone()));
    let stored_bytes = fs::read(snapshot_path(&fixture, &snap)).unwrap();
    assert_eq!(fs::read(&path).unwrap(), stored_bytes);
    assert_eq!(result.size_bytes, stored_bytes.len() as u64);
    assert_eq!(
        normalize_host_path(&result.dest_zip_path).unwrap(),
        normalize_host_path(&path).unwrap()
    );

    fs::write(&local, b"live local").unwrap();
    fs::write(&save, b"live profile").unwrap();
    fs::write(profile.join("Registry/game_hkcu.reg"), b"live registry").unwrap();
    let live = fixture
        .service
        .export_game_snapshot(id, None, path_arg.clone())
        .unwrap();
    assert_eq!(live.snapshot_id, None);
    assert_eq!(live.size_bytes, fs::metadata(&path).unwrap().len());
    let files = zip_files(&path);
    assert_eq!(files["GameLocal/Slots/slot.sav"], b"live local");
    assert_eq!(files["Saves/Documents/slot.sav"], b"live profile");
    assert_eq!(files["Registry/game_hkcu.reg"], b"live registry");
    assert_eq!(
        fixture.service.list_snapshots(id).unwrap(),
        vec![snap.clone()]
    );

    let other = fixture.game();
    for (game_id, snapshot_id) in [
        (other.game_id.as_str(), snap.snapshot_id),
        (id.as_str(), "missing_snapshot".to_string()),
    ] {
        let err = fixture
            .service
            .export_game_snapshot(game_id, Some(snapshot_id), path_arg.clone())
            .unwrap_err();
        assert!(err.contains("未找到"), "{err}");
    }
    assert_eq!(zip_files(&path), files);
    let protected = fixture.vault.root().join("internal.zip");
    assert!(
        fixture
            .service
            .export_game_snapshot(id, None, protected.to_string_lossy().into_owned())
            .unwrap_err()
            .contains("保险库内部")
    );
    assert!(!protected.exists());
    no_save_staging(&fixture.root);
}

#[test]
fn snapshot_export_rejects_reparse_paths_and_preserves_existing_output_on_failure() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let saved = fixture.service.create_manual_snapshot(id, None).unwrap();
    let output = fixture.root.join("output.zip");
    fs::write(&output, b"existing").unwrap();
    let outside = fixture.root.join("other");
    fs::create_dir(&outside).unwrap();
    let parent_link = fixture.root.join("parent-link");
    let target_link = fixture.root.join("target-link.zip");
    create_save_junction(&parent_link, &outside);
    create_save_junction(&target_link, &outside);
    for path in [parent_link.join("output.zip"), target_link.clone()] {
        let err = fixture
            .service
            .export_game_snapshot(id, None, path.to_string_lossy().into_owned())
            .unwrap_err();
        assert!(err.contains("重解析点"), "{err}");
    }
    fs::remove_dir(parent_link).unwrap();
    fs::remove_dir(target_link).unwrap();
    assert_eq!(fs::read_dir(outside).unwrap().count(), 0);

    fs::write(snapshot_path(&fixture, &saved), b"changed snapshot").unwrap();
    let err = fixture
        .service
        .export_game_snapshot(
            id,
            Some(saved.snapshot_id),
            output.to_string_lossy().into_owned(),
        )
        .unwrap_err();
    assert!(err.contains("SHA-256"), "{err}");
    assert_eq!(fs::read(output).unwrap(), b"existing");
    no_save_staging(&fixture.root);
}

#[test]
fn external_save_import_maps_standard_slots_and_declared_local_subdirs() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Player/Slots"]);
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    let saves = fixture.vault.saves_dir(id).unwrap();
    let folder = fixture.root.join("incoming");
    fs::create_dir_all(folder.join("nested")).unwrap();
    fs::write(folder.join("nested/state.sav"), b"from folder").unwrap();
    let zip = fixture.root.join("incoming.zip");
    save_zip(&zip, &[("nested/state.sav", b"from zip")]);
    let local_slot = || ExternalSaveTargetSlot::LocalSaveSubdir {
        relative_path: r"PLAYER\Slots".to_string(),
    };
    let mut imported = 0;
    for (slot, target, is_local) in [
        (
            ExternalSaveTargetSlot::AppDataRoaming,
            saves.join("AppData_Roaming"),
            false,
        ),
        (
            ExternalSaveTargetSlot::AppDataLocal,
            saves.join("AppData_Local"),
            false,
        ),
        (
            ExternalSaveTargetSlot::AppDataLocalLow,
            saves.join("AppData_LocalLow"),
            false,
        ),
        (
            ExternalSaveTargetSlot::Documents,
            saves.join("Documents"),
            false,
        ),
        (
            ExternalSaveTargetSlot::SavedGames,
            saves.join("SavedGames"),
            false,
        ),
        (local_slot(), root.join("Player/Slots"), true),
    ] {
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("keep.sav"), b"before import").unwrap();
        for (source, data, replace) in [
            (&folder, &b"from folder"[..], false),
            (&zip, &b"from zip"[..], true),
        ] {
            let result = fixture
                .service
                .import_external_save(ImportExternalSaveRequest {
                    game_id: id.clone(),
                    source_path: source.clone(),
                    target_slot: slot.clone(),
                    replace_existing: replace,
                })
                .unwrap();
            imported += 1;
            assert_eq!(result.imported_file_count, 1);
            assert_eq!(result.imported_bytes, data.len() as u64);
            assert_eq!(
                normalize_host_path(&result.target_path).unwrap(),
                normalize_host_path(&target).unwrap()
            );
            assert_eq!(fs::read(target.join("nested/state.sav")).unwrap(), data);
            assert_eq!(target.join("keep.sav").exists(), !replace);

            let snapshots = fixture.service.list_snapshots(id).unwrap();
            assert_eq!(snapshots.len(), imported);
            let backup = snapshots
                .iter()
                .find(|snap| snap.snapshot_id == result.backup_snapshot_id)
                .unwrap();
            assert_eq!(backup.note.as_deref(), Some("导入外部存档前自动备份"));
            assert_eq!(backup.kind, SnapshotKind::Manual);
            let backup_files = zip_files(&snapshot_path(&fixture, backup));
            let slot_path = if is_local {
                "GameLocal/Player/Slots".to_string()
            } else {
                format!("Saves/{}", target.file_name().unwrap().to_string_lossy())
            };
            assert_eq!(
                backup_files[&format!("{slot_path}/keep.sav")],
                b"before import"
            );
            assert_eq!(
                backup_files.contains_key(&format!("{slot_path}/nested/state.sav")),
                replace
            );
        }
    }
    no_save_staging(fixture.vault.root());
    no_save_staging(&fixture.vault.profiles_dir());
    no_save_staging(&root);
}

#[test]
fn external_save_import_rejects_unsafe_sources_without_saves_snapshots_or_residue() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    let documents = fixture.vault.saves_dir(id).unwrap().join("Documents");
    let incoming = fixture.root.join("incoming");
    fs::create_dir_all(incoming.join("nested")).unwrap();
    fs::write(incoming.join("first.sav"), b"valid source").unwrap();
    fs::write(documents.join("existing.sav"), b"protected").unwrap();
    let zip_path = fixture.root.join("input.zip");
    let rejected = |path: &Path, expected: &str| {
        let err = fixture
            .service
            .import_external_save(ImportExternalSaveRequest {
                game_id: id.clone(),
                source_path: path.to_path_buf(),
                target_slot: ExternalSaveTargetSlot::Documents,
                replace_existing: true,
            })
            .unwrap_err();
        assert!(err.contains(expected), "{err}");
        assert_eq!(
            fs::read(documents.join("existing.sav")).unwrap(),
            b"protected"
        );
        assert_eq!(fs::read_dir(&documents).unwrap().count(), 1);
        assert!(fixture.service.list_snapshots(id).unwrap().is_empty());
        assert_eq!(
            fs::read_dir(fixture.vault.game_snapshots_dir(id).unwrap())
                .unwrap()
                .count(),
            0
        );
        no_save_staging(fixture.vault.root());
    };
    for extension in ["rar", "7z", "sav"] {
        rejected(&fixture.source(extension), "仅支持本地目录或标准 .zip");
    }
    for name in ["bad.exe", "bad.bat", "bad.ps1"] {
        let dangerous = incoming.join("nested").join(name);
        fs::write(&dangerous, b"fixture only").unwrap();
        rejected(&incoming, name);
        fs::remove_file(dangerous).unwrap();
        save_zip(
            &zip_path,
            &[
                ("first.sav", b"valid source"),
                (&format!("nested/{name}"), b"fixture only"),
            ],
        );
        rejected(&zip_path, name);
    }
    for name in ["../outside.sav", "nested/save.sav:stream", "nested/CON.txt"] {
        save_zip(&zip_path, &[(name, b"fixture only")]);
        rejected(&zip_path, "路径安全防御");
    }
    let mut zip = zip::ZipWriter::new(fs::File::create(&zip_path).unwrap());
    zip.add_symlink(
        "nested/link.sav",
        "first.sav",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.finish().unwrap();
    rejected(&zip_path, "nested/link.sav");

    let link = incoming.join("nested").join("Link");
    create_save_junction(&link, &root);
    rejected(&incoming, "重解析点");
    rejected(&link, "重解析点");
    fs::remove_dir(&link).unwrap();
    assert_eq!(fs::read(root.join("Game.exe")).unwrap(), b"mock game");
}

#[test]
fn external_save_import_rejects_dirty_existing_profile_and_local_saves() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let profile = fixture.vault.profile_dir(id).unwrap();
    let documents = profile.join("Saves/Documents");
    let local = fixture.vault.game_dir(id).unwrap().join("Slots");
    fs::create_dir(&local).unwrap();
    fs::write(documents.join("original.sav"), b"original").unwrap();
    let input = fixture.root.join("incoming");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("new.sav"), b"incoming").unwrap();
    let request = ImportExternalSaveRequest {
        game_id: id.clone(),
        source_path: input.clone(),
        target_slot: ExternalSaveTargetSlot::Documents,
        replace_existing: true,
    };
    for (path, is_link) in [
        (documents.join("blocked.exe"), false),
        (profile.join("Registry/blocked.ps1"), false),
        (profile.join("Saves/AppData_Local/link"), true),
        (local.join("blocked.cmd"), false),
        (local.join("link"), true),
    ] {
        if is_link {
            create_save_junction(&path, &input);
        } else {
            fs::write(&path, b"inert fixture").unwrap();
        }
        let err = fixture
            .service
            .import_external_save(request.clone())
            .unwrap_err();
        assert!(
            err.contains("保护快照失败") && err.contains("先处理现有存档的安全告警"),
            "{err}"
        );
        assert!(
            err.contains(if is_link { "重解析点" } else { "可疑" }),
            "{err}"
        );
        assert_eq!(
            fs::read(documents.join("original.sav")).unwrap(),
            b"original"
        );
        assert!(!documents.join("new.sav").exists());
        assert!(fixture.service.list_snapshots(id).unwrap().is_empty());
        assert_eq!(
            fs::read_dir(fixture.vault.game_snapshots_dir(id).unwrap())
                .unwrap()
                .count(),
            0
        );
        if is_link {
            fs::remove_dir(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }
    assert_eq!(fs::read(input.join("new.sav")).unwrap(), b"incoming");
    let linked_slot = profile.join("Saves/AppData_Roaming");
    fs::remove_dir(&linked_slot).unwrap();
    create_save_junction(&linked_slot, &input);
    let err = fixture
        .service
        .import_external_save(ImportExternalSaveRequest {
            target_slot: ExternalSaveTargetSlot::AppDataRoaming,
            ..request
        })
        .unwrap_err();
    assert!(
        err.contains("先处理现有存档的安全告警") && err.contains("重解析点"),
        "{err}"
    );
    assert_eq!(fs::read(input.join("new.sav")).unwrap(), b"incoming");
    fs::remove_dir(linked_slot).unwrap();
    no_save_staging(fixture.vault.root());
}

#[test]
fn protection_snapshot_restores_first_import_to_an_absent_local_directory() {
    let fixture = Fixture::new(MockProvider::default());
    let mut game = game_with_local_saves(&fixture, &["Player/Slots"]);
    let id = game.game_id.clone();
    let root = fixture.vault.game_dir(&id).unwrap();
    let local = root.join("Player/Slots");
    assert!(!local.exists());
    let incoming = fixture.root.join("incoming");
    fs::create_dir(&incoming).unwrap();
    fs::write(incoming.join("new.sav"), b"imported").unwrap();
    let imported = fixture
        .service
        .import_external_save(ImportExternalSaveRequest {
            game_id: id.clone(),
            source_path: incoming,
            target_slot: ExternalSaveTargetSlot::LocalSaveSubdir {
                relative_path: "Player/Slots".into(),
            },
            replace_existing: true,
        })
        .unwrap();
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    let (backup, sha) = db
        .get_snapshot_with_sha256(&id, &imported.backup_snapshot_id)
        .unwrap()
        .unwrap();
    let path = snapshot_path(&fixture, &backup);
    fs::write(root.join("Player/keep.txt"), b"outside slot").unwrap();
    let legacy = SnapshotMeta {
        snapshot_id: "legacy_no_local_manifest".into(),
        file_name: "legacy_no_local_manifest.zip".into(),
        ..backup.clone()
    };
    let legacy_path = snapshot_path(&fixture, &legacy);
    save_zip(
        &legacy_path,
        &[("Saves/Documents/legacy.sav", b"old snapshot")],
    );
    db.insert_snapshot_with_sha256(&legacy, &compute_file_sha256(&legacy_path).unwrap())
        .unwrap();
    fixture
        .service
        .restore_snapshot(&id, &legacy.snapshot_id)
        .unwrap();
    assert_eq!(fs::read(local.join("new.sav")).unwrap(), b"imported");

    game.policy.game_dir_read_only = true;
    db.update_game(&game).unwrap();
    let err = fixture
        .service
        .restore_snapshot(&id, &backup.snapshot_id)
        .unwrap_err();
    assert!(err.contains("先关闭本体只读"), "{err}");
    game.policy.game_dir_read_only = false;
    game.policy.local_save_subdirs.clear();
    db.update_game(&game).unwrap();
    let err = fixture
        .service
        .restore_snapshot(&id, &backup.snapshot_id)
        .unwrap_err();
    assert!(err.contains("当前策略中声明"), "{err}");
    game.policy.local_save_subdirs = vec!["Player/Slots".into()];
    db.update_game(&game).unwrap();
    assert_eq!(fs::read(local.join("new.sav")).unwrap(), b"imported");

    let err = restore_game_snapshot(
        &fixture.vault,
        &id,
        Some(&game),
        &path,
        Some(&sha),
        true,
        || {
            assert!(!local.exists());
            Err("注入复扫失败".into())
        },
    )
    .unwrap_err();
    assert!(err.contains("注入复扫失败"), "{err}");
    assert_eq!(fs::read(local.join("new.sav")).unwrap(), b"imported");
    fixture
        .service
        .restore_snapshot(&id, &backup.snapshot_id)
        .unwrap();
    assert!(!local.exists());
    assert_eq!(
        fs::read(root.join("Player/keep.txt")).unwrap(),
        b"outside slot"
    );
    no_save_staging(&root);
}

#[test]
fn external_save_import_rejects_undeclared_readonly_and_failed_protection() {
    let fixture = Fixture::new(MockProvider::default());
    let mut game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    let folder = fixture.root.join("incoming");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("new.sav"), b"new save").unwrap();
    fs::create_dir(root.join("Slots")).unwrap();
    fs::write(root.join("Slots/original.sav"), b"original").unwrap();
    let import = |subdir: &str| {
        fixture
            .service
            .import_external_save(ImportExternalSaveRequest {
                game_id: id.clone(),
                source_path: folder.clone(),
                target_slot: ExternalSaveTargetSlot::LocalSaveSubdir {
                    relative_path: subdir.to_string(),
                },
                replace_existing: true,
            })
            .unwrap_err()
    };
    assert!(import("Other").contains("已声明"));
    assert!(import("Slots/Nested").contains("已声明"));
    assert!(import("Slots/../Other").contains("穿越"));
    fs::write(root.join("Slots/blocked.exe"), b"fixture only").unwrap();
    assert!(import("Slots").contains("创建导入前保护快照失败"));
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    game.policy.game_dir_read_only = true;
    db.update_game(&game).unwrap();
    assert!(import("Slots").contains("先关闭本体只读"));
    assert_eq!(
        fs::read(root.join("Slots/original.sav")).unwrap(),
        b"original"
    );
    assert!(!root.join("Slots/new.sav").exists());
    assert!(!root.join("Other").exists());
    assert!(fixture.service.list_snapshots(id).unwrap().is_empty());
    no_save_staging(fixture.vault.root());
    no_save_staging(&root);
}

#[test]
fn external_save_request_deserializes_camel_case_and_defaults_to_merge() {
    let req: ImportExternalSaveRequest = serde_json::from_value(serde_json::json!({
        "gameId": "game",
        "sourcePath": "C:\\source.zip",
        "targetSlot": {"kind": "localSaveSubdir", "relativePath": "Player/Slots"}
    }))
    .unwrap();
    assert!(!req.replace_existing);
    assert!(
        matches!(req.target_slot, ExternalSaveTargetSlot::LocalSaveSubdir { relative_path } if relative_path == "Player/Slots")
    );
}

#[test]
fn external_save_import_restores_target_when_post_write_scan_fails() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["NewParent/Slot"]);
    let id = &game.game_id;
    let game_root = fixture.vault.game_dir(id).unwrap();
    let documents = fixture.vault.saves_dir(id).unwrap().join("Documents");
    let input = fixture.root.join("incoming");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("new.sav"), b"new").unwrap();
    fs::write(documents.join("existing.sav"), b"original").unwrap();
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    for (slot, target) in [
        (ExternalSaveTargetSlot::Documents, documents.clone()),
        (
            ExternalSaveTargetSlot::LocalSaveSubdir {
                relative_path: "NewParent/Slot".to_string(),
            },
            game_root.join("NewParent/Slot"),
        ),
    ] {
        let req = ImportExternalSaveRequest {
            game_id: id.clone(),
            source_path: input.clone(),
            target_slot: slot,
            replace_existing: true,
        };
        let err = import_save(
            &fixture.vault,
            &mut db,
            &game,
            &req,
            "2026-11-30T00:00:00Z".to_string(),
            |_| {
                assert_eq!(fs::read(target.join("new.sav")).unwrap(), b"new");
                Err("注入哨兵复扫失败".to_string())
            },
        )
        .unwrap_err();
        assert!(err.contains("注入哨兵复扫失败"), "{err}");
        assert!(!target.join("new.sav").exists());
        assert!(!game_root.join("NewParent").exists());
        assert_eq!(
            fs::read(documents.join("existing.sav")).unwrap(),
            b"original"
        );
        no_save_staging(&game_root);
        no_save_staging(fixture.vault.root());
        no_save_staging(&fixture.vault.profiles_dir());
    }
    assert_eq!(db.list_snapshots(id).unwrap().len(), 2);
}

#[test]
fn game_start_run_and_settlement_exclude_other_sandbox_entries_and_game_mutations() {
    let (start_gate, start) = gate();
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let fixture = Fixture::new(MockProvider {
        start_gate: Some(start_gate),
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let source = fixture.source("msi");
    let rtp_zip = fixture.source("zip");
    save_zip(&rtp_zip, &[("Setup.exe", b"mock RTP")]);
    let service = &fixture.service;
    let check = |phase: &str| {
        assert!(fixture.stage(&source).unwrap_err().contains(phase));
        assert!(fixture.runtime(&source).unwrap_err().contains(phase));
        assert!(fixture.runtime(&rtp_zip).unwrap_err().contains(phase));
        assert!(
            service
                .apply_game_patch(patch_tests::patch_request(&game.game_id, &source))
                .unwrap_err()
                .contains(phase)
        );
        assert_game_operations_blocked(service, &game.game_id);
    };

    std::thread::scope(|scope| {
        let launch = scope.spawn(|| service.launch_game(&game.game_id, None));
        start.reached.recv_timeout(TIMEOUT).unwrap();
        check("启动中");
        start.release.send(()).unwrap();
        launch.join().unwrap().unwrap();
        exec.reached.recv_timeout(TIMEOUT).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        while service.get_active_session().unwrap().unwrap().phase != "running" {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        check("运行中");
        exec.release.send(()).unwrap();
        stop.reached.recv_timeout(TIMEOUT).unwrap();
        check("结算中");
        stop.release.send(()).unwrap();
        assert!(service.wait_for_session_idle(TIMEOUT));
    });
}

#[test]
fn isolated_import_and_runtime_extraction_exclude_game_launch() {
    for (is_import, label) in [(true, "隔离导入"), (false, "运行库拆包")] {
        let (exec_gate, exec) = gate();
        let fixture = Fixture::new(MockProvider {
            exec_gate: Some(exec_gate),
            exec_fails: true,
            ..MockProvider::default()
        });
        let source = fixture.source("exe");
        std::thread::scope(|scope| {
            let job = scope.spawn(|| {
                if is_import {
                    fixture.stage(&source).map(|_| ())
                } else {
                    fixture.runtime(&source).map(|_| ())
                }
            });
            exec.reached.recv_timeout(TIMEOUT).unwrap();
            let err = fixture
                .service
                .launch_game("game_missing", None)
                .unwrap_err();
            assert!(err.contains(label) && err.contains("独占槽"), "{err}");
            let err = fixture
                .service
                .apply_game_patch(patch_tests::patch_request("game_missing", &source))
                .unwrap_err();
            assert!(err.contains(label) && err.contains("独占槽"), "{err}");
            let (id, _) = fixture.mock.current.lock().unwrap().clone().unwrap();
            exec.release.send(()).unwrap();
            assert!(job.join().unwrap().is_err());
            assert_eq!(*fixture.mock.stop_calls.lock().unwrap(), [id]);
            assert!(fixture.service.wait_for_session_idle(Duration::ZERO));
        });
    }
}

#[test]
fn game_operation_reservation_excludes_same_game_launch() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let operation = service.reserve_game_operation("game_target").unwrap();
    assert!(
        service
            .launch_game("game_target", None)
            .unwrap_err()
            .contains("独占操作")
    );
    assert!(service.reserve_game_operation("game_target").is_err());
    assert!(
        service
            .launch_game("game_other", None)
            .unwrap_err()
            .contains("未找到")
    );
    drop(operation);
    assert!(
        service
            .launch_game("game_target", None)
            .unwrap_err()
            .contains("未找到")
    );
}

#[test]
fn game_exec_failure_and_panic_release_the_sandbox() {
    for exec_panics in [false, true] {
        let fixture = Fixture::new(MockProvider {
            exec_fails: true,
            exec_panics,
            ..MockProvider::default()
        });
        let game = fixture.game();
        let info = fixture.service.launch_game(&game.game_id, None).unwrap();
        assert!(fixture.service.wait_for_session_idle(TIMEOUT));
        assert_eq!(*fixture.mock.stop_calls.lock().unwrap(), [info.sandbox_id]);
        assert!(fixture.mock.list().unwrap().is_empty());
        assert_eq!(fixture.mock.setup_calls.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn shutdown_confirmation_during_failed_stop_rescans_and_counts_playtime_once() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_fails_once: AtomicBool::new(true),
        ..Default::default()
    });
    let service = &fixture.service;
    let game = fixture.game();
    let id = &game.game_id;
    service.launch_game(id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let staging = fixture
        .vault
        .registry_dir(id)
        .unwrap()
        .join("game_hkcu.123.a-0123abcd.reg.tmp");
    fs::write(&staging, b"staging").unwrap();
    fs::write(
        fixture.vault.saves_dir(id).unwrap().join("alert.cmd"),
        b"alert",
    )
    .unwrap();

    // 在首次停止失败与数据库结算之间，允许退出兜底线程取得相同守卫并确认销毁。
    let db_guard = service.db_write_lock.lock().unwrap();
    exec.release.send(()).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while fixture.mock.stop_calls.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    service
        .coordinator
        .recover_sandbox(fixture.mock.as_ref(), RecoveryMode::Shutdown)
        .unwrap();
    assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 2);
    assert!(staging.is_file());
    drop(db_guard);
    assert!(service.wait_for_session_idle(TIMEOUT), "补扫前必须释放写锁");
    assert!(!staging.exists());
    assert!(service.get_active_session().unwrap().is_none());
    assert_eq!(service.list_security_alerts(Some(true)).unwrap().len(), 1);
    let db = VaultDb::open_read_only(&fixture.vault).unwrap().unwrap();
    let sessions = db.list_play_sessions(id).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].exit_status, "stopRecovered");
    assert_eq!(sessions[0].duration_seconds, 90);
    assert_eq!(db.get_game(id).unwrap().unwrap().total_play_seconds, 90);
    assert!(db.list_snapshots(id).unwrap().is_empty());
}

#[test]
fn retry_stop_releases_slot_and_reports_scan_failure_without_counting_twice() {
    let fixture = Fixture::new(MockProvider {
        stop_fails: AtomicBool::new(true),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let id = &game.game_id;
    let service = &fixture.service;
    service.launch_game(id, None).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while !service
        .get_active_session()
        .unwrap()
        .is_some_and(|s| s.phase == "stopUnconfirmed")
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut db = VaultDb::open_in_vault(&fixture.vault).unwrap();
    let first = db.list_play_sessions(id).unwrap().remove(0);
    assert_eq!(first.exit_status, "stopUnconfirmed");
    assert_eq!(first.duration_seconds, 90);
    let before = db.get_game(id).unwrap().unwrap();
    assert_eq!(before.total_play_seconds, 90);
    fs::write(
        fixture.vault.saves_dir(id).unwrap().join("test.cmd"),
        b"test",
    )
    .unwrap();
    rusqlite::Connection::open(fixture.vault.db_path())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_rescan BEFORE INSERT ON security_alerts
         BEGIN SELECT RAISE(ABORT, '模拟复扫告警写入失败'); END;",
        )
        .unwrap();
    fixture.mock.stop_fails.store(false, Ordering::SeqCst);
    let err = service.stop_active_game().unwrap_err();
    assert!(
        err.contains("已确认销毁")
            && err.contains("复扫失败")
            && err.contains("模拟复扫告警写入失败"),
        "{err}"
    );
    assert!(fixture.mock.current.lock().unwrap().is_none());
    assert!(service.wait_for_session_idle(TIMEOUT));
    assert!(service.get_active_session().unwrap().is_none());
    assert!(!service.game_sandbox_busy(Some(id)));
    assert!(fixture.events.0.lock().unwrap().last().unwrap().is_none());
    assert!(
        db.finish_play_session(
            &first.session_id,
            "2026-01-01T00:00:00Z",
            Some(90),
            "stoppedByUser",
            None
        )
        .unwrap()
        .is_none()
    );
    let sessions = db.list_play_sessions(id).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].exit_status, "stopRecoveredScanFailed");
    assert_eq!(sessions[0].ended_at, first.ended_at);
    assert_eq!(sessions[0].duration_seconds, first.duration_seconds);
    let after = db.get_game(id).unwrap().unwrap();
    assert_eq!(after.total_play_seconds, before.total_play_seconds);
    assert_eq!(after.last_played_at, before.last_played_at);
    assert!(db.list_snapshots(id).unwrap().is_empty());
}

#[test]
fn unconfirmed_game_stop_records_failure_and_skips_scan_and_snapshot() {
    for list_fails in [true, false] {
        let fixture = Fixture::new(MockProvider {
            stop_fails: AtomicBool::new(true),
            list_fails: AtomicBool::new(list_fails),
            list_uppercase: true,
            ..MockProvider::default()
        });
        let game = fixture.game();
        if list_fails {
            let saves = fixture.vault.saves_dir(&game.game_id).unwrap();
            fs::write(saves.join("fixture.cmd"), b"mock suspicious file").unwrap();
        }
        let info = fixture.service.launch_game(&game.game_id, None).unwrap();
        let deadline = Instant::now() + TIMEOUT;
        // 已结束的会话必须在 SQLite 标记异常，槽位仍保护未确认停止的沙盒。
        loop {
            let db = VaultDb::open(fixture.vault.db_path()).unwrap();
            let sessions = db.list_play_sessions(&game.game_id).unwrap();
            if sessions[0].exit_status != "running" {
                assert_eq!(sessions[0].exit_status, "stopUnconfirmed");
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            fixture
                .service
                .list_snapshots(&game.game_id)
                .unwrap()
                .is_empty()
        );
        assert!(
            fixture
                .service
                .list_security_alerts(Some(true))
                .unwrap()
                .is_empty()
        );
        assert!(fixture.service.game_sandbox_busy(Some(&game.game_id)));
        assert_game_operations_blocked(&fixture.service, &game.game_id);
        loop {
            if let Some(session) = fixture.service.get_active_session().unwrap()
                && session.phase == "stopUnconfirmed"
            {
                assert_eq!(session.sandbox_id, info.sandbox_id);
                assert!(
                    crate::tray::format_tray_status_text(Some(&session), None).contains("待回收")
                );
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fixture.events.0.lock().unwrap().iter().all(Option::is_some));
        assert!(
            fixture
                .mock
                .stop_calls
                .lock()
                .unwrap()
                .iter()
                .all(|id| *id == info.sandbox_id)
        );
        fixture.mock.stop_fails.store(false, Ordering::SeqCst);
        fixture.service.stop_active_game().unwrap();
        assert!(fixture.service.wait_for_session_idle(TIMEOUT));
        assert!(fixture.service.get_active_session().unwrap().is_none());
        assert!(fixture.events.0.lock().unwrap().last().unwrap().is_none());
        let db = VaultDb::open_in_vault(&fixture.vault).unwrap();
        assert_eq!(
            db.list_play_sessions(&game.game_id).unwrap()[0].exit_status,
            "stopRecovered"
        );
        assert_eq!(
            db.get_game(&game.game_id)
                .unwrap()
                .unwrap()
                .total_play_seconds,
            90
        );
    }
}

#[test]
fn unconfirmed_stop_keeps_archive_and_installer_and_prevents_import_promotion() {
    for ext in ["zip", "exe"] {
        let fixture = Fixture::new(MockProvider {
            stop_fails: AtomicBool::new(true),
            ..MockProvider::default()
        });
        let source = fixture.source(ext);
        if ext == "zip" {
            let file = fs::File::create(&source).unwrap();
            let mut zip = zip::ZipWriter::new(file);
            zip.start_file("Game.exe", zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"mock").unwrap();
            zip.finish().unwrap();
        }
        let original = fs::read(&source).unwrap();
        assert!(
            fixture
                .stage(&source)
                .unwrap_err()
                .contains("无法确认沙盒停止")
        );

        let entries: Vec<_> = fs::read_dir(fixture.vault.games_dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        let [output] = &entries[..] else {
            panic!("意外暂存目录：{entries:?}")
        };
        let id = output.strip_prefix("_import_output_").unwrap();
        assert!(
            fixture
                .vault
                .games_dir()
                .join(output)
                .join("Game.exe")
                .is_file()
        );
        assert!(
            fixture
                .service
                .finalize_isolated_import(FinalizeIsolatedImportRequest {
                    staging_id: id.into(),
                    title: "不应入库".into(),
                    exe_relative_path: "Game.exe".into(),
                    policy: SandboxPolicy::default(),
                    tags: None,
                    cover_image_path: None,
                    detected_engine: None,
                    delete_original_source: true,
                })
                .is_err()
        );
        assert_eq!(fs::read(&source).unwrap(), original);
        assert!(fixture.service.list_games().unwrap().is_empty());
        assert!(!fixture.service.wait_for_session_idle(Duration::ZERO));
        fixture.mock.stop_fails.store(false, Ordering::SeqCst);
        fixture.service.stop_active_game().unwrap();
        assert!(fixture.service.wait_for_session_idle(TIMEOUT));
    }
}

#[test]
fn orphaned_tasks_are_visible_and_force_recovery_reopens_all_entries() {
    use crate::tray::{format_tray_status_text, tray_force_stop_enabled};

    for (kind, title) in [
        (SandboxTaskKind::Game, "沙盒启动待回收"),
        (SandboxTaskKind::IsolatedImport, "隔离导入沙盒待回收"),
        (SandboxTaskKind::RuntimeExtraction, "运行库拆包沙盒待回收"),
    ] {
        let unknown_start = matches!(kind, SandboxTaskKind::Game);
        let fixture = Fixture::new(MockProvider {
            start_error: Mutex::new(unknown_start.then_some(("模拟 start 超时", None))),
            stop_fails: AtomicBool::new(true),
            existing_ids: vec!["before-start".into()],
            ..MockProvider::default()
        });
        let service = &fixture.service;
        let game = fixture.game();
        let source = fixture.source("exe");
        let error = match kind {
            SandboxTaskKind::Game => service.launch_game(&game.game_id, None).unwrap_err(),
            SandboxTaskKind::IsolatedImport => fixture.stage(&source).unwrap_err(),
            SandboxTaskKind::RuntimeExtraction => fixture.runtime(&source).unwrap_err(),
            SandboxTaskKind::PatchGame => unreachable!(),
        };
        let (id, config) = fixture.mock.current.lock().unwrap().clone().unwrap();
        let spec = fixture.vault.launch_spec_path(&game.game_id).unwrap();
        if unknown_start {
            assert!(
                error.contains("模拟 start 超时") && error.contains("归属未知"),
                "{error}"
            );
            assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
            assert!(spec.is_file());
        } else {
            assert!(error.contains("停止"), "{error}");
            assert!(
                config
                    .mapped_folders
                    .iter()
                    .all(|folder| folder.host_folder.is_dir())
            );
        }

        assert!(service.active_runtime().is_none());
        let pending = service.get_active_session().unwrap().unwrap();
        assert_eq!(pending.phase, "stopUnconfirmed");
        assert_eq!(pending.task_title.as_deref(), Some(title));
        let events = fixture.events.0.lock().unwrap().clone();
        assert_eq!(events, [Some(pending)]);
        assert_eq!(format_tray_status_text(events[0].as_ref(), None), title);
        assert!(tray_force_stop_enabled(events[0].as_ref()));
        for err in [
            service.launch_game(&game.game_id, None).unwrap_err(),
            fixture.stage(&source).unwrap_err(),
            fixture.runtime(&source).unwrap_err(),
        ] {
            assert!(err.contains("独占槽") && err.contains("待回收"), "{err}");
        }
        assert!(service.stop_active_game().is_err());
        assert_eq!(*fixture.events.0.lock().unwrap(), events);
        fixture.mock.stop_fails.store(false, Ordering::SeqCst);
        if unknown_start {
            assert!(service.stop_active_game().is_err());
            assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
            service.stop_game(Some(std::slice::from_ref(&id))).unwrap();
        } else {
            service.stop_active_game().unwrap();
        }
        assert!(service.wait_for_session_idle(Duration::ZERO));
        assert!(service.get_active_session().unwrap().is_none());
        let events = fixture.events.0.lock().unwrap().clone();
        assert_eq!(events.len(), 2);
        assert!(events[1].is_none());
        assert!(!tray_force_stop_enabled(events[1].as_ref()));
        assert_eq!(
            format_tray_status_text(events[1].as_ref(), None),
            crate::TRAY_STATUS_IDLE_TEXT
        );
        assert_eq!(fixture.mock.list().unwrap(), ["BEFORE-START"]);
        assert!(
            fixture
                .mock
                .stop_calls
                .lock()
                .unwrap()
                .iter()
                .all(|stopped| stopped == &id)
        );
        if unknown_start {
            assert!(!spec.exists());
        } else {
            assert!(
                config
                    .mapped_folders
                    .iter()
                    .filter(|folder| folder.sandbox_folder != galvault_core::SANDBOX_RUNTIME_DIR)
                    .all(|folder| !folder.host_folder.exists())
            );
        }

        assert!(fixture.stage(&source).is_ok());
        assert!(fixture.runtime(&source).unwrap().installed);
        service.launch_game(&game.game_id, None).unwrap();
        assert!(service.wait_for_session_idle(TIMEOUT));
    }
}

#[test]
fn unknown_start_confirmation_never_stops_baseline_or_later_external_sandboxes() {
    let fixture = Fixture::new(MockProvider {
        start_error: Mutex::new(Some(("模拟启动返回异常", None))),
        existing_ids: vec!["原有实例".into()],
        external_ids: Mutex::new(vec!["同时启动后自行退出".into()]),
        ..Default::default()
    });
    let service = &fixture.service;
    let game = fixture.game();
    assert!(service.launch_game(&game.game_id, None).is_err());
    let candidate = fixture
        .mock
        .current
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .0
        .clone();
    let first = service.get_active_session().unwrap().unwrap();
    assert_eq!(
        first.recovery_candidate_ids.unwrap(),
        ["同时启动后自行退出", &candidate]
    );
    *fixture.mock.external_ids.lock().unwrap() = vec!["新开实例".into()];
    assert!(service.stop_active_game().is_err());
    let pending = service.get_active_session().unwrap().unwrap();
    assert_eq!(
        pending.recovery_candidate_ids.as_deref(),
        Some(std::slice::from_ref(&candidate))
    );
    assert!(service.stop_game(Some(&[])).is_err());
    assert!(
        service
            .stop_game(Some(&[
                "原有实例".into(),
                "新开实例".into(),
                "同时启动后自行退出".into()
            ]))
            .is_err()
    );
    assert_eq!(service.get_active_session().unwrap().unwrap(), pending);
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    let approved = format!("{{{}}}", candidate.to_ascii_uppercase());
    service.stop_game(Some(&[approved])).unwrap();
    assert_eq!(*fixture.mock.stop_calls.lock().unwrap(), [candidate]);
    assert_eq!(fixture.mock.list().unwrap(), ["原有实例", "新开实例"]);
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn unknown_start_is_only_probed_until_a_valid_list_returns_to_baseline() {
    let baseline = vec!["before-start".into()];
    let fixture = Fixture::new(MockProvider {
        start_error: Mutex::new(Some(("模拟 start 输出读取失败", None))),
        existing_ids: baseline.clone(),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    let no_additions = crate::wsb_provider::confirm_failed_start(
        fixture.mock.as_ref(),
        baseline.clone(),
        Err(failure("start")),
    );
    assert!(matches!(
        no_additions,
        Err(CoreError::SandboxProvider {
            operation: "start",
            ..
        })
    ));
    let existing_id = crate::wsb_provider::confirm_failed_start(
        fixture.mock.as_ref(),
        baseline,
        Ok("BEFORE-START".into()),
    )
    .unwrap_err();
    assert!(existing_id.to_string().contains("启动前已存在"));

    let source = fixture.source("exe");
    fixture.mock.list_fails.store(true, Ordering::SeqCst);
    assert!(
        fixture
            .stage(&source)
            .unwrap_err()
            .contains("查询沙盒列表失败")
    );
    let mounts = fixture
        .mock
        .current
        .lock()
        .unwrap()
        .clone()
        .unwrap()
        .1
        .mapped_folders;
    fixture.mock.list_fails.store(false, Ordering::SeqCst);
    assert!(service.begin_shutdown());
    let err = service
        .finish_shutdown_with_timeout(Duration::ZERO)
        .unwrap_err();
    assert!(
        err.contains("归属未知") && err.contains("强制回收"),
        "{err}"
    );
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    assert!(mounts.iter().all(|folder| folder.host_folder.is_dir()));

    fixture.mock.current.lock().unwrap().take();
    fixture.mock.list_fails.store(true, Ordering::SeqCst);
    assert!(service.begin_shutdown());
    assert!(
        service
            .finish_shutdown_with_timeout(Duration::ZERO)
            .is_err()
    );
    assert!(service.get_active_session().unwrap().is_some());
    fixture.mock.list_fails.store(false, Ordering::SeqCst);
    assert!(service.begin_shutdown());
    service
        .finish_shutdown_with_timeout(Duration::ZERO)
        .unwrap();
    assert!(service.get_active_session().unwrap().is_none());
    assert!(service.shutdown_ready());
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    assert!(
        mounts
            .iter()
            .filter(|folder| folder.sandbox_folder != galvault_core::SANDBOX_RUNTIME_DIR)
            .all(|folder| !folder.host_folder.exists())
    );
}

#[test]
fn mixed_case_guid_stays_active_and_concurrent_stop_reports_settlement_in_progress() {
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        list_uppercase: true,
        ..MockProvider::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    let session = service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while service.get_active_session().unwrap().unwrap().phase != "running" {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    // 监控已至少轮询一次。大小写有别的同一 GUID 仍保持运行。
    std::thread::sleep(Duration::from_millis(45));
    assert_eq!(
        service.get_active_session().unwrap().unwrap().phase,
        "running"
    );
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    std::thread::scope(|scope| {
        let requested_at = Instant::now();
        let stopping = scope.spawn(|| service.stop_active_game());
        stop.reached.recv_timeout(TIMEOUT).unwrap();
        assert!(requested_at.elapsed() >= MAX_EMERGENCY_FLUSH_TIMEOUT);
        assert!(
            service
                .stop_active_game()
                .unwrap_err()
                .contains("正在停止确认或结算")
        );
        stop.release.send(()).unwrap();
        stopping.join().unwrap().unwrap();
    });
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    assert_eq!(
        *fixture.mock.stop_calls.lock().unwrap(),
        [session.sandbox_id]
    );
}

#[test]
fn active_stop_waits_for_the_current_flush_ack_before_stopping() {
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    let game = fixture.game();
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let signal = fixture.vault.flush_signal_path(&game.game_id).unwrap();
    let ack_path = fixture.vault.flush_ack_path(&game.game_id).unwrap();
    let registry_dir = fixture.vault.registry_dir(&game.game_id).unwrap();
    fs::create_dir_all(&registry_dir).unwrap();
    let staging_file = registry_dir.join("game_hkcu.123.a-0123abcd.reg.tmp");
    let other_file = registry_dir.join("game_hkcu.user.reg.tmp");
    fs::write(&staging_file, b"interrupted").unwrap();
    fs::write(&other_file, b"unrelated").unwrap();

    std::thread::scope(|scope| {
        let stopping = scope.spawn(|| service.stop_active_game());
        let deadline = Instant::now() + TIMEOUT;
        let token = loop {
            if let Ok(token) = fs::read_to_string(&signal)
                && !token.trim().is_empty()
            {
                break token.trim().to_owned();
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut ack = FlushAck {
            session_nonce: runtime.session_nonce.clone(),
            token: "previous-token".into(),
            flushed_at: SystemTimeSource.now_utc_rfc3339(),
            registry_exported: true,
            synced_key_count: 1,
            source: Some("main-agent".into()),
            error: None,
        };
        fs::write(&ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();
        assert_eq!(
            stop.reached.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        ack.token = token;
        for source in ["signal-registry", "flush-now"] {
            ack.source = Some(source.into());
            fs::write(&ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();
            assert_eq!(
                stop.reached.recv_timeout(Duration::from_millis(75)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
        }
        ack.source = Some("main-agent".into());
        fs::write(&ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();
        stop.reached.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(staging_file.exists(), "沙盒尚未确认停止时不能清理暂存文件");
        stop.release.send(()).unwrap();
        stopping.join().unwrap().unwrap();
    });
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    assert!(!staging_file.exists());
    assert_eq!(fs::read(other_file).unwrap(), b"unrelated");
}

#[test]
fn active_stop_falls_back_and_waits_for_matching_ack_when_signal_is_locked() {
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let (flush_token_sent, flush_token) = mpsc::channel();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        flush_token_sent: Some(flush_token_sent),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    let game = fixture.game();
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let signal = fixture.vault.flush_signal_path(&game.game_id).unwrap();
    let ack_path = fixture.vault.flush_ack_path(&game.game_id).unwrap();
    let lock = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(signal)
        .unwrap();

    std::thread::scope(|scope| {
        let stopping = scope.spawn(|| service.stop_active_game());
        let token = flush_token
            .recv_timeout(Duration::from_millis(450))
            .unwrap();
        assert_eq!(flush_token_seq(&token), 1);
        let mut ack = FlushAck {
            session_nonce: runtime.session_nonce.clone(),
            token: "previous-token".into(),
            flushed_at: SystemTimeSource.now_utc_rfc3339(),
            registry_exported: true,
            synced_key_count: 1,
            source: Some("flush-now".into()),
            error: None,
        };
        fs::write(&ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();
        assert_eq!(
            stop.reached.recv_timeout(Duration::from_millis(75)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        ack.token = token;
        fs::write(&ack_path, serde_json::to_vec(&ack).unwrap()).unwrap();
        stop.reached
            .recv_timeout(Duration::from_millis(750))
            .unwrap();
        stop.release.send(()).unwrap();
        stopping.join().unwrap().unwrap();
    });
    drop(lock);
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn imports_use_recommended_modules_when_policy_is_absent_and_keep_explicit_choices() {
    use galvault_core::RuntimeModuleId::{LavFilters, NotoCjkJpFonts, OpenAlSoft, VcRedistDx9};

    let fixture = Fixture::new(MockProvider::default());
    let recommended = [VcRedistDx9, LavFilters, NotoCjkJpFonts, OpenAlSoft];
    let mut folder_request = serde_json::to_value(fixture.game_request()).unwrap();
    folder_request.as_object_mut().unwrap().remove("policy");
    let request =
        serde_json::from_value::<ImportGameFolderRequest>(folder_request.clone()).unwrap();
    let default_game = fixture.service.import_game_folder(request).unwrap();
    let db = VaultDb::open(fixture.vault.db_path()).unwrap();
    assert_eq!(default_game.policy.enabled_runtime_modules, recommended);
    assert_eq!(
        db.get_game(&default_game.game_id)
            .unwrap()
            .unwrap()
            .policy
            .enabled_runtime_modules,
        recommended
    );

    let stage_request = serde_json::json!({
        "stagingId": "staging-test",
        "title": "隔离入库测试",
        "exeRelativePath": "Game.exe",
    });
    let request =
        serde_json::from_value::<FinalizeIsolatedImportRequest>(stage_request.clone()).unwrap();
    assert_eq!(request.policy.enabled_runtime_modules, recommended);

    for (policy, expected) in [
        (
            serde_json::json!({ "gpuMode": "cpu" }),
            recommended.as_slice(),
        ),
        (
            serde_json::json!({ "gpuMode": "softwareOnly" }),
            recommended.as_slice(),
        ),
        (
            serde_json::json!({ "gpuMode": "softwareOnly", "enabledRuntimeModules": [] }),
            &[][..],
        ),
    ] {
        let mut folder = folder_request.clone();
        folder["policy"] = policy.clone();
        let mut isolated = stage_request.clone();
        isolated["policy"] = policy;
        let policies = [
            serde_json::from_value::<ImportGameFolderRequest>(folder)
                .unwrap()
                .policy,
            serde_json::from_value::<FinalizeIsolatedImportRequest>(isolated)
                .unwrap()
                .policy,
        ];
        for policy in policies {
            assert_eq!(policy.gpu_mode, galvault_core::GpuMode::SoftwareOnly);
            assert_eq!(policy.enabled_runtime_modules, expected);
        }
    }

    let mut folder_request = fixture.game_request();
    folder_request.policy = SandboxPolicy::recommended_defaults();
    folder_request
        .policy
        .enabled_runtime_modules
        .retain(|id| *id != LavFilters);
    let request = serde_json::from_value::<ImportGameFolderRequest>(
        serde_json::to_value(folder_request).unwrap(),
    )
    .unwrap();
    let opted_out = fixture.service.import_game_folder(request).unwrap();
    assert_eq!(
        db.get_game(&opted_out.game_id)
            .unwrap()
            .unwrap()
            .policy
            .enabled_runtime_modules,
        [VcRedistDx9, NotoCjkJpFonts, OpenAlSoft]
    );
}

#[test]
fn shutdown_waits_past_grace_for_stopped_game_to_finish_auto_snapshot() {
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        ..MockProvider::default()
    });
    let game = fixture.game();
    fs::write(
        fixture
            .vault
            .saves_dir(&game.game_id)
            .unwrap()
            .join("save.dat"),
        b"mock save",
    )
    .unwrap();
    let service = &fixture.service;
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let db = service.db_write_lock.lock().unwrap();
    let (done, result) = mpsc::channel();
    std::thread::scope(|scope| {
        let stopping = scope.spawn(|| service.stop_active_game());
        let token = wait_for_stop_flush_token(&runtime);
        write_stop_flush_ack(&runtime, token, FLUSH_SOURCE_MAIN_AGENT);
        stop.reached.recv_timeout(TIMEOUT).unwrap();
        stop.release.send(()).unwrap();
        assert!(service.begin_shutdown());
        scope.spawn(move || {
            done.send(service.finish_shutdown_with_timeout(Duration::from_millis(15)))
                .unwrap()
        });
        assert_eq!(
            result.recv_timeout(Duration::from_millis(90)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert!(fixture.mock.current.lock().unwrap().is_none());
        assert!(!service.shutdown_ready());
        drop(db);
        stopping.join().unwrap().unwrap();
        assert_eq!(result.recv_timeout(TIMEOUT), Ok(Ok(())));
        assert!(service.shutdown_ready());
    });
    exec.release.send(()).unwrap();
    assert_eq!(service.list_snapshots(&game.game_id).unwrap().len(), 1);
}

#[test]
fn shutdown_keeps_pending_game_visible_when_force_stop_fails_and_can_retry() {
    let fixture = Fixture::new(MockProvider {
        stop_fails: AtomicBool::new(true),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    service.launch_game(&game.game_id, None).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if service
            .get_active_session()
            .unwrap()
            .is_some_and(|session| session.phase == "stopUnconfirmed")
        {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(service.begin_shutdown());
    assert!(
        service
            .finish_shutdown_with_timeout(Duration::ZERO)
            .unwrap_err()
            .contains("可重试")
    );
    assert_eq!(
        service.get_active_session().unwrap().unwrap().phase,
        "stopUnconfirmed"
    );
    assert!(!service.shutdown_ready());
    fixture.mock.stop_fails.store(false, Ordering::SeqCst);
    assert!(service.begin_shutdown());
    service
        .finish_shutdown_with_timeout(Duration::ZERO)
        .unwrap();
    assert!(service.get_active_session().unwrap().is_none());
    assert!(service.shutdown_ready());
}

fn finalize_request(staging_id: String) -> FinalizeIsolatedImportRequest {
    FinalizeIsolatedImportRequest {
        staging_id,
        title: "确认入库".into(),
        exe_relative_path: "Game.exe".into(),
        policy: SandboxPolicy::default(),
        tags: None,
        cover_image_path: None,
        detected_engine: None,
        delete_original_source: true,
    }
}

#[test]
fn isolated_finalize_cleans_partial_profile_and_restores_stage_for_retry() {
    let fixture = Fixture::new(MockProvider::default());
    let vault = &fixture.vault;
    let source = fixture.source("zip");
    let staged = fixture.stage(&source).unwrap();
    let stage = vault
        .games_dir()
        .join(format!("_staging_{}", staged.staging_id));
    let mut db = VaultDb::open_in_vault(vault).unwrap();
    // 让最后一个建仓步骤失败，覆盖档案目录和快照目录已经创建的情形。
    fs::remove_dir(vault.specs_root()).unwrap();
    let req = finalize_request(staged.staging_id);
    let manager = &fixture.service.isolated_import_manager;
    let err = manager
        .finalize_import(vault, &mut db, req.clone())
        .unwrap_err();
    assert!(
        err.contains("初始化游戏专属档案仓失败") && err.contains("Specs"),
        "{err}"
    );
    assert!(!err.contains("回迁"), "{err}");
    assert!(db.list_games().unwrap().is_empty());
    assert_eq!(fs::read(&source).unwrap(), b"mock source");
    assert_eq!(fs::read(stage.join("Game.exe")).unwrap(), b"mock output");
    assert!(stage.join(".galvault_stage_meta.json").is_file());
    for dir in [vault.profiles_dir(), vault.snapshots_root()] {
        assert!(fs::read_dir(dir).unwrap().next().is_none());
    }
    fs::create_dir(vault.specs_root()).unwrap();
    let result = manager.finalize_import(vault, &mut db, req).unwrap();
    assert!(result.source_deleted && !source.exists());
}

#[test]
fn isolated_finalize_reports_insert_cleanup_and_move_back_failures_without_deleting_sources() {
    // 转正取入库时间时已完成建仓，在写库前占用原暂存路径并向档案仓放入新文件。
    struct BlockRollback {
        stage: PathBuf,
        profiles: PathBuf,
    }

    impl TimeSource for BlockRollback {
        fn now_utc_rfc3339(&self) -> String {
            fs::create_dir(&self.stage).unwrap();
            fs::write(self.stage.join("new.dat"), b"new").unwrap();
            let profile = fs::read_dir(&self.profiles)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            fs::write(profile.join("keep.dat"), b"keep").unwrap();
            SystemTimeSource.now_utc_rfc3339()
        }

        fn elapsed_seconds(&self, _: Instant) -> u64 {
            0
        }
    }

    let fixture = Fixture::new(MockProvider::default());
    let vault = &fixture.vault;
    let source = fixture.source("exe");
    let companion = fixture.root.join("Setup-1.bin");
    fs::write(&companion, b"volume").unwrap();
    let manager = IsolatedImportManager::new().with_test_options(
        IsolatedImportTuning::default(),
        Arc::new(FixedElapsed),
        Some(fixture.root.join("galvault-guest-agent.exe")),
        false,
    );
    let staged = manager
        .stage_import(
            vault,
            fixture.mock.as_ref(),
            StageIsolatedImportRequest {
                source_path: source.to_string_lossy().into_owned(),
                password: None,
                installer_args: vec![],
            },
        )
        .unwrap();
    assert!(manager.active_staging_ids().contains(&staged.staging_id));
    let stage = vault
        .games_dir()
        .join(format!("_staging_{}", staged.staging_id));
    let mut db = VaultDb::open_in_vault(vault).unwrap();
    rusqlite::Connection::open(vault.db_path())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER reject_game BEFORE INSERT ON games
         BEGIN SELECT RAISE(ABORT, '模拟游戏入库失败'); END;",
        )
        .unwrap();
    let manager = manager.with_test_options(
        IsolatedImportTuning::default(),
        Arc::new(BlockRollback {
            stage: stage.clone(),
            profiles: vault.profiles_dir(),
        }),
        None,
        false,
    );
    let err = manager
        .finalize_import(vault, &mut db, finalize_request(staged.staging_id.clone()))
        .unwrap_err();
    assert!(manager.active_staging_ids().is_empty());
    let game = fs::read_dir(vault.games_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.join("Game.exe").is_file())
        .unwrap();
    let profile = vault.profiles_dir().join(game.file_name().unwrap());
    for expected in [
        "模拟游戏入库失败",
        "清理档案目录",
        "回迁至暂存目录",
        "实际滞留",
    ] {
        assert!(err.contains(expected), "{err}");
    }
    for path in [&game, &stage, &profile] {
        assert!(err.contains(path.to_str().unwrap()), "{err}");
    }
    assert_eq!(fs::read(game.join("Game.exe")).unwrap(), b"mock output");
    assert!(game.join(".galvault_stage_meta.json").is_file());
    assert_eq!(fs::read(stage.join("new.dat")).unwrap(), b"new");
    assert_eq!(fs::read(profile.join("keep.dat")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&profile).unwrap().count(), 1);
    for dir in [vault.snapshots_root(), vault.specs_root()] {
        assert!(fs::read_dir(dir).unwrap().next().is_none());
    }
    assert_eq!(fs::read(&source).unwrap(), b"mock source");
    assert_eq!(fs::read(&companion).unwrap(), b"volume");
    assert!(db.list_games().unwrap().is_empty());
    let err = manager
        .cancel_import(vault, &staged.staging_id)
        .unwrap_err();
    assert!(err.contains("拒绝清理"), "{err}");
    assert!(
        manager
            .finalize_import(vault, &mut db, finalize_request(staged.staging_id))
            .is_err()
    );
    let cleanup = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!(cleanup.removed_count, 0);
    assert!(cleanup.skipped_count >= 1);
    assert_eq!(fs::read(stage.join("new.dat")).unwrap(), b"new");
    assert_eq!(fs::read(game.join("Game.exe")).unwrap(), b"mock output");
    assert!(game.join(".galvault_stage_meta.json").is_file());
    assert_eq!(fs::read(profile.join("keep.dat")).unwrap(), b"keep");
}

#[test]
fn isolated_finalize_rejects_invalid_policy_without_moving_stage_or_creating_game_dirs() {
    let fixture = Fixture::new(MockProvider::default());
    let source = fixture.source("zip");
    let staged = fixture.stage(&source).unwrap();
    let mut db = VaultDb::open_in_vault(&fixture.vault).unwrap();
    let stage_dir = fixture
        .vault
        .games_dir()
        .join(format!("_staging_{}", staged.staging_id));
    for (policy, expected) in invalid_import_policies() {
        let mut req = finalize_request(staged.staging_id.clone());
        req.policy = policy;
        let error = fixture
            .service
            .finalize_isolated_import(req.clone())
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
        let error = fixture
            .service
            .isolated_import_manager
            .finalize_import(&fixture.vault, &mut db, req)
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert_eq!(
            fs::read(stage_dir.join("Game.exe")).unwrap(),
            b"mock output"
        );
        assert_eq!(fs::read(&source).unwrap(), b"mock source");
        assert_eq!(fs::read_dir(fixture.vault.games_dir()).unwrap().count(), 1);
        for dir in [fixture.vault.snapshots_root(), fixture.vault.specs_root()] {
            assert!(fs::read_dir(&dir).unwrap().next().is_none(), "{dir:?}");
        }
        assert!(db.list_games().unwrap().is_empty());
    }
}

#[test]
fn shutdown_rejects_new_imports_and_waits_for_managed_move_and_isolated_commit() {
    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let source = fixture.source("zip");
    let staged = fixture.stage(&source).unwrap();
    let request = fixture.game_request();
    let (move_gate, moved) = gate();
    let (done, result) = mpsc::channel();
    std::thread::scope(|scope| {
        let managed = scope.spawn(|| {
            service.import_game_folder_inner(request.clone(), |from, to| {
                fs::rename(from, to)?;
                move_gate.block();
                Ok(())
            })
        });
        moved.reached.recv_timeout(TIMEOUT).unwrap();
        let confirm =
            || service.finalize_isolated_import(finalize_request(staged.staging_id.clone()));
        assert!(!service.wait_for_session_idle(Duration::ZERO));
        let isolated = scope.spawn(confirm);
        let deadline = Instant::now() + TIMEOUT;
        while service.coordinator.operation_count() != 2 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(service.begin_shutdown());
        assert!(
            service
                .import_game_folder(request.clone())
                .unwrap_err()
                .contains("正在退出")
        );
        assert!(confirm().unwrap_err().contains("正在退出"));
        scope.spawn(move || {
            done.send(service.finish_shutdown_with_timeout(Duration::from_millis(10)))
                .unwrap()
        });
        assert_eq!(
            result.recv_timeout(Duration::from_millis(75)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        moved.release.send(()).unwrap();
        managed.join().unwrap().unwrap();
        isolated.join().unwrap().unwrap();
        assert_eq!(result.recv_timeout(TIMEOUT), Ok(Ok(())));
        assert!(service.shutdown_ready());
    });
    assert_eq!(service.list_games().unwrap().len(), 2);
}

#[test]
fn cross_volume_source_cleanup_preserves_new_and_modified_files() {
    let fixture = Fixture::new(MockProvider::default());
    let source = fixture.root.join("source");
    let target = fixture.root.join("target-copy");
    fs::create_dir_all(source.join("empty_after_cleanup")).unwrap();
    fs::write(source.join("empty_after_cleanup/copied"), b"copied").unwrap();
    fs::write(source.join("changed"), b"old").unwrap();
    let (_, warning) = relocate_folder_into_vault(
        &source,
        &target,
        |_, _| Err(std::io::ErrorKind::CrossesDevices.into()),
        || {
            fs::write(source.join("changed"), b"new contents").unwrap();
            fs::write(source.join("new"), b"new").unwrap();
            Ok(())
        },
    )
    .unwrap();
    let warning = warning.unwrap();
    assert!(warning.contains("原目录") && warning.contains("changed"));
    assert_eq!(fs::read(source.join("new")).unwrap(), b"new");
    assert_eq!(fs::read(source.join("changed")).unwrap(), b"new contents");
    assert!(!source.join("empty_after_cleanup").exists());
    assert!(!target.join("new").exists());
    assert_eq!(fs::read(target.join("changed")).unwrap(), b"old");
}

#[test]
fn replaced_archive_is_retained_and_unchanged_archive_is_deleted() {
    let fixture = Fixture::new(MockProvider::default());
    let primary = fixture.source("zip");
    let staged = fixture.stage(&primary).unwrap();
    fs::remove_file(&primary).unwrap();
    fs::write(&primary, b"new archive").unwrap();
    let replacement = OpenOptions::new().write(true).open(&primary).unwrap();
    replacement
        .set_modified(std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .unwrap();
    drop(replacement);
    // 新管理器从磁盘读取暂存记录，覆盖重启后的原包清理。
    let manager = IsolatedImportManager::new();
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    let retained = manager
        .finalize_import(&fixture.vault, &mut db, finalize_request(staged.staging_id))
        .unwrap();
    assert!(!retained.source_deleted);
    assert!(retained.source_delete_warning.unwrap().contains("已变化"));
    assert_eq!(fs::read(&primary).unwrap(), b"new archive");

    let unchanged = fixture.source("zip");
    let staged = fixture.stage(&unchanged).unwrap();
    let deleted = manager
        .finalize_import(&fixture.vault, &mut db, finalize_request(staged.staging_id))
        .unwrap();
    assert!(deleted.source_deleted);
    assert!(deleted.source_delete_warning.is_none());
    assert!(!unchanged.exists());
}

#[test]
fn cancel_refuses_mismatched_disk_identity_even_with_a_cached_stage() {
    let fixture = Fixture::new(MockProvider::default());
    let staged = fixture.stage(&fixture.source("zip")).unwrap();
    let id = &staged.staging_id;
    let stage = fixture.vault.games_dir().join(format!("_staging_{id}"));
    let path = stage.join(".galvault_stage_meta.json");
    let mut meta: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    meta["stagingId"] = "another-stage".into();
    fs::write(&path, serde_json::to_vec(&meta).unwrap()).unwrap();
    let err = fixture.service.cancel_isolated_import(id).unwrap_err();
    assert!(err.contains("标识不匹配"), "{err}");
    let cleanup = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!((cleanup.removed_count, cleanup.skipped_count), (0, 1));
    assert_eq!(fs::read(stage.join("Game.exe")).unwrap(), b"mock output");
    assert!(path.is_file());
    fs::write(&path, b"{").unwrap();
    let cleanup = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!((cleanup.removed_count, cleanup.skipped_count), (0, 1));
    assert_eq!(fs::read(&path).unwrap(), b"{");
    meta["stagingId"] = id.clone().into();
    fs::write(&path, serde_json::to_vec(&meta).unwrap()).unwrap();
    let cleanup = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!((cleanup.removed_count, cleanup.skipped_count), (1, 0));
    assert!(!stage.try_exists().unwrap());
}

fn write_import_work_spec(dir: &Path, id: &str) -> PathBuf {
    let spec = LaunchSpec::new(
        Uuid::new_v4().to_string(),
        format!("import_{id}"),
        LaunchAction::ExtractArchive {
            archive_sandbox_path: r"C:\GalVault\Input\Setup.zip".into(),
            password: None,
            password_file: None,
            output_sandbox_dir: SANDBOX_GAME_DIR.into(),
            is_multi_part: false,
            format_hint: None,
            payload_offset: None,
            payload_length: None,
        },
        vec![],
    );
    let path = dir.join("spec").join(galvault_core::LAUNCH_SPEC_FILENAME);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_vec(&spec).unwrap()).unwrap();
    path
}

#[test]
fn startup_removes_only_passwords_of_owned_import_and_patch_specs() {
    use galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME;
    let fixture = Fixture::new(MockProvider::default());
    let vault = &fixture.vault;
    let id = "0123456789ab";
    let dir = vault.profiles_dir().join(format!("_import_{id}"));
    let path = write_import_work_spec(&dir, id);
    let mut spec: LaunchSpec = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let LaunchAction::ExtractArchive { password_file, .. } = &mut spec.action else {
        unreachable!()
    };
    *password_file = Some(ARCHIVE_PASSWORD_FILENAME.into());
    fs::write(&path, serde_json::to_vec(&spec).unwrap()).unwrap();
    let imported = path.with_file_name(ARCHIVE_PASSWORD_FILENAME);
    fs::write(&imported, "旧密码").unwrap();
    let other = vault.profiles_dir().join("_import_aaaaaaaaaaaa/spec");
    fs::create_dir_all(&other).unwrap();
    fs::copy(&path, other.join(galvault_core::LAUNCH_SPEC_FILENAME)).unwrap();
    fs::write(other.join(ARCHIVE_PASSWORD_FILENAME), "其他数据").unwrap();
    let patch_dir = vault
        .specs_root()
        .join(format!("_patch_{}", spec.session_nonce))
        .join("spec");
    fs::create_dir_all(&patch_dir).unwrap();
    spec.action = LaunchAction::PatchArchive {
        archive_relative_path: "patch.zip".into(),
        password: None,
        password_file: Some(ARCHIVE_PASSWORD_FILENAME.into()),
    };
    fs::write(
        patch_dir.join(galvault_core::LAUNCH_SPEC_FILENAME),
        serde_json::to_vec(&spec).unwrap(),
    )
    .unwrap();
    let patched = patch_dir.join(ARCHIVE_PASSWORD_FILENAME);
    fs::write(&patched, "旧补丁密码").unwrap();
    fixture.service.prepare_existing_vault(vault).unwrap();
    assert!(!imported.exists() && !patched.exists());
    assert!(path.is_file());
    assert_eq!(
        fs::read_to_string(other.join(ARCHIVE_PASSWORD_FILENAME)).unwrap(),
        "其他数据"
    );
}

#[test]
fn cancel_and_orphan_cleanup_preserve_unrecognized_import_work_directory() {
    let fixture = Fixture::new(MockProvider::default());
    let staged = fixture.stage(&fixture.source("zip")).unwrap();
    let id = &staged.staging_id;
    let work = fixture.vault.profiles_dir().join(format!("_import_{id}"));
    fs::create_dir(&work).unwrap();
    let file = work.join("new.dat");
    fs::write(&file, b"new").unwrap();
    fixture.service.cancel_isolated_import(id).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"new");
    write_import_work_spec(&work, "another-stage");
    fixture.service.cancel_isolated_import(id).unwrap();
    let cleanup = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!((cleanup.removed_count, cleanup.skipped_count), (0, 1));
    assert_eq!(fs::read(&file).unwrap(), b"new");
}

#[test]
fn cancelling_import_retries_profile_cleanup_after_game_staging_has_been_removed() {
    let fixture = Fixture::new(MockProvider::default());
    let source = fixture.source("zip");
    let staged = fixture.stage(&source).unwrap();
    let game_stage = fixture
        .vault
        .games_dir()
        .join(format!("_staging_{}", staged.staging_id));
    let profile_stage = fixture
        .vault
        .profiles_dir()
        .join(format!("_import_{}", staged.staging_id));
    let file = write_import_work_spec(&profile_stage, &staged.staging_id);
    let locked = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&file)
        .unwrap();

    let err = fixture
        .service
        .cancel_isolated_import(&staged.staging_id)
        .unwrap_err();
    assert!(err.contains("清理隔离输入暂存目录"), "{err}");
    assert!(!game_stage.exists());
    assert!(file.exists());
    drop(locked);
    fixture
        .service
        .cancel_isolated_import(&staged.staging_id)
        .unwrap();
    assert!(!profile_stage.exists());
    assert!(source.exists());
}

#[test]
fn msi_import_preserves_cover_and_reports_locked_source_file() {
    let fixture = Fixture::new(MockProvider::default());
    let source = fixture.source("MSI");
    let staged = fixture.stage(&source).unwrap();
    assert_eq!(staged.source_kind, "installer");
    let source_lock = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&source)
        .unwrap();
    let cover = fixture
        .vault
        .games_dir()
        .join(format!("_staging_{}", staged.staging_id))
        .join("封面.png");
    let bytes = cover_png([8, 4, 4, 255]);
    fs::write(&cover, &bytes).unwrap();
    let mut request = finalize_request(staged.staging_id);
    request.cover_image_path = Some(cover.to_string_lossy().into_owned());
    let result = fixture.service.finalize_isolated_import(request).unwrap();
    assert!(!result.source_deleted);
    let warning = result.source_delete_warning.as_ref().unwrap();
    assert!(warning.contains("全部 1 个源文件均未删除"));
    assert!(warning.contains("Setup.MSI") && warning.contains("删除原文件"));
    assert!(source.is_file());
    assert!(!cover.exists());
    let archived = Path::new(result.profile.cover_image_path.as_deref().unwrap());
    assert_eq!(
        archived.parent(),
        Some(fixture.vault.covers_dir().as_path())
    );
    assert_eq!(fs::read(archived).unwrap(), bytes);
    let wire = serde_json::to_value(result).unwrap();
    assert!(wire["gameId"].is_string());
    assert_eq!(wire["sourceDeleted"], false);
    assert!(wire["sourceDeleteWarning"].is_string());
    drop(source_lock);
}

#[test]
fn shutdown_blocks_all_entries_and_waits_for_delayed_settlement() {
    let fixture = Fixture::new(MockProvider::default());
    let source = fixture.source("msi");
    let service = &fixture.service;
    let lease = service
        .coordinator
        .reserve(SandboxTaskKind::Game, Some("game_target"))
        .unwrap();
    lease.settling();
    assert!(service.begin_shutdown());
    assert!(!service.begin_shutdown());
    assert!(
        service
            .launch_game("game_target", None)
            .unwrap_err()
            .contains("正在退出")
    );
    assert!(fixture.stage(&source).unwrap_err().contains("正在退出"));
    assert!(fixture.runtime(&source).unwrap_err().contains("正在退出"));
    let (done, result) = mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            done.send(service.finish_shutdown_with_timeout(Duration::from_millis(20)))
                .unwrap();
        });
        assert_eq!(
            result.recv_timeout(Duration::from_millis(75)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert!(!service.shutdown_ready());
        scope.spawn(move || drop(lease)).join().unwrap();
        assert_eq!(result.recv_timeout(TIMEOUT), Ok(Ok(())));
        assert!(service.shutdown_ready());
    });
}

#[test]
fn hung_import_and_patch_exec_release_staging_after_shutdown_confirmation() {
    for patch in [false, true] {
        let (entered, started) = mpsc::channel();
        let fixture = Fixture::new(MockProvider {
            wait_for_destruction: Some(entered),
            ..Default::default()
        });
        let service = &fixture.service;
        let game = fixture.game();
        let source = fixture.source("exe");
        std::thread::scope(|scope| {
            let task = scope.spawn(|| {
                if patch {
                    service
                        .apply_game_patch(patch_tests::patch_request(&game.game_id, &source))
                        .is_err()
                } else {
                    fixture.stage(&source).is_err()
                }
            });
            started.recv_timeout(TIMEOUT).unwrap();
            assert!(service.begin_shutdown());
            service
                .finish_shutdown_with_timeout(Duration::ZERO)
                .unwrap();
            assert!(task.join().unwrap());
            assert!(service.shutdown_ready());
        });
        assert!(source.is_file());
        assert!(service.wait_for_session_idle(Duration::ZERO));
        assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 1);
        assert!(fixture.mock.current.lock().unwrap().is_none());
    }
}

#[test]
fn shutdown_fallback_stops_the_registered_sandbox_and_waits_for_owner() {
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        exec_fails: true,
        ..MockProvider::default()
    });
    let source = fixture.source("exe");
    let service = &fixture.service;
    let (done, result) = mpsc::channel();

    std::thread::scope(|scope| {
        let import = scope.spawn(|| fixture.stage(&source));
        exec.reached.recv_timeout(TIMEOUT).unwrap();
        assert!(service.begin_shutdown());
        scope.spawn(move || {
            done.send(service.finish_shutdown_with_timeout(Duration::from_millis(25)))
                .unwrap();
        });
        stop.reached.recv_timeout(TIMEOUT).unwrap();
        stop.release.send(()).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_millis(75)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        assert!(!service.shutdown_ready());
        exec.release.send(()).unwrap();
        assert!(import.join().unwrap().is_err());
        assert_eq!(result.recv_timeout(TIMEOUT), Ok(Ok(())));
        assert!(service.shutdown_ready());
        assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 1);
    });
}

#[test]
fn shutdown_requests_game_flush_and_waits_for_session_commit() {
    let (exec_gate, exec) = gate();
    let (stop_gate, stop) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        stop_gate: Some(stop_gate),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    let game = fixture.game();
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let db_guard = service.db_write_lock.lock().unwrap();
    let (finished, result) = mpsc::channel();

    std::thread::scope(|scope| {
        assert!(service.begin_shutdown());
        scope.spawn(move || finished.send(service.finish_shutdown()).unwrap());
        let token = wait_for_stop_flush_token(&runtime);
        assert!(stop.reached.try_recv().is_err(), "必须先给客体留出刷盘窗口");
        write_stop_flush_ack(&runtime, token, FLUSH_SOURCE_MAIN_AGENT);
        stop.reached.recv_timeout(TIMEOUT).unwrap();
        stop.release.send(()).unwrap();
        exec.release.send(()).unwrap();
        let still_waiting = result.recv_timeout(Duration::from_millis(75));
        drop(db_guard);
        assert_eq!(still_waiting, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(result.recv_timeout(TIMEOUT), Ok(Ok(())));
        assert!(service.shutdown_ready());
    });

    let sessions = VaultDb::open(fixture.vault.db_path())
        .unwrap()
        .list_play_sessions(&game.game_id)
        .unwrap();
    assert_eq!(sessions[0].exit_status, "stoppedByUser");
    assert!(sessions[0].ended_at.is_some());
    assert_eq!(service.list_snapshots(&game.game_id).unwrap().len(), 1);
}

#[test]
fn flush_signal_replaces_the_file_and_cleans_up_after_publication_failure() {
    let fixture = Fixture::new(MockProvider::default());
    let dir = fixture.root.join("signals");
    let signal = dir.join(galvault_core::FLUSH_SIGNAL_FILENAME);
    let previous = fixture.root.join("previous");
    write_flush_signal_token(&signal, "first").unwrap();
    // 硬链接保留原文件，原地截断会同时改变它的内容。
    fs::hard_link(&signal, &previous).unwrap();
    write_flush_signal_token(&signal, "second").unwrap();
    assert_eq!(fs::read(&previous).unwrap(), b"first\n");
    assert_eq!(fs::read(&signal).unwrap(), b"second\n");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);

    let lock = OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&signal)
        .unwrap();
    let err = write_flush_signal_token(&signal, "blocked").unwrap_err();
    assert!(err.contains("原子发布刷盘信号"));
    drop(lock);
    assert_eq!(fs::read(&signal).unwrap(), b"second\n");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
}

fn flush_token_seq(token: &str) -> u64 {
    let (seq, id) = token.strip_prefix("seq-").unwrap().split_once('-').unwrap();
    assert_eq!(seq.len(), 16);
    assert_eq!(id.len(), 32);
    assert!(seq.bytes().chain(id.bytes()).all(|b| b.is_ascii_hexdigit()));
    assert_eq!(Uuid::parse_str(id).unwrap().get_version_num(), 4);
    u64::from_str_radix(seq, 16).unwrap()
}

fn wait_for_stop_flush_token(runtime: &ActiveSessionRuntime) -> String {
    let signal = runtime.vault.flush_signal_path(&runtime.game_id).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(token) = fs::read_to_string(&signal)
            && !token.trim().is_empty()
        {
            assert!(flush_token_seq(token.trim()) > 0);
            return token.trim().to_owned();
        }
        assert!(Instant::now() < deadline, "未观察到刷盘信号");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn write_stop_flush_ack(runtime: &ActiveSessionRuntime, token: String, source: &str) {
    let ack = FlushAck {
        session_nonce: runtime.session_nonce.clone(),
        token,
        flushed_at: SystemTimeSource.now_utc_rfc3339(),
        registry_exported: true,
        synced_key_count: 1,
        source: Some(source.into()),
        error: None,
    };
    fs::write(
        runtime.vault.flush_ack_path(&runtime.game_id).unwrap(),
        serde_json::to_vec(&ack).unwrap(),
    )
    .unwrap();
}

#[test]
fn emergency_flush_deadline_includes_locks_and_signal_write_and_discards_late_publication() {
    let (exec_gate, exec) = gate();
    let (write_gate, write) = gate();
    let (flush_token_sent, fallback) = mpsc::channel();
    let mut fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        flush_token_sent: Some(flush_token_sent),
        ..MockProvider::default()
    });
    let budget = Duration::from_millis(200);
    Arc::get_mut(&mut fixture.service)
        .unwrap()
        .emergency_flush_timeout = budget;
    let service = &fixture.service;
    let game = fixture.game();
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let signal = fixture.vault.flush_signal_path(&game.game_id).unwrap();
    let (done, result) = mpsc::channel();
    std::thread::scope(|scope| {
        let locked = service.active_game.lock().unwrap();
        scope.spawn(|| done.send(service.handle_system_power_suspend()).unwrap());
        let outcome = result.recv_timeout(Duration::from_secs(1));
        drop(locked);
        assert_eq!(outcome, Ok(Ok(false)));

        // 临时信号已落盘，模拟发布阶段迟迟无法继续。调用方必须在放行前超时。
        *runtime.before_emergency_publish.lock().unwrap() =
            Some(Box::new(move || write_gate.block()));
        let started = Instant::now();
        scope.spawn(|| done.send(service.handle_system_power_suspend()).unwrap());
        write.reached.recv_timeout(TIMEOUT).unwrap();
        let outcome = result.recv_timeout(Duration::from_secs(1));
        let elapsed = started.elapsed();
        write.release.send(()).unwrap();
        assert_eq!(outcome, Ok(Ok(false)));
        assert!(
            elapsed >= budget && elapsed < Duration::from_secs(1),
            "{elapsed:?}"
        );
    });
    {
        let _guard = runtime.flush_signal_lock.lock().unwrap();
        assert!(!signal.exists());
        assert!(
            fs::read_dir(signal.parent().unwrap())
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".flush_now."))
        );
    }
    assert!(fallback.try_recv().is_err());
    let status = service.get_power_guard_status().unwrap();
    assert!(status.last_emergency_flush_at.is_none() && status.last_complete_flush_at.is_none());
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn emergency_signal_io_failure_uses_registry_fallback_but_invalid_path_does_not() {
    let (exec_gate, exec) = gate();
    let (flush_token_sent, fallback) = mpsc::channel();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        flush_token_sent: Some(flush_token_sent),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let signal = fixture.vault.flush_signal_path(&game.game_id).unwrap();
    fs::create_dir(&signal).unwrap();
    assert!(
        service
            .handle_system_power_suspend()
            .unwrap_err()
            .contains("普通文件")
    );
    assert!(fallback.try_recv().is_err());
    fs::remove_dir(&signal).unwrap();
    let lock = OpenOptions::new()
        .create_new(true)
        .write(true)
        .share_mode(0)
        .open(&signal)
        .unwrap();
    std::thread::scope(|scope| {
        let flush = scope.spawn(|| service.handle_system_power_suspend());
        let token = fallback.recv_timeout(Duration::from_millis(700)).unwrap();
        assert_eq!(flush_token_seq(&token), 2);
        write_stop_flush_ack(&runtime, token, "flush-now");
        assert!(flush.join().unwrap().unwrap());
    });
    drop(lock);
    assert!(fs::read(&signal).unwrap().is_empty());
    assert!(fallback.try_recv().is_err());
    let status = service.get_power_guard_status().unwrap();
    assert!(status.last_emergency_flush_at.is_some());
    assert!(status.last_complete_flush_at.is_none());
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn fallback_errors_keep_listening_until_a_matching_flush_ack_clears_them() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    service.set_power_guard_listening(true);
    service.launch_game(&fixture.game().game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    for (result, expected) in [(Ok(7), "退出码为 7"), (Err("exec"), "测试注入失败")] {
        let provider: Arc<dyn SandboxProvider> = Arc::new(MockProvider {
            flush_result: Some(result),
            ..MockProvider::default()
        });
        spawn_registry_flush_fallback(&provider, &runtime, &runtime.next_flush_request());
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let status = service.get_power_guard_status().unwrap();
            assert!(status.listening && status.last_emergency_flush_at.is_none());
            if status
                .last_error
                .as_deref()
                .is_some_and(|e| e.contains(expected))
            {
                break;
            }
            assert!(Instant::now() < deadline, "未收到兜底错误：{status:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    assert!(!service.handle_power_status_change(None).unwrap());
    assert!(
        service
            .get_power_guard_status()
            .unwrap()
            .last_error
            .is_some()
    );
    std::thread::scope(|scope| {
        let flush = scope.spawn(|| service.handle_system_power_suspend());
        let token = wait_for_stop_flush_token(&runtime);
        write_stop_flush_ack(&runtime, token, "signal-registry");
        assert!(flush.join().unwrap().unwrap());
    });
    let status = service.get_power_guard_status().unwrap();
    assert!(status.listening && status.last_error.is_none());
    assert!(status.last_emergency_flush_at.is_some());
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn light_emergency_and_stop_flushes_share_one_sequence() {
    let (exec_gate, exec) = gate();
    let (flush_token_sent, fallback) = mpsc::channel();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        flush_token_sent: Some(flush_token_sent),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    service.launch_game(&fixture.game().game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let signal = runtime.vault.flush_signal_path(&runtime.game_id).unwrap();

    assert!(service.handle_query_end_session_cancellable(None).unwrap());
    let a = wait_for_stop_flush_token(&runtime);
    assert_eq!(flush_token_seq(&a), 1);
    fs::remove_file(&signal).unwrap();
    write_stop_flush_ack(&runtime, a, FLUSH_SOURCE_MAIN_AGENT);
    std::thread::scope(|scope| {
        // A 的完整回执不能替 B 确认，B 的信号和兜底命令必须使用同一令牌。
        let emergency = scope.spawn(|| service.handle_system_power_suspend());
        let b = fallback.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(flush_token_seq(&b), 2);
        assert_eq!(wait_for_stop_flush_token(&runtime), b);
        write_stop_flush_ack(&runtime, b, "flush-now");
        assert!(emergency.join().unwrap().unwrap());

        fs::remove_file(&signal).unwrap();
        let stop = scope.spawn(|| service.stop_active_game());
        let c = wait_for_stop_flush_token(&runtime);
        assert_eq!(flush_token_seq(&c), 3);
        write_stop_flush_ack(&runtime, c, FLUSH_SOURCE_MAIN_AGENT);
        stop.join().unwrap().unwrap();
    });
    assert_eq!(service.flush_history.lock().unwrap().last_confirmed_seq, 3);
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn same_sequence_fallback_error_cannot_override_confirmation() {
    let history = Mutex::new(FlushHistory::default());
    history.lock().unwrap().confirm(7);
    record_flush_error(&history, 7, "迟到的失败".into());
    assert!(history.lock().unwrap().last_error.is_none());
    record_flush_error(&history, 8, "下次失败".into());
    assert_eq!(
        history.lock().unwrap().last_error.as_deref(),
        Some("下次失败")
    );
}

#[test]
fn late_fallback_failure_cannot_dirty_a_newer_confirmed_flush() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..MockProvider::default()
    });
    let service = &fixture.service;
    service.launch_game(&fixture.game().game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let (flush_gate, blocked) = gate();
    let (flush_token_sent, fallback) = mpsc::channel();
    let provider: Arc<dyn SandboxProvider> = Arc::new(MockProvider {
        flush_token_sent: Some(flush_token_sent),
        flush_gate: Some(flush_gate),
        flush_result: Some(Err("exec")),
        ..MockProvider::default()
    });
    let a = runtime.next_flush_request();
    spawn_registry_flush_fallback(&provider, &runtime, &a);
    drop(provider);
    assert_eq!(fallback.recv_timeout(TIMEOUT).unwrap(), a.token);
    blocked.reached.recv_timeout(TIMEOUT).unwrap();
    std::thread::scope(|scope| {
        let flush = scope.spawn(|| service.handle_system_power_suspend());
        let b = wait_for_stop_flush_token(&runtime);
        assert!(flush_token_seq(&b) > a.seq);
        write_stop_flush_ack(&runtime, b, FLUSH_SOURCE_MAIN_AGENT);
        assert!(flush.join().unwrap().unwrap());
    });
    blocked.release.send(()).unwrap();
    // 兜底线程持有唯一的发送端，等它写完错误并退出后再检查状态。
    assert_eq!(
        fallback.recv_timeout(TIMEOUT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    let status = service.get_power_guard_status().unwrap();
    assert!(status.last_complete_flush_at.is_some() && status.last_error.is_none());
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn concurrent_emergency_requests_share_one_token_and_observe_both_ack_stages() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    let signal = fixture.vault.flush_signal_path(&game.game_id).unwrap();
    std::thread::scope(|scope| {
        let first = scope.spawn(|| service.handle_system_power_suspend());
        let token = wait_for_stop_flush_token(&runtime);
        let second = scope.spawn(|| service.handle_system_power_suspend());
        let deadline = Instant::now() + TIMEOUT;
        while runtime.emergency_flush.lock().unwrap().strong_count() < 2 {
            assert!(Instant::now() < deadline, "并发请求没有合并");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!service.handle_query_end_session_cancellable(None).unwrap());
        assert_eq!(fs::read_to_string(&signal).unwrap().trim(), token);
        write_stop_flush_ack(&runtime, token.clone(), "signal-registry");
        assert!(first.join().unwrap().unwrap());
        assert!(second.join().unwrap().unwrap());
        let status = service.get_power_guard_status().unwrap();
        assert!(status.last_emergency_flush_at.is_some());
        assert!(status.last_complete_flush_at.is_none());

        write_stop_flush_ack(&runtime, token, FLUSH_SOURCE_MAIN_AGENT);
        while service
            .get_power_guard_status()
            .unwrap()
            .last_complete_flush_at
            .is_none()
        {
            assert!(Instant::now() < deadline, "未记录同一令牌的完整归档确认");
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn stop_flush_budget_includes_signal_lock_and_notifies_only_after_publication() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..Default::default()
    });
    let service = &fixture.service;
    let game = fixture.game();
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    assert_eq!(
        service.active_game_title(&game.game_id).as_deref(),
        Some(game.title.as_str())
    );
    service
        .update_game_profile(UpdateGameProfileRequest {
            title: Some("新标题".into()),
            ..profile_update(&game.game_id)
        })
        .unwrap();
    assert_eq!(
        service.active_game_title(&game.game_id).as_deref(),
        Some("新标题")
    );
    let path = fixture.vault.flush_signal_path(&game.game_id).unwrap();
    let lock = runtime.flush_signal_lock.lock().unwrap();
    let start = Instant::now();
    let spent = MAX_EMERGENCY_FLUSH_TIMEOUT - Duration::from_millis(80);
    assert!(!request_stop_flush(
        &runtime,
        &service.provider,
        start - spent,
        || {}
    ));
    assert!(start.elapsed() < Duration::from_secs(1));
    drop(lock);
    assert!(!path.exists());
    assert!(request_stop_flush(
        &runtime,
        &service.provider,
        Instant::now(),
        || {
            let token = fs::read_to_string(&path).expect("发出停止通知前应能读取信号");
            write_stop_flush_ack(&runtime, token.trim().into(), FLUSH_SOURCE_MAIN_AGENT);
        }
    ));
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    assert!(service.active_game_title(&game.game_id).is_none());
}

#[test]
fn stop_flush_reports_only_matching_complete_ack_before_timeout() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    write_stop_flush_ack(
        &runtime,
        Uuid::new_v4().to_string(),
        FLUSH_SOURCE_MAIN_AGENT,
    );
    assert!(!request_stop_flush(
        &runtime,
        &service.provider,
        Instant::now(),
        || {}
    ));
    fs::remove_file(fixture.vault.flush_signal_path(&game.game_id).unwrap()).unwrap();

    std::thread::scope(|scope| {
        let flush =
            scope.spawn(|| request_stop_flush(&runtime, &service.provider, Instant::now(), || {}));
        let token = wait_for_stop_flush_token(&runtime);
        write_stop_flush_ack(&runtime, token, FLUSH_SOURCE_MAIN_AGENT);
        assert!(flush.join().unwrap());
    });
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
}

#[test]
fn user_stop_without_complete_flush_preserves_full_snapshot_history_and_commits_session() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        ..MockProvider::default()
    });
    let game = fixture.game();
    let service = &fixture.service;
    let mut db = VaultDb::open(fixture.vault.db_path()).unwrap();
    let snapshots_dir = fixture.vault.game_snapshots_dir(&game.game_id).unwrap();
    let mut history = Vec::new();
    for index in 0..galvault_core::MAX_AUTO_SNAPSHOTS_PER_GAME {
        let snapshot = create_snapshot_in_vault(
            &fixture.vault,
            &mut db,
            &game.game_id,
            SnapshotKind::Auto,
            None,
            format!("2026-01-01T00:00:{index:02}Z"),
        )
        .unwrap();
        let path = snapshots_dir.join(&snapshot.file_name);
        history.push((path.clone(), fs::read(&path).unwrap()));
    }
    let snapshots_before = db.list_snapshots_with_sha256(&game.game_id).unwrap();
    service.launch_game(&game.game_id, None).unwrap();
    exec.reached.recv_timeout(TIMEOUT).unwrap();
    let runtime = service.active_runtime().unwrap();
    std::thread::scope(|scope| {
        let stop = scope.spawn(|| service.stop_active_game());
        let token = wait_for_stop_flush_token(&runtime);
        // 仅注册表落盘，模拟 AppData 尚未归档。
        write_stop_flush_ack(&runtime, token, "flush-now");
        stop.join().unwrap().unwrap();
    });
    exec.release.send(()).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    assert!(fixture.mock.current.lock().unwrap().is_none());

    let sessions = db.list_play_sessions(&game.game_id).unwrap();
    assert_eq!(sessions[0].exit_status, "stoppedByUser");
    assert!(sessions[0].ended_at.is_some());
    assert_eq!(sessions[0].duration_seconds, 90);
    assert_eq!(
        db.get_last_run_diagnostics(&game.game_id)
            .unwrap()
            .unwrap()
            .stop_flush_unconfirmed,
        Some(true)
    );
    assert_eq!(
        db.get_game(&game.game_id)
            .unwrap()
            .unwrap()
            .total_play_seconds,
        90
    );
    assert_eq!(
        db.list_snapshots_with_sha256(&game.game_id).unwrap(),
        snapshots_before
    );
    assert_eq!(fs::read_dir(&snapshots_dir).unwrap().count(), history.len());
    for (path, bytes) in history {
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
#[allow(unsafe_code)]
fn end_session_returns_at_deadline_and_does_not_wait_twice() {
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{SMTO_BLOCK, SendMessageTimeoutW, WM_ENDSESSION};

    let fixture = Fixture::new(MockProvider::default());
    let service = &fixture.service;
    let guard = crate::PowerGuard::start(Arc::clone(service)).unwrap();
    let hwnd = HWND(guard.hwnd_raw() as *mut std::ffi::c_void);
    let operation = service.coordinator.reserve_operation().unwrap();
    let send_end_session = |wparam, timeout_ms| {
        let mut window_result = usize::MAX;
        // SAFETY: 窗口由仍存活的 guard 持有，结果地址在同步调用期间有效。
        let delivered = unsafe {
            SendMessageTimeoutW(
                hwnd,
                WM_ENDSESSION,
                WPARAM(wparam),
                LPARAM(0),
                SMTO_BLOCK,
                timeout_ms,
                Some(&mut window_result),
            )
        };
        assert_ne!(delivered, LRESULT(0));
        assert_eq!(window_result, 0);
    };

    send_end_session(0, 500);
    drop(
        service
            .coordinator
            .reserve_operation()
            .expect("取消关机后仍允许新操作"),
    );
    let started = Instant::now();
    send_end_session(1, 5000);
    assert!(started.elapsed() >= Duration::from_secs(3));
    assert!(!service.shutdown_ready());
    assert!(service.coordinator.reserve_operation().is_err());
    send_end_session(1, 500);

    guard.stop();
    drop(operation);
    assert!(service.wait_shutdown_ready(TIMEOUT));
}
