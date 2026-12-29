//! 第三关第二路集成单元测试：断网沙盒全隔离拆包/安装两阶段导入器（`isolated_import_tests.rs`）。
//!
//! 直接引用 `galvault_host::isolated_importer::*`，全程使用 `MockOfflineImportProvider`，不调用真实 `wsb.exe`。

mod common;

use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use galvault_core::{
    AGENT_STATUS_FILENAME, AgentLifecycleState, AgentPhase, AgentStatusReceipt, CoreError,
    CoreResult, GUEST_SPEC_DIR, GameStorageMode, LAUNCH_SPEC_FILENAME, LaunchAction, LaunchSpec,
    MAX_AGENT_STATUS_BYTES, MappedFolderSpec, NetworkMode, RtpKind, RuntimeModuleId,
    SANDBOX_GAME_DIR, SANDBOX_INPUT_DIR, SANDBOX_PROFILE_DIR, SANDBOX_RUNTIME_DIR,
    SandboxExecRequest, SandboxPolicy, SandboxProvider, SandboxRunAs, SandboxStartConfig,
    VaultLayout, build_wsb_inline_xml, validate_mapped_folder,
};
use galvault_host::isolated_importer::{
    ClassifiedImportSource, FinalizeIsolatedImportRequest, IsolatedImportManager,
    IsolatedImportTuning, StageIsolatedImportRequest, classify_import_source,
};
use galvault_host::runtime_pack::{
    RECEIPT_FILE_NAME, RuntimeFileDigest, RuntimeInstallOrigin, RuntimeModuleReceipt,
    compute_file_sha256_hex,
};
use galvault_host::{
    ContinueIsolatedImportRequest, IsolatedImportStagingResult, MAX_ISOLATED_IMPORT_RELAY_DEPTH,
    NestedRelayActionKind, SystemTimeSource, VaultDb,
};

static UT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 每次单测独占的 `%TEMP%` 深层隔离目录守卫（析构时自动彻底清理，绝不触碰 `D:\GalVaultData`）。
struct IsolatedTestEnv {
    base_dir: PathBuf,
    vault: VaultLayout,
}

impl IsolatedTestEnv {
    fn new(case_name: &str) -> Self {
        let seq = UT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let base_dir = std::env::temp_dir()
            .join(format!(
                "galvault-iso-import-ut-{}-{}-{}",
                case_name,
                std::process::id(),
                seq
            ))
            .join("workspace");
        let _ = fs::remove_dir_all(&base_dir);
        let vault_root = base_dir.join("vault");
        fs::create_dir_all(&vault_root).expect("创建临时测试 Vault 根应成功");
        let vault = VaultLayout::new(&vault_root).expect("初始化测试 VaultLayout 应成功");
        let base_dir = vault
            .root()
            .parent()
            .expect("测试 Vault 根目录必有父目录")
            .to_path_buf();
        vault
            .ensure_vault_dirs()
            .expect("创建测试 Vault 子目录应成功");
        Self { base_dir, vault }
    }

    fn install_stub_seven_zip(&self) {
        let seven_dir = self.vault.runtime_pack_dir().join("7zip");
        fs::create_dir_all(&seven_dir).unwrap();
        fs::write(seven_dir.join("7z.exe"), b"MZ-stub-7z").unwrap();
    }

    fn install_stub_guest_agent(&self) -> PathBuf {
        let agent = self.vault.guest_agent_exe_path();
        if let Some(p) = agent.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&agent, common::guest_agent_pe_fixture(b"isolated-import")).unwrap();
        agent
    }

    fn stage_outer(
        &self,
        manager: &IsolatedImportManager,
        provider: &MockOfflineImportProvider,
        name: &str,
        password: Option<&str>,
    ) -> IsolatedImportStagingResult {
        let source = self.base_dir.join(name);
        fs::write(&source, b"outer").unwrap();
        manager
            .stage_import(
                &self.vault,
                provider,
                StageIsolatedImportRequest {
                    source_path: source.display().to_string(),
                    password: password.map(str::to_owned),
                    installer_args: vec![],
                },
            )
            .unwrap()
    }

    /// 失败时只保留原暂存，成功时只保留同名的新暂存。
    fn only_stage(&self, staging_id: &str) -> PathBuf {
        let dir = self
            .vault
            .games_dir()
            .join(format!("_staging_{staging_id}"));
        assert!(dir.is_dir());
        assert_eq!(fs::read_dir(self.vault.games_dir()).unwrap().count(), 1);
        assert_eq!(fs::read_dir(self.vault.profiles_dir()).unwrap().count(), 0);
        dir
    }
}

impl Drop for IsolatedTestEnv {
    fn drop(&mut self) {
        if let Some(top) = self.base_dir.parent() {
            let _ = fs::remove_dir_all(top);
        }
    }
}

#[derive(Clone, Debug)]
enum MockStatusFault {
    None,
    ArchiveFailure {
        code: i32,
        detail: &'static str,
        transport_error: bool,
    },
    OversizedStatus,
    MismatchedNonce,
    MissingReceipt,
    WrongPhase,
    Incomplete,
    MissingExit,
    InstallerExit(i32),
    ReceiptExit(i32),
    PlantJunction {
        target_dir: PathBuf,
    },
}

const WRONG_PASSWORD_DETAIL: &str =
    "7-Zip 解压发生致命错误，请检查解压密码、压缩包完整性和分卷是否齐全（退出码 2）";

/// 模拟 Windows Sandbox 行为的纯内存/文件系统零执行 `SandboxProvider`：
/// - 严格调用 `build_wsb_inline_xml` 验证断网、禁剪贴板、无 `ForbiddenMount`、只读 `Spec` 挂载；
/// - 校验宿主机拷贝到 `C:\GalVault\Input` 的归档/分卷文件完整性；
/// - 从强制只读挂载的 `C:\GalVault\Spec\launch_spec.json` 读取启动规格，并断言可写 Profile 中不含 `launch_spec.json`；
/// - 模拟 `guest-agent` 解压或安装输出候选游戏文件与 `agent_status.json`（或各类安全异常注入）。
struct MockOfflineImportProvider {
    recorded_configs: Mutex<Vec<SandboxStartConfig>>,
    recorded_execs: Mutex<Vec<SandboxExecRequest>>,
    observed_input_files: Mutex<Vec<String>>,
    observed_action: Mutex<Option<LaunchAction>>,
    observed_password: Mutex<Option<String>>,
    active_sandboxes: Mutex<Vec<String>>,
    fault: MockStatusFault,
    simulated_extracted_files: Vec<(String, Vec<u8>)>,
}

impl MockOfflineImportProvider {
    fn new(simulated_extracted_files: Vec<(&str, &[u8])>, simulate_wrong_password: bool) -> Self {
        Self::with_fault(
            simulated_extracted_files,
            if simulate_wrong_password {
                MockStatusFault::ArchiveFailure {
                    code: 2,
                    detail: WRONG_PASSWORD_DETAIL,
                    transport_error: false,
                }
            } else {
                MockStatusFault::None
            },
        )
    }

    fn with_fault(simulated_extracted_files: Vec<(&str, &[u8])>, fault: MockStatusFault) -> Self {
        Self {
            recorded_configs: Mutex::new(Vec::new()),
            recorded_execs: Mutex::new(Vec::new()),
            observed_input_files: Mutex::new(Vec::new()),
            observed_action: Mutex::new(None),
            observed_password: Mutex::new(None),
            active_sandboxes: Mutex::new(Vec::new()),
            fault,
            simulated_extracted_files: simulated_extracted_files
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_vec()))
                .collect(),
        }
    }
}

impl SandboxProvider for MockOfflineImportProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        // 强制经过真实 WSB XML 生成器与 validate_mapped_folder 安全防线校验！
        let xml = build_wsb_inline_xml(config)?;
        assert_eq!(config.memory_mb, None);
        assert!(!xml.contains("<MemoryInMB>"));
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
        assert!(
            xml.contains("<Networking>Disable</Networking>"),
            "隔离拆包沙盒必须强制物理断网"
        );
        assert!(
            xml.contains("<ClipboardRedirection>Disable</ClipboardRedirection>"),
            "隔离拆包沙盒必须禁用剪贴板重定向"
        );
        assert!(
            xml.contains("<AudioInput>Disable</AudioInput>"),
            "隔离拆包沙盒必须禁用麦克风输入"
        );
        assert!(
            xml.contains("<VideoInput>Disable</VideoInput>"),
            "隔离拆包沙盒必须禁用摄像头输入"
        );

        self.recorded_configs.lock().unwrap().push(config.clone());
        let id = format!("mock-wsb-{}", self.recorded_configs.lock().unwrap().len());
        self.active_sandboxes.lock().unwrap().push(id.clone());
        Ok(id)
    }

    fn connect(&self, _sandbox_id: &str) -> CoreResult<()> {
        Ok(())
    }

    fn exec(&self, _sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.recorded_execs.lock().unwrap().push(request.clone());

        let cfg = self
            .recorded_configs
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("start 必须在 exec 前调用");

        let find_host_mount = |sb_target: &str| -> MappedFolderSpec {
            cfg.mapped_folders
                .iter()
                .find(|m| m.sandbox_folder.eq_ignore_ascii_case(sb_target))
                .expect("必须存在预期挂载点")
                .clone()
        };

        let input = find_host_mount(SANDBOX_INPUT_DIR);
        assert!(input.read_only, "隔离输入仓必须只读");
        let host_input = input.host_folder;
        let spec_mount = find_host_mount(GUEST_SPEC_DIR);
        assert!(spec_mount.read_only, "C:\\GalVault\\Spec 必须强制只读挂载");
        let host_spec = spec_mount.host_folder;
        let host_game = find_host_mount(SANDBOX_GAME_DIR).host_folder;
        let host_profile = find_host_mount(SANDBOX_PROFILE_DIR).host_folder;

        if request.run_as == SandboxRunAs::ExistingLogin {
            // 记录沙盒只读输入仓内看到的所有文件名
            let mut input_names: Vec<String> = fs::read_dir(&host_input)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            input_names.sort();
            *self.observed_input_files.lock().unwrap() = input_names;

            // 断言可写 Profile 目录中严禁写入 launch_spec.json，必须由只读 Spec 目录提供
            assert!(
                !host_profile.join(LAUNCH_SPEC_FILENAME).exists(),
                "launch_spec.json 严禁再写入可写 Profile 目录"
            );
            let spec_raw = fs::read_to_string(host_spec.join(LAUNCH_SPEC_FILENAME)).unwrap();
            let spec: LaunchSpec = serde_json::from_str(&spec_raw).unwrap();
            spec.validate().expect("launch_spec.json 必须合法");
            assert!(!spec_raw.contains("\"password\""));
            let file = host_spec.join(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME);
            if let LaunchAction::ExtractArchive {
                password_file: Some(_),
                ..
            } = &spec.action
            {
                let value = fs::read_to_string(file).unwrap();
                assert!(!spec_raw.contains(&value));
                *self.observed_password.lock().unwrap() = Some(value);
            } else {
                assert!(!file.exists());
                assert_eq!(fs::read_dir(&host_spec).unwrap().count(), 1);
            }
            *self.observed_action.lock().unwrap() = Some(spec.action.clone());
            let run_id = spec.game_id.strip_prefix("import_").unwrap();
            assert_eq!(run_id.len(), 12);
            assert!(run_id.bytes().all(|c| c.is_ascii_hexdigit()));
            let work = host_input.parent().unwrap();
            assert!(work.ends_with(format!("_import_{run_id}")));
            assert_eq!(host_input, work.join("input"));
            assert_eq!(host_spec, work.join("spec"));
            assert_eq!(host_profile, work.join("profile"));
            assert!(host_game.ends_with(format!("_import_output_{run_id}")));
            assert!(spec.launch_args.is_empty());
            assert_eq!(spec.override_exe_relative_path, None);
            assert!(!spec.capture_screenshots);

            match &self.fault {
                MockStatusFault::ArchiveFailure {
                    code,
                    detail,
                    transport_error,
                } => {
                    let failed_receipt = AgentStatusReceipt {
                        session_nonce: spec.session_nonce,
                        phase: AgentPhase::LaunchGame,
                        state: AgentLifecycleState::Failed,
                        game_pid: Some(2048),
                        exit_code: Some(*code),
                        started_at_ms: 100,
                        updated_at_ms: 200,
                        finished_at_ms: Some(200),
                        synced_registry_keys: Vec::new(),
                        migrated_appdata_dirs: Vec::new(),
                        candidate_executables: Vec::new(),
                        message: Some((*detail).to_string()),
                        diagnostics: None,
                    };
                    fs::write(
                        host_profile.join(AGENT_STATUS_FILENAME),
                        serde_json::to_vec_pretty(&failed_receipt).unwrap(),
                    )
                    .unwrap();
                    return if *transport_error {
                        Err(CoreError::SandboxProvider {
                            operation: "exec",
                            exit_code: Some(1),
                            message: "模拟沙盒命令非正常结束".to_string(),
                        })
                    } else {
                        Ok(1)
                    };
                }
                MockStatusFault::OversizedStatus => {
                    let huge = vec![b' '; (MAX_AGENT_STATUS_BYTES as usize) + 1024];
                    fs::write(host_profile.join(AGENT_STATUS_FILENAME), huge).unwrap();
                    return Ok(0);
                }
                MockStatusFault::MismatchedNonce => {
                    let wrong_nonce_receipt = AgentStatusReceipt {
                        session_nonce: "forged-stale-session-nonce".to_string(),
                        phase: AgentPhase::LaunchGame,
                        state: AgentLifecycleState::Completed,
                        game_pid: Some(4096),
                        exit_code: Some(0),
                        started_at_ms: 100,
                        updated_at_ms: 220,
                        finished_at_ms: Some(220),
                        synced_registry_keys: Vec::new(),
                        migrated_appdata_dirs: Vec::new(),
                        candidate_executables: Vec::new(),
                        message: Some("伪造的旧会话回执".to_string()),
                        diagnostics: None,
                    };
                    fs::write(
                        host_profile.join(AGENT_STATUS_FILENAME),
                        serde_json::to_vec_pretty(&wrong_nonce_receipt).unwrap(),
                    )
                    .unwrap();
                    return Ok(0);
                }
                MockStatusFault::PlantJunction { target_dir } => {
                    let junc = host_game.join("evil_junction");
                    let out = std::process::Command::new("cmd")
                        .args([
                            "/C",
                            "mklink",
                            "/J",
                            &junc.to_string_lossy(),
                            &target_dir.to_string_lossy(),
                        ])
                        .output()
                        .expect("执行 mklink /J 应成功");
                    assert!(out.status.success(), "创建输出目录 Junction 应成功");
                }
                MockStatusFault::InstallerExit(code) => return Ok(*code),
                MockStatusFault::ReceiptExit(_)
                | MockStatusFault::WrongPhase
                | MockStatusFault::Incomplete
                | MockStatusFault::MissingExit
                | MockStatusFault::MissingReceipt
                | MockStatusFault::None => {}
            }

            // 模拟沙盒内拆包/安装向 C:\GalVault\Game 写出产物文件
            let mut reported_exes = Vec::new();
            for (rel_path, content) in &self.simulated_extracted_files {
                let target = host_game.join(rel_path);
                if let Some(p) = target.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                fs::write(&target, content).unwrap();
                if rel_path.to_ascii_lowercase().ends_with(".exe") {
                    reported_exes.push(rel_path.clone());
                }
            }

            if matches!(self.fault, MockStatusFault::MissingReceipt) {
                return Ok(0);
            }
            let mut ok_receipt = AgentStatusReceipt {
                session_nonce: spec.session_nonce,
                phase: AgentPhase::LaunchGame,
                state: AgentLifecycleState::Completed,
                game_pid: Some(4096),
                exit_code: Some(match self.fault {
                    MockStatusFault::ReceiptExit(code) => code,
                    _ => 0,
                }),
                started_at_ms: 100,
                updated_at_ms: 220,
                finished_at_ms: Some(220),
                synced_registry_keys: Vec::new(),
                migrated_appdata_dirs: Vec::new(),
                candidate_executables: reported_exes,
                message: Some("断网沙盒隔离解压已完成".to_string()),
                diagnostics: None,
            };
            match self.fault {
                MockStatusFault::WrongPhase => ok_receipt.phase = AgentPhase::SystemSetup,
                MockStatusFault::Incomplete => ok_receipt.state = AgentLifecycleState::GameRunning,
                MockStatusFault::MissingExit => ok_receipt.exit_code = None,
                _ => {}
            }
            fs::write(
                host_profile.join(AGENT_STATUS_FILENAME),
                serde_json::to_vec_pretty(&ok_receipt).unwrap(),
            )
            .unwrap();

            // 验证 launch_spec 动作类型符合预期
            assert!(matches!(
                spec.action,
                LaunchAction::ExtractArchive { .. } | LaunchAction::RunInstaller { .. }
            ));
        }

        Ok(0)
    }

    fn share(&self, _sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        validate_mapped_folder(folder)?;
        Ok(())
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        Ok(self.active_sandboxes.lock().unwrap().clone())
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        self.active_sandboxes
            .lock()
            .unwrap()
            .retain(|id| id != sandbox_id);
        Ok(())
    }
}

fn test_manager(agent_bin: PathBuf) -> IsolatedImportManager {
    IsolatedImportManager::new().with_test_options(
        IsolatedImportTuning {
            existing_login_poll_interval: Duration::from_millis(10),
            existing_login_timeout: Duration::from_secs(2),
        },
        Arc::new(SystemTimeSource),
        Some(agent_bin),
        false,
    )
}

fn relay_request(stage: &IsolatedImportStagingResult, name: &str) -> ContinueIsolatedImportRequest {
    ContinueIsolatedImportRequest {
        staging_id: stage.staging_id.clone(),
        relative_path: name.into(),
        action_kind: NestedRelayActionKind::ExtractArchive,
        password: None,
        installer_args: vec![],
    }
}

fn finalize_relay(
    vault: &VaultLayout,
    manager: &IsolatedImportManager,
    staged: IsolatedImportStagingResult,
    delete_original_source: bool,
) {
    let mut db = VaultDb::open_in_vault(vault).unwrap();
    let result = manager
        .finalize_import(
            vault,
            &mut db,
            FinalizeIsolatedImportRequest {
                staging_id: staged.staging_id,
                title: staged.suggested_title,
                exe_relative_path: "Game.exe".into(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
                delete_original_source,
            },
        )
        .unwrap();
    let game = vault.game_dir(&result.profile.game_id).unwrap();
    assert_eq!(fs::read(game.join("Game.exe")).unwrap(), b"MZ-game");
    assert!(!game.join(".galvault_stage_meta.json").exists());
    assert_eq!(result.source_deleted, delete_original_source);
    assert!(result.source_delete_warning.is_none());
}

#[test]
fn relay_uses_independent_passwords_preserves_failed_stage_and_retries_in_place() {
    let env = IsolatedTestEnv::new("relay-password");
    env.install_stub_seven_zip();
    let manager = test_manager(env.install_stub_guest_agent());
    let inner = r"目录\inner.7z";
    let outer = MockOfflineImportProvider::new(vec![(inner, b"encrypted")], false);
    let stage = env.stage_outer(&manager, &outer, "外层.7z", Some("密码一"));
    assert_eq!((stage.relay_depth, stage.max_relay_depth), (0, 5));
    assert_eq!(stage.nested_archive_candidates[0].relative_path, inner);
    assert!(stage.exe_candidates.is_empty());
    assert_eq!(
        outer.observed_password.lock().unwrap().as_deref(),
        Some("密码一")
    );

    let dir = env.only_stage(&stage.staging_id);
    let metadata = dir.join(".galvault_stage_meta.json");
    let original = fs::read(&metadata).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(json["relayDepth"], 0);
    assert_eq!(json["suggestedTitle"], "外层");
    let mut req = relay_request(&stage, inner);
    req.password = Some("错密码".into());
    let wrong = MockOfflineImportProvider::new(vec![], true);
    let error = manager
        .continue_import(&env.vault, &wrong, req.clone())
        .unwrap_err();
    assert_eq!(error, WRONG_PASSWORD_DETAIL);
    assert!(wrong.list().unwrap().is_empty());
    assert_eq!(env.only_stage(&stage.staging_id), dir);
    assert_eq!(fs::read(&metadata).unwrap(), original);
    assert_eq!(fs::read(dir.join(inner)).unwrap(), b"encrypted");

    req.password = Some("密码二".into());
    let retry = MockOfflineImportProvider::new(
        vec![
            ("Game.exe", b"MZ-game"),
            ("Game.ini", b"[Game]\r\nRTP=RPGVXAce\r\n"),
        ],
        false,
    );
    let next = manager.continue_import(&env.vault, &retry, req).unwrap();
    assert_eq!(
        retry.observed_password.lock().unwrap().as_deref(),
        Some("密码二")
    );
    assert_eq!(next.staging_id, stage.staging_id);
    assert_eq!(next.source_path, stage.source_path);
    assert_eq!(next.suggested_title, "外层");
    assert_eq!(next.relay_depth, 1);
    assert_eq!(next.exe_candidates, ["Game.exe"]);
    assert_eq!(next.detected_rtp, Some(RtpKind::RpgMakerVxAce));
    assert!(next.nested_archive_candidates.is_empty());
    assert!(!env.only_stage(&stage.staging_id).join(inner).exists());
    finalize_relay(&env.vault, &manager, next, false);
    assert_eq!(fs::read(stage.source_path).unwrap(), b"outer");
}

#[test]
fn relay_disguised_archive_prepares_seven_zip_outside_slot_and_rechecks_target() {
    let env = IsolatedTestEnv::new("relay-magic");
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(vec![("内层.mp4", b"7z\xbc\xaf'\x1c")], false);
    let stage = env.stage_outer(&manager, &outer, "原包.zip", None);
    assert!(stage.nested_archive_candidates[0].disguised_extension);
    let req = relay_request(&stage, "内层.mp4");
    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let dir = env.only_stage(&stage.staging_id);
    let inner = dir.join("内层.mp4");
    let meta = dir.join(".galvault_stage_meta.json");
    let saved = fs::read(&meta).unwrap();
    // 回调声称已准备但仍缺少组件，必须在持槽后拦截。
    let error = manager
        .continue_import_with_hook(&env.vault, &provider, req.clone(), Some(&|_, _| Ok(())))
        .unwrap_err();
    assert!(error.contains("7-Zip") && error.contains("卸载"), "{error}");
    // 模拟外部变更，持槽复查时不能继续沿用原有格式提示。
    let error = manager
        .continue_import_with_hook(
            &env.vault,
            &provider,
            req.clone(),
            Some(&|_, _| {
                env.install_stub_seven_zip();
                fs::write(&inner, b"PK\x03\x04").unwrap();
                Ok(())
            }),
        )
        .unwrap_err();
    assert!(error.contains("发生变化"), "{error}");
    assert!(provider.recorded_configs.lock().unwrap().is_empty());
    assert_eq!(fs::read(&meta).unwrap(), saved);
    fs::write(&inner, b"7z\xbc\xaf'\x1c").unwrap();
    let next = manager.continue_import(&env.vault, &provider, req).unwrap();
    assert_eq!(next.relay_depth, 1);
    assert!(matches!(
        provider.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive {format_hint: Some(fmt), is_multi_part: false, ..}) if fmt == "7z"
    ));
}

#[test]
fn changed_archive_is_rejected_between_probe_and_copy_before_sandbox_start() {
    for same_len in [false, true] {
        let env = IsolatedTestEnv::new("changed-source");
        let manager = test_manager(env.install_stub_guest_agent());
        let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
        let source = env.base_dir.join("movie.mkv");
        fs::write(&source, b"7z\xbc\xaf'\x1cA").unwrap();
        let error = manager
            .stage_import_with_hook(
                &env.vault,
                &provider,
                StageIsolatedImportRequest {
                    source_path: source.display().to_string(),
                    password: None,
                    installer_args: vec![],
                },
                Some(&|_, _| {
                    env.install_stub_seven_zip();
                    let original_time = source.metadata().unwrap().modified().unwrap();
                    let updated: &[u8] = if same_len {
                        b"7z\xbc\xaf'\x1cB"
                    } else {
                        b"7z\xbc\xaf'\x1cAB"
                    };
                    fs::write(&source, updated).unwrap();
                    // 固定另一项属性，避免依赖写入时钟精度或等待。
                    let time = if same_len {
                        std::time::SystemTime::UNIX_EPOCH
                    } else {
                        original_time
                    };
                    fs::File::options()
                        .write(true)
                        .open(&source)
                        .unwrap()
                        .set_modified(time)
                        .unwrap();
                    Ok(())
                }),
            )
            .unwrap_err();
        assert!(
            error.contains("复制前源文件发生变化，请重新导入"),
            "{error}"
        );
        assert!(provider.recorded_configs.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(env.vault.profiles_dir()).unwrap().count(), 0);
        assert_eq!(fs::read_dir(env.vault.games_dir()).unwrap().count(), 0);
    }
}

#[test]
fn embedded_offsets_reach_readonly_specs_for_both_initial_import_and_relay() {
    let env = IsolatedTestEnv::new("embedded");
    let manager = test_manager(env.install_stub_guest_agent());
    let mut movie = b"\x1a\x45\xdf\xa3\x8b\x42\x82\x88matroska".to_vec();
    movie.resize(7168, 0);
    movie.extend_from_slice(b"7z\xbc\xaf'\x1c\0\x04\x08\xa8\x34\xb8");
    movie.extend_from_slice(&0u64.to_le_bytes());
    movie.extend_from_slice(&2u64.to_le_bytes());
    movie.extend_from_slice(b"\xbe\x23\xc2\x58\x01\0");
    let source = env.base_dir.join("movie.mkv");
    fs::write(&source, &movie).unwrap();
    let inner = b"photoRar!\x1a\x07\x01\x00\xc5\x1a\x33\x32\x03\x01\x00\x00";
    let outer = MockOfflineImportProvider::new(vec![("image.jpg", inner)], false);
    let req = StageIsolatedImportRequest {
        source_path: source.display().to_string(),
        password: None,
        installer_args: vec![],
    };
    assert!(
        manager
            .stage_import(&env.vault, &outer, req.clone())
            .unwrap_err()
            .contains("7-Zip")
    );
    assert!(outer.recorded_configs.lock().unwrap().is_empty());
    env.install_stub_seven_zip();
    let stage = manager.stage_import(&env.vault, &outer, req).unwrap();
    assert!(matches!(
        outer.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive {
            format_hint: Some(hint), payload_offset: Some(7168), is_multi_part: false, ..
        }) if hint == "7z"
    ));
    assert!(stage.staging_files.is_empty());
    let candidate = &stage.nested_archive_candidates[0];
    assert!(candidate.disguised_extension);
    assert_eq!(candidate.embedded_offset, Some(5));
    let relay = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let next = manager
        .continue_import(
            &env.vault,
            &relay,
            relay_request(&stage, &candidate.relative_path),
        )
        .unwrap();
    assert!(matches!(
        relay.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive {
            format_hint: Some(hint), payload_offset: Some(5), is_multi_part: false, ..
        }) if hint == "rar"
    ));
    assert!(next.staging_files.is_empty());
    assert_eq!(fs::read(source).unwrap(), movie);
}

#[test]
fn bounded_zip_and_nested_tar_reach_the_readonly_specs_without_new_ipc_fields() {
    use std::io::{Cursor, Write};

    let env = IsolatedTestEnv::new("zip-tail");
    let manager = test_manager(env.install_stub_guest_agent());
    env.install_stub_seven_zip();
    let pack = |name: &str, contents: &[u8]| {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(
                name,
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
        writer.write_all(contents).unwrap();
        writer.set_comment("!".repeat(211));
        writer.finish().unwrap().into_inner()
    };
    let tar = [0; 1024];
    let inner = pack("game.tar", &tar);
    let prefix = b"\0\0\0\x10ftypisom\0\0\0\0";
    let trailer = b"PK\x03\x04noisePK\x05\x06\0\0\0\x08mdat";
    let movie = [prefix.as_slice(), &inner, trailer].concat();
    let outer = pack("movie.mp4", &movie);
    let source = env.base_dir.join("outer.zip");
    fs::write(&source, [outer.as_slice(), trailer].concat()).unwrap();
    let first = MockOfflineImportProvider::new(vec![("movie.mp4", &movie)], false);
    let stage = manager
        .stage_import(
            &env.vault,
            &first,
            StageIsolatedImportRequest {
                source_path: source.display().to_string(),
                password: None,
                installer_args: vec![],
            },
        )
        .unwrap();
    assert!(matches!(first.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive {
            format_hint: Some(hint), payload_offset: None, payload_length: Some(n), ..
        }) if hint == "zip" && *n == outer.len() as u64
    ));
    let video = &stage.nested_archive_candidates[0];
    assert_eq!(video.embedded_offset, Some(prefix.len() as u64));
    assert!(
        serde_json::to_value(video)
            .unwrap()
            .get("payloadLength")
            .is_none()
    );
    let second = MockOfflineImportProvider::new(vec![("game.tar", &tar)], false);
    let stage = manager
        .continue_import(
            &env.vault,
            &second,
            relay_request(&stage, &video.relative_path),
        )
        .unwrap();
    assert!(matches!(second.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive {
            format_hint: Some(hint), payload_offset: Some(offset), payload_length: Some(n), ..
        }) if hint == "zip" && *offset == prefix.len() as u64 && *n == inner.len() as u64
    ));
    let candidate = &stage.nested_archive_candidates[0];
    assert_eq!(candidate.detected_format.as_deref(), Some("tar"));
    let third = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let next = manager
        .continue_import(
            &env.vault,
            &third,
            relay_request(&stage, &candidate.relative_path),
        )
        .unwrap();
    assert!(matches!(third.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive {
            format_hint: Some(hint), payload_offset: None, payload_length: None, ..
        }) if hint == "tar"
    ));
    assert_eq!(next.relay_depth, 2);
    assert_eq!(
        fs::read(source).unwrap(),
        [outer.as_slice(), trailer].concat()
    );
}

#[test]
fn manual_list_is_limited_sorted_and_omits_metadata_and_deep_files() {
    let env = IsolatedTestEnv::new("manual-list");
    let manager = test_manager(env.install_stub_guest_agent());
    let mut outer = MockOfflineImportProvider::new(vec![], false);
    for size in 0..70 {
        outer
            .simulated_extracted_files
            .push((format!("x{size:02}.blob"), vec![0; size]));
    }
    for name in ["Z.bin", "a.bin", r"一\二\三\四\file.wim"] {
        outer
            .simulated_extracted_files
            .push((name.into(), vec![0; 100]));
    }
    for name in [r"一\二\三\四\五\deep.wim", r"一\.GALVAULT_STAGE_META.JSON"] {
        outer
            .simulated_extracted_files
            .push((name.into(), vec![0; 999]));
    }
    let stage = env.stage_outer(&manager, &outer, "outer.zip", None);
    assert!(stage.exe_candidates.is_empty());
    assert!(stage.nested_archive_candidates.is_empty());
    assert!(stage.nested_installer_candidates.is_empty());
    let files = &stage.staging_files;
    assert_eq!(files.len(), 64);
    assert_eq!(files[0].relative_path, "a.bin");
    assert_eq!(files[1].relative_path, "Z.bin");
    assert_eq!(files[2].relative_path, r"一\二\三\四\file.wim");
    for (file, size) in files[3..].iter().zip((9..70).rev()) {
        assert_eq!(file.size_bytes, size);
        assert_eq!(file.relative_path, format!("x{size:02}.blob"));
    }
    let json = serde_json::to_value(&stage).unwrap();
    assert_eq!(
        json["stagingFiles"][0],
        serde_json::json!({"relativePath":"a.bin","sizeBytes":100})
    );
}

#[test]
fn fourth_level_game_in_multi_root_output_is_an_exe_not_a_manual_archive() {
    let env = IsolatedTestEnv::new("multi-root");
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(
        vec![
            (r"A\B\C\D\Game.exe", b"MZ-game"),
            (r"Extra\readme.txt", b"doc"),
        ],
        false,
    );
    let stage = env.stage_outer(&manager, &outer, "outer.zip", None);
    assert_eq!(stage.exe_candidates, [r"A\B\C\D\Game.exe"]);
    assert!(stage.staging_files.is_empty());
}

#[test]
fn manual_list_stays_empty_for_any_automatic_candidate() {
    let env = IsolatedTestEnv::new("manual-hidden");
    let manager = test_manager(env.install_stub_guest_agent());
    for name in ["Game.exe", "setup.msi", "inner.zip"] {
        let outer =
            MockOfflineImportProvider::new(vec![(name, b"x"), ("other.blob", b"data")], false);
        let stage = env.stage_outer(&manager, &outer, "outer.zip", None);
        assert!(stage.staging_files.is_empty(), "{name}");
        manager
            .cancel_import(&env.vault, &stage.staging_id)
            .unwrap();
    }
}

#[test]
fn manual_relay_requires_seven_zip_and_preserves_files_and_outer_deletion_scope() {
    let env = IsolatedTestEnv::new("manual-retry");
    let manager = test_manager(env.install_stub_guest_agent());
    let names = ["image.wim", "archive.tar.gz", r"sub\raw.blob"];
    let outer = MockOfflineImportProvider::new(
        names
            .iter()
            .map(|name| (*name, b"opaque".as_slice()))
            .collect(),
        false,
    );
    let stage = env.stage_outer(&manager, &outer, "outer.zip", None);
    assert_eq!(stage.staging_files.len(), 3);
    let dir = env.only_stage(&stage.staging_id);
    let metadata = dir.join(".galvault_stage_meta.json");
    let saved = fs::read(&metadata).unwrap();
    let original: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(
        original["deletableSourceFiles"].as_array().unwrap().len(),
        1
    );
    let failed = MockOfflineImportProvider::new(vec![], true);
    let missing = manager
        .continue_import(&env.vault, &failed, relay_request(&stage, names[0]))
        .unwrap_err();
    assert!(missing.contains("7-Zip"), "{missing}");
    assert!(failed.recorded_configs.lock().unwrap().is_empty());

    env.install_stub_seven_zip();
    for name in names {
        assert!(classify_import_source(&dir.join(name)).is_err());
        let err = manager
            .continue_import(&env.vault, &failed, relay_request(&stage, name))
            .unwrap_err();
        assert_eq!(err, WRONG_PASSWORD_DETAIL);
        assert!(matches!(
            failed.observed_action.lock().unwrap().as_ref(),
            Some(LaunchAction::ExtractArchive {
                format_hint: None,
                payload_offset: None,
                payload_length: None,
                is_multi_part: false,
                password: None,
                password_file: None,
                ..
            })
        ));
        assert_eq!(
            *failed.observed_input_files.lock().unwrap(),
            [std::path::Path::new(name)
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()]
        );
        assert!(failed.list().unwrap().is_empty());
        assert_eq!(env.only_stage(&stage.staging_id), dir);
        assert_eq!(fs::read(&metadata).unwrap(), saved);
        for original_file in names {
            assert_eq!(fs::read(dir.join(original_file)).unwrap(), b"opaque");
        }
    }
    let success = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let next = manager
        .continue_import(&env.vault, &success, relay_request(&stage, names[2]))
        .unwrap();
    let current: serde_json::Value = serde_json::from_slice(&fs::read(&metadata).unwrap()).unwrap();
    for key in ["sourcePath", "copiedSourceFiles", "deletableSourceFiles"] {
        assert_eq!(current[key], original[key]);
    }
    assert_eq!(next.relay_depth, 1);
    assert_eq!(next.staging_id, stage.staging_id);
    finalize_relay(&env.vault, &manager, next, false);
    assert_eq!(fs::read(stage.source_path).unwrap(), b"outer");
}

#[test]
fn manual_extraction_cannot_bypass_volume_errors_or_installer_action_checks() {
    let env = IsolatedTestEnv::new("manual-deny");
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(
        vec![
            ("a.001", b"a"),
            ("a.003", b"a"),
            ("b.part01.rar", b"b"),
            ("b.part1.rar", b"b"),
            ("c.r00", b"c"),
            ("d.z01", b"d"),
            ("setup.exe", b"MZ"),
            ("setup.msi", b"x"),
        ],
        false,
    );
    let stage = env.stage_outer(&manager, &outer, "outer.zip", None);
    let dir = env.only_stage(&stage.staging_id);
    let saved = fs::read(dir.join(".galvault_stage_meta.json")).unwrap();
    let provider = MockOfflineImportProvider::new(vec![], false);
    for (name, expected) in [
        ("a.003", "缺少编号"),
        ("b.part1.rar", "重复"),
        ("c.r00", "缺少主卷"),
        ("d.z01", "缺少主索引卷"),
        ("setup.exe", "类型不匹配"),
        ("setup.msi", "类型不匹配"),
    ] {
        let err = manager
            .continue_import(&env.vault, &provider, relay_request(&stage, name))
            .unwrap_err();
        assert!(err.contains(expected), "{name}: {err}");
    }
    assert!(provider.recorded_configs.lock().unwrap().is_empty());
    assert_eq!(
        fs::read(dir.join(".galvault_stage_meta.json")).unwrap(),
        saved
    );
}

#[test]
fn relay_volume_group_then_inno_installer_never_expands_source_deletion() {
    let env = IsolatedTestEnv::new("relay-volumes");
    env.install_stub_seven_zip();
    let manager = test_manager(env.install_stub_guest_agent());
    // 选中外层第二卷。同目录另存与内层同名的文件，便于核对最终删除范围。
    let keep = [
        "外层.7z.001",
        "inner.7z.001",
        "setup.exe",
        "setup-1.bin",
        "同目录.txt",
    ];
    for name in keep {
        fs::write(env.base_dir.join(name), b"keep").unwrap();
    }
    let outer = MockOfflineImportProvider::new(
        vec![
            ("inner.7z.001", b"first"),
            ("inner.7z.002", b"second"),
            ("other.zip", b"unrelated"),
        ],
        false,
    );
    let stage = env.stage_outer(&manager, &outer, "外层.7z.002", None);
    let dir = env.only_stage(&stage.staging_id);
    let read_meta = || -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join(".galvault_stage_meta.json")).unwrap()).unwrap()
    };
    let original = read_meta();
    assert_eq!(original["copiedSourceFiles"].as_array().unwrap().len(), 2);
    assert_eq!(
        original["deletableSourceFiles"].as_array().unwrap().len(),
        1
    );
    let check_origin = |depth: u8, kind: &str| {
        let current = read_meta();
        for key in [
            "stagingId",
            "sourcePath",
            "copiedSourceFiles",
            "deletableSourceFiles",
            "suggestedTitle",
        ] {
            assert_eq!(current[key], original[key], "接力后不得改变 {key}");
        }
        assert_eq!(current["relayDepth"], depth);
        assert_eq!(current["sourceKind"], kind);
        env.only_stage(&stage.staging_id);
    };
    let group = &stage.nested_archive_candidates[0];
    assert_eq!(group.relative_path, "inner.7z.001");
    assert_eq!(group.part_count, 2);
    let volumes = MockOfflineImportProvider::new(
        vec![
            (r"安装\setup.exe", b"MZ-setup"),
            (r"安装\setup-1.bin", b"bin"),
            (r"安装\other-1.bin", b"other"),
        ],
        false,
    );
    let setup = manager
        .continue_import(&env.vault, &volumes, relay_request(&stage, "inner.7z.002"))
        .unwrap();
    assert_eq!(
        *volumes.observed_input_files.lock().unwrap(),
        ["inner.7z.001", "inner.7z.002"]
    );
    assert!(matches!(
        volumes.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive { archive_sandbox_path, is_multi_part: true, .. })
            if archive_sandbox_path == r"C:\GalVault\Input\inner.7z.001"
    ));
    assert!(!dir.join("inner.7z.002").exists());
    check_origin(1, "archive");
    let installer = &setup.nested_installer_candidates[0];
    assert_eq!(installer.relative_path, r"安装\setup.exe");
    assert_eq!(installer.part_count, 2);
    let install = MockOfflineImportProvider::new(
        vec![("Game.exe", b"MZ-game"), ("data.xp3", b"marker")],
        false,
    );
    let req = ContinueIsolatedImportRequest {
        action_kind: installer.kind,
        installer_args: vec!["/S".into(), "/D=测试 游戏".into()],
        ..relay_request(&setup, &installer.relative_path)
    };
    let game = manager.continue_import(&env.vault, &install, req).unwrap();
    assert_eq!(
        *install.observed_input_files.lock().unwrap(),
        ["setup-1.bin", "setup.exe"]
    );
    assert!(matches!(
        install.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::RunInstaller {installer_sandbox_path, args, ..})
            if installer_sandbox_path == r"C:\GalVault\Input\setup.exe" && args == &["/S", "/D=测试 游戏"]
    ));
    assert_eq!(
        game.engine_detection.as_ref().unwrap().engine,
        galvault_core::GameEngineKind::Kirikiri
    );
    assert!(!dir.join("安装").exists());
    check_origin(2, "installer");
    // 重启后仅凭磁盘记录转正，也只允许删除最初选中的第二卷。
    finalize_relay(&env.vault, &IsolatedImportManager::new(), game, true);
    assert!(!env.base_dir.join("外层.7z.002").exists());
    for name in keep {
        assert_eq!(fs::read(env.base_dir.join(name)).unwrap(), b"keep");
    }
}

#[test]
fn relay_depth_limit_survives_restart_and_leaves_fifth_stage_intact() {
    let env = IsolatedTestEnv::new("relay-depth");
    let manager = test_manager(env.install_stub_guest_agent());
    let provider = MockOfflineImportProvider::new(vec![("next.zip", b"again")], false);
    let mut stage = env.stage_outer(&manager, &provider, "start.zip", None);
    let id = stage.staging_id.clone();
    assert_eq!(stage.max_relay_depth, MAX_ISOLATED_IMPORT_RELAY_DEPTH);
    for depth in 1..=5 {
        stage = manager
            .continue_import(&env.vault, &provider, relay_request(&stage, "next.zip"))
            .unwrap();
        assert_eq!(stage.staging_id, id);
        assert_eq!(stage.relay_depth, depth);
        assert_eq!(stage.suggested_title, "start");
        env.only_stage(&id);
    }
    let dir = env.only_stage(&id);
    let meta = dir.join(".galvault_stage_meta.json");
    let saved = fs::read(&meta).unwrap();
    let restarted = test_manager(env.vault.guest_agent_exe_path());
    for current in [&manager, &restarted] {
        let error = current
            .continue_import(&env.vault, &provider, relay_request(&stage, "next.zip"))
            .unwrap_err();
        assert!(error.contains("5 层上限"), "{error}");
    }
    assert_eq!(provider.recorded_configs.lock().unwrap().len(), 6);
    assert_eq!(fs::read(&meta).unwrap(), saved);
    assert_eq!(fs::read(dir.join("next.zip")).unwrap(), b"again");
    restarted.cancel_import(&env.vault, &id).unwrap();
    assert!(!dir.exists());
}

#[test]
fn relay_rejects_invalid_paths_actions_and_disk_identity_before_start() {
    let env = IsolatedTestEnv::new("relay-input");
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(
        vec![("inner.zip", b"archive"), ("sub/setup.exe", b"MZ")],
        false,
    );
    let stage = env.stage_outer(&manager, &outer, "start.zip", None);
    let dir = env.only_stage(&stage.staging_id);
    let meta = dir.join(".galvault_stage_meta.json");
    let saved = fs::read(&meta).unwrap();
    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    for (path, action_kind, expected) in [
        (
            "../start.zip",
            NestedRelayActionKind::ExtractArchive,
            "相对路径",
        ),
        (
            ".GALVAULT_STAGE_META.JSON",
            NestedRelayActionKind::ExtractArchive,
            "元数据",
        ),
        ("sub", NestedRelayActionKind::RunInstaller, "常规文件"),
        (
            "sub/setup.exe",
            NestedRelayActionKind::ExtractArchive,
            "类型不匹配",
        ),
        (
            "inner.zip",
            NestedRelayActionKind::RunInstaller,
            "类型不匹配",
        ),
    ] {
        let req = ContinueIsolatedImportRequest {
            action_kind,
            ..relay_request(&stage, path)
        };
        let error = manager
            .continue_import(&env.vault, &provider, req)
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
    assert_eq!(fs::read(&meta).unwrap(), saved);
    let mut disk: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    disk["stagingId"] = "other-stage".into();
    fs::write(&meta, serde_json::to_vec(&disk).unwrap()).unwrap();
    let req = relay_request(&stage, "inner.zip");
    let error = manager
        .continue_import(&env.vault, &provider, req.clone())
        .unwrap_err();
    assert!(error.contains("标识不匹配"), "{error}");
    assert!(provider.recorded_configs.lock().unwrap().is_empty());

    // 旧版无层数、标题或删除授权时，从零开始并回退内层标题，不推断删除权。
    disk["stagingId"] = stage.staging_id.into();
    for key in ["relayDepth", "suggestedTitle", "deletableSourceFiles"] {
        disk.as_object_mut().unwrap().remove(key);
    }
    fs::write(&meta, serde_json::to_vec(&disk).unwrap()).unwrap();
    let restarted = test_manager(env.vault.guest_agent_exe_path());
    let next = restarted
        .continue_import(&env.vault, &provider, req)
        .unwrap();
    assert_eq!(next.relay_depth, 1);
    assert_eq!(next.suggested_title, "inner");
    let updated: serde_json::Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
    assert_eq!(updated["deletableSourceFiles"], serde_json::json!([]));
}

#[test]
fn relay_failures_discard_only_the_new_run_and_allow_reselecting_an_installer() {
    let env = IsolatedTestEnv::new("relay-failures");
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(
        vec![
            ("inner.zip", b"archive"),
            ("setup.exe", b"MZ-setup"),
            ("setup-1.bin", b"bin"),
        ],
        false,
    );
    let stage = env.stage_outer(&manager, &outer, "start.zip", None);
    assert_eq!(stage.nested_installer_candidates[0].part_count, 2);
    let dir = env.only_stage(&stage.staging_id);
    let meta = dir.join(".galvault_stage_meta.json");
    let saved = fs::read(&meta).unwrap();
    let installer = ContinueIsolatedImportRequest {
        action_kind: NestedRelayActionKind::RunInstaller,
        ..relay_request(&stage, "setup.exe")
    };
    let archive = relay_request(&stage, "inner.zip");
    let files: Vec<(&str, &[u8])> = vec![("Game.exe", b"partial")];
    for (req, fault, output, expected) in [
        (
            &installer,
            MockStatusFault::InstallerExit(1602),
            vec![],
            "1602",
        ),
        (&installer, MockStatusFault::None, vec![], "取消安装向导"),
        (
            &installer,
            MockStatusFault::InstallerExit(1641),
            vec![],
            "1641",
        ),
        (
            &installer,
            MockStatusFault::ReceiptExit(1603),
            files.clone(),
            "1603",
        ),
        (
            &installer,
            MockStatusFault::None,
            vec![("placeholder.dat", b"".as_slice())],
            "未检测到有效非空游戏文件",
        ),
        (
            &installer,
            MockStatusFault::None,
            vec![("Game.exe", b"".as_slice())],
            "未检测到有效非空游戏文件",
        ),
        (
            &installer,
            MockStatusFault::None,
            vec![("inner.7z", b"".as_slice())],
            "未检测到有效非空游戏文件",
        ),
        (
            &installer,
            MockStatusFault::None,
            vec![("setup.msi", b"".as_slice())],
            "未检测到有效非空游戏文件",
        ),
        (
            &installer,
            MockStatusFault::None,
            vec![
                ("install.log", b"user cancelled with exit 0".as_slice()),
                ("setup.tmp", b"temp".as_slice()),
            ],
            "未检测到有效非空游戏文件",
        ),
        (
            &archive,
            MockStatusFault::ReceiptExit(2),
            files.clone(),
            "回执未确认成功",
        ),
        (
            &archive,
            MockStatusFault::MismatchedNonce,
            vec![],
            "session_nonce",
        ),
        (
            &archive,
            MockStatusFault::OversizedStatus,
            vec![],
            "agent_status.json",
        ),
        (
            &archive,
            MockStatusFault::MissingReceipt,
            files.clone(),
            "缺少",
        ),
        (
            &archive,
            MockStatusFault::PlantJunction {
                target_dir: dir.clone(),
            },
            files.clone(),
            "重解析点",
        ),
        (
            &archive,
            MockStatusFault::None,
            vec![
                ("Game.exe", b"game".as_slice()),
                (".galvault_stage_meta.json", b"fake"),
            ],
            "写入暂存元数据",
        ),
    ] {
        let provider = MockOfflineImportProvider::with_fault(output, fault);
        let error = manager
            .continue_import(&env.vault, &provider, req.clone())
            .unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert!(provider.list().unwrap().is_empty());
        assert_eq!(env.only_stage(&stage.staging_id), dir);
        assert_eq!(fs::read(&meta).unwrap(), saved);
        assert_eq!(fs::read(dir.join("inner.zip")).unwrap(), b"archive");
        assert_eq!(fs::read(dir.join("setup.exe")).unwrap(), b"MZ-setup");
        assert_eq!(fs::read(dir.join("setup-1.bin")).unwrap(), b"bin");
    }
    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let next = manager
        .continue_import(&env.vault, &provider, installer)
        .unwrap();
    assert_eq!(next.source_kind, "installer");
    assert_eq!(next.relay_depth, 1);
    assert_eq!(
        *provider.observed_input_files.lock().unwrap(),
        ["setup-1.bin", "setup.exe"]
    );
    finalize_relay(&env.vault, &manager, next, false);
}

#[test]
fn finalize_rejects_stage_metadata_as_entry_and_preserves_the_stage() {
    let env = IsolatedTestEnv::new("metadata-entry");
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let stage = env.stage_outer(&manager, &outer, "outer.zip", None);
    let mut db = VaultDb::open_in_vault(&env.vault).unwrap();
    for name in [".galvault_stage_meta.json", ".GALVAULT_STAGE_META.JSON"] {
        let error = manager
            .finalize_import(
                &env.vault,
                &mut db,
                FinalizeIsolatedImportRequest {
                    staging_id: stage.staging_id.clone(),
                    title: stage.suggested_title.clone(),
                    exe_relative_path: name.into(),
                    policy: SandboxPolicy::default(),
                    tags: None,
                    cover_image_path: None,
                    detected_engine: None,
                    delete_original_source: true,
                },
            )
            .unwrap_err();
        assert!(error.contains("暂存元数据"), "{error}");
        assert!(db.list_games().unwrap().is_empty());
        assert!(env.only_stage(&stage.staging_id).join(name).is_file());
        assert!(std::path::Path::new(&stage.source_path).is_file());
    }
    drop(db);
    finalize_relay(&env.vault, &manager, stage, false);
}

#[test]
fn finalize_rejects_tampered_stage_metadata_without_deleting_outer_source() {
    let env = IsolatedTestEnv::new("finalize-disk-identity");
    env.install_stub_seven_zip();
    let manager = test_manager(env.install_stub_guest_agent());
    let outer = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let stage = env.stage_outer(&manager, &outer, "外层源包.7z", None);
    let stage_dir = env.only_stage(&stage.staging_id);
    let meta_path = stage_dir.join(".galvault_stage_meta.json");
    let mut disk: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    disk["relayDepth"] = 3.into();
    fs::write(&meta_path, serde_json::to_vec(&disk).unwrap()).unwrap();

    let mut db = VaultDb::open_in_vault(&env.vault).unwrap();
    let err = manager
        .finalize_import(
            &env.vault,
            &mut db,
            FinalizeIsolatedImportRequest {
                staging_id: stage.staging_id.clone(),
                title: "防缓存失效转正".into(),
                exe_relative_path: "Game.exe".into(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
                delete_original_source: true,
            },
        )
        .unwrap_err();
    assert!(err.contains("与当前会话记录不符"), "{err}");
    assert!(
        std::path::Path::new(&stage.source_path).is_file(),
        "元数据不一致中止转正时严禁删除最外层源文件"
    );
    assert!(db.list_games().unwrap().is_empty());
}

#[test]
fn t01_classify_multipart_archives_and_installers_accurately() {
    let env = IsolatedTestEnv::new("classify");
    let dl_dir = env.base_dir.join("mock_downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // 1. .7z.001 / .7z.002 / .7z.003 分卷（即使拖入 .002 也自动定位 .001 为主入口并聚齐全部 3 卷）
    let v1 = dl_dir.join("WhiteAlbum2.7z.001");
    let v2 = dl_dir.join("WhiteAlbum2.7z.002");
    let v3 = dl_dir.join("WhiteAlbum2.7z.003");
    let unrelated = dl_dir.join("OtherFile.7z.001");
    fs::write(&v1, b"part1").unwrap();
    fs::write(&v2, b"part2").unwrap();
    fs::write(&v3, b"part3").unwrap();
    fs::write(&unrelated, b"other").unwrap();

    let classified_7z = classify_import_source(&v2).expect("识别 .7z.002 分卷组应成功");
    assert_eq!(
        classified_7z,
        ClassifiedImportSource::Archive {
            primary_archive: v1.clone(),
            volume_files: vec![v1, v2, v3],
            requires_seven_zip_format: true,
            format_hint: None,
            payload_offset: 0,
            payload_length: None,
            suggested_title: "WhiteAlbum2".to_string(),
        }
    );

    // 2. .part1.rar / .part2.rar 分卷
    let r1 = dl_dir.join("FateSN.part1.rar");
    let r2 = dl_dir.join("FateSN.part2.rar");
    fs::write(&r1, b"r1").unwrap();
    fs::write(&r2, b"r2").unwrap();

    let classified_rar = classify_import_source(&r2).expect("识别 .part2.rar 分卷组应成功");
    assert_eq!(
        classified_rar,
        ClassifiedImportSource::Archive {
            primary_archive: r1.clone(),
            volume_files: vec![r1, r2],
            requires_seven_zip_format: true,
            format_hint: None,
            payload_offset: 0,
            payload_length: None,
            suggested_title: "FateSN".to_string(),
        }
    );

    // 3. .z01 + .zip 传统分卷
    let z01 = dl_dir.join("Clannad.z01");
    let z02 = dl_dir.join("Clannad.z02");
    let zmain = dl_dir.join("Clannad.zip");
    fs::write(&z01, b"z1").unwrap();
    fs::write(&z02, b"z2").unwrap();
    fs::write(&zmain, b"zm").unwrap();

    let classified_split_zip = classify_import_source(&z01).expect("识别 .z01 分卷组应成功");
    assert_eq!(
        classified_split_zip,
        ClassifiedImportSource::Archive {
            primary_archive: zmain.clone(),
            volume_files: vec![z01, z02, zmain],
            requires_seven_zip_format: true,
            format_hint: None,
            payload_offset: 0,
            payload_length: None,
            suggested_title: "Clannad".to_string(),
        }
    );

    // 4. setup.exe 安装包（附带 Inno Setup setup-1.bin 数据卷，忽略无关文件）
    let setup_exe = dl_dir.join("SteinsGate_setup.exe");
    let setup_bin = dl_dir.join("SteinsGate_setup-1.bin");
    fs::write(&setup_exe, b"MZ-installer").unwrap();
    fs::write(&setup_bin, b"inno-bin").unwrap();

    let classified_inst = classify_import_source(&setup_exe).expect("识别安装程序应成功");
    assert_eq!(
        classified_inst,
        ClassifiedImportSource::Installer {
            installer_path: setup_exe,
            companion_files: vec![setup_bin],
            suggested_title: "SteinsGate".to_string(),
        }
    );
}

#[test]
fn disguised_zip_requires_seven_zip_and_passes_format_to_readonly_spec() {
    let env = IsolatedTestEnv::new("archive-format");
    let manager = test_manager(env.install_stub_guest_agent());
    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ")], false);
    let source = env.base_dir.join("改后缀.zip");
    fs::write(&source, b"7z\xbc\xaf'\x1c").unwrap();
    let request = StageIsolatedImportRequest {
        source_path: source.display().to_string(),
        password: None,
        installer_args: Vec::new(),
    };
    let error = manager
        .stage_import(&env.vault, &provider, request.clone())
        .unwrap_err();
    assert!(error.contains("7-Zip"), "{error}");
    assert!(provider.recorded_configs.lock().unwrap().is_empty());

    env.install_stub_seven_zip();
    let staged = manager
        .stage_import(&env.vault, &provider, request)
        .unwrap();
    assert!(matches!(
        provider.observed_action.lock().unwrap().as_ref(),
        Some(LaunchAction::ExtractArchive { format_hint: Some(fmt), .. }) if fmt == "7z"
    ));
    assert_eq!(
        *provider.observed_input_files.lock().unwrap(),
        ["改后缀.zip"]
    );
    manager
        .cancel_import(&env.vault, &staged.staging_id)
        .unwrap();
    assert!(source.is_file());
}

#[test]
fn t02_forbidden_mount_source_is_copied_to_staging_input() {
    let env = IsolatedTestEnv::new("users-downloads-guard");
    env.install_stub_seven_zip();
    let agent_bin = env.install_stub_guest_agent();
    let manager = test_manager(agent_bin);

    // 在临时仓内用受保护的 Profiles 目录名构造禁止直接挂载的分卷来源。
    let source_dir = env.base_dir.join("Downloads").join("Profiles");
    fs::create_dir_all(&source_dir).unwrap();
    let direct_mount_err = validate_mapped_folder(&MappedFolderSpec {
        host_folder: source_dir.clone(),
        sandbox_folder: SANDBOX_INPUT_DIR.to_string(),
        read_only: true,
    });
    assert!(
        matches!(direct_mount_err, Err(CoreError::ForbiddenMount { .. })),
        "直接挂载来源目录必须触发 ForbiddenMount：{direct_mount_err:?}"
    );

    let part1 = source_dir.join("StellaEcho_JP.7z.001");
    let part2 = source_dir.join("StellaEcho_JP.7z.002");
    fs::write(&part1, b"encrypted-vol-1").unwrap();
    fs::write(&part2, b"encrypted-vol-2").unwrap();

    let provider = MockOfflineImportProvider::new(
        vec![
            (r"StellaEcho\unins000.exe", b"MZ-unins"),
            (r"StellaEcho\UnityCrashHandler64.exe", b"MZ-crash"),
            (r"StellaEcho\StellaEcho.exe", b"MZ-main-game"),
            (
                r"StellaEcho\Game.ini",
                b"[Game]\r\nRTP=RPGVXAce\r\nTitle=StellaEcho\r\n",
            ),
        ],
        false,
    );

    let staged = manager
        .stage_import(
            &env.vault,
            &provider,
            StageIsolatedImportRequest {
                source_path: part1.to_string_lossy().into_owned(),
                password: Some("secret_pass_2026".to_string()),
                installer_args: Vec::new(),
            },
        )
        .expect("从禁止挂载的来源导入分卷加密包应先拷入暂存仓并成功通过挂载校验");

    assert_eq!(staged.source_kind, "archive");
    assert_eq!(staged.suggested_title, "StellaEcho_JP");
    assert_eq!(staged.detected_rtp, Some(RtpKind::RpgMakerVxAce));
    // 验证候选主程序将 StellaEcho.exe 排在第一位，辅助与卸载程序排在最后
    assert_eq!(
        staged.exe_candidates,
        vec![
            r"StellaEcho\StellaEcho.exe".to_string(),
            r"StellaEcho\unins000.exe".to_string(),
            r"StellaEcho\UnityCrashHandler64.exe".to_string(),
        ]
    );

    // 验证沙盒输入仓确实看到了全部两个分卷，且挂载属性严格符合红线
    assert_eq!(
        *provider.observed_input_files.lock().unwrap(),
        vec![
            "StellaEcho_JP.7z.001".to_string(),
            "StellaEcho_JP.7z.002".to_string()
        ]
    );
    let recorded_cfg = provider.recorded_configs.lock().unwrap()[0].clone();
    assert_eq!(recorded_cfg.policy.network_mode, NetworkMode::Disabled);
    assert!(!recorded_cfg.policy.allow_clipboard);

    let input_mount = recorded_cfg
        .mapped_folders
        .iter()
        .find(|m| m.sandbox_folder == SANDBOX_INPUT_DIR)
        .unwrap();
    assert!(input_mount.read_only, "C:\\GalVault\\Input 必须强制只读");
    assert!(
        input_mount
            .host_folder
            .starts_with(env.vault.profiles_dir()),
        "隔离输入挂载目录必须位于 Vault\\Profiles\\_import_<id>\\input 下，实际：{:?}",
        input_mount.host_folder
    );
    assert!(
        !input_mount.host_folder.starts_with(&source_dir),
        "绝不允许直接挂载来源目录"
    );
    let rt_mount = recorded_cfg
        .mapped_folders
        .iter()
        .find(|m| m.sandbox_folder == SANDBOX_RUNTIME_DIR)
        .unwrap();
    assert!(rt_mount.read_only);

    // 验证沙盒已完全回收且 _import_<staging_id> 输入暂存副本已自动清理
    assert!(
        provider.list().unwrap().is_empty(),
        "拆包沙盒必须已停止回收"
    );
    assert!(
        !env.vault
            .profiles_dir()
            .join(format!("_import_{}", staged.staging_id))
            .exists(),
        "_import_<id> 临时输入拷贝必须在 stage_import 完成后立即清理"
    );

    // 验证第二阶段 finalize：默认 delete_original_source = false 必须原封不动保留原分卷包！
    let mut db = VaultDb::open_in_vault(&env.vault).unwrap();
    let result = manager
        .finalize_import(
            &env.vault,
            &mut db,
            FinalizeIsolatedImportRequest {
                staging_id: staged.staging_id.clone(),
                title: "星轨回响 日文原版".to_string(),
                exe_relative_path: r"StellaEcho\StellaEcho.exe".to_string(),
                policy: SandboxPolicy::default(),
                tags: Some(vec!["Galgame".to_string(), "分卷拆包".to_string()]),
                cover_image_path: None,
                detected_engine: None,
                delete_original_source: false,
            },
        )
        .expect("finalize_import 转正入库应成功");

    assert!(!result.source_deleted);
    assert!(result.source_delete_warning.is_none());
    let profile = result.profile;
    assert_eq!(profile.serial_code, "GV-001");
    assert_eq!(profile.storage_mode, GameStorageMode::ManagedInVault);
    assert!(
        profile.resolve_host_exe_path(&env.vault).unwrap().is_file(),
        "正式 Games\\<GameID> 下的主程序必须已就位"
    );
    assert!(
        !env.vault
            .games_dir()
            .join(format!("_staging_{}", staged.staging_id))
            .exists(),
        "原子 rename 后不得残留 _staging_<id>"
    );
    assert!(
        part1.is_file() && part2.is_file(),
        "默认必须保留原始分卷压缩包"
    );
}

#[test]
fn locked_selected_volume_reports_failure_and_preserves_its_siblings() {
    let env = IsolatedTestEnv::new("partial-source-delete");
    env.install_stub_seven_zip();
    let manager = test_manager(env.install_stub_guest_agent());
    let first = env.base_dir.join("Game.7z.001");
    let second = env.base_dir.join("Game.7z.002");
    fs::write(&first, b"first volume").unwrap();
    fs::write(&second, b"second volume").unwrap();
    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let staged = manager
        .stage_import(
            &env.vault,
            &provider,
            StageIsolatedImportRequest {
                source_path: second.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .unwrap();
    let locked = OpenOptions::new()
        .read(true)
        .share_mode(3)
        .open(&second)
        .unwrap();
    let mut db = VaultDb::open_in_vault(&env.vault).unwrap();
    let receipt = manager
        .finalize_import(
            &env.vault,
            &mut db,
            FinalizeIsolatedImportRequest {
                staging_id: staged.staging_id,
                title: "分卷入库测试".into(),
                exe_relative_path: "Game.exe".into(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
                delete_original_source: true,
            },
        )
        .unwrap();
    assert!(!receipt.source_deleted);
    let warning = receipt.source_delete_warning.unwrap();
    assert!(warning.contains("全部 1 个源文件均未删除"), "{warning}");
    assert!(
        warning.contains("Game.7z.002") && warning.contains("删除原文件"),
        "{warning}"
    );
    assert!(!warning.contains("Game.7z.001"), "{warning}");
    assert_eq!(fs::read(&first).unwrap(), b"first volume");
    assert!(second.exists());
    drop(locked);
}

#[test]
fn t03_delete_only_selected_volume_and_preserve_all_on_cancel_or_failure() {
    let env = IsolatedTestEnv::new("delete-and-cancel");
    env.install_stub_seven_zip();
    let agent_bin = env.install_stub_guest_agent();
    let manager = test_manager(agent_bin);

    let ext_dir = env.base_dir.join("external_packages");
    fs::create_dir_all(&ext_dir).unwrap();

    // 场景 A：delete_original_source = true 在入库成功后只删除所选第二卷，绝不误删旁边的无关文件
    let vol1 = ext_dir.join("AbyssNote.7z.001");
    let vol2 = ext_dir.join("AbyssNote.7z.002");
    let bystander = ext_dir.join("KeepMeSafe.zip");
    fs::write(&vol1, b"v1").unwrap();
    fs::write(&vol2, b"v2").unwrap();
    fs::write(&bystander, b"keep").unwrap();

    let provider_a =
        MockOfflineImportProvider::new(vec![("AbyssNote.exe", b"MZ-abyss-game")], false);

    let staged_a = manager
        .stage_import(
            &env.vault,
            &provider_a,
            StageIsolatedImportRequest {
                source_path: vol2.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .unwrap();

    // 暂存阶段尚未最终确认，原分卷必须仍然完好存在！
    assert!(vol1.is_file() && vol2.is_file());

    let mut db = VaultDb::open_in_vault(&env.vault).unwrap();
    let created = manager
        .finalize_import(
            &env.vault,
            &mut db,
            FinalizeIsolatedImportRequest {
                staging_id: staged_a.staging_id,
                title: "深海残页".to_string(),
                exe_relative_path: "AbyssNote.exe".to_string(),
                policy: SandboxPolicy::default(),
                tags: None,
                cover_image_path: None,
                detected_engine: None,
                delete_original_source: true,
            },
        )
        .unwrap();

    assert_eq!(created.profile.title, "深海残页");
    assert!(created.source_deleted);
    assert!(created.source_delete_warning.is_none());
    assert_eq!(fs::read(&vol1).unwrap(), b"v1");
    assert!(!vol2.exists());
    fs::write(&vol2, b"v2").unwrap();
    let cancelled = manager
        .stage_import(
            &env.vault,
            &provider_a,
            StageIsolatedImportRequest {
                source_path: vol2.to_string_lossy().into_owned(),
                password: None,
                installer_args: vec![],
            },
        )
        .unwrap();
    manager
        .cancel_import(&env.vault, &cancelled.staging_id)
        .unwrap();
    assert_eq!(fs::read(&vol1).unwrap(), b"v1");
    assert_eq!(fs::read(&vol2).unwrap(), b"v2");
    assert!(bystander.is_file(), "同目录下的其他无关压缩包绝不可被误删");

    // 场景 B：cancel_import 彻底清理 _staging_<id> 零残留，且绝不触碰原安装包
    let setup_file = ext_dir.join("MistManor_setup.exe");
    fs::write(&setup_file, b"MZ-setup").unwrap();

    let provider_b = MockOfflineImportProvider::new(
        vec![
            (r"MistManor\GameStart.exe", b"MZ-start"),
            (r"MistManor\pack.dat", b"assets"),
        ],
        false,
    );

    let staged_b = manager
        .stage_import(
            &env.vault,
            &provider_b,
            StageIsolatedImportRequest {
                source_path: setup_file.to_string_lossy().into_owned(),
                password: None,
                installer_args: vec!["/S".to_string()],
            },
        )
        .unwrap();
    assert_eq!(staged_b.source_kind, "installer");

    let staging_b_dir = env
        .vault
        .games_dir()
        .join(format!("_staging_{}", staged_b.staging_id));
    assert!(staging_b_dir.is_dir(), "取消前暂存目录应存在");

    manager
        .cancel_import(&env.vault, &staged_b.staging_id)
        .expect("cancel_import 应成功清理暂存目录");

    assert!(
        !staging_b_dir.exists(),
        "cancel_import 后不得残留 _staging_<id>"
    );
    assert!(setup_file.is_file(), "取消导入绝不能删除用户的原安装包");

    // 场景 C：密码错误时立即返回清晰中文错误，且零残留清理所有临时目录
    let wrong_pwd_provider = MockOfflineImportProvider::new(Vec::new(), true);
    let err_msg = manager
        .stage_import(
            &env.vault,
            &wrong_pwd_provider,
            StageIsolatedImportRequest {
                source_path: vol2.to_string_lossy().into_owned(),
                password: Some("bad_password".to_string()),
                installer_args: Vec::new(),
            },
        )
        .expect_err("密码错误时必须返回失败");
    assert_eq!(err_msg, WRONG_PASSWORD_DETAIL);
    assert_eq!(fs::read(&vol1).unwrap(), b"v1");
    assert_eq!(fs::read(&vol2).unwrap(), b"v2");

    let leftover_stagings: Vec<_> = fs::read_dir(env.vault.games_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("_staging_"))
        .collect();
    assert!(
        leftover_stagings.is_empty(),
        "解压失败后 Games 下严禁残留任何 _staging_* 空目录"
    );
}

#[test]
fn archive_password_is_checked_before_starting_sandbox() {
    let env = IsolatedTestEnv::new("archive-password");
    let manager = test_manager(env.install_stub_guest_agent());
    let provider = MockOfflineImportProvider::new(Vec::new(), false);
    let archive = env.base_dir.join("sample.zip");
    fs::write(&archive, b"zip fixture").unwrap();
    for password in ["密码\"值", "密码\n值", "密码\0值", "密码\t值"] {
        let error = manager
            .stage_import(
                &env.vault,
                &provider,
                StageIsolatedImportRequest {
                    source_path: archive.to_string_lossy().into_owned(),
                    password: Some(password.to_string()),
                    installer_args: Vec::new(),
                },
            )
            .unwrap_err();
        assert!(error.contains("双引号或控制字符"));
        assert!(!error.contains(password));
    }
    assert!(provider.recorded_configs.lock().unwrap().is_empty());
    assert!(provider.recorded_execs.lock().unwrap().is_empty());
}

#[test]
fn archive_failure_receipt_preserves_each_message_even_if_exec_reports_an_error() {
    let env = IsolatedTestEnv::new("archive-exit-codes");
    let manager = test_manager(env.install_stub_guest_agent());
    env.install_stub_seven_zip();
    let archive = env.base_dir.join("sample.zip");
    fs::write(&archive, b"zip fixture").unwrap();
    for (code, detail, transport_error) in [
        (
            1,
            "7-Zip 解压出现非致命警告，部分文件可能未解压，已停止导入（退出码 1）",
            false,
        ),
        (2, WRONG_PASSWORD_DETAIL, false),
        (7, "7-Zip 解压命令行参数错误（退出码 7）", false),
        (8, "沙盒内存不足，7-Zip 无法完成解压（退出码 8）", true),
        (255, "7-Zip 解压已被用户或系统中止（退出码 255）", false),
        (42, "7-Zip 解压异常退出（退出码 42）", false),
    ] {
        let provider = MockOfflineImportProvider::with_fault(
            Vec::new(),
            MockStatusFault::ArchiveFailure {
                code,
                detail,
                transport_error,
            },
        );
        let error = manager
            .stage_import(
                &env.vault,
                &provider,
                StageIsolatedImportRequest {
                    source_path: archive.to_string_lossy().into_owned(),
                    password: None,
                    installer_args: Vec::new(),
                },
            )
            .unwrap_err();
        assert_eq!(error, detail);
        assert!(provider.active_sandboxes.lock().unwrap().is_empty());
    }
    assert!(archive.is_file());
}

#[test]
fn t04_corrupted_seven_zip_module_rejected_before_launching_sandbox() {
    let env = IsolatedTestEnv::new("corrupted-7zip-gate");
    let agent_bin = env.install_stub_guest_agent();
    let manager = test_manager(agent_bin);

    // 1. 构造带有正式回执的 RuntimePack\7zip，随后篡改 7z.exe 令其变为 Corrupted
    let seven_dir = env.vault.runtime_pack_dir().join("7zip");
    fs::create_dir_all(&seven_dir).unwrap();
    let seven_exe = seven_dir.join("7z.exe");
    fs::write(&seven_exe, b"MZ-original-clean-7z").unwrap();
    let orig_sha = compute_file_sha256_hex(&seven_exe).unwrap();
    let receipt = RuntimeModuleReceipt {
        module_id: RuntimeModuleId::SevenZipCli,
        version: "26.06".to_string(),
        installed_at: "2026-11-29T00:00:00.000Z".to_string(),
        origin: RuntimeInstallOrigin::OfficialDownload,
        source_package_sha256: "9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec"
            .to_string(),
        authenticode_verified: false,
        authenticode_publisher: None,
        files: vec![RuntimeFileDigest {
            relative_path: "7z.exe".to_string(),
            size_bytes: 20,
            sha256: orig_sha,
        }],
    };
    fs::write(
        seven_dir.join(RECEIPT_FILE_NAME),
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .unwrap();

    // 篡改 7z.exe
    fs::write(&seven_exe, b"MZ-TAMPERED-EVIL-7Z!").unwrap();

    let ext_dir = env.base_dir.join("archives");
    fs::create_dir_all(&ext_dir).unwrap();
    let archive_path = ext_dir.join("TestGame.7z");
    fs::write(&archive_path, b"7z-mock-archive").unwrap();

    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"MZ-game")], false);
    let err = manager
        .stage_import(
            &env.vault,
            &provider,
            StageIsolatedImportRequest {
                source_path: archive_path.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .expect_err("7-Zip 处于 Corrupted 状态时必须在启动沙盒前即拒绝执行");
    assert!(
        err.contains("Corrupted") && err.contains("7-Zip"),
        "报错信息应明确指出 7-Zip 校验异常：{err}"
    );
    assert!(
        provider.recorded_configs.lock().unwrap().is_empty(),
        "7-Zip 门禁拦截时严禁启动任何沙盒实例"
    );

    // 2. 将 RuntimePack\7zip 替换为指向外部目录的 NTFS Junction -> 同样必须被 verify_module 判定 Corrupted 并拦截
    fs::remove_dir_all(&seven_dir).unwrap();
    let decoy_7z_dir = env.base_dir.join("decoy_7z");
    fs::create_dir_all(&decoy_7z_dir).unwrap();
    fs::write(decoy_7z_dir.join("7z.exe"), b"MZ-decoy-7z").unwrap();
    let mk_out = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &seven_dir.to_string_lossy(),
            &decoy_7z_dir.to_string_lossy(),
        ])
        .output()
        .expect("执行 mklink /J 应成功");
    assert!(mk_out.status.success());

    let junction_err = manager
        .stage_import(
            &env.vault,
            &provider,
            StageIsolatedImportRequest {
                source_path: archive_path.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .expect_err("NTFS Junction 伪装的 7-Zip 目录必须被 verify_module 拦截");
    assert!(junction_err.contains("Corrupted") && junction_err.contains("7-Zip"));
    assert!(provider.recorded_configs.lock().unwrap().is_empty());
    let _ = fs::remove_dir(&seven_dir);
}

#[test]
fn first_archive_requires_completed_launch_receipt_even_with_output() {
    let env = IsolatedTestEnv::new("first-receipt");
    env.install_stub_seven_zip();
    let manager = test_manager(env.install_stub_guest_agent());
    let source = env.base_dir.join("outer.zip");
    fs::write(&source, b"outer").unwrap();
    for fault in [
        MockStatusFault::MissingReceipt,
        MockStatusFault::WrongPhase,
        MockStatusFault::Incomplete,
        MockStatusFault::MissingExit,
        MockStatusFault::ReceiptExit(2),
    ] {
        let provider = MockOfflineImportProvider::with_fault(vec![("Game.exe", b"mock")], fault);
        let err = manager
            .stage_import(
                &env.vault,
                &provider,
                StageIsolatedImportRequest {
                    source_path: source.display().to_string(),
                    password: None,
                    installer_args: vec![],
                },
            )
            .unwrap_err();
        assert!(err.contains("首层解压") && err.contains("回执"), "{err}");
        assert_eq!(fs::read_dir(env.vault.games_dir()).unwrap().count(), 0);
        assert_eq!(fs::read_dir(env.vault.profiles_dir()).unwrap().count(), 0);
        assert_eq!(fs::read(&source).unwrap(), b"outer");
    }
    let provider = MockOfflineImportProvider::new(vec![("Game.exe", b"mock")], false);
    let stage = env.stage_outer(&manager, &provider, "outer.zip", None);
    assert!(env.only_stage(&stage.staging_id).join("Game.exe").is_file());
}

#[test]
fn t05_agent_status_oversized_and_mismatched_nonce_rejected_cleanly() {
    let env = IsolatedTestEnv::new("status-limits-nonce");
    env.install_stub_seven_zip();
    let agent_bin = env.install_stub_guest_agent();
    let manager = test_manager(agent_bin);

    let ext_dir = env.base_dir.join("archives");
    fs::create_dir_all(&ext_dir).unwrap();
    let zip_path = ext_dir.join("LimitedStatusTest.zip");
    fs::write(&zip_path, b"PK-mock-zip").unwrap();

    // 场景 A：超过 256 KiB 的超大 agent_status.json 必须被 read_json_limited 拦截
    let oversized_provider = MockOfflineImportProvider::with_fault(
        vec![("Game.exe", b"MZ-game")],
        MockStatusFault::OversizedStatus,
    );
    let oversized_err = manager
        .stage_import(
            &env.vault,
            &oversized_provider,
            StageIsolatedImportRequest {
                source_path: zip_path.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .expect_err("超过 256 KiB 的 agent_status.json 必须被限量读拦截");
    assert!(
        oversized_err.contains("agent_status.json"),
        "错误应明确指向 agent_status.json 超限：{oversized_err}"
    );

    // 场景 B：session_nonce 不匹配的伪造 agent_status.json 必须被拦截
    let bad_nonce_provider = MockOfflineImportProvider::with_fault(
        vec![("Game.exe", b"MZ-game")],
        MockStatusFault::MismatchedNonce,
    );
    let nonce_err = manager
        .stage_import(
            &env.vault,
            &bad_nonce_provider,
            StageIsolatedImportRequest {
                source_path: zip_path.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .expect_err("session_nonce 不匹配的 agent_status.json 必须被安全拦截");
    assert!(
        nonce_err.contains("session_nonce"),
        "错误应明确指向 session_nonce 不匹配：{nonce_err}"
    );

    // 断言两种拦截均零残留清理所有 _staging_* 与 _import_* 目录
    assert!(
        fs::read_dir(env.vault.games_dir())
            .unwrap()
            .flatten()
            .next()
            .is_none(),
        "Games 下严禁残留 _staging_* 目录"
    );
    assert!(
        fs::read_dir(env.vault.profiles_dir())
            .unwrap()
            .flatten()
            .next()
            .is_none(),
        "Profiles 下严禁残留 _import_* 目录"
    );
}

#[test]
fn t06_ntfs_junction_blocked_in_import_source_and_staging_output() {
    let env = IsolatedTestEnv::new("junction-guard");
    env.install_stub_seven_zip();
    let agent_bin = env.install_stub_guest_agent();
    let manager = test_manager(agent_bin);

    let outside_secret = env.base_dir.join("outside_secret");
    fs::create_dir_all(&outside_secret).unwrap();
    let secret_file = outside_secret.join("keep_safe.txt");
    fs::write(&secret_file, b"HOST-SECRET-MUST-SURVIVE").unwrap();

    // 场景 A：classify_import_source 必须拦截指向外部目录的 NTFS Junction
    let source_junction = env.base_dir.join("junction_game_dir");
    let mk_out = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &source_junction.to_string_lossy(),
            &outside_secret.to_string_lossy(),
        ])
        .output()
        .expect("执行 mklink /J 应成功");
    assert!(mk_out.status.success());

    let classify_err = classify_import_source(&source_junction)
        .expect_err("classify_import_source 必须拦截 NTFS Junction 重解析点");
    assert!(classify_err.contains("重解析点"));
    let _ = fs::remove_dir(&source_junction);

    // 场景 B：沙盒拆包输出目录中混入指向宿主机外部目录的 NTFS Junction -> 必须拦截且绝不误删外部目录内容！
    let zip_path = env.base_dir.join("JunctionOutput.zip");
    fs::write(&zip_path, b"PK-mock-zip").unwrap();

    let junction_provider = MockOfflineImportProvider::with_fault(
        vec![("Game.exe", b"MZ-game")],
        MockStatusFault::PlantJunction {
            target_dir: outside_secret.clone(),
        },
    );
    let err = manager
        .stage_import(
            &env.vault,
            &junction_provider,
            StageIsolatedImportRequest {
                source_path: zip_path.to_string_lossy().into_owned(),
                password: None,
                installer_args: Vec::new(),
            },
        )
        .expect_err("沙盒输出目录中的 NTFS Junction 必须被安全拦截");
    assert!(err.contains("重解析点"), "错误应指出检出重解析点：{err}");
    assert!(
        secret_file.is_file(),
        "安全拦截并清理暂存目录时，绝不能穿透 Junction 误删宿主机外部目录内的文件"
    );
}
