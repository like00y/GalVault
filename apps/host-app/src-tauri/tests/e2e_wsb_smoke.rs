//! Stage 1 (`v0.1-mvp`) 真机 `wsb.exe` 双轮端到端冒烟验收测试。
//!
//! 真机冒烟仅在独占沙盒与隔离测试目录中运行。
//! 1. 标记 `#[ignore]`，日常并发 `cargo test` 绝不误拉起沙盒；真机验收通过 `--ignored --test-threads=1` 独占串行执行；
//! 2. 仅使用本次测试的隔离仓 `%TEMP%\galvault-e2e-stage1-<pid>-<id>\vault`；
//! 3. 完整覆盖：零执行扫描入库 -> 第 1 轮断网/只读挂载拒绝/5 大存档与硬编码厂商目录归档/日中注册表持久化/时长累加 ->
//!    第 2 轮全新沙盒 100% 恢复/64KB 新档写入后 `stop_active_game()` 瞬间强关零丢档 -> 临时目录清理与 `wsb list` 归零核验。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use galvault_core::{
    AgentLifecycleState, AgentStatusReceipt, GameStorageMode, GpuMode, LaunchSpec,
    MAX_AGENT_STATUS_BYTES, NetworkMode, SandboxPolicy, SandboxProvider, VaultLayout,
    read_json_limited,
};
use galvault_host::{
    ActiveSessionInfo, AppSettings, ENV_CONFIG_DIR, ENV_VAULT_PATH, GalVaultService,
    ImportGameFolderRequest, SessionEventSink, SettingsStore, WsbProvider,
};
use serde_json::Value;
use uuid::Uuid;

const EXPECTED_JP_TEXT: &str = "セーブデータ_第一章";
const EXPECTED_CN_TEXT: &str = "星炬测试存档_01";
const HARDKILL_BIN_SIZE: usize = 64 * 1024;

#[derive(Default)]
struct RecordingEventSink {
    phases: Mutex<Vec<Option<String>>>,
}

impl SessionEventSink for RecordingEventSink {
    fn on_session_updated(&self, session: Option<ActiveSessionInfo>) {
        let mut guard = self.phases.lock().unwrap_or_else(|e| e.into_inner());
        guard.push(session.map(|s| s.phase));
    }
}

/// 测试隔离环境 RAII 清理守卫：即使断言失败 panic，也确保停止活跃沙盒并彻底删除 `%TEMP%\galvault-e2e-stage1-*`。
struct IsolatedE2eGuard {
    root_dir: PathBuf,
    service: Option<Arc<GalVaultService>>,
}

impl IsolatedE2eGuard {
    fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            service: None,
        }
    }

    fn bind_service(&mut self, service: Arc<GalVaultService>) {
        self.service = Some(service);
    }

    fn cleanup_now(&mut self) {
        if let Some(svc) = self.service.take() {
            // 启动未确认时 ID 为空，此时强制回收可能波及其他新增实例。
            for _ in 0..2 {
                let Ok(Some(session)) = svc.get_active_session() else {
                    break;
                };
                if session.sandbox_id.trim().is_empty() {
                    eprintln!("沙盒归属未确认，跳过强制回收");
                    break;
                }
                match svc.stop_active_game() {
                    Ok(()) => break,
                    Err(err) => eprintln!("回收测试沙盒 {} 失败：{err}", session.sandbox_id),
                }
            }
            if !svc.wait_for_session_idle(Duration::from_secs(10)) {
                eprintln!("等待测试会话收尾超时");
            }
        }

        remove_dir_with_retries(&self.root_dir, 15, Duration::from_millis(250));
    }
}

impl Drop for IsolatedE2eGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

fn remove_dir_with_retries(dir: &Path, attempts: usize, backoff: Duration) {
    for _ in 0..attempts {
        if !dir.exists() {
            return;
        }
        if fs::remove_dir_all(dir).is_ok() && !dir.exists() {
            return;
        }
        thread::sleep(backoff);
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("应能从 CARGO_MANIFEST_DIR 回溯定位工作区根目录")
        .to_path_buf()
}

fn compile_mock_galgame(output_exe: &Path) {
    let fixture_src = workspace_root()
        .join("tests")
        .join("fixtures")
        .join("mock_galgame.rs");
    assert!(
        fixture_src.is_file(),
        "未找到模拟游戏源码文件：{:?}",
        fixture_src
    );
    if let Some(parent) = output_exe.parent() {
        fs::create_dir_all(parent).expect("创建模拟游戏源目录应成功");
    }

    let output = Command::new("rustc")
        .args([
            "--edition=2024",
            "-O",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "link-arg=/SUBSYSTEM:WINDOWS",
        ])
        .arg(&fixture_src)
        .arg("-o")
        .arg(output_exe)
        .output()
        .expect("调用 rustc 编译 MockGalgame.exe 应成功");

    assert!(
        output.status.success(),
        "编译 MockGalgame.exe 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output_exe.is_file(), "MockGalgame.exe 产物应存在");
}

fn expected_hardkill_payload() -> Vec<u8> {
    let mut data = vec![0u8; HARDKILL_BIN_SIZE];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131).wrapping_add(17)) ^ (i >> 5)) as u8;
    }
    data
}

fn decode_utf16le_reg_file(bytes: &[u8]) -> String {
    assert!(
        bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xFE && bytes.len().is_multiple_of(2),
        "game_hkcu.reg 必须为带 0xFF 0xFE BOM 的偶数长度 UTF-16LE 文件（实际长度={}）",
        bytes.len()
    );
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    String::from_utf16(&units).expect("game_hkcu.reg 必须为合法无损的 UTF-16LE 文本")
}

fn dump_profile_diagnostics(vault: &VaultLayout, game_id: &str) -> String {
    let Ok(profile_dir) = vault.profile_dir(game_id) else {
        return "无法解析 profile_dir".to_string();
    };
    let mut diag = String::new();
    for file_name in [
        "agent_status.json",
        "agent_debug.log",
        "mock_galgame_error.log",
        "e2e_round1_evidence.json",
        "e2e_round2_ready.json",
    ] {
        let p = profile_dir.join(file_name);
        if let Ok(content) = fs::read_to_string(&p) {
            diag.push_str(&format!("\n--- {file_name} ---\n{content}\n"));
        }
    }
    diag
}

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe)，请使用 --ignored --test-threads=1 串行验收"]
fn stage1_mvp_real_wsb_two_round_e2e_smoke() {
    let wsb_provider = Arc::new(WsbProvider::new());
    let initial_running = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial_running.is_empty(),
        "真机冒烟开始前发现已有运行中的沙盒实例，请先确认无并发占用：{initial_running:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-stage1-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建本次测试独占的临时目录");
    let mut guard = IsolatedE2eGuard::new(temp_root.clone());

    let config_dir = temp_root.join("config");
    let source_game_dir = temp_root.join("source_game");
    let vault_dir = temp_root.join("vault");

    // 1. 现场静态编译无害模拟游戏 MockGalgame.exe 并设置第 1 轮标志
    let mock_exe_src = source_game_dir.join("MockGalgame.exe");
    compile_mock_galgame(&mock_exe_src);
    fs::write(source_game_dir.join("round_mode.txt"), b"round1\n")
        .expect("写入第 1 轮模式配置应成功");

    // 2. 初始化真实的 GalVaultService + WsbProvider，绑定至 %TEMP%\galvault-e2e-stage1-*\vault
    let settings_store = SettingsStore::new(&config_dir);
    assert_eq!(
        settings_store.effective_config_dir(),
        config_dir,
        "{ENV_CONFIG_DIR} 不得覆盖本次测试的临时配置目录"
    );
    assert!(
        !std::env::var(ENV_VAULT_PATH).is_ok_and(|value| !value.trim().is_empty()),
        "请清除 {ENV_VAULT_PATH}，以便使用临时 Vault"
    );
    let saved_settings = settings_store
        .save(&AppSettings {
            vault_path: vault_dir.to_string_lossy().into_owned(),
            theme_mode: "dark".to_string(),
            shelf_view_mode: "shelf3d".to_string(),
            ..AppSettings::default()
        })
        .expect("构造服务前预置隔离配置应成功");
    let event_sink = Arc::new(RecordingEventSink::default());
    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            event_sink.clone(),
        )
        .unwrap(),
    );
    guard.bind_service(Arc::clone(&service));

    let settings = service.get_app_settings().expect("读取生效的隔离配置");
    assert_eq!(Path::new(&settings.vault_path), vault_dir);
    let initialized = service
        .update_app_settings(settings)
        .expect("初始化隔离测试 Vault 配置应成功");
    assert_eq!(initialized, saved_settings);
    assert!(vault_dir.is_dir(), "隔离 Vault 目录应已创建");
    let vault = saved_settings
        .vault_layout()
        .expect("解析 VaultLayout 应成功");

    // 零执行扫描候选程序验证
    let scan_res = service
        .scan_folder_candidates(&source_game_dir.to_string_lossy())
        .expect("零执行扫描源游戏目录应成功");
    assert_eq!(scan_res.exe_candidates, vec!["MockGalgame.exe".to_string()]);

    // 以 ManagedInVault + game_dir_read_only=true + Disabled 网络 + AutoVgpu 导入隔离仓
    let policy = SandboxPolicy {
        gpu_mode: GpuMode::AutoVgpu,
        network_mode: NetworkMode::Disabled,
        game_dir_read_only: true,
        ..SandboxPolicy::default()
    };
    let imported = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: source_game_dir.to_string_lossy().into_owned(),
            title: "MockGalgame 冒烟测试".to_string(),
            exe_relative_path: "MockGalgame.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy,
            tags: Some(vec!["E2E".to_string(), "Smoke".to_string()]),
            cover_image_path: None,
            detected_engine: None,
        })
        .expect("托管模式导入模拟游戏应成功");
    assert_eq!(imported.storage_mode, GameStorageMode::ManagedInVault);
    let game_id = imported.game_id.clone();

    // =========================================================================
    // 第一轮会话：隔离防线 + 保档写入 + 正常退出自动回收
    // =========================================================================
    let r1_started = Instant::now();
    let r1_session = service
        .launch_game(&game_id, None)
        .expect("第 1 轮真实拉起 Windows Sandbox 应成功");
    let r1_sandbox_id = r1_session.sandbox_id.clone();
    assert!(!r1_sandbox_id.is_empty());

    assert!(
        service.wait_for_session_idle(Duration::from_secs(75)),
        "等待第 1 轮沙盒会话正常退出并自动回收超时！诊断信息：{}",
        dump_profile_diagnostics(&vault, &game_id)
    );
    let r1_elapsed = r1_started.elapsed();
    assert!(
        service
            .get_active_session()
            .expect("查询活跃会话应成功")
            .is_none(),
        "第 1 轮回收后活跃会话必须为 None"
    );

    let profile_dir = vault.profile_dir(&game_id).unwrap();
    let r1_evidence_path = profile_dir.join("e2e_round1_evidence.json");
    assert!(
        r1_evidence_path.is_file(),
        "第 1 轮未产出证据文件 {:?}！诊断信息：{}",
        r1_evidence_path,
        dump_profile_diagnostics(&vault, &game_id)
    );
    let r1_evidence: Value = serde_json::from_str(
        &fs::read_to_string(&r1_evidence_path).expect("读取第 1 轮证据文件应成功"),
    )
    .expect("解析第 1 轮证据 JSON 应成功");

    assert_eq!(
        r1_evidence["networkBlocked"],
        Value::Bool(true),
        "断网隔离必须阻断外连 1.1.1.1:53：{r1_evidence}"
    );
    assert_eq!(
        r1_evidence["runtimePackDenied"],
        Value::Bool(true),
        "只读 RuntimePack 目录必须拒绝写入：{r1_evidence}"
    );
    assert_eq!(
        r1_evidence["gameDirDenied"],
        Value::Bool(true),
        "只读 Game 本体目录必须拒绝写入：{r1_evidence}"
    );
    assert_eq!(
        r1_evidence["specFileReadable"],
        Value::Bool(true),
        "只读 C:\\GalVault\\Spec\\launch_spec.json 必须在沙盒内可读：{r1_evidence}"
    );
    assert_eq!(
        r1_evidence["specDirDenied"],
        Value::Bool(true),
        "只读 C:\\GalVault\\Spec 目录必须拒绝沙盒改写：{r1_evidence}"
    );
    assert_eq!(
        r1_evidence["legacyProfileSpecAbsent"],
        Value::Bool(true),
        "旧版可写 Profile\\launch_spec.json 严禁存在：{r1_evidence}"
    );
    assert_eq!(
        r1_evidence["snapshotsHiddenFromSandbox"],
        Value::Bool(true),
        "沙盒内严禁看到宿主机快照仓目录：{r1_evidence}"
    );
    assert!(!vault.runtime_pack_dir().join("probe.txt").exists());
    assert!(!vault.game_dir(&game_id).unwrap().join("probe.txt").exists());
    assert!(
        vault.launch_spec_path(&game_id).unwrap().is_file(),
        "宿主机只读 Spec 清单 <Vault>\\Specs\\<GameID>\\launch_spec.json 必须存在"
    );
    assert!(
        !vault
            .game_spec_dir(&game_id)
            .unwrap()
            .join("probe.txt")
            .exists(),
        "宿主机只读 Spec 目录绝不能被沙盒写入 probe.txt"
    );
    assert!(
        !vault.legacy_launch_spec_path(&game_id).unwrap().exists(),
        "旧版可写 Profiles/<GameID>/launch_spec.json 必须不存在"
    );
    assert!(
        !vault.legacy_game_snapshots_dir(&game_id).unwrap().exists(),
        "旧版可写 Profiles/<GameID>/Snapshots 必须不存在"
    );

    let r1_spec: LaunchSpec = read_json_limited(
        &vault.launch_spec_path(&game_id).unwrap(),
        MAX_AGENT_STATUS_BYTES,
        "读取第 1 轮只读 launch_spec.json",
    )
    .expect("限量读取只读 launch_spec.json 应成功");
    let r1_status: AgentStatusReceipt = read_json_limited(
        &vault.agent_status_path(&game_id).unwrap(),
        MAX_AGENT_STATUS_BYTES,
        "读取第 1 轮 agent_status.json",
    )
    .expect("限量读取第 1 轮 agent_status.json 应成功");
    assert!(
        r1_status.matches_session(&r1_spec.session_nonce),
        "第 1 轮 agent_status.json 的 session_nonce 必须与只读 launch_spec.json 一致"
    );
    assert_eq!(
        r1_status.state,
        AgentLifecycleState::Completed,
        "第 1 轮正常退出后 agent_status.json 终态必须为 Completed"
    );

    // 验证 5 大标准存档目录 + 硬编码厂商目录退出自动归档全部落盘
    let saves_root = vault.saves_dir(&game_id).unwrap();
    let expected_saves = [
        (
            saves_root
                .join("AppData_Roaming")
                .join("GalVaultSmoke")
                .join("roaming.sav"),
            "appdata_roaming_v1_星炬",
        ),
        (
            saves_root
                .join("AppData_Local")
                .join("GalVaultSmoke")
                .join("local.sav"),
            "appdata_local_v1_虚质",
        ),
        (
            saves_root
                .join("Documents")
                .join("GalVaultSmoke")
                .join("documents.sav"),
            "documents_v1_拉海洛",
        ),
        (
            saves_root
                .join("SavedGames")
                .join("GalVaultSmoke")
                .join("saved_games.sav"),
            "saved_games_v1_セーブ",
        ),
        (
            saves_root
                .join("AppData_LocalLow")
                .join("GalVaultSmoke")
                .join("locallow.sav"),
            "appdata_locallow_v1_データ",
        ),
        (
            saves_root
                .join("AppData_Roaming")
                .join("MockHardcodedVendor")
                .join("slot.sav"),
            "hardcoded_vendor_slot_v1",
        ),
    ];
    for (save_path, expected_content) in &expected_saves {
        let actual = fs::read_to_string(save_path).unwrap_or_else(|e| {
            panic!(
                "第 1 轮退出后未找到持久化存档 {:?}（{e}）！诊断信息：{}",
                save_path,
                dump_profile_diagnostics(&vault, &game_id)
            )
        });
        assert_eq!(&actual, expected_content, "存档内容不匹配：{save_path:?}");
    }

    // 验证 game_hkcu.reg 已生成且包含日文与简体中文键值
    let reg_path = vault.registry_file_path(&game_id).unwrap();
    assert!(reg_path.is_file(), "第 1 轮退出后必须生成 {:?}", reg_path);
    let reg_text = decode_utf16le_reg_file(&fs::read(&reg_path).unwrap());
    assert!(
        reg_text.contains(r"[HKEY_CURRENT_USER\Software\GalVaultSmokeVendor\MockGalgame]"),
        "game_hkcu.reg 应包含测试游戏子键：{reg_text}"
    );
    assert!(
        reg_text.contains(EXPECTED_JP_TEXT),
        "game_hkcu.reg 应无损包含日文键值：{reg_text}"
    );
    assert!(
        reg_text.contains(EXPECTED_CN_TEXT),
        "game_hkcu.reg 应无损包含简体中文键值：{reg_text}"
    );

    // 验证游玩时长累加与最近游玩时间戳更新
    let games_after_r1 = service.list_games().expect("列出游戏库应成功");
    let profile_after_r1 = games_after_r1
        .iter()
        .find(|g| g.game_id == game_id)
        .expect("应能查到已导入的游戏档案");
    assert!(
        profile_after_r1.total_play_seconds > 0,
        "第 1 轮游玩时长 total_play_seconds 应大于 0，实际={}",
        profile_after_r1.total_play_seconds
    );
    assert!(
        profile_after_r1.last_played_at.is_some(),
        "第 1 轮结束后 last_played_at 必须已记录"
    );
    assert!(
        wsb_provider
            .list()
            .expect("检查第 1 轮后 wsb list 应成功")
            .is_empty(),
        "第 1 轮结束后沙盒实例必须已彻底销毁归零"
    );

    // =========================================================================
    // 第二轮会话：跨全新沙盒恢复 + 64KB 存档写入后立即强制关闭防丢档
    // =========================================================================
    let managed_game_dir = vault.game_dir(&game_id).unwrap();
    fs::write(managed_game_dir.join("round_mode.txt"), b"round2\n")
        .expect("切换至第 2 轮模式配置应成功");

    let r2_ready_path = profile_dir.join("e2e_round2_ready.json");
    let _ = fs::remove_file(&r2_ready_path);

    let r2_started = Instant::now();
    let r2_session = service
        .launch_game(&game_id, None)
        .expect("第 2 轮拉起全新 Windows Sandbox 应成功");
    assert_ne!(
        r2_session.sandbox_id, r1_sandbox_id,
        "第 2 轮必须为全新创建的沙盒实例"
    );

    // 轮询等待第 2 轮 MockGalgame 完成恢复校验并写入 64KB 新存档就绪标志
    let poll_deadline = Instant::now() + Duration::from_secs(60);
    while !r2_ready_path.is_file() {
        if service.get_active_session().unwrap().is_none() && !r2_ready_path.is_file() {
            panic!(
                "第 2 轮沙盒在写出就绪标志前已异常退出！诊断信息：{}",
                dump_profile_diagnostics(&vault, &game_id)
            );
        }
        assert!(
            Instant::now() < poll_deadline,
            "等待第 2 轮沙盒写出就绪标志超时！诊断信息：{}",
            dump_profile_diagnostics(&vault, &game_id)
        );
        thread::sleep(Duration::from_millis(120));
    }

    // 检测到就绪标志瞬间，立即调用 stop_active_game() 模拟用户强制关闭/回收沙盒！
    service
        .stop_active_game()
        .expect("第 2 轮调用 stop_active_game() 强制回收沙盒应成功");
    assert!(
        service.wait_for_session_idle(Duration::from_secs(15)),
        "第 2 轮强关沙盒后等待会话收尾超时"
    );
    let r2_elapsed = r2_started.elapsed();

    assert!(
        service.get_active_session().unwrap().is_none(),
        "第 2 轮强关后活跃会话必须为 None"
    );

    let r2_ready: Value = serde_json::from_str(
        &fs::read_to_string(&r2_ready_path).expect("读取第 2 轮就绪标志文件应成功"),
    )
    .expect("解析第 2 轮就绪 JSON 应成功");

    assert_eq!(
        r2_ready["allSavesRestored"],
        Value::Bool(true),
        "第 2 轮全新沙盒必须 100% 恢复上一轮全部存档：{r2_ready}"
    );
    assert_eq!(
        r2_ready["jpRegistryMatch"],
        Value::Bool(true),
        "第 2 轮日文注册表键值必须原样无乱码恢复：{r2_ready}"
    );
    assert_eq!(
        r2_ready["cnRegistryMatch"],
        Value::Bool(true),
        "第 2 轮简体中文注册表键值必须原样无乱码恢复：{r2_ready}"
    );
    assert_eq!(
        r2_ready["jpActual"],
        Value::String(EXPECTED_JP_TEXT.to_string())
    );
    assert_eq!(
        r2_ready["cnActual"],
        Value::String(EXPECTED_CN_TEXT.to_string())
    );

    // 核心强关防丢档断言：宿主机磁盘上的 Saves\SavedGames\hardkill_check.bin 必须 64KB 逐字节完好无损
    let hardkill_host_path = saves_root.join("SavedGames").join("hardkill_check.bin");
    let hardkill_bytes = fs::read(&hardkill_host_path)
        .unwrap_or_else(|e| panic!("强关沙盒后未找到 64KB 新存档 {:?}：{e}", hardkill_host_path));
    let expected_bytes = expected_hardkill_payload();
    assert_eq!(
        hardkill_bytes.len(),
        HARDKILL_BIN_SIZE,
        "hardkill_check.bin 字节长度必须精确为 65536"
    );
    assert_eq!(
        hardkill_bytes, expected_bytes,
        "强关沙盒后 hardkill_check.bin 64KB 数据必须字节级 100% 完好无损"
    );

    // 验证会话状态事件流至少完整经历过 starting 与归零 None
    {
        let recorded = event_sink.phases.lock().unwrap();
        assert!(
            recorded.iter().any(|p| p.as_deref() == Some("starting")),
            "事件接收器应收到 starting 状态广播：{recorded:?}"
        );
        assert_eq!(
            recorded.last().cloned().flatten(),
            None,
            "最终状态事件广播必须为 None（会话归零）"
        );
    }

    println!(
        "[E2E 冒烟通过] 第 1 轮（隔离+保档+自动回收）耗时 = {:.2}s，第 2 轮（跨沙盒恢复+强关64KB保档）耗时 = {:.2}s",
        r1_elapsed.as_secs_f64(),
        r2_elapsed.as_secs_f64()
    );

    // 3. 显式执行临时隔离仓清理与净态强校验
    guard.cleanup_now();
    assert!(
        !temp_root.exists(),
        "测试结束后临时隔离目录 {:?} 必须已彻底删除",
        temp_root
    );
    let final_running = wsb_provider
        .list()
        .expect("测试收尾复查 wsb list --raw 应成功");
    assert!(
        final_running.is_empty(),
        "测试收尾复查 wsb list --raw 必须为空数组，实际：{final_running:?}"
    );
}
