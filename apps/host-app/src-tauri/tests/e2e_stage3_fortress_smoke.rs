//! Stage 3 (`v0.8-fortress` 安全堡垒) 真机 `wsb.exe` 终极联调与端到端冒烟验收测试。
//!
//! 真机冒烟仅在独占沙盒与隔离测试目录中运行。
//! 1. 标记 `#[ignore]`，日常并发 `cargo test` 不触发沙盒；真机验收通过 `--ignored --test-threads=1` 单线独占执行；
//! 2. 所有测试目录严格置于 `%TEMP%\galvault-e2e-stage3-<pid>-<id>`，
//!    仅回收本次测试的沙盒和临时目录，收尾核验 `wsb list --raw` 归零；
//! 3. 覆盖三大硬核真机场景：
//!    - **场景 1（官方 `7-Zip` 拉取 + 带密码 `.7z` 加密包 & 无害 `MockSetup.exe` 断网沙盒全隔离拆包安装入库）**；
//!    - **场景 2（沙盒运行期 `WM_POWERBROADCAST` `PBT_APMSUSPEND` 紧急增量注册表刷盘防丢档 + 干净自动快照生成）**；
//!    - **场景 3（沙盒内往存档目录投递测试脚本触发哨兵珊瑚红标告警、防毒拦截带毒自动快照、一键回滚干净快照与一键物理粉碎）**。

use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use galvault_core::{
    AgentLifecycleState, AgentStatusReceipt, FlushAck, GameStorageMode, GpuMode, LaunchSpec,
    MAX_AGENT_STATUS_BYTES, NetworkMode, RuntimeModuleId, SandboxPolicy, SandboxProvider,
    SecurityStatus, SnapshotKind, VaultLayout, read_json_limited,
};
use galvault_host::runtime_pack::{RuntimeVerificationState, compute_file_sha256_hex};
use galvault_host::sentinel::remove_dir_tree_verbatim_safe;
use galvault_host::{
    AppSettings, ContinueIsolatedImportRequest, ENV_CONFIG_DIR, ENV_VAULT_PATH,
    FinalizeIsolatedImportRequest, GalVaultService, ImportGameFolderRequest,
    MAX_ISOLATED_IMPORT_RELAY_DEPTH, NestedRelayActionKind, NoopSessionEventSink,
    PBT_APMSUSPEND_CODE, PowerGuard, SettingsStore, StageIsolatedImportRequest, VaultDb,
    WsbProvider,
};
use serde_json::Value;
use uuid::Uuid;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_POWERBROADCAST};

const ARCHIVE_AES_PASSWORD: &str = "GalVault#Fortress2026";
const CLEAN_SAVE_EXPECTED: &str = "干净基线存档_第1章";

/// 第三关真机测试隔离环境 RAII 守卫：确保无论成功或 panic 均停止 `PowerGuard`、回收沙盒并彻底清理临时目录。
struct IsolatedStage3Guard {
    root_dir: PathBuf,
    power_guard: Option<PowerGuard>,
    service: Option<Arc<GalVaultService>>,
}

impl IsolatedStage3Guard {
    fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            power_guard: None,
            service: None,
        }
    }

    fn bind_service(&mut self, service: Arc<GalVaultService>) {
        self.service = Some(service);
    }

    fn bind_power_guard(&mut self, pg: PowerGuard) {
        self.power_guard = Some(pg);
    }

    fn cleanup_now(&mut self) {
        if let Some(pg) = self.power_guard.take() {
            pg.stop();
        }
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

        remove_dir_with_retries(&self.root_dir, 20, Duration::from_millis(250));
    }
}

impl Drop for IsolatedStage3Guard {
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
        remove_dir_tree_verbatim_safe(dir);
        if !dir.exists() {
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

fn compile_harmless_fixture(fixture_file_name: &str, output_exe: &Path) {
    let fixture_src = workspace_root()
        .join("tests")
        .join("fixtures")
        .join(fixture_file_name);
    assert!(
        fixture_src.is_file(),
        "未找到测试夹具源码文件：{:?}",
        fixture_src
    );

    if let Some(parent) = output_exe.parent() {
        fs::create_dir_all(parent).expect("创建测试夹具输出目录应成功");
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
        .unwrap_or_else(|e| panic!("调用 rustc 编译 {fixture_file_name} 失败：{e}"));

    assert!(
        output.status.success(),
        "编译 {fixture_file_name} 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output_exe.is_file(), "编译产物 {:?} 必须存在", output_exe);
}

fn locate_extracted_seven_zip_exe(vault: &VaultLayout) -> PathBuf {
    let dir = vault.runtime_pack_dir().join("7zip");
    for name in ["7z.exe", "7za.exe"] {
        let cand = dir.join(name);
        if cand.is_file() {
            return cand;
        }
    }
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let sub = entry.path();
            if sub.is_dir() {
                for name in ["7z.exe", "7za.exe"] {
                    let cand = sub.join(name);
                    if cand.is_file() {
                        return cand;
                    }
                }
            }
        }
    }
    panic!("未在 {:?} 下找到提取出的 7z.exe / 7za.exe", dir);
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

fn dump_stage3_diagnostics(vault: &VaultLayout, game_id: &str) -> String {
    let Ok(profile_dir) = vault.profile_dir(game_id) else {
        return "无法解析 profile_dir".to_string();
    };
    let mut diag = String::new();
    for file_name in [
        "agent_status.json",
        "flush_ack.json",
        "flush_now.signal",
        "agent_debug.log",
        "fortress_game_error.log",
        "mock_setup_error.log",
    ] {
        let p = profile_dir.join(file_name);
        if let Ok(content) = fs::read_to_string(&p) {
            diag.push_str(&format!("\n--- {file_name} ---\n{content}\n"));
        }
    }
    diag
}

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe) 与官方 GitHub Release 获取 7-Zip，请使用 --ignored --test-threads=1 串行验收"]
fn stage3_fortress_full_stack_real_wsb_e2e_smoke() {
    let wsb_provider = Arc::new(WsbProvider::new());
    let initial_running = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial_running.is_empty(),
        "真机冒烟开始前发现已有运行中的沙盒实例，请确认单线独占执行：{initial_running:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-stage3-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建本次测试独占的临时目录");
    let mut guard = IsolatedStage3Guard::new(temp_root.clone());

    let build_dir = temp_root.join("build");
    let config_dir = temp_root.join("config");
    let downloads_dir = temp_root.join("downloads");
    let vault_dir = temp_root.join("vault");
    fs::create_dir_all(&downloads_dir).expect("创建模拟外部下载目录应成功");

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

    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            Arc::new(NoopSessionEventSink),
        )
        .unwrap(),
    );
    guard.bind_service(Arc::clone(&service));

    let settings = service.get_app_settings().expect("读取生效的隔离配置");
    assert_eq!(Path::new(&settings.vault_path), vault_dir);
    let initialized = service
        .update_app_settings(settings)
        .expect("初始化第三关隔离 Vault 配置应成功");
    assert_eq!(initialized, saved_settings);
    assert!(vault_dir.is_dir(), "隔离 Vault 目录应已创建");
    let vault = saved_settings
        .vault_layout()
        .expect("解析隔离 VaultLayout 应成功");

    // =========================================================================
    // 真机场景 1：官方 7-Zip 下载提取 + 带密码 .7z 加密包 & 无害 MockSetup.exe 断网沙盒隔离导入
    // =========================================================================

    // 1.1 从官方 github.com/ip7z/7zip 下载 7z2606-x64.exe 并在一次性断网沙盒静默提取至 RuntimePack\7zip
    let seven_zip_status = service
        .download_runtime_module(RuntimeModuleId::SevenZipCli)
        .expect("从官方 ip7z/7zip 下载并在断网沙盒提取 SevenZipCli 应成功");
    assert!(
        seven_zip_status.installed,
        "SevenZipCli 安装标志应为 true：{seven_zip_status:?}"
    );
    assert_eq!(
        seven_zip_status.verification_state,
        RuntimeVerificationState::Verified,
        "官方直链提取的 SevenZipCli 校验状态必须为 Verified：{seven_zip_status:?}"
    );
    let reverified_7z = service
        .verify_runtime_module(RuntimeModuleId::SevenZipCli)
        .expect("复核 SevenZipCli 完整性应成功");
    assert_eq!(
        reverified_7z.verification_state,
        RuntimeVerificationState::Verified
    );

    let seven_zip_exe = locate_extracted_seven_zip_exe(&vault);

    // 1.2 编译无害模拟游戏 FortressGame.exe，并用提取出的官方 7z.exe 打包为 AES-256 加密 .7z 归档
    let raw_game_src_dir = build_dir.join("fortress_game_src");
    let raw_fortress_exe = raw_game_src_dir.join("FortressGame.exe");
    compile_harmless_fixture("mock_stage3_fortress_game.rs", &raw_fortress_exe);
    fs::write(
        raw_game_src_dir.join("readme_stage3.txt"),
        "GalVault Stage 3 Fortress Encrypted Archive Payload\n",
    )
    .expect("写入模拟游戏说明文件应成功");

    let encrypted_7z_path = downloads_dir.join("FortressGame.7z");
    let pack_out = Command::new(&seven_zip_exe)
        .arg("a")
        .arg("-t7z")
        .arg(format!("-p{ARCHIVE_AES_PASSWORD}"))
        .arg("-mhe=on")
        .arg("-y")
        .arg(&encrypted_7z_path)
        .arg(format!(r"{}\*", raw_game_src_dir.display()))
        .output()
        .expect("调用提取出的 7z.exe 制作带密码 .7z 归档应成功");
    assert!(
        pack_out.status.success() && encrypted_7z_path.is_file(),
        "制作加密 .7z 测试包失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pack_out.stdout),
        String::from_utf8_lossy(&pack_out.stderr)
    );

    // 1.3 先传入错误密码调用 stage_isolated_import -> 断言沙盒准确拦截报错且零残留
    let wrong_pwd_err = service
        .stage_isolated_import(StageIsolatedImportRequest {
            source_path: encrypted_7z_path.to_string_lossy().into_owned(),
            password: Some("WrongPassword#2026".to_string()),
            installer_args: Vec::new(),
        })
        .expect_err("传入错误解压密码时断网沙盒必须准确拦截报错");
    assert!(
        wrong_pwd_err.contains("密码错误")
            || wrong_pwd_err.contains("解压密码")
            || wrong_pwd_err.contains("解压失败"),
        "错误密码提示应清晰友好，实际={wrong_pwd_err}"
    );
    assert!(
        wsb_provider.list().unwrap().is_empty(),
        "错误密码拦截后断网拆包沙盒必须已彻底回收"
    );

    // 1.4 传入正确密码调用 stage_isolated_import -> 断言拆解成功并扫描出候选主 .exe
    let staged_archive = service
        .stage_isolated_import(StageIsolatedImportRequest {
            source_path: encrypted_7z_path.to_string_lossy().into_owned(),
            password: Some(ARCHIVE_AES_PASSWORD.to_string()),
            installer_args: Vec::new(),
        })
        .expect("传入正确 AES 密码后断网沙盒拆解 .7z 应成功");
    assert_eq!(staged_archive.source_kind, "archive");
    assert!(
        staged_archive
            .exe_candidates
            .iter()
            .any(|c| c.eq_ignore_ascii_case("FortressGame.exe")),
        "候选主程序列表必须包含 FortressGame.exe，实际={:?}",
        staged_archive.exe_candidates
    );

    let chosen_fortress_exe = staged_archive
        .exe_candidates
        .iter()
        .find(|c| c.to_ascii_lowercase().ends_with("fortressgame.exe"))
        .cloned()
        .expect("应找到 FortressGame.exe 候选路径");

    let fortress_profile = service
        .finalize_isolated_import(FinalizeIsolatedImportRequest {
            staging_id: staged_archive.staging_id.clone(),
            title: "安全堡垒加密拆包作品".to_string(),
            exe_relative_path: chosen_fortress_exe,
            policy: SandboxPolicy {
                gpu_mode: GpuMode::AutoVgpu,
                network_mode: NetworkMode::Disabled,
                game_dir_read_only: true,
                auto_snapshot_on_exit: true,
                ..SandboxPolicy::default()
            },
            tags: Some(vec!["Stage3".to_string(), "Encrypted7z".to_string()]),
            cover_image_path: None,
            detected_engine: None,
            delete_original_source: false,
        })
        .expect("将加密 .7z 拆解产物转正入库应成功")
        .profile;

    assert_eq!(
        fortress_profile.storage_mode,
        GameStorageMode::ManagedInVault
    );
    assert_eq!(fortress_profile.security_status, SecurityStatus::Clean);
    assert!(
        encrypted_7z_path.is_file(),
        "delete_original_source=false 时原 .7z 压缩包必须完好保留"
    );
    assert!(
        vault
            .game_dir(&fortress_profile.game_id)
            .unwrap()
            .join("FortressGame.exe")
            .is_file(),
        "转正后托管游戏目录内必须包含 FortressGame.exe"
    );

    // 1.5 编译无害模拟安装器 MockSetup.exe，验证宿主机零执行、沙盒内全隔离安装入库跑通
    let mock_setup_exe = downloads_dir.join("MockSetup.exe");
    compile_harmless_fixture("mock_stage3_installer.rs", &mock_setup_exe);
    let bystander_file = downloads_dir.join("do_not_expose_host_secret.txt");
    fs::write(&bystander_file, "HOST-SENSITIVE-NOTE").unwrap();

    let staged_installer = service
        .stage_isolated_import(StageIsolatedImportRequest {
            source_path: mock_setup_exe.to_string_lossy().into_owned(),
            password: None,
            installer_args: Vec::new(),
        })
        .expect("在断网沙盒内全隔离运行 MockSetup.exe 应成功");
    assert_eq!(staged_installer.source_kind, "installer");
    assert!(
        staged_installer
            .exe_candidates
            .iter()
            .any(|c| c.eq_ignore_ascii_case("InstalledApp.exe")),
        "安装向导完成后必须自动扫描出 InstalledApp.exe，实际={:?}",
        staged_installer.exe_candidates
    );

    let installed_profile = service
        .finalize_isolated_import(FinalizeIsolatedImportRequest {
            staging_id: staged_installer.staging_id,
            title: "隔离安装器入库作品".to_string(),
            exe_relative_path: "InstalledApp.exe".to_string(),
            policy: SandboxPolicy::default(),
            tags: Some(vec!["InstallerImport".to_string()]),
            cover_image_path: None,
            detected_engine: None,
            delete_original_source: false,
        })
        .expect("确认安装向导产物并转正入库应成功")
        .profile;

    assert!(mock_setup_exe.is_file(), "原安装包应完好保留");
    let install_receipt_path = vault
        .game_dir(&installed_profile.game_id)
        .unwrap()
        .join("install_receipt.json");
    assert!(
        install_receipt_path.is_file(),
        "安装回执证据文件必须存在：{:?}",
        install_receipt_path
    );
    let install_receipt: Value =
        serde_json::from_str(&fs::read_to_string(&install_receipt_path).unwrap()).unwrap();
    assert!(
        install_receipt["installerExe"]
            .as_str()
            .unwrap_or_default()
            .eq_ignore_ascii_case(r"C:\GalVault\Input\MockSetup.exe"),
        "安装回执必须证明安装器是在沙盒只读输入仓 C:\\GalVault\\Input\\MockSetup.exe 内执行的（宿主机零执行）：{install_receipt}"
    );

    // =========================================================================
    // 真机场景 2：运行期电源休眠广播 WM_POWERBROADCAST (PBT_APMSUSPEND) 紧急刷盘保护
    // =========================================================================
    let game_id = fortress_profile.game_id.clone();
    let profile_dir = vault.profile_dir(&game_id).unwrap();
    let ready_marker_path = profile_dir.join("stage3_ready_for_sleep.marker");
    let exited_marker_path = profile_dir.join("stage3_mode1_exited.marker");
    let reg_file_path = vault.registry_file_path(&game_id).unwrap();

    fs::write(profile_dir.join("stage3_run_mode.txt"), "mode1\n")
        .expect("写入模式 1 运行指令应成功");

    // 启动真实 Win32 隐藏顶层窗口 PowerGuard 守护线程
    let power_guard =
        PowerGuard::start(Arc::clone(&service)).expect("启动宿主机 PowerGuard 监听线程应成功");
    let pg_hwnd_raw = power_guard.hwnd_raw();
    guard.bind_power_guard(power_guard);

    let initial_pg_status = service.get_power_guard_status().unwrap();
    assert!(
        initial_pg_status.listening,
        "PowerGuard 启动后 listening 状态必须为 true"
    );
    assert_eq!(initial_pg_status.suspend_events_handled, 0);

    let active_info = service
        .launch_game(&game_id, None)
        .expect("启动模式 1 模拟游戏会话应成功");
    assert!(!active_info.sandbox_id.is_empty());

    // 等待沙盒内游戏写入 HKCU\Software\FortressSuite\Game 并落盘 ready_before_sleep 信标
    let ready_deadline = Instant::now() + Duration::from_secs(45);
    while !ready_marker_path.is_file() {
        assert!(
            Instant::now() < ready_deadline,
            "等待沙盒内模拟游戏进入休眠前检查点超时！诊断：{}",
            dump_stage3_diagnostics(&vault, &game_id)
        );
        thread::sleep(Duration::from_millis(120));
    }

    // 确认此时游戏仍在沙盒内挂起运行，尚未退出，并读取本次只读 launch_spec.json 的权威 session_nonce
    assert!(
        service.get_active_session().unwrap().is_some() && !exited_marker_path.exists(),
        "发送电源休眠广播前游戏必须处于活跃挂起运行状态"
    );
    assert!(
        !vault.legacy_launch_spec_path(&game_id).unwrap().exists(),
        "运行期旧版 Profiles/<GameID>/launch_spec.json 必须不存在"
    );
    let mode1_spec: LaunchSpec = read_json_limited(
        &vault.launch_spec_path(&game_id).unwrap(),
        MAX_AGENT_STATUS_BYTES,
        "读取模式 1 只读 launch_spec.json",
    )
    .expect("限量读取模式 1 只读 launch_spec.json 应成功");
    let mode1_nonce = mode1_spec.session_nonce.clone();
    let flush_signal_path = vault.flush_signal_path(&game_id).unwrap();
    let flush_ack_path = vault.flush_ack_path(&game_id).unwrap();

    // 向 PowerGuard 隐藏顶层窗口发送真实 Win32 WM_POWERBROADCAST (PBT_APMSUSPEND) 消息
    #[allow(unsafe_code)]
    let lresult = unsafe {
        SendMessageW(
            HWND(pg_hwnd_raw as *mut c_void),
            WM_POWERBROADCAST,
            WPARAM(PBT_APMSUSPEND_CODE),
            LPARAM(0),
        )
    };
    assert_eq!(
        lresult.0, 1,
        "WM_POWERBROADCAST 处理完成后必须返回 TRUE(1) 绝不阻挠系统休眠"
    );

    // 在游戏尚未退出（10 秒挂起窗口内），断言宿主机磁盘 Registry\game_hkcu.reg 与匹配 session_nonce 的 flush_ack.json
    // 均已被立即增量刷盘落袋，且 PowerGuard 完成真确认并记录时间戳！
    let flush_deadline = Instant::now() + Duration::from_secs(6);
    let power_flush_ack: FlushAck = loop {
        let reg_ready = reg_file_path.is_file()
            && fs::metadata(&reg_file_path).map(|m| m.len()).unwrap_or(0) > 10;
        let pg_status = service.get_power_guard_status().unwrap();
        let ack_opt = read_json_limited::<FlushAck>(
            &flush_ack_path,
            MAX_AGENT_STATUS_BYTES,
            "读取电源广播 flush_ack.json",
        )
        .ok();
        if reg_ready
            && pg_status.suspend_events_handled >= 1
            && pg_status.last_emergency_flush_at.is_some()
            && let Some(ack) = ack_opt
            && ack.matches_session(&mode1_nonce, None)
            && ack.registry_exported
        {
            break ack;
        }
        assert!(
            Instant::now() < flush_deadline,
            "触发 WM_POWERBROADCAST 后等待运行期 game_hkcu.reg 与 flush_ack.json 真确认超时！诊断：{}",
            dump_stage3_diagnostics(&vault, &game_id)
        );
        thread::sleep(Duration::from_millis(80));
    };
    assert!(
        !power_flush_ack.token.trim().is_empty() && power_flush_ack.registry_exported,
        "电源广播触发的 flush_ack.json 必须携带非空 token 且 registry_exported == true：{power_flush_ack:?}"
    );

    // 紧接着通过显式可控 token 的 flush_now.signal 实测主代理信号刷盘与 flush_ack.json 精确令牌回执
    // （Windows Sandbox 9P 共享目录对新建文件存在约 5s 负查找缓存，因此等待窗设为 8s，仍远早于 15s 退出点）
    const EXPLICIT_SIGNAL_TOKEN: &str = "e2e-stage3-signal-token-01";
    fs::write(&flush_signal_path, format!("{EXPLICIT_SIGNAL_TOKEN}\n"))
        .expect("写入显式令牌 flush_now.signal 应成功");
    let signal_deadline = Instant::now() + Duration::from_secs(8);
    let signal_ack: FlushAck = loop {
        if let Ok(ack) = read_json_limited::<FlushAck>(
            &flush_ack_path,
            MAX_AGENT_STATUS_BYTES,
            "读取显式信号 flush_ack.json",
        ) && ack.matches_session(&mode1_nonce, Some(EXPLICIT_SIGNAL_TOKEN))
            && ack.registry_exported
            && ack.source.as_deref() == Some("main-agent")
            && !flush_signal_path.exists()
        {
            break ack;
        }
        assert!(
            Instant::now() < signal_deadline,
            "写入 flush_now.signal 后等待匹配 token={EXPLICIT_SIGNAL_TOKEN} 的 flush_ack.json 超时！诊断：{}",
            dump_stage3_diagnostics(&vault, &game_id)
        );
        thread::sleep(Duration::from_millis(80));
    };
    assert_eq!(signal_ack.session_nonce, mode1_nonce);
    assert_eq!(signal_ack.token, EXPLICIT_SIGNAL_TOKEN);
    assert!(signal_ack.registry_exported);
    assert_eq!(
        signal_ack.source.as_deref(),
        Some("main-agent"),
        "显式写入 flush_now.signal 必须由沙盒内主代理直接响应并回写 source=main-agent：{signal_ack:?}"
    );

    // 铁证断言：game_hkcu.reg 与 flush_ack.json 落盘瞬间，游戏仍在沙盒运行中（未到达 15 秒退出点）！
    assert!(
        service.get_active_session().unwrap().is_some() && !exited_marker_path.exists(),
        "game_hkcu.reg 必须在游戏尚未退出、仍在沙盒运行期间完成紧急增量刷盘！"
    );

    let mid_run_reg_text = decode_utf16le_reg_file(&fs::read(&reg_file_path).unwrap());
    assert!(
        mid_run_reg_text.contains(r"[HKEY_CURRENT_USER\Software\FortressSuite\Game]")
            && mid_run_reg_text.contains(r#""Checkpoint"="BeforeSleep""#),
        "运行期紧急刷盘的 game_hkcu.reg 必须准确包含 BeforeSleep 注册表检查点：\n{mid_run_reg_text}"
    );

    let after_suspend_pg = service.get_power_guard_status().unwrap();
    assert!(
        after_suspend_pg.suspend_events_handled >= 1,
        "suspend_events_handled 计数必须 >= 1，实际={after_suspend_pg:?}"
    );
    assert!(
        after_suspend_pg.last_emergency_flush_at.is_some(),
        "last_emergency_flush_at 时间戳必须已记录"
    );

    // 等待模式 1 游戏自然跑完退出回收，确认生成干净 Auto 快照 #1
    assert!(
        service.wait_for_session_idle(Duration::from_secs(60)),
        "等待模式 1 会话自然退出回收超时！诊断：{}",
        dump_stage3_diagnostics(&vault, &game_id)
    );

    // 验证终态隔离：退出后 agent_status.json 为匹配 session_nonce 的 Completed 终态，
    // 且独立的 flush_ack.json 仍完好保留刚才的匹配令牌未被覆写或破坏！
    let mode1_final_status: AgentStatusReceipt = read_json_limited(
        &vault.agent_status_path(&game_id).unwrap(),
        MAX_AGENT_STATUS_BYTES,
        "读取模式 1 终态 agent_status.json",
    )
    .expect("限量读取模式 1 终态 agent_status.json 应成功");
    assert!(
        mode1_final_status.matches_session(&mode1_nonce),
        "agent_status.json 的 session_nonce 必须与本次只读 launch_spec.json 匹配"
    );
    assert_eq!(
        mode1_final_status.state,
        AgentLifecycleState::Completed,
        "模式 1 正常退出后 agent_status.json 终态必须保持 Completed 未被刷盘覆写"
    );
    let post_exit_ack: FlushAck = read_json_limited(
        &flush_ack_path,
        MAX_AGENT_STATUS_BYTES,
        "复核退出后 flush_ack.json",
    )
    .expect("退出后独立的 flush_ack.json 必须完好保留");
    assert!(
        post_exit_ack.matches_session(&mode1_nonce, Some(EXPLICIT_SIGNAL_TOKEN))
            && post_exit_ack.registry_exported,
        "退出终态写入 agent_status.json 后绝不能破坏或篡改 flush_ack.json：{post_exit_ack:?}"
    );

    let snaps_after_mode1 = service.list_snapshots(&game_id).unwrap();
    assert_eq!(
        snaps_after_mode1.len(),
        1,
        "模式 1 干净退出后必须自动生成干净快照 #1，实际={snaps_after_mode1:?}"
    );
    assert_eq!(snaps_after_mode1[0].kind, SnapshotKind::Auto);
    let clean_snapshot_id = snaps_after_mode1[0].snapshot_id.clone();
    let mode1_snap_zip = vault
        .game_snapshots_dir(&game_id)
        .unwrap()
        .join(&snaps_after_mode1[0].file_name);
    assert!(
        mode1_snap_zip.is_file() && !mode1_snap_zip.starts_with(vault.profiles_dir()),
        "模式 1 自动快照必须位于宿主机独占 <Vault>\\Snapshots\\<GameID>：{:?}",
        mode1_snap_zip
    );
    assert!(
        !vault.legacy_game_snapshots_dir(&game_id).unwrap().exists(),
        "旧版 Profiles/<GameID>/Snapshots 必须不存在"
    );
    {
        let db = VaultDb::open_if_exists(&vault)
            .expect("打开第三关 VaultDb 应成功")
            .expect("VaultDb 必须存在");
        let (_, stored_sha) = db
            .get_snapshot_with_sha256(&game_id, &clean_snapshot_id)
            .expect("查询模式 1 快照 SHA-256 应成功")
            .expect("模式 1 快照记录必须存在");
        let actual_sha = compute_file_sha256_hex(&mode1_snap_zip).unwrap();
        assert_eq!(stored_sha.len(), 64);
        assert_eq!(stored_sha, actual_sha);
    }

    let save_file_host = vault
        .saves_dir(&game_id)
        .unwrap()
        .join("SavedGames")
        .join("fortress_progress.sav");
    assert_eq!(
        fs::read_to_string(&save_file_host).unwrap(),
        CLEAN_SAVE_EXPECTED
    );

    // =========================================================================
    // 真机场景 3：沙盒内往存档目录投毒触发安全哨兵标红、防毒拦截快照、一键回滚与一键粉碎
    // =========================================================================
    fs::write(profile_dir.join("stage3_run_mode.txt"), "mode2\n")
        .expect("切换为模式 2 投毒测试指令应成功");

    service
        .launch_game(&game_id, None)
        .expect("启动模式 2 模拟投毒会话应成功");
    assert!(
        service.wait_for_session_idle(Duration::from_secs(60)),
        "等待模式 2 会话退出回收超时！诊断：{}",
        dump_stage3_diagnostics(&vault, &game_id)
    );

    // 3.1 断言哨兵自动检出 2 个可疑文件（autorun.bat 与 loader.ps1），安全状态置为 SuspiciousAlert { count: 2 }
    let games_after_poison = service.list_games().unwrap();
    let poisoned_profile = games_after_poison
        .iter()
        .find(|g| g.game_id == game_id)
        .expect("应能查到目标游戏档案");
    assert_eq!(
        poisoned_profile.security_status,
        SecurityStatus::SuspiciousAlert { count: 2 },
        "退出自动巡检必须将游戏状态标为 SuspiciousAlert {{ count: 2 }}，实际={:?}",
        poisoned_profile.security_status
    );

    let unresolved_alerts = service.list_security_alerts(Some(true)).unwrap();
    assert!(!unresolved_alerts.is_empty(), "未解决安全告警列表必须非空");
    let game_alert = unresolved_alerts
        .iter()
        .find(|a| a.game_id == game_id)
        .expect("未解决告警中必须包含当前游戏");
    assert_eq!(game_alert.entries.len(), 2);

    // 3.2 断言黄金防毒时序生效：本次带毒退出绝未生成带毒自动快照（快照数仍为之前的干净快照 #1）
    let snaps_after_poison = service.list_snapshots(&game_id).unwrap();
    assert_eq!(
        snaps_after_poison.len(),
        1,
        "带毒退出严禁创建新的 Auto 快照污染历史备份，实际快照列表={snaps_after_poison:?}"
    );
    assert_eq!(snaps_after_poison[0].snapshot_id, clean_snapshot_id);

    // 3.3 调用 rollback_alert_to_clean_snapshot(&game_id, None) 一键回滚至干净快照 #1
    let rollback_res = service
        .rollback_alert_to_clean_snapshot(&game_id, None)
        .expect("一键回滚至最近干净快照应成功");
    assert_eq!(
        rollback_res.restored_snapshot.snapshot_id,
        clean_snapshot_id
    );
    assert!(rollback_res.resolved_alert_count >= 1);
    assert_eq!(
        rollback_res.updated_profile.security_status,
        SecurityStatus::Clean,
        "回滚干净快照后游戏安全状态必须恢复 Clean"
    );

    let rogue_dir_host = vault
        .saves_dir(&game_id)
        .unwrap()
        .join("AppData_Roaming")
        .join("RogueDir");
    assert!(
        !rogue_dir_host.join("autorun.bat").exists() && !rogue_dir_host.join("loader.ps1").exists(),
        "回滚干净快照后可疑脚本文件必须已彻底消失"
    );
    assert_eq!(
        fs::read_to_string(&save_file_host).unwrap(),
        CLEAN_SAVE_EXPECTED,
        "回滚干净快照后正常游戏存档必须无损恢复为干净基线"
    );
    assert!(
        service.list_security_alerts(Some(true)).unwrap().is_empty(),
        "回滚销警后未解决告警列表必须为空"
    );

    // 3.4 向 Saves\Documents\dropper.vbs 放入可疑脚本 -> scan_game_sentinel 标红 -> quarantine_shred_suspicious_files 物理粉碎
    let dropper_vbs_path = vault
        .saves_dir(&game_id)
        .unwrap()
        .join("Documents")
        .join("dropper.vbs");
    fs::create_dir_all(dropper_vbs_path.parent().unwrap()).unwrap();
    fs::write(
        &dropper_vbs_path,
        b"' GalVault Stage3 harmless vbs shredder verification payload\r\n",
    )
    .expect("写入无害 dropper.vbs 测试文件应成功");

    let manual_scan_alert = service
        .scan_game_sentinel(&game_id)
        .expect("手动执行安全哨兵巡检应成功")
        .expect("放入 dropper.vbs 后哨兵必须返回告警");
    assert_eq!(manual_scan_alert.entries.len(), 1);
    assert_eq!(manual_scan_alert.entries[0].extension, "vbs");

    let profile_flagged = service
        .list_games()
        .unwrap()
        .into_iter()
        .find(|g| g.game_id == game_id)
        .unwrap();
    assert_eq!(
        profile_flagged.security_status,
        SecurityStatus::SuspiciousAlert { count: 1 }
    );

    let shred_res = service
        .quarantine_shred_suspicious_files(&game_id)
        .expect("一键物理零覆写粉碎可疑文件应成功");
    assert_eq!(
        shred_res.shredded_files,
        vec!["Documents/dropper.vbs".to_string()]
    );
    assert!(shred_res.resolved_alert_count >= 1);
    assert_eq!(
        shred_res.updated_profile.security_status,
        SecurityStatus::Clean,
        "一键物理粉碎后游戏安全状态必须恢复 Clean"
    );
    assert!(
        !dropper_vbs_path.exists(),
        "dropper.vbs 必须已被物理覆写并删除"
    );
    assert_eq!(
        fs::read_to_string(&save_file_host).unwrap(),
        CLEAN_SAVE_EXPECTED,
        "一键粉碎可疑脚本后正常存档文件必须完好无损保留"
    );
    assert!(
        service.list_security_alerts(Some(true)).unwrap().is_empty(),
        "粉碎销警后未解决安全告警列表必须为空"
    );

    // =========================================================================
    // 收尾核查：清理本次临时目录并确认 wsb list --raw 为空
    // =========================================================================
    guard.cleanup_now();
    assert!(
        !temp_root.exists(),
        "验收结束后临时目录 {:?} 必须已彻底删除",
        temp_root
    );

    let final_running = wsb_provider.list().expect("收尾核验 wsb list --raw 应成功");
    assert!(
        final_running.is_empty(),
        "收尾核验 wsb list --raw 必须为空 []，实际={final_running:?}"
    );
}

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe) 与官方 GitHub Release 获取 7-Zip，请使用 --ignored --test-threads=1 串行验收"]
fn v122_nested_encrypted_relay_real_wsb_smoke() {
    const OUTER_PASSWORD: &str = "GalVault#Outer2026";
    const INNER_PASSWORD: &str = "GalVault#Inner2026";

    let wsb_provider = Arc::new(WsbProvider::new());
    let initial_running = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial_running.is_empty(),
        "真机冒烟开始前发现已有运行中的沙盒实例，请确认单线独占执行：{initial_running:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-v122-relay-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建本次真机接力测试独占临时目录");
    let mut guard = IsolatedStage3Guard::new(temp_root.clone());

    let build_dir = temp_root.join("build");
    let config_dir = temp_root.join("config");
    let downloads_dir = temp_root.join("downloads");
    let vault_dir = temp_root.join("vault");
    fs::create_dir_all(&downloads_dir).expect("创建模拟外部下载目录应成功");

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

    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            Arc::new(NoopSessionEventSink),
        )
        .unwrap(),
    );
    guard.bind_service(Arc::clone(&service));

    let settings = service.get_app_settings().expect("读取生效的隔离配置");
    service
        .update_app_settings(settings)
        .expect("初始化临时隔离 Vault 应成功");
    let vault = saved_settings
        .vault_layout()
        .expect("解析隔离 VaultLayout 应成功");

    let seven_zip_status = service
        .download_runtime_module(RuntimeModuleId::SevenZipCli)
        .expect("下载并提取官方 SevenZipCli 应成功");
    assert_eq!(
        seven_zip_status.verification_state,
        RuntimeVerificationState::Verified
    );
    let seven_zip_exe = locate_extracted_seven_zip_exe(&vault);

    // 1. 制作内层加密归档（密码 2），再改后缀为 .mp4 模拟防和谐伪装内层包
    let inner_src_dir = build_dir.join("inner_game_src");
    let inner_exe = inner_src_dir.join("FortressGame.exe");
    compile_harmless_fixture("mock_stage3_fortress_game.rs", &inner_exe);
    fs::write(
        inner_src_dir.join("nested_marker.txt"),
        "GalVault v1.2.2 Two-Layer Relay Payload\n",
    )
    .expect("写入内层测试标记文件应成功");

    let outer_payload_sub = build_dir.join("outer_payload").join("sub");
    fs::create_dir_all(&outer_payload_sub).expect("创建外层打包子目录应成功");
    let inner_7z_raw = build_dir.join("inner_secret.7z");
    let pack_inner = Command::new(&seven_zip_exe)
        .arg("a")
        .arg("-t7z")
        .arg(format!("-p{INNER_PASSWORD}"))
        .arg("-mhe=on")
        .arg("-y")
        .arg(&inner_7z_raw)
        .arg(format!(r"{}\*", inner_src_dir.display()))
        .output()
        .expect("调用 7z.exe 打包内层加密归档应成功");
    assert!(
        pack_inner.status.success() && inner_7z_raw.is_file(),
        "制作内层加密 .7z 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pack_inner.stdout),
        String::from_utf8_lossy(&pack_inner.stderr)
    );
    let disguised_inner_mp4 = outer_payload_sub.join("inner_secret.mp4");
    fs::rename(&inner_7z_raw, &disguised_inner_mp4).expect("将内层 7z 改后缀为 .mp4 应成功");

    // 2. 制作外层加密归档（密码 1），包裹伪装后的内层包
    let outer_7z_path = downloads_dir.join("NestedMatryoshka.7z");
    let pack_outer = Command::new(&seven_zip_exe)
        .arg("a")
        .arg("-t7z")
        .arg(format!("-p{OUTER_PASSWORD}"))
        .arg("-mhe=on")
        .arg("-y")
        .arg(&outer_7z_path)
        .arg(format!(r"{}\*", build_dir.join("outer_payload").display()))
        .output()
        .expect("调用 7z.exe 打包外层加密归档应成功");
    assert!(
        pack_outer.status.success() && outer_7z_path.is_file(),
        "制作外层加密 .7z 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pack_outer.stdout),
        String::from_utf8_lossy(&pack_outer.stderr)
    );

    // 3. 第 0 层：用密码 1 解开外层，静态魔数应识别 sub\inner_secret.mp4 为伪装 7z
    let stage0 = service
        .stage_isolated_import(StageIsolatedImportRequest {
            source_path: outer_7z_path.to_string_lossy().into_owned(),
            password: Some(OUTER_PASSWORD.to_string()),
            installer_args: Vec::new(),
        })
        .expect("第 0 层外包断网隔离拆包应成功");
    assert_eq!(stage0.relay_depth, 0);
    assert_eq!(stage0.max_relay_depth, MAX_ISOLATED_IMPORT_RELAY_DEPTH);
    assert!(
        stage0.exe_candidates.is_empty(),
        "纯套娃外层解开后不应有 .exe 候选：{:?}",
        stage0.exe_candidates
    );
    assert_eq!(stage0.nested_archive_candidates.len(), 1);
    let inner_cand = &stage0.nested_archive_candidates[0];
    assert_eq!(inner_cand.relative_path, r"sub\inner_secret.mp4");
    assert_eq!(inner_cand.kind, NestedRelayActionKind::ExtractArchive);
    assert_eq!(inner_cand.detected_format.as_deref(), Some("7z"));
    assert!(inner_cand.disguised_extension);
    assert_eq!(inner_cand.part_count, 1);
    assert!(wsb_provider.list().unwrap().is_empty());

    let stage_dir = vault
        .games_dir()
        .join(format!("_staging_{}", stage0.staging_id));
    assert!(stage_dir.join(&inner_cand.relative_path).is_file());

    // 4. 第 1 层错误密码测试：必须报错且完整保留当前暂存现场
    let wrong_relay_err = service
        .continue_isolated_import(ContinueIsolatedImportRequest {
            staging_id: stage0.staging_id.clone(),
            relative_path: inner_cand.relative_path.clone(),
            action_kind: NestedRelayActionKind::ExtractArchive,
            password: Some("WrongInner#2026".to_string()),
            installer_args: Vec::new(),
        })
        .expect_err("内层密码错误时接力拆包必须报错");
    assert!(
        wrong_relay_err.contains("密码") || wrong_relay_err.contains("退出码 2"),
        "错误提示应明确指向密码或 7-Zip 错误，实际={wrong_relay_err}"
    );
    assert!(
        stage_dir.join(&inner_cand.relative_path).is_file(),
        "内层密码错误后必须完整保留当前暂存现场供原地重试"
    );
    assert!(wsb_provider.list().unwrap().is_empty());

    // 5. 第 1 层原地换正确密码 2 接力拆解伪装 .mp4（验证 -t7z 在真机沙盒生效）
    let stage1 = service
        .continue_isolated_import(ContinueIsolatedImportRequest {
            staging_id: stage0.staging_id.clone(),
            relative_path: inner_cand.relative_path.clone(),
            action_kind: NestedRelayActionKind::ExtractArchive,
            password: Some(INNER_PASSWORD.to_string()),
            installer_args: Vec::new(),
        })
        .expect("内层改用正确密码 2 接力拆包伪装 .mp4 应成功");
    assert_eq!(stage1.staging_id, stage0.staging_id);
    assert_eq!(stage1.source_path, stage0.source_path);
    assert_eq!(stage1.relay_depth, 1);
    assert_eq!(stage1.max_relay_depth, MAX_ISOLATED_IMPORT_RELAY_DEPTH);
    assert!(
        stage1
            .exe_candidates
            .iter()
            .any(|c| c.eq_ignore_ascii_case("FortressGame.exe")),
        "接力拆包后必须扫描出 FortressGame.exe，实际={:?}",
        stage1.exe_candidates
    );
    assert!(stage1.nested_archive_candidates.is_empty());
    assert!(
        !stage_dir.join(&inner_cand.relative_path).exists(),
        "接力成功后旧一层暂存文件应已被原子替换清理"
    );
    assert!(wsb_provider.list().unwrap().is_empty());

    // 6. 转正入库并确认保留最外层原包
    let chosen_exe = stage1
        .exe_candidates
        .iter()
        .find(|c| c.to_ascii_lowercase().ends_with("fortressgame.exe"))
        .cloned()
        .expect("应找到 FortressGame.exe");
    let finalized = service
        .finalize_isolated_import(FinalizeIsolatedImportRequest {
            staging_id: stage1.staging_id,
            title: "v1.2.2双层加密套娃真机验收".to_string(),
            exe_relative_path: chosen_exe,
            policy: SandboxPolicy::default(),
            tags: Some(vec!["v1.2.2".to_string(), "NestedRelay".to_string()]),
            cover_image_path: None,
            detected_engine: None,
            delete_original_source: false,
        })
        .expect("双层接力产物转正入库应成功");
    assert!(!finalized.source_deleted);
    assert!(finalized.source_delete_warning.is_none());
    let final_game_dir = vault.game_dir(&finalized.profile.game_id).unwrap();
    assert!(final_game_dir.join("FortressGame.exe").is_file());
    assert!(final_game_dir.join("nested_marker.txt").is_file());
    assert!(!stage_dir.exists(), "转正后不得残留 _staging_<id>");
    assert!(outer_7z_path.is_file(), "默认必须保留最外层原始压缩包");

    guard.cleanup_now();
    assert!(
        !temp_root.exists(),
        "临时目录 {:?} 必须已彻底清理",
        temp_root
    );
    let final_running = wsb_provider.list().expect("收尾核验 wsb list --raw 应成功");
    assert!(
        final_running.is_empty(),
        "收尾核验 wsb list --raw 必须为空 []，实际={final_running:?}"
    );
}

/// 构造指定长度的合法 Matroska (MKV) 头部前缀（EBML 头 + DocType "matroska" + Segment/Void 填充）。
fn build_valid_mkv_header_prefix(total_len: usize) -> Vec<u8> {
    // EBML Header (ID 0x1A45DFA3) + DocType = "matroska" + Segment (0x18538067) + Void (0xEC)
    const EBML_HEADER: &[u8] = &[
        0x1A, 0x45, 0xDF, 0xA3, // EBML Element ID
        0x9F, // Size = 31 bytes (VINT)
        0x42, 0x86, 0x81, 0x01, // EBMLVersion = 1
        0x42, 0xF7, 0x81, 0x01, // EBMLReadVersion = 1
        0x42, 0xF2, 0x81, 0x04, // EBMLMaxIDLength = 4
        0x42, 0xF3, 0x81, 0x08, // EBMLMaxSizeLength = 8
        0x42, 0x82, 0x88, b'm', b'a', b't', b'r', b'o', b's', b'k',
        b'a', // DocType = "matroska"
        0x42, 0x87, 0x81, 0x04, // DocTypeVersion = 4
        0x42, 0x85, 0x81, 0x02, // DocTypeReadVersion = 2
    ];
    assert!(total_len > EBML_HEADER.len() + 16);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(EBML_HEADER);
    // Segment Element (unknown size 0x01FFFFFFFFFFFFFF)
    out.extend_from_slice(&[
        0x18, 0x53, 0x80, 0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ]);
    // Void Element (0xEC) 填充至精确长度
    let void_payload_len = total_len - out.len() - 3;
    assert!(void_payload_len < 0x3FFF);
    out.push(0xEC);
    let vint_size = 0x4000u16 | (void_payload_len as u16);
    out.extend_from_slice(&vint_size.to_be_bytes());
    out.resize(total_len, 0x00);
    assert_eq!(out.len(), total_len);
    out
}

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe) 与官方 GitHub Release 获取 7-Zip，请使用 --ignored --test-threads=1 串行验收"]
fn v123_polyglot_video_encrypted_relay_real_wsb_smoke() {
    const OUTER_ZIP_PASSWORD: &str = "GalVault#ZipOuter123";
    const INNER_7Z_PASSWORD: &str = "GalVault#MkvInner123";
    const MKV_PREFIX_BYTES: usize = 6758; // 6.6 KB 合法 Matroska MKV 头部前缀

    let wsb_provider = Arc::new(WsbProvider::new());
    let initial_running = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial_running.is_empty(),
        "真机冒烟开始前发现已有运行中的沙盒实例，请确认单线独占执行：{initial_running:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-v123-polyglot-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建本次真机视频种测试独占临时目录");
    let mut guard = IsolatedStage3Guard::new(temp_root.clone());

    let build_dir = temp_root.join("build");
    let config_dir = temp_root.join("config");
    let downloads_dir = temp_root.join("downloads");
    let vault_dir = temp_root.join("vault");
    fs::create_dir_all(&downloads_dir).expect("创建模拟外部下载目录应成功");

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

    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            Arc::new(NoopSessionEventSink),
        )
        .unwrap(),
    );
    guard.bind_service(Arc::clone(&service));

    let settings = service.get_app_settings().expect("读取生效的隔离配置");
    service
        .update_app_settings(settings)
        .expect("初始化临时隔离 Vault 应成功");
    let vault = saved_settings
        .vault_layout()
        .expect("解析隔离 VaultLayout 应成功");

    let seven_zip_status = service
        .download_runtime_module(RuntimeModuleId::SevenZipCli)
        .expect("下载并提取官方 SevenZipCli 应成功");
    assert_eq!(
        seven_zip_status.verification_state,
        RuntimeVerificationState::Verified
    );
    let seven_zip_exe = locate_extracted_seven_zip_exe(&vault);

    // 1. 制作内层加密 7z（密码 2，含无害 FortressGame.exe），再拼接在 6.6 KB 合法 MKV 头部后构成视频种 .mkv
    let inner_src_dir = build_dir.join("inner_game_src");
    let inner_exe = inner_src_dir.join("FortressGame.exe");
    compile_harmless_fixture("mock_stage3_fortress_game.rs", &inner_exe);
    fs::write(
        inner_src_dir.join("polyglot_marker.txt"),
        "GalVault v1.2.3 Polyglot Video Relay Payload\n",
    )
    .expect("写入视频种标记文件应成功");

    let outer_payload_sub = build_dir.join("outer_payload").join("media");
    fs::create_dir_all(&outer_payload_sub).expect("创建外层打包子目录应成功");
    let inner_7z_raw = build_dir.join("inner_payload.7z");
    let pack_inner = Command::new(&seven_zip_exe)
        .arg("a")
        .arg("-t7z")
        .arg(format!("-p{INNER_7Z_PASSWORD}"))
        .arg("-mhe=on")
        .arg("-y")
        .arg(&inner_7z_raw)
        .arg(format!(r"{}\*", inner_src_dir.display()))
        .output()
        .expect("调用 7z.exe 打包内层加密 7z 应成功");
    assert!(
        pack_inner.status.success() && inner_7z_raw.is_file(),
        "制作内层加密 .7z 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pack_inner.stdout),
        String::from_utf8_lossy(&pack_inner.stderr)
    );

    let mut polyglot_mkv_bytes = build_valid_mkv_header_prefix(MKV_PREFIX_BYTES);
    polyglot_mkv_bytes.extend_from_slice(&fs::read(&inner_7z_raw).expect("读取内层 7z 字节应成功"));
    let polyglot_mkv_path = outer_payload_sub.join("trailer_polyglot.mkv");
    fs::write(&polyglot_mkv_path, &polyglot_mkv_bytes).expect("写入 6.6 KB 假 MKV 视频种应成功");

    // 2. 用外层加密 .zip（密码 1）包裹该 .mkv 视频种文件
    let outer_zip_path = downloads_dir.join("VideoPolyglotOuter.zip");
    let pack_outer = Command::new(&seven_zip_exe)
        .arg("a")
        .arg("-tzip")
        .arg(format!("-p{OUTER_ZIP_PASSWORD}"))
        .arg("-y")
        .arg(&outer_zip_path)
        .arg(format!(r"{}\*", build_dir.join("outer_payload").display()))
        .output()
        .expect("调用 7z.exe 打包外层加密 ZIP 应成功");
    assert!(
        pack_outer.status.success() && outer_zip_path.is_file(),
        "制作外层加密 .zip 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pack_outer.stdout),
        String::from_utf8_lossy(&pack_outer.stderr)
    );

    // 3. 第 0 层：用密码 1 解开外层 .zip，宿主机静态强校验应自动识别出内层视频种 .mkv 为偏移 6758 的内嵌 7z
    let stage0 = service
        .stage_isolated_import(StageIsolatedImportRequest {
            source_path: outer_zip_path.to_string_lossy().into_owned(),
            password: Some(OUTER_ZIP_PASSWORD.to_string()),
            installer_args: Vec::new(),
        })
        .expect("第 0 层外层加密 .zip 断网隔离拆包应成功");
    assert_eq!(stage0.relay_depth, 0);
    assert_eq!(stage0.max_relay_depth, MAX_ISOLATED_IMPORT_RELAY_DEPTH);
    assert!(stage0.exe_candidates.is_empty());
    assert!(stage0.staging_files.is_empty());
    assert_eq!(stage0.nested_archive_candidates.len(), 1);
    let inner_cand = &stage0.nested_archive_candidates[0];
    assert_eq!(inner_cand.relative_path, r"media\trailer_polyglot.mkv");
    assert_eq!(inner_cand.kind, NestedRelayActionKind::ExtractArchive);
    assert_eq!(inner_cand.detected_format.as_deref(), Some("7z"));
    assert!(inner_cand.disguised_extension);
    assert_eq!(inner_cand.embedded_offset, Some(MKV_PREFIX_BYTES as u64));
    assert_eq!(inner_cand.part_count, 1);
    assert!(wsb_provider.list().unwrap().is_empty());

    let stage_dir = vault
        .games_dir()
        .join(format!("_staging_{}", stage0.staging_id));
    assert!(stage_dir.join(&inner_cand.relative_path).is_file());

    // 4. 第 1 层错误密码 2：报错且完整保留当前暂存现场
    let wrong_err = service
        .continue_isolated_import(ContinueIsolatedImportRequest {
            staging_id: stage0.staging_id.clone(),
            relative_path: inner_cand.relative_path.clone(),
            action_kind: NestedRelayActionKind::ExtractArchive,
            password: Some("WrongPolyglot#123".to_string()),
            installer_args: Vec::new(),
        })
        .expect_err("视频种内层密码错误时必须报错");
    assert!(
        wrong_err.contains("密码") || wrong_err.contains("退出码 2"),
        "错误提示应明确指向密码或 7-Zip 错误，实际={wrong_err}"
    );
    assert!(
        stage_dir.join(&inner_cand.relative_path).is_file(),
        "视频种内层密码错误后必须完整保留当前暂存现场供原地重试"
    );
    assert!(wsb_provider.list().unwrap().is_empty());

    // 5. 第 1 层换正确密码 2 经 continue_isolated_import 在断网沙盒直接拆出 FortressGame.exe
    let stage1 = service
        .continue_isolated_import(ContinueIsolatedImportRequest {
            staging_id: stage0.staging_id.clone(),
            relative_path: inner_cand.relative_path.clone(),
            action_kind: NestedRelayActionKind::ExtractArchive,
            password: Some(INNER_7Z_PASSWORD.to_string()),
            installer_args: Vec::new(),
        })
        .expect("视频种内层改用正确密码 2 接力拆包应成功");
    assert_eq!(stage1.staging_id, stage0.staging_id);
    assert_eq!(stage1.source_path, stage0.source_path);
    assert_eq!(stage1.relay_depth, 1);
    assert_eq!(stage1.max_relay_depth, MAX_ISOLATED_IMPORT_RELAY_DEPTH);
    assert!(
        stage1
            .exe_candidates
            .iter()
            .any(|c| c.eq_ignore_ascii_case("FortressGame.exe")),
        "视频种接力拆包后必须扫描出 FortressGame.exe，实际={:?}",
        stage1.exe_candidates
    );
    assert!(stage1.nested_archive_candidates.is_empty());
    assert!(stage1.staging_files.is_empty());
    assert!(!stage_dir.join(&inner_cand.relative_path).exists());
    assert!(wsb_provider.list().unwrap().is_empty());

    // 6. 转正入库并确认最外层加密 .zip 原封不动保留
    let chosen_exe = stage1
        .exe_candidates
        .iter()
        .find(|c| c.to_ascii_lowercase().ends_with("fortressgame.exe"))
        .cloned()
        .expect("应找到 FortressGame.exe");
    let finalized = service
        .finalize_isolated_import(FinalizeIsolatedImportRequest {
            staging_id: stage1.staging_id,
            title: "v1.2.3视频种双层套娃真机验收".to_string(),
            exe_relative_path: chosen_exe,
            policy: SandboxPolicy::default(),
            tags: Some(vec!["v1.2.3".to_string(), "PolyglotVideo".to_string()]),
            cover_image_path: None,
            detected_engine: None,
            delete_original_source: false,
        })
        .expect("视频种接力产物转正入库应成功");
    assert!(!finalized.source_deleted);
    assert!(finalized.source_delete_warning.is_none());
    let final_game_dir = vault.game_dir(&finalized.profile.game_id).unwrap();
    assert!(final_game_dir.join("FortressGame.exe").is_file());
    assert!(final_game_dir.join("polyglot_marker.txt").is_file());
    assert!(!stage_dir.exists(), "转正后不得残留 _staging_<id>");
    assert!(outer_zip_path.is_file(), "默认必须保留最外层原始加密 ZIP");

    guard.cleanup_now();
    assert!(
        !temp_root.exists(),
        "临时目录 {:?} 必须已彻底清理",
        temp_root
    );
    let final_running = wsb_provider.list().expect("收尾核验 wsb list --raw 应成功");
    assert!(
        final_running.is_empty(),
        "收尾核验 wsb list --raw 必须为空 []，实际={final_running:?}"
    );
}

const V125_TASKBAR_PROBE_SRC: &str = r#"#![windows_subsystem = "windows"]
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

type Hkey = *mut core::ffi::c_void;
const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
const KEY_QUERY_VALUE: u32 = 0x0001;
const KEY_SET_VALUE: u32 = 0x0002;
const REG_BINARY: u32 = 3;
const REG_SZ: u32 = 1;
const ERROR_SUCCESS: u32 = 0;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        hkey: Hkey,
        subkey: *const u16,
        options: u32,
        sam: u32,
        result: *mut Hkey,
    ) -> u32;
    fn RegQueryValueExW(
        hkey: Hkey,
        name: *const u16,
        reserved: *const u32,
        kind: *mut u32,
        data: *mut u8,
        len: *mut u32,
    ) -> u32;
    fn RegCreateKeyExW(
        hkey: Hkey,
        subkey: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam: u32,
        sa: *const core::ffi::c_void,
        result: *mut Hkey,
        disposition: *mut u32,
    ) -> u32;
    fn RegSetValueExW(
        hkey: Hkey,
        name: *const u16,
        reserved: u32,
        kind: u32,
        data: *const u8,
        len: u32,
    ) -> u32;
    fn RegCloseKey(hkey: Hkey) -> u32;
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain([0]).collect()
}

fn main() {
    let out_dir = Path::new(r"C:\GalVault\Profile\Saves\Documents");
    let _ = fs::create_dir_all(out_dir);

    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Explorer\StuckRects3");
    let value = wide("Settings");
    let mut hkey: Hkey = null_mut();
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) };
    if status == ERROR_SUCCESS {
        let mut kind = 0u32;
        let mut len = 0u32;
        let q1 = unsafe { RegQueryValueExW(hkey, value.as_ptr(), null(), &mut kind, null_mut(), &mut len) };
        if q1 == ERROR_SUCCESS && kind == REG_BINARY && len > 0 && len <= 65536 {
            let mut buf = vec![0u8; len as usize];
            let q2 = unsafe { RegQueryValueExW(hkey, value.as_ptr(), null(), &mut kind, buf.as_mut_ptr(), &mut len) };
            if q2 == ERROR_SUCCESS {
                buf.truncate(len as usize);
                let _ = fs::write(out_dir.join("stuck_rects3_probe.bin"), &buf);
            }
        }
        unsafe { RegCloseKey(hkey); }
    }

    let game_subkey = wide(r"Software\GalVaultV125TaskbarProbe");
    let game_val_name = wide("ProbeStatus");
    let game_val_data = wide("ok");
    let mut game_key: Hkey = null_mut();
    let c = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            game_subkey.as_ptr(),
            0,
            null(),
            0,
            KEY_SET_VALUE,
            null(),
            &mut game_key,
            null_mut(),
        )
    };
    if c == ERROR_SUCCESS {
        unsafe {
            let _ = RegSetValueExW(
                game_key,
                game_val_name.as_ptr(),
                0,
                REG_SZ,
                game_val_data.as_ptr().cast(),
                (game_val_data.len() * 2) as u32,
            );
            let _ = RegCloseKey(game_key);
        }
    }
}
"#;

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe) 验证 v1.2.5 任务栏自动隐藏生效且不污染 game_hkcu.reg，请使用 --ignored --test-threads=1 串行验收"]
fn v125_taskbar_auto_hide_real_wsb_smoke() {
    let wsb_provider = Arc::new(WsbProvider::new());
    let initial_running = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial_running.is_empty(),
        "真机冒烟开始前发现已有运行中的沙盒实例：{initial_running:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-v125-taskbar-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建独占临时目录应成功");
    let mut guard = IsolatedStage3Guard::new(temp_root.clone());

    let build_dir = temp_root.join("build");
    let config_dir = temp_root.join("config");
    let vault_dir = temp_root.join("vault");
    let game_src_dir = build_dir.join("taskbar_probe_game");
    fs::create_dir_all(&game_src_dir).expect("创建探针游戏目录应成功");

    let probe_src_path = build_dir.join("taskbar_probe.rs");
    fs::write(&probe_src_path, V125_TASKBAR_PROBE_SRC).expect("写出探针源码应成功");
    let probe_exe_path = game_src_dir.join("TaskbarProbe.exe");
    let compile = Command::new("rustc")
        .args([
            "--edition=2024",
            "-O",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "link-arg=/SUBSYSTEM:WINDOWS",
        ])
        .arg(&probe_src_path)
        .arg("-o")
        .arg(&probe_exe_path)
        .output()
        .expect("调用 rustc 编译 TaskbarProbe.exe 应成功");
    assert!(
        compile.status.success(),
        "编译 TaskbarProbe.exe 失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let settings_store = SettingsStore::new(&config_dir);
    assert_eq!(settings_store.effective_config_dir(), config_dir);
    assert!(!std::env::var(ENV_VAULT_PATH).is_ok_and(|value| !value.trim().is_empty()));
    let saved_settings = settings_store
        .save(&AppSettings {
            vault_path: vault_dir.to_string_lossy().into_owned(),
            auto_hide_sandbox_taskbar: true,
            ..AppSettings::default()
        })
        .expect("写入启用任务栏自动隐藏的临时配置应成功");
    assert!(saved_settings.auto_hide_sandbox_taskbar);

    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            Arc::new(NoopSessionEventSink),
        )
        .expect("初始化 GalVaultService 应成功"),
    );
    guard.bind_service(Arc::clone(&service));
    let vault = saved_settings.vault_layout().unwrap();

    let imported = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: game_src_dir.to_string_lossy().into_owned(),
            title: "v1.2.5任务栏自动隐藏探针".to_string(),
            exe_relative_path: "TaskbarProbe.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                gpu_mode: GpuMode::SoftwareOnly,
                network_mode: NetworkMode::Disabled,
                auto_snapshot_on_exit: false,
                ..SandboxPolicy::default()
            },
            tags: Some(vec!["v1.2.5".to_string()]),
            cover_image_path: None,
            detected_engine: None,
        })
        .expect("导入任务栏探针游戏应成功");

    let session = service
        .launch_game(&imported.game_id, None)
        .expect("启用 auto_hide_taskbar=true 启动真机沙盒应成功");
    assert_eq!(session.game_id, imported.game_id);

    let spec_path = vault.launch_spec_path(&imported.game_id).unwrap();
    let written_spec: LaunchSpec =
        read_json_limited(&spec_path, MAX_AGENT_STATUS_BYTES, "读取 launch_spec.json")
            .expect("读取宿主机写出的 launch_spec.json 应成功");
    assert!(
        written_spec.auto_hide_taskbar,
        "RunGame 的 launch_spec.json 必须透传 autoHideTaskbar = true"
    );

    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        if service.get_active_session().unwrap().is_none() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    assert!(
        service.get_active_session().unwrap().is_none(),
        "探针游戏会话未在 90 秒内正常结束：{}",
        dump_stage3_diagnostics(&vault, &imported.game_id)
    );

    let profile_dir = vault.profile_dir(&imported.game_id).unwrap();
    let diag = dump_stage3_diagnostics(&vault, &imported.game_id);
    let receipt: AgentStatusReceipt = read_json_limited(
        &profile_dir.join("agent_status.json"),
        MAX_AGENT_STATUS_BYTES,
        "读取 agent_status.json",
    )
    .unwrap_or_else(|e| panic!("读取 agent_status.json 失败：{e}{diag}"));
    assert_eq!(
        receipt.state,
        AgentLifecycleState::Completed,
        "沙盒主代理必须正常完成：{receipt:?}{diag}"
    );
    assert_eq!(
        receipt.exit_code,
        Some(0),
        "探针退出码必须为 0：{receipt:?}{diag}"
    );

    let probe_bin_path = profile_dir
        .join("Saves")
        .join("Documents")
        .join("stuck_rects3_probe.bin");
    let probe_bytes = fs::read(&probe_bin_path)
        .unwrap_or_else(|e| panic!("未读取到沙盒探针写出的 stuck_rects3_probe.bin：{e}{diag}"));
    assert!(
        probe_bytes.len() >= 9,
        "StuckRects3\\Settings 长度必须 >= 9，实际={}，bytes={:02x?}{diag}",
        probe_bytes.len(),
        probe_bytes
    );
    assert_eq!(
        probe_bytes[8] & 0x01,
        0x01,
        "真机沙盒内 StuckRects3\\Settings[8] 的 0x01 自动隐藏位必须已置位，实际 byte[8]=0x{:02x}{diag}",
        probe_bytes[8]
    );

    let reg_bytes = fs::read(profile_dir.join("Registry").join("game_hkcu.reg"))
        .unwrap_or_else(|e| panic!("未找到 game_hkcu.reg：{e}{diag}"));
    let reg_text = decode_utf16le_reg_file(&reg_bytes);
    assert!(
        reg_text.contains("GalVaultV125TaskbarProbe"),
        "game_hkcu.reg 必须捕获游戏自写键：{reg_text}"
    );
    assert!(
        !reg_text.to_ascii_lowercase().contains("stuckrects3")
            && !reg_text
                .to_ascii_lowercase()
                .contains(r"software\microsoft\windows\currentversion\explorer"),
        "game_hkcu.reg 严禁混入系统任务栏注册表键：{reg_text}"
    );

    if let Ok(debug_log) = fs::read_to_string(profile_dir.join("agent_debug.log")) {
        for line in debug_log
            .lines()
            .filter(|l| l.contains("任务栏") || l.contains("资源管理器"))
        {
            eprintln!("[v1.2.5 真机任务栏日志] {line}");
        }
    }

    guard.cleanup_now();
    assert!(
        !temp_root.exists(),
        "临时目录 {:?} 必须已彻底清理",
        temp_root
    );
    let final_running = wsb_provider.list().expect("收尾核验 wsb list --raw 应成功");
    assert!(
        final_running.is_empty(),
        "收尾核验 wsb list --raw 必须为空 []，实际={final_running:?}"
    );
}
