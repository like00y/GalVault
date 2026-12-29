//! v1.1 窗口二真机冒烟验收。主控先构建静态客体代理，再独占 Windows Sandbox 串行执行本测试。

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use galvault_core::{
    CoreError, CoreResult, DEFAULT_VAULT_PATH, GUEST_AGENT_EXE_NAME, GameEngineKind, GpuMode,
    MappedFolderSpec, NetworkMode, RuntimeModuleId, SandboxExecRequest, SandboxPolicy,
    SandboxProvider, SandboxStartConfig, SnapshotKind, build_wsb_inline_xml,
    ensure_no_reparse_points_in_path, paths_overlap,
};
use galvault_host::sentinel::remove_dir_tree_verbatim_safe;
use galvault_host::{
    AppSettings, ApplyGamePatchRequest, ENV_CONFIG_DIR, ENV_VAULT_PATH, GalVaultService,
    ImportGameFolderRequest, NoopSessionEventSink, RuntimeVerificationState, SettingsStore,
    SystemTimeSource, WsbProvider,
};
use uuid::Uuid;
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

// 纳入常规 Cargo 编译与 Clippy，入口只由真机沙盒中的独立夹具调用。
#[allow(dead_code)]
#[path = "../../../../tests/fixtures/mock_v11_batch2_game.rs"]
mod mock_v11_batch2_game;

use mock_v11_batch2_game::{LAUNCH_ARG, LOCAL_SAVE, PNG, PROFILE_SAVE, SCREENSHOT_NAME};

const GAME_EXE: &str = "MockV11Game.exe";
const PATCH_HELPER: &str = "PatchHelper.exe";
const PATCH_MARKER: &[u8] = b"GalVault v1.1 smoke patch applied\n";

#[derive(Default)]
struct RecordingWsbProvider {
    inner: WsbProvider,
    start_configs: Mutex<Vec<SandboxStartConfig>>,
    outstanding: Mutex<HashSet<String>>,
}

impl RecordingWsbProvider {
    fn owns(&self, id: &str) -> bool {
        self.outstanding
            .lock()
            .unwrap()
            .contains(&id.trim().to_ascii_lowercase())
    }
}

impl SandboxProvider for RecordingWsbProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        self.start_configs.lock().unwrap().push(config.clone());
        let id = self.inner.start(config)?;
        self.outstanding
            .lock()
            .unwrap()
            .insert(id.trim().to_ascii_lowercase());
        Ok(id)
    }

    fn connect(&self, id: &str) -> CoreResult<()> {
        self.inner.connect(id)
    }

    fn exec(&self, id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.inner.exec(id, request)
    }

    fn exec_system_setup(&self, id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        self.inner.exec_system_setup(id, request)
    }

    fn share(&self, id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        self.inner.share(id, folder)
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        self.inner.list()
    }

    fn stop(&self, id: &str) -> CoreResult<()> {
        let mut outstanding = self.outstanding.lock().unwrap();
        let key = id.trim().to_ascii_lowercase();
        if !outstanding.contains(&key) {
            let message = format!("跳过无本测试启动记录的沙盒实例 {id}");
            eprintln!("{message}");
            return Err(CoreError::SandboxProvider {
                operation: "stop",
                exit_code: None,
                message,
            });
        }
        self.inner.stop(id)?;
        outstanding.remove(&key);
        Ok(())
    }
}

struct SmokeGuard {
    root: PathBuf,
    provider: Arc<RecordingWsbProvider>,
    service: Option<GalVaultService>,
}

impl Drop for SmokeGuard {
    fn drop(&mut self) {
        if let Some(service) = self.service.take()
            && thread::panicking()
        {
            if let Err(err) = service.stop_active_game() {
                eprintln!("宿主服务停止沙盒失败：{err}");
            }
            let mut warned = HashSet::new();
            for _ in 0..3 {
                match self.provider.list() {
                    Ok(ids) => {
                        let mut has_test_instance = false;
                        for id in ids {
                            if self.provider.owns(&id) {
                                has_test_instance = true;
                                if let Err(err) = self.provider.stop(&id) {
                                    eprintln!("强停沙盒 {id} 失败：{err}");
                                }
                            } else if warned.insert(id.clone()) {
                                eprintln!("发现外部或归属未知的沙盒实例 {id}，保留运行");
                            }
                        }
                        if !has_test_instance {
                            break;
                        }
                    }
                    Err(err) => eprintln!("回收时查询 wsb list --raw 失败：{err}"),
                }
                thread::sleep(Duration::from_millis(250));
            }
            if !service.wait_for_session_idle(Duration::from_secs(10)) {
                eprintln!("强停后宿主后台会话仍未结算");
            }
        }

        let parent = self.root.parent().expect("临时目录应有父目录");
        if let Err(err) = ensure_no_reparse_points_in_path(parent) {
            eprintln!("临时目录的父路径已失去安全边界：{err}");
            return;
        }
        for _ in 0..20 {
            remove_dir_tree_verbatim_safe(&self.root);
            if fs::symlink_metadata(&self.root)
                .is_err_and(|err| err.kind() == io::ErrorKind::NotFound)
            {
                return;
            }
            thread::sleep(Duration::from_millis(250));
        }
        eprintln!("临时目录清理失败：{}", self.root.display());
    }
}

fn assert_no_sandboxes(provider: &dyn SandboxProvider, checkpoint: &str) {
    let ids = provider
        .list()
        .unwrap_or_else(|err| panic!("{checkpoint} wsb list --raw 失败：{err}"));
    assert!(ids.is_empty(), "{checkpoint} 仍有沙盒实例：{ids:?}");
}

fn compile_mock_game(workspace: &Path, destination: &Path) {
    let source = workspace.join("tests/fixtures/mock_v11_batch2_game.rs");
    let output = Command::new("rustc")
        .args(["--edition=2024", "-O", "-C", "target-feature=+crt-static"])
        .arg(source)
        .arg("-o")
        .arg(destination)
        .output()
        .expect("调用 rustc 编译模拟游戏");
    assert!(
        output.status.success() && destination.is_file(),
        "模拟游戏编译失败：{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_patch(path: &Path, helper: &[u8]) -> zip::result::ZipResult<()> {
    let mut archive = ZipWriter::new(File::create(path)?);
    for (name, bytes) in [
        ("patched_marker.txt", PATCH_MARKER),
        (PATCH_HELPER, helper),
        ("data.xp3", &b"Kirikiri static detection fixture\n"[..]),
    ] {
        archive.start_file(name, SimpleFileOptions::default())?;
        archive.write_all(bytes)?;
    }
    archive.finish()?;
    Ok(())
}

#[test]
#[ignore = "需要真机 Windows Sandbox (wsb.exe) 环境串行执行"]
fn v11_batch2_patch_and_screenshot_real_wsb_e2e_smoke() {
    let provider = Arc::new(RecordingWsbProvider::default());
    assert_no_sandboxes(provider.as_ref(), "冒烟测试前置检查");

    let temp_root =
        std::env::temp_dir().join(format!("galvault-e2e-v11-batch2-{}", Uuid::new_v4()));
    let temp_parent = temp_root.parent().expect("临时目录应有父目录");
    let temp_path = temp_parent
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    assert!(
        !Path::new(temp_path.trim_start_matches(r"\\?\"))
            .starts_with(DEFAULT_VAULT_PATH.to_ascii_lowercase()),
        "系统临时目录必须位于正式 Vault 外"
    );
    ensure_no_reparse_points_in_path(temp_parent).expect("校验系统临时目录边界");
    fs::create_dir(&temp_root).expect("创建独占冒烟目录");
    let mut guard = SmokeGuard {
        root: temp_root.clone(),
        provider: provider.clone(),
        service: None,
    };

    let config_dir = temp_root.join("config");
    let store = SettingsStore::new(&config_dir);
    assert_eq!(
        store.effective_config_dir(),
        config_dir,
        "{ENV_CONFIG_DIR} 必须允许使用本次测试的独占配置目录"
    );
    assert!(
        !std::env::var(ENV_VAULT_PATH).is_ok_and(|value| !value.trim().is_empty()),
        "请清除 {ENV_VAULT_PATH}，以便使用临时 Vault"
    );
    store
        .save(&AppSettings {
            vault_path: temp_root.join("vault").to_string_lossy().into_owned(),
            ..AppSettings::default()
        })
        .expect("预置隔离设置后再构造宿主服务");
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("定位工作区根目录");
    let agent = workspace
        .join("target/x86_64-pc-windows-msvc/release")
        .join(GUEST_AGENT_EXE_NAME);
    assert!(
        agent.is_file(),
        "请先用 scripts/build-guest-agent.ps1 构建静态代理：{agent:?}"
    );
    let service = guard.service.insert(
        GalVaultService::new(store, provider.clone(), Arc::new(NoopSessionEventSink))
            .expect("构造临时 Vault 服务")
            .with_test_options(Default::default(), Arc::new(SystemTimeSource), Some(agent)),
    );
    let vault = service.current_vault_layout().expect("读取隔离 Vault 布局");
    let synced = service
        .sync_guest_agent_binary(&vault)
        .expect("同步静态客体代理到 RuntimePack");
    assert_eq!(synced, vault.guest_agent_exe_path());
    assert!(synced.is_file());

    let source = temp_root.join("mock-game");
    fs::create_dir(&source).expect("创建模拟游戏源目录");
    compile_mock_game(workspace, &source.join(GAME_EXE));

    // 阶段一：预检、带参启动、退出结算、截图安全归档及存档回滚。
    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: source.to_string_lossy().into_owned(),
            title: "GalVault v1.1 窗口二冒烟".into(),
            exe_relative_path: GAME_EXE.into(),
            storage_mode: "managedInVault".into(),
            policy: SandboxPolicy {
                gpu_mode: GpuMode::SoftwareOnly,
                game_dir_read_only: false,
                auto_snapshot_on_exit: true,
                local_save_subdirs: vec!["savedata".into()],
                launch_args: vec![LAUNCH_ARG.into()],
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .expect("导入托管模拟游戏");
    assert_eq!(game.detected_engine, None);
    let game_id = &game.game_id;
    let game_dir = vault.game_dir(game_id).expect("定位入库游戏目录");
    let profile = vault.profile_dir(game_id).expect("定位玩家存档仓");
    let inbox = vault
        .profile_screenshots_dir(game_id)
        .expect("定位截图中转目录");
    let album = vault
        .game_screenshots_dir(game_id)
        .expect("定位宿主截图独占仓");

    let preflight = service
        .preflight_launch_game(game_id, None)
        .expect("启动预检");
    assert!(
        preflight.can_launch && preflight.blocking_issues.is_empty(),
        "{preflight:?}"
    );
    service
        .launch_game(game_id, None)
        .expect("启动真机游戏沙盒");
    assert!(
        service.wait_for_session_idle(Duration::from_secs(120)),
        "游戏后台会话结算超时：{:?}",
        service.get_active_session()
    );
    assert!(
        service
            .get_active_session()
            .expect("查询活跃会话")
            .is_none()
    );
    assert_no_sandboxes(provider.as_ref(), "游戏退出结算后");

    let diagnostics = service
        .get_last_run_diagnostics(game_id)
        .expect("查询落库的运行诊断")
        .expect("游戏退出后应有运行诊断");
    assert_eq!(diagnostics.exit_code, Some(0), "{diagnostics:?}");
    assert!(diagnostics.screenshots_synced_count > 0, "{diagnostics:?}");
    assert!(!inbox.join(SCREENSHOT_NAME).exists(), "退出结算应迁出截图");
    let screenshots = service
        .list_game_screenshots(game_id)
        .expect("列出归档截图");
    assert_eq!(screenshots.len(), 1, "{screenshots:?}");
    let archived = &screenshots[0];
    assert_eq!(archived.file_path.parent(), Some(album.as_path()));
    assert!(archived.file_name.ends_with(".png"));
    assert_eq!(archived.size_bytes, PNG.len() as u64);
    assert_eq!(fs::read(&archived.file_path).expect("读取归档 PNG"), PNG);

    let local_save = game_dir.join("savedata/slot1.dat");
    let profile_save = profile.join("Saves/AppData_Roaming/GalVaultV11Smoke/profile_save.txt");
    assert_eq!(fs::read(&local_save).expect("读取游戏本体存档"), LOCAL_SAVE);
    assert_eq!(
        fs::read(&profile_save).expect("读取桥接 AppData 存档"),
        PROFILE_SAVE
    );
    let snapshots = service.list_snapshots(game_id).expect("查询退出快照");
    assert_eq!(snapshots.len(), 1, "{snapshots:?}");
    let snapshot = &snapshots[0];
    assert_eq!(snapshot.kind, SnapshotKind::Auto);
    let snapshot_path = vault
        .game_snapshots_dir(game_id)
        .expect("定位快照仓")
        .join(&snapshot.file_name);
    {
        let file = File::open(snapshot_path).expect("打开自动快照 ZIP");
        let mut zip = ZipArchive::new(file).expect("解析自动快照 ZIP");
        let mut bytes = Vec::new();
        zip.by_name("GameLocal/savedata/slot1.dat")
            .expect("快照应包含声明的游戏本体存档")
            .read_to_end(&mut bytes)
            .expect("读取快照中的 slot1.dat");
        assert_eq!(bytes, LOCAL_SAVE);
    }
    fs::write(&local_save, b"changed after snapshot").expect("修改本体存档");
    service
        .restore_snapshot(game_id, &snapshot.snapshot_id)
        .expect("恢复退出快照");
    assert_eq!(
        fs::read(&local_save).expect("读取恢复后的本体存档"),
        LOCAL_SAVE
    );

    fs::create_dir_all(&inbox).expect("准备停止态截图中转目录");
    let spoofed = inbox.join("spoofed_mz.png");
    let fake_png = b"MZ invalid PNG smoke fixture";
    fs::write(&spoofed, fake_png).expect("写入无害的伪 PNG");
    let after_spoof = service
        .list_game_screenshots(game_id)
        .expect("扫描并列出相册");
    assert_eq!(after_spoof.len(), 1, "{after_spoof:?}");
    assert_eq!(after_spoof[0].file_path, archived.file_path);
    assert_eq!(fs::read_dir(&album).expect("检查相册目录实体").count(), 1);
    assert_eq!(fs::read(&spoofed).expect("伪 PNG 应留在中转区"), fake_png);
    let alert = service
        .scan_game_sentinel(game_id)
        .expect("扫描伪 PNG")
        .expect("伪 PNG 应触发哨兵告警");
    assert!(
        alert.entries.iter().any(|entry| {
            entry.relative_path == "Screenshots/spoofed_mz.png"
                && entry.extension == "invalidScreenshotHeader"
        }),
        "{alert:?}"
    );
    fs::remove_file(spoofed).expect("删除伪 PNG");
    assert!(
        service
            .scan_game_sentinel(game_id)
            .expect("复扫存档仓")
            .is_none()
    );
    assert!(
        service
            .list_security_alerts(Some(true))
            .expect("查询未解决告警")
            .is_empty()
    );

    // 阶段二：官方 7-Zip 就绪后，通过宿主服务执行断网压缩包补丁。
    let seven_zip = service
        .download_runtime_module(RuntimeModuleId::SevenZipCli)
        .expect("下载并隔离安装官方 7-Zip");
    assert!(seven_zip.installed, "{seven_zip:?}");
    assert_eq!(
        seven_zip.verification_state,
        RuntimeVerificationState::Verified
    );
    let patch_path = temp_root.join("v11_patch.zip");
    let helper = fs::read(game_dir.join(GAME_EXE)).expect("读取入库后的模拟游戏用于补丁");
    write_patch(&patch_path, &helper).expect("创建无害 ZIP 补丁");

    let profile_marker = profile.join("v11_patch_profile_baseline.txt");
    let baseline = b"player profile baseline before patch\n";
    fs::write(&profile_marker, baseline).expect("写入玩家档案基线");
    let patch_start = provider.start_configs.lock().unwrap().len();
    let result = service
        .apply_game_patch(ApplyGamePatchRequest {
            game_id: game_id.clone(),
            patch_source_path: patch_path.to_string_lossy().into_owned(),
            archive_password: None,
            installer_args: None,
            use_locale_emulator: None,
        })
        .expect("在真实断网沙盒中应用压缩包补丁");
    {
        let configs = provider.start_configs.lock().unwrap();
        let [config] = &configs[patch_start..] else {
            panic!("补丁阶段应恰好调用一次真实 Provider 的 start");
        };
        assert_eq!(config.policy.network_mode, NetworkMode::Disabled);
        let xml = build_wsb_inline_xml(config).expect("生成真实补丁配置的 WSB XML");
        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
        for mount in &config.mapped_folders {
            assert!(!paths_overlap(&mount.host_folder, &vault.profiles_dir()).unwrap());
            assert!(
                !mount
                    .host_folder
                    .components()
                    .any(|component| { component.as_os_str().eq_ignore_ascii_case("Profiles") }),
                "补丁不应挂载玩家档案仓：{mount:?}"
            );
        }
    }
    assert_eq!(result.exit_code, 0, "{result:?}");
    assert!(result.main_exe_exists, "{result:?}");
    assert!(
        result
            .exe_candidates
            .iter()
            .any(|name| name == PATCH_HELPER),
        "{result:?}"
    );
    assert_eq!(
        result
            .engine_detection
            .as_ref()
            .map(|detected| detected.engine),
        Some(GameEngineKind::Kirikiri),
        "{result:?}"
    );
    assert_eq!(
        fs::read(game_dir.join("patched_marker.txt")).expect("读取补丁标记"),
        PATCH_MARKER
    );
    assert_eq!(
        fs::read(game_dir.join(PATCH_HELPER)).expect("读取解压后的补丁助手"),
        helper
    );
    assert_eq!(
        fs::read(&profile_marker).expect("核对玩家档案基线"),
        baseline
    );
    assert_eq!(
        fs::read(&profile_save).expect("核对补丁后的玩家存档"),
        PROFILE_SAVE
    );

    let stats = service
        .get_vault_storage_stats()
        .expect("读取临时 Vault 空间统计");
    assert_eq!(stats.orphan_staging_count, 0, "{stats:?}");
    assert!(stats.screenshots_bytes > 0, "{stats:?}");
    assert_no_sandboxes(provider.as_ref(), "补丁完成后");
    drop(guard);
    assert!(
        fs::symlink_metadata(&temp_root).is_err_and(|err| err.kind() == io::ErrorKind::NotFound),
        "测试目录应已清理：{temp_root:?}"
    );
}
