//! v1.2.7 历代老版 RPG Maker RTP（XP / VX / VX Ace）官方直链下载 + 断网沙盒拆解 + 客体映射真机端到端冒烟测试。
//!
//! 严格遵守真机验收红线：
//! 1. 标记 `#[ignore]`，常规 `cargo test --workspace` 自动跳过；真机验收仅通过 `--ignored --test-threads=1` 串行独占执行；
//! 2. 严禁触碰真实用户保险库，仅使用独立临时目录 `%TEMP%\galvault-e2e-v127-rtp-<pid>-<id>` 并配 RAII 自动清理；
//! 3. 覆盖全链路：
//!    - 三个官方 CDN 直链（`xp_rtp103.zip` / `vx_rtp202.zip` / `vxace_rtp100.zip`）通过生产 `ReqwestOfficialFetcher` 下载；
//!    - 核验源包 SHA-256 与 `runtime-pack/manifest.json` 100% 一致；
//!    - 通过真实 `wsb.exe` 断网沙盒静默拆解 Inno Setup 安装器并收集素材与 `RGSS*.dll`；
//!    - 验证落盘回执状态 `Verified`、`verify_module` 复核通过、零 `.exe`/`.msi`/危险脚本/卸载残留；
//!    - 使用真实 `galvault-guest-agent.exe` 在沙盒内装配全部 3 项 RTP，验证 `resolve_rtp_registry_mappings`
//!      准确命中 3 个根目录并写入 `HKCU\Software\Enterbrain\RGSS*\RTP`。

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use galvault_core::{
    GpuMode, NetworkMode, RuntimeModuleId, RuntimeSetupStatus, SandboxPolicy, SandboxProvider,
    VaultLayout, is_reparse_point_meta,
};
use galvault_host::runtime_pack::{
    RECEIPT_FILE_NAME, RuntimeModuleReceipt, RuntimePackManager, RuntimeVerificationState,
    load_embedded_manifest,
};
use galvault_host::{
    AppSettings, ENV_CONFIG_DIR, ENV_VAULT_PATH, GalVaultService, ImportGameFolderRequest,
    NoopSessionEventSink, SettingsStore, WsbProvider,
};
use uuid::Uuid;

const FORBIDDEN_RTP_EXTENSIONS: [&str; 16] = [
    "exe", "msi", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "wsh", "hta", "scr", "lnk",
    "pif", "com", "reg",
];

struct TempDirCleanupGuard {
    root_dir: PathBuf,
    service: Option<Arc<GalVaultService>>,
}

impl TempDirCleanupGuard {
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
            for _ in 0..2 {
                let Ok(Some(session)) = svc.get_active_session() else {
                    break;
                };
                if session.sandbox_id.trim().is_empty() {
                    break;
                }
                if svc.stop_active_game().is_ok() {
                    break;
                }
            }
            let _ = svc.wait_for_session_idle(Duration::from_secs(10));
        }

        for _ in 0..20 {
            if !self.root_dir.exists() {
                return;
            }
            if fs::remove_dir_all(&self.root_dir).is_ok() && !self.root_dir.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for TempDirCleanupGuard {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

fn is_guest_agent_rtp_root(dir: &Path) -> bool {
    ["Graphics", "Audio"].into_iter().any(|name| {
        let path = dir.join(name);
        fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir() && !is_reparse_point_meta(&meta))
            && fs::read_dir(path).is_ok_and(|mut entries| entries.any(|entry| entry.is_ok()))
    }) || fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            let path = entry.path();
            path.extension().and_then(OsStr::to_str).is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "rgssad" | "rgss2a" | "rgss3a"
                )
            }) && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
    })
}

fn find_guest_agent_rtp_root(root: &Path) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() || is_reparse_point_meta(&meta) {
        return None;
    }
    let mut pending = VecDeque::from([root.to_path_buf()]);
    while let Some(dir) = pending.pop_front() {
        if is_guest_agent_rtp_root(&dir) {
            return Some(dir);
        }
        if let Ok(entries) = fs::read_dir(&dir) {
            let mut children: Vec<_> = entries
                .flatten()
                .filter_map(|entry| {
                    let path = entry.path();
                    let meta = fs::symlink_metadata(&path).ok()?;
                    (meta.is_dir() && !is_reparse_point_meta(&meta)).then_some(path)
                })
                .collect();
            children.sort();
            pending.extend(children);
        }
    }
    None
}

fn collect_tree_files(root: &Path, current: &Path, out: &mut Vec<String>) {
    let entries = fs::read_dir(current).expect("读取拆解目录应成功");
    for entry in entries {
        let entry = entry.expect("遍历目录项应成功");
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).expect("读取文件元数据应成功");
        assert!(
            !is_reparse_point_meta(&meta),
            "拆解目录内严禁存在重解析点：{path:?}"
        );
        if meta.is_dir() {
            collect_tree_files(root, &path, out);
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .expect("剥离根目录前缀应成功")
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn compile_noop_rtp_probe_game(build_dir: &Path, output_exe: &Path) {
    fs::create_dir_all(build_dir).expect("创建临时编译目录应成功");
    if let Some(parent) = output_exe.parent() {
        fs::create_dir_all(parent).expect("创建模拟游戏目录应成功");
    }
    let src_path = build_dir.join("rtp_probe.rs");
    let src = r#"
#![windows_subsystem = "windows"]
use std::fs;
use std::path::Path;
use std::process::Command;

fn main() {
    let queries = [
        ("XP", r"HKCU\Software\Enterbrain\RGSS\RTP", "Standard"),
        ("VX", r"HKCU\Software\Enterbrain\RGSS2\RTP", "RPGVX"),
        ("VXAce", r"HKCU\Software\Enterbrain\RGSS3\RTP", "RPGVXAce"),
    ];
    let mut lines = Vec::new();
    for (tag, key, value) in queries {
        let out = Command::new("reg.exe")
            .args(["query", key, "/v", value])
            .output()
            .expect("reg query");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mapped = stdout
            .lines()
            .find_map(|line| line.split("REG_SZ").nth(1).map(|s| s.trim().to_string()))
            .unwrap_or_default();
        let has_graphics = !mapped.is_empty() && Path::new(&mapped).join("Graphics").is_dir();
        let has_audio = !mapped.is_empty() && Path::new(&mapped).join("Audio").is_dir();
        lines.push(format!("{tag}|{mapped}|graphics={has_graphics}|audio={has_audio}"));
    }
    fs::write(r"C:\GalVault\Profile\rtp_probe.txt", lines.join("\n")).expect("write probe");
}
"#;
    fs::write(&src_path, src).expect("写入模拟探针源码应成功");
    let out = Command::new("rustc")
        .args([
            "--edition=2024",
            "-O",
            "-C",
            "target-feature=+crt-static",
            "-C",
            "link-arg=/SUBSYSTEM:WINDOWS",
        ])
        .arg(&src_path)
        .arg("-o")
        .arg(output_exe)
        .output()
        .expect("编译模拟探针游戏应成功");
    assert!(
        out.status.success(),
        "编译模拟探针游戏失败：\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "需独占真实 Windows Sandbox (wsb.exe)，请使用 --ignored --test-threads=1 串行验收"]
fn v127_all_three_official_rtps_direct_download_and_real_wsb_extraction_smoke() {
    let wsb_provider = Arc::new(WsbProvider::new());
    let initial = wsb_provider.list().expect("预检 wsb list --raw 应成功");
    assert!(
        initial.is_empty(),
        "开始前必须无残留沙盒实例，实际发现：{initial:?}"
    );

    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let temp_root = std::env::temp_dir().join(format!(
        "galvault-e2e-v127-rtp-{}-{}",
        std::process::id(),
        short_id
    ));
    fs::create_dir(&temp_root).expect("创建临时独占测试目录应成功");
    let mut guard = TempDirCleanupGuard::new(temp_root.clone());

    let vault_dir = temp_root.join("vault");
    let config_dir = temp_root.join("config");
    let build_dir = temp_root.join("build");
    let game_src_dir = temp_root.join("probe_game");
    fs::create_dir_all(&vault_dir).expect("创建临时测试 Vault 根目录应成功");

    let vault = VaultLayout::new(vault_dir.clone()).expect("构造临时 VaultLayout 应成功");
    let manifest = load_embedded_manifest().expect("加载内嵌清单应成功");
    let manager = RuntimePackManager::new();

    let targets = [
        (RuntimeModuleId::RpgMakerXpRtp, "001-Blue01.png"),
        (RuntimeModuleId::RpgMakerVxRtp, "Window.png"),
        (RuntimeModuleId::RpgMakerVxAceRtp, "Window.png"),
    ];

    for (module_id, expected_sentinel) in targets {
        let entry = manifest.find_entry(module_id).expect("清单应包含该 RTP");
        let started = Instant::now();
        let status = manager
            .download_and_install_module(&vault, wsb_provider.as_ref(), module_id)
            .unwrap_or_else(|err| panic!("官方直链下载并拆解 {module_id:?} 失败：{err}"));
        let elapsed = started.elapsed();

        assert!(
            wsb_provider.list().expect("拆包后检查 wsb list").is_empty(),
            "拆解 {module_id:?} 结束后沙盒必须归零"
        );
        assert!(status.installed, "{module_id:?} 应已安装");
        assert_eq!(
            status.verification_state,
            RuntimeVerificationState::Verified,
            "{module_id:?} 状态必须为 Verified"
        );
        assert_eq!(
            status.installed_source_sha256.as_deref(),
            entry.expected_sha256.as_deref(),
            "{module_id:?} 实测源包 SHA-256 必须与 manifest.json 100% 一致"
        );
        assert!(!status.requires_manual_import);

        let recheck = manager
            .verify_module(&vault, module_id)
            .expect("verify_module 应成功");
        assert_eq!(
            recheck.verification_state,
            RuntimeVerificationState::Verified,
            "{module_id:?} 二次核验必须保持 Verified"
        );

        let module_dir = vault.runtime_pack_dir().join(module_id.subdir_name());
        let receipt_path = module_dir.join(RECEIPT_FILE_NAME);
        let receipt_bytes = fs::metadata(&receipt_path).expect("回执文件必须存在").len();
        assert!(
            receipt_bytes < 16 * 1024 * 1024,
            "{module_id:?} 回执体积 {receipt_bytes} 字节必须远小于 16 MiB 上限"
        );
        let receipt: RuntimeModuleReceipt =
            serde_json::from_slice(&fs::read(&receipt_path).expect("读取回执")).expect("解析回执");

        let mut all_files = Vec::new();
        collect_tree_files(&module_dir, &module_dir, &mut all_files);
        all_files.retain(|rel| !rel.eq_ignore_ascii_case(RECEIPT_FILE_NAME));
        assert_eq!(
            all_files.len(),
            receipt.files.len(),
            "{module_id:?} 磁盘文件数必须与回执一致"
        );

        let mut rgss_dlls = Vec::new();
        let mut sentinel_hits = Vec::new();
        for rel in &all_files {
            let file_name = rel.rsplit('/').next().unwrap_or(rel);
            let lower = file_name.to_ascii_lowercase();
            assert_ne!(lower, "autorun.inf", "{module_id:?} 不允许残留 autorun.inf");
            assert!(
                !(lower.starts_with("unins") && lower.ends_with(".dat")),
                "{module_id:?} 不允许残留卸载数据文件：{rel}"
            );
            if let Some((_, ext)) = lower.rsplit_once('.') {
                assert!(
                    !FORBIDDEN_RTP_EXTENSIONS.contains(&ext),
                    "{module_id:?} 检出禁止残留文件：{rel}"
                );
            }
            if lower.starts_with("rgss") && lower.ends_with(".dll") {
                rgss_dlls.push(rel.clone());
            }
            if file_name.eq_ignore_ascii_case(expected_sentinel) {
                sentinel_hits.push(rel.clone());
            }
        }

        assert!(
            !sentinel_hits.is_empty(),
            "{module_id:?} 必须包含标志文件 {expected_sentinel}"
        );
        let resolved_root = find_guest_agent_rtp_root(&module_dir)
            .unwrap_or_else(|| panic!("{module_id:?} 未能命中 guest-agent RTP 根目录规则"));
        assert!(
            resolved_root.join("Graphics").is_dir() && resolved_root.join("Audio").is_dir(),
            "{module_id:?} 命中的根目录 {resolved_root:?} 必须同时包含 Graphics 与 Audio"
        );

        println!(
            "RTP_E2E_OK|module={module_id:?}|version={}|elapsed_s={:.2}|files={}|installed_bytes={}|receipt_bytes={}|rgss_dlls={}|sentinels={}|resolved_root={}",
            entry.version,
            elapsed.as_secs_f64(),
            all_files.len(),
            status.installed_bytes,
            receipt_bytes,
            rgss_dlls.join(","),
            sentinel_hits.join(","),
            resolved_root
                .strip_prefix(&module_dir)
                .unwrap_or(Path::new(""))
                .display()
        );
    }

    // 紧接着用真实 galvault-guest-agent.exe 在真机沙盒内装配全部 3 项刚拆解好的 RTP，验明端到端注册表映射
    let probe_exe = game_src_dir.join("RtpProbe.exe");
    compile_noop_rtp_probe_game(&build_dir, &probe_exe);

    let settings_store = SettingsStore::new(&config_dir);
    assert_eq!(settings_store.effective_config_dir(), config_dir);
    assert!(!std::env::var(ENV_VAULT_PATH).is_ok_and(|value| !value.trim().is_empty()));
    let _ = ENV_CONFIG_DIR;
    settings_store
        .save(&AppSettings {
            vault_path: vault_dir.to_string_lossy().into_owned(),
            theme_mode: "dark".to_string(),
            shelf_view_mode: "shelf3d".to_string(),
            ..AppSettings::default()
        })
        .expect("写入隔离配置应成功");

    let service = Arc::new(
        GalVaultService::new(
            settings_store,
            Arc::clone(&wsb_provider) as Arc<dyn SandboxProvider>,
            Arc::new(NoopSessionEventSink),
        )
        .expect("创建 GalVaultService 应成功"),
    );
    guard.bind_service(Arc::clone(&service));

    let game = service
        .import_game_folder(ImportGameFolderRequest {
            source_folder_path: game_src_dir.to_string_lossy().into_owned(),
            title: "v1.2.7 三代 RTP 实机挂载探针".to_string(),
            exe_relative_path: "RtpProbe.exe".to_string(),
            storage_mode: "managedInVault".to_string(),
            policy: SandboxPolicy {
                gpu_mode: GpuMode::SoftwareOnly,
                network_mode: NetworkMode::Disabled,
                game_dir_read_only: true,
                auto_snapshot_on_exit: false,
                enabled_runtime_modules: vec![
                    RuntimeModuleId::RpgMakerXpRtp,
                    RuntimeModuleId::RpgMakerVxRtp,
                    RuntimeModuleId::RpgMakerVxAceRtp,
                ],
                ..SandboxPolicy::default()
            },
            tags: None,
            cover_image_path: None,
            detected_engine: None,
        })
        .expect("导入探针游戏应成功");

    service
        .launch_game(&game.game_id, None)
        .expect("启动真机三 RTP 探针沙盒应成功");
    assert!(
        service.wait_for_session_idle(Duration::from_secs(120)),
        "三 RTP 探针会话应在 120 秒内正常退出并结算"
    );

    let diag = service
        .get_last_run_diagnostics(&game.game_id)
        .expect("读取诊断应成功")
        .expect("探针运行后必须产出诊断回执");
    for module_id in [
        RuntimeModuleId::RpgMakerXpRtp,
        RuntimeModuleId::RpgMakerVxRtp,
        RuntimeModuleId::RpgMakerVxAceRtp,
    ] {
        let item = diag
            .runtime_results
            .iter()
            .find(|r| r.component == Some(module_id))
            .unwrap_or_else(|| panic!("诊断回执缺少 {module_id:?}"));
        assert_eq!(
            item.status,
            Some(RuntimeSetupStatus::Installed),
            "guest-agent 装配 {module_id:?} 必须为 Installed，实际：{item:?}"
        );
    }

    let probe_out = fs::read_to_string(
        vault
            .profile_dir(&game.game_id)
            .expect("profile_dir")
            .join("rtp_probe.txt"),
    )
    .expect("沙盒内探针必须写出 rtp_probe.txt");
    println!("GUEST_AGENT_RTP_PROBE:\n{probe_out}");
    for tag in ["XP", "VX", "VXAce"] {
        let line = probe_out
            .lines()
            .find(|l| l.starts_with(&format!("{tag}|")))
            .unwrap_or_else(|| panic!("rtp_probe.txt 缺少 {tag} 行：{probe_out}"));
        assert!(
            line.contains("graphics=true") && line.contains("audio=true"),
            "{tag} 在沙盒注册表映射路径中必须真实可见 Graphics 与 Audio：{line}"
        );
    }

    guard.cleanup_now();
    assert!(
        wsb_provider.list().expect("终检 wsb list").is_empty(),
        "验收结束后必须零残留沙盒实例"
    );
}
