use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use galvault_core::{
    AgentLifecycleState, AgentPhase, AgentStatusReceipt, FLUSH_ACK_FILENAME, FlushAck,
    GUEST_SPEC_DIR, LaunchAction, LaunchSpec, MAX_AGENT_STATUS_BYTES, RuntimeModuleId,
    SANDBOX_FLUSH_ACK_PATH, SANDBOX_LAUNCH_SPEC_PATH, is_reparse_point_meta, read_json_limited,
};

use super::*;
use crate::bridge::{
    LockedAppDataSnapshot, archive_new_appdata_dirs, bridge_unlocked_dir_with,
    prepare_locked_appdata_bridge, setup_unlocked_directory_junctions,
};
use crate::launcher::{
    ERR_SEVEN_ZIP_REQUIRED, FlushSignalState, SignalFlush, build_game_command,
    capture_installer_watch_baseline, collect_candidate_executables_in_dir,
    consolidate_installer_external_dirs, handle_flush_signal_if_present_with_ops,
    locate_seven_zip_cli, resolve_run_game_paths, seven_zip_command, spawn_target_action,
    sync_periodic_saves,
};
use crate::logging::format_epoch_ms_rfc3339;
use crate::paths::{build_atomic_temp_path, write_bytes_atomic};
use crate::pe_verify::{
    IMAGE_SUBSYSTEM_WINDOWS_GUI, contains_ascii_case_insensitive, inspect_pe64_binary,
};
use crate::registry_sync::{
    RegistryBaseline, RegistrySyncOps, acknowledge_complete_signal_flush,
    compute_diff_registry_keys, execute_guarded_flush_with_ops,
    initialize_session_registry_with_ops, load_persisted_baseline, merge_utf16le_reg_blobs,
    persist_baseline, sync_registry_diff_locked_with_ops,
};
use crate::runtime::{
    RuntimeEnvInjection, RuntimeSystemOps, build_runtime_env_injection, copy_missing_dlls_to_dir,
    discover_font_files, discover_lav_filter_ax_files, prepare_session_runtime_with_ops,
    resolve_rtp_registry_mappings, setup_runtime_modules_with_ops, stage_openal_dll_at,
};
use crate::status::{
    FLUSH_SOURCE_FLUSH_NOW, FLUSH_SOURCE_MAIN_AGENT, FLUSH_SOURCE_SIGNAL_REGISTRY,
};
use crate::win32::{
    NamedMutexGuard, create_directory_junction, hidden_command, hkcu_subkey_exists,
    is_reparse_point,
};
use galvault_core::pe::PeArchitecture;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn write_pe_fixture(path: &Path, machine: u16) {
    let mut bytes = [0; 88];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[60] = 64;
    bytes[64..68].copy_from_slice(b"PE\0\0");
    bytes[68..70].copy_from_slice(&machine.to_le_bytes());
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn openal_system_staging_replaces_wrong_arch_and_keeps_matching_readonly_file() {
    let temp = TempSandboxDir::new("openal-readonly");
    let source = temp.path().join("source.dll");
    let target = temp.path().join("OpenAL32.dll");
    write_pe_fixture(&source, 0x014c);
    write_pe_fixture(&target, 0x8664);
    let original = std::fs::metadata(&target).unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&target, readonly.clone()).unwrap();

    assert!(stage_openal_dll_at(&source, &target, PeArchitecture::X86).unwrap());
    assert_eq!(
        std::fs::read(&target).unwrap(),
        std::fs::read(&source).unwrap()
    );
    std::fs::set_permissions(&target, readonly).unwrap();
    assert!(!stage_openal_dll_at(&source, &target, PeArchitecture::X86).unwrap());
    assert!(std::fs::metadata(&target).unwrap().permissions().readonly());
    std::fs::set_permissions(&target, original).unwrap();
}

/// RAII 临时隔离目录守卫：析构前自动先解除重解析点联接再清理目录，确保零测试垃圾残留。
pub(super) struct TempSandboxDir {
    root: PathBuf,
}

impl TempSandboxDir {
    pub(super) fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "galvault-agent-ut-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("创建单元测试隔离根目录应成功");
        Self { root }
    }

    pub(super) fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempSandboxDir {
    fn drop(&mut self) {
        remove_junctions_recursively(&self.root);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn remove_junctions_recursively(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match is_reparse_point(&path) {
            Ok(true) => {
                let _ = std::fs::remove_dir(&path);
            }
            Ok(false) if path.is_dir() => remove_junctions_recursively(&path),
            _ => {}
        }
    }
}

fn encode_utf16le_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn decode_utf16le_with_bom(bytes: &[u8]) -> String {
    assert_eq!(&bytes[0..2], &[0xFF, 0xFE], "必须以 UTF-16LE BOM 开头");
    assert_eq!(bytes.len() % 2, 0, "UTF-16LE 字节流长度必须为偶数");
    let units: Vec<u16> = bytes[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    String::from_utf16(&units).expect("合并产物必须为合法的 UTF-16 文本")
}

#[test]
fn t01_cli_args_parsing_defaults_and_validation() {
    let opts = parse_cli_args(["--phase", "system-setup"]).expect("解析默认参数应成功");
    assert_eq!(opts.phase, AgentPhase::SystemSetup);
    assert_eq!(opts.spec_path, PathBuf::from(SANDBOX_LAUNCH_SPEC_PATH));
    assert_eq!(
        opts.spec_path,
        PathBuf::from(r"C:\GalVault\Spec\launch_spec.json")
    );
    assert_eq!(opts.token, None);

    let opts2 = parse_cli_args([
        "--phase=launch-game",
        "--spec",
        r"D:\TempVault\Specs\wa2\launch_spec.json",
    ])
    .expect("解析自定义 spec 参数应成功");
    assert_eq!(opts2.phase, AgentPhase::LaunchGame);
    assert_eq!(
        opts2.spec_path,
        PathBuf::from(r"D:\TempVault\Specs\wa2\launch_spec.json")
    );
    assert_eq!(opts2.token, None);

    let opts3 = parse_cli_args(["--phase", "flush-now", "--token", "  tok-power-01  "])
        .expect("解析带 --token 的 flush-now 参数应成功");
    assert_eq!(opts3.phase, AgentPhase::FlushNow);
    assert_eq!(opts3.token.as_deref(), Some("tok-power-01"));

    let opts4 = parse_cli_args(["--phase=flush-now", "--token=tok-eq-02"]).unwrap();
    assert_eq!(opts4.token.as_deref(), Some("tok-eq-02"));

    assert!(parse_cli_args(Vec::<&str>::new()).is_err());
    assert!(parse_cli_args(["--phase", "invalid-phase"]).is_err());
    assert!(parse_cli_args(["--phase", "launch-game", "--spec"]).is_err());
    assert!(parse_cli_args(["--phase", "flush-now", "--token"]).is_err());
    assert!(parse_cli_args(["--phase", "flush-now", "--token=   "]).is_err());
    assert!(parse_cli_args(["--unknown-flag"]).is_err());
}

#[test]
fn t02_utf16le_bom_multi_reg_merge_dedup_and_cjk_unicode_lossless() {
    let reg_part_1 = concat!(
        "Windows Registry Editor Version 5.00\r\n\r\n",
        "[HKEY_CURRENT_USER\\Software\\Leaf\\WHITE ALBUM2]\r\n",
        "\"HeroineJP\"=\"冬馬かずさ_セーブデータ\"\r\n",
        "\"SaveNoteCN\"=\"白色相簿2_终章雪菜线\"\r\n",
        "\"Width\"=dword:00000780\r\n\r\n"
    );
    let reg_part_2 = concat!(
        "Windows Registry Editor Version 5.00\r\n\r\n",
        "[HKEY_CURRENT_USER\\Software\\Nitroplus\\SteinsGate]\r\n",
        "\"WorldLine\"=\"1.048596_シュタインズ・ゲート\"\r\n",
        "\"CgMask\"=hex:de,ad,be,ef,00,11,22,33,\\\r\n",
        "  88,99,aa,bb\r\n\r\n"
    );
    let reg_part_3 = concat!(
        "Windows Registry Editor Version 5.00\r\n\r\n",
        "[HKEY_CURRENT_USER\\Software\\Wow6432Node\\TypeMoon\\FateSN]\r\n",
        "\"InstallType\"=\"Realta Nua 漢化版\"\r\n\r\n"
    );

    let blobs = vec![
        encode_utf16le_with_bom(reg_part_1),
        encode_utf16le_with_bom(reg_part_2),
        encode_utf16le_with_bom(reg_part_3),
    ];

    let merged_bytes = merge_utf16le_reg_blobs(&blobs).expect("合并多份 .reg 应成功");
    let merged_text = decode_utf16le_with_bom(&merged_bytes);

    // 1. 验证无重复内嵌 BOM 字符
    assert!(
        !merged_text.contains('\u{FEFF}'),
        "正文内部严禁残留第二个 UTF-16 BOM"
    );

    // 2. 验证头部声明仅在首行出现唯一一次
    let header_occurrences = merged_text
        .matches("Windows Registry Editor Version 5.00")
        .count();
    assert_eq!(header_occurrences, 1, "头部声明必须严格去重为唯一 1 次");
    assert!(merged_text.starts_with("Windows Registry Editor Version 5.00\r\n\r\n"));

    // 3. 验证日文、简体中文、32 位子键与多行二进制值 100% 无损保留
    assert!(merged_text.contains("[HKEY_CURRENT_USER\\Software\\Leaf\\WHITE ALBUM2]"));
    assert!(merged_text.contains("\"HeroineJP\"=\"冬馬かずさ_セーブデータ\""));
    assert!(merged_text.contains("\"SaveNoteCN\"=\"白色相簿2_终章雪菜线\""));
    assert!(merged_text.contains("\"WorldLine\"=\"1.048596_シュタインズ・ゲート\""));
    assert!(merged_text.contains("88,99,aa,bb"));
    assert!(merged_text.contains("[HKEY_CURRENT_USER\\Software\\Wow6432Node\\TypeMoon\\FateSN]"));
    assert!(merged_text.contains("\"InstallType\"=\"Realta Nua 漢化版\""));

    // 4. 损坏的奇数长度字节流应被拦截
    assert!(merge_utf16le_reg_blobs(&[vec![0xFF, 0xFE, 0x41]]).is_err());
}

#[test]
fn t03_registry_baseline_diff_filters_system_keys_and_persists_roundtrip() {
    let temp = TempSandboxDir::new("reg-diff");
    let paths = AgentPaths::for_isolated_root(temp.path());

    let baseline = RegistryBaseline {
        session_nonce: "nonce-reg-01".to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_000,
        top_level_keys: vec![
            "PreInstalledTool".to_string(),
            "Microsoft".to_string(),
            "Wow6432Node".to_string(),
        ],
        wow6432_keys: vec!["LegacySystem32".to_string(), "Microsoft".to_string()],
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };

    let raw_json = serde_json::to_vec_pretty(&baseline).unwrap();
    crate::paths::write_bytes_atomic(&paths.baseline_file, &raw_json).unwrap();
    let loaded = load_persisted_baseline(&paths.baseline_file).unwrap();
    assert_eq!(loaded, baseline);

    let current_top = vec![
        "appdatalow".to_string(),
        "CHANGETRACKER".to_string(),
        "Classes".to_string(),
        "GOOGLE".to_string(),
        "microsoft".to_string(),
        "Policies".to_string(),
        "RegisteredApplications".to_string(),
        "Wow6432Node".to_string(),
        "preinstalledtool".to_string(), // 大小写不同但命中基线，应被过滤
        "Leaf".to_string(),
        "Key".to_string(),
    ];
    let current_wow64 = vec![
        "CLASSES".to_string(),
        "Microsoft".to_string(),
        "policies".to_string(),
        "legacysystem32".to_string(), // 命中 32 位基线，应被过滤
        "TypeMoon".to_string(),
    ];

    let diff = compute_diff_registry_keys(&loaded, &current_top, &current_wow64);
    assert_eq!(
        diff,
        vec![
            r"HKCU\Software\Key".to_string(),
            r"HKCU\Software\Leaf".to_string(),
            r"HKCU\Software\Wow6432Node\TypeMoon".to_string(),
        ]
    );
}

#[test]
fn taskbar_auto_hide_requires_an_enabled_game_launch() {
    let mut spec = LaunchSpec::new(
        "nonce",
        "game",
        LaunchAction::run_game("Game.exe", false),
        vec![],
    );
    assert!(!should_auto_hide_taskbar(&spec));
    spec.auto_hide_taskbar = true;
    assert!(should_auto_hide_taskbar(&spec));

    for action in [
        LaunchAction::ExtractArchive {
            archive_sandbox_path: r"C:\GalVault\Input\game.zip".into(),
            password: None,
            password_file: None,
            output_sandbox_dir: galvault_core::SANDBOX_GAME_DIR.into(),
            is_multi_part: false,
            format_hint: None,
            payload_offset: None,
            payload_length: None,
        },
        LaunchAction::RunInstaller {
            installer_sandbox_path: r"C:\GalVault\Input\setup.exe".into(),
            args: vec![],
            target_sandbox_dir: galvault_core::SANDBOX_GAME_DIR.into(),
        },
        LaunchAction::PatchArchive {
            archive_relative_path: "patch.zip".into(),
            password: None,
            password_file: None,
        },
        LaunchAction::PatchInstaller {
            installer_relative_path: "patch.exe".into(),
            installer_args: vec![],
        },
    ] {
        spec.action = action;
        assert!(!should_auto_hide_taskbar(&spec), "{:?}", spec.action);
    }
}

#[test]
fn t04_system_setup_and_atomic_status_receipt_persistence() {
    let temp = TempSandboxDir::new("sys-setup");
    let paths = AgentPaths::for_isolated_root(temp.path());
    std::fs::create_dir_all(&paths.profile_dir).unwrap();

    let spec = LaunchSpec::new(
        "nonce-sys-8899",
        "wa2_demo",
        LaunchAction::run_game(r"bin\Game.exe", false),
        vec![
            RuntimeModuleId::VcRedistDx9,
            RuntimeModuleId::NotoCjkJpFonts,
        ],
    );
    std::fs::create_dir_all(&paths.spec_dir).unwrap();
    std::fs::write(
        &paths.launch_spec_file,
        serde_json::to_vec_pretty(&spec).unwrap(),
    )
    .unwrap();

    run_agent(
        &CliOptions {
            phase: AgentPhase::SystemSetup,
            spec_path: paths.launch_spec_file.clone(),
            token: None,
        },
        &paths,
    )
    .expect("system-setup 执行应成功");

    for subdir in paths.save_subdirs() {
        assert!(subdir.is_dir(), "5 大标准存档目录必须已创建：{:?}", subdir);
    }
    assert!(paths.registry_dir.is_dir());
    assert!(paths.status_file.is_file());
    let lingering_tmp = std::fs::read_dir(&paths.profile_dir)
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
    assert!(!lingering_tmp, "原子重命名后严禁残留任何 .tmp 临时文件");

    let receipt: AgentStatusReceipt =
        serde_json::from_str(&std::fs::read_to_string(&paths.status_file).unwrap()).unwrap();
    assert_eq!(receipt.session_nonce, "nonce-sys-8899");
    assert_eq!(receipt.phase, AgentPhase::SystemSetup);
    assert_eq!(receipt.state, AgentLifecycleState::SystemReady);
    assert_eq!(receipt.exit_code, Some(0));
    assert!(receipt.finished_at_ms.is_some());
    assert!(paths.debug_log_file.is_file());
}

#[test]
fn t05_hybrid_save_bridge_junctions_and_locked_appdata_migration() {
    let temp = TempSandboxDir::new("bridge");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));

    // 模拟沙盒用户初始目录：含带空格的 `Saved Games`、初始非系统文件与 `desktop.ini` 噪音文件
    let user_docs = paths.user_profile_dir.join("Documents");
    let user_saved_games = paths.user_profile_dir.join("Saved Games");
    let user_roaming = paths.user_profile_dir.join("AppData").join("Roaming");
    let user_local = paths.user_profile_dir.join("AppData").join("Local");
    std::fs::create_dir_all(&user_docs).unwrap();
    std::fs::create_dir_all(&user_saved_games).unwrap();
    std::fs::create_dir_all(user_roaming.join("Microsoft")).unwrap();
    std::fs::create_dir_all(user_local.join("Packages")).unwrap();

    std::fs::write(user_docs.join("default_note.txt"), b"initial-doc").unwrap();
    std::fs::write(user_docs.join("desktop.ini"), b"[.ShellClassInfo]").unwrap();

    // 模拟存档仓中已有历史游戏厂商存档 `AppData_Roaming\Leaf\save01.sav`
    let saved_leaf = paths.save_subdir("AppData_Roaming").join("Leaf");
    std::fs::create_dir_all(&saved_leaf).unwrap();
    std::fs::write(saved_leaf.join("save01.sav"), b"historical-save").unwrap();

    // 执行无锁目录整目录联接 + 系统锁目录子目录联接
    setup_unlocked_directory_junctions(&paths, &logger).expect("无锁目录联接应成功");
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).expect("有锁 AppData 桥接应成功");

    // 幂等重入测试：再次调用不应报错
    setup_unlocked_directory_junctions(&paths, &logger).expect("无锁目录联接应支持幂等重入");

    assert!(
        is_reparse_point(&user_docs).unwrap(),
        "Documents 应成为 Junction"
    );
    assert!(
        is_reparse_point(&user_saved_games).unwrap(),
        "带空格的 Saved Games 应成功建立 Junction"
    );
    assert!(
        paths.user_profile_dir.join("Documents_orig_bak").is_dir(),
        "原目录应备份为 *_orig_bak"
    );
    assert!(
        paths
            .save_subdir("Documents")
            .join("default_note.txt")
            .is_file(),
        "初始非系统内容应迁入存档仓"
    );
    assert!(
        !paths.save_subdir("Documents").join("desktop.ini").exists(),
        "desktop.ini 系统噪音文件不应拷入存档仓"
    );

    // 通过带空格的 `Saved Games` Junction 写入存档，应直通挂载仓
    std::fs::write(
        user_saved_games.join("slot_jp_セーブ.dat"),
        b"gal-save-data",
    )
    .unwrap();
    assert_eq!(
        std::fs::read(paths.save_subdir("SavedGames").join("slot_jp_セーブ.dat")).unwrap(),
        b"gal-save-data"
    );

    // 验证 AppData\Roaming 自身未被替换为重解析点，但其下 Leaf 子目录已成为指向挂载仓的 Junction
    assert!(!is_reparse_point(&user_roaming).unwrap());
    assert!(is_reparse_point(&user_roaming.join("Leaf")).unwrap());
    assert_eq!(
        std::fs::read(user_roaming.join("Leaf").join("save01.sav")).unwrap(),
        b"historical-save"
    );

    // 模拟游戏运行期间硬编码向 AppData\Roaming 新建厂商目录 `Nitroplus`，同时系统后台新建 `Temp` 噪音目录
    std::fs::create_dir_all(user_roaming.join("Nitroplus")).unwrap();
    std::fs::write(
        user_roaming.join("Nitroplus").join("system.dat"),
        b"steins-gate",
    )
    .unwrap();
    std::fs::create_dir_all(user_local.join("Temp")).unwrap();
    std::fs::write(user_local.join("Temp").join("cache.tmp"), b"noise").unwrap();

    let (migrated, complete) = archive_new_appdata_dirs(&paths, &snapshot, false, &logger);
    assert!(complete);
    assert_eq!(migrated, vec![r"AppData_Roaming\Nitroplus".to_string()]);
    assert_eq!(
        std::fs::read(
            paths
                .save_subdir("AppData_Roaming")
                .join("Nitroplus")
                .join("system.dat")
        )
        .unwrap(),
        b"steins-gate"
    );
    assert!(!paths.save_subdir("AppData_Local").join("Temp").exists());
}

#[test]
fn locked_appdata_keeps_both_sides_of_a_vendor_conflict_and_reports_it() {
    use std::fs;
    let temp = TempSandboxDir::new("appdata-conflict");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let original = paths.user_profile_dir.join(r"AppData\Local\Vendor");
    let saved = paths.save_subdir("AppData_Local").join("Vendor");
    fs::create_dir_all(&original).unwrap();
    fs::create_dir(&saved).unwrap();
    fs::write(original.join("slot.sav"), b"initial").unwrap();
    fs::write(saved.join("slot.sav"), b"history").unwrap();
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let error = snapshot.ensure_game_ready().unwrap_err();
    assert!(
        error.contains("阻止游戏启动")
            && error.contains("Vendor")
            && error.contains("同名目录冲突")
    );
    assert!(!is_reparse_point(&original).unwrap());
    let other = original.with_file_name("Other");
    fs::create_dir(&other).unwrap();
    fs::write(other.join("new.sav"), b"new").unwrap();
    let (migrated, complete) = archive_new_appdata_dirs(&paths, &snapshot, true, &logger);
    assert!(!complete);
    assert_eq!(migrated, [r"AppData_Local\Other"]);
    assert_eq!(fs::read(original.join("slot.sav")).unwrap(), b"initial");
    assert_eq!(fs::read(saved.join("slot.sav")).unwrap(), b"history");
    let mut receipt = new_receipt("conflict", AgentPhase::LaunchGame, 1);
    finish_launch_receipt(
        &paths.status_file,
        &LaunchAction::run_game("Game.exe", false),
        &mut receipt,
        require_appdata_archive(Ok(()), complete, &snapshot),
        Instant::now(),
        &logger,
    )
    .unwrap_err();
    let written: AgentStatusReceipt =
        read_json_limited(&paths.status_file, MAX_AGENT_STATUS_BYTES, "读取冲突回执").unwrap();
    assert_eq!(written.state, AgentLifecycleState::Failed);
    let message = written.message.unwrap();
    assert!(
        message.contains("归档不完整")
            && message.contains("同名目录冲突")
            && message.contains("Vendor")
    );
}

#[test]
fn locked_appdata_reuses_only_a_junction_to_this_games_save() {
    use std::fs;
    for correct in [true, false] {
        let temp = TempSandboxDir::new("appdata-reuse");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let link = paths.user_profile_dir.join(r"AppData\Roaming\Vendor");
        let saved = paths.save_subdir("AppData_Roaming").join("Vendor");
        let other = temp.path().join("OtherGame");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        fs::create_dir(&saved).unwrap();
        fs::create_dir(&other).unwrap();
        let target = if correct { &saved } else { &other };
        create_directory_junction(&link, target).unwrap();
        let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
        assert_eq!(snapshot.ensure_game_ready().is_ok(), correct);
        if !correct {
            assert!(snapshot.issue_summary().unwrap().contains("联接目标冲突"));
        }
        assert_eq!(
            archive_new_appdata_dirs(&paths, &snapshot, true, &logger),
            (vec![], correct)
        );
        assert!(win32::same_windows_path(&fs::read_link(&link).unwrap(), target).unwrap());
        assert!(!is_reparse_point(&temp.path().join("missing")).unwrap());
        assert!(is_reparse_point(&temp.path().join("invalid\0path")).is_err());
    }
}

#[test]
fn dot_appdata_vendors_are_archived_and_restored_as_literal_junctions() {
    let temp = TempSandboxDir::new("dot-appdata");
    let mut paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();

    let source = paths.user_profile_dir.join(r"AppData\Roaming");
    let archive = paths.save_subdir("AppData_Roaming");
    let vendors = [".renpy", ".%SystemRoot%"];
    for vendor in vendors.into_iter().chain(["Microsoft"]) {
        let folder = source.join(vendor);
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("slot.sav"), b"original").unwrap();
    }
    create_directory_junction(&source.join(".linked"), &source.join(".renpy")).unwrap();
    let (migrated, complete) = archive_new_appdata_dirs(&paths, &snapshot, true, &logger);
    assert!(complete);
    assert_eq!(
        migrated,
        [r"AppData_Roaming\.%SystemRoot%", r"AppData_Roaming\.renpy"]
    );
    assert!(!archive.join("Microsoft").exists());
    assert!(!archive.join(".linked").exists());

    std::fs::create_dir(archive.join("Microsoft")).unwrap();
    create_directory_junction(&archive.join(".linked"), &archive.join(".renpy")).unwrap();
    paths.user_profile_dir = temp.path().join("NextUser");
    let new_snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let restored = paths.user_profile_dir.join(r"AppData\Roaming");
    assert!(!restored.join("Microsoft").exists());
    assert!(!restored.join(".linked").exists());
    for vendor in vendors {
        let junction = restored.join(vendor);
        assert!(is_reparse_point(&junction).unwrap());
        assert_eq!(
            std::fs::read(junction.join("slot.sav")).unwrap(),
            b"original"
        );
        std::fs::write(junction.join("slot.sav"), b"next session").unwrap();
        assert_eq!(
            std::fs::read(archive.join(vendor).join("slot.sav")).unwrap(),
            b"next session"
        );
    }
    assert_eq!(
        archive_new_appdata_dirs(&paths, &new_snapshot, true, &logger),
        (vec![], true)
    );
}

#[test]
fn t06_game_launch_guards_paths() {
    let temp = TempSandboxDir::new("launcher");
    let game_dir = temp.path().join("Game");
    std::fs::create_dir_all(game_dir.join("bin")).unwrap();
    let (exe, wd) = resolve_run_game_paths(&game_dir, r"bin\Game.exe", None).unwrap();
    assert!(exe.ends_with(r"bin\Game.exe"));
    assert!(wd.ends_with("bin"));
    assert!(resolve_run_game_paths(&game_dir, r"..\..\Windows\cmd.exe", None).is_err());
}

#[test]
fn game_monitor_releases_initial_process_before_waiting_for_job_exit() {
    let temp = TempSandboxDir::new("game-monitor");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    std::fs::create_dir_all(&paths.game_dir).unwrap();
    std::fs::copy(
        std::env::current_exe().unwrap(),
        paths.game_dir.join("Game Stub.exe"),
    )
    .unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let nonce = "nonce-job-monitor";
        let spec = LaunchSpec::new(
            nonce,
            "test_game",
            LaunchAction::RunGame {
                exe_relative_path: "Game Stub.exe".to_string(),
                args: vec![
                    "--exact".to_string(),
                    "tests::t01_cli_args_parsing_defaults_and_validation".to_string(),
                ],
                working_dir_relative: None,
                use_locale_emulator: false,
            },
            Vec::new(),
        );
        let baseline = RegistryBaseline {
            session_nonce: nonce.to_string(),
            history_imported: true,
            captured_at_ms: 1,
            top_level_keys: Vec::new(),
            wow6432_keys: Vec::new(),
            enterbrain_keys: Vec::new(),
            tracked_history_keys: Vec::new(),
            tracked_history_vendor_roots_with_values: Vec::new(),
        };
        let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, now_epoch_ms());
        let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));
        let outcome = launcher::launch_and_monitor_action(
            &paths.launch_spec_file,
            &spec,
            &paths,
            &RuntimeEnvInjection::default(),
            &baseline,
            &LockedAppDataSnapshot::default(),
            &mut receipt,
            None,
            &logger,
        );
        let _ = send.send((outcome, receipt));
    });
    let (outcome, receipt) = receive.recv_timeout(Duration::from_secs(8)).unwrap();
    let outcome = outcome.unwrap();
    assert_eq!(outcome.exit, win32::ProcessExit::direct(0));
    assert_eq!(receipt.exit_code, Some(0));
    assert!(receipt.game_pid.is_some());
    assert!(receipt.matches_session("nonce-job-monitor"));
    assert_eq!(receipt.state, AgentLifecycleState::GameRunning);
}

#[test]
fn t07_pe_import_table_verifies_zero_vcruntime_and_windows_gui_subsystem() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("定位工作区根目录应成功")
        .to_path_buf();

    let release_exe = workspace_root
        .join("target")
        .join("x86_64-pc-windows-msvc")
        .join("release")
        .join("galvault-guest-agent.exe");

    // 若生产构建脚本已生成静态单文件则直接秒级读取；
    // 若尚未构建（例如在全新环境直接运行 cargo test），使用独立临时 target-dir 构建以避免与当前 cargo test 锁冲突。
    let (exe_bytes, cleanup_dir) = if release_exe.is_file() {
        (
            std::fs::read(&release_exe).expect("读取静态 Release 产物应成功"),
            None,
        )
    } else {
        let isolated_target =
            std::env::temp_dir().join(format!("galvault-pe-verify-{}", std::process::id()));
        let status = hidden_command("cargo")
            .current_dir(&workspace_root)
            .env("RUSTFLAGS", "-C target-feature=+crt-static")
            .args([
                "build",
                "--quiet",
                "--release",
                "-p",
                "galvault-guest-agent",
                "--target",
                "x86_64-pc-windows-msvc",
            ])
            .arg("--target-dir")
            .arg(&isolated_target)
            .status()
            .expect("调用 cargo 构建静态校验产物应成功");
        assert!(status.success(), "静态 CRT 编译必须成功");

        let built_exe = isolated_target
            .join("x86_64-pc-windows-msvc")
            .join("release")
            .join("galvault-guest-agent.exe");
        let bytes = std::fs::read(&built_exe).expect("读取隔离构建产物应成功");
        (bytes, Some(isolated_target))
    };

    if let Some(dir) = cleanup_dir {
        let _ = std::fs::remove_dir_all(dir);
    }

    let pe = inspect_pe64_binary(&exe_bytes).expect("解析 PE32+ 二进制头与导入表应成功");

    // 1. 强制校验 Windows GUI 子系统（零控制台黑框）
    assert_eq!(
        pe.subsystem, IMAGE_SUBSYSTEM_WINDOWS_GUI,
        "生产二进制必须为 IMAGE_SUBSYSTEM_WINDOWS_GUI (2)，实际={}",
        pe.subsystem
    );

    // 2. 确认导入表成功解析出系统基础 DLL（防止空导入表假阳性）
    assert!(
        !pe.imported_dlls.is_empty(),
        "PE 导入表应包含系统核心 DLL（如 KERNEL32.dll）"
    );
    assert!(
        pe.imported_dlls
            .iter()
            .any(|d| d.eq_ignore_ascii_case("KERNEL32.dll")),
        "导入表应包含 KERNEL32.dll，实际列表：{:?}",
        pe.imported_dlls
    );

    // 3. 核心红线：导入表中严禁出现任何动态 MSVC CRT / UCRT DLL
    for dll in &pe.imported_dlls {
        let lower = dll.to_ascii_lowercase();
        assert!(
            !lower.contains("vcruntime")
                && !lower.contains("msvcp")
                && !lower.contains("ucrtbase")
                && !lower.starts_with("api-ms-win-crt-"),
            "静态单文件严禁动态依赖运行库 DLL，检出违规导入项：{}（完整导入表：{:?}）",
            dll,
            pe.imported_dlls
        );
    }

    // 4. 全文件字节扫描双保险：不含 VCRUNTIME140.dll 字符串
    assert!(
        !contains_ascii_case_insensitive(&exe_bytes, "vcruntime140"),
        "二进制字节流中严禁包含 VCRUNTIME140 动态运行库引用"
    );
    assert!(
        !contains_ascii_case_insensitive(&exe_bytes, "msvcp140"),
        "二进制字节流中严禁包含 MSVCP140 动态运行库引用"
    );
}

#[test]
fn t08_font_discovery_and_lav_ax_filter_enumeration() {
    let temp = TempSandboxDir::new("fonts-lav");
    let runtime_dir = temp.path().join("RuntimePack");

    // 1. 构造多级思源日文字体目录与非字体干扰文件
    let fonts_dir = runtime_dir.join("fonts");
    std::fs::create_dir_all(fonts_dir.join("Sans")).unwrap();
    std::fs::create_dir_all(fonts_dir.join("Serif")).unwrap();
    std::fs::write(fonts_dir.join("NotoSansCJKjp-Regular.otf"), b"fake-otf").unwrap();
    std::fs::write(fonts_dir.join("Sans").join("NotoSansJP.ttf"), b"fake-ttf").unwrap();
    std::fs::write(
        fonts_dir.join("Serif").join("NotoSerifCJK.TTC"),
        b"fake-ttc",
    )
    .unwrap();
    std::fs::write(fonts_dir.join("LICENSE.txt"), b"ignore-txt").unwrap();
    std::fs::write(fonts_dir.join("manifest.json"), b"{}").unwrap();

    let fonts = discover_font_files(&fonts_dir);
    assert_eq!(fonts.len(), 3, "应精确识别 .ttf/.otf/.ttc 三类字体文件");
    assert!(
        fonts
            .iter()
            .any(|p| p.ends_with("NotoSansCJKjp-Regular.otf"))
    );
    assert!(fonts.iter().any(|p| p.ends_with(r"Sans\NotoSansJP.ttf")));
    assert!(fonts.iter().any(|p| p.ends_with(r"Serif\NotoSerifCJK.TTC")));

    // 2. 构造 LAV Filters 含 x86 / x64 子目录的 .ax 滤镜文件与普通 .dll 干扰项
    let lav_dir = runtime_dir.join("lav_filters");
    std::fs::create_dir_all(lav_dir.join("x86")).unwrap();
    std::fs::create_dir_all(lav_dir.join("x64")).unwrap();
    std::fs::write(lav_dir.join("x86").join("LAVAudio.ax"), b"ax86-a").unwrap();
    std::fs::write(lav_dir.join("x86").join("LAVSplitter.ax"), b"ax86-s").unwrap();
    std::fs::write(lav_dir.join("x86").join("avcodec-lav-61.dll"), b"dll").unwrap();
    std::fs::write(lav_dir.join("x64").join("LAVVideo.ax"), b"ax64-v").unwrap();
    std::fs::write(lav_dir.join("x64").join("LAVSplitter.ax"), b"ax64-s").unwrap();

    let ax_files = discover_lav_filter_ax_files(&lav_dir);
    assert_eq!(ax_files.len(), 4, "应仅扫描出 x86/x64 下的 4 个 .ax 文件");
    // 验证同一架构目录内 Splitter 排在 Audio/Video 之前
    assert!(ax_files[0].ends_with(r"x86\LAVSplitter.ax"));
    assert!(ax_files[1].ends_with(r"x86\LAVAudio.ax"));
    assert!(ax_files[2].ends_with(r"x64\LAVSplitter.ax"));
    assert!(ax_files[3].ends_with(r"x64\LAVVideo.ax"));
}

#[test]
fn t09_rtp_registry_mappings_and_baseline_exclusion_order() {
    let temp = TempSandboxDir::new("rtp-roots");
    let sandbox_runtime = temp.path();
    let xp = sandbox_runtime.join(r"rpgmaker_rtp\xp");
    let vx = sandbox_runtime.join(r"rpgmaker_rtp\vx\Enterbrain\RGSS2\RPGVX");
    let vxace = sandbox_runtime.join(r"rpgmaker_rtp\vxace\RTP");
    std::fs::create_dir_all(xp.join("Audio")).unwrap();
    std::fs::write(xp.join("Audio/sample.ogg"), []).unwrap();
    std::fs::create_dir_all(vx.join("Graphics")).unwrap();
    std::fs::write(vx.join("Graphics/Window.png"), []).unwrap();
    std::fs::write(sandbox_runtime.join(r"rpgmaker_rtp\vx\RGSS202J.dll"), []).unwrap();
    std::fs::create_dir_all(&vxace).unwrap();
    std::fs::write(vxace.join("RTP.rgss3a"), []).unwrap();
    let mappings = resolve_rtp_registry_mappings(
        &[
            RuntimeModuleId::RpgMakerXpRtp,
            RuntimeModuleId::RpgMakerVxRtp,
            RuntimeModuleId::RpgMakerVxAceRtp,
            RuntimeModuleId::RpgMakerXpRtp, // 验证重复项自动去重
        ],
        sandbox_runtime,
    );
    assert_eq!(mappings.len(), 3);

    assert_eq!(mappings[0].hkcu_subkey, r"Software\Enterbrain\RGSS\RTP");
    assert_eq!(
        mappings[0].hklm_wow6432_subkey,
        r"SOFTWARE\WOW6432Node\Enterbrain\RGSS\RTP"
    );
    assert_eq!(mappings[0].value_name, "Standard");
    assert_eq!(mappings[0].rtp_dir, xp);

    assert_eq!(mappings[1].hkcu_subkey, r"Software\Enterbrain\RGSS2\RTP");
    assert_eq!(
        mappings[1].hklm_wow6432_subkey,
        r"SOFTWARE\WOW6432Node\Enterbrain\RGSS2\RTP"
    );
    assert_eq!(mappings[1].value_name, "RPGVX");
    assert_eq!(mappings[1].rtp_dir, vx);

    assert_eq!(mappings[2].hkcu_subkey, r"Software\Enterbrain\RGSS3\RTP");
    assert_eq!(
        mappings[2].hklm_wow6432_subkey,
        r"SOFTWARE\WOW6432Node\Enterbrain\RGSS3\RTP"
    );
    assert_eq!(mappings[2].value_name, "RPGVXAce");
    assert_eq!(mappings[2].rtp_dir, vxace);
    std::fs::remove_file(vxace.join("RTP.rgss3a")).unwrap();
    assert!(
        resolve_rtp_registry_mappings(&[RuntimeModuleId::RpgMakerVxAceRtp], sandbox_runtime)
            .is_empty()
    );

    // 验证时序保障：当 Enterbrain RTP 在基线采集前注入后，Enterbrain 进入 baseline，
    // 后续增量同步仅导出真正的游戏厂商存档键（如 AliceSoft），绝不把只读 RTP 注册表误当成存档导出！
    let baseline_after_rtp_inject = RegistryBaseline {
        session_nonce: "nonce-rtp-baseline".to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_100,
        top_level_keys: vec!["Microsoft".to_string(), "Enterbrain".to_string()],
        wow6432_keys: vec!["Microsoft".to_string(), "Enterbrain".to_string()],
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    let diff = compute_diff_registry_keys(
        &baseline_after_rtp_inject,
        &[
            "Microsoft".to_string(),
            "Enterbrain".to_string(),
            "AliceSoft".to_string(),
        ],
        &["Enterbrain".to_string()],
    );
    assert_eq!(diff, vec![r"HKCU\Software\AliceSoft".to_string()]);
}

#[test]
fn t10_runtime_env_path_prepend_dedup_and_framework_roots() {
    let temp = TempSandboxDir::new("env-inject");
    let rt_root = temp.path().join("RuntimePack");

    std::fs::create_dir_all(rt_root.join("dx9_vcredist").join("x64")).unwrap();
    std::fs::create_dir_all(rt_root.join("dx9_vcredist").join("x86")).unwrap();
    std::fs::create_dir_all(rt_root.join("dotnet_xna")).unwrap();
    let java_home = rt_root.join("openjdk/jdk-21.0.5");
    std::fs::create_dir_all(java_home.join("bin")).unwrap();
    std::fs::create_dir_all(rt_root.join("openjdk/bin")).unwrap();
    std::fs::write(java_home.join("bin/java.exe"), []).unwrap();

    let env_inj = build_runtime_env_injection(
        &[
            RuntimeModuleId::VcRedistDx9,
            RuntimeModuleId::OpenAlSoft,
            RuntimeModuleId::DotNetXna,
            RuntimeModuleId::AdoptiumOpenJdk,
        ],
        &rt_root,
        None,
    );

    assert_eq!(env_inj.dotnet_root_x64, None);
    assert_eq!(env_inj.java_home.as_ref(), Some(&java_home));
    let logger = DebugLogger::new(temp.path().join("runtime.log"), None);
    let inherited = std::ffi::OsStr::new(r"C:\Windows\System32;C:\Windows");
    let mut cmd = std::process::Command::new("game.exe");
    env_inj.apply_for_arch(&mut cmd, None, Some(inherited), &logger);
    let path = cmd
        .get_envs()
        .find(|(key, _)| *key == "PATH")
        .unwrap()
        .1
        .unwrap();
    assert_eq!(
        std::env::split_paths(path).collect::<Vec<_>>(),
        [
            rt_root.join("dx9_vcredist").join("x64"),
            rt_root.join("dx9_vcredist").join("x86"),
            rt_root.join("dx9_vcredist"),
            java_home.join("bin"),
            PathBuf::from(r"C:\Windows\System32"),
            PathBuf::from(r"C:\Windows"),
        ]
    );

    let flat_root = rt_root.join("openjdk");
    std::fs::write(flat_root.join("bin/java.exe"), []).unwrap();
    let flat = build_runtime_env_injection(&[RuntimeModuleId::AdoptiumOpenJdk], &rt_root, None);
    let mut cmd = std::process::Command::new("java.exe");
    flat.apply_for_arch(&mut cmd, None, None, &logger);
    let path = cmd
        .get_envs()
        .find(|(key, _)| *key == "PATH")
        .unwrap()
        .1
        .unwrap();
    assert_eq!(
        std::env::split_paths(path).collect::<Vec<_>>(),
        [flat_root.join("bin")]
    );
    assert_eq!(flat.java_home, Some(flat_root));
}

#[derive(Default)]
struct MockRuntimeOps {
    registered_ax: Vec<(PathBuf, PathBuf)>,
    loaded_fonts: Vec<PathBuf>,
    hkcu_writes: Vec<(String, String, String)>,
    hklm_writes: Vec<(String, String, String)>,
}

impl RuntimeSystemOps for MockRuntimeOps {
    fn register_ax_filter(&mut self, regsvr32: &Path, ax_path: &Path) -> Result<(), String> {
        self.registered_ax
            .push((regsvr32.to_path_buf(), ax_path.to_path_buf()));
        Ok(())
    }

    fn load_session_font(&mut self, font_path: &Path) -> Result<u32, String> {
        self.loaded_fonts.push(font_path.to_path_buf());
        Ok(2)
    }

    fn write_hkcu_sz(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), String> {
        self.hkcu_writes
            .push((subkey.to_string(), name.to_string(), value.to_string()));
        Ok(())
    }

    fn write_hklm_sz(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), String> {
        self.hklm_writes
            .push((subkey.to_string(), name.to_string(), value.to_string()));
        Ok(())
    }
}

#[test]
fn t11_dual_phase_runtime_setup_with_mock_ops_zero_host_pollution() {
    let temp = TempSandboxDir::new("dual-phase-rt");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));

    let lav_dir = paths.runtime_dir.join("lav_filters");
    let fonts_dir = paths.runtime_dir.join("fonts");
    let vxace_dir = paths.runtime_dir.join(r"rpgmaker_rtp\vxace");
    let dx9_dir = paths.runtime_dir.join("dx9_vcredist");
    std::fs::create_dir_all(lav_dir.join("x86")).unwrap();
    std::fs::create_dir_all(&fonts_dir).unwrap();
    let vxace_resources = vxace_dir.join("RTP/Graphics");
    std::fs::create_dir_all(&vxace_resources).unwrap();
    std::fs::write(vxace_resources.join("Window.png"), []).unwrap();
    std::fs::create_dir_all(&dx9_dir).unwrap();

    write_pe_fixture(&lav_dir.join("LAVSplitter.ax"), 0x8664);
    write_pe_fixture(&lav_dir.join("x86/LAVVideo.ax"), 0x014c);
    write_pe_fixture(&lav_dir.join("LAVAudio.ax"), 0xaa64);
    std::fs::write(lav_dir.join("invalid.ax"), b"ax").unwrap();
    std::fs::write(fonts_dir.join("NotoSansJP.otf"), b"font").unwrap();

    let modules = vec![
        RuntimeModuleId::LavFilters,
        RuntimeModuleId::NotoCjkJpFonts,
        RuntimeModuleId::RpgMakerVxAceRtp,
        RuntimeModuleId::VcRedistDx9,
    ];

    let mut mock_ops = MockRuntimeOps::default();
    let mut summary = Default::default();
    setup_runtime_modules_with_ops(&modules, &paths, &logger, &mut mock_ops, &mut summary).unwrap();
    assert_eq!(
        mock_ops.registered_ax,
        [
            (
                PathBuf::from(r"C:\Windows\System32\regsvr32.exe"),
                lav_dir.join("LAVSplitter.ax")
            ),
            (
                PathBuf::from(r"C:\Windows\SysWOW64\regsvr32.exe"),
                lav_dir.join("x86/LAVVideo.ax")
            ),
        ]
    );
    let log = std::fs::read_to_string(&paths.debug_log_file).unwrap();
    assert!(log.contains("0xAA64"));
    assert!(log.contains("invalid.ax"));
    assert_eq!(mock_ops.hklm_writes.len(), 1);
    assert_eq!(mock_ops.hklm_writes[0].1, "RPGVXAce");
    assert_eq!(
        mock_ops.hklm_writes[0].2,
        vxace_dir.join("RTP").display().to_string()
    );

    let env_inj =
        prepare_session_runtime_with_ops(&modules, &paths, &logger, &mut mock_ops, &mut summary)
            .unwrap();
    assert_eq!(mock_ops.loaded_fonts.len(), 1);
    assert_eq!(mock_ops.hkcu_writes.len(), 1);
    assert_eq!(mock_ops.hkcu_writes[0].0, r"Software\Enterbrain\RGSS3\RTP");
    assert_eq!(mock_ops.hkcu_writes[0].1, "RPGVXAce");
    let mut cmd = std::process::Command::new("game.exe");
    env_inj.apply_for_arch(&mut cmd, None, None, &logger);
    let path = cmd
        .get_envs()
        .find(|(key, _)| *key == "PATH")
        .unwrap()
        .1
        .unwrap();
    assert_eq!(std::env::split_paths(path).collect::<Vec<_>>(), [dx9_dir]);
}

#[test]
fn t12_locale_emulator_japanese_xml_generation_and_fallback_launch() {
    let temp = TempSandboxDir::new("le-xml");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();

    std::fs::create_dir_all(&paths.game_dir).unwrap();
    let x86 = paths.game_dir.join("32 位游戏.exe");
    let x64 = paths.game_dir.join("64 位游戏.exe");
    let invalid = paths.game_dir.join("invalid.exe");
    write_pe_fixture(&x86, 0x014c);
    write_pe_fixture(&x64, 0x8664);
    std::fs::write(&invalid, b"not PE").unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));
    let args = [
        "".to_string(),
        r"带 空格\".to_string(),
        "带\"引号".to_string(),
    ];
    let build = |exe: &Path| {
        build_game_command(
            exe,
            &args,
            &paths.game_dir,
            true,
            PeArchitecture::from_file(exe).ok(),
            &paths,
            &logger,
        )
        .0
    };
    assert_eq!(build(&x86).get_program(), x86.as_os_str());

    let source = paths.runtime_dir.join("locale_emulator");
    std::fs::create_dir_all(source.join("licenses")).unwrap();
    for file in ["LEProc.exe", "LoaderDll.dll", "LocaleEmulator.dll"] {
        std::fs::write(source.join(file), file).unwrap();
    }
    std::fs::write(source.join("licenses/license.txt"), b"fixture").unwrap();
    let source_config = source.join("LEConfig.xml");
    std::fs::write(&source_config, "<LEConfig />").unwrap();
    let original_permissions = std::fs::metadata(&source_config).unwrap().permissions();
    let mut readonly = original_permissions.clone();
    readonly.set_readonly(true);
    std::fs::set_permissions(&source_config, readonly).unwrap();
    let command = build(&x86);
    std::fs::set_permissions(&source_config, original_permissions).unwrap();

    let program = Path::new(command.get_program());
    let local_dir = program.parent().unwrap();
    assert!(local_dir.starts_with(paths.user_profile_dir.join("AppData/Local/Temp")));
    assert_eq!(std::fs::read(program).unwrap(), b"LEProc.exe");
    assert_eq!(
        std::fs::read(local_dir.join("licenses/license.txt")).unwrap(),
        b"fixture"
    );
    assert_eq!(
        std::fs::read_to_string(&source_config).unwrap(),
        "<LEConfig />"
    );
    assert_eq!(command.get_current_dir(), Some(paths.game_dir.as_path()));
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        [
            std::ffi::OsStr::new("-runas"),
            std::ffi::OsStr::new("69725c98-9d88-467d-8662-2c9d7e048b91"),
            x86.as_os_str(),
            std::ffi::OsStr::new(r#""""#),
            std::ffi::OsStr::new(r#""带 空格\\""#),
            std::ffi::OsStr::new(r#"带\"引号"#),
        ]
    );
    let xml = std::fs::read_to_string(local_dir.join("LEConfig.xml")).unwrap();
    for field in [
        "<LEConfig>",
        "<Profiles>",
        "Guid=\"69725c98-9d88-467d-8662-2c9d7e048b91\"",
        "MainMenu=\"false\"",
        "<Parameter></Parameter>",
        "<Location>ja-JP</Location>",
        "<CodePage>932</CodePage>",
        "<LocaleID>1041</LocaleID>",
        "<Timezone>Tokyo Standard Time</Timezone>",
        "<RunAsAdmin>false</RunAsAdmin>",
        "<RunWithSuspend>false</RunWithSuspend>",
    ] {
        assert!(xml.contains(field), "配置缺少 {field}");
    }

    // 旧版额外附带的库仍应随整棵目录一起复制。
    let legacy = "LECommonLibrary.dll";
    std::fs::write(source.join(legacy), b"legacy").unwrap();
    let legacy_command = build(&x86);
    let legacy_copy = Path::new(legacy_command.get_program()).with_file_name(legacy);
    assert_eq!(std::fs::read(legacy_copy).unwrap(), b"legacy");

    for native in [&x64, &invalid] {
        let command = build(native);
        assert_eq!(command.get_program(), native.as_os_str());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            args.iter().map(std::ffi::OsStr::new).collect::<Vec<_>>()
        );
    }
    let mut blocked = paths.clone();
    blocked.user_profile_dir = temp.path().join("blocked");
    std::fs::create_dir_all(blocked.user_profile_dir.join("AppData/Local")).unwrap();
    std::fs::write(blocked.user_profile_dir.join("AppData/Local/Temp"), []).unwrap();
    let command = build_game_command(
        &x86,
        &args,
        &paths.game_dir,
        true,
        Some(PeArchitecture::X86),
        &blocked,
        &logger,
    )
    .0;
    assert_eq!(command.get_program(), x86.as_os_str());

    std::fs::remove_file(source.join("LoaderDll.dll")).unwrap();
    assert_eq!(build(&x86).get_program(), x86.as_os_str());
    let log = std::fs::read_to_string(&paths.debug_log_file).unwrap();
    for detail in [
        "LEProc.exe",
        "LoaderDll.dll",
        "不支持 64 位",
        "无法识别游戏的 PE 位数",
        "创建归拢目录",
        "已回退为原生直启",
    ] {
        assert!(log.contains(detail), "日志缺少 {detail}");
    }
}

#[test]
fn archive_format_hint_precedes_input_and_disables_tar_fallback() {
    let temp = TempSandboxDir::new("archive-format");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    std::fs::create_dir_all(&paths.input_dir).unwrap();
    let archive = paths.input_dir.join("改名归档.zip");
    std::fs::write(&archive, b"Rar!\x1a\x07\x00rest").unwrap();
    let build = |tool: &str, hint| {
        seven_zip_command(
            Path::new(tool),
            &archive,
            &paths.game_dir,
            Some("密码"),
            hint,
            0,
            false,
        )
    };
    // 运行库为空，指定格式时必须在启动任何工具之前拒绝回退。
    let rejected = |hint: &str| {
        spawn_target_action(
            &LaunchAction::ExtractArchive {
                archive_sandbox_path: archive.display().to_string(),
                password: None,
                password_file: None,
                output_sandbox_dir: paths.game_dir.display().to_string(),
                is_multi_part: false,
                format_hint: Some(hint.into()),
                payload_offset: None,
                payload_length: None,
            },
            &paths,
            &RuntimeEnvInjection::default(),
            &logger,
        )
        .unwrap_err()
    };
    for hint in galvault_core::ALLOWED_ARCHIVE_FORMAT_HINTS {
        for tool in ["7z.exe", "7za.exe"] {
            let cmd = build(tool, Some(hint)).unwrap();
            let args = cmd.get_args().collect::<Vec<_>>();
            assert_eq!(args.len(), 7);
            assert_eq!(args[3], "-p\"密码\"");
            assert_eq!(args[4], format!("-t{hint}").as_str());
            assert_eq!(args[5], "--");
            assert_eq!(args[6], archive.as_os_str());
        }
        assert_eq!(rejected(hint), ERR_SEVEN_ZIP_REQUIRED);
    }
    let plain = build("7z.exe", None).unwrap();
    assert_eq!(plain.get_args().nth(4).unwrap(), "--");
    for (name, bytes, expected_flag) in [
        ("伪装RAR4.mp4", b"Rar!\x1a\x07\x00rest".as_slice(), "-trar"),
        (
            "伪装RAR5.删",
            b"Rar!\x1a\x07\x01\x00rest".as_slice(),
            "-trar5",
        ),
    ] {
        let disguised = paths.input_dir.join(name);
        std::fs::write(&disguised, bytes).unwrap();
        let cmd = seven_zip_command(
            Path::new("7z.exe"),
            &disguised,
            &paths.game_dir,
            Some("密码"),
            Some("rar"),
            0,
            false,
        )
        .unwrap();
        let args = cmd.get_args().collect::<Vec<_>>();
        assert_eq!(args[4], expected_flag, "{name}");
        assert_eq!(args[5], "--");
        assert_eq!(args[6], disguised.as_os_str());
    }
    for hint in ["", "ZIP", "rar5", "-t7z", "rar -o外部", "iso\n"] {
        assert!(
            build("7za.exe", Some(hint))
                .unwrap_err()
                .contains("format_hint")
        );
        assert!(rejected(hint).contains("format_hint"));
    }
}

#[test]
fn t13_extract_archive_candidates_ranking_and_seven_zip_guards() {
    let temp = TempSandboxDir::new("extract-archive");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));

    let input_dir = temp.path().join("Input");
    std::fs::create_dir_all(&input_dir).unwrap();
    std::fs::create_dir_all(&paths.game_dir).unwrap();

    // 1. 当 RuntimePack\7zip 未安装时，尝试解压 .7z 或带密码 .zip 必须立即返回清晰中文提示
    let fake_7z = input_dir.join("sample.7z");
    std::fs::write(&fake_7z, b"7z-stub").unwrap();
    let err_7z = spawn_target_action(
        &LaunchAction::ExtractArchive {
            archive_sandbox_path: fake_7z.to_string_lossy().into_owned(),
            is_multi_part: false,
            format_hint: None,
            payload_offset: None,
            payload_length: None,
            password: None,
            password_file: None,
            output_sandbox_dir: paths.game_dir.to_string_lossy().into_owned(),
        },
        &paths,
        &RuntimeEnvInjection::default(),
        &logger,
    )
    .expect_err("缺失 7-Zip 时解压 .7z 必须拒绝并提示安装 7-Zip");
    assert_eq!(err_7z, ERR_SEVEN_ZIP_REQUIRED);

    let fake_enc_zip = input_dir.join("encrypted.zip");
    std::fs::write(&fake_enc_zip, b"PK-stub").unwrap();
    std::fs::create_dir_all(&paths.spec_dir).unwrap();
    let password_path = paths
        .spec_dir
        .join(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME);
    std::fs::write(&password_path, "gal123").unwrap();
    let err_enc_zip = spawn_target_action(
        &LaunchAction::ExtractArchive {
            archive_sandbox_path: fake_enc_zip.to_string_lossy().into_owned(),
            is_multi_part: false,
            format_hint: None,
            payload_offset: None,
            payload_length: None,
            password: None,
            password_file: Some(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME.into()),
            output_sandbox_dir: paths.game_dir.to_string_lossy().into_owned(),
        },
        &paths,
        &RuntimeEnvInjection::default(),
        &logger,
    )
    .expect_err("缺失 7-Zip 时解压带密码 .zip 必须拒绝并提示安装 7-Zip");
    assert_eq!(err_enc_zip, ERR_SEVEN_ZIP_REQUIRED);

    // 沙盒独立拒绝绕过宿主机校验的密码，且错误不包含密码原文。
    for password in ["隐私\"值", "隐私\n值", "隐私\0值", "隐私\t值"] {
        std::fs::write(&password_path, password).unwrap();
        let error = spawn_target_action(
            &LaunchAction::ExtractArchive {
                archive_sandbox_path: fake_enc_zip.to_string_lossy().into_owned(),
                is_multi_part: false,
                format_hint: None,
                payload_offset: None,
                payload_length: None,
                password: None,
                password_file: Some(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME.into()),
                output_sandbox_dir: paths.game_dir.to_string_lossy().into_owned(),
            },
            &paths,
            &RuntimeEnvInjection::default(),
            &logger,
        )
        .unwrap_err();
        assert!(error.contains("双引号或控制字符"));
        assert!(!error.contains("隐私"));
    }

    // 2. 验证无密码 .zip 在缺失 7-Zip 时可回退调用系统内置 tar.exe 成功解压，并测试损坏包返回 Failed 中文错误
    let corrupt_zip = input_dir.join("corrupted.zip");
    std::fs::write(&corrupt_zip, b"not-a-valid-zip-stream").unwrap();
    let corrupt_spec = LaunchSpec {
        spec_version: 1,
        session_nonce: "nonce-corrupt-zip".to_string(),
        game_id: "corrupt_test".to_string(),
        action: LaunchAction::ExtractArchive {
            archive_sandbox_path: corrupt_zip.to_string_lossy().into_owned(),
            is_multi_part: false,
            format_hint: None,
            payload_offset: None,
            payload_length: None,
            password: None,
            password_file: None,
            output_sandbox_dir: paths.game_dir.to_string_lossy().into_owned(),
        },
        runtime_modules: Vec::new(),
        registry_sync_interval_secs: 30,
        launch_args: Vec::new(),
        override_exe_relative_path: None,
        capture_screenshots: false,
        auto_hide_taskbar: false,
    };
    let dummy_baseline = RegistryBaseline {
        session_nonce: "nonce-corrupt-zip".to_string(),
        history_imported: true,
        captured_at_ms: 1,
        top_level_keys: Vec::new(),
        wow6432_keys: Vec::new(),
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    let mut fail_receipt = new_receipt("nonce-corrupt-zip", AgentPhase::LaunchGame, now_epoch_ms());
    let extract_err = crate::launcher::launch_and_monitor_action(
        &paths.launch_spec_file,
        &corrupt_spec,
        &paths,
        &RuntimeEnvInjection::default(),
        &dummy_baseline,
        &LockedAppDataSnapshot::default(),
        &mut fail_receipt,
        None,
        &logger,
    )
    .expect_err("损坏或密码错误的归档返回非 0 退出码时必须报错");
    assert!(extract_err.contains("tar.exe 解压失败"));
    assert!(fail_receipt.exit_code.is_some_and(|c| c != 0));
    assert!(extract_err.contains(&format!("退出码 {}", fail_receipt.exit_code.unwrap())));

    // 3. 验证 locate_seven_zip_cli 兼容 7z.exe 与 7za.exe
    let seven_dir = paths.runtime_dir.join("7zip");
    std::fs::create_dir_all(&seven_dir).unwrap();
    std::fs::write(seven_dir.join("7za.exe"), b"stub-7za").unwrap();
    assert_eq!(
        locate_seven_zip_cli(&paths.runtime_dir),
        Some(seven_dir.join("7za.exe"))
    );
    std::fs::write(seven_dir.join("7z.exe"), b"stub-7z").unwrap();
    assert_eq!(
        locate_seven_zip_cli(&paths.runtime_dir),
        Some(seven_dir.join("7z.exe"))
    );

    // 4. 验证唯一顶层包裹目录保留相对路径、扫描深度 <= 4，且将 unins*.exe / UnityCrashHandler*.exe 排后
    let wrapper = paths.game_dir.join("StellaEcho");
    std::fs::create_dir_all(wrapper.join("bin").join("win64")).unwrap();
    std::fs::write(wrapper.join("unins000.exe"), b"u").unwrap();
    std::fs::write(wrapper.join("UnityCrashHandler64.exe"), b"c").unwrap();
    std::fs::write(wrapper.join("Config.exe"), b"cfg").unwrap();
    std::fs::write(wrapper.join("StellaEcho.exe"), b"main").unwrap();
    std::fs::write(
        wrapper.join("bin").join("win64").join("HelperSub.exe"),
        b"s",
    )
    .unwrap();

    let candidates = collect_candidate_executables_in_dir(&paths.game_dir).unwrap();
    assert_eq!(
        candidates,
        vec![
            r"StellaEcho\StellaEcho.exe".to_string(),
            r"StellaEcho\bin\win64\HelperSub.exe".to_string(),
            r"StellaEcho\Config.exe".to_string(),
            r"StellaEcho\unins000.exe".to_string(),
            r"StellaEcho\UnityCrashHandler64.exe".to_string(),
        ]
    );
}

#[test]
fn installer_collects_from_a_newly_created_watch_root() {
    use std::fs;
    let temp = TempSandboxDir::new("installer-new-root");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    fs::create_dir(&paths.game_dir).unwrap();
    let dirs = &paths.installer_watch_dirs;
    let programs = paths.user_profile_dir.join(r"AppData\Local\Programs");
    assert!(dirs.contains(&programs) && !programs.try_exists().unwrap());
    let baseline = capture_installer_watch_baseline(dirs);
    fs::create_dir_all(programs.join("Fresh")).unwrap();
    fs::write(programs.join(r"Fresh\Game.exe"), b"game").unwrap();
    assert_eq!(
        consolidate_installer_external_dirs(&paths.game_dir, dirs, &baseline, &logger).unwrap(),
        1
    );
    assert_eq!(
        fs::read(paths.game_dir.join(r"Fresh\Game.exe")).unwrap(),
        b"game"
    );
}

#[test]
fn installer_rejects_a_new_junction_in_place_of_an_absent_root() {
    use std::fs;
    let temp = TempSandboxDir::new("installer-junction");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    fs::create_dir(&paths.game_dir).unwrap();
    let dirs = [temp.path().join("Programs")];
    let baseline = capture_installer_watch_baseline(&dirs);
    let outside = temp.path().join("Other");
    fs::create_dir_all(outside.join("Existing")).unwrap();
    fs::write(outside.join(r"Existing\Game.exe"), b"game").unwrap();
    create_directory_junction(&dirs[0], &outside).unwrap();
    assert!(
        consolidate_installer_external_dirs(&paths.game_dir, &dirs, &baseline, &logger).is_err()
    );
    assert!(!paths.game_dir.join("Existing").exists());
}

#[test]
fn installer_never_collects_from_an_unknown_baseline() {
    use std::fs;
    let temp = TempSandboxDir::new("installer-unknown");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let dirs = [temp.path().join("Unreadable"), temp.path().join("Known")];
    fs::create_dir(&paths.game_dir).unwrap();
    fs::write(&dirs[0], []).unwrap();
    fs::create_dir(&dirs[1]).unwrap();
    let baseline = capture_installer_watch_baseline(&dirs);
    fs::remove_file(&dirs[0]).unwrap();
    fs::create_dir_all(dirs[0].join("Existing")).unwrap();
    fs::write(dirs[0].join(r"Existing\Old.exe"), b"old").unwrap();
    fs::create_dir(dirs[1].join("Fresh")).unwrap();
    fs::write(dirs[1].join(r"Fresh\New.exe"), b"new").unwrap();
    let err = consolidate_installer_external_dirs(&paths.game_dir, &dirs, &baseline, &logger)
        .unwrap_err();
    assert!(
        err.contains("基线未知") && err.contains("归拢不完整"),
        "{err}"
    );
    assert!(!paths.game_dir.join("Existing").exists());
    assert_eq!(
        fs::read(paths.game_dir.join(r"Fresh\New.exe")).unwrap(),
        b"new"
    );
    assert_eq!(fs::read(dirs[0].join(r"Existing\Old.exe")).unwrap(), b"old");
}

#[test]
fn installer_rejects_case_insensitive_destination_conflicts_before_copy() {
    use std::fs;
    let temp = TempSandboxDir::new("installer-collision");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let dirs = [temp.path().join("A"), temp.path().join("B")];
    fs::create_dir(&paths.game_dir).unwrap();
    for dir in &dirs {
        fs::create_dir(dir).unwrap();
    }
    let baseline = capture_installer_watch_baseline(&dirs);
    let sources = [dirs[0].join("Game"), dirs[1].join("game")];
    for (i, src) in sources.iter().enumerate() {
        fs::create_dir(src).unwrap();
        fs::write(src.join("Start.exe"), [i as u8]).unwrap();
    }
    let err = consolidate_installer_external_dirs(&paths.game_dir, &dirs, &baseline, &logger)
        .unwrap_err();
    assert!(err.contains("目标目录冲突"), "{err}");
    assert!(fs::read_dir(&paths.game_dir).unwrap().next().is_none());
    for (i, src) in sources.iter().enumerate() {
        assert_eq!(fs::read(src.join("Start.exe")).unwrap(), [i as u8]);
    }
}

#[test]
fn installer_reports_nested_io_failure_even_with_an_executable() {
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    let temp = TempSandboxDir::new("installer-io");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let dirs = [temp.path().join("Watch")];
    fs::create_dir(&paths.game_dir).unwrap();
    fs::create_dir(&dirs[0]).unwrap();
    let baseline = capture_installer_watch_baseline(&dirs);
    let game = dirs[0].join("Vendor");
    fs::create_dir_all(game.join("Data")).unwrap();
    fs::write(game.join("Game.exe"), b"game").unwrap();
    let asset = game.join(r"Data\locked.pak");
    fs::write(&asset, b"asset").unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&asset)
        .unwrap();
    let err = consolidate_installer_external_dirs(&paths.game_dir, &dirs, &baseline, &logger)
        .unwrap_err();
    assert!(err.contains("locked.pak"), "{err}");
    drop(lock);
    assert_eq!(fs::read(asset).unwrap(), b"asset");
    assert_eq!(fs::read(game.join("Game.exe")).unwrap(), b"game");
}

#[test]
fn t14_run_installer_external_program_files_consolidation() {
    let temp = TempSandboxDir::new("installer-consolidate");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    std::fs::create_dir_all(&paths.game_dir).unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));

    let fake_pf = temp.path().join("ProgramFiles");
    std::fs::create_dir_all(fake_pf.join("Windows Defender")).unwrap();

    // 启动安装向导前记录监控目录快照
    let watch_baseline = capture_installer_watch_baseline(&paths.installer_watch_dirs);

    // 模拟安装向导默认把游戏装到了 ProgramFiles\Leaf\WhiteAlbum2 而非 C:\GalVault\Game
    let installed_dir = fake_pf.join("Leaf").join("WhiteAlbum2");
    std::fs::create_dir_all(&installed_dir).unwrap();
    std::fs::write(installed_dir.join("WA2.exe"), b"game-bin").unwrap();
    std::fs::write(installed_dir.join("unins000.exe"), b"uninst").unwrap();
    std::fs::write(installed_dir.join("data.pak"), b"assets").unwrap();
    std::fs::create_dir(installed_dir.join("SaveData")).unwrap();
    std::fs::create_dir_all(installed_dir.join(r"Config\Saves\Slots")).unwrap();

    let moved_count = consolidate_installer_external_dirs(
        &paths.game_dir,
        &paths.installer_watch_dirs,
        &watch_baseline,
        &logger,
    )
    .expect("归拢外部新增安装目录应成功");
    assert_eq!(moved_count, 1);

    let candidates = collect_candidate_executables_in_dir(&paths.game_dir).unwrap();
    assert_eq!(
        candidates,
        vec![
            r"Leaf\WhiteAlbum2\WA2.exe".to_string(),
            r"Leaf\WhiteAlbum2\unins000.exe".to_string(),
        ]
    );
    assert!(
        paths
            .game_dir
            .join("Leaf")
            .join("WhiteAlbum2")
            .join("data.pak")
            .is_file()
    );
    let copied = paths.game_dir.join(r"Leaf\WhiteAlbum2");
    for empty in ["SaveData", r"Config\Saves\Slots"] {
        assert!(
            std::fs::read_dir(copied.join(empty))
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[test]
fn t15_dual_arch_x86_x64_env_injection_dotnet_root_x86_and_stage_system_dlls() {
    let temp = TempSandboxDir::new("dual-arch-x86-x64");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::SystemSetup));

    // 1. 构造 x86 + x64 双架构 RuntimePack 挂载树
    let rt_root = &paths.runtime_dir;
    let dx9_x64 = rt_root.join("dx9_vcredist").join("x64");
    let dx9_x86 = rt_root.join("dx9_vcredist").join("x86");
    let dx9_bin = rt_root.join("dx9_vcredist").join("bin");
    let dotnet_root = rt_root.join("dotnet_xna");
    let dotnet_x86 = dotnet_root.join("x86");
    let oal_x64 = rt_root.join("openal_soft").join("x64");
    let oal_x86 = rt_root.join("openal_soft").join("x86");

    for dir in [
        &dx9_x64,
        &dx9_x86,
        &dx9_bin,
        &dotnet_x86,
        &oal_x64,
        &oal_x86,
    ] {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::write(dotnet_root.join("dotnet.exe"), []).unwrap();
    std::fs::write(dotnet_x86.join("dotnet.exe"), []).unwrap();
    write_pe_fixture(&oal_x64.join("OpenAL32.dll"), 0x8664);
    write_pe_fixture(&oal_x86.join("OpenAL32.dll"), 0x014c);
    write_pe_fixture(&rt_root.join("openal_soft/OpenAL32.dll"), 0x8664);
    std::fs::write(dx9_x86.join("d3dx9_43.dll"), b"x86-d3dx9").unwrap();
    std::fs::write(dx9_x86.join("kernel32.dll"), b"should-not-overwrite").unwrap();
    std::fs::write(dx9_x86.join("readme.txt"), b"ignore-non-dll").unwrap();
    std::fs::write(dx9_x64.join("vcruntime140.dll"), b"x64-vcruntime").unwrap();

    let modules = vec![
        RuntimeModuleId::VcRedistDx9,
        RuntimeModuleId::DotNetXna,
        RuntimeModuleId::OpenAlSoft,
    ];
    let env_inj = build_runtime_env_injection(&modules, rt_root, None);

    assert_eq!(env_inj.dotnet_root_x64, Some(dotnet_root.clone()));
    assert_eq!(env_inj.dotnet_root_x86, Some(dotnet_x86.clone()));
    let target = temp.path().join("Game.exe");
    let inherited_path = std::ffi::OsStr::new(r"C:\Windows\System32");
    for (machine, dx9, selected) in [
        (0x014c, vec![dx9_x86.clone()], Some((&oal_x86, &dotnet_x86))),
        (
            0x8664,
            vec![dx9_x64.clone()],
            Some((&oal_x64, &dotnet_root)),
        ),
        (0xaa64, vec![dx9_x64.clone(), dx9_x86.clone()], None),
    ] {
        write_pe_fixture(&target, machine);
        let mut cmd = std::process::Command::new(&target);
        env_inj.apply_for_target(&mut cmd, &target, Some(inherited_path), &logger);
        let env_map: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            env_map[std::ffi::OsStr::new("DOTNET_ROOT_X64")],
            Some(dotnet_root.as_os_str())
        );
        assert_eq!(
            env_map[std::ffi::OsStr::new("DOTNET_ROOT_X86")],
            Some(dotnet_x86.as_os_str())
        );
        let mut expected = dx9;
        expected.extend([dx9_bin.clone(), rt_root.join("dx9_vcredist")]);
        if let Some((openal, dotnet)) = selected {
            expected.extend([openal.clone(), dotnet.clone()]);
            assert_eq!(
                env_map[std::ffi::OsStr::new("DOTNET_ROOT")],
                Some(dotnet.as_os_str())
            );
        } else {
            assert!(!env_map.contains_key(std::ffi::OsStr::new("DOTNET_ROOT")));
        }
        expected.push(PathBuf::from(inherited_path));
        let injected = std::env::split_paths(env_map[std::ffi::OsStr::new("PATH")].unwrap())
            .collect::<Vec<_>>();
        assert_eq!(injected, expected);
    }
    let x86_only_root = rt_root.join("dotnet_xna/dotnet.exe");
    std::fs::remove_file(x86_only_root).unwrap();
    let x86_only = build_runtime_env_injection(&[RuntimeModuleId::DotNetXna], rt_root, None);
    assert_eq!(x86_only.dotnet_root_x64, None);
    assert_eq!(x86_only.dotnet_root_x86.as_ref(), Some(&dotnet_x86));

    // 3. 验证 system-setup 阶段触发 stage_system_dlls 替身（绝不触碰宿主机 C:\Windows）及缺库补齐算法
    #[derive(Default)]
    struct StageRecordingOps {
        staged_calls: Vec<(PathBuf, PathBuf)>,
        openal_calls: Vec<(PathBuf, PeArchitecture)>,
    }
    impl RuntimeSystemOps for StageRecordingOps {
        fn register_ax_filter(&mut self, _: &Path, _: &Path) -> Result<(), String> {
            Ok(())
        }
        fn load_session_font(&mut self, _: &Path) -> Result<u32, String> {
            Ok(1)
        }
        fn write_hkcu_sz(&mut self, _: &str, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn write_hklm_sz(&mut self, _: &str, _: &str, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn stage_system_dlls(
            &mut self,
            x86_dir: &Path,
            x64_dir: &Path,
        ) -> Result<(usize, usize), String> {
            self.staged_calls
                .push((x86_dir.to_path_buf(), x64_dir.to_path_buf()));
            Ok((1, 1))
        }
        fn stage_openal_dll(
            &mut self,
            source: &Path,
            arch: PeArchitecture,
        ) -> Result<bool, String> {
            self.openal_calls.push((source.to_path_buf(), arch));
            Ok(true)
        }
    }

    let mut stage_ops = StageRecordingOps::default();
    let mut summary = Default::default();
    setup_runtime_modules_with_ops(&modules, &paths, &logger, &mut stage_ops, &mut summary)
        .unwrap();
    assert_eq!(stage_ops.staged_calls, vec![(dx9_x86.clone(), dx9_x64)]);
    assert_eq!(
        stage_ops.openal_calls,
        [
            (oal_x86.join("OpenAL32.dll"), PeArchitecture::X86),
            (oal_x64.join("OpenAL32.dll"), PeArchitecture::X64),
        ]
    );
    write_pe_fixture(&oal_x86.join("OpenAL32.dll"), 0x8664);
    stage_ops.openal_calls.clear();
    setup_runtime_modules_with_ops(
        &[RuntimeModuleId::OpenAlSoft],
        &paths,
        &logger,
        &mut stage_ops,
        &mut summary,
    )
    .unwrap();
    assert_eq!(
        stage_ops.openal_calls,
        [(oal_x64.join("OpenAL32.dll"), PeArchitecture::X64)]
    );
    write_pe_fixture(&target, 0x014c);
    let openal_only = build_runtime_env_injection(&[RuntimeModuleId::OpenAlSoft], rt_root, None);
    let mut cmd = std::process::Command::new(&target);
    openal_only.apply_for_target(&mut cmd, &target, Some(inherited_path), &logger);
    assert!(cmd.get_envs().all(|(name, _)| name != "PATH"));

    // 验证 copy_missing_dlls_to_dir：仅复制尚不存在的 .dll，绝不覆盖已存在同名系统 DLL，忽略非 .dll
    let fake_syswow64 = temp.path().join("FakeSysWOW64");
    std::fs::create_dir_all(&fake_syswow64).unwrap();
    std::fs::write(fake_syswow64.join("kernel32.dll"), b"original-system-dll").unwrap();

    let copied = copy_missing_dlls_to_dir(&dx9_x86, &fake_syswow64).unwrap();
    assert_eq!(copied, 1);
    assert_eq!(
        std::fs::read(fake_syswow64.join("d3dx9_43.dll")).unwrap(),
        b"x86-d3dx9"
    );
    assert_eq!(
        std::fs::read(fake_syswow64.join("kernel32.dll")).unwrap(),
        b"original-system-dll",
        "已存在的同名系统 DLL 严禁被覆盖"
    );
    assert!(!fake_syswow64.join("readme.txt").exists());
}

struct MockRegistrySyncOps {
    top_keys: Vec<String>,
    top_after_export: Option<Vec<String>>,
    wow64_keys: Vec<String>,
    enterbrain_children: std::collections::HashMap<String, Vec<String>>,
    import_fail_message: Option<String>,
    malformed_export_key: Option<String>,
    /// 模拟 `reg.exe export` 返回非零退出码（`Ok(false)`）的子键路径列表（大小写不敏感）。
    export_nonzero_keys: Vec<String>,
    /// 模拟已从注册表消失的子键路径列表（`reg_key_exists` 返回 `Ok(false)`）；其余默认返回 `Ok(true)`。
    vanished_keys: Vec<String>,
    /// 模拟 `reg_key_exists` 自身报错（如权限受限）。
    exists_check_error: Option<String>,
    probed_keys: std::sync::Mutex<Vec<String>>,
    export_paths: std::sync::Mutex<Vec<PathBuf>>,
    expected_archive_before_export: Option<(PathBuf, Vec<u8>)>,
    publish_during_export: Option<(PathBuf, String)>,
    imported_text: std::sync::Mutex<String>,
    import_calls: AtomicUsize,
    export_calls: AtomicUsize,
}

impl MockRegistrySyncOps {
    fn new(top_keys: Vec<String>, wow64_keys: Vec<String>) -> Self {
        Self {
            top_keys,
            top_after_export: None,
            wow64_keys,
            enterbrain_children: std::collections::HashMap::new(),
            import_fail_message: None,
            malformed_export_key: None,
            export_nonzero_keys: Vec::new(),
            vanished_keys: Vec::new(),
            exists_check_error: None,
            probed_keys: std::sync::Mutex::new(Vec::new()),
            export_paths: std::sync::Mutex::new(Vec::new()),
            expected_archive_before_export: None,
            publish_during_export: None,
            imported_text: std::sync::Mutex::default(),
            import_calls: AtomicUsize::new(0),
            export_calls: AtomicUsize::new(0),
        }
    }
}

impl RegistrySyncOps for MockRegistrySyncOps {
    fn enum_subkeys(&self, subkey_path: &str) -> Result<Vec<String>, String> {
        if subkey_path.eq_ignore_ascii_case("Software") {
            if self.export_calls.load(Ordering::SeqCst) > 0
                && let Some(keys) = &self.top_after_export
            {
                return Ok(keys.clone());
            }
            Ok(self.top_keys.clone())
        } else if subkey_path.eq_ignore_ascii_case(r"Software\Wow6432Node") {
            Ok(self.wow64_keys.clone())
        } else {
            Ok(self
                .enterbrain_children
                .get(subkey_path)
                .cloned()
                .unwrap_or_default())
        }
    }

    fn import_reg_file(&self, reg_file: &Path) -> Result<(), String> {
        *self.imported_text.lock().unwrap() =
            decode_utf16le_with_bom(&std::fs::read(reg_file).unwrap());
        self.import_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(err) = &self.import_fail_message {
            return Err(err.clone());
        }
        Ok(())
    }

    fn reg_key_exists(&self, key_path: &str) -> Result<bool, String> {
        self.probed_keys.lock().unwrap().push(key_path.to_string());
        if let Some(err) = &self.exists_check_error {
            return Err(err.clone());
        }
        let vanished = self
            .vanished_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(key_path));
        Ok(!vanished)
    }

    fn export_reg_key(
        &self,
        key_path: &str,
        part_path: &Path,
        _logger: &DebugLogger,
    ) -> Result<bool, String> {
        self.export_calls.fetch_add(1, Ordering::SeqCst);
        self.export_paths.lock().unwrap().push(part_path.to_owned());
        if let Some((path, expected)) = &self.expected_archive_before_export {
            assert_eq!(&std::fs::read(path).unwrap(), expected);
        }
        if let Some((signal, next)) = &self.publish_during_export {
            assert!(!signal.try_exists().unwrap(), "开始导出前应已认领旧信号");
            write_bytes_atomic(signal, next.as_bytes()).unwrap();
        }
        assert_eq!(
            part_path.extension().and_then(|ext| ext.to_str()),
            Some("reg")
        );
        if self.malformed_export_key.as_deref() == Some(key_path) {
            std::fs::write(part_path, []).unwrap();
            return Ok(true);
        }
        if self
            .export_nonzero_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(key_path))
        {
            return Ok(false);
        }
        let reg_body = format!(
            "Windows Registry Editor Version 5.00\r\n\r\n[{}]\r\n\"Synced\"=\"ok\"\r\n\r\n",
            key_path.replace("HKCU\\", "HKEY_CURRENT_USER\\")
        );
        std::fs::write(part_path, encode_utf16le_with_bom(&reg_body))
            .map_err(|e| format!("写入模拟导出片段失败：{}", e))?;
        Ok(true)
    }
}

fn write_test_spec(paths: &AgentPaths, session_nonce: &str, game_id: &str) {
    std::fs::create_dir_all(&paths.spec_dir).unwrap();
    let spec = LaunchSpec::new(
        session_nonce,
        game_id,
        LaunchAction::run_game(r"Game.exe", false),
        Vec::new(),
    );
    std::fs::write(
        &paths.launch_spec_file,
        serde_json::to_vec_pretty(&spec).unwrap(),
    )
    .unwrap();
}

fn unique_test_mutex_name(label: &str) -> String {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        r"Local\GalVaultAgentUtMutex-{}-{}-{}",
        label,
        std::process::id(),
        seq
    )
}

#[test]
fn patch_phases_write_temporary_receipts_without_creating_profile() {
    let temp = TempSandboxDir::new("patch-spec");
    let paths = AgentPaths::for_isolated_root(temp.path());
    std::fs::create_dir_all(&paths.spec_dir).unwrap();
    std::fs::create_dir_all(&paths.game_dir).unwrap();
    let status_path = paths
        .sandbox_root
        .join(paths::PATCH_STATUS_DIR_NAME)
        .join(galvault_core::AGENT_STATUS_FILENAME);
    for action in [
        LaunchAction::PatchArchive {
            archive_relative_path: "patch.zip".into(),
            password: None,
            password_file: None,
        },
        LaunchAction::PatchInstaller {
            installer_relative_path: "setup.exe".into(),
            installer_args: Vec::new(),
        },
        LaunchAction::PatchArchive {
            archive_relative_path: r"..\Profile\save.zip".into(),
            password: None,
            password_file: None,
        },
    ] {
        let mut spec = LaunchSpec::new(
            "patch-session",
            "patch_game",
            action,
            RuntimeModuleId::ALL.to_vec(),
        );
        spec.capture_screenshots = true;
        let valid = spec.validate().is_ok();
        std::fs::write(&paths.launch_spec_file, serde_json::to_vec(&spec).unwrap()).unwrap();
        let invoke = |phase| {
            run_agent(
                &CliOptions {
                    phase,
                    spec_path: paths.launch_spec_file.clone(),
                    token: None,
                },
                &paths,
            )
        };
        let load = || {
            read_json_limited::<AgentStatusReceipt>(
                &status_path,
                MAX_AGENT_STATUS_BYTES,
                "读取补丁回执",
            )
            .unwrap()
        };
        if valid {
            assert_eq!(invoke(AgentPhase::SystemSetup), Ok(0));
            assert_eq!(load().state, AgentLifecycleState::SystemReady);
            assert_eq!(invoke(AgentPhase::LaunchGame), Ok(1));
        } else {
            assert!(invoke(AgentPhase::LaunchGame).is_err());
        }
        let failed = load();
        assert_eq!(failed.state, AgentLifecycleState::Failed);
        assert!(failed.matches_session("patch-session"));
        assert_eq!(failed.exit_code, Some(1));
        let diagnostics = failed.diagnostics.unwrap();
        assert_eq!(diagnostics.exit_code, None);
        assert_eq!(diagnostics.registry_keys_captured, 0);
        assert_eq!(diagnostics.screenshots_synced_count, 0);
        assert!(invoke(AgentPhase::FlushNow).is_err());
        assert!(!paths.profile_dir.exists());
        assert!(!paths.user_profile_dir.exists());
    }
}

#[test]
fn t16_readonly_spec_paths_limited_read_and_oversize_rejection() {
    let prod_paths = AgentPaths::sandbox_default();
    assert_eq!(prod_paths.spec_dir, PathBuf::from(GUEST_SPEC_DIR));
    assert_eq!(
        prod_paths.launch_spec_file,
        PathBuf::from(SANDBOX_LAUNCH_SPEC_PATH)
    );
    assert_eq!(
        prod_paths.launch_spec_file,
        PathBuf::from(r"C:\GalVault\Spec\launch_spec.json")
    );
    assert_eq!(
        prod_paths.flush_ack_file,
        PathBuf::from(SANDBOX_FLUSH_ACK_PATH)
    );
    assert_eq!(
        prod_paths.flush_ack_file,
        PathBuf::from(r"C:\GalVault\Profile\flush_ack.json")
    );

    let temp = TempSandboxDir::new("spec-limited");
    let paths = AgentPaths::for_isolated_root(temp.path());
    assert_eq!(
        paths.flush_ack_file,
        paths.profile_dir.join(FLUSH_ACK_FILENAME)
    );

    // 1. 合法只读清单限量读取成功
    write_test_spec(&paths, "nonce-spec-ok", "wa2_spec");
    let spec = load_and_validate_spec(&paths.launch_spec_file).expect("合法清单应通过读取校验");
    assert_eq!(spec.session_nonce, "nonce-spec-ok");

    // 2. 超过 MAX_AGENT_STATUS_BYTES (256 KiB) 的恶意超大清单必须被 read_json_limited 拒绝
    let huge_spec_path = paths.spec_dir.join("huge_launch_spec.json");
    let huge_payload = vec![b' '; (MAX_AGENT_STATUS_BYTES as usize) + 128];
    std::fs::write(&huge_spec_path, huge_payload).unwrap();
    let err = load_and_validate_spec(&huge_spec_path)
        .expect_err("超过 256 KiB 的超大 launch_spec.json 必须被拒绝");
    assert!(
        err.contains("超过安全读取上限"),
        "错误信息应明确提示超过安全读取上限，实际：{}",
        err
    );

    // 3. 校验无依赖 UTC RFC3339 格式化准确性
    assert_eq!(format_epoch_ms_rfc3339(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(
        format_epoch_ms_rfc3339(1_700_000_000_123),
        "2023-11-14T22:13:20.123Z"
    );
}

#[test]
fn t17_stale_session_baseline_history_imported_true_blocked_preserving_reg() {
    let temp = TempSandboxDir::new("stale-baseline");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::FlushNow));
    let mutex_name = unique_test_mutex_name("stale");

    // 模拟当前会话只读 launch_spec.json 为 new-session-002
    write_test_spec(&paths, "new-session-002", "stale_guard");

    // 模拟磁盘残留上一会话 baseline_keys.json：history_imported=true 但 session_nonce=old-session-001
    let stale_baseline = RegistryBaseline {
        session_nonce: "old-session-001".to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_000,
        top_level_keys: vec!["Microsoft".to_string()],
        wow6432_keys: Vec::new(),
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    persist_baseline(&stale_baseline, &paths.baseline_file).unwrap();

    // 预置珍贵历史注册表存档与已达 Completed 终态的 agent_status.json
    let precious_reg = encode_utf16le_with_bom(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Leaf\\WA2]\r\n\"ClearFlag\"=dword:00000001\r\n\r\n",
    );
    std::fs::write(&paths.registry_file, &precious_reg).unwrap();

    let mut completed = new_receipt("new-session-002", AgentPhase::LaunchGame, 1_700_000_000);
    completed.state = AgentLifecycleState::Completed;
    completed.exit_code = Some(0);
    write_status_receipt_atomic(&paths.status_file, &mut completed).unwrap();
    let status_bytes_before = std::fs::read(&paths.status_file).unwrap();

    // 构造模拟空 HKCU（若未拦截会走 diff_keys.is_empty() 分支直接误删 game_hkcu.reg！）
    let ops = MockRegistrySyncOps::new(vec!["Microsoft".to_string()], Vec::new());

    // 1. 兜底 flush-now 必须拦截旧会话基线抢跑，保留原 game_hkcu.reg，并写入 registryExported=false 的 flush_ack.json
    let err = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-stale-flush-now"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &ops,
        &logger,
    )
    .expect_err("旧会话残留 history_imported=true 基线必须被拦截");
    assert!(
        err.contains("不匹配"),
        "错误文案应明确指出会话不匹配：{}",
        err
    );
    assert_eq!(ops.export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        std::fs::read(&paths.registry_file).unwrap(),
        precious_reg,
        "拦截旧会话抢跑后原有 game_hkcu.reg 必须完好无损"
    );
    assert_eq!(
        std::fs::read(&paths.status_file).unwrap(),
        status_bytes_before,
        "flush-now 严禁触碰或覆写 agent_status.json"
    );

    let ack: FlushAck =
        read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
    assert!(ack.matches_session("new-session-002", Some("tok-stale-flush-now")));
    assert!(!ack.registry_exported);
    assert_eq!(ack.synced_key_count, 0);
    assert_eq!(ack.source.as_deref(), Some(FLUSH_SOURCE_FLUSH_NOW));
    assert!(ack.error.as_deref().is_some_and(|e| e.contains("不匹配")));

    // 2. 主代理信号刷盘路径遇到旧会话基线同样必须拦截且不删 game_hkcu.reg
    std::fs::write(&paths.flush_signal_file, "tok-stale-signal\r\n").unwrap();
    let mut state = FlushSignalState::default();
    let mut running_receipt = new_receipt("new-session-002", AgentPhase::LaunchGame, 1_700_000_001);
    running_receipt.state = AgentLifecycleState::GameRunning;
    let result = handle_flush_signal_if_present_with_ops(
        &paths.launch_spec_file,
        &paths,
        &LockedAppDataSnapshot::default(),
        &mut state,
        &mut running_receipt,
        &mutex_name,
        Duration::from_secs(3),
        &ops,
        &logger,
    );
    assert_eq!(result, SignalFlush::Incomplete);
    assert!(state.last_signal_token.is_none());
    assert_eq!(ops.export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), precious_reg);
    let ack2: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取信号回执",
    )
    .unwrap();
    assert!(ack2.matches_session("new-session-002", Some("tok-stale-signal")));
    assert!(!ack2.registry_exported);
    assert_eq!(ack2.source.as_deref(), Some(FLUSH_SOURCE_SIGNAL_REGISTRY));
    assert!(ack2.error.is_some());
}

#[test]
fn t18_unimported_current_session_blocks_flush_and_import_gate_lifecycle() {
    let temp = TempSandboxDir::new("import-gate");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));
    let mutex_name = unique_test_mutex_name("gate");

    write_test_spec(&paths, "cur-session-003", "gate_game");
    let precious_reg = encode_utf16le_with_bom(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Key\\Clannad]\r\n\"LightOrbs\"=dword:0000000d\r\n\r\n",
    );
    std::fs::write(&paths.registry_file, &precious_reg).unwrap();

    // 1. 模拟历史导入失败：initialize_session_registry_with_ops 落盘 history_imported=false 后中止
    let mut failing_ops = MockRegistrySyncOps::new(vec!["Microsoft".to_string()], Vec::new());
    failing_ops.import_fail_message = Some("模拟 reg.exe import 异常退出".to_string());

    let init_err = initialize_session_registry_with_ops(
        "cur-session-003",
        &paths.baseline_file,
        &paths.registry_file,
        &mutex_name,
        Duration::from_secs(3),
        &failing_ops,
        || panic!("导入失败时绝不应触发 on_history_imported 回调"),
        &logger,
    )
    .expect_err("历史注册表导入失败应向上报错");
    assert!(init_err.contains("模拟 reg.exe import 异常退出"));

    let persisted_unimported = load_persisted_baseline(&paths.baseline_file).unwrap();
    assert_eq!(persisted_unimported.session_nonce, "cur-session-003");
    assert!(!persisted_unimported.history_imported);

    // 2. 当前会话 history_imported=false 阶段触发 flush-now 与同步刷盘均必须被拒绝且保护 game_hkcu.reg
    let flush_err = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-unimported-1"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &failing_ops,
        &logger,
    )
    .expect_err("history_imported=false 阶段必须拒绝刷盘");
    assert!(flush_err.contains("historyImported=false"));
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), precious_reg);
    let ack_rejected: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取拒绝回执",
    )
    .unwrap();
    assert!(ack_rejected.matches_session("cur-session-003", Some("tok-unimported-1")));
    assert!(!ack_rejected.registry_exported);
    assert!(ack_rejected.error.is_some());

    assert!(
        sync_registry_diff_locked_with_ops(
            &persisted_unimported,
            "cur-session-003",
            &paths.registry_dir,
            &paths.registry_file,
            &mutex_name,
            Duration::from_secs(3),
            &failing_ops,
            &logger,
        )
        .is_err(),
        "直接调用刷盘入口遇到 history_imported=false 同样必须拦截"
    );
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), precious_reg);

    // 3. 验证旧版无 historyImported 字段的基线 JSON 反序列化默认 history_imported=false（安全闭锁）
    // 各轮独立模拟兜底首发，避免上一轮的不同令牌使本轮直接跳过。
    std::fs::remove_file(&paths.flush_ack_file).unwrap();
    let legacy_json = r#"{
            "sessionNonce": "cur-session-003",
            "capturedAtMs": 1700000000,
            "topLevelKeys": ["Microsoft"],
            "wow6432Keys": []
        }"#;
    std::fs::write(&paths.baseline_file, legacy_json).unwrap();
    let legacy_loaded = load_persisted_baseline(&paths.baseline_file).unwrap();
    assert!(!legacy_loaded.history_imported);
    assert!(legacy_loaded.tracked_history_keys.is_empty());
    assert!(
        execute_guarded_flush_with_ops(
            &paths.launch_spec_file,
            &paths,
            Some("tok-legacy-json"),
            FLUSH_SOURCE_FLUSH_NOW,
            &mutex_name,
            Duration::from_secs(3),
            &failing_ops,
            &logger,
        )
        .is_err()
    );
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), precious_reg);

    // 4. 历史导入成功后 history_imported 翻转放行，后续刷盘正常导出并写入 registryExported=true
    std::fs::remove_file(&paths.flush_ack_file).unwrap();
    let ok_ops =
        MockRegistrySyncOps::new(vec!["Microsoft".to_string(), "Key".to_string()], Vec::new());
    let mut rtp_callback_invoked = false;
    let ready_baseline = initialize_session_registry_with_ops(
        "cur-session-003",
        &paths.baseline_file,
        &paths.registry_file,
        &mutex_name,
        Duration::from_secs(3),
        &MockRegistrySyncOps::new(vec!["Microsoft".to_string()], Vec::new()),
        || {
            rtp_callback_invoked = true;
        },
        &logger,
    )
    .expect("历史导入成功后基线初始化应放行");
    assert!(rtp_callback_invoked);
    assert!(ready_baseline.history_imported);
    assert_eq!(
        ready_baseline.tracked_history_keys,
        [r"HKCU\Software\Key\Clannad"]
    );
    assert!(
        load_persisted_baseline(&paths.baseline_file)
            .unwrap()
            .history_imported
    );

    let outcome = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-imported-ok"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &ok_ops,
        &logger,
    )
    .expect("历史导入放行后刷盘应成功");
    assert!(outcome.ack.registry_exported);
    assert_eq!(outcome.synced_keys, vec![r"HKCU\Software\Key".to_string()]);
    assert_eq!(ok_ops.export_calls.load(Ordering::SeqCst), 1);
    assert!(ok_ops.probed_keys.lock().unwrap().is_empty());

    // 5. 首次启动不存在历史 game_hkcu.reg 时，同样应正确置位 history_imported=true 且不触发回调
    let _ = std::fs::remove_file(&paths.registry_file);
    let mut first_boot_cb = false;
    let first_boot_baseline = initialize_session_registry_with_ops(
        "cur-session-first",
        &paths.baseline_file,
        &paths.registry_file,
        &mutex_name,
        Duration::from_secs(3),
        &MockRegistrySyncOps::new(vec!["Microsoft".to_string()], Vec::new()),
        || {
            first_boot_cb = true;
        },
        &logger,
    )
    .expect("首次空注册表启动应直接放行 history_imported");
    assert!(!first_boot_cb);
    assert!(first_boot_baseline.history_imported);
}

#[test]
fn t19_dual_flush_isolation_never_overwrites_completed_status_and_preserves_ack() {
    let temp = TempSandboxDir::new("dual-flush-isolation");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));
    let mutex_name = unique_test_mutex_name("dual");

    write_test_spec(&paths, "session-dual-09", "dual_game");
    let ready_baseline = RegistryBaseline {
        session_nonce: "session-dual-09".to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_000,
        top_level_keys: vec!["Microsoft".to_string()],
        wow6432_keys: Vec::new(),
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    persist_baseline(&ready_baseline, &paths.baseline_file).unwrap();

    let ops = MockRegistrySyncOps::new(
        vec!["Microsoft".to_string(), "Nitroplus".to_string()],
        Vec::new(),
    );

    // 1. 预置已达 Completed 终态的 agent_status.json，触发兜底 flush-now（显式 --token）
    let mut terminal_receipt =
        new_receipt("session-dual-09", AgentPhase::LaunchGame, 1_700_000_000);
    terminal_receipt.state = AgentLifecycleState::Completed;
    terminal_receipt.exit_code = Some(0);
    terminal_receipt.finished_at_ms = Some(1_700_000_500);
    terminal_receipt.message = Some("游戏已正常结束".to_string());
    write_status_receipt_atomic(&paths.status_file, &mut terminal_receipt).unwrap();
    let completed_status_bytes = std::fs::read(&paths.status_file).unwrap();

    let out_cli = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-suspend-cli"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &ops,
        &logger,
    )
    .expect("flush-now 显式令牌刷盘应成功");
    assert!(out_cli.ack.registry_exported);
    assert_eq!(out_cli.ack.synced_key_count, 1);
    assert_eq!(out_cli.ack.source.as_deref(), Some(FLUSH_SOURCE_FLUSH_NOW));
    assert!(out_cli.ack.error.is_none());
    assert_eq!(
        std::fs::read(&paths.status_file).unwrap(),
        completed_status_bytes,
        "flush-now 绝不得修改或覆写已达 Completed 终态的 agent_status.json"
    );

    // 2. 兜底进程保留信号，主代理仍需响应同一令牌并归档 AppData。
    std::fs::write(&paths.flush_signal_file, "  tok-suspend-file \r\n").unwrap();
    let out_sig = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        None,
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &ops,
        &logger,
    )
    .expect("flush-now 读取信号文件令牌刷盘应成功");
    assert!(
        out_sig
            .ack
            .matches_session("session-dual-09", Some("tok-suspend-file"))
    );
    assert!(paths.flush_signal_file.is_file());
    assert_eq!(
        std::fs::read(&paths.status_file).unwrap(),
        completed_status_bytes
    );

    // 3. 主代理响应 flush_now.signal 写入独立 flush_ack.json（source=main-agent）并自动去重同令牌
    let exports_before = ops.export_calls.load(Ordering::SeqCst);
    std::fs::write(&paths.flush_signal_file, "tok-main-signal-01\n").unwrap();
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let mut state = FlushSignalState::default();
    let mut live_receipt = new_receipt("session-dual-09", AgentPhase::LaunchGame, 1_700_000_010);
    live_receipt.state = AgentLifecycleState::GameRunning;

    let mut poll = |state: &mut FlushSignalState| {
        handle_flush_signal_if_present_with_ops(
            &paths.launch_spec_file,
            &paths,
            &snapshot,
            state,
            &mut live_receipt,
            &mutex_name,
            Duration::from_secs(3),
            &ops,
            &logger,
        )
    };
    assert_eq!(poll(&mut state), SignalFlush::Confirmed);
    assert_eq!(ops.export_calls.load(Ordering::SeqCst), exports_before + 1);
    assert!(!paths.flush_signal_file.exists());
    assert_eq!(
        state.last_signal_token.as_deref(),
        Some("tok-main-signal-01")
    );

    let ack_after_main: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取主代理回执",
    )
    .unwrap();
    assert!(ack_after_main.matches_session("session-dual-09", Some("tok-main-signal-01")));
    assert!(ack_after_main.registry_exported);
    assert_eq!(ack_after_main.synced_key_count, 1);
    assert_eq!(
        ack_after_main.source.as_deref(),
        Some(FLUSH_SOURCE_MAIN_AGENT)
    );
    assert!(ack_after_main.error.is_none());

    // 重复投递相同令牌必须去重跳过导出并清理信号
    std::fs::write(&paths.flush_signal_file, "tok-main-signal-01").unwrap();
    assert_eq!(poll(&mut state), SignalFlush::Idle);
    assert_eq!(ops.export_calls.load(Ordering::SeqCst), exports_before + 1);
    assert!(!paths.flush_signal_file.exists());

    // 4. 主代理后续将 agent_status.json 更新为 Completed 终态，绝不擦除或破坏 flush_ack.json
    let ack_bytes_before_status_update = std::fs::read(&paths.flush_ack_file).unwrap();
    live_receipt.state = AgentLifecycleState::Completed;
    live_receipt.exit_code = Some(0);
    write_status_receipt_atomic(&paths.status_file, &mut live_receipt).unwrap();
    assert_eq!(
        std::fs::read(&paths.flush_ack_file).unwrap(),
        ack_bytes_before_status_update,
        "主代理更新 agent_status.json 严禁擦除或篡改 flush_ack.json"
    );

    // 5. 旧请求延迟确认时不能覆盖新回执，也不能删除下一轮信号。
    std::fs::write(&paths.flush_signal_file, "tok-newer-02").unwrap();
    assert!(
        !acknowledge_complete_signal_flush(
            &paths,
            &out_sig.ack,
            &mutex_name,
            Duration::from_secs(3),
            &logger,
        )
        .unwrap()
    );
    assert_eq!(
        std::fs::read(&paths.flush_ack_file).unwrap(),
        ack_bytes_before_status_update
    );
    assert_eq!(
        std::fs::read_to_string(&paths.flush_signal_file).unwrap(),
        "tok-newer-02"
    );
}

#[test]
fn signal_claim_rejects_reparse_points_and_cleans_up_oversized_claims() {
    use crate::registry_sync::{MAX_FLUSH_SIGNAL_BYTES, claim_flush_signal_token};
    use std::fs;

    let temp = TempSandboxDir::new("signal-claim");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let signal = &paths.flush_signal_file;
    let mut pending = None;
    assert_eq!(
        claim_flush_signal_token(signal, &mut pending, &logger).unwrap(),
        None
    );
    create_directory_junction(signal, &paths.saves_dir).unwrap();
    assert!(claim_flush_signal_token(signal, &mut pending, &logger).is_err());
    assert!(is_reparse_point(signal).unwrap());
    fs::remove_dir(signal).unwrap();
    fs::write(signal, vec![b'x'; MAX_FLUSH_SIGNAL_BYTES as usize + 1]).unwrap();
    assert!(claim_flush_signal_token(signal, &mut pending, &logger).is_err());
    assert!(!signal.try_exists().unwrap());
    fs::write(signal, [0xff]).unwrap();
    assert!(claim_flush_signal_token(signal, &mut pending, &logger).is_err());
    assert!(pending.is_none());
    for entry in fs::read_dir(&paths.profile_dir).unwrap() {
        assert!(
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".flush_now.claimed.")
        );
    }
}

#[test]
fn locked_claim_retries_once_and_prioritizes_new_signal() {
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
    let temp = TempSandboxDir::new("signal-read-retry");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let nonce = "signal-read-retry";
    let mutex = unique_test_mutex_name(nonce);
    let timeout = Duration::from_secs(3);
    write_test_spec(&paths, nonce, "signal_retry");
    let ops = MockRegistrySyncOps::new(vec![], vec![]);
    let baseline = initialize_session_registry_with_ops(
        nonce,
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, 1);
    let mut poll = |state: &mut FlushSignalState| {
        let signal = handle_flush_signal_if_present_with_ops(
            &paths.launch_spec_file,
            &paths,
            &snapshot,
            state,
            &mut receipt,
            &mutex,
            timeout,
            &ops,
            &logger,
        );
        // 模拟周期已到的轮询，仅在信号处理允许时执行真实归档。
        if signal == SignalFlush::Idle {
            sync_periodic_saves(
                &paths,
                &baseline,
                nonce,
                &snapshot,
                &mut receipt,
                &mutex,
                &ops,
                &logger,
            );
        }
        signal
    };
    let mut state = FlushSignalState::default();
    for token in [
        "retry",
        "superseded",
        "still-locked",
        "exit",
        "blocked-public",
        "exhausted",
    ] {
        fs::write(&paths.flush_signal_file, token).unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_DELETE)
            .open(&paths.flush_signal_file)
            .unwrap();
        assert_eq!(poll(&mut state), SignalFlush::Incomplete);
        let claimed = state.pending_claim.clone().unwrap();
        assert!(claimed.is_file() && !paths.flush_signal_file.exists());
        let blocked = matches!(token, "blocked-public" | "exhausted");
        if blocked {
            fs::create_dir(&paths.flush_signal_file).unwrap();
        }
        if token == "exit" {
            drop(lock);
            state.finish_pending_claim(&mut poll, &logger);
            assert_eq!(state.last_signal_token.as_deref(), Some("exit"));
        } else if matches!(token, "still-locked" | "exhausted") {
            assert_eq!(poll(&mut state), SignalFlush::Incomplete);
            assert!(state.pending_claim.is_none());
            drop(lock);
            if blocked {
                let source = paths.user_profile_dir.join(r"AppData\Local\Vendor");
                fs::create_dir_all(&source).unwrap();
                fs::write(source.join("slot.sav"), b"periodic").unwrap();
            }
            assert_eq!(poll(&mut state), SignalFlush::Idle);
            if blocked {
                assert_eq!(
                    fs::read(paths.save_subdir("AppData_Local").join(r"Vendor\slot.sav")).unwrap(),
                    b"periodic"
                );
            }
        } else {
            drop(lock);
            let expected = if token == "superseded" {
                fs::write(&paths.flush_signal_file, "newer").unwrap();
                "newer"
            } else {
                token
            };
            assert_eq!(poll(&mut state), SignalFlush::Confirmed);
            let ack: FlushAck =
                read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执")
                    .unwrap();
            assert!(ack.registry_exported && ack.matches_session(nonce, Some(expected)));
            assert_eq!(ack.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
        }
        assert!(!claimed.exists() && state.pending_claim.is_none());
        if blocked {
            assert!(paths.flush_signal_file.is_dir());
            fs::remove_dir(&paths.flush_signal_file).unwrap();
        }
        assert!(!paths.flush_signal_file.exists());
    }
}

#[test]
fn signal_retries_registry_and_complete_ack_failures_without_consuming_the_token() {
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let temp = TempSandboxDir::new("signal-retry");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let nonce = "signal-retry";
    let mutex = unique_test_mutex_name(nonce);
    let timeout = Duration::from_secs(3);
    write_test_spec(&paths, nonce, "signal_retry");
    let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
    initialize_session_registry_with_ops(
        nonce,
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    ops.top_keys.push("Vendor".into());
    let mut state = FlushSignalState::default();
    let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, 1);
    let mut poll = |state: &mut FlushSignalState, ops: &MockRegistrySyncOps| {
        handle_flush_signal_if_present_with_ops(
            &paths.launch_spec_file,
            &paths,
            &snapshot,
            state,
            &mut receipt,
            &mutex,
            timeout,
            ops,
            &logger,
        )
    };
    let ack = || -> FlushAck {
        read_json_limited(
            &paths.flush_ack_file,
            MAX_AGENT_STATUS_BYTES,
            "读取信号回执",
        )
        .unwrap()
    };

    ops.export_nonzero_keys.push(r"HKCU\Software\Vendor".into());
    fs::write(&paths.flush_signal_file, "reg-retry\n").unwrap();
    for _ in 0..2 {
        assert_eq!(poll(&mut state, &ops), SignalFlush::Incomplete);
        assert!(state.last_signal_token.is_none());
        assert!(!ack().registry_exported);
    }
    assert_eq!(poll(&mut state, &ops), SignalFlush::Idle);
    ops.export_nonzero_keys.clear();
    fs::write(&paths.flush_signal_file, "reg-retry\n").unwrap();
    assert_eq!(poll(&mut state, &ops), SignalFlush::Confirmed);
    assert_eq!(state.last_signal_token.as_deref(), Some("reg-retry"));
    assert_eq!(ack().source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));

    // 由主代理发布新令牌的第一阶段回执，再独占删除权限使完整回执的原子替换失败。
    let partial = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("ack-retry"),
        FLUSH_SOURCE_SIGNAL_REGISTRY,
        &mutex,
        timeout,
        &ops,
        &logger,
    )
    .unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&paths.flush_ack_file)
        .unwrap();
    fs::write(&paths.flush_signal_file, "ack-retry\n").unwrap();
    assert_eq!(poll(&mut state, &ops), SignalFlush::Incomplete);
    assert_eq!(state.last_signal_token.as_deref(), Some("reg-retry"));
    assert_eq!(ack(), partial.ack);
    drop(lock);
    fs::create_dir(&paths.flush_signal_file).unwrap();
    assert_eq!(poll(&mut state, &ops), SignalFlush::Confirmed);
    assert_eq!(state.last_signal_token.as_deref(), Some("ack-retry"));
    assert_eq!(poll(&mut state, &ops), SignalFlush::Idle);
    assert!(paths.flush_signal_file.is_dir());
    let complete = ack();
    assert!(complete.matches_session(nonce, Some("ack-retry")) && complete.registry_exported);
    assert_eq!(complete.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
    assert!(
        acknowledge_complete_signal_flush(&paths, &partial.ack, &mutex, timeout, &logger).unwrap()
    );
    assert_eq!(ack(), complete);
}

#[test]
fn newer_fallback_exports_over_an_older_complete_ack_and_protects_both_stages() {
    use std::fs;

    let older = "seq-000000000000000f-0123456789abcdef0123456789abcdef";
    let newer = "seq-0000000000000010-fedcba9876543210fedcba9876543210";
    for (a, b, signal) in [
        (older, newer, Some(newer)),
        (older, newer, None),
        (older, newer, Some(older)),
        ("A", "B", Some("B")),
    ] {
        let temp = TempSandboxDir::new("ordered-fallback");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let nonce = "ordered-fallback";
        let mutex = unique_test_mutex_name(nonce);
        let timeout = Duration::from_secs(3);
        write_test_spec(&paths, nonce, "ordered_fallback");
        let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
        initialize_session_registry_with_ops(
            nonce,
            &paths.baseline_file,
            &paths.registry_file,
            &mutex,
            timeout,
            &ops,
            || {},
            &logger,
        )
        .unwrap();
        let flush = |token, source, ops: &MockRegistrySyncOps| {
            execute_guarded_flush_with_ops(
                &paths.launch_spec_file,
                &paths,
                Some(token),
                source,
                &mutex,
                timeout,
                ops,
                &logger,
            )
            .unwrap()
        };
        ops.top_keys.push("Previous".into());
        assert!(
            flush(a, FLUSH_SOURCE_MAIN_AGENT, &ops)
                .ack
                .registry_exported
        );
        ops.top_keys[0] = "Latest".into();
        if let Some(current) = signal {
            fs::write(&paths.flush_signal_file, current).unwrap();
        }
        let ack = flush(b, FLUSH_SOURCE_FLUSH_NOW, &ops).ack;
        assert!(ack.registry_exported && ack.matches_session(nonce, Some(b)));
        assert_eq!(ack.source.as_deref(), Some(FLUSH_SOURCE_FLUSH_NOW));
        let registry = decode_utf16le_with_bom(&fs::read(&paths.registry_file).unwrap());
        assert!(registry.contains(r"[HKEY_CURRENT_USER\Software\Latest]"));
        assert!(!registry.contains("Previous"));

        // B 的信号仍在或已被认领时，迟到的 A 都不得再导出或改动 B 的回执。
        let check_late = || {
            let before = fs::read(&paths.flush_ack_file).unwrap();
            assert!(!flush(a, FLUSH_SOURCE_FLUSH_NOW, &ops).ack.registry_exported);
            assert_eq!(fs::read(&paths.flush_ack_file).unwrap(), before);
            assert_eq!(ops.export_calls.load(Ordering::SeqCst), 2);
        };
        check_late();
        if signal.is_some() {
            fs::remove_file(&paths.flush_signal_file).unwrap();
            check_late();
        }
        assert!(acknowledge_complete_signal_flush(&paths, &ack, &mutex, timeout, &logger).unwrap());
        check_late();
        let complete: FlushAck =
            serde_json::from_slice(&fs::read(&paths.flush_ack_file).unwrap()).unwrap();
        assert!(complete.matches_session(nonce, Some(b)) && complete.registry_exported);
        assert_eq!(complete.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
    }
}

#[test]
fn late_fallback_cannot_replace_a_new_signal_or_its_two_ack_stages() {
    use std::fs;
    let temp = TempSandboxDir::new("late-fallback");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let nonce = "late-fallback";
    let mutex = unique_test_mutex_name(nonce);
    let timeout = Duration::from_secs(3);
    write_test_spec(&paths, nonce, "late_fallback");
    let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
    initialize_session_registry_with_ops(
        nonce,
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    ops.top_keys.push("Vendor".into());
    let flush = |token, source, ops: &MockRegistrySyncOps| {
        execute_guarded_flush_with_ops(
            &paths.launch_spec_file,
            &paths,
            Some(token),
            source,
            &mutex,
            timeout,
            ops,
            &logger,
        )
        .unwrap()
    };
    // 宿主在兜底导出期间发布 B，A 的成功或失败均不得写回执。
    ops.publish_during_export = Some((paths.flush_signal_file.clone(), "B\n".into()));
    for failed in [false, true] {
        if failed {
            ops.export_nonzero_keys.push(r"HKCU\Software\Vendor".into());
        }
        assert!(
            !flush("A", FLUSH_SOURCE_FLUSH_NOW, &ops)
                .ack
                .registry_exported
        );
        assert!(!paths.flush_ack_file.try_exists().unwrap());
        assert_eq!(fs::read(&paths.flush_signal_file).unwrap(), b"B\n");
        fs::remove_file(&paths.flush_signal_file).unwrap();
    }
    ops.publish_during_export = None;
    ops.export_nonzero_keys.clear();
    // B 已被主代理认领，公共信号已消失。让迟到的兜底 A 在两次确认后分别取得锁。
    let first = flush("B", FLUSH_SOURCE_SIGNAL_REGISTRY, &ops).ack;
    assert!(first.matches_session(nonce, Some("B")) && first.registry_exported);
    let exports = ops.export_calls.load(Ordering::SeqCst);
    let check_late = || {
        let before = fs::read(&paths.flush_ack_file).unwrap();
        assert!(
            !flush("A", FLUSH_SOURCE_FLUSH_NOW, &ops)
                .ack
                .registry_exported
        );
        assert_eq!(fs::read(&paths.flush_ack_file).unwrap(), before);
        assert_eq!(ops.export_calls.load(Ordering::SeqCst), exports);
    };
    check_late();
    assert!(acknowledge_complete_signal_flush(&paths, &first, &mutex, timeout, &logger).unwrap());
    check_late();
    let complete: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取完整回执",
    )
    .unwrap();
    assert!(complete.matches_session(nonce, Some("B")) && complete.registry_exported);
    assert_eq!(complete.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
}

#[test]
fn late_main_signal_cannot_overwrite_newer_registry_or_complete_ack() {
    let temp = TempSandboxDir::new("late-main");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let nonce = "late-main";
    let mutex = unique_test_mutex_name(nonce);
    let timeout = Duration::from_secs(3);
    write_test_spec(&paths, nonce, "late_main");
    let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
    initialize_session_registry_with_ops(
        nonce,
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    ops.top_keys.push("Vendor".into());
    let flush = |token| {
        execute_guarded_flush_with_ops(
            &paths.launch_spec_file,
            &paths,
            Some(token),
            FLUSH_SOURCE_SIGNAL_REGISTRY,
            &mutex,
            timeout,
            &ops,
            &logger,
        )
        .unwrap()
        .ack
    };
    let current = flush("seq-0000000000000010-new");
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, 1);
    record_synced_keys(&mut receipt, vec![r"HKCU\Software\Vendor".into()]);
    for complete in [false, true] {
        if complete {
            assert!(
                acknowledge_complete_signal_flush(&paths, &current, &mutex, timeout, &logger)
                    .unwrap()
            );
        }
        let before = std::fs::read(&paths.flush_ack_file).unwrap();
        std::fs::write(&paths.flush_signal_file, "seq-000000000000000f-old\n").unwrap();
        assert_eq!(
            handle_flush_signal_if_present_with_ops(
                &paths.launch_spec_file,
                &paths,
                &snapshot,
                &mut FlushSignalState::default(),
                &mut receipt,
                &mutex,
                timeout,
                &ops,
                &logger,
            ),
            SignalFlush::Incomplete
        );
        assert_eq!(receipt.synced_registry_keys, [r"HKCU\Software\Vendor"]);
        assert_eq!(std::fs::read(&paths.flush_ack_file).unwrap(), before);
        assert_eq!(ops.export_calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn signal_published_during_export_survives_both_success_and_failure_of_old_request() {
    use std::fs;

    for fail_old in [false, true] {
        let temp = TempSandboxDir::new("signal-overlap");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
        let nonce = "signal-overlap";
        let mutex = unique_test_mutex_name(nonce);
        let timeout = Duration::from_secs(3);
        write_test_spec(&paths, nonce, "overlap");
        let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
        initialize_session_registry_with_ops(
            nonce,
            &paths.baseline_file,
            &paths.registry_file,
            &mutex,
            timeout,
            &ops,
            || {},
            &logger,
        )
        .unwrap();
        ops.top_keys.push("Vendor".into());
        ops.publish_during_export = Some((paths.flush_signal_file.clone(), "next\n".into()));
        if fail_old {
            ops.export_nonzero_keys.push(r"HKCU\Software\Vendor".into());
        }
        let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, 1);
        let mut state = FlushSignalState::default();
        let mut poll = |ops: &MockRegistrySyncOps| {
            handle_flush_signal_if_present_with_ops(
                &paths.launch_spec_file,
                &paths,
                &snapshot,
                &mut state,
                &mut receipt,
                &mutex,
                timeout,
                ops,
                &logger,
            )
        };
        fs::write(&paths.flush_signal_file, "old\n").unwrap();
        assert_eq!(
            poll(&ops),
            if fail_old {
                SignalFlush::Incomplete
            } else {
                SignalFlush::Confirmed
            }
        );
        assert_eq!(fs::read(&paths.flush_signal_file).unwrap(), b"next\n");
        let old: FlushAck =
            read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取旧回执").unwrap();
        assert!(old.matches_session(nonce, Some("old")));
        assert_eq!(old.registry_exported, !fail_old);

        ops.publish_during_export = None;
        ops.export_nonzero_keys.clear();
        assert_eq!(poll(&ops), SignalFlush::Confirmed);
        assert_eq!(poll(&ops), SignalFlush::Idle);
        assert_eq!(state.last_signal_token.as_deref(), Some("next"));
        let new: FlushAck =
            read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取新回执").unwrap();
        assert!(new.matches_session(nonce, Some("next")));
        assert_eq!(new.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
        assert!(!paths.flush_signal_file.try_exists().unwrap());
        assert!(
            !fs::read_dir(&paths.profile_dir).unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
        );
    }
}

#[test]
fn t20_unique_pid_nonce_temp_path_and_named_mutex_serialization() {
    // 1. 验证注册表导出临时文件名严格遵循 game_hkcu.<pid>.<nonce>.reg.tmp 且每次唯一
    let target = Path::new(r"C:\GalVault\Profile\Registry\game_hkcu.reg");
    let tmp1 = build_atomic_temp_path(target).unwrap();
    let tmp2 = build_atomic_temp_path(target).unwrap();
    assert_ne!(tmp1, tmp2, "连续两次生成的原子临时文件名必须唯一");

    let expected_prefix = format!("game_hkcu.{}.", std::process::id());
    for p in [&tmp1, &tmp2] {
        let name = p.file_name().unwrap().to_str().unwrap();
        assert!(
            name.starts_with(&expected_prefix) && name.ends_with(".reg.tmp"),
            "临时文件名应匹配 game_hkcu.<pid>.<nonce>.reg.tmp，实际：{}",
            name
        );
    }

    // 验证实际原子写入后目录内零残留 .tmp 文件
    let temp = TempSandboxDir::new("atomic-tmp");
    let reg_target = temp.path().join("Registry").join("game_hkcu.reg");
    write_bytes_atomic(&reg_target, b"v1").unwrap();
    write_bytes_atomic(&reg_target, b"v2").unwrap();
    assert_eq!(std::fs::read(&reg_target).unwrap(), b"v2");
    let has_tmp = std::fs::read_dir(reg_target.parent().unwrap())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
    assert!(!has_tmp, "原子替换完成后严禁残留任何临时文件");

    // 2. 验证真实 Windows 命名互斥量跨线程串行化与超时保护
    let mutex_name = unique_test_mutex_name("serial");
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let t1_released_ms = Arc::new(AtomicU64::new(0));
    let t1_released_clone = Arc::clone(&t1_released_ms);
    let mutex_for_t1 = mutex_name.clone();

    let holder = std::thread::spawn(move || {
        let _guard = NamedMutexGuard::acquire(&mutex_for_t1, Duration::from_secs(3))
            .expect("线程 1 获取命名互斥锁应成功");
        locked_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(220));
        t1_released_clone.store(now_epoch_ms(), Ordering::SeqCst);
    });

    locked_rx.recv().unwrap();

    // 持锁期间短超时必须明确超时返回 Err（不死等）
    let timeout_err = NamedMutexGuard::acquire(&mutex_name, Duration::from_millis(40))
        .err()
        .expect("另一线程持锁期间短超时必须返回超时错误");
    assert!(timeout_err.contains("超时"), "实际错误：{}", timeout_err);

    // 充足超时下等待线程 1 释放后严格串行进入临界区
    let guard2 = NamedMutexGuard::acquire(&mutex_name, Duration::from_secs(3))
        .expect("线程 1 释放后线程 2 必须成功获取命名互斥锁");
    let t2_acquired_ms = now_epoch_ms();
    drop(guard2);
    holder.join().unwrap();

    let released_at = t1_released_ms.load(Ordering::SeqCst);
    assert!(
        t2_acquired_ms >= released_at,
        "命名互斥锁必须保证严格串行（t2_acquired={} < t1_released={}）",
        t2_acquired_ms,
        released_at
    );
}

#[test]
fn t21_reparse_point_junction_blocked_in_launcher_scan_and_copy() {
    let temp = TempSandboxDir::new("reparse-guard");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    std::fs::create_dir_all(&paths.game_dir).unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::LaunchGame));

    // 构造游戏目录外的隔离敏感目录，并通过无管理员权限的 mklink /J 建联接
    let external_secret = temp.path().join("ExternalSecret");
    std::fs::create_dir_all(&external_secret).unwrap();
    std::fs::write(external_secret.join("Evil.exe"), b"evil-bin").unwrap();
    std::fs::write(external_secret.join("secret.dat"), b"do-not-copy").unwrap();

    // 1. 游戏候选主程序扫描必须跳过目录联接 Junction（is_reparse_point_meta 生效）
    std::fs::write(paths.game_dir.join("RealGame.exe"), b"real-game").unwrap();
    let game_junction = paths.game_dir.join("LinkedSecret");
    create_directory_junction(&game_junction, &external_secret).expect("创建测试目录联接应成功");

    let j_meta = std::fs::symlink_metadata(&game_junction).unwrap();
    let dir_meta = std::fs::symlink_metadata(&paths.game_dir).unwrap();
    assert!(is_reparse_point_meta(&j_meta));
    assert!(!is_reparse_point_meta(&dir_meta));
    assert!(is_reparse_point(&game_junction).unwrap());

    let candidates = collect_candidate_executables_in_dir(&paths.game_dir).unwrap();
    assert_eq!(
        candidates,
        vec!["RealGame.exe".to_string()],
        "候选 .exe 扫描必须跳过 NTFS 目录联接，绝不穿透扫描外部目录"
    );

    // 2. 安装向导外部目录归拢复制同样必须跳过重解析点，绝不把 Junction 指向的外部文件拷入游戏目录
    let fake_pf = temp.path().join("ProgramFiles");
    std::fs::create_dir_all(&fake_pf).unwrap();
    let watch_base = capture_installer_watch_baseline(&paths.installer_watch_dirs);

    let installed_app = fake_pf.join("VisualNovel");
    std::fs::create_dir_all(&installed_app).unwrap();
    std::fs::write(installed_app.join("VN.exe"), b"vn-main").unwrap();
    let escape_junction = installed_app.join("EscapeLink");
    create_directory_junction(&escape_junction, &external_secret)
        .expect("创建安装目录内测试联接应成功");
    std::fs::create_dir_all(installed_app.join(r"SaveData\Slots")).unwrap();

    let consolidate_target = temp.path().join("ConsolidatedGame");
    let copied_app = consolidate_target.join("VisualNovel");
    let redirected = copied_app.join("Redirected");
    std::fs::create_dir_all(&redirected).unwrap();
    create_directory_junction(&copied_app.join("SaveData"), &redirected).unwrap();
    let consolidated = consolidate_installer_external_dirs(
        &consolidate_target,
        &paths.installer_watch_dirs,
        &watch_base,
        &logger,
    )
    .expect("归拢含重解析点子目录的安装产物应安全跳过重解析点并成功完成");
    assert_eq!(consolidated, 1);
    assert!(
        consolidate_target
            .join("VisualNovel")
            .join("VN.exe")
            .is_file()
    );
    assert!(
        !consolidate_target
            .join("VisualNovel")
            .join("EscapeLink")
            .exists(),
        "归拢复制严禁穿透重解析点拷贝外部目录"
    );
    assert!(!redirected.join("Slots").exists());
}

#[test]
fn t22_registry_export_failure_aborts_preserving_reg_and_allows_vanished_key() {
    // 0. 只读验证真实 Win32 RegOpenKeyExW 存在性探针（零写入污染宿主机注册表）
    assert!(hkcu_subkey_exists(r"HKCU\Software").unwrap());
    assert!(!hkcu_subkey_exists(r"HKCU\Software\__GalVault_NonExistent_Probe_99999__").unwrap());

    let temp = TempSandboxDir::new("reg-export-fail");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::FlushNow));
    let mutex_name = unique_test_mutex_name("export-fail");

    write_test_spec(&paths, "session-export-fail-01", "export_guard");
    let ready_baseline = RegistryBaseline {
        session_nonce: "session-export-fail-01".to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_000,
        top_level_keys: vec!["Microsoft".to_string()],
        wow6432_keys: Vec::new(),
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    persist_baseline(&ready_baseline, &paths.baseline_file).unwrap();

    let precious_reg = encode_utf16le_with_bom(
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Leaf\\WA2]\r\n\"History\"=\"intact\"\r\n\r\n",
    );
    std::fs::write(&paths.registry_file, &precious_reg).unwrap();

    // 1. 全部键导出失败但核验键仍在 -> 报错中止、保留原 game_hkcu.reg 且 flush_ack.json 标 registryExported=false
    let mut all_fail_ops = MockRegistrySyncOps::new(
        vec!["Microsoft".to_string(), "Leaf".to_string()],
        Vec::new(),
    );
    all_fail_ops
        .export_nonzero_keys
        .push(r"HKCU\Software\Leaf".to_string());

    let err_all = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-all-fail"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &all_fail_ops,
        &logger,
    )
    .expect_err("全部键导出失败且键仍在时绝不能误报刷盘成功");
    assert!(err_all.contains("仍存在"));
    assert_eq!(
        std::fs::read(&paths.registry_file).unwrap(),
        precious_reg,
        "全部键导出失败后原 game_hkcu.reg 必须完好保留"
    );
    let ack_all: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取失败回执",
    )
    .unwrap();
    assert!(ack_all.matches_session("session-export-fail-01", Some("tok-all-fail")));
    assert!(!ack_all.registry_exported);
    assert!(
        ack_all
            .error
            .as_deref()
            .is_some_and(|e| e.contains("仍存在"))
    );

    // 2. 部分键导出失败但键仍在 -> 报错中止，严禁用剩余片段覆写历史 game_hkcu.reg
    // 这几种导出故障相互独立，每轮都从无其他令牌回执的状态开始。
    std::fs::remove_file(&paths.flush_ack_file).unwrap();
    let mut partial_fail_ops = MockRegistrySyncOps::new(
        vec![
            "Microsoft".to_string(),
            "Key".to_string(),
            "Leaf".to_string(),
        ],
        Vec::new(),
    );
    partial_fail_ops
        .export_nonzero_keys
        .push(r"HKCU\Software\Leaf".to_string());

    let err_partial = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-partial-fail"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &partial_fail_ops,
        &logger,
    )
    .expect_err("部分键导出失败且键仍在时必须中止刷盘");
    assert!(err_partial.contains(r"HKCU\Software\Leaf"));
    assert_eq!(
        std::fs::read(&paths.registry_file).unwrap(),
        precious_reg,
        "部分键导出失败绝不能用其他成功片段覆写历史 game_hkcu.reg"
    );
    let ack_partial: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取部分失败回执",
    )
    .unwrap();
    assert!(ack_partial.matches_session("session-export-fail-01", Some("tok-partial-fail")));
    assert!(!ack_partial.registry_exported);
    assert!(ack_partial.error.is_some());

    // 3. 核验子键存在性自身出错 -> 同样中止并保留原 game_hkcu.reg
    std::fs::remove_file(&paths.flush_ack_file).unwrap();
    let mut check_err_ops = MockRegistrySyncOps::new(
        vec!["Microsoft".to_string(), "Leaf".to_string()],
        Vec::new(),
    );
    check_err_ops
        .export_nonzero_keys
        .push(r"HKCU\Software\Leaf".to_string());
    check_err_ops.exists_check_error = Some("ERROR_ACCESS_DENIED (5)".to_string());
    let err_check = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-check-err"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &check_err_ops,
        &logger,
    )
    .expect_err("核验子键存在性出错时必须中止刷盘");
    assert!(err_check.contains("ERROR_ACCESS_DENIED"));
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), precious_reg);

    // 4. 核验某子键确已消失（reg_key_exists == Ok(false)）-> 安全跳过并成功导出其余子键
    std::fs::remove_file(&paths.flush_ack_file).unwrap();
    let mut vanished_ops = MockRegistrySyncOps::new(
        vec![
            "Microsoft".to_string(),
            "Key".to_string(),
            "TempVanished".to_string(),
        ],
        Vec::new(),
    );
    vanished_ops
        .export_nonzero_keys
        .push(r"HKCU\Software\TempVanished".to_string());
    vanished_ops
        .vanished_keys
        .push(r"HKCU\Software\TempVanished".to_string());

    let outcome_ok = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-vanished-skip"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &vanished_ops,
        &logger,
    )
    .expect("确证已消失的子键应安全跳过并导出其余键");
    assert!(outcome_ok.ack.registry_exported);
    assert_eq!(
        outcome_ok.synced_keys,
        vec![r"HKCU\Software\Key".to_string()]
    );
    let updated_text = decode_utf16le_with_bom(&std::fs::read(&paths.registry_file).unwrap());
    assert!(updated_text.contains(r"[HKEY_CURRENT_USER\Software\Key]"));
    assert!(!updated_text.contains("TempVanished"));
}

#[test]
fn t23_dual_flush_same_token_reuses_success_ack_without_downgrade() {
    let temp = TempSandboxDir::new("dual-flush-idempotent");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::FlushNow));
    let mutex_name = unique_test_mutex_name("idempotent");

    write_test_spec(&paths, "session-idem-01", "idem_game");
    let ready_baseline = RegistryBaseline {
        session_nonce: "session-idem-01".to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_000,
        top_level_keys: vec!["Microsoft".to_string()],
        wow6432_keys: Vec::new(),
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    persist_baseline(&ready_baseline, &paths.baseline_file).unwrap();

    // 第一路（主代理）成功完成令牌 tok-shared-01 导出，写出 registryExported=true
    let ok_ops = MockRegistrySyncOps::new(
        vec!["Microsoft".to_string(), "Nitroplus".to_string()],
        Vec::new(),
    );
    let first = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-shared-01"),
        FLUSH_SOURCE_MAIN_AGENT,
        &mutex_name,
        Duration::from_secs(3),
        &ok_ops,
        &logger,
    )
    .expect("第一路刷盘应成功");
    assert!(first.ack.registry_exported);
    assert!(!first.reused_existing_ack);
    assert_eq!(ok_ops.export_calls.load(Ordering::SeqCst), 1);
    let ack_bytes_after_first = std::fs::read(&paths.flush_ack_file).unwrap();

    // 第二路（兜底 flush-now）携同一令牌且注入必然失败的导出操作 -> 必须在锁内幂等复用成功回执、零导出、零覆写！
    std::fs::write(&paths.flush_signal_file, "tok-shared-01\r\n").unwrap();
    let mut failing_ops = MockRegistrySyncOps::new(
        vec!["Microsoft".to_string(), "Nitroplus".to_string()],
        Vec::new(),
    );
    failing_ops
        .export_nonzero_keys
        .push(r"HKCU\Software\Nitroplus".to_string());

    let second = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-shared-01"),
        FLUSH_SOURCE_FLUSH_NOW,
        &mutex_name,
        Duration::from_secs(3),
        &failing_ops,
        &logger,
    )
    .expect("第二路同令牌必须直接幂等复用既有成功回执而非失败降级");
    assert!(second.reused_existing_ack);
    assert!(second.ack.registry_exported);
    assert_eq!(second.ack.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
    assert!(second.ack.error.is_none());
    assert_eq!(
        failing_ops.export_calls.load(Ordering::SeqCst),
        0,
        "幂等复用既有成功回执时不得重复触发注册表导出"
    );
    assert_eq!(
        std::fs::read(&paths.flush_ack_file).unwrap(),
        ack_bytes_after_first,
        "磁盘 flush_ack.json 必须原封不动维持 registryExported=true，严禁降级覆写"
    );
    assert!(
        paths.flush_signal_file.is_file(),
        "兜底进程应保留残留信号供主代理归档"
    );

    // 新令牌由主代理发起，不能误复用旧令牌回执，必须真实执行并暴露导出失败。
    std::fs::remove_file(&paths.flush_signal_file).unwrap();
    let new_tok_err = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some("tok-shared-02"),
        FLUSH_SOURCE_SIGNAL_REGISTRY,
        &mutex_name,
        Duration::from_secs(3),
        &failing_ops,
        &logger,
    )
    .expect_err("新令牌不得误复用旧令牌成功回执");
    assert!(new_tok_err.contains("仍存在"));
    assert_eq!(failing_ops.export_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn t24_whitespace_registry_key_export_failure_keeps_previous_reg() {
    let temp = TempSandboxDir::new("flush-key-spaces");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::FlushNow));
    let nonce = "session-key-spaces";
    write_test_spec(&paths, nonce, "key_spaces");
    let baseline = RegistryBaseline {
        session_nonce: nonce.to_string(),
        history_imported: true,
        captured_at_ms: 1_700_000_000_000,
        top_level_keys: vec!["Vendor".to_string()],
        wow6432_keys: vec!["Other".to_string()],
        enterbrain_keys: Vec::new(),
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    persist_baseline(&baseline, &paths.baseline_file).unwrap();
    let previous = encode_utf16le_with_bom("Windows Registry Editor Version 5.00\r\n\r\n");
    std::fs::write(&paths.registry_file, &previous).unwrap();
    let token = "flush-key-spaces";
    let mut ops =
        MockRegistrySyncOps::new(vec![" Vendor ".to_string()], vec![" Other ".to_string()]);
    assert_eq!(
        compute_diff_registry_keys(&baseline, &ops.top_keys, &ops.wow64_keys),
        [
            r"HKCU\Software\ Vendor ",
            r"HKCU\Software\Wow6432Node\ Other "
        ],
    );
    let original_key = r"HKCU\Software\ Vendor ";
    ops.export_nonzero_keys.push(original_key.to_string());
    ops.vanished_keys.push(r"HKCU\Software\Vendor".to_string());

    let err = execute_guarded_flush_with_ops(
        &paths.launch_spec_file,
        &paths,
        Some(token),
        FLUSH_SOURCE_FLUSH_NOW,
        &unique_test_mutex_name("key-spaces"),
        Duration::from_secs(3),
        &ops,
        &logger,
    )
    .expect_err("原始子键仍存在时必须中止刷盘");
    assert!(
        err.contains("仍存在") && err.contains(original_key),
        "{err}"
    );
    assert_eq!(*ops.probed_keys.lock().unwrap(), [original_key]);
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), previous);
    let ack: FlushAck =
        read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
    assert!(ack.matches_session(nonce, Some(token)));
    assert!(!ack.registry_exported);
    assert_eq!(ack.error.as_deref(), Some(err.as_str()));
}

#[test]
fn junction_keeps_literal_percent_paths_and_unlocked_bridge_restores_original() {
    let temp = TempSandboxDir::new("junction-percent-rollback");
    let link = temp.path().join("存档 %TEMP% & 游戏");
    let target = temp.path().join("目标 %TEMP% (游戏)");
    std::fs::create_dir(&target).unwrap();
    create_directory_junction(&link, &target).unwrap();
    assert!(is_reparse_point(&link).unwrap());
    std::fs::write(link.join("save.dat"), b"literal").unwrap();
    assert_eq!(std::fs::read(target.join("save.dat")).unwrap(), b"literal");

    let original = temp.path().join("Documents");
    let backup = temp.path().join("Documents_orig_bak");
    std::fs::create_dir(&original).unwrap();
    std::fs::write(original.join("save.dat"), b"original").unwrap();
    let logger = DebugLogger::new(temp.path().join("agent.log"), None);
    let error = bridge_unlocked_dir_with(&original, &target, &logger, |link, _| {
        assert!(!link.exists());
        assert_eq!(std::fs::read(backup.join("save.dat")).unwrap(), b"original");
        Err("模拟原生联接失败".into())
    })
    .unwrap_err();
    assert!(error.contains("联接失败"));
    assert!(!backup.exists());
    assert_eq!(
        std::fs::read(original.join("save.dat")).unwrap(),
        b"original"
    );
    assert_eq!(std::fs::read(target.join("save.dat")).unwrap(), b"literal");
}

#[test]
fn periodic_and_signal_save_cycles_archive_changes_and_retry_locked_files() {
    use std::os::windows::fs::OpenOptionsExt;

    let temp = TempSandboxDir::new("runtime-appdata");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let nonce = "appdata-session";
    let mutex = unique_test_mutex_name("runtime-appdata");
    let ops = MockRegistrySyncOps::new(vec!["Vendor".into()], vec![]);
    write_test_spec(&paths, nonce, "appdata_game");
    let baseline = initialize_session_registry_with_ops(
        nonce,
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        Duration::from_secs(3),
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, 1);
    let source = paths.user_profile_dir.join(r"AppData\Roaming\Vendor");
    let other = paths.user_profile_dir.join(r"AppData\Local\Other");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(&other).unwrap();
    std::fs::write(source.join("slot.sav"), b"first").unwrap();
    std::fs::write(source.join("busy.sav"), b"busy").unwrap();
    std::fs::write(other.join("slot.sav"), b"other").unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(source.join("busy.sav"))
        .unwrap();

    sync_periodic_saves(
        &paths,
        &baseline,
        nonce,
        &snapshot,
        &mut receipt,
        &mutex,
        &ops,
        &logger,
    );
    let archive = paths.save_subdir("AppData_Roaming").join("Vendor");
    let archived_slot = archive.join("slot.sav");
    assert_eq!(std::fs::read(&archived_slot).unwrap(), b"first");
    assert!(!archive.join("busy.sav").exists());
    assert_eq!(
        std::fs::read(paths.save_subdir("AppData_Local").join(r"Other\slot.sav")).unwrap(),
        b"other"
    );
    let log = std::fs::read_to_string(&paths.debug_log_file).unwrap();
    assert!(log.contains("归档条目") && log.contains("busy.sav") && log.contains("跳过"));
    let mut signal_ops =
        MockRegistrySyncOps::new(vec!["Vendor".into(), "RegistryVendor".into()], vec![]);
    signal_ops.expected_archive_before_export = Some((archived_slot.clone(), b"first".to_vec()));
    std::fs::write(source.join("slot.sav"), b"middle").unwrap();
    std::fs::write(&paths.flush_signal_file, b"stop-with-blocked-save\n").unwrap();
    let mut state = FlushSignalState::default();
    let mut poll = |state: &mut FlushSignalState, ops: &MockRegistrySyncOps| {
        handle_flush_signal_if_present_with_ops(
            &paths.launch_spec_file,
            &paths,
            &snapshot,
            state,
            &mut receipt,
            &mutex,
            Duration::from_secs(3),
            ops,
            &logger,
        )
    };
    assert_eq!(poll(&mut state, &signal_ops), SignalFlush::Incomplete);
    assert!(state.last_signal_token.is_none());
    assert!(paths.registry_file.is_file());
    assert_eq!(signal_ops.export_calls.load(Ordering::SeqCst), 1);
    let ack: FlushAck =
        read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
    assert!(ack.matches_session(nonce, Some("stop-with-blocked-save")) && ack.registry_exported);
    assert_eq!(ack.source.as_deref(), Some(FLUSH_SOURCE_SIGNAL_REGISTRY));
    assert_eq!(std::fs::read(&archived_slot).unwrap(), b"middle");
    drop(lock);

    // 下一轮不重发信号即可重试归档，并复用同令牌已成功的注册表回执。
    assert!(!paths.flush_signal_file.exists());
    assert_eq!(poll(&mut state, &signal_ops), SignalFlush::Confirmed);
    assert_eq!(
        state.last_signal_token.as_deref(),
        Some("stop-with-blocked-save")
    );
    assert_eq!(signal_ops.export_calls.load(Ordering::SeqCst), 1);
    let retried: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取重试回执",
    )
    .unwrap();
    assert!(retried.matches_session(nonce, Some("stop-with-blocked-save")));
    assert_eq!(retried.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
    assert_eq!(std::fs::read(archive.join("busy.sav")).unwrap(), b"busy");

    let mut perms = std::fs::metadata(&archived_slot).unwrap().permissions();
    perms.set_readonly(true);
    std::fs::set_permissions(&archived_slot, perms).unwrap();
    std::fs::write(source.join("slot.sav"), b"next-version").unwrap();
    std::fs::write(&paths.flush_signal_file, b"stop-token\n").unwrap();
    assert_eq!(poll(&mut state, &ops), SignalFlush::Confirmed);
    let ack: FlushAck =
        read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
    assert!(ack.matches_session(nonce, Some("stop-token")) && ack.registry_exported);
    assert_eq!(ack.source.as_deref(), Some(FLUSH_SOURCE_MAIN_AGENT));
    assert_eq!(std::fs::read(&archived_slot).unwrap(), b"next-version");
    assert_eq!(std::fs::read(archive.join("busy.sav")).unwrap(), b"busy");
    assert_eq!(
        receipt.migrated_appdata_dirs,
        [r"AppData_Local\Other", r"AppData_Roaming\Vendor"]
    );

    let readonly = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&archived_slot)
        .unwrap();
    let logger_before = std::fs::read(&paths.debug_log_file).unwrap();
    assert_eq!(
        archive_new_appdata_dirs(&paths, &snapshot, false, &logger),
        (receipt.migrated_appdata_dirs, true)
    );
    assert_eq!(std::fs::read(&paths.debug_log_file).unwrap(), logger_before);
    drop(readonly);
}

#[test]
fn signal_and_final_archive_refresh_equal_size_equal_mtime_saves() {
    use std::fs::{self, FileTimes, OpenOptions};
    use std::io::Write;
    use std::os::windows::fs::MetadataExt;

    let temp = TempSandboxDir::new("appdata-equal-mtime");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let nonce = "appdata-equal-mtime";
    let mutex = unique_test_mutex_name(nonce);
    let ops = MockRegistrySyncOps::new(vec![], vec![]);
    write_test_spec(&paths, nonce, "appdata_game");
    initialize_session_registry_with_ops(
        nonce,
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        Duration::from_secs(3),
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    let vendor = paths.user_profile_dir.join(r"AppData\Roaming\Vendor");
    fs::create_dir(&vendor).unwrap();
    let source = vendor.join("slot.sav");
    fs::write(&source, b"old").unwrap();
    let target = paths
        .save_subdir("AppData_Roaming")
        .join(r"Vendor\slot.sav");
    assert!(archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);
    let modified = fs::metadata(&target).unwrap().modified().unwrap();

    let overwrite = |bytes: &[u8]| {
        let mut file = OpenOptions::new().write(true).open(&source).unwrap();
        file.write_all(bytes).unwrap();
        file.set_times(FileTimes::new().set_modified(modified))
            .unwrap();
        let src = fs::metadata(&source).unwrap();
        let dst = fs::metadata(&target).unwrap();
        assert_eq!(src.file_size(), dst.file_size());
        assert_eq!(src.last_write_time(), dst.last_write_time());
        file
    };
    let game_handle = overwrite(b"new");
    assert!(archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);
    assert_eq!(fs::read(&target).unwrap(), b"old");
    let mut receipt = new_receipt(nonce, AgentPhase::LaunchGame, 1);
    fs::write(&paths.flush_signal_file, b"stop-token").unwrap();
    let result = handle_flush_signal_if_present_with_ops(
        &paths.launch_spec_file,
        &paths,
        &snapshot,
        &mut FlushSignalState::default(),
        &mut receipt,
        &mutex,
        Duration::from_secs(3),
        &ops,
        &logger,
    );
    assert_eq!(result, SignalFlush::Confirmed);
    assert_eq!(fs::read(&target).unwrap(), b"new");
    drop(game_handle);

    drop(overwrite(b"end"));
    assert!(launcher::record_appdata_archive(
        &paths,
        &snapshot,
        &mut receipt,
        true,
        &logger
    ));
    assert_eq!(fs::read(&target).unwrap(), b"end");
}

#[test]
fn appdata_rename_and_delete_remove_only_newly_archived_files() {
    use std::fs;

    let temp = TempSandboxDir::new("appdata-remove");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let source = paths.user_profile_dir.join(r"AppData\Local\Vendor");
    let archived = paths.save_subdir("AppData_Local").join("Vendor");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::create_dir(&archived).unwrap();
    fs::write(archived.join("history.sav"), b"history").unwrap();
    fs::write(archived.join("existing.sav"), b"old").unwrap();
    fs::write(source.join("existing.sav"), b"updated").unwrap();
    fs::write(source.join("old.sav"), b"rename-me").unwrap();
    fs::write(source.join(r"nested\discard.sav"), b"delete-me").unwrap();
    assert!(archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);
    assert!(archived.join("old.sav").exists());
    assert!(archived.join(r"nested\discard.sav").exists());

    fs::rename(source.join("old.sav"), source.join("new.sav")).unwrap();
    fs::remove_file(source.join("existing.sav")).unwrap();
    assert!(archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);
    assert!(!archived.join("old.sav").exists());
    assert_eq!(fs::read(archived.join("new.sav")).unwrap(), b"rename-me");

    fs::remove_file(source.join(r"nested\discard.sav")).unwrap();
    fs::remove_dir(source.join("nested")).unwrap();
    fs::remove_file(source.join("new.sav")).unwrap();
    fs::remove_dir(&source).unwrap();
    assert!(archive_new_appdata_dirs(&paths, &snapshot, true, &logger).1);
    assert!(!archived.join("nested").exists());
    assert!(!archived.join("new.sav").exists());
    assert_eq!(fs::read(archived.join("history.sav")).unwrap(), b"history");
    assert_eq!(fs::read(archived.join("existing.sav")).unwrap(), b"updated");
}

#[test]
fn appdata_rename_keeps_old_archive_until_new_copy_succeeds() {
    use std::fs;

    let temp = TempSandboxDir::new("appdata-rename-blocked");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let source = paths.user_profile_dir.join(r"AppData\Local\Vendor");
    let archived = paths.save_subdir("AppData_Local").join("Vendor");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("old.sav"), b"rename-me").unwrap();
    assert!(archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);

    fs::rename(source.join("old.sav"), source.join("new.sav")).unwrap();
    fs::create_dir(archived.join("new.sav")).unwrap();
    assert!(!archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);
    assert_eq!(fs::read(archived.join("old.sav")).unwrap(), b"rename-me");

    fs::remove_dir(archived.join("new.sav")).unwrap();
    assert!(archive_new_appdata_dirs(&paths, &snapshot, false, &logger).1);
    assert_eq!(fs::read(archived.join("new.sav")).unwrap(), b"rename-me");
    assert!(!archived.join("old.sav").exists());
}

#[test]
fn monitor_failure_archives_only_started_game_even_when_registry_fails() {
    let temp = TempSandboxDir::new("monitor-failure");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let saved = paths.save_subdir("AppData_Local").join("progress.sav");
    std::fs::write(
        paths.user_profile_dir.join(r"AppData\Local\progress.sav"),
        b"progress",
    )
    .unwrap();
    let mut receipt = new_receipt("monitor", AgentPhase::LaunchGame, 1);
    let action = LaunchAction::run_game("Game.exe", false);
    let error = archive_after_monitor(
        &action,
        Err("启动失败".into()),
        &paths,
        &snapshot,
        &mut receipt,
        &logger,
        || panic!("启动前不得导出注册表"),
    )
    .unwrap_err();
    assert_eq!(error, "启动失败");
    assert!(!saved.exists());
    receipt.state = AgentLifecycleState::GameRunning;
    let error = archive_after_monitor(
        &action,
        Err("监控失败".into()),
        &paths,
        &snapshot,
        &mut receipt,
        &logger,
        || Err("导出失败".into()),
    )
    .unwrap_err();
    assert_eq!(error, "监控失败；导出失败");
    assert!(
        receipt
            .diagnostics
            .unwrap()
            .archive_error
            .unwrap()
            .contains("终态注册表导出失败")
    );
    assert_eq!(std::fs::read(saved).unwrap(), b"progress");
}

#[test]
fn incomplete_final_appdata_archive_writes_failed_receipt_after_game_exit_zero() {
    use std::fs;

    let temp = TempSandboxDir::new("appdata-terminal-failure");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let roaming = paths.user_profile_dir.join(r"AppData\Roaming\Vendor");
    let local = paths.user_profile_dir.join(r"AppData\Local\Vendor");
    fs::create_dir_all(&roaming).unwrap();
    fs::create_dir_all(&local).unwrap();
    fs::write(roaming.join("blocked.sav"), b"blocked").unwrap();
    fs::write(local.join("ok.sav"), b"ok").unwrap();
    fs::create_dir_all(
        paths
            .save_subdir("AppData_Roaming")
            .join(r"Vendor\blocked.sav"),
    )
    .unwrap();

    let mut receipt = new_receipt("appdata-terminal-failure", AgentPhase::LaunchGame, 1);
    receipt.game_pid = Some(1234);
    receipt.exit_code = Some(0);
    let complete = launcher::record_appdata_archive(&paths, &snapshot, &mut receipt, true, &logger);
    let error = finish_launch_receipt(
        &paths.status_file,
        &LaunchAction::run_game("Game.exe", false),
        &mut receipt,
        require_appdata_archive(Ok(()), complete, &snapshot),
        Instant::now(),
        &logger,
    )
    .unwrap_err();
    let written: AgentStatusReceipt =
        read_json_limited(&paths.status_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
    assert_eq!(written.state, AgentLifecycleState::Failed);
    assert_eq!(written.exit_code, Some(0));
    assert_eq!(written.message.as_deref(), Some(error.as_str()));
    assert!(error.contains("终态 AppData 归档不完整"));
    assert!(
        written
            .diagnostics
            .unwrap()
            .archive_error
            .unwrap()
            .contains("blocked.sav")
    );
    assert_eq!(written.migrated_appdata_dirs, [r"AppData_Local\Vendor"]);
    assert_eq!(
        fs::read(paths.save_subdir("AppData_Local").join(r"Vendor\ok.sav")).unwrap(),
        b"ok"
    );
}

/// 仅模拟测试所用的键段和值。两轮沙盒不共享注册表，只通过隔离目录中的历史档案恢复。
#[derive(Default)]
struct MemoryRegistry(std::cell::RefCell<std::collections::BTreeMap<String, String>>);

impl RegistrySyncOps for MemoryRegistry {
    fn enum_subkeys(&self, subkey_path: &str) -> Result<Vec<String>, String> {
        let prefix = format!(r"HKCU\{subkey_path}\");
        let mut names = Vec::new();
        for key in self.0.borrow().keys() {
            if let Some(rest) = key.strip_prefix(&prefix) {
                names.push(rest.split('\\').next().unwrap().to_string());
            }
        }
        names.dedup();
        Ok(names)
    }

    fn import_reg_file(&self, reg_file: &Path) -> Result<(), String> {
        let text = decode_utf16le_with_bom(&std::fs::read(reg_file).unwrap());
        for section in text.split("\r\n\r\n").skip(1).filter(|s| !s.is_empty()) {
            let (key, values) = section
                .strip_prefix(r"[HKEY_CURRENT_USER\")
                .unwrap()
                .split_once(']')
                .unwrap();
            self.0
                .borrow_mut()
                .insert(format!(r"HKCU\{key}"), values.trim().into());
        }
        Ok(())
    }

    fn reg_key_exists(&self, key: &str) -> Result<bool, String> {
        Ok(self.0.borrow().contains_key(key))
    }

    fn export_reg_key(&self, key: &str, part: &Path, _: &DebugLogger) -> Result<bool, String> {
        assert!(
            !self
                .0
                .borrow()
                .contains_key(&format!(r"{key}\RuntimePreset")),
            "不得整根采集预置厂商"
        );
        let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
        for (path, values) in self.0.borrow().iter() {
            if path == key || path.starts_with(&format!(r"{key}\")) {
                let suffix = path.strip_prefix("HKCU").unwrap();
                text.push_str(&format!("[HKEY_CURRENT_USER{suffix}]"));
                if !values.is_empty() {
                    text.push_str("\r\n");
                    text.push_str(values);
                }
                text.push_str("\r\n\r\n");
            }
        }
        std::fs::write(part, encode_utf16le_with_bom(&text)).unwrap();
        Ok(true)
    }
}

#[test]
fn taskbar_settings_stay_out_of_game_registry_exports() {
    let temp = TempSandboxDir::new("taskbar-registry");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let ops = MemoryRegistry::default();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let mutex = unique_test_mutex_name("taskbar");
    let timeout = Duration::from_secs(3);
    let baseline = initialize_session_registry_with_ops(
        "taskbar",
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    // 即使 Explorer 延迟到基线采集后才写入，系统键也必须被过滤。
    ops.0.borrow_mut().insert(
        format!(r"HKCU\{}", win32::STUCK_RECTS3_SUBKEY),
        r#""Settings"=hex:00,00,00,00,00,00,00,00,03"#.into(),
    );
    let game = r"HKCU\Software\TestGame";
    ops.0
        .borrow_mut()
        .insert(game.into(), r#""进度"="存档""#.into());
    let exported = sync_registry_diff_locked_with_ops(
        &baseline,
        "taskbar",
        &paths.registry_dir,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        &logger,
    )
    .unwrap();
    assert_eq!(exported, [game]);
    let saved = decode_utf16le_with_bom(&std::fs::read(&paths.registry_file).unwrap());
    assert!(saved.contains(r#""进度"="存档""#));
    assert!(!saved.contains("StuckRects3"));
}

#[test]
fn vendor_root_values_survive_two_sessions_without_exporting_preset_trees() {
    for (branch, name, preset, other) in [
        (r"HKCU\Software", "Vendor", "Vendor", false),
        (r"HKCU\Software", "Vendor", "Vendor", true),
        (r"HKCU\Software\Wow6432Node", "Vendor", "Vendor", false),
        (r"HKCU\Software\Wow6432Node", "Vendor", "Vendor", true),
        (r"HKCU\Software", "École", "école", false),
        (r"HKCU\Software\Wow6432Node", "École", "école", true),
    ] {
        let temp = TempSandboxDir::new("vendor-value-history");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let mutex = unique_test_mutex_name("vendor-value");
        let timeout = Duration::from_secs(3);
        let init = |nonce, ops: &MemoryRegistry| {
            initialize_session_registry_with_ops(
                nonce,
                &paths.baseline_file,
                &paths.registry_file,
                &mutex,
                timeout,
                ops,
                || {},
                &logger,
            )
            .unwrap()
        };
        let sync = |baseline: &RegistryBaseline, ops: &MemoryRegistry| {
            sync_registry_diff_locked_with_ops(
                baseline,
                &baseline.session_nonce,
                &paths.registry_dir,
                &paths.registry_file,
                &mutex,
                timeout,
                ops,
                &logger,
            )
        };
        let vendor = format!(r"{branch}\{name}");
        let value = if other {
            r#"@="进度""#
        } else {
            r#""进度"=dword:00000003"#
        };
        let first = MemoryRegistry::default();
        let baseline = init("first", &first);
        first.0.borrow_mut().insert(vendor.clone(), value.into());
        assert_eq!(sync(&baseline, &first).unwrap(), [vendor.as_str()]);
        let previous = std::fs::read(&paths.registry_file).unwrap();
        let second = MemoryRegistry::default();
        second.0.borrow_mut().insert(
            format!(r"{branch}\{preset}\RuntimePreset"),
            r#""runtime"="preset""#.into(),
        );
        let restored = init("second", &second);
        assert_eq!(
            restored.tracked_history_vendor_roots_with_values,
            [vendor.as_str()]
        );
        assert_eq!(
            load_persisted_baseline(&paths.baseline_file).unwrap(),
            restored
        );
        assert_eq!(second.0.borrow()[&vendor], value);
        let current = second.enum_subkeys("Software").unwrap();
        let wow = second.enum_subkeys(r"Software\Wow6432Node").unwrap();
        assert!(compute_diff_registry_keys(&restored, &current, &wow).is_empty());
        if other {
            second
                .0
                .borrow_mut()
                .insert(format!(r"{branch}\NewStudio"), String::new());
        }
        let err = sync(&restored, &second).unwrap_err();
        assert!(
            err.contains("预置厂商根") && err.contains("直属值") && err.contains(&vendor),
            "{err}"
        );
        assert_eq!(std::fs::read(&paths.registry_file).unwrap(), previous);
        // 没有预置根时，保持原有的整根差集导出。
        let clean = MemoryRegistry::default();
        let imported = init("clean", &clean);
        assert_eq!(sync(&imported, &clean).unwrap(), [vendor.as_str()]);
    }
}

#[test]
fn history_survives_a_preinstalled_vendor_with_or_without_other_new_roots() {
    for (branch, new_studio) in [
        (r"HKCU\Software", false),
        (r"HKCU\Software", true),
        (r"HKCU\Software\Wow6432Node", false),
        (r"HKCU\Software\Wow6432Node", true),
    ] {
        let temp = TempSandboxDir::new("history-two-sessions");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let mutex = unique_test_mutex_name("history");
        let timeout = Duration::from_secs(3);
        let init = |nonce: &str, ops: &MemoryRegistry| {
            initialize_session_registry_with_ops(
                nonce,
                &paths.baseline_file,
                &paths.registry_file,
                &mutex,
                timeout,
                ops,
                || {
                    let pending = load_persisted_baseline(&paths.baseline_file).unwrap();
                    assert!(!pending.history_imported && pending.tracked_history_keys.is_empty());
                },
                &logger,
            )
            .unwrap()
        };
        let sync = |baseline: &RegistryBaseline, ops: &MemoryRegistry| {
            sync_registry_diff_locked_with_ops(
                baseline,
                &baseline.session_nonce,
                &paths.registry_dir,
                &paths.registry_file,
                &mutex,
                timeout,
                ops,
                &logger,
            )
            .unwrap()
        };

        let vendor = format!(r"{branch}\Vendor");
        let game = format!(r"{vendor}\MyGame");
        let slot = format!(r"{game}\Slot");
        let first = MemoryRegistry::default();
        let clean = init("first", &first);
        first.0.borrow_mut().extend([
            (vendor.clone(), String::new()),
            (game.clone(), r#""进度"="原档""#.into()),
            (slot.clone(), r#""章节"=dword:00000003"#.into()),
        ]);
        assert_eq!(sync(&clean, &first), [vendor.as_str()]);

        let second = MemoryRegistry::default();
        second.0.borrow_mut().extend([
            (vendor.clone(), String::new()),
            (
                format!(r"{vendor}\RuntimePreset"),
                r#""环境"="预置""#.into(),
            ),
        ]);
        let restored = init("second", &second);
        assert_eq!(restored.tracked_history_keys, [game.as_str()]);
        assert_eq!(
            load_persisted_baseline(&paths.baseline_file).unwrap(),
            restored
        );
        assert_eq!(second.0.borrow()[&game], r#""进度"="原档""#);
        second
            .0
            .borrow_mut()
            .get_mut(&game)
            .unwrap()
            .push_str("\r\n\"本轮\"=\"新增\"");
        let studio = r"HKCU\Software\NewStudio";
        if new_studio {
            second
                .0
                .borrow_mut()
                .insert(studio.into(), r#""新游戏"="已保存""#.into());
        }
        let exported = sync(&restored, &second);
        assert!(exported.contains(&game) && !exported.contains(&vendor));
        assert_eq!(exported.len(), 1 + usize::from(new_studio));

        let readback = MemoryRegistry::default();
        readback.import_reg_file(&paths.registry_file).unwrap();
        let keys = readback.0.borrow();
        assert_eq!(keys[&game], "\"进度\"=\"原档\"\r\n\"本轮\"=\"新增\"");
        assert_eq!(keys[&slot], r#""章节"=dword:00000003"#);
        assert_eq!(keys.contains_key(studio), new_studio);
        assert!(
            !keys
                .keys()
                .any(|k| k.contains("RuntimePreset") || k == &vendor)
        );
    }
}

#[test]
fn history_filters_unowned_sections_and_preserves_previous_file_on_probe_error() {
    let temp = TempSandboxDir::new("history-probe");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let mutex = unique_test_mutex_name("history-probe");
    let timeout = Duration::from_secs(3);
    let history = encode_utf16le_with_bom(
        r#"Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER]
[HKEY_CURRENT_USER\Software]
[HKEY_CURRENT_USER\Software\Wow6432Node]
[HKEY_CURRENT_USER\Software\Vendor]
[HKEY_CURRENT_USER\Software\Wow6432Node\Vendor]
[HKEY_CURRENT_USER\Software\Vendor\MyGame\Slot]
"进度"=hex:01,02,\
  03,04
[hkey_current_user\SOFTWARE\Vendor\MyGame]
[HKEY_CURRENT_USER\Software\VENDOR\MYGAME]
[-HKEY_CURRENT_USER\Software\Vendor\Removed]
[HKEY_CURRENT_USER\Software\Microsoft]
"ignored"="system"
[HKEY_CURRENT_USER\Software\WOW6432NODE\Policies]
@="system"
[HKEY_CURRENT_USER\Software\Microsoft\Noise]
[HKEY_CURRENT_USER\Software\WOW6432NODE\Policies\Noise]
[HKEY_CURRENT_USER\Software\Enterbrain\RGSS3]
[HKEY_CURRENT_USER\Software\Enterbrain\RGSS3\RTP]
[HKEY_CURRENT_USER\Software\Enterbrain\RGSS3\RTP\Runtime]
[HKEY_CURRENT_USER\Other\Vendor\Noise]
[HKEY_LOCAL_MACHINE\Software\Vendor\Noise]
"#,
    );
    std::fs::write(&paths.registry_file, &history).unwrap();
    let mut ops = MockRegistrySyncOps::new(
        vec!["Vendor".into(), "Enterbrain".into()],
        vec!["Vendor".into()],
    );
    ops.enterbrain_children
        .insert(r"Software\Enterbrain".into(), vec!["RGSS3".into()]);
    ops.enterbrain_children
        .insert(r"Software\Enterbrain\RGSS3".into(), vec!["RTP".into()]);
    let baseline = initialize_session_registry_with_ops(
        "history",
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        timeout,
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    let game = r"HKCU\Software\Vendor\MyGame";
    assert_eq!(baseline.tracked_history_keys, [game]);
    let imported = ops.imported_text.lock().unwrap().clone();
    assert!(imported.contains("进度") && imported.contains("03,04"));
    assert_eq!(imported.matches('[').count(), 3);
    for excluded in [
        "Microsoft",
        "Policies",
        "system",
        "Removed",
        "Enterbrain",
        "Other",
        "LOCAL_MACHINE",
    ] {
        assert!(!imported.contains(excluded), "{imported}");
    }
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), history);
    let mut json = serde_json::to_value(&baseline).unwrap();
    assert_eq!(
        json.as_object_mut()
            .unwrap()
            .remove("trackedHistoryKeys")
            .unwrap(),
        serde_json::json!([game])
    );
    assert!(baseline.tracked_history_vendor_roots_with_values.is_empty());
    json.as_object_mut()
        .unwrap()
        .remove("trackedHistoryVendorRootsWithValues");
    let legacy: RegistryBaseline = serde_json::from_value(json).unwrap();
    assert!(legacy.tracked_history_vendor_roots_with_values.is_empty());
    assert!(legacy.history_imported && legacy.tracked_history_keys.is_empty());

    ops.top_keys.push("NewStudio".into());
    ops.exists_check_error = Some("模拟拒绝访问".into());
    let sync = |ops: &MockRegistrySyncOps| {
        sync_registry_diff_locked_with_ops(
            &baseline,
            "history",
            &paths.registry_dir,
            &paths.registry_file,
            &mutex,
            timeout,
            ops,
            &logger,
        )
    };
    assert!(sync(&ops).unwrap_err().contains("模拟拒绝访问"));
    assert_eq!(ops.export_calls.load(Ordering::SeqCst), 0);
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), history);
    ops.exists_check_error = None;
    ops.vanished_keys.push(game.into());
    assert_eq!(sync(&ops).unwrap(), [r"HKCU\Software\NewStudio"]);
}

#[test]
fn vanished_diff_resamples_once_before_replacing_registry() {
    for unstable in [false, true] {
        let temp = TempSandboxDir::new("vanishing-registry");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let mutex = unique_test_mutex_name("resample");
        let timeout = Duration::from_secs(3);
        let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
        let baseline = initialize_session_registry_with_ops(
            "resample",
            &paths.baseline_file,
            &paths.registry_file,
            &mutex,
            timeout,
            &ops,
            || {},
            &logger,
        )
        .unwrap();
        std::fs::write(&paths.registry_file, b"prior").unwrap();
        ops.top_keys.push("Gone".into());
        ops.top_after_export = Some(vec!["Game".into()]);
        ops.vanished_keys.push(r"HKCU\Software\Gone".into());
        if unstable {
            ops.vanished_keys.push(r"HKCU\Software\Game".into());
        }
        ops.export_nonzero_keys.clone_from(&ops.vanished_keys);
        let result = sync_registry_diff_locked_with_ops(
            &baseline,
            "resample",
            &paths.registry_dir,
            &paths.registry_file,
            &mutex,
            timeout,
            &ops,
            &logger,
        );
        assert_eq!(ops.export_calls.load(Ordering::SeqCst), 2);
        let saved = std::fs::read(&paths.registry_file).unwrap();
        if unstable {
            assert!(result.unwrap_err().contains("不完整"));
            assert_eq!(saved, b"prior");
        } else {
            assert_eq!(result.unwrap(), [r"HKCU\Software\Game"]);
            assert!(decode_utf16le_with_bom(&saved).contains(r"[HKEY_CURRENT_USER\Software\Game]"));
        }
    }
}

#[test]
fn both_empty_exports_commit_deletion_or_report_failure_in_ack() {
    use std::os::windows::fs::OpenOptionsExt;

    for vanished in [false, true] {
        let temp = TempSandboxDir::new("empty-registry");
        let paths = AgentPaths::for_isolated_root(temp.path());
        paths.ensure_profile_skeleton().unwrap();
        let logger = DebugLogger::new(&paths.debug_log_file, None);
        let mutex = unique_test_mutex_name("empty-registry");
        let timeout = Duration::from_secs(3);
        let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
        write_test_spec(&paths, "empty-registry", "empty_game");
        initialize_session_registry_with_ops(
            "empty-registry",
            &paths.baseline_file,
            &paths.registry_file,
            &mutex,
            timeout,
            &ops,
            || {},
            &logger,
        )
        .unwrap();
        if vanished {
            ops.top_keys.push("Gone".into());
            ops.top_after_export = Some(vec![]);
            ops.vanished_keys.push(r"HKCU\Software\Gone".into());
            ops.export_nonzero_keys.clone_from(&ops.vanished_keys);
        }
        let flush = |token| {
            execute_guarded_flush_with_ops(
                &paths.launch_spec_file,
                &paths,
                Some(token),
                FLUSH_SOURCE_FLUSH_NOW,
                &mutex,
                timeout,
                &ops,
                &logger,
            )
        };
        std::fs::write(&paths.registry_file, b"previous").unwrap();
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&paths.registry_file)
            .unwrap();
        let err = flush("locked").unwrap_err();
        assert!(err.contains("清理旧文件"));
        let ack: FlushAck =
            read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
        assert!(!ack.registry_exported && ack.error.as_deref() == Some(err.as_str()));
        drop(lock);
        assert_eq!(std::fs::read(&paths.registry_file).unwrap(), b"previous");
        for token in ["delete", "absent"] {
            std::fs::remove_file(&paths.flush_ack_file).unwrap();
            let result = flush(token).unwrap();
            assert!(result.ack.registry_exported && result.synced_keys.is_empty());
            assert!(!paths.registry_file.try_exists().unwrap());
        }
        assert_eq!(
            ops.probed_keys.lock().unwrap().len(),
            if vanished { 1 } else { 0 }
        );
    }
}

#[test]
fn enterbrain_game_keys_export_alongside_vendors_without_preinstalled_rtp() {
    let temp = TempSandboxDir::new("enterbrain-diff");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let mutex = unique_test_mutex_name("enterbrain-diff");
    let mut ops = MockRegistrySyncOps::new(vec!["Enterbrain".into()], vec!["Enterbrain".into()]);
    for base in [r"Software\Enterbrain", r"Software\Wow6432Node\Enterbrain"] {
        ops.enterbrain_children
            .insert(base.into(), vec!["RGSS3".into()]);
        ops.enterbrain_children
            .insert(format!(r"{base}\RGSS3"), vec!["RTP".into()]);
    }
    let baseline = initialize_session_registry_with_ops(
        "enterbrain-session",
        &paths.baseline_file,
        &paths.registry_file,
        &mutex,
        Duration::from_secs(3),
        &ops,
        || {},
        &logger,
    )
    .unwrap();
    ops.top_keys.push("普通厂商".into());
    ops.enterbrain_children
        .get_mut(r"Software\Enterbrain")
        .unwrap()
        .push(" 厂商游戏 ".into());
    ops.enterbrain_children
        .get_mut(r"Software\Wow6432Node\Enterbrain\RGSS3")
        .unwrap()
        .push(" 游戏记录 ".into());
    let keys = sync_registry_diff_locked_with_ops(
        &baseline,
        "enterbrain-session",
        &paths.registry_dir,
        &paths.registry_file,
        &mutex,
        Duration::from_secs(3),
        &ops,
        &logger,
    )
    .unwrap();
    assert_eq!(
        keys,
        [
            r"HKCU\Software\普通厂商",
            r"HKCU\Software\Enterbrain\ 厂商游戏 ",
            r"HKCU\Software\Wow6432Node\Enterbrain\RGSS3\ 游戏记录 ",
        ]
    );
    let merged = decode_utf16le_with_bom(&std::fs::read(&paths.registry_file).unwrap());
    assert!(merged.contains(r"[HKEY_CURRENT_USER\Software\Enterbrain\ 厂商游戏 ]"));
    assert!(
        merged.contains(r"[HKEY_CURRENT_USER\Software\Wow6432Node\Enterbrain\RGSS3\ 游戏记录 ]")
    );
    assert!(!merged.contains(r"\RTP]"));
}

#[test]
fn malformed_history_and_locked_history_fail_and_malformed_export_keeps_history() {
    use std::os::windows::fs::OpenOptionsExt;

    let temp = TempSandboxDir::new("invalid-reg-history");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let mutex = unique_test_mutex_name("invalid-reg-history");
    let mut ops = MockRegistrySyncOps::new(vec![], vec![]);
    let init = |ops: &MockRegistrySyncOps| {
        initialize_session_registry_with_ops(
            "invalid-history",
            &paths.baseline_file,
            &paths.registry_file,
            &mutex,
            Duration::from_secs(3),
            ops,
            || {},
            &logger,
        )
    };
    let valid_text = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Vendor]\r\n\"Saved\"=\"原档\"\r\n";
    let valid = encode_utf16le_with_bom(valid_text);
    let broken_text = valid_text.replace("\"原档\"", "hex:zz");
    let mut unpaired_surrogate = valid.clone();
    unpaired_surrogate.extend([0, 0xD8]);
    for bytes in [
        Vec::new(),
        valid[2..].to_vec(),
        encode_utf16le_with_bom("Windows Registry Editor Version 5.00\r\n[HKEY_CURRENT_USER]\r\n"),
        encode_utf16le_with_bom(&format!(
            "{valid_text}[HKEY_CURRENT_USER]\r\n@=\"禁止\"\r\n"
        )),
        encode_utf16le_with_bom(&format!("{valid_text}[-HKEY_CURRENT_USER]\r\n")),
        encode_utf16le_with_bom(&valid_text.replace("5.00", "5.00 ")),
        encode_utf16le_with_bom(&broken_text),
        unpaired_surrogate,
    ] {
        std::fs::write(&paths.registry_file, &bytes).unwrap();
        assert!(init(&ops).unwrap_err().contains("格式非法"));
        assert_eq!(ops.import_calls.load(Ordering::SeqCst), 0);
        assert!(
            !load_persisted_baseline(&paths.baseline_file)
                .unwrap()
                .history_imported
        );
        assert!(merge_utf16le_reg_blobs(&[bytes]).is_err());
    }

    std::fs::write(&paths.registry_file, &valid).unwrap();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&paths.registry_file)
        .unwrap();
    assert!(init(&ops).unwrap_err().contains("历史注册表文件"));
    assert_eq!(ops.import_calls.load(Ordering::SeqCst), 0);
    assert!(
        !load_persisted_baseline(&paths.baseline_file)
            .unwrap()
            .history_imported
    );
    drop(lock);
    let stale_stage = build_atomic_temp_path(&paths.registry_file).unwrap();
    std::fs::write(&stale_stage, b"interrupted write").unwrap();
    let staged_name = stale_stage.strip_prefix(&paths.profile_dir).unwrap();
    assert!(!galvault_core::is_suspicious_profile_file(staged_name));
    let baseline = init(&ops).unwrap();
    assert!(!stale_stage.exists());
    assert_eq!(ops.import_calls.load(Ordering::SeqCst), 1);
    ops.top_keys.extend(["Good".into(), "Vendor".into()]);
    ops.malformed_export_key = Some(r"HKCU\Software\Vendor".into());
    let result = sync_registry_diff_locked_with_ops(
        &baseline,
        "invalid-history",
        &paths.registry_dir,
        &paths.registry_file,
        &mutex,
        Duration::from_secs(3),
        &ops,
        &logger,
    );
    assert!(result.unwrap_err().contains("缺少 UTF-16 LE BOM"));
    assert_eq!(std::fs::read(&paths.registry_file).unwrap(), valid);
    let files = ops.export_paths.lock().unwrap();
    assert_eq!(files.len(), 2);
    for path in files.iter() {
        assert!(path.starts_with(std::env::temp_dir()) && !path.starts_with(&paths.profile_dir));
        assert!(
            !path.parent().unwrap().exists(),
            "本地暂存目录应已清理：{path:?}"
        );
    }
    assert_eq!(
        std::fs::read_dir(&paths.registry_dir).unwrap().count(),
        2,
        "只保留历史注册表及基线文件"
    );
}

#[test]
fn t25_tokenless_flush_exports_new_keys_in_same_session() {
    let temp = TempSandboxDir::new("flush-no-token");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, Some(AgentPhase::FlushNow));
    let nonce = "session-no-token";
    write_test_spec(&paths, nonce, "no_token_game");
    persist_baseline(
        &RegistryBaseline {
            session_nonce: nonce.to_string(),
            history_imported: true,
            captured_at_ms: 1_700_000_000_000,
            top_level_keys: Vec::new(),
            wow6432_keys: Vec::new(),
            enterbrain_keys: Vec::new(),
            tracked_history_keys: Vec::new(),
            tracked_history_vendor_roots_with_values: Vec::new(),
        },
        &paths.baseline_file,
    )
    .unwrap();
    let mutex_name = unique_test_mutex_name("no-token");
    let mut ops = MockRegistrySyncOps::new(vec!["FirstVendor".to_string()], Vec::new());
    let flush = |ops: &MockRegistrySyncOps| {
        execute_guarded_flush_with_ops(
            &paths.launch_spec_file,
            &paths,
            None,
            FLUSH_SOURCE_FLUSH_NOW,
            &mutex_name,
            Duration::from_secs(3),
            ops,
            &logger,
        )
        .unwrap()
    };
    let first = flush(&ops);
    let previous = std::fs::read(&paths.registry_file).unwrap();
    assert!(!decode_utf16le_with_bom(&previous).contains("SecondVendor"));
    ops.top_keys.push("SecondVendor".to_string());
    let second = flush(&ops);
    assert!(first.ack.registry_exported && second.ack.registry_exported);
    assert!(!first.reused_existing_ack && !second.reused_existing_ack);
    assert_ne!(first.ack.token, second.ack.token);
    assert_eq!(ops.export_calls.load(Ordering::SeqCst), 3);
    let reg = decode_utf16le_with_bom(&std::fs::read(&paths.registry_file).unwrap());
    assert!(reg.contains(r"[HKEY_CURRENT_USER\Software\FirstVendor]"));
    assert!(reg.contains(r"[HKEY_CURRENT_USER\Software\SecondVendor]"));
    let ack: FlushAck =
        read_json_limited(&paths.flush_ack_file, MAX_AGENT_STATUS_BYTES, "读取回执").unwrap();
    assert!(ack.matches_session(nonce, Some(&second.ack.token)));
    assert!(ack.registry_exported);
    assert_eq!(ack.synced_key_count, 2);
}
