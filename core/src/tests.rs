use std::path::{Path, PathBuf};
use std::sync::Mutex;

use super::*;

fn sample_game_profile(game_id: &str) -> GameProfile {
    GameProfile {
        game_id: game_id.to_string(),
        serial_code: "GV-001".to_string(),
        title: "White Album 2".to_string(),
        storage_mode: GameStorageMode::ManagedInVault,
        exe_relative_path: r"bin\WA2.exe".to_string(),
        cover_image_path: None,
        icon_png_base64: None,
        theme_color_hex: Some("#334155".to_string()),
        tags: vec!["Galgame".to_string(), "Leaf".to_string()],
        is_favorite: true,
        policy: SandboxPolicy::default(),
        detected_rtp: None,
        play_status: PlayStatus::default(),
        notes: None,
        detected_engine: None,
        total_play_seconds: 3600,
        last_played_at: Some("2026-11-27T05:00:00Z".to_string()),
        created_at: "2026-11-27T04:00:00Z".to_string(),
        security_status: SecurityStatus::Clean,
    }
}

#[test]
fn t01_default_policy_enforces_strict_zero_trust_isolation() {
    let policy = SandboxPolicy::default();
    assert_eq!(policy.gpu_mode, GpuMode::AutoVgpu);
    assert_eq!(policy.network_mode, NetworkMode::Disabled);
    assert!(!policy.allow_clipboard);
    assert!(!policy.allow_audio_input);
    assert!(!policy.allow_video_input);
    assert!(!policy.game_dir_read_only);
    assert!(!policy.use_locale_emulator);
    assert!(policy.auto_snapshot_on_exit);
    assert!(policy.enabled_runtime_modules.is_empty());
}

#[test]
fn t02_validate_game_id_accepts_valid_and_rejects_malicious_inputs() {
    for valid in ["g1", "GV-001", "white_album_2", &"a".repeat(64)] {
        assert!(validate_game_id(valid).is_ok(), "应接受合法 ID: {valid}");
    }

    let long_id = "x".repeat(65);
    for invalid in [
        "",
        ".",
        "..",
        "../evil",
        r"..\evil",
        "a/b",
        r"a\b",
        "game:ads",
        "game id",
        "游戏01",
        "CON",
        "nul",
        "com1",
        long_id.as_str(),
    ] {
        assert!(
            validate_game_id(invalid).is_err(),
            "应拒绝非法 ID: {invalid}"
        );
    }
}

#[test]
fn t03_validate_safe_relative_path_blocks_traversal_and_absolute_paths() {
    let ok_path = validate_safe_relative_path("bin/sub\\Game_漢化.exe").unwrap();
    assert_eq!(
        ok_path,
        PathBuf::from("bin").join("sub").join("Game_漢化.exe")
    );

    for bad in [
        "",
        "   ",
        ".",
        "..",
        "../secret.txt",
        r"bin\..\..\Windows\System32\cmd.exe",
        "/etc/passwd",
        r"\Windows\System32",
        r"C:\Windows\notepad.exe",
        "C:relative.exe",
        "\\\\server\\share\\payload.exe",
        "bin//game.exe",
        "bin/evil.exe.",
        "bin/evil.exe ",
        "bad\0null.exe",
        "bad*wild?.exe",
    ] {
        assert!(
            matches!(
                validate_safe_relative_path(bad),
                Err(CoreError::UnsafeRelativePath { .. })
            ),
            "应拦截不安全相对路径: {bad:?}"
        );
    }
}

#[test]
fn t04_validate_safe_relative_path_blocks_reserved_devices_and_ntfs_ads() {
    for reserved in [
        "CON",
        "prn.txt",
        "Aux.sav",
        "NUL",
        "bin/COM1.exe",
        r"saves\lpt9.dat",
    ] {
        assert!(
            matches!(
                validate_safe_relative_path(reserved),
                Err(CoreError::ReservedDeviceName { .. })
            ),
            "应拦截保留设备名: {reserved}"
        );
    }

    for ads in [
        "save.dat:$DATA",
        r"slot1\config.ini:Zone.Identifier",
        "dir:hidden/game.exe",
    ] {
        assert!(
            matches!(
                validate_safe_relative_path(ads),
                Err(CoreError::AlternateDataStream { .. })
            ),
            "应拦截 NTFS ADS 路径: {ads}"
        );
    }
}

#[test]
fn t05_ensure_child_path_prevents_prefix_spoofing_and_parent_escape() {
    let root = Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1");

    // 正常子路径（路径尚不存在时词法校验生效）
    let valid = ensure_child_path(
        root,
        Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1\bin\game.exe"),
    )
    .expect("合法子路径应通过");
    assert_eq!(
        valid,
        PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1\bin\game.exe")
    );

    // 经典前缀欺骗：g1 vs g10
    let spoof = ensure_child_path(
        root,
        Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g10\game.exe"),
    );
    assert!(matches!(spoof, Err(CoreError::PathOutOfBounds { .. })));

    // 父目录穿越越界
    let escape = ensure_child_path(
        root,
        Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1\..\g2\game.exe"),
    );
    assert!(matches!(escape, Err(CoreError::PathOutOfBounds { .. })));

    // 等于 root 本身不属于真子路径，应拒绝
    let same = ensure_child_path(root, root);
    assert!(matches!(same, Err(CoreError::PathOutOfBounds { .. })));
}

#[test]
fn t06_vault_layout_paths_and_profile_dir_initialization() {
    let temp_base =
        std::env::temp_dir().join(format!("galvault-unit-vault-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_base);

    let vault = VaultLayout::new(&temp_base).expect("创建临时 VaultLayout 应成功");
    vault.ensure_vault_dirs().expect("创建顶层目录应成功");
    let profile_dir = vault
        .init_game_profile_dirs("game_01")
        .expect("初始化单游戏 Profile 应成功");

    assert!(vault.runtime_pack_dir().is_dir());
    assert!(vault.games_dir().is_dir());
    assert!(vault.snapshots_root().is_dir());
    assert!(vault.specs_root().is_dir());
    assert!(profile_dir.is_dir());
    assert!(vault.registry_dir("game_01").unwrap().is_dir());

    // 快照仓物理移出 Profiles，迁至宿主机独占 <Vault>\Snapshots\<GameID>
    let snap_dir = vault.game_snapshots_dir("game_01").unwrap();
    assert!(snap_dir.is_dir());
    assert_eq!(snap_dir, vault.snapshots_dir("game_01").unwrap());
    assert!(!paths_overlap(&snap_dir, &profile_dir).unwrap());
    let legacy_snap_dir = vault.legacy_game_snapshots_dir("game_01").unwrap();
    assert!(legacy_snap_dir.starts_with(&profile_dir));
    assert!(
        !legacy_snap_dir.exists(),
        "新初始化的游戏目录严禁在 Profiles 下创建旧版 Snapshots 子目录"
    );

    // 启动清单移入只读挂载目录 <Vault>\Specs\<GameID>\launch_spec.json
    let spec_dir = vault.game_spec_dir("game_01").unwrap();
    assert!(spec_dir.is_dir());
    assert!(!paths_overlap(&spec_dir, &profile_dir).unwrap());
    assert_eq!(
        vault.launch_spec_path("game_01").unwrap(),
        spec_dir.join(LAUNCH_SPEC_FILENAME)
    );
    assert_eq!(
        vault.legacy_launch_spec_path("game_01").unwrap(),
        profile_dir.join(LAUNCH_SPEC_FILENAME)
    );

    let subdirs = vault.save_subdirs("game_01").unwrap();
    assert_eq!(subdirs.len(), 5);
    for dir in &subdirs {
        assert!(dir.is_dir(), "标准存档子目录必须已创建: {dir:?}");
    }
    assert!(vault.guest_agent_exe_path().ends_with(GUEST_AGENT_EXE_NAME));
    assert!(
        vault
            .registry_file_path("game_01")
            .unwrap()
            .ends_with(r"Registry\game_hkcu.reg")
    );
    assert!(
        vault
            .agent_status_path("game_01")
            .unwrap()
            .ends_with(AGENT_STATUS_FILENAME)
    );
    assert!(
        vault
            .flush_signal_path("game_01")
            .unwrap()
            .ends_with(FLUSH_SIGNAL_FILENAME)
    );
    assert!(
        vault
            .flush_ack_path("game_01")
            .unwrap()
            .ends_with(FLUSH_ACK_FILENAME)
    );

    let _ = std::fs::remove_dir_all(&temp_base);
}

#[test]
fn t07_game_profile_resolves_managed_and_external_paths_safely() {
    let vault = VaultLayout::new(r"C:\__GalVaultTestFixtures\GalVaultData").unwrap();
    let mut profile = sample_game_profile("wa2");

    assert_eq!(
        profile.resolve_host_game_dir(&vault).unwrap(),
        PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\wa2")
    );
    assert_eq!(
        profile.resolve_host_exe_path(&vault).unwrap(),
        PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\wa2\bin\WA2.exe")
    );

    // 切换为原地外部引用模式
    profile.storage_mode = GameStorageMode::ExternalReference {
        root_dir: PathBuf::from(r"C:\__GalVaultTestFixtures\GalLibrary\WhiteAlbum2"),
    };
    assert_eq!(
        profile.resolve_host_exe_path(&vault).unwrap(),
        PathBuf::from(r"C:\__GalVaultTestFixtures\GalLibrary\WhiteAlbum2\bin\WA2.exe")
    );

    // 篡改 exe_relative_path 企图穿越外部目录边界
    profile.exe_relative_path = r"..\..\Windows\System32\calc.exe".to_string();
    assert!(profile.resolve_host_exe_path(&vault).is_err());
}

#[test]
fn t08_mount_guard_rejects_users_dir_games_root_and_writable_runtime_pack() {
    // 1. 严禁挂载 C:\Users 或具体用户个人目录
    for forbidden_user_dir in [
        r"C:\Users",
        r"C:\Users\__GalVaultTestUser",
        r"C:\Users\__GalVaultTestUser\Desktop\MyGame",
        r"C:\Users\__GalVaultTestUser\Documents",
        r"C:\Users\__GalVaultTestUser\AppData\Local\Temp",
        r"C:\Users\__GalVaultTestUser\Downloads\GalVaultFixture",
    ] {
        let err = validate_mapped_folder(&MappedFolderSpec {
            host_folder: PathBuf::from(forbidden_user_dir),
            sandbox_folder: SANDBOX_GAME_DIR.to_string(),
            read_only: true,
        });
        assert!(
            matches!(err, Err(CoreError::ForbiddenMount { .. })),
            "必须拦截用户目录挂载: {forbidden_user_dir}，实际结果：{err:?}"
        );
    }

    // 2. 严禁直接挂载整个 Games 或 Profiles 根目录
    for parent_root in [
        r"C:\__GalVaultTestFixtures\GalVaultData\Games",
        r"C:\__GalVaultTestFixtures\GalVaultData\Profiles",
    ] {
        let err = validate_mapped_folder(&MappedFolderSpec {
            host_folder: PathBuf::from(parent_root),
            sandbox_folder: SANDBOX_GAME_DIR.to_string(),
            read_only: false,
        });
        assert!(
            matches!(err, Err(CoreError::ForbiddenMount { .. })),
            "必须拦截整个父目录直接挂载: {parent_root}"
        );
    }

    // 3. RuntimePack 必须 read_only == true
    let writable_rt = validate_mapped_folder(&MappedFolderSpec {
        host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\RuntimePack"),
        sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
        read_only: false,
    });
    assert!(matches!(writable_rt, Err(CoreError::ForbiddenMount { .. })));

    // 4. 严禁挂载覆盖沙盒内系统目录（如 C:\Windows）
    let bad_sandbox_target = validate_mapped_folder(&MappedFolderSpec {
        host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1"),
        sandbox_folder: r"C:\Windows\System32".to_string(),
        read_only: true,
    });
    assert!(matches!(
        bad_sandbox_target,
        Err(CoreError::ForbiddenMount { .. })
    ));
}

#[test]
fn t09_mount_guard_allows_isolated_temp_and_target_test_vault_subdirs() {
    // 启用测试隔离特性后允许 %TEMP%\<test-vault>\Games\<id> 自动化测试挂载
    let temp_vault =
        VaultLayout::new(r"C:\Users\__GalVaultTestUser\AppData\Local\Temp\galvault-e2e-test\vault")
            .unwrap();
    let profile = sample_game_profile("demo_game");
    let cfg = SandboxStartConfig::for_game_session(&temp_vault, &profile);
    assert!(cfg.is_ok(), "隔离临时测试仓下的单游戏挂载应放行: {cfg:?}");
    let cfg = cfg.unwrap();
    assert_eq!(cfg.mapped_folders.len(), 4);
    assert!(
        cfg.mapped_folders
            .iter()
            .any(|m| m.sandbox_folder == GUEST_SPEC_DIR && m.read_only),
        "单游戏会话必须强制以只读方式挂载 C:\\GalVault\\Spec"
    );

    // 允许工作树 target\test-vault-*\Games\<id> 自动化测试挂载
    let target_vault =
        VaultLayout::new(r"C:\Users\__GalVaultTestUser\projects\workspace\target\test-vault-01")
            .unwrap();
    let cfg2 = SandboxStartConfig::for_game_session(&target_vault, &profile);
    assert!(
        cfg2.is_ok(),
        "target/test-vault-* 隔离仓下的单游戏挂载应放行: {cfg2:?}"
    );
}

#[test]
fn t10_wsb_inline_xml_escapes_special_chars_and_cjk_paths() {
    let policy = SandboxPolicy {
        gpu_mode: GpuMode::SoftwareOnly,
        game_dir_read_only: true,
        ..SandboxPolicy::default()
    };

    let config = SandboxStartConfig {
        policy,
        memory_mb: None,
        mapped_folders: vec![
            MappedFolderSpec {
                host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\RuntimePack"),
                sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
                read_only: true,
            },
            MappedFolderSpec {
                host_folder: PathBuf::from(
                    r"C:\__GalVaultTestFixtures\同人ゲーム\Tom & Jerry's 「体験版」",
                ),
                sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                read_only: true,
            },
            MappedFolderSpec {
                host_folder: PathBuf::from(
                    r"C:\__GalVaultTestFixtures\GalVaultData\Profiles\tj_01",
                ),
                sandbox_folder: SANDBOX_PROFILE_DIR.to_string(),
                read_only: false,
            },
        ],
    };

    let xml = build_wsb_inline_xml(&config).expect("XML 生成应成功");
    assert!(xml.contains("<vGPU>Disable</vGPU>"));
    assert!(xml.contains("<Networking>Disable</Networking>"));
    assert!(xml.contains("<ClipboardRedirection>Disable</ClipboardRedirection>"));
    assert!(xml.contains("<AudioInput>Disable</AudioInput>"));
    assert!(xml.contains("<VideoInput>Disable</VideoInput>"));
    assert!(xml.contains(concat!(
        "  <PrinterRedirection>Disable</PrinterRedirection>\n",
        "  <ProtectedClient>Enable</ProtectedClient>\n"
    )));
    assert_eq!(xml.matches("<ProtectedClient>").count(), 1);
    assert!(
        xml.contains(r"<HostFolder>C:\__GalVaultTestFixtures\同人ゲーム\Tom &amp; Jerry&apos;s 「体験版」</HostFolder>")
    );
    assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
    assert!(xml.contains("<ReadOnly>false</ReadOnly>"));

    // 单元测试覆盖全部 5 种 XML 实体字符转义
    assert_eq!(
        escape_xml_text(r#"A & B < C > D "E" 'F'"#),
        "A &amp; B &lt; C &gt; D &quot;E&quot; &apos;F&apos;"
    );
}

#[test]
fn t11_duplicate_or_overlapping_sandbox_mounts_are_rejected() {
    let config = SandboxStartConfig {
        policy: SandboxPolicy::default(),
        memory_mb: None,
        mapped_folders: vec![
            MappedFolderSpec {
                host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1"),
                sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                read_only: false,
            },
            MappedFolderSpec {
                host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g2"),
                sandbox_folder: r"c:\galvault\game\sub".to_string(),
                read_only: true,
            },
        ],
    };
    assert!(matches!(
        build_wsb_inline_xml(&config),
        Err(CoreError::ForbiddenMount { .. })
    ));
}

#[test]
fn sentinel_recognizes_new_extensions_and_disguised_names() {
    for ext in [
        "url",
        "scf",
        "vbe",
        "chm",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "jar",
        "inf",
        "sct",
        "library-ms",
        "searchconnector-ms",
        "settingcontent-ms",
    ] {
        for name in [
            format!("Saves/存档.{ext}"),
            format!("Saves/存档.{}", ext.to_ascii_uppercase()),
            format!("Saves/存档.{ext}.  "),
            format!("Saves/存档.{ext}:隐藏流:$DATA"),
        ] {
            let path = Path::new(&name);
            assert_eq!(
                extract_suspicious_extension(path).as_deref(),
                Some(ext),
                "扩展名识别错误：{name}"
            );
            assert!(is_suspicious_profile_file(path), "哨兵漏报：{name}");
        }
    }
}

#[test]
fn t12_suspicious_save_file_sentinel_detects_all_dangerous_extensions() {
    for dangerous in [
        "dropper.exe",
        "sub/HOOK.DLL",
        r"AppData_Roaming\autorun.BAT",
        "init.Cmd",
        "stage2.Ps1",
        "loader.vbs",
        "screensaver.SCR",
        "shortcut.lnk",
        "installer.msi",
        "dos.com",
        "panel.HTA",
        "job.wsf",
        // v1.0.1 补齐的 8 类高危扩展名
        "payload.js",
        "encoded.JSE",
        "host.wsh",
        "patch.MSP",
        "legacy.pif",
        "inject.reg",
        "panel.CPL",
        "console.msc",
        // NTFS 尾部句点/空格与 ADS 伪装绕过测试
        "stealth.exe.",
        "stealth.bat   ",
        "hidden.ps1:$DATA",
        "evil.reg.",
        "evil.js:$DATA",
    ] {
        assert!(
            is_suspicious_save_file(Path::new(dangerous)),
            "安全哨兵必须检出可疑文件: {dangerous}"
        );
    }

    for benign in [
        "save01.sav",
        "system.dat",
        "config.json",
        "screenshot.png",
        "readme.txt",
        "executable_notes.md",
        "no_extension",
    ] {
        assert!(
            !is_suspicious_save_file(Path::new(benign)),
            "安全哨兵不应误报普通存档文件: {benign}"
        );
    }

    // 精确放行合法注册表存档 Registry/game_hkcu.reg，拒绝一切其他 .reg 或穿越伪装
    for allowed_reg in [
        "Registry/game_hkcu.reg",
        r"Registry\game_hkcu.reg",
        "registry/GAME_HKCU.REG",
        r"REGISTRY\Game_Hkcu.Reg",
    ] {
        assert!(
            is_allowed_profile_registry_file(Path::new(allowed_reg)),
            "应精确放行合法注册表存档路径: {allowed_reg}"
        );
        assert!(
            !is_suspicious_profile_file(Path::new(allowed_reg)),
            "Profile 根判定应放行合法注册表存档: {allowed_reg}"
        );
    }

    for disallowed_reg in [
        "Registry/evil.reg",
        "Saves/Registry/game_hkcu.reg",
        "game_hkcu.reg",
        "Registry/sub/game_hkcu.reg",
        "Registry/../Registry/game_hkcu.reg",
        "/Registry/game_hkcu.reg",
        r"\Registry\game_hkcu.reg",
        r"C:\GalVault\Profile\Registry\game_hkcu.reg",
        "Registry/game_hkcu.reg.",
        "Registry/game_hkcu.reg ",
        "Registry/game_hkcu.reg:$DATA",
    ] {
        assert!(
            !is_allowed_profile_registry_file(Path::new(disallowed_reg)),
            "严禁放行非标准注册表路径或伪装路径: {disallowed_reg}"
        );
        assert!(
            is_suspicious_profile_file(Path::new(disallowed_reg)),
            "非标准 .reg 文件在 Profile 扫描中必须被拦截: {disallowed_reg}"
        );
    }
}

#[test]
fn run_installer_validates_nested_argument_limits_and_msi_properties() {
    let validate = |ext: &str, args| {
        LaunchSpec::new(
            "installer-nonce",
            "installer",
            LaunchAction::RunInstaller {
                installer_sandbox_path: format!(r"C:\GalVault\Input\setup.{ext}"),
                target_sandbox_dir: SANDBOX_GAME_DIR.into(),
                args,
            },
            vec![],
        )
        .validate()
    };
    assert!(validate("exe", vec!["甲".repeat(512); 4]).is_ok());
    for args in [
        vec![String::new(); 33],
        vec!["字".repeat(513)],
        vec!["a".repeat(410); 5],
    ] {
        assert!(validate("exe", args).is_err());
    }
    assert!(validate("msi", vec!["KEY=a\tb".into()]).is_ok());
    assert!(validate("exe", vec!["KEY=a\tb".into()]).is_err());
    assert!(validate("msi", vec!["/a\tb".into()]).is_err());
}

#[test]
fn launch_spec_taskbar_defaults_off_and_round_trips() {
    let mut spec = LaunchSpec::new(
        "nonce",
        "game",
        LaunchAction::run_game("Game.exe", false),
        vec![],
    );
    assert!(!spec.auto_hide_taskbar);
    let mut legacy = serde_json::to_value(&spec).unwrap();
    assert_eq!(legacy["autoHideTaskbar"], false);
    legacy.as_object_mut().unwrap().remove("autoHideTaskbar");
    assert_eq!(serde_json::from_value::<LaunchSpec>(legacy).unwrap(), spec);

    spec.auto_hide_taskbar = true;
    let value = serde_json::to_value(&spec).unwrap();
    assert_eq!(value["autoHideTaskbar"], true);
    assert_eq!(serde_json::from_value::<LaunchSpec>(value).unwrap(), spec);
}

#[test]
fn t13_launch_spec_and_agent_receipt_json_roundtrip() {
    let spec = LaunchSpec::new(
        "nonce-9f8e7d",
        "wa2",
        LaunchAction::RunGame {
            exe_relative_path: r"bin\WA2.exe".to_string(),
            args: vec!["--windowed".to_string()],
            working_dir_relative: Some("bin".to_string()),
            use_locale_emulator: true,
        },
        vec![
            RuntimeModuleId::VcRedistDx9,
            RuntimeModuleId::LavFilters,
            RuntimeModuleId::LocaleEmulator,
            RuntimeModuleId::NotoCjkJpFonts,
        ],
    );
    spec.validate().expect("合法 LaunchSpec 校验应通过");

    let json = serde_json::to_string_pretty(&spec).unwrap();
    assert!(json.contains(r#""kind": "runGame""#));
    assert!(json.contains(r#""useLocaleEmulator": true"#));
    assert!(json.contains(r#""registrySyncIntervalSecs": 30"#));

    let decoded: LaunchSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, spec);

    // 同时验证隔离解压动作往返序列化与路径校验
    let extract_spec = LaunchSpec::new(
        "nonce-archive-1",
        "new_game",
        LaunchAction::ExtractArchive {
            archive_sandbox_path: r"C:\GalVault\Input\game.7z".to_string(),
            password: None,
            password_file: Some(crate::protocol::ARCHIVE_PASSWORD_FILENAME.into()),
            output_sandbox_dir: SANDBOX_GAME_DIR.to_string(),
            is_multi_part: false,
            format_hint: None,
            payload_offset: None,
            payload_length: None,
        },
        vec![RuntimeModuleId::SevenZipCli],
    );
    extract_spec.validate().expect("隔离解压指令校验应通过");
    let extract_roundtrip: LaunchSpec =
        serde_json::from_str(&serde_json::to_string(&extract_spec).unwrap()).unwrap();
    assert_eq!(extract_roundtrip, extract_spec);
    let mut legacy = serde_json::to_value(&extract_spec).unwrap();
    assert_eq!(legacy["action"]["isMultiPart"], false);
    assert!(legacy["action"].get("formatHint").is_none());
    assert!(legacy["action"].get("payloadOffset").is_none());
    assert!(legacy["action"].get("payloadLength").is_none());
    legacy["action"]
        .as_object_mut()
        .unwrap()
        .remove("isMultiPart");
    assert_eq!(
        serde_json::from_value::<LaunchSpec>(legacy).unwrap(),
        extract_spec
    );

    // 验证 AgentStatusReceipt 往返序列化
    let receipt = AgentStatusReceipt {
        session_nonce: "nonce-9f8e7d".to_string(),
        phase: AgentPhase::LaunchGame,
        state: AgentLifecycleState::Completed,
        game_pid: Some(4820),
        exit_code: Some(0),
        started_at_ms: 1_700_000_000_000,
        updated_at_ms: 1_700_000_060_000,
        finished_at_ms: Some(1_700_000_060_500),
        synced_registry_keys: vec![r"HKCU\Software\Leaf\WA2".to_string()],
        migrated_appdata_dirs: vec!["Leaf".to_string()],
        candidate_executables: Vec::new(),
        message: Some("正常退出并完成终态注册表刷盘".to_string()),
        diagnostics: None,
    };
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    let receipt_back: AgentStatusReceipt = serde_json::from_str(&receipt_json).unwrap();
    assert_eq!(receipt_back, receipt);
}

#[test]
fn archive_payload_range_requires_a_supported_single_volume_format() {
    let spec = |hint: Option<&str>, is_multi_part, payload_offset, payload_length| {
        LaunchSpec::new(
            "embedded",
            "game",
            LaunchAction::ExtractArchive {
                archive_sandbox_path: r"C:\GalVault\Input\游戏.mkv".into(),
                output_sandbox_dir: SANDBOX_GAME_DIR.into(),
                password: None,
                password_file: None,
                is_multi_part,
                format_hint: hint.map(str::to_owned),
                payload_offset,
                payload_length,
            },
            vec![RuntimeModuleId::SevenZipCli],
        )
    };
    for hint in ["7z", "zip", "rar"] {
        let valid = spec(Some(hint), false, Some(7168), Some(123));
        valid.validate().unwrap();
        let json = serde_json::to_value(&valid).unwrap();
        assert_eq!(json["action"]["payloadOffset"], 7168);
        assert_eq!(json["action"]["payloadLength"], 123);
        assert_eq!(serde_json::from_value::<LaunchSpec>(json).unwrap(), valid);
        spec(Some(hint), false, None, Some(1)).validate().unwrap();
        spec(Some(hint), false, Some(1), None).validate().unwrap();
    }
    for (hint, split) in [
        (Some("7z"), true),
        (None, false),
        (Some("iso"), false),
        (Some("tar"), false),
    ] {
        spec(hint, split, Some(0), None).validate().unwrap();
        assert!(matches!(
            spec(hint, split, Some(1), None).validate(),
            Err(CoreError::InvalidArgument {
                field: "payload_offset",
                ..
            })
        ));
        assert!(matches!(
            spec(hint, split, None, Some(1)).validate(),
            Err(CoreError::InvalidArgument {
                field: "payload_length",
                ..
            })
        ));
    }
    for (offset, len) in [(0, 0), (u64::MAX, 1), (1, u64::MAX)] {
        assert!(matches!(
            spec(Some("zip"), false, Some(offset), Some(len)).validate(),
            Err(CoreError::InvalidArgument {
                field: "payload_length",
                ..
            })
        ));
    }
}

#[test]
fn archive_format_hint_is_checked_on_decode_and_on_direct_construction() {
    let spec = |hint: &str| {
        LaunchSpec::new(
            "archive",
            "game",
            LaunchAction::ExtractArchive {
                archive_sandbox_path: r"C:\GalVault\Input\游戏.mp4".into(),
                output_sandbox_dir: SANDBOX_GAME_DIR.into(),
                password: None,
                password_file: None,
                is_multi_part: false,
                format_hint: Some(hint.into()),
                payload_offset: None,
                payload_length: None,
            },
            vec![],
        )
    };
    assert_eq!(
        ALLOWED_ARCHIVE_FORMAT_HINTS,
        ["7z", "zip", "rar", "iso", "tar"]
    );
    for hint in ALLOWED_ARCHIVE_FORMAT_HINTS {
        let valid = spec(hint);
        valid.validate().unwrap();
        let json = serde_json::to_value(&valid).unwrap();
        assert_eq!(json["action"]["formatHint"], hint);
        assert_eq!(serde_json::from_value::<LaunchSpec>(json).unwrap(), valid);
    }
    for hint in [
        "",
        "ZIP",
        "7Z",
        "TAR",
        "tar.gz",
        " zip",
        "zip ",
        "-tzip",
        "rar\0",
        "iso\n",
        "7z -o外部",
    ] {
        let invalid = spec(hint);
        for result in [validate_archive_format_hint(hint), invalid.validate()] {
            assert!(matches!(
                result,
                Err(CoreError::InvalidArgument {
                    field: "format_hint",
                    ..
                })
            ));
        }
        let json = serde_json::to_string(&invalid).unwrap();
        assert!(serde_json::from_str::<LaunchSpec>(&json).is_err());
    }
    for value in [
        serde_json::Value::Null,
        7.into(),
        serde_json::json!(["zip"]),
    ] {
        let mut json = serde_json::to_value(spec("zip")).unwrap();
        json["action"]["formatHint"] = value;
        assert!(serde_json::from_value::<LaunchSpec>(json).is_err());
    }
}

#[test]
fn t14_wsb_raw_cli_outputs_match_adr_0002_pascal_case_contract() {
    let start_raw = r#"{"Id": "550e8400-e29b-41d4-a716-446655440000"}"#;
    let parsed_start: WsbRawStartOutput = serde_json::from_str(start_raw).unwrap();
    assert_eq!(parsed_start.id, "550e8400-e29b-41d4-a716-446655440000");
    assert_eq!(
        serde_json::to_value(&parsed_start).unwrap()["Id"],
        "550e8400-e29b-41d4-a716-446655440000"
    );

    let empty_list_raw = r#"{"WindowsSandboxEnvironments": []}"#;
    let parsed_empty: WsbRawListOutput = serde_json::from_str(empty_list_raw).unwrap();
    assert!(parsed_empty.windows_sandbox_environments.is_empty());

    let active_list_raw =
        r#"{"WindowsSandboxEnvironments": [{"Id": "550e8400-e29b-41d4-a716-446655440000"}]}"#;
    let parsed_active: WsbRawListOutput = serde_json::from_str(active_list_raw).unwrap();
    assert_eq!(parsed_active.windows_sandbox_environments.len(), 1);

    let exec_raw = r#"{"ExitCode": -1073741515}"#;
    let parsed_exec: WsbRawExecOutput = serde_json::from_str(exec_raw).unwrap();
    assert_eq!(parsed_exec.exit_code, -1073741515);
}

#[test]
fn t15_agent_phase_cli_and_hkcu_ignore_list_helpers() {
    for phase in [
        AgentPhase::SystemSetup,
        AgentPhase::LaunchGame,
        AgentPhase::FlushNow,
    ] {
        let cli = phase.as_cli_arg();
        assert_eq!(AgentPhase::from_cli_arg(cli).unwrap(), phase);
    }
    assert!(AgentPhase::from_cli_arg("unknown").is_err());

    assert!(is_ignored_hkcu_software_key("Microsoft"));
    assert!(is_ignored_hkcu_software_key("CLASSES"));
    assert!(is_ignored_hkcu_software_key("RegisteredApplications"));
    assert!(!is_ignored_hkcu_software_key("Nitroplus"));
    assert!(is_ignored_wow6432_key("Policies"));
    assert!(!is_ignored_wow6432_key("TypeMoon"));
}

#[test]
fn t16_runtime_modules_and_domain_models_roundtrip() {
    assert_eq!(RuntimeModuleId::ALL.len(), 11);
    for module in RuntimeModuleId::ALL {
        assert!(!module.display_name().is_empty());
        assert!(!module.description().is_empty());
        assert!(!module.subdir_name().is_empty());
        assert!(!module.requires_manual_import(), "{module:?}");
    }
    assert_eq!(
        RuntimeModuleId::ALL
            .into_iter()
            .filter(RuntimeModuleId::is_rpg_maker_rtp)
            .collect::<Vec<_>>(),
        [
            RuntimeModuleId::RpgMakerXpRtp,
            RuntimeModuleId::RpgMakerVxRtp,
            RuntimeModuleId::RpgMakerVxAceRtp,
        ]
    );
    assert_eq!(MAX_AUTO_SNAPSHOTS_PER_GAME, 10);

    let mut profile = sample_game_profile("fate_sn");
    profile.policy.network_mode = NetworkMode::Enabled;
    assert_eq!(
        profile.compute_security_status(0),
        SecurityStatus::NetworkingEnabled
    );
    assert_eq!(
        profile.compute_security_status(3),
        SecurityStatus::SuspiciousAlert { count: 3 }
    );

    let encoded = serde_json::to_string(&profile).unwrap();
    let decoded: GameProfile = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, profile);
}

#[test]
fn t17_mock_sandbox_provider_trait_object_safety_and_lifecycle() {
    #[derive(Default)]
    struct MockSandboxProvider {
        active_ids: Mutex<Vec<String>>,
    }

    impl SandboxProvider for MockSandboxProvider {
        fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
            let _xml = build_wsb_inline_xml(config)?;
            let id = "mock-sandbox-001".to_string();
            self.active_ids.lock().unwrap().push(id.clone());
            Ok(id)
        }

        fn connect(&self, _sandbox_id: &str) -> CoreResult<()> {
            Ok(())
        }

        fn exec(&self, _sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
            assert!(!request.command.is_empty());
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

    let provider: Box<dyn SandboxProvider> = Box::new(MockSandboxProvider::default());
    let vault = VaultLayout::new(r"C:\__GalVaultTestFixtures\GalVaultData").unwrap();
    let profile = sample_game_profile("steins_gate");
    let start_cfg = SandboxStartConfig::for_game_session(&vault, &profile).unwrap();

    let id = provider.start(&start_cfg).unwrap();
    provider.connect(&id).unwrap();
    let code = provider
        .exec(
            &id,
            &SandboxExecRequest {
                run_as: SandboxRunAs::System,
                command: format!(
                    "{} --phase {}",
                    SANDBOX_GUEST_AGENT_EXE,
                    AgentPhase::SystemSetup.as_cli_arg()
                ),
                working_directory: None,
            },
        )
        .unwrap();
    assert_eq!(code, 0);
    assert_eq!(provider.list().unwrap(), vec![id.clone()]);
    provider.stop(&id).unwrap();
    assert!(provider.list().unwrap().is_empty());

    let not_ready_err = CoreError::SandboxProvider {
        operation: "exec",
        exit_code: Some(WSB_ERR_NO_SUCH_LOGON_SESSION),
        message: "会话尚未就绪".to_string(),
    };
    assert!(not_ready_err.is_session_not_ready());
}

#[test]
fn t18_flush_ack_roundtrip_constants_and_session_nonce_matching() {
    assert_eq!(GUEST_SPEC_DIR, r"C:\GalVault\Spec");
    assert_eq!(SANDBOX_SPEC_DIR, GUEST_SPEC_DIR);
    assert_eq!(
        SANDBOX_LAUNCH_SPEC_PATH,
        r"C:\GalVault\Spec\launch_spec.json"
    );
    assert_eq!(
        SANDBOX_FLUSH_ACK_PATH,
        r"C:\GalVault\Profile\flush_ack.json"
    );
    assert_eq!(MAX_AGENT_STATUS_BYTES, 256 * 1024);
    assert_eq!(MAX_ZIP_ENTRIES, 20_000);

    let ack = FlushAck {
        session_nonce: "nonce-session-42".to_string(),
        token: "tok-power-001".to_string(),
        flushed_at: "2026-11-29T03:00:00Z".to_string(),
        registry_exported: true,
        synced_key_count: 3,
        source: Some("signal".to_string()),
        error: None,
    };
    ack.validate().expect("合法 FlushAck 应校验通过");
    assert!(ack.matches_session("nonce-session-42", Some("tok-power-001")));
    assert!(ack.matches_session("nonce-session-42", None));
    assert!(!ack.matches_session("nonce-other", Some("tok-power-001")));
    assert!(!ack.matches_session("nonce-session-42", Some("tok-wrong")));
    assert!(!ack.matches_session("", None));

    let json = serde_json::to_string_pretty(&ack).unwrap();
    assert!(json.contains(r#""sessionNonce": "nonce-session-42""#));
    assert!(json.contains(r#""registryExported": true"#));
    let decoded: FlushAck = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, ack);

    // 验证最小字段向后兼容反序列化
    let minimal_ack_json = r#"{
            "sessionNonce": "nonce-min",
            "token": "tok-1",
            "flushedAt": "2026-11-29T03:01:00Z",
            "registryExported": false
        }"#;
    let min_ack: FlushAck = serde_json::from_str(minimal_ack_json).unwrap();
    assert_eq!(min_ack.synced_key_count, 0);
    assert!(min_ack.source.is_none());
    assert!(min_ack.error.is_none());

    // 空 nonce 或空 token 须被 validate 拒绝
    let bad_ack = FlushAck {
        session_nonce: "   ".to_string(),
        ..ack
    };
    assert!(bad_ack.validate().is_err());

    // AgentStatusReceipt 会话核对与向后兼容缺省字段
    let minimal_receipt_json = r#"{
            "sessionNonce": "nonce-99",
            "phase": "launchGame",
            "state": "gameRunning",
            "startedAtMs": 1000,
            "updatedAtMs": 2000
        }"#;
    let receipt: AgentStatusReceipt = serde_json::from_str(minimal_receipt_json).unwrap();
    assert!(receipt.matches_session("nonce-99"));
    assert!(!receipt.matches_session("nonce-other"));
    assert!(!receipt.matches_session("  "));
    assert!(receipt.game_pid.is_none());
    assert!(receipt.exit_code.is_none());
}

#[test]
fn t19_limited_file_reads_enforce_exact_byte_cap_and_reject_oversize() {
    let temp_dir =
        std::env::temp_dir().join(format!("galvault-unit-limited-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();

    let exact_path = temp_dir.join("exact.txt");
    let over_path = temp_dir.join("over.txt");
    let invalid_utf8_path = temp_dir.join("bad_utf8.bin");
    let json_path = temp_dir.join("ack.json");

    std::fs::write(&exact_path, vec![b'a'; 128]).unwrap();
    std::fs::write(&over_path, vec![b'b'; 129]).unwrap();
    std::fs::write(&invalid_utf8_path, [0xFF, 0xFE, 0x00]).unwrap();
    std::fs::write(
            &json_path,
            r#"{"sessionNonce":"n1","token":"t1","flushedAt":"2026-11-29T00:00:00Z","registryExported":true}"#,
        )
        .unwrap();

    // 恰好等于上限允许通过
    let exact = read_string_limited(&exact_path, 128).expect("等于上限的文件应正常读取");
    assert_eq!(exact.len(), 128);

    // 超出上限 1 字节立即返回 CoreError::FileTooLarge
    let err = read_file_limited(&over_path, 128);
    assert!(
        matches!(
            err,
            Err(CoreError::FileTooLarge {
                limit_bytes: 128,
                ..
            })
        ),
        "超出上限 1 字节必须返回 FileTooLarge，实际: {err:?}"
    );
    let str_err = read_string_limited(&over_path, 128);
    assert!(matches!(
        str_err,
        Err(CoreError::FileTooLarge {
            limit_bytes: 128,
            ..
        })
    ));

    // 非法 UTF-8 返回 Io(InvalidData)
    assert!(read_string_limited(&invalid_utf8_path, 64).is_err());

    // 目录不可作为普通文件读取
    assert!(read_file_limited(&temp_dir, 64).is_err());

    // read_json_limited 正常解析与超限拒绝
    let parsed: FlushAck = read_json_limited(
        &json_path,
        MAX_AGENT_STATUS_BYTES,
        "读取测试 flush_ack.json",
    )
    .unwrap();
    assert_eq!(parsed.session_nonce, "n1");
    assert!(matches!(
        read_json_limited::<FlushAck>(&json_path, 16, "超限读取"),
        Err(CoreError::FileTooLarge {
            limit_bytes: 16,
            ..
        })
    ));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn t20_bidirectional_paths_overlap_handles_case_separators_verbatim_and_nonexistent() {
    // 相同路径（大小写、斜杠、尾随分隔符与 \\?\ 前缀归一化）
    assert!(
        paths_overlap(
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1"),
            Path::new(r"\\?\c:/__GalVaultTestFixtures/galvaultdata/games/G1\"),
        )
        .unwrap()
    );

    // 双向祖先与后代均必须判定重叠
    assert!(
        paths_overlap(
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData"),
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1\sub"),
        )
        .unwrap()
    );
    assert!(
        paths_overlap(
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Profiles\g1"),
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData"),
        )
        .unwrap()
    );

    // 防前缀欺骗：g1 与 g10 绝不重叠
    assert!(
        !paths_overlap(
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g1"),
            Path::new(r"C:\__GalVaultTestFixtures\GalVaultData\Games\g10"),
        )
        .unwrap()
    );

    // 不同盘符不重叠
    assert!(
        !paths_overlap(
            Path::new(r"C:\__GalVaultTestFixtures\Games\wa2"),
            Path::new(r"D:\__GalVaultTestFixtures\Games\wa2"),
        )
        .unwrap()
    );

    // 相对路径应拒绝报错
    assert!(
        paths_overlap(
            Path::new("relative/a"),
            Path::new(r"D:\__GalVaultTestFixtures\Games\a")
        )
        .is_err()
    );
}

#[test]
fn t21_mapped_folder_host_overlap_spec_readonly_and_snapshots_forbidden() {
    // 1. 两个 MappedFolderSpec 的宿主机路径存在祖先/后代或相同重叠时必须拒绝
    let overlapping_host_cfg = SandboxStartConfig {
        policy: SandboxPolicy::default(),
        memory_mb: None,
        mapped_folders: vec![
            MappedFolderSpec {
                host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\Library\MyGame"),
                sandbox_folder: SANDBOX_GAME_DIR.to_string(),
                read_only: true,
            },
            MappedFolderSpec {
                host_folder: PathBuf::from(r"c:/__GalVaultTestFixtures/library/mygame/saves"),
                sandbox_folder: SANDBOX_PROFILE_DIR.to_string(),
                read_only: false,
            },
        ],
    };
    assert!(matches!(
        overlapping_host_cfg.validate(),
        Err(CoreError::ForbiddenMount { .. })
    ));
    assert!(matches!(
        build_wsb_inline_xml(&overlapping_host_cfg),
        Err(CoreError::ForbiddenMount { .. })
    ));

    // 2. C:\GalVault\Spec 与 C:\GalVault\RuntimePack 必须强制只读（即便宿主机目录名不同）
    let writable_spec = validate_mapped_folder(&MappedFolderSpec {
        host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\GalVaultData\Specs\g1"),
        sandbox_folder: GUEST_SPEC_DIR.to_string(),
        read_only: false,
    });
    assert!(matches!(
        writable_spec,
        Err(CoreError::ForbiddenMount { .. })
    ));
    let writable_rt_by_target = validate_mapped_folder(&MappedFolderSpec {
        host_folder: PathBuf::from(r"C:\__GalVaultTestFixtures\CustomTools"),
        sandbox_folder: SANDBOX_RUNTIME_DIR.to_string(),
        read_only: false,
    });
    assert!(matches!(
        writable_rt_by_target,
        Err(CoreError::ForbiddenMount { .. })
    ));

    // 3. 严禁挂载 Snapshots / Specs 根目录以及任意 Vault 快照仓子目录
    for forbidden_host in [
        r"C:\__GalVaultTestFixtures\GalVaultData\Snapshots",
        r"C:\__GalVaultTestFixtures\GalVaultData\Specs",
        r"C:\__GalVaultTestFixtures\GalVaultData\Snapshots\g1",
        r"C:\__GalVaultTestFixtures\GalVaultData\Profiles\g1\Snapshots",
    ] {
        let err = validate_mapped_folder(&MappedFolderSpec {
            host_folder: PathBuf::from(forbidden_host),
            sandbox_folder: SANDBOX_GAME_DIR.to_string(),
            read_only: true,
        });
        assert!(
            matches!(err, Err(CoreError::ForbiddenMount { .. })),
            "必须拦截禁止挂载的快照/规格目录: {forbidden_host}"
        );
    }

    // 4. ExternalReference 与 Vault 根目录存在双向重叠（祖先或后代）必须被 for_game_session 拒绝
    let vault = VaultLayout::new(r"C:\__GalVaultTestFixtures\GalVaultData").unwrap();
    for overlapping_ext in [
        r"C:\__GalVaultTestFixtures",
        r"C:\__GalVaultTestFixtures\GalVaultData",
        r"C:\__GalVaultTestFixtures\GalVaultData\Games\other",
        r"C:\__GalVaultTestFixtures\GalVaultData\Snapshots\g1",
    ] {
        let mut ext_profile = sample_game_profile("ext_01");
        ext_profile.storage_mode = GameStorageMode::ExternalReference {
            root_dir: PathBuf::from(overlapping_ext),
        };
        let res = SandboxStartConfig::for_game_session(&vault, &ext_profile);
        assert!(
            matches!(res, Err(CoreError::ForbiddenMount { .. })),
            "外部引用目录与 Vault 重叠必须拦截: {overlapping_ext}"
        );
    }
}

#[cfg(windows)]
#[test]
fn t22_windows_junction_reparse_point_blocked_before_canonicalize() {
    use std::process::Command;

    let base = std::env::temp_dir().join(format!("galvault-unit-junction-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let vault = VaultLayout::new(base.join("vault")).unwrap();
    vault.ensure_vault_dirs().unwrap();
    vault.init_game_profile_dirs("game_b").unwrap();

    let target_b = vault.profile_dir("game_b").unwrap();
    let secret_file = target_b.join("agent_status.json");
    std::fs::write(&secret_file, r#"{"sessionNonce":"b"}"#).unwrap();

    // 使用无需管理员权限的 mklink /J 构造同 Vault 跨游戏目录联接：Profiles\game_a -> Profiles\game_b
    let junction_a = vault.profiles_dir().join("game_a");
    let output = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_a.to_string_lossy(),
            &target_b.to_string_lossy(),
        ])
        .output()
        .expect("调用 mklink /J 创建目录联接应成功");
    assert!(
        output.status.success(),
        "mklink /J 失败: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 1. 核实 is_reparse_point_meta 与路径检测命中 Junction，普通目录不误报
    let j_meta = std::fs::symlink_metadata(&junction_a).unwrap();
    let b_meta = std::fs::symlink_metadata(&target_b).unwrap();
    assert!(is_reparse_point_meta(&j_meta));
    assert!(!is_reparse_point_meta(&b_meta));
    assert!(is_reparse_point_path(&junction_a).unwrap());
    assert!(!is_reparse_point_path(&target_b).unwrap());

    // 2. 在 canonicalize 之前逐级拒绝重解析点（含深层未创建或已存在子路径）
    assert!(matches!(
        ensure_not_reparse_point(&junction_a),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    assert!(matches!(
        ensure_no_reparse_points_under_root(vault.root(), &junction_a.join("Saves")),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    assert!(matches!(
        ensure_no_reparse_points_in_path(&junction_a.join("Saves")),
        Err(CoreError::ReparsePointDetected { .. })
    ));

    // 3. VaultLayout::profile_dir 与 ensure_game_paths_no_reparse_points 均拦截同根跨仓 Junction
    assert!(matches!(
        vault.profile_dir("game_a"),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    assert!(matches!(
        vault.ensure_game_paths_no_reparse_points("game_a"),
        Err(CoreError::ReparsePointDetected { .. })
    ));

    // 4. validate_mapped_folder 在 canonicalize 前拦截 Junction 挂载
    let mount_err = validate_mapped_folder(&MappedFolderSpec {
        host_folder: junction_a.clone(),
        sandbox_folder: SANDBOX_PROFILE_DIR.to_string(),
        read_only: false,
    });
    assert!(matches!(mount_err, Err(CoreError::ForbiddenMount { .. })));

    // 5. 拒绝使用 junction\..\game_b 词法穿越绕过重解析点检查
    let parent_bypass = junction_a.join("..").join("game_b");
    assert!(ensure_no_reparse_points_under_root(vault.root(), &parent_bypass).is_err());

    // 安全移除 Junction 自身后清理临时目录（绝不影响目标目录外部文件）
    std::fs::remove_dir(&junction_a).unwrap();
    assert!(
        secret_file.is_file(),
        "删除 Junction 自身不应删掉目标目录内文件"
    );
    let _ = std::fs::remove_dir_all(&base);
}

fn build_raw_zip_with_duplicate_entries(
    entry_name: &str,
    count: usize,
    comment: &[u8],
    force_zip64: bool,
) -> Vec<u8> {
    let name_bytes = entry_name.as_bytes();
    let name_len = name_bytes.len() as u16;
    let mut out = Vec::new();
    let mut local_offsets = Vec::with_capacity(count);

    for _ in 0..count {
        let offset = out.len() as u32;
        local_offsets.push(offset);
        // Local file header (30 bytes + name)
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // compression: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (empty)
        out.extend_from_slice(&0u32.to_le_bytes()); // comp size
        out.extend_from_slice(&0u32.to_le_bytes()); // uncomp size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u64;
    for offset in local_offsets {
        // Central directory header (46 bytes + name)
        out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // compression
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc32
        out.extend_from_slice(&0u32.to_le_bytes()); // comp size
        out.extend_from_slice(&0u32.to_le_bytes()); // uncomp size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(name_bytes);
    }
    let cd_size = out.len() as u64 - cd_offset;

    let use_zip64 = force_zip64 || count >= u16::MAX as usize;
    if use_zip64 {
        let z64_eocd_offset = out.len() as u64;
        out.extend_from_slice(&0x0606_4b50_u32.to_le_bytes());
        out.extend_from_slice(&44u64.to_le_bytes()); // remaining size
        out.extend_from_slice(&45u16.to_le_bytes()); // version made by
        out.extend_from_slice(&45u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u32.to_le_bytes()); // disk num
        out.extend_from_slice(&0u32.to_le_bytes()); // cd start disk
        out.extend_from_slice(&(count as u64).to_le_bytes());
        out.extend_from_slice(&(count as u64).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());

        // ZIP64 EOCD Locator (20 bytes)
        out.extend_from_slice(&0x0706_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // disk with zip64 eocd
        out.extend_from_slice(&z64_eocd_offset.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes()); // total disks
    }

    // Standard EOCD (22 bytes + comment)
    let eocd_entries = if use_zip64 { u16::MAX } else { count as u16 };
    let eocd_cd_size = if use_zip64 { u32::MAX } else { cd_size as u32 };
    let eocd_cd_offset = if use_zip64 {
        u32::MAX
    } else {
        cd_offset as u32
    };
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&eocd_entries.to_le_bytes());
    out.extend_from_slice(&eocd_entries.to_le_bytes());
    out.extend_from_slice(&eocd_cd_size.to_le_bytes());
    out.extend_from_slice(&eocd_cd_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

#[test]
fn t20_zip_central_directory_guard_blocks_duplicate_name_flood_and_supports_zip64() {
    use std::io::{Cursor, Seek};

    // 1. 合法带尾部注释的 ZIP 通过预检，且流指针复位到偏移 0
    let ok_zip = build_raw_zip_with_duplicate_entries("Saves/slot.sav", 3, b"tail-comment", false);
    let mut cursor = Cursor::new(ok_zip);
    validate_zip_central_directory_limits(&mut cursor, 5).expect("3 条合法记录应通过 5 条上限");
    assert_eq!(
        cursor.stream_position().unwrap(),
        0,
        "预检通过后必须复位游标到 0"
    );
    let mut standard = zip::ZipArchive::new(cursor).unwrap();
    assert_eq!(standard.by_index(0).unwrap().name(), "Saves/slot.sav");

    // 2. 构造超过 max_entries 的同名重复记录（若直接进 ZipArchive::new 会按文件名去重为 1 条），必须被预检拦截
    let dup_flood = build_raw_zip_with_duplicate_entries("Saves/dup.sav", 16, b"", false);
    let mut dup_cursor = Cursor::new(dup_flood);
    let err = validate_zip_central_directory_limits(&mut dup_cursor, 10)
        .expect_err("16 条同名重复中央目录记录必须被 10 条上限拦截");
    assert!(err.to_string().contains("条目总数"));

    // 3. EOCD 声称只有一条记录，第一条之后仍有剩余目录字节。
    let mut spoofed_eocd = build_raw_zip_with_duplicate_entries("Saves/dup.sav", 16, b"", false);
    let eocd_start = spoofed_eocd.len() - 22;
    spoofed_eocd[eocd_start + 8..eocd_start + 10].copy_from_slice(&1u16.to_le_bytes());
    spoofed_eocd[eocd_start + 10..eocd_start + 12].copy_from_slice(&1u16.to_le_bytes());
    let mut spoof_cursor = Cursor::new(spoofed_eocd);
    assert!(
        validate_zip_central_directory_limits(&mut spoof_cursor, 10).is_err(),
        "EOCD 谎报少量条目但实际中央目录超限时，流式步进必须立即拒绝"
    );

    // 4. ZIP64 合法小归档放行，ZIP64 超限同名记录拦截
    let z64_ok = build_raw_zip_with_duplicate_entries("Saves/z64.sav", 4, b"z64", true);
    let mut z64_ok_cursor = Cursor::new(z64_ok);
    validate_zip_central_directory_limits(&mut z64_ok_cursor, 10)
        .expect("合法 ZIP64 归档应通过预检");
    assert_eq!(z64_ok_cursor.stream_position().unwrap(), 0);
    let mut zip64 = zip::ZipArchive::new(z64_ok_cursor).unwrap();
    assert_eq!(zip64.by_index(0).unwrap().name(), "Saves/z64.sav");

    let z64_flood = build_raw_zip_with_duplicate_entries("Saves/z64.sav", 12, b"", true);
    let mut z64_flood_cursor = Cursor::new(z64_flood);
    assert!(
        validate_zip_central_directory_limits(&mut z64_flood_cursor, 10).is_err(),
        "ZIP64 超限同名记录必须被拦截"
    );

    // 5. 截断/非 ZIP 字节流与超大声称条目（MAX_ZIP_ENTRIES + 1）均被拒绝
    let mut garbage = Cursor::new(b"NOT_A_ZIP_FILE_AT_ALL_0123456789".to_vec());
    assert!(validate_zip_central_directory_limits(&mut garbage, MAX_ZIP_ENTRIES).is_err());

    let prod_limit_flood =
        build_raw_zip_with_duplicate_entries("Saves/same.sav", MAX_ZIP_ENTRIES + 1, b"", false);
    let mut prod_cursor = Cursor::new(prod_limit_flood);
    let prod_err = validate_zip_central_directory_limits(&mut prod_cursor, MAX_ZIP_ENTRIES)
        .expect_err("20,001 条同名重复记录必须被 MAX_ZIP_ENTRIES 预检拦截");
    assert!(prod_err.to_string().contains("20000"));
}

#[test]
fn t21_zip_guard_requires_one_consistent_footer() {
    use std::io::Cursor;

    let standard = build_raw_zip_with_duplicate_entries("slot.sav", 1, b"", false);
    let mut ambiguous = standard.clone();
    ambiguous.extend_from_slice(&standard[standard.len() - 22..]);
    let error = validate_zip_central_directory_limits(&mut Cursor::new(ambiguous), 1).unwrap_err();
    assert!(error.to_string().contains("未与 EOCD 紧密衔接"));

    let mut trailing = standard.clone();
    trailing.push(0);
    let error = validate_zip_central_directory_limits(&mut Cursor::new(trailing), 1).unwrap_err();
    assert!(error.to_string().contains("精确抵达文件尾"));

    let eocd_offset = standard.len() - 22;
    let mut gap = standard;
    gap.insert(eocd_offset, 0);
    let error = validate_zip_central_directory_limits(&mut Cursor::new(gap), 1).unwrap_err();
    assert!(error.to_string().contains("未与 EOCD 紧密衔接"));

    let mut zip64 = build_raw_zip_with_duplicate_entries("slot.sav", 1, b"", true);
    let eocd_offset = zip64.len() - 22;
    zip64[eocd_offset + 10..eocd_offset + 12].copy_from_slice(&2u16.to_le_bytes());
    let error = validate_zip_central_directory_limits(&mut Cursor::new(&zip64), 2).unwrap_err();
    assert!(error.to_string().contains("EOCD 字段不一致"));

    zip64[eocd_offset + 10..eocd_offset + 12].copy_from_slice(&1u16.to_le_bytes());
    zip64[eocd_offset + 16..eocd_offset + 20].copy_from_slice(&38u32.to_le_bytes());
    let error = validate_zip_central_directory_limits(&mut Cursor::new(&zip64), 2).unwrap_err();
    assert!(error.to_string().contains("缺少标准 EOCD 的 ZIP64 标记"));

    // 即使 disk_entries 与 entries 一致，只要紧邻存在 ZIP64 Locator 仍须拒绝
    zip64[eocd_offset + 8..eocd_offset + 10].copy_from_slice(&1u16.to_le_bytes());
    let error = validate_zip_central_directory_limits(&mut Cursor::new(zip64), 2).unwrap_err();
    assert!(error.to_string().contains("缺少标准 EOCD 的 ZIP64 标记"));

    // 选取最靠近文件尾的精确候选后，其中央目录仍须通过布局校验。
    let nested_payload = build_raw_zip_with_duplicate_entries("inner.txt", 1, b"", false);
    let eocd_in_comment =
        build_raw_zip_with_duplicate_entries("Saves/slot.sav", 1, &nested_payload, false);
    let error =
        validate_zip_central_directory_limits(&mut Cursor::new(eocd_in_comment), 2).unwrap_err();
    assert!(error.to_string().contains("未与 EOCD 紧密衔接"));

    // 数据区（< cd_offset）内包含合法嵌套 ZIP（如 Ren'Py `.save`）不得误杀
    let mut outer_writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    outer_writer.start_file("Saves/renpy.save", stored).unwrap();
    std::io::Write::write_all(&mut outer_writer, &nested_payload).unwrap();
    let outer_with_nested = outer_writer.finish().unwrap().into_inner();
    let mut nested_cursor = Cursor::new(outer_with_nested);
    validate_zip_central_directory_limits(&mut nested_cursor, 2)
        .expect("归档数据区内嵌 ZIP 存档不应被误判为多个 EOCD");
    let mut archive = zip::ZipArchive::new(nested_cursor).unwrap();
    assert_eq!(archive.by_index(0).unwrap().name(), "Saves/renpy.save");
}

#[test]
fn zip_reader_preserves_signature_like_crc_and_entry_comments() {
    use std::io::{Cursor, Read, Write};

    let payload = [0x93, 0x4f, 0xb0, 0x9e];
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    writer.start_file("Saves/slot.sav", stored).unwrap();
    writer.write_all(&payload).unwrap();
    let mut bytes = writer.finish().unwrap().into_inner();
    let eocd = bytes.len() - 22;
    let cd_offset = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let comment = b"PK\x05\x06 entry comment";
    bytes[cd_offset + 32..cd_offset + 34].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    let cd_size = (eocd - cd_offset + comment.len()) as u32;
    bytes[eocd + 12..eocd + 16].copy_from_slice(&cd_size.to_le_bytes());
    bytes.splice(eocd..eocd, comment.iter().copied());

    let (reader, unlock) = PreflightedZipReader::new(Cursor::new(bytes), 1).unwrap();
    let mut archive = zip::ZipArchive::new(reader).unwrap();
    unlock().unwrap();
    let mut entry = archive.by_index(0).unwrap();
    assert_eq!(entry.crc32(), 0x0605_4b50);
    assert_eq!(entry.comment().as_bytes(), comment);
    let mut contents = Vec::new();
    entry.read_to_end(&mut contents).unwrap();
    assert_eq!(contents, payload);
}

#[test]
fn zip_reader_accepts_empty_zip32_and_zip64_with_footer_at_search_window_edge() {
    use std::io::Cursor;

    let comment = vec![b' '; 2048 - 22];
    for zip64 in [false, true] {
        let bytes = build_raw_zip_with_duplicate_entries("slot.sav", 0, &comment, zip64);
        let (reader, unlock) = PreflightedZipReader::new(Cursor::new(bytes), 1).unwrap();
        let archive = zip::ZipArchive::new(reader).unwrap();
        unlock().unwrap();
        assert!(archive.is_empty());
        assert_eq!(archive.comment(), comment);
    }

    // eocd_offset == 0 且总长度 2050（首个 2048B 搜索窗 [2..2050) 仅与 EOCD 签名后两字节重叠），
    // 即使注释内嵌完整伪造空 EOCD，也不能提前解锁 Footer 导致解析器劫持到注释里的假 EOCD。
    let mut crafted_comment = vec![b'A'; 2050 - 22];
    let decoy_eocd = build_raw_zip_with_duplicate_entries("decoy.sav", 0, b"decoy", false);
    crafted_comment[100..100 + decoy_eocd.len()].copy_from_slice(&decoy_eocd);
    let bytes = build_raw_zip_with_duplicate_entries("slot.sav", 0, &crafted_comment, false);
    assert_eq!(bytes.len(), 2050);
    let (reader, unlock) = PreflightedZipReader::new(Cursor::new(bytes), 1).unwrap();
    let archive = zip::ZipArchive::new(reader).unwrap();
    unlock().unwrap();
    assert!(archive.is_empty());
    assert_eq!(archive.comment(), crafted_comment);
}

#[test]
fn t22_zip64_extensible_data_has_a_hard_limit() {
    use std::io::Cursor;

    let mut zip64 = build_raw_zip_with_duplicate_entries("slot.sav", 1, b"", true);
    let locator = zip64.len() - 22 - 20;
    let record = locator - 56;
    let extension_len = 64 * 1024;
    zip64[record + 4..record + 12].copy_from_slice(&(44u64 + extension_len as u64).to_le_bytes());
    zip64.splice(locator..locator, vec![0; extension_len]);
    let mut cursor = Cursor::new(&zip64);
    validate_zip_central_directory_limits(&mut cursor, 1).unwrap();
    let (reader, unlock) = PreflightedZipReader::new(cursor, 1).unwrap();
    let archive = zip::ZipArchive::new(reader).unwrap();
    unlock().unwrap();
    assert_eq!(archive.len(), 1);

    zip64[locator..locator + 4].copy_from_slice(b"PK\x05\x06");
    let error = validate_zip_central_directory_limits(&mut Cursor::new(&zip64), 1).unwrap_err();
    assert!(error.to_string().contains("额外 EOCD 签名"));
    zip64[locator..locator + 4].fill(0);

    zip64[record + 4..record + 12].copy_from_slice(&(45u64 + extension_len as u64).to_le_bytes());
    zip64.insert(locator + extension_len, 0);
    let error = validate_zip_central_directory_limits(&mut Cursor::new(zip64), 1).unwrap_err();
    assert!(error.to_string().contains("扩展数据区超过 64 KiB"));
}
