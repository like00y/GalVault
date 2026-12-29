use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use galvault_core::*;
use serde_json::json;

const OLD_POLICY: &str = r#"{
    "gpuMode":"softwareOnly","networkMode":"enabled","allowClipboard":true,
    "allowAudioInput":false,"allowVideoInput":false,"gameDirReadOnly":true,
    "useLocaleEmulator":true,"autoSnapshotOnExit":false,"enabledRuntimeModules":["lavFilters"]
}"#;
const OLD_RECEIPT: &str = r#"{
    "sessionNonce":"legacy","phase":"launchGame","state":"completed","gamePid":2000,
    "exitCode":0,"startedAtMs":10,"updatedAtMs":30,"finishedAtMs":30,
    "syncedRegistryKeys":[],"migratedAppdataDirs":[],"candidateExecutables":[],"message":"完成"
}"#;

#[test]
fn v1_0_sandbox_policy_keeps_existing_values_and_defaults_new_fields() {
    let policy: SandboxPolicy = serde_json::from_str(OLD_POLICY).unwrap();
    assert_eq!(
        policy,
        SandboxPolicy {
            gpu_mode: GpuMode::SoftwareOnly,
            network_mode: NetworkMode::Enabled,
            allow_clipboard: true,
            game_dir_read_only: true,
            use_locale_emulator: true,
            auto_snapshot_on_exit: false,
            enabled_runtime_modules: vec![RuntimeModuleId::LavFilters],
            ..SandboxPolicy::default()
        }
    );
    assert!(policy.launch_args.is_empty());
    assert_eq!(policy.memory_mb, None);
    assert!(policy.local_save_subdirs.is_empty());
}

#[test]
fn v1_0_game_profile_loads_with_unplayed_status_and_no_notes_or_engine() {
    let profile: GameProfile = serde_json::from_str(
        r#"{
            "gameId":"legacy_game","serialCode":"GV-001","title":"旧档案",
            "storageMode":{"kind":"managedInVault"},"exeRelativePath":"bin\\Game.exe",
            "coverImagePath":null,"iconPngBase64":null,"themeColorHex":null,
            "tags":["同人"],"isFavorite":true,"policy":{"networkMode":"enabled"},
            "detectedRtp":"rpgMakerVxAce","totalPlaySeconds":42,"lastPlayedAt":null,
            "createdAt":"2025-01-01T00:00:00Z","securityStatus":{"kind":"networkingEnabled"}
        }"#,
    )
    .unwrap();
    profile.validate().unwrap();
    assert_eq!(profile.play_status, PlayStatus::Unplayed);
    assert_eq!(profile.notes, None);
    assert_eq!(profile.detected_engine, None);
    assert_eq!(profile.total_play_seconds, 42);
    assert_eq!(profile.detected_rtp, Some(RtpKind::RpgMakerVxAce));
    assert_eq!(profile.policy.network_mode, NetworkMode::Enabled);
    assert_eq!(serde_json::to_value(PlayStatus::OnHold).unwrap(), "onHold");
    assert_eq!(
        serde_json::to_value(GameEngineKind::RenPy).unwrap(),
        "renPy"
    );
}

#[test]
fn v1_0_launch_spec_preserves_legacy_action_args() {
    let spec: LaunchSpec = serde_json::from_str(
        r#"{
            "specVersion":1,"sessionNonce":"legacy","gameId":"legacy_game",
            "action":{"kind":"runGame","exeRelativePath":"bin/Game.exe",
                "args":["--windowed"],"workingDirRelative":"bin","useLocaleEmulator":true},
            "runtimeModules":["lavFilters"],"registrySyncIntervalSecs":30
        }"#,
    )
    .unwrap();
    spec.validate().unwrap();
    assert!(spec.launch_args.is_empty());
    assert_eq!(spec.override_exe_relative_path, None);
    assert!(!spec.capture_screenshots);
    assert!(matches!(spec.action, LaunchAction::RunGame { args, .. } if args == ["--windowed"]));
}

#[test]
fn v1_0_status_receipt_loads_without_diagnostics() {
    let receipt: AgentStatusReceipt = serde_json::from_str(OLD_RECEIPT).unwrap();
    assert!(receipt.matches_session("legacy"));
    assert_eq!(receipt.state, AgentLifecycleState::Completed);
    assert_eq!(receipt.exit_code, Some(0));
    assert_eq!(receipt.diagnostics, None);
    assert!(
        serde_json::to_value(&receipt)
            .unwrap()
            .get("diagnostics")
            .is_none()
    );
}

#[test]
fn launch_args_enforce_character_budgets_and_reject_controls() {
    validate_launch_args(&[]).unwrap();
    validate_launch_args(&vec![String::new(); MAX_LAUNCH_ARGS]).unwrap();
    validate_launch_args(&vec!["字".repeat(MAX_LAUNCH_ARG_CHARS); 4]).unwrap();
    validate_launch_args(&["含 空格".into(), r#"引号 " 与 \ 路径"#.into()]).unwrap();

    for (args, expected) in [
        (vec![String::new(); MAX_LAUNCH_ARGS + 1], "32 项"),
        (vec!["字".repeat(MAX_LAUNCH_ARG_CHARS + 1)], "512 个字符"),
        (vec!["字".repeat(MAX_LAUNCH_ARG_CHARS); 5], "2048 个字符"),
    ] {
        assert!(
            validate_launch_args(&args)
                .unwrap_err()
                .to_string()
                .contains(expected)
        );
    }
    for control in ['\0', '\n', '\r', '\t', '\u{7f}', '\u{85}'] {
        assert!(validate_launch_args(&[format!("参数{control}")]).is_err());
    }
}

#[test]
fn memory_mb_allows_default_and_both_inclusive_limits() {
    for value in [
        None,
        Some(MIN_SANDBOX_MEMORY_MB),
        Some(MAX_SANDBOX_MEMORY_MB),
    ] {
        validate_memory_mb(value).unwrap();
    }
    for value in [0, MIN_SANDBOX_MEMORY_MB - 1, MAX_SANDBOX_MEMORY_MB + 1] {
        assert!(matches!(
            validate_memory_mb(Some(value)),
            Err(CoreError::InvalidArgument {
                field: "memory_mb",
                ..
            })
        ));
    }
}

#[test]
fn local_save_subdirs_normalize_nested_paths_and_deduplicate_case_insensitively() {
    let paths = [
        "Save/Data",
        r"save\DATA",
        r"存档\日本語/第二章",
        "Ä/Slot",
        "ä/slot",
    ]
    .map(str::to_string);
    assert_eq!(
        validate_local_save_subdirs(&paths).unwrap(),
        [r"Save\Data", r"存档\日本語\第二章", r"Ä\Slot"]
    );
    assert!(validate_local_save_subdirs(&[]).unwrap().is_empty());
    let at_limit = vec!["Save".to_string(); MAX_LOCAL_SAVE_SUBDIRS];
    assert_eq!(validate_local_save_subdirs(&at_limit).unwrap(), ["Save"]);
    let over_limit = vec!["Save".to_string(); MAX_LOCAL_SAVE_SUBDIRS + 1];
    assert!(validate_local_save_subdirs(&over_limit).is_err());
}

#[test]
fn local_save_subdirs_reject_unsafe_windows_components() {
    for path in [
        "",
        ".",
        "..",
        "save/../other",
        r"save\.\slot",
        r"\save",
        "/save",
        r"C:\save",
        "C:save",
        r"\\host\share",
        r"\\?\C:\save",
        "save/slot:stream",
        "save/CON.txt",
        r"save\lPt2",
        "save/slot.",
        "save/slot ",
        "save//slot",
        "save/",
        "save/slot?",
        "save/slot\0",
        "save/slot\n",
        "save/slot\u{85}",
    ] {
        assert!(
            validate_local_save_subdirs(&[path.into()]).is_err(),
            "{path:?}"
        );
    }
}

#[test]
fn game_notes_allow_multiline_text_with_a_unicode_character_limit() {
    validate_game_notes("").unwrap();
    validate_game_notes("已通关\r\n\t记录").unwrap();
    validate_game_notes(&"字".repeat(MAX_GAME_NOTES_CHARS)).unwrap();
    assert!(validate_game_notes(&"字".repeat(MAX_GAME_NOTES_CHARS + 1)).is_err());
    for control in ['\0', '\u{b}', '\u{7f}', '\u{85}'] {
        assert!(validate_game_notes(&format!("备注{control}")).is_err());
    }
}

#[test]
fn launch_spec_validates_new_game_fields_without_changing_main_entry() {
    let mut spec = LaunchSpec::new(
        "session",
        "game",
        LaunchAction::run_game("Game.exe", false),
        vec![],
    );
    spec.override_exe_relative_path = Some(r"tools\Settings.EXE".into());
    spec.launch_args = vec!["--windowed".into()];
    spec.capture_screenshots = true;
    spec.validate().unwrap();
    let value = serde_json::to_value(&spec).unwrap();
    assert_eq!(value["action"]["exeRelativePath"], "Game.exe");
    assert_eq!(value["overrideExeRelativePath"], r"tools\Settings.EXE");
    assert_eq!(value["captureScreenshots"], true);
    assert_eq!(value["launchArgs"], json!(["--windowed"]));

    for path in [
        "tools/config.cmd",
        "../Settings.exe",
        r"C:\Settings.exe",
        "tools/aux.exe",
    ] {
        spec.override_exe_relative_path = Some(path.into());
        assert!(spec.validate().is_err(), "{path}");
    }
    spec.override_exe_relative_path = None;
    spec.launch_args = vec!["参数\n".into()];
    assert!(spec.validate().is_err());
}

#[test]
fn archive_password_is_read_only_for_legacy_specs_and_file_names_are_fixed() {
    for kind in ["extractArchive", "patchArchive"] {
        let mut value = json!({"kind":kind,"archiveRelativePath":"update.7z",
            "archiveSandboxPath":r"C:\GalVault\Input\game.7z","outputSandboxDir":r"C:\GalVault\Game",
            "password":"旧清单保密值"});
        let spec = |v| {
            LaunchSpec::new(
                "session",
                "game",
                serde_json::from_value(v).unwrap(),
                vec![],
            )
        };
        let legacy = spec(value.clone());
        legacy.validate().unwrap();
        let raw = serde_json::to_string(&legacy).unwrap();
        assert!(!raw.contains("旧清单保密值") && !raw.contains("\"password\""));
        value["passwordFile"] = json!(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME);
        assert!(spec(value.clone()).validate().is_err());
        value.as_object_mut().unwrap().remove("password");
        spec(value.clone()).validate().unwrap();
        for name in ["", "../archive.pwd", "launch_spec.json", "archive.pwd:流"] {
            value["passwordFile"] = json!(name);
            assert!(spec(value.clone()).validate().is_err());
        }
    }
}

#[test]
fn patch_actions_accept_only_relative_sources_and_validate_optional_arguments() {
    let spec_for = |action| LaunchSpec::new("session", "game", action, vec![]);
    for (value, valid) in [
        (
            json!({"kind":"patchArchive","archiveRelativePath":"update/patch.7z","password":"密码"}),
            true,
        ),
        (
            json!({"kind":"patchArchive","archiveRelativePath":"update.zip"}),
            true,
        ),
        (
            json!({"kind":"patchArchive","archiveRelativePath":"update.zip","password":"\""}),
            false,
        ),
        (
            json!({"kind":"patchArchive","archiveRelativePath":"../update.zip"}),
            false,
        ),
        (json!({"kind":"patchArchive"}), false),
        (
            json!({"kind":"patchInstaller","installerRelativePath":"setup.exe"}),
            true,
        ),
        (
            json!({"kind":"patchInstaller","installerRelativePath":"setup.exe","installerArgs":["--quiet"]}),
            true,
        ),
        (
            json!({"kind":"patchInstaller","installerRelativePath":"setup.exe","installerArgs":["\0"]}),
            false,
        ),
        (
            json!({"kind":"patchInstaller","installerRelativePath":r"C:\setup.exe"}),
            false,
        ),
    ] {
        let action: LaunchAction = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(spec_for(action).validate().is_ok(), valid, "{value}");
    }
}

#[test]
fn diagnostics_default_missing_fields_and_keep_a_full_receipt_small() {
    let partial: RunDiagnosticsSummary =
        serde_json::from_value(json!({"runtimeResults":[{}],"phaseTimingsMs":{"totalMs":17}}))
            .unwrap();
    assert_eq!(partial.runtime_results, [RuntimeSetupDiagnostic::default()]);
    assert_eq!(
        partial.phase_timings_ms,
        RunPhaseTimingsMs {
            total_ms: 17,
            ..Default::default()
        }
    );
    assert_eq!(partial.pe_arch, None);
    assert_eq!(partial.fonts_loaded_count, 0);

    let mut receipt: AgentStatusReceipt = serde_json::from_str(OLD_RECEIPT).unwrap();
    receipt.diagnostics = Some(RunDiagnosticsSummary {
        archive_error: Some("存档文件被占用".into()),
        stop_flush_unconfirmed: Some(true),
        pe_arch: Some("x86".into()),
        runtime_results: [
            RuntimeModuleId::VcRedistDx9,
            RuntimeModuleId::DotNetXna,
            RuntimeModuleId::LavFilters,
            RuntimeModuleId::LocaleEmulator,
            RuntimeModuleId::NotoCjkJpFonts,
            RuntimeModuleId::OpenAlSoft,
            RuntimeModuleId::SevenZipCli,
            RuntimeModuleId::AdoptiumOpenJdk,
            RuntimeModuleId::RpgMakerXpRtp,
            RuntimeModuleId::RpgMakerVxRtp,
            RuntimeModuleId::RpgMakerVxAceRtp,
        ]
        .into_iter()
        .map(|component| RuntimeSetupDiagnostic {
            component: Some(component),
            status: Some(RuntimeSetupStatus::Installed),
            detail: Some("装配完成".repeat(12)),
            elapsed_ms: 100,
        })
        .collect(),
        fonts_loaded_count: 6,
        le_status: Some("applied".into()),
        registry_keys_captured: 20,
        screenshots_synced_count: 3,
        exit_code: Some(0),
        phase_timings_ms: RunPhaseTimingsMs {
            runtime_setup_ms: 1100,
            bridge_setup_ms: 100,
            registry_import_ms: 100,
            game_run_ms: 1600,
            flush_archive_ms: 100,
            total_ms: 3000,
        },
    });
    let encoded = serde_json::to_vec_pretty(&receipt).unwrap();
    assert!(encoded.len() < 4 * 1024);
    assert_eq!(
        serde_json::from_slice::<AgentStatusReceipt>(&encoded).unwrap(),
        receipt
    );
}

struct TestVault(VaultLayout);

impl TestVault {
    fn new() -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "galvault-v11-screenshots-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        Self(VaultLayout::new(root).unwrap())
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0.root());
    }
}

#[test]
fn vault_adds_a_screenshot_root_and_keeps_archive_and_staging_paths_separate() {
    let fixture = TestVault::new();
    let vault = &fixture.0;
    fs::create_dir(vault.games_dir()).unwrap();
    fs::create_dir(vault.profiles_dir()).unwrap();
    let root = vault.root().join("Screenshots");
    assert_eq!(vault.screenshots_root(), root);
    assert!(!root.exists());
    vault.ensure_vault_dirs().unwrap();
    assert!(root.is_dir());

    assert_eq!(
        vault.game_screenshots_dir("demo_01").unwrap(),
        root.join("demo_01")
    );
    assert_eq!(
        vault.profile_screenshots_dir("demo_01").unwrap(),
        vault.profiles_dir().join("demo_01").join("Screenshots")
    );
    for id in ["", "../demo", "x/y", "C:demo", "nul", "demo."] {
        assert!(vault.game_screenshots_dir(id).is_err(), "{id:?}");
        assert!(vault.profile_screenshots_dir(id).is_err(), "{id:?}");
    }
}

#[cfg(windows)]
#[test]
fn vault_rejects_screenshot_junctions_before_using_their_targets() {
    fn junction(link: &std::path::Path, target: &std::path::Path) {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    let fixture = TestVault::new();
    let vault = &fixture.0;
    let target = vault.root().join("other");
    fs::create_dir(&target).unwrap();
    let root = vault.screenshots_root();

    junction(&root, &target);
    assert!(matches!(
        vault.ensure_vault_dirs(),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    assert!(matches!(
        vault.game_screenshots_dir("demo"),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    fs::remove_dir(&root).unwrap();
    vault.ensure_vault_dirs().unwrap();

    let archive_game_dir = root.join("demo");
    junction(&archive_game_dir, &target);
    assert!(matches!(
        vault.game_screenshots_dir("demo"),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    fs::remove_dir(&archive_game_dir).unwrap();

    let staging = vault.profile_screenshots_dir("demo").unwrap();
    fs::create_dir_all(staging.parent().unwrap()).unwrap();
    junction(&staging, &target);
    assert!(matches!(
        vault.profile_screenshots_dir("demo"),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    assert!(matches!(
        vault.ensure_game_paths_no_reparse_points("demo"),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    fs::remove_dir(staging).unwrap();
    assert!(target.is_dir());
}

#[cfg(windows)]
#[test]
fn vault_layout_expands_windows_short_path_without_following_junction() {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    fn query_short_path(path: &std::path::Path) -> PathBuf {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut buf = vec![0u16; wide.len().max(260)];
        #[allow(unsafe_code)]
        let written =
            unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if written == 0 || (written as usize) >= buf.len() {
            return path.to_path_buf();
        }
        PathBuf::from(OsString::from_wide(&buf[..written as usize]))
    }

    let fixture = TestVault::new();
    let long_vault_dir = fixture.0.root().join("LongRunnerAdminVaultDir");
    fs::create_dir(&long_vault_dir).unwrap();
    let short_vault_dir = query_short_path(&long_vault_dir);

    let vault = VaultLayout::new(&short_vault_dir).unwrap();
    assert_eq!(vault.root(), long_vault_dir.as_path());
    vault.ensure_vault_dirs().unwrap();
    assert_eq!(
        vault.game_screenshots_dir("demo").unwrap(),
        long_vault_dir.join("Screenshots").join("demo")
    );
    assert_eq!(
        vault.profile_screenshots_dir("demo").unwrap(),
        long_vault_dir
            .join("Profiles")
            .join("demo")
            .join("Screenshots")
    );

    // 确认 GetLongPathNameW 绝不跟随根目录重解析点，Junction 仍被安全拒绝。
    let target = fixture.0.root().join("external_target");
    let link = fixture.0.root().join("vault_junction_root");
    fs::create_dir(&target).unwrap();
    let output = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");

    let junction_vault = VaultLayout::new(&link).unwrap();
    assert_eq!(junction_vault.root(), link.as_path());
    assert!(matches!(
        junction_vault.ensure_vault_dirs(),
        Err(CoreError::ReparsePointDetected { .. })
    ));
    let _ = fs::remove_dir(&link);
}
