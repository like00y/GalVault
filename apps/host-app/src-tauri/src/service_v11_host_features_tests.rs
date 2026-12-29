use std::fs::FileTimes;
use std::time::{SystemTime, UNIX_EPOCH};

use super::*;
use crate::cover_archive::{MAX_IMAGE_BYTES, validate_vault_asset_path};
use crate::service::v11_host_features::resolve_safe_host_directory;

const PNG: &[u8] = include_bytes!("../icons/32x32.png");
// 含单分量帧头和扫描头的最小 JPEG 结构样例。
const JPG: &[u8] = b"\xff\xd8\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0\xff\xda\0\x08\x01\x01\0\0\x3f\0\x2b\xff\xd9";
const WEBP: &[u8] = b"RIFF\x22\0\0\0WEBPVP8 \x16\0\0\0\x30\x01\0\x9d\x01\x2a\x01\0\x01\0\x0e\xc0\xfe\x25\xa4\0\0\x03\x70\0\0\0";

fn write_file(path: &Path, content: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn write_at(path: &Path, bytes: &[u8], secs: u64) {
    write_file(path, bytes);
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(secs)))
        .unwrap();
}

fn save_policy(fixture: &Fixture, game: &GameProfile, policy: SandboxPolicy) {
    let mut db = VaultDb::open_in_vault(&fixture.vault).unwrap();
    db.update_game(&GameProfile {
        policy,
        ..game.clone()
    })
    .unwrap();
}

#[test]
fn saved_legacy_pe_and_temporary_entry_follow_the_same_rules_at_preflight_and_launch() {
    let fixture = Fixture::new(MockProvider::default());
    let mut game = fixture.game();
    let id = &game.game_id;
    let service = &fixture.service;
    game.exe_relative_path = "bin/legacy.bin".into();
    let entry = fixture
        .vault
        .game_dir(id)
        .unwrap()
        .join(&game.exe_relative_path);
    write_file(&entry, b"invalid");
    VaultDb::open_in_vault(&fixture.vault)
        .unwrap()
        .update_game(&game)
        .unwrap();
    let report = service.preflight_launch_game(id, None).unwrap();
    assert_eq!(report.blocking_issues[0].code, "invalidPe");
    write_file(&entry, &common::guest_agent_pe_fixture(b"legacy"));

    let temporary = Some(game.exe_relative_path.clone());
    let report = service
        .preflight_launch_game(id, temporary.clone())
        .unwrap();
    assert_eq!(report.blocking_issues[0].code, "invalidExePath");
    let err = service.launch_game(id, temporary).unwrap_err();
    assert!(
        err.contains(".exe") && err == report.blocking_issues[0].detail,
        "{err}"
    );
    assert!(!fixture.vault.launch_spec_path(id).unwrap().exists());

    let report = service.preflight_launch_game(id, None).unwrap();
    assert!(report.can_launch, "{:?}", report.blocking_issues);
    service.launch_game(id, None).unwrap();
    assert!(service.wait_for_session_idle(TIMEOUT));
    let spec: LaunchSpec =
        serde_json::from_slice(&fs::read(fixture.vault.launch_spec_path(id).unwrap()).unwrap())
            .unwrap();
    assert!(spec.override_exe_relative_path.is_none());
    assert!(
        matches!(spec.action, LaunchAction::RunGame {exe_relative_path, working_dir_relative, ..}
        if exe_relative_path == game.exe_relative_path && working_dir_relative.as_deref() == Some("bin"))
    );
}

#[test]
fn preflight_warns_once_for_online_sandbox_weakening_arguments() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    write_file(
        &root.join("Game.exe"),
        &common::guest_agent_pe_fixture(b"game"),
    );
    write_file(
        &root.join("Config.exe"),
        &common::guest_agent_pe_fixture(b"config"),
    );

    // 仅联网且命中完整参数名时提醒，临时入口与主入口共用同一策略。
    for (network_mode, args, expected) in [
        (NetworkMode::Disabled, vec!["--no-sandbox"], 0),
        (NetworkMode::Enabled, vec!["--no-sandbox-extra"], 0),
        (NetworkMode::Enabled, vec![" --DISABLE-GPU-SANDBOX=1 "], 1),
        (
            NetworkMode::Enabled,
            vec!["--no-sandbox", "--disable-gpu-sandbox"],
            1,
        ),
    ] {
        save_policy(
            &fixture,
            &game,
            SandboxPolicy {
                network_mode,
                launch_args: args.into_iter().map(String::from).collect(),
                ..game.policy.clone()
            },
        );
        for entry in [None, Some("Config.exe".into())] {
            let report = fixture.service.preflight_launch_game(id, entry).unwrap();
            assert!(report.can_launch, "{report:?}");
            assert_eq!(
                report
                    .warnings
                    .iter()
                    .filter(|issue| issue.code == "networkSandboxRisk")
                    .count(),
                expected
            );
        }
    }
}

#[test]
fn preflight_reports_missing_invalid_and_unsafe_entries() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    let exe = root.join("Game.exe");
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert_eq!(report.blocking_issues[0].code, "invalidPe");
    fs::remove_file(&exe).unwrap();
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(!report.can_launch);
    assert_eq!(report.blocking_issues[0].code, "missingExe");
    for bad in [
        "../outside.exe",
        r"C:\outside.exe",
        r"Game.exe:stream",
        "Game.cmd",
    ] {
        let report = fixture
            .service
            .preflight_launch_game(id, Some(bad.into()))
            .unwrap();
        assert!(!report.can_launch);
        assert_eq!(report.blocking_issues[0].code, "invalidExePath");
    }
    let other = fixture.root.join("outside");
    write_file(
        &other.join("Config.exe"),
        &common::guest_agent_pe_fixture(b"aux"),
    );
    create_save_junction(&root.join("Link"), &other);
    let report = fixture
        .service
        .preflight_launch_game(id, Some("Link/Config.exe".into()))
        .unwrap();
    assert_eq!(report.blocking_issues[0].code, "invalidExePath");
    assert!(report.blocking_issues[0].detail.contains("重解析点"));
    assert!(fixture.mock.current.lock().unwrap().is_none());
}

#[test]
fn preflight_blocks_profile_and_game_directory_junctions() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    write_file(
        &root.join("Game.exe"),
        &common::guest_agent_pe_fixture(b"game"),
    );
    let profile = fixture.vault.profile_dir(id).unwrap();
    let saved_profile = fixture.root.join("moved-profile");
    fs::rename(&profile, &saved_profile).unwrap();
    create_save_junction(&profile, &saved_profile);
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(!report.can_launch);
    assert!(
        report
            .blocking_issues
            .iter()
            .any(|issue| issue.code == "unsafeVaultPaths")
    );
    fs::remove_dir(&profile).unwrap();
    fs::rename(saved_profile, &profile).unwrap();
    let saved_root = fixture.root.join("moved-root");
    fs::rename(&root, &saved_root).unwrap();
    create_save_junction(&root, &saved_root);
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(!report.can_launch);
    assert!(
        report
            .blocking_issues
            .iter()
            .any(|issue| issue.code == "invalidGameDir")
    );
}

#[test]
fn preflight_reports_runtime_rtp_locale_and_save_conflicts() {
    use RuntimeModuleId::*;
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    write_file(
        &root.join("Game.ini"),
        b"[Game]\nLibrary=RGSS104J.dll\nRTP1=Standard\n",
    );
    write_file(
        &root.join("Config.exe"),
        &common::guest_agent_pe_fixture(b"x64"),
    );
    let runtime = fixture.vault.runtime_pack_dir();
    write_file(
        &runtime
            .join(VcRedistDx9.subdir_name())
            .join(".galvault_receipt.json"),
        b"broken",
    );
    for name in ["LAVSplitter.ax", "LAVAudio.ax", "LAVVideo.ax"] {
        write_file(
            &runtime.join(LavFilters.subdir_name()).join(name),
            b"legacy",
        );
    }
    save_policy(
        &fixture,
        &game,
        SandboxPolicy {
            enabled_runtime_modules: vec![SevenZipCli, VcRedistDx9, LavFilters],
            use_locale_emulator: true,
            game_dir_read_only: true,
            local_save_subdirs: vec!["Saves".into()],
            ..game.policy.clone()
        },
    );
    let report = fixture
        .service
        .preflight_launch_game(id, Some("Config.exe".into()))
        .unwrap();
    assert!(!report.can_launch);
    assert_eq!(report.blocking_issues.len(), 1);
    let blocked = &report.blocking_issues[0];
    assert_eq!(blocked.code, "runtimeCorrupted");
    assert_eq!(blocked.runtime_component, Some(VcRedistDx9));
    assert!(blocked.detail.contains("运行库配件箱") && blocked.detail.contains("取消勾选"));
    let err = fixture
        .service
        .launch_game(id, Some("Config.exe".into()))
        .unwrap_err();
    assert_eq!(err, blocked.detail);
    assert!(!fixture.vault.launch_spec_path(id).unwrap().exists());
    assert!(fixture.mock.current.lock().unwrap().is_none());
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    let issue = |code| {
        report
            .warnings
            .iter()
            .find(|issue| issue.code == code)
            .unwrap()
    };
    assert_eq!(
        issue("runtimeNotInstalled").runtime_component,
        Some(SevenZipCli)
    );
    assert!(!report.warnings.iter().any(|w| w.code == "runtimeCorrupted"));
    let local = issue("runtimeUnverifiedLocal");
    assert_eq!(local.runtime_component, Some(LavFilters));
    assert!(local.detail.contains("本地来源") && local.detail.contains("缺少官方校验回执"));
    assert_eq!(
        issue("runtimeLavSingleArch").runtime_component,
        Some(LavFilters)
    );
    assert_eq!(
        issue("rtpUnavailable").runtime_component,
        Some(RpgMakerXpRtp)
    );
    assert!(issue("localeEmulatorX64").detail.contains("直接启动"));
    assert!(issue("readOnlyLocalSaves").detail.contains("快照"));
    let json = serde_json::to_value(report).unwrap();
    assert_eq!(json["canLaunch"], false);
    assert_eq!(json["blockingIssues"][0]["runtimeComponent"], "vcRedistDx9");
    assert!(
        json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|issue| issue["runtimeComponent"] == "sevenZipCli")
    );
}

#[test]
fn manual_rtp_warns_but_launches_and_rechecks_integrity_on_next_launch() {
    let fixture = Fixture::new(MockProvider::default());
    let id_rtp = RuntimeModuleId::RpgMakerXpRtp;
    let game = fixture.game();
    let id = &game.game_id;
    write_file(
        &fixture.vault.game_dir(id).unwrap().join("Game.exe"),
        &common::pe_machine_fixture(0x014c, b"x86"),
    );
    let status = fixture.runtime(&fixture.source("exe")).unwrap();
    assert_eq!(
        status.verification_state,
        crate::runtime_pack::RuntimeVerificationState::UnverifiedLocal
    );
    save_policy(
        &fixture,
        &game,
        SandboxPolicy {
            enabled_runtime_modules: vec![id_rtp],
            ..game.policy.clone()
        },
    );
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(report.can_launch && report.blocking_issues.is_empty());
    assert!(report.warnings.iter().any(|issue| {
        issue.code == "runtimeUnverifiedLocal"
            && issue.runtime_component == Some(id_rtp)
            && issue.detail.contains("本地来源")
            && issue.detail.contains("官方哈希")
    }));
    fixture.service.launch_game(id, None).unwrap();
    assert!(fixture.service.wait_for_session_idle(TIMEOUT));
    let spec_path = fixture.vault.launch_spec_path(id).unwrap();
    let spec: LaunchSpec = serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
    assert_eq!(spec.runtime_modules, vec![id_rtp]);

    // 预检之后文件变化，直接调用启动命令也必须再次阻断。
    assert!(
        fixture
            .service
            .preflight_launch_game(id, None)
            .unwrap()
            .can_launch
    );
    write_file(
        &fixture
            .vault
            .runtime_pack_dir()
            .join(id_rtp.subdir_name())
            .join("Graphics/Windowskins/001-Blue01.png"),
        b"modified",
    );
    let stops = fixture.mock.stop_calls.lock().unwrap().len();
    let err = fixture.service.launch_game(id, None).unwrap_err();
    assert!(
        err.contains(id_rtp.display_name()) && err.contains("校验异常"),
        "{err}"
    );
    assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), stops);
    assert!(fixture.mock.current.lock().unwrap().is_none());
    let unchanged: LaunchSpec = serde_json::from_slice(&fs::read(spec_path).unwrap()).unwrap();
    assert_eq!(unchanged, spec, "校验异常时不得改写启动清单");
}

#[test]
fn legacy_locale_flag_alone_blocks_corrupted_runtime_before_launch_spec() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let module = RuntimeModuleId::LocaleEmulator;
    write_file(
        &fixture
            .vault
            .runtime_pack_dir()
            .join(module.subdir_name())
            .join(".galvault_receipt.json"),
        b"broken",
    );
    let mut json = serde_json::to_value(&game.policy).unwrap();
    json["useLocaleEmulator"] = true.into();
    json["enabledRuntimeModules"] = serde_json::json!([]);
    let policy: SandboxPolicy = serde_json::from_value(json).unwrap();
    assert_eq!(
        crate::service::v11_host_features::effective_runtime_modules(&policy),
        [module]
    );
    let mut duplicate = policy.clone();
    duplicate.enabled_runtime_modules = vec![module, module];
    assert_eq!(
        crate::service::v11_host_features::effective_runtime_modules(&duplicate),
        [module]
    );
    save_policy(&fixture, &game, policy);
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(!report.can_launch);
    let issue = report
        .blocking_issues
        .iter()
        .find(|i| i.runtime_component == Some(module))
        .unwrap();
    assert_eq!(issue.code, "runtimeCorrupted");
    assert_eq!(
        fixture.service.launch_game(id, None).unwrap_err(),
        issue.detail
    );
    assert!(!fixture.vault.launch_spec_path(id).unwrap().exists());
    assert!(fixture.mock.current.lock().unwrap().is_none());
}

#[test]
fn preflight_accepts_healthy_x86_and_explicit_standalone_rpg_package() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let root = fixture.vault.game_dir(id).unwrap();
    write_file(
        &root.join("Game.exe"),
        &common::pe_machine_fixture(0x014c, b"x86"),
    );
    write_file(
        &root.join("Game.ini"),
        b"[Game]\nLibrary=RGSS104J.dll\nRTP=\n",
    );
    save_policy(
        &fixture,
        &game,
        SandboxPolicy {
            use_locale_emulator: true,
            ..game.policy.clone()
        },
    );
    let report = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(
        report.can_launch
            && report.blocking_issues.is_empty()
            && report.warnings.len() == 1
            && report.warnings[0].code == "runtimeNotInstalled"
            && report.warnings[0].runtime_component == Some(RuntimeModuleId::LocaleEmulator),
        "{report:?}"
    );
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    assert!(fixture.mock.current.lock().unwrap().is_none());
    assert!(!fixture.vault.profile_screenshots_dir(id).unwrap().exists());
}

#[test]
fn idle_album_archives_images_in_modified_order_and_reports_rejections() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let inbox = fixture.vault.profile_screenshots_dir(id).unwrap();
    let album = fixture.vault.game_screenshots_dir(id).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (index, (name, bytes)) in [("foo.PNG", PNG), ("foo.JpEg", JPG), ("画面.WeBp", WEBP)]
        .into_iter()
        .enumerate()
    {
        write_at(&inbox.join(name), bytes, now - index as u64 * 60);
    }
    for (name, bytes) in [
        ("run.exe", b"MZ".as_slice()),
        ("run.cmd", b"@echo off"),
        ("notes.txt", b"hello"),
        ("fake.png", b"MZ"),
        ("empty.png", b""),
    ] {
        write_file(&inbox.join(name), bytes);
    }
    write_file(&inbox.join("large.png"), PNG);
    fs::OpenOptions::new()
        .write(true)
        .open(inbox.join("large.png"))
        .unwrap()
        .set_len(MAX_IMAGE_BYTES + 1)
        .unwrap();
    let outside = fixture.root.join("external");
    write_file(&outside.join("photo.png"), PNG);
    create_save_junction(&inbox.join("link.png"), &outside);
    write_file(&inbox.join("subdir/photo.png"), PNG);
    write_file(&album.join("invalid.png"), b"MZ");
    let list = fixture.service.list_game_screenshots(id).unwrap();
    assert_eq!(list.len(), 3);
    for (entry, (ext, content)) in list
        .iter()
        .zip([("png", PNG), ("jpg", JPG), ("webp", WEBP)])
    {
        assert_eq!(entry.file_path.parent(), Some(album.as_path()));
        assert_eq!(entry.file_path.extension().unwrap(), ext);
        assert_eq!(entry.size_bytes, content.len() as u64);
        assert_eq!(fs::read(&entry.file_path).unwrap(), content);
        assert_eq!(
            fixture
                .service
                .read_vault_asset(&entry.file_path)
                .unwrap()
                .0,
            content
        );
    }
    let json = serde_json::to_value(&list[0]).unwrap();
    assert_eq!(json["fileName"], list[0].file_name);
    assert_eq!(json["sizeBytes"], PNG.len());
    assert!(json["capturedAt"].is_string() && json["filePath"].is_string());
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts.len(), 1);
    for (name, reason) in [
        ("run.exe", "exe"),
        ("run.cmd", "cmd"),
        ("notes.txt", "invalidScreenshotExtension"),
        ("fake.png", "invalidScreenshotHeader"),
        ("empty.png", "invalidScreenshotSize"),
        ("large.png", "invalidScreenshotSize"),
        ("link.png", "reparse"),
        ("subdir", "invalidScreenshotEntry"),
    ] {
        assert!(fs::symlink_metadata(inbox.join(name)).is_ok());
        assert!(
            alerts[0]
                .entries
                .iter()
                .any(|entry| entry.relative_path == format!("Screenshots/{name}")
                    && entry.extension == reason),
            "{name}: {alerts:?}"
        );
    }
    assert!(outside.join("photo.png").is_file());
    assert_eq!(fs::read_dir(album).unwrap().count(), 4);
}

#[test]
fn screenshot_handoff_junctions_are_reported_without_following() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let profile = fixture.vault.profile_dir(id).unwrap();
    let inbox = profile.join("Screenshots");
    let outside = fixture.root.join("outside");
    write_file(&outside.join("photo.png"), PNG);
    create_save_junction(&inbox, &outside);
    assert!(
        fixture
            .service
            .list_game_screenshots(id)
            .unwrap()
            .is_empty()
    );
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts[0].entries[0].extension, "reparse");
    fs::remove_dir(inbox).unwrap();
    let backup = fixture.root.join("backup-profile");
    fs::rename(&profile, &backup).unwrap();
    create_save_junction(&profile, &backup);
    assert!(
        fixture
            .service
            .list_game_screenshots(id)
            .unwrap()
            .is_empty()
    );
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts[0].entries[0].extension, "reparse");
    assert!(outside.join("photo.png").is_file());
}

#[test]
fn alert_rollback_compensates_when_a_fake_screenshot_remains() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let documents = fixture.vault.saves_dir(id).unwrap().join("Documents");
    let save = documents.join("slot.sav");
    write_file(&save, b"snapshot");
    let snapshot = fixture.service.create_manual_snapshot(id, None).unwrap();
    write_file(&save, b"current");
    let script = documents.join("alert.cmd");
    write_file(&script, b"inert fixture");
    let fake = fixture
        .vault
        .profile_screenshots_dir(id)
        .unwrap()
        .join("fake.png");
    write_file(&fake, b"invalid PNG");
    let before = fixture.service.scan_game_sentinel(id).unwrap().unwrap();
    assert_eq!(before.entries.len(), 2);

    let err = fixture
        .service
        .rollback_alert_to_clean_snapshot(id, Some(&snapshot.snapshot_id))
        .unwrap_err();
    assert!(
        err.contains("回滚后仍检测到") && err.contains("安全告警未解除"),
        "{err}"
    );
    assert_eq!(fs::read(save).unwrap(), b"current");
    assert_eq!(fs::read(script).unwrap(), b"inert fixture");
    assert_eq!(fs::read(fake).unwrap(), b"invalid PNG");
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].entries.len(), 2);
    assert!(
        alerts[0]
            .entries
            .iter()
            .any(|entry| entry.relative_path == "Screenshots/fake.png")
    );
}

#[test]
fn shred_clears_game_local_and_fake_screenshot_alerts() {
    let fixture = Fixture::new(MockProvider::default());
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let id = &game.game_id;
    let local = fixture.vault.game_dir(id).unwrap().join("Slots");
    write_file(&local.join("slot.sav"), b"real save");
    let suspicious = local.join("alert.cmd");
    write_file(&suspicious, b"inert fixture");
    let fake = fixture
        .vault
        .profile_screenshots_dir(id)
        .unwrap()
        .join("fake.png");
    write_file(&fake, b"invalid PNG");
    assert!(fixture.service.scan_game_sentinel(id).unwrap().is_some());

    let result = fixture
        .service
        .quarantine_shred_suspicious_files(id)
        .unwrap();
    assert!(
        result
            .shredded_files
            .contains(&"GameLocal/Slots/alert.cmd".into())
    );
    assert!(
        result
            .shredded_files
            .contains(&"Screenshots/fake.png".into())
    );
    assert!(!suspicious.exists() && !fake.exists());
    assert_eq!(fs::read(local.join("slot.sav")).unwrap(), b"real save");
    assert_eq!(result.resolved_alert_count, 1);
    assert_eq!(
        result.updated_profile.security_status,
        SecurityStatus::Clean
    );
    assert!(
        fixture
            .service
            .list_security_alerts(Some(true))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn shred_reports_and_retains_unhandled_screenshot_alerts() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let id = &game.game_id;
    let inbox = fixture.vault.profile_screenshots_dir(id).unwrap();
    let entry = inbox.join("directory.png");
    fs::create_dir_all(&entry).unwrap();
    let fake = inbox.join("fake.png");
    write_file(&fake, b"invalid PNG");
    assert!(fixture.service.scan_game_sentinel(id).unwrap().is_some());

    let err = fixture
        .service
        .quarantine_shred_suspicious_files(id)
        .unwrap_err();
    assert!(err.contains("安全告警未解除"), "{err}");
    assert!(!fake.exists());
    assert!(entry.is_dir());
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].entries.len(), 1);
    assert_eq!(
        alerts[0].entries[0].relative_path,
        "Screenshots/directory.png"
    );
}

#[test]
fn screenshot_delete_preserves_spoofs_truncated_headers_and_wrong_extensions() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let album = fixture.vault.game_screenshots_dir(&game.game_id).unwrap();
    for (name, bytes) in [
        ("假图.png", b"MZ".as_slice()),
        ("截断.png", &PNG[..8]),
        ("截断.jpg", &JPG[..3]),
        ("截断.webp", &WEBP[..12]),
        ("错后缀.png", JPG),
        ("数据.txt", PNG),
    ] {
        let path = album.join(name);
        write_file(&path, bytes);
        assert!(
            fixture
                .service
                .delete_game_screenshot(&game.game_id, name)
                .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), bytes);
    }
}

#[test]
fn image_headers_check_dimensions_segment_bounds_and_webp_variants() {
    let detect = |bytes: &[u8]| {
        crate::cover_archive::image_extension(&mut std::io::Cursor::new(bytes), bytes.len() as u64)
            .unwrap()
    };
    for (original, index, value) in [
        (PNG, 11, 12),
        (PNG, 19, 0),
        (PNG, 21, 1),
        (JPG, 3, 0xe1),
        (JPG, 5, 1),
        (JPG, 8, 0),
        (JPG, 10, 0),
        (JPG, 16, 0xff),
        (WEBP, 4, 0),
        (WEBP, 16, 30),
        (WEBP, 26, 0),
        (WEBP, 28, 0),
    ] {
        let mut bytes = original.to_vec();
        bytes[index] = value;
        assert_eq!(detect(&bytes), None, "{index}");
    }
    let mut jpg = b"\xff\xd8\xff\xe1\0\x07\xff\xc0\0\0\0".to_vec();
    jpg.extend_from_slice(&JPG[2..]);
    assert_eq!(detect(&jpg), Some("jpg"));
    let mut bmp = [0u8; 58];
    bmp[..2].copy_from_slice(b"BM");
    bmp[2] = 58;
    bmp[10] = 54;
    bmp[14] = 40;
    bmp[18] = 1;
    bmp[22] = 1;
    bmp[26] = 1;
    bmp[28] = 24;
    assert_eq!(detect(&bmp), Some("bmp"));
    bmp[22] = 0;
    assert_eq!(detect(&bmp), None);
    let gif = b"GIF89a\x01\0\x01\0\0\0\0\x3b";
    assert_eq!(detect(gif), Some("gif"));
    assert_eq!(detect(b"GIF89a\0\0\x01\0\0\0\0\x3b"), None);
    let lossless = b"RIFF\x12\0\0\0WEBPVP8L\x05\0\0\0\x2f\0\0\0\0\0";
    let extended = b"RIFF\x16\0\0\0WEBPVP8X\x0a\0\0\0\0\0\0\0\0\0\0\0\0\0";
    for bytes in [WEBP, lossless, extended] {
        assert_eq!(detect(bytes), Some("webp"));
        assert_eq!(detect(&bytes[..bytes.len() - 1]), None);
    }
    let mut too_wide = *extended;
    too_wide[25] = 0x80;
    assert_eq!(detect(&too_wide), None);
}

#[test]
fn album_delete_and_remove_game_enforce_directory_boundaries() {
    for delete_files in [false, true] {
        let fixture = Fixture::new(MockProvider::default());
        let game = fixture.game();
        let id = &game.game_id;
        let album = fixture.vault.game_screenshots_dir(id).unwrap();
        write_file(&album.join("ok.png"), PNG);
        fs::create_dir(album.join("directory.png")).unwrap();
        let outside = fixture.root.join("outside");
        write_file(&outside.join("untouched.png"), PNG);
        create_save_junction(&album.join("link.png"), &outside);
        for bad in [
            "../ok.png",
            r"..\ok.png",
            "ok.png:ads",
            "NUL.png",
            "missing.png",
            "directory.png",
            "link.png",
        ] {
            assert!(
                fixture.service.delete_game_screenshot(id, bad).is_err(),
                "{bad}"
            );
        }
        fixture
            .service
            .delete_game_screenshot(id, "ok.png")
            .unwrap();
        assert!(!album.join("ok.png").exists());
        write_file(&album.join("retained.png"), PNG);
        let game_dir = fixture.vault.game_dir(id).unwrap();
        fixture.service.remove_game(id, delete_files).unwrap();
        assert_eq!(album.exists(), !delete_files);
        if !delete_files {
            assert_eq!(fs::read(album.join("retained.png")).unwrap(), PNG);
            assert!(album.join("directory.png").is_dir());
            assert!(is_reparse_point_meta(
                &fs::symlink_metadata(album.join("link.png")).unwrap()
            ));
        }
        assert!(outside.join("untouched.png").exists());
        assert_eq!(game_dir.exists(), !delete_files);
    }
}

#[test]
fn asset_scope_checks_direct_approved_files_and_tracks_vault_switch() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let root = fixture.vault.root();
    let album =
        normalize_host_path(&fixture.vault.game_screenshots_dir(&game.game_id).unwrap()).unwrap();
    let shot = album.join("shot.png");
    write_file(&shot, PNG);
    assert!(validate_vault_asset_path(&fixture.vault, &shot).is_ok());
    let cover = root.join("Covers/cover.png");
    write_file(&cover, PNG);
    assert!(validate_vault_asset_path(&fixture.vault, &cover).is_ok());
    for name in [
        "Profiles/g/Screenshots/shot.png",
        "Games/shot.png",
        "Snapshots/g/shot.png",
        "Staging/shot.png",
        "Specs/g/shot.png",
        "Covers/sub/shot.png",
        "Screenshots/g/sub/shot.png",
        "Screenshots/shot.png",
        "Screenshots/CON/shot.png",
    ] {
        let path = root.join(name);
        if !name.contains("/CON/") {
            write_file(&path, PNG);
        }
        assert!(
            validate_vault_asset_path(&fixture.vault, &path).is_err(),
            "{path:?}"
        );
    }
    let link = root.join("Screenshots/shortcut");
    create_save_junction(&link, &album);
    assert!(validate_vault_asset_path(&fixture.vault, &link.join("shot.png")).is_err());
    assert!(
        validate_vault_asset_path(&fixture.vault, &root.join(r"Covers\..\Covers\cover.png"))
            .is_err()
    );
    assert_eq!(
        fixture.service.read_vault_asset(&shot).unwrap().1,
        "image/png"
    );
    let next_root = fixture.root.join("next-vault");
    fixture
        .service
        .update_app_settings_with_override(
            AppSettings {
                vault_path: next_root.to_string_lossy().into_owned(),
                ..AppSettings::default()
            },
            None,
        )
        .unwrap();
    assert!(fixture.service.read_vault_asset(&shot).is_err());
    let next_shot = normalize_host_path(&next_root.join("Screenshots/g/shot.png")).unwrap();
    write_file(&next_shot, PNG);
    assert_eq!(fixture.service.read_vault_asset(&next_shot).unwrap().0, PNG);
}

#[test]
fn running_album_leaves_handoff_idle_until_stop_is_confirmed() {
    let (exec, exec_control) = gate();
    let (stop, stop_control) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec),
        stop_gate: Some(stop),
        ..Default::default()
    });
    let game = fixture.game();
    let id = &game.game_id;
    let path = fixture
        .vault
        .profile_screenshots_dir(id)
        .unwrap()
        .join("shot.png");
    fixture.service.launch_game(id, None).unwrap();
    exec_control.reached.recv_timeout(TIMEOUT).unwrap();
    write_file(&path, PNG);
    assert!(
        fixture
            .service
            .list_game_screenshots(id)
            .unwrap()
            .is_empty()
    );
    assert!(path.is_file());
    exec_control.release.send(()).unwrap();
    stop_control.reached.recv_timeout(TIMEOUT).unwrap();
    assert!(
        fixture
            .service
            .list_game_screenshots(id)
            .unwrap()
            .is_empty()
    );
    assert!(path.is_file());
    assert!(fixture.service.list_snapshots(id).unwrap().is_empty());
    stop_control.release.send(()).unwrap();
    assert!(fixture.service.wait_for_session_idle(TIMEOUT));
    assert!(!path.exists());
    assert_eq!(fixture.service.list_game_screenshots(id).unwrap().len(), 1);
    assert_eq!(fixture.service.list_snapshots(id).unwrap().len(), 1);
}

#[test]
fn stop_recovery_archives_only_after_confirmation_and_updates_alerts() {
    let (exec, control) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec),
        stop_fails: AtomicBool::new(true),
        ..Default::default()
    });
    let game = fixture.game();
    let id = &game.game_id;
    let inbox = fixture.vault.profile_screenshots_dir(id).unwrap();
    let album = fixture.vault.game_screenshots_dir(id).unwrap();
    fixture.service.launch_game(id, None).unwrap();
    control.reached.recv_timeout(TIMEOUT).unwrap();
    write_file(&inbox.join("shot.png"), PNG);
    write_file(&inbox.join("fake.png"), b"MZ");
    control.release.send(()).unwrap();
    let deadline = Instant::now() + TIMEOUT;
    while !fixture
        .service
        .get_active_session()
        .unwrap()
        .is_some_and(|session| session.phase == "stopUnconfirmed")
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let preflight = fixture.service.preflight_launch_game(id, None).unwrap();
    assert!(
        preflight
            .blocking_issues
            .iter()
            .any(|issue| issue.code == "sandboxBusy")
    );
    assert!(!album.exists());
    assert!(
        fixture
            .service
            .list_security_alerts(Some(true))
            .unwrap()
            .is_empty()
    );
    fixture.mock.stop_fails.store(false, Ordering::SeqCst);
    fixture.service.stop_active_game().unwrap();
    assert_eq!(fs::read_dir(album).unwrap().count(), 1);
    assert!(!inbox.join("shot.png").exists());
    assert!(inbox.join("fake.png").is_file());
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts[0].entries[0].extension, "invalidScreenshotHeader");
    assert!(fixture.service.list_snapshots(id).unwrap().is_empty());
}

#[test]
fn storage_counts_each_category_and_skips_junction_targets() {
    let fixture = Fixture::new(MockProvider::default());
    assert_eq!(
        fixture
            .service
            .get_vault_storage_stats()
            .unwrap()
            .total_bytes,
        0
    );
    assert!(!fixture.vault.root().exists());
    let root = fixture.vault.root();
    let other = fixture.root.join("outside");
    write_file(&other.join("huge"), &[0; 100]);
    for (name, size) in [
        ("Games/g/game.exe", 1),
        ("Profiles/g/Saves/slot", 2),
        ("Snapshots/g/s.zip", 3),
        ("Screenshots/g/s.png", 4),
        ("Covers/c.png", 5),
        ("RuntimePack/module/helper.dll", 6),
        ("Staging/orphan/temp", 7),
        ("Specs/g/spec", 8),
        ("other", 9),
        ("Games/_staging_123456789abc/old", 10),
        ("RuntimePack/.staging/downloads/partial", 11),
    ] {
        write_file(&root.join(name), &vec![0; size]);
    }
    create_save_junction(&root.join("Games/junction"), &other);
    create_save_junction(&root.join("Staging/orphan/junction"), &other);
    let stats = fixture.service.get_vault_storage_stats().unwrap();
    assert_eq!(stats.vault_root, root);
    assert_eq!(
        [
            stats.games_bytes,
            stats.profiles_bytes,
            stats.snapshots_bytes,
            stats.screenshots_bytes,
            stats.covers_bytes,
            stats.runtime_pack_bytes,
            stats.staging_bytes,
            stats.other_bytes,
            stats.total_bytes,
        ],
        [1, 2, 3, 4, 5, 6, 28, 17, 66]
    );
    assert_eq!(
        (stats.orphan_staging_count, stats.orphan_staging_bytes),
        (1, 11) // 缺少标识的 _staging_ 仍计入占用，不计为可清理目录。
    );
    assert_eq!(serde_json::to_value(stats).unwrap()["stagingBytes"], 28);
}

#[test]
fn staging_cleanup_preserves_active_stage_tasks_and_formal_directories() {
    let fixture = Fixture::new(MockProvider::default());
    let source = fixture.source("zip");
    let stage = fixture.stage(&source).unwrap();
    let root = fixture.vault.root();
    let current = root
        .join("Games")
        .join(format!("_staging_{}", stage.staging_id));
    let partial = root.join("Games/_import_output_deadbeefcafe");
    let profile = root.join("Profiles/_import_deadbeefcafe");
    let job = root.join("Specs/_patch_12345678-1234-4234-8234-123456789abc");
    let runtime_install =
        root.join("RuntimePack/.staging/install-12345678-1234-4234-8234-123456789abc");
    let runtime_import =
        root.join("RuntimePack/.staging/import-12345678-1234-4234-8234-123456789abc");
    let formal = root.join("Games/regular");
    let unsafe_old = root.join("Staging/unsafe");
    let user_backup = root.join("Staging/手动备份");
    let misplaced_task = root.join("Staging/_staging_deadbeefcafe");
    let invalid_task = root.join("Specs/_patch_12345678-1234-1234-1234-123456789abc");
    let other = fixture.root.join("outside");
    for dir in [
        &partial,
        &profile,
        &job,
        &runtime_install,
        &runtime_import,
        &formal,
        &other,
        &unsafe_old,
        &user_backup,
        &misplaced_task,
        &invalid_task,
    ] {
        write_file(&dir.join("data"), b"ok");
    }
    create_save_junction(&unsafe_old.join("escape"), &other);
    let spec = write_import_work_spec(&profile, "deadbeefcafe");
    let orphan_bytes = 10 + fs::metadata(spec).unwrap().len();
    let stats = fixture.service.get_vault_storage_stats().unwrap();
    assert_eq!(
        (stats.orphan_staging_count, stats.orphan_staging_bytes),
        (5, orphan_bytes)
    );
    for task in [
        SandboxTaskKind::IsolatedImport,
        SandboxTaskKind::PatchGame,
        SandboxTaskKind::RuntimeExtraction,
    ] {
        let _lease = fixture.service.coordinator.reserve(task, None).unwrap();
        assert!(fixture.service.cleanup_orphan_staging().is_err());
        assert!(partial.is_dir() && current.is_dir());
    }
    {
        let _cleanup = fixture
            .service
            .coordinator
            .reserve_staging_cleanup()
            .unwrap();
        assert!(fixture.service.coordinator.reserve_operation().is_err());
        assert!(
            fixture
                .service
                .coordinator
                .reserve(SandboxTaskKind::RuntimeExtraction, None)
                .is_err()
        );
    }
    let result = fixture.service.cleanup_orphan_staging().unwrap();
    assert_eq!(
        (
            result.removed_count,
            result.reclaimed_bytes,
            result.skipped_count
        ),
        (5, orphan_bytes, 4)
    );
    for dir in [partial, profile, job, runtime_install, runtime_import] {
        assert!(!dir.exists(), "{dir:?}");
    }
    for dir in [user_backup, misplaced_task, invalid_task] {
        assert_eq!(fs::read(dir.join("data")).unwrap(), b"ok");
    }
    assert!(
        current.is_dir() && formal.is_dir() && unsafe_old.is_dir() && other.join("data").is_file()
    );
}

#[test]
fn safe_host_targets_only_resolve_real_whitelisted_directories() {
    use SafeHostDirectoryTarget::*;
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let game_id = game.game_id.clone();
    let resolve = |target| resolve_safe_host_directory(&fixture.vault, target);
    let dir = fixture.vault.game_dir(&game_id).unwrap();
    assert_eq!(
        resolve(VaultRoot {}).unwrap(),
        normalize_host_path(fixture.vault.root()).unwrap()
    );
    assert_eq!(
        resolve(RuntimePackDir {}).unwrap(),
        fixture.vault.runtime_pack_dir()
    );
    assert_eq!(
        resolve(GameDir {
            game_id: game_id.clone()
        })
        .unwrap(),
        dir
    );
    let snapshots = fixture.vault.game_snapshots_dir(&game_id).unwrap();
    fs::remove_dir(&snapshots).unwrap();
    assert_eq!(
        resolve(GameSnapshotsDir {
            game_id: game_id.clone()
        })
        .unwrap_err(),
        "当前游戏尚未生成快照目录"
    );
    assert!(!snapshots.exists());
    let shots = fixture.vault.game_screenshots_dir(&game_id).unwrap();
    assert_eq!(
        resolve(GameScreenshotsDir {
            game_id: game_id.clone()
        })
        .unwrap_err(),
        "当前游戏尚未生成截图目录"
    );
    assert!(!shots.exists());
    fs::create_dir_all(&snapshots).unwrap();
    fs::create_dir_all(&shots).unwrap();
    for (target, expected) in [
        (
            GameSnapshotsDir {
                game_id: game_id.clone(),
            },
            snapshots,
        ),
        (
            GameScreenshotsDir {
                game_id: game_id.clone(),
            },
            shots.clone(),
        ),
    ] {
        assert_eq!(resolve(target).unwrap(), expected);
    }
    for json in [
        serde_json::json!({"kind": "gameDir", "gameId": "unknown"}),
        serde_json::json!({"kind": "gameDir", "gameId": "../game.exe"}),
    ] {
        assert!(resolve(serde_json::from_value(json).unwrap()).is_err());
    }
    for json in [
        serde_json::json!("C:/game.exe"),
        serde_json::json!({"kind": "gameDir", "path": "C:/game.exe"}),
        serde_json::json!({"kind": "vaultRoot", "path": "C:/game.exe"}),
    ] {
        assert!(serde_json::from_value::<SafeHostDirectoryTarget>(json).is_err());
    }
    let mut db = VaultDb::open_in_vault(&fixture.vault).unwrap();
    let exe = dir.join("Game.exe");
    let external_id = game_id.clone();
    let mut changed = game;
    changed.game_id = external_id.clone();
    changed.storage_mode = GameStorageMode::ExternalReference { root_dir: exe };
    db.update_game(&changed).unwrap();
    assert!(
        resolve(GameDir {
            game_id: external_id
        })
        .is_err()
    );
    changed.storage_mode = GameStorageMode::ManagedInVault;
    db.update_game(&changed).unwrap();
    let moved = fixture.root.join("moved");
    fs::rename(&dir, &moved).unwrap();
    assert!(
        resolve(GameDir {
            game_id: game_id.clone()
        })
        .is_err()
    );
    create_save_junction(&dir, &moved);
    assert!(
        resolve(GameDir {
            game_id: game_id.clone()
        })
        .is_err()
    );
    fs::remove_dir(&shots).unwrap();
    create_save_junction(&shots, &moved);
    assert!(resolve(GameScreenshotsDir { game_id }).is_err());
}
