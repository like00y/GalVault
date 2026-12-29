use super::*;
use crate::isolated_importer::SANDBOX_PATCH_STATUS_DIR;
use galvault_core::{
    AGENT_STATUS_FILENAME, GUEST_SPEC_DIR, LAUNCH_SPEC_FILENAME, SANDBOX_INPUT_DIR,
    SANDBOX_RUNTIME_DIR, build_wsb_inline_xml,
};

pub(super) fn patch_request(game_id: &str, source: &Path) -> ApplyGamePatchRequest {
    serde_json::from_value(serde_json::json!({
        "gameId": game_id,
        "patchSourcePath": source,
    }))
    .unwrap()
}

fn mount<'a>(config: &'a SandboxStartConfig, guest_dir: &str) -> &'a MappedFolderSpec {
    config
        .mapped_folders
        .iter()
        .find(|m| m.sandbox_folder == guest_dir)
        .unwrap()
}

fn patch_spec(config: &SandboxStartConfig) -> LaunchSpec {
    let path = mount(config, GUEST_SPEC_DIR)
        .host_folder
        .join(LAUNCH_SPEC_FILENAME);
    let spec: LaunchSpec = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    spec.validate().unwrap();
    assert!(!spec.auto_hide_taskbar, "补丁沙盒须保持任务栏可见");
    spec
}

fn assert_no_patch_staging(fixture: &Fixture) {
    assert!(
        fs::read_dir(fixture.vault.specs_root())
            .unwrap()
            .all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("_patch_")
            })
    );
}

#[test]
fn patch_classifies_chinese_archive_names_without_splitting_utf8() {
    use crate::isolated_importer::{ClassifiedImportSource, classify_import_source};
    let fixture = Fixture::new(MockProvider::default());
    for (name, title, multipart) in [
        ("汉化补丁.zip", "汉化补丁", false),
        ("全CG补丁.part1.rar", "全CG补丁", true),
        ("简体中文.ZIP.001", "简体中文", true),
        ("中文补丁.PART1.RAR", "中文补丁", true),
    ] {
        let source = fixture.root.join(name);
        fs::write(&source, b"archive name fixture").unwrap();
        let ClassifiedImportSource::Archive {
            primary_archive,
            requires_seven_zip_format,
            suggested_title,
            ..
        } = classify_import_source(&source).unwrap()
        else {
            panic!("未识别为补丁归档：{name}");
        };
        assert_eq!(primary_archive, normalize_host_path(&source).unwrap());
        assert_eq!(requires_seven_zip_format, multipart);
        assert_eq!(suggested_title, title);
    }
}

fn add_seven_zip(fixture: &Fixture) {
    let dir = fixture.vault.runtime_pack_dir().join("7zip");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("7z.exe"), b"mock 7-Zip fixture, never executed").unwrap();
}

#[test]
fn archive_patch_isolates_volumes_excludes_other_operations_and_refreshes_game() {
    let (exec_gate, exec) = gate();
    let fixture = Fixture::new(MockProvider {
        exec_gate: Some(exec_gate),
        patch_changes_game: true,
        ..MockProvider::default()
    });
    let mut req = fixture.game_request();
    req.policy.network_mode = NetworkMode::Enabled;
    req.policy.allow_clipboard = true;
    req.policy.allow_audio_input = true;
    req.policy.allow_video_input = true;
    req.policy.game_dir_read_only = false;
    req.policy.local_save_subdirs = vec!["Slots".into()];
    let game = fixture.service.import_game_folder(req).unwrap();
    let game_dir = fixture.vault.game_dir(&game.game_id).unwrap();
    assert_eq!(game.detected_engine, None);
    add_seven_zip(&fixture);
    let downloads = fixture.root.join("downloads");
    fs::create_dir(&downloads).unwrap();
    let source = downloads.join("update.7z.002");
    fs::write(downloads.join("update.7z.001"), b"first volume").unwrap();
    fs::write(&source, b"second volume").unwrap();
    fs::write(downloads.join("unrelated.7z"), b"private").unwrap();
    let save = fixture
        .vault
        .saves_dir(&game.game_id)
        .unwrap()
        .join("Documents/alert.js");
    fs::write(&save, b"mock profile alert").unwrap();

    let service = &fixture.service;
    let result = std::thread::scope(|scope| {
        let mut req = patch_request(&game.game_id, &source);
        req.archive_password = Some(" 测试密码 ".into());
        let patch = scope.spawn(|| service.apply_game_patch(req));
        exec.reached.recv_timeout(TIMEOUT).unwrap();
        let (id, config) = fixture.mock.current.lock().unwrap().clone().unwrap();
        assert_eq!(config.mapped_folders.len(), 5);
        for folder in &config.mapped_folders {
            assert!(
                !folder
                    .host_folder
                    .components()
                    .any(|c| c.as_os_str().eq_ignore_ascii_case("Profiles"))
            );
            assert!(!paths_overlap(&folder.host_folder, &downloads).unwrap());
            for forbidden in [
                fixture.vault.profiles_dir(),
                fixture.vault.snapshots_root(),
                fixture.vault.screenshots_root(),
                fixture.vault.covers_dir(),
            ] {
                assert!(!paths_overlap(&folder.host_folder, &forbidden).unwrap());
            }
            assert_ne!(folder.host_folder, fixture.vault.games_dir());
        }
        let runtime = mount(&config, SANDBOX_RUNTIME_DIR);
        assert!(runtime.read_only);
        assert_eq!(runtime.host_folder, fixture.vault.runtime_pack_dir());
        assert!(mount(&config, GUEST_SPEC_DIR).read_only);
        let input = mount(&config, SANDBOX_INPUT_DIR);
        assert!(input.read_only);
        let status = mount(&config, r"C:\GalVault\Status");
        assert!(!status.read_only);
        assert_eq!(status.host_folder.parent(), input.host_folder.parent());
        assert_ne!(status.host_folder, input.host_folder);
        assert!(!mount(&config, SANDBOX_GAME_DIR).read_only);
        assert_eq!(mount(&config, SANDBOX_GAME_DIR).host_folder, game_dir);
        assert_eq!(config.policy.network_mode, NetworkMode::Disabled);
        let xml = build_wsb_inline_xml(&config).unwrap();
        for tag in [
            "Networking",
            "ClipboardRedirection",
            "AudioInput",
            "VideoInput",
            "PrinterRedirection",
        ] {
            assert!(xml.contains(&format!("<{tag}>Disable</{tag}>")), "{tag}");
        }
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
        let spec_dir = &mount(&config, GUEST_SPEC_DIR).host_folder;
        let raw = fs::read_to_string(spec_dir.join(galvault_core::LAUNCH_SPEC_FILENAME)).unwrap();
        assert!(!raw.contains("测试密码") && !raw.contains("\"password\""));
        let password_file = spec_dir.join(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME);
        assert_eq!(fs::read_to_string(&password_file).unwrap(), " 测试密码 ");
        let spec = patch_spec(&config);
        assert_eq!(spec.game_id, game.game_id);
        assert_eq!(
            spec.action,
            LaunchAction::PatchArchive {
                archive_relative_path: "update.7z.001".into(),
                password: None,
                password_file: Some(galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME.into()),
            }
        );
        assert_eq!(fs::read_dir(&input.host_folder).unwrap().count(), 2);
        assert_eq!(
            fs::read(input.host_folder.join("update.7z.001")).unwrap(),
            b"first volume"
        );
        assert_eq!(
            fs::read(input.host_folder.join("update.7z.002")).unwrap(),
            b"second volume"
        );

        let active = service.get_active_session().unwrap().unwrap();
        assert_eq!(active.sandbox_id, id);
        assert_eq!(active.phase, "running");
        let wire = serde_json::to_value(&active).unwrap();
        assert_eq!(wire["taskKind"], "patchGame");
        assert_eq!(
            wire["taskTitle"],
            format!("正在为《{}》隔离打补丁", game.title)
        );
        for err in [
            service.launch_game("any_game", None).unwrap_err(),
            fixture.stage(&source).unwrap_err(),
            fixture.runtime(&fixture.source("exe")).unwrap_err(),
            service
                .apply_game_patch(patch_request(&game.game_id, &source))
                .unwrap_err(),
        ] {
            assert!(
                err.contains("隔离打补丁") && err.contains("独占槽"),
                "{err}"
            );
        }
        assert_game_operations_blocked(service, &game.game_id);
        assert!(
            service
                .create_auto_snapshot(&game.game_id, None)
                .unwrap_err()
                .contains("独占操作")
        );
        exec.release.send(()).unwrap();
        let result = patch.join().unwrap().unwrap();
        assert!(!password_file.exists());
        for dir in [input, status, mount(&config, GUEST_SPEC_DIR)] {
            assert!(!dir.host_folder.exists());
        }
        assert_eq!(*fixture.mock.stop_calls.lock().unwrap(), [id]);
        result
    });
    assert_eq!(result.exe_candidates, ["Patched.exe"]);
    assert!(!result.main_exe_exists);
    assert_eq!(result.exit_code, 0);
    assert_eq!(
        result.engine_detection.as_ref().unwrap().engine,
        GameEngineKind::Kirikiri
    );
    assert_eq!(
        result.security_status,
        SecurityStatus::SuspiciousAlert { count: 2 }
    );
    let wire = serde_json::to_value(&result).unwrap();
    assert_eq!(wire["engineDetection"]["engine"], "kirikiri");
    assert_eq!(wire["mainExeExists"], false);
    assert_eq!(wire["exitCode"], 0);
    assert!(wire.get("cleanupWarning").is_none());
    assert!(wire.get("postCheckWarning").is_none());
    assert_eq!(
        serde_json::from_value::<crate::isolated_importer::ApplyGamePatchResult>(wire).unwrap(),
        result
    );
    let updated = service.list_games().unwrap().pop().unwrap();
    assert_eq!(updated.exe_relative_path, "Game.exe");
    assert_eq!(updated.detected_engine, Some(GameEngineKind::Kirikiri));
    assert_eq!(updated.security_status, result.security_status);
    let alerts = service.list_security_alerts(Some(true)).unwrap();
    assert!(
        alerts[0]
            .entries
            .iter()
            .any(|e| e.relative_path == "GameLocal/Slots/alert.cmd")
    );
    assert!(
        alerts[0]
            .entries
            .iter()
            .any(|e| e.relative_path == "Documents/alert.js")
    );
    assert_eq!(fs::read(&save).unwrap(), b"mock profile alert");
    assert_eq!(fs::read(&source).unwrap(), b"second volume");
    assert_no_patch_staging(&fixture);
    assert!(service.get_active_session().unwrap().is_none());
    assert_eq!(fixture.events.0.lock().unwrap().last(), Some(&None));
}

#[test]
fn installer_patch_forwards_exe_and_msi_arguments_and_accepts_reboot_codes() {
    for (ext, args, expected, code) in [
        (
            "exe",
            r#"/quiet /target "C:\GalVault\Game""#,
            vec!["/quiet", "/target", r"C:\GalVault\Game"],
            0,
        ),
        (
            "msi",
            "/quiet LABEL=\"更新\t目录\"",
            vec!["/quiet", "LABEL=更新\t目录"],
            3010,
        ),
        (
            "msi",
            r#"TARGETDIR="C:\GalVault\Game""#,
            vec![r"TARGETDIR=C:\GalVault\Game"],
            1641,
        ),
    ] {
        let (exec_gate, exec) = gate();
        let fixture = Fixture::new(MockProvider {
            exec_gate: Some(exec_gate),
            exec_code: code,
            ..MockProvider::default()
        });
        let game = fixture.game();
        let source = fixture.source(ext);
        let mut req = patch_request(&game.game_id, &source);
        req.installer_args = Some(args.into());
        req.use_locale_emulator = Some(false);
        std::thread::scope(|scope| {
            let job = scope.spawn(|| fixture.service.apply_game_patch(req));
            exec.reached.recv_timeout(TIMEOUT).unwrap();
            let (_, config) = fixture.mock.current.lock().unwrap().clone().unwrap();
            assert_eq!(
                patch_spec(&config).action,
                LaunchAction::PatchInstaller {
                    installer_relative_path: format!("Setup.{ext}"),
                    installer_args: expected.into_iter().map(str::to_owned).collect(),
                }
            );
            exec.release.send(()).unwrap();
            let result = job.join().unwrap().unwrap();
            assert_eq!(result.exit_code, code);
            assert!(result.main_exe_exists);
            assert_eq!(result.security_status, SecurityStatus::Clean);
        });
        assert_no_patch_staging(&fixture);
    }
}

#[test]
fn patch_rejects_invalid_secrets_installer_args_and_unsupported_locale_before_start() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    for password in ["bad\"password", "bad\tpassword", "bad\npassword"] {
        let mut req = patch_request(&game.game_id, &fixture.source("zip"));
        req.archive_password = Some(password.into());
        let err = fixture.service.apply_game_patch(req).unwrap_err();
        assert!(err.contains("双引号或控制字符") && !err.contains(password));
    }
    for (ext, args, error) in [
        ("exe", "/quiet \"unclosed", "未闭合"),
        ("exe", "\"LABEL=a\tb\"", "参数不合法"),
        ("msi", "-LABEL=\"a\tb\"", "参数不合法"),
        ("msi", "LABEL=a\nb", "参数不合法"),
    ] {
        let mut req = patch_request(&game.game_id, &fixture.source(ext));
        req.installer_args = Some(args.into());
        let err = fixture.service.apply_game_patch(req).unwrap_err();
        assert!(err.contains(error), "{err}");
    }
    let mut req = patch_request(&game.game_id, &fixture.source("exe"));
    req.use_locale_emulator = Some(true);
    assert!(
        fixture
            .service
            .apply_game_patch(req)
            .unwrap_err()
            .contains("Locale Emulator")
    );
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
    assert_no_patch_staging(&fixture);
}

#[test]
fn patch_rejects_missing_sources_and_reparse_paths_before_mounting() {
    let fixture = Fixture::new(MockProvider::default());
    let game = fixture.game();
    let game_dir = fixture.vault.game_dir(&game.game_id).unwrap();
    let source = fixture.source("exe");
    let source_dir = fixture.root.join("original_source");
    fs::create_dir(&source_dir).unwrap();
    fs::copy(&source, source_dir.join("Setup.exe")).unwrap();
    let linked_source = fixture.root.join("linked_source");
    create_save_junction(&linked_source, &source_dir);
    let linked_game_child = game_dir.join("LinkedProfile");
    create_save_junction(&linked_game_child, &fixture.vault.profiles_dir());
    let in_game_source = game_dir.join("update.exe");
    fs::write(&in_game_source, b"patch fixture").unwrap();
    for (id, source, reason) in [
        ("missing_game", source.clone(), "未找到指定的游戏档案"),
        (
            &game.game_id,
            fixture.root.join("missing.exe"),
            "补丁源不合法",
        ),
        (&game.game_id, linked_source.join("Setup.exe"), "重解析点"),
        (&game.game_id, in_game_source, "请将补丁源移出"),
        (&game.game_id, source.clone(), "重解析点"),
    ] {
        let err = fixture
            .service
            .apply_game_patch(patch_request(id, &source))
            .unwrap_err();
        assert!(err.contains(reason), "{err}");
        assert!(fixture.mock.current.lock().unwrap().is_none());
        assert_no_patch_staging(&fixture);
    }
    fs::remove_dir(&linked_source).unwrap();
    fs::remove_dir(&linked_game_child).unwrap();
    fs::rename(&game_dir, fixture.root.join("moved_game")).unwrap();
    let err = fixture
        .service
        .apply_game_patch(patch_request(&game.game_id, &source))
        .unwrap_err();
    assert!(err.contains("游戏目录不存在"), "{err}");
    assert!(fixture.mock.stop_calls.lock().unwrap().is_empty());
}

#[test]
fn patch_guard_stops_and_cleans_up_after_provider_panics() {
    let fixture = Fixture::new(MockProvider {
        exec_panics: true,
        ..MockProvider::default()
    });
    let game = fixture.game();
    let req = patch_request(&game.game_id, &fixture.source("exe"));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        fixture.service.apply_game_patch(req)
    }));
    assert!(result.is_err());
    assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 1);
    assert!(fixture.service.wait_for_session_idle(Duration::ZERO));
    assert_no_patch_staging(&fixture);
}

#[test]
fn patch_cleanup_failure_preserves_receipt_and_reports_partial_changes_on_failure() {
    for (state, code, fail_scan) in [
        (AgentLifecycleState::Completed, 3010, false),
        (AgentLifecycleState::Completed, 3010, true),
        (AgentLifecycleState::Failed, 1603, false),
    ] {
        let (exec_gate, exec) = gate();
        let fixture = Fixture::new(MockProvider {
            exec_gate: Some(exec_gate),
            patch_changes_game: true,
            exec_code: code,
            receipt: MockReceipt::Terminal(state, code),
            ..MockProvider::default()
        });
        let game = game_with_local_saves(&fixture, &["Slots"]);
        if fail_scan {
            rusqlite::Connection::open(fixture.vault.db_path())
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER fail_alert BEFORE INSERT ON security_alerts
                 BEGIN SELECT RAISE(ABORT, '模拟告警写入失败'); END;",
                )
                .unwrap();
        }
        let req = patch_request(&game.game_id, &fixture.source("msi"));
        let result = std::thread::scope(|scope| {
            let patch = scope.spawn(|| fixture.service.apply_game_patch(req));
            exec.reached.recv_timeout(TIMEOUT).unwrap();
            let (_, config) = fixture.mock.current.lock().unwrap().clone().unwrap();
            // 只锁住工作目录中的安装器副本，允许客体写回执和宿主机复扫游戏。
            let input = mount(&config, SANDBOX_INPUT_DIR)
                .host_folder
                .join("Setup.msi");
            let locked = OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&input)
                .unwrap();
            exec.release.send(()).unwrap();
            let result = patch.join().unwrap();
            assert!(input.is_file());
            drop(locked);
            result
        });
        if fail_scan {
            let result = result.unwrap();
            assert_eq!(result.exit_code, code);
            assert_ne!(result.security_status, SecurityStatus::Clean);
            assert_eq!(result.exe_candidates, ["Patched.exe"]);
            let wire = serde_json::to_value(result).unwrap();
            assert!(
                wire["postCheckWarning"]
                    .as_str()
                    .unwrap()
                    .contains("模拟告警写入失败")
            );
            assert!(
                wire["cleanupWarning"]
                    .as_str()
                    .unwrap()
                    .contains("清理隔离补丁工作目录失败")
            );
            continue;
        }
        assert_patch_alert(&fixture, &game.game_id);
        if code == 3010 {
            let result = result.unwrap();
            assert_eq!(result.exit_code, code);
            assert!(!result.main_exe_exists);
            assert_eq!(result.exe_candidates, ["Patched.exe"]);
            assert_eq!(
                result.security_status,
                SecurityStatus::SuspiciousAlert { count: 1 }
            );
            assert_eq!(
                result.engine_detection.as_ref().unwrap().engine,
                GameEngineKind::Kirikiri
            );
            assert_eq!(
                fixture.service.list_games().unwrap()[0].detected_engine,
                Some(GameEngineKind::Kirikiri)
            );
            let warning = result.cleanup_warning.as_deref().unwrap();
            assert!(
                warning.contains("清理隔离补丁工作目录失败") && warning.contains("_patch_"),
                "{warning}"
            );
            assert_eq!(
                serde_json::to_value(&result).unwrap()["cleanupWarning"],
                warning
            );
        } else {
            let err = result.unwrap_err();
            for detail in [
                "退出码 1603",
                "游戏目录可能已被部分修改",
                "清理隔离补丁工作目录失败",
            ] {
                assert!(err.contains(detail), "{err}");
            }
        }
    }
}

#[test]
fn patch_rejects_bad_receipts_and_cleans_all_mounts_after_stop() {
    for (receipt, exec_code, error) in [
        (MockReceipt::WrongNonce, 0, "session_nonce 不匹配"),
        (MockReceipt::Missing, 0, "缺少隔离补丁状态回执"),
        (MockReceipt::Oversized, 0, "262144"),
        (
            MockReceipt::Terminal(AgentLifecycleState::Failed, 1603),
            1603,
            "退出码 1603",
        ),
        (
            MockReceipt::Terminal(AgentLifecycleState::GameRunning, 0),
            0,
            "回执未确认完成",
        ),
        (
            MockReceipt::Terminal(AgentLifecycleState::Completed, 0),
            3010,
            "退出码不匹配",
        ),
    ] {
        let fixture = Fixture::new(MockProvider {
            receipt,
            exec_code,
            patch_changes_game: true,
            ..MockProvider::default()
        });
        let game = game_with_local_saves(&fixture, &["Slots"]);
        let req = patch_request(&game.game_id, &fixture.source("msi"));
        let err = fixture.service.apply_game_patch(req).unwrap_err();
        assert!(err.contains(error), "{err}");
        assert!(err.contains("游戏目录可能已被部分修改"), "{err}");
        assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 1);
        assert!(fixture.service.wait_for_session_idle(Duration::ZERO));
        assert_patch_alert(&fixture, &game.game_id);
        assert_no_patch_staging(&fixture);
    }
}

#[test]
fn archive_patch_reports_seven_zip_exit_reasons() {
    for (code, error) in [
        (1, "警告"),
        (2, "密码或分卷"),
        (7, "命令行"),
        (8, "内存不足"),
        (255, "中止"),
        (42, "异常退出"),
    ] {
        let fixture = Fixture::new(MockProvider {
            receipt: MockReceipt::Terminal(AgentLifecycleState::Failed, code),
            exec_code: code,
            patch_changes_game: true,
            ..MockProvider::default()
        });
        let game = game_with_local_saves(&fixture, &["Slots"]);
        add_seven_zip(&fixture);
        let req = patch_request(&game.game_id, &fixture.source("zip"));
        let err = fixture.service.apply_game_patch(req).unwrap_err();
        assert!(
            err.contains("7-Zip") && err.contains(error) && err.contains(&format!("退出码 {code}")),
            "{err}"
        );
        assert_patch_alert(&fixture, &game.game_id);
        assert_no_patch_staging(&fixture);
    }
}

fn assert_patch_alert(fixture: &Fixture, game_id: &str) {
    let alerts = fixture.service.list_security_alerts(Some(true)).unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].game_id, game_id);
    assert!(!alerts[0].resolved);
    assert_eq!(alerts[0].entries.len(), 1);
    assert_eq!(
        alerts[0].entries[0].relative_path,
        "GameLocal/Slots/alert.cmd"
    );
}

#[test]
fn patch_scans_readonly_local_saves_after_success_and_failure() {
    for (state, exit_code) in [
        (AgentLifecycleState::Completed, 0),
        (AgentLifecycleState::Failed, 1603),
    ] {
        let fixture = Fixture::new(MockProvider {
            receipt: MockReceipt::Terminal(state, exit_code),
            exec_code: exit_code,
            patch_changes_game: true,
            ..MockProvider::default()
        });
        let service = &fixture.service;
        let mut req = fixture.game_request();
        req.policy.game_dir_read_only = true;
        req.policy.local_save_subdirs = vec!["Slots".into()];
        let game = service.import_game_folder(req).unwrap();
        let id = &game.game_id;
        let snapshot = service.create_manual_snapshot(id, None).unwrap();
        let result = service.apply_game_patch(patch_request(id, &fixture.source("msi")));
        if exit_code == 0 {
            assert_eq!(
                result.unwrap().security_status,
                SecurityStatus::SuspiciousAlert { count: 1 }
            );
        } else {
            let err = result.unwrap_err();
            assert!(err.contains("退出码 1603"), "{err}");
        }
        assert_patch_alert(&fixture, id);
        let alert = service.scan_game_sentinel(id).unwrap().unwrap();
        assert_eq!(alert.entries[0].relative_path, "GameLocal/Slots/alert.cmd");

        let err = service
            .rollback_alert_to_clean_snapshot(id, Some(&snapshot.snapshot_id))
            .unwrap_err();
        assert!(err.contains("回滚后仍检测到"), "{err}");
        assert_patch_alert(&fixture, id);

        let slots = fixture.vault.game_dir(id).unwrap().join("Slots");
        let save = slots.join("state.sav");
        fs::write(&save, b"legitimate save").unwrap();
        let shredded = service.quarantine_shred_suspicious_files(id).unwrap();
        assert_eq!(shredded.shredded_files, ["GameLocal/Slots/alert.cmd"]);
        assert_eq!(shredded.resolved_alert_count, 1);
        assert!(!slots.join("alert.cmd").exists());
        assert_eq!(fs::read(save).unwrap(), b"legitimate save");
        assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    }
}

#[test]
fn patch_failure_rescans_after_stop_guard_confirms_retry() {
    let fixture = Fixture::new(MockProvider {
        receipt: MockReceipt::Missing,
        stop_fails_once: AtomicBool::new(true),
        patch_changes_game: true,
        ..MockProvider::default()
    });
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let source = fixture.source("msi");
    let err = fixture
        .service
        .apply_game_patch(patch_request(&game.game_id, &source))
        .unwrap_err();
    assert!(err.contains("缺少隔离补丁状态回执"), "{err}");
    assert_eq!(fixture.mock.stop_calls.lock().unwrap().len(), 2);
    assert!(fixture.service.wait_for_session_idle(Duration::ZERO));
    assert_patch_alert(&fixture, &game.game_id);
    assert_no_patch_staging(&fixture);
}

#[test]
fn unconfirmed_patch_stop_holds_mounts_and_slot_until_recovery() {
    assert_unconfirmed_patch_recovery(false);
    assert_unconfirmed_patch_recovery(true);
}

fn assert_unconfirmed_patch_recovery(shutdown: bool) {
    let fixture = Fixture::new(MockProvider {
        stop_fails: AtomicBool::new(true),
        receipt: MockReceipt::WrongNonce,
        patch_changes_game: true,
        ..MockProvider::default()
    });
    let game = game_with_local_saves(&fixture, &["Slots"]);
    let source = fixture.source("msi");
    let service = &fixture.service;
    let err = service
        .apply_game_patch(patch_request(&game.game_id, &source))
        .unwrap_err();
    assert!(err.contains("停止未确认"), "{err}");
    assert!(service.list_security_alerts(Some(true)).unwrap().is_empty());
    let (id, config) = fixture.mock.current.lock().unwrap().clone().unwrap();
    let active = service.get_active_session().unwrap().unwrap();
    assert_eq!(active.phase, "stopUnconfirmed");
    assert_eq!(active.sandbox_id, id);
    assert_eq!(active.task_kind, Some(SandboxTaskKind::PatchGame));
    assert!(active.task_title.unwrap().contains("待回收"));
    assert!(
        mount(&config, SANDBOX_PATCH_STATUS_DIR)
            .host_folder
            .join(AGENT_STATUS_FILENAME)
            .is_file()
    );
    for dir in [GUEST_SPEC_DIR, SANDBOX_INPUT_DIR] {
        assert!(mount(&config, dir).host_folder.is_dir());
    }
    assert!(
        service
            .apply_game_patch(patch_request(&game.game_id, &source))
            .unwrap_err()
            .contains("待回收")
    );
    assert_game_operations_blocked(service, &game.game_id);

    if shutdown {
        assert!(service.begin_shutdown());
        assert!(
            service
                .apply_game_patch(patch_request(&game.game_id, &source))
                .unwrap_err()
                .contains("正在退出")
        );
    }
    fixture.mock.stop_fails.store(false, Ordering::SeqCst);
    if shutdown {
        service
            .finish_shutdown_with_timeout(Duration::ZERO)
            .unwrap();
        assert!(service.shutdown_ready());
    } else {
        service.stop_active_game().unwrap();
    }
    assert!(service.get_active_session().unwrap().is_none());
    assert!(service.wait_for_session_idle(Duration::ZERO));
    assert_no_patch_staging(&fixture);
    assert_patch_alert(&fixture, &game.game_id);
    for dir in [GUEST_SPEC_DIR, SANDBOX_INPUT_DIR, SANDBOX_PATCH_STATUS_DIR] {
        assert!(!mount(&config, dir).host_folder.exists());
    }
}
