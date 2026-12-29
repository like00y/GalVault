use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

use galvault_core::pe::PeArchitecture;
use galvault_core::{
    AGENT_STATUS_FILENAME, AgentLifecycleState, AgentPhase, AgentStatusReceipt, LaunchAction,
    LaunchSpec, MAX_AGENT_STATUS_BYTES, MAX_ZIP_ENTRIES, RunDiagnosticsSummary, RunPhaseTimingsMs,
    RuntimeModuleId, RuntimeSetupStatus, read_json_limited,
};

use crate::bridge::{count_screenshot_changes, setup_screenshot_bridge};
use crate::launcher::{
    LeStatus, patch_archive_command, patch_installer_command, preflight_patch_archive,
    prepare_game_command, resolve_run_game_paths, validate_seven_zip_slt_listing,
};
use crate::logging::DebugLogger;
use crate::paths::{AgentPaths, PATCH_STATUS_DIR_NAME};
use crate::status::{new_receipt, record_runtime_result, write_status_receipt_atomic};
use crate::tests::{TempSandboxDir, write_pe_fixture};
use crate::win32::{
    build_patch_installer_command_line, create_directory_junction, hidden_command,
    parse_test_command_line, parse_test_wide_command_line, quote_windows_argument,
};
use crate::{CliOptions, run_agent};

fn complex_args() -> Vec<String> {
    ["", "中日 文", r#"引号\\"末尾 \"#, "メッセージ 🎮"]
        .map(String::from)
        .to_vec()
}

#[test]
fn legacy_non_exe_pe_still_resolves_but_override_requires_exe() {
    let mut spec: LaunchSpec = serde_json::from_str(
        r#"{"sessionNonce":"nonce","gameId":"game","action":{"kind":"runGame","exeRelativePath":"engine\\game.bin"}}"#,
    )
    .unwrap();
    assert!(spec.override_exe_relative_path.is_none());
    spec.validate().unwrap();

    let temp = TempSandboxDir::new("legacy-main-bin");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let engine = paths.game_dir.join("engine");
    fs::create_dir_all(&engine).unwrap();
    let binary = engine.join("game.bin");
    write_pe_fixture(&binary, 0x014c);
    let LaunchAction::RunGame {
        exe_relative_path, ..
    } = &spec.action
    else {
        unreachable!();
    };
    assert_eq!(
        resolve_run_game_paths(&paths.game_dir, exe_relative_path, None),
        Ok((binary, engine))
    );

    spec.override_exe_relative_path = Some(r"tools\bad.bin".into());
    assert!(spec.validate().unwrap_err().to_string().contains(".exe"));
}

#[test]
fn selected_auxiliary_pe_controls_openal_path_and_le_fallback() {
    let temp = TempSandboxDir::new("override-arch");
    let paths = AgentPaths::for_isolated_root(temp.path());
    fs::create_dir_all(paths.game_dir.join("辅助")).unwrap();
    let main = paths.game_dir.join("main.exe");
    let auxiliary = paths.game_dir.join(r"辅助\工具.EXE");
    write_pe_fixture(&main, 0x014c);
    write_pe_fixture(&auxiliary, 0x8664);
    let openal = paths.runtime_dir.join("openal_soft");
    for (arch, machine) in [("x86", 0x014c), ("x64", 0x8664)] {
        fs::create_dir_all(openal.join(arch)).unwrap();
        write_pe_fixture(&openal.join(arch).join("OpenAL32.dll"), machine);
    }
    let mut action = LaunchAction::run_game("main.exe", true);
    if let LaunchAction::RunGame { args, .. } = &mut action {
        args.push("--legacy".to_string());
    }
    let mut spec = LaunchSpec::new("nonce", "game", action, vec![RuntimeModuleId::OpenAlSoft]);
    spec.override_exe_relative_path = Some(r"辅助\工具.EXE".into());
    spec.launch_args = complex_args();
    let env = crate::runtime::build_runtime_env_injection(
        &spec.runtime_modules,
        &paths.runtime_dir,
        None,
    );
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let mut summary = RunDiagnosticsSummary::default();
    let (command, selected, le) =
        prepare_game_command(&spec, &paths, &env, &mut summary, &logger).unwrap();
    assert_eq!(selected, auxiliary);
    assert_eq!(command.get_current_dir(), auxiliary.parent());
    assert_eq!(le, LeStatus::FallbackX64);
    assert_eq!(summary.pe_arch.as_deref(), Some("x64"));
    assert_eq!(summary.le_status.as_deref(), Some("fallback_x64"));
    let path_var = command
        .get_envs()
        .find(|(name, _)| *name == OsStr::new("PATH"))
        .unwrap()
        .1
        .unwrap();
    assert_eq!(
        std::env::split_paths(path_var).next().unwrap(),
        openal.join("x64")
    );
    let parsed = parse_test_command_line(&command);
    assert_eq!(parsed[0], auxiliary.as_os_str());
    assert_eq!(parsed[1], "--legacy");
    assert_eq!(
        parsed[2..],
        spec.launch_args
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
    );

    spec.override_exe_relative_path = None;
    let (_, selected, le) =
        prepare_game_command(&spec, &paths, &env, &mut summary, &logger).unwrap();
    assert_eq!(selected, main);
    assert_eq!(summary.pe_arch.as_deref(), Some("x86"));
    assert_eq!(le, LeStatus::FallbackMissing);
}

#[test]
fn unsafe_auxiliary_paths_and_invalid_launch_args_are_rejected() {
    let temp = TempSandboxDir::new("override-unsafe");
    let paths = AgentPaths::for_isolated_root(temp.path());
    fs::create_dir_all(paths.game_dir.join("bin")).unwrap();
    write_pe_fixture(&paths.game_dir.join(r"bin\valid.exe"), 0x014c);
    create_directory_junction(&paths.game_dir.join("link"), &paths.game_dir.join("bin")).unwrap();
    fs::write(paths.game_dir.join("not-exe.txt"), []).unwrap();
    let mut spec = LaunchSpec::new(
        "nonce",
        "game",
        LaunchAction::run_game(r"bin\valid.exe", false),
        vec![],
    );
    let env = Default::default();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let prepare = |spec: &LaunchSpec| {
        prepare_game_command(spec, &paths, &env, &mut Default::default(), &logger)
    };
    for relative in [r"..\elsewhere.exe", "not-exe.txt", r"link\valid.exe"] {
        spec.override_exe_relative_path = Some(relative.into());
        assert!(prepare(&spec).is_err(), "{relative}");
    }
    spec.override_exe_relative_path = None;
    spec.launch_args = vec!["禁止\t控制字符".into()];
    assert!(prepare(&spec).unwrap_err().contains("控制字符"));
}

#[test]
fn locale_emulator_2501_stages_the_release_tree_and_rejects_missing_files() {
    let temp = TempSandboxDir::new("le-2501");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    fs::create_dir_all(&paths.game_dir).unwrap();
    let target = paths.game_dir.join("game.exe");
    write_pe_fixture(&target, 0x014c);
    let source = paths.runtime_dir.join("locale_emulator");
    fs::create_dir_all(source.join("Lang")).unwrap();
    let files = [
        "LEProc.exe",
        "LoaderDll.dll",
        "LocaleEmulator.dll",
        "LEGUI.exe",
        "LEInstaller.exe",
        "LEUpdater.exe",
        "LEVersion.xml",
        "Lang/zh-CN.xml",
    ];
    for file in files {
        fs::write(source.join(file), file).unwrap();
    }
    let spec = LaunchSpec::new(
        "nonce",
        "game",
        LaunchAction::run_game("game.exe", true),
        vec![RuntimeModuleId::LocaleEmulator],
    );
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let prepare = || {
        prepare_game_command(
            &spec,
            &paths,
            &Default::default(),
            &mut Default::default(),
            &logger,
        )
        .unwrap()
    };
    let (command, selected, status) = prepare();
    assert_eq!(status, LeStatus::Applied);
    assert_eq!(selected, target);
    let program = Path::new(command.get_program());
    let staged = program.parent().unwrap();
    assert!(staged.starts_with(paths.user_profile_dir.join("AppData/Local/Temp")));
    assert!(program.ends_with("LEProc.exe"));
    assert_eq!(command.get_args().nth(2), Some(target.as_os_str()));
    assert!(staged.join("LEConfig.xml").is_file());
    assert!(!source.join("LEConfig.xml").exists());
    for file in files {
        assert_eq!(fs::read(staged.join(file)).unwrap(), file.as_bytes());
    }

    for missing in ["LEProc.exe", "LoaderDll.dll", "LocaleEmulator.dll"] {
        fs::remove_file(source.join(missing)).unwrap();
        let (command, _, status) = prepare();
        assert_eq!(status, LeStatus::FallbackMissing);
        assert_eq!(command.get_program(), target.as_os_str());
        let log = fs::read_to_string(&paths.debug_log_file).unwrap();
        assert!(
            log.contains(&format!("运行库缺少可用的 {missing}")),
            "{log}"
        );
        fs::write(source.join(missing), missing).unwrap();
    }
}

#[test]
fn locale_emulator_command_round_trips_both_argument_layers() {
    let temp = TempSandboxDir::new("le-command");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let le_root = paths.runtime_dir.join("locale_emulator");
    fs::create_dir_all(&le_root).unwrap();
    for name in ["LEProc.exe", "LoaderDll.dll", "LocaleEmulator.dll"] {
        fs::write(le_root.join(name), []).unwrap();
    }
    let target = paths.game_dir.join("辅助 ゲーム.exe");
    let args = complex_args();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let (le, status) = crate::launcher::build_game_command(
        &target,
        &args,
        &paths.game_dir,
        true,
        Some(PeArchitecture::X86),
        &paths,
        &logger,
    );
    assert_eq!(status, LeStatus::Applied);
    let outer = parse_test_command_line(&le);
    assert!(Path::new(&outer[0]).ends_with("LEProc.exe"));
    assert_eq!(outer[1], "-runas");
    assert_eq!(outer[2], "69725c98-9d88-467d-8662-2c9d7e048b91");
    assert_eq!(outer[3], target.as_os_str());
    let mut inner = quote_windows_argument(&outer[3]);
    for arg in &outer[4..] {
        inner.push(" ");
        inner.push(arg);
    }
    let round_trip =
        parse_test_wide_command_line(&inner.encode_wide().chain([0]).collect::<Vec<_>>());
    assert_eq!(
        round_trip[1..],
        args.iter().map(OsString::from).collect::<Vec<_>>()
    );
}

#[test]
fn archive_patch_uses_7zip_overwrite_and_validates_input_and_password() {
    let temp = TempSandboxDir::new("patch-7zip");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    let tools = paths.runtime_dir.join("7zip");
    fs::create_dir_all(input.join("parts")).unwrap();
    fs::create_dir_all(&tools).unwrap();
    let executable = tools.join("7z.exe");
    fs::write(&executable, []).unwrap();
    let archive = input.join(r"parts\補丁 %GV%.7z.001");
    fs::write(&archive, []).unwrap();
    create_directory_junction(&input.join("link"), &input.join("parts")).unwrap();

    let password = r"含 空格%123\";
    let (list, command) =
        patch_archive_command(&paths, r"parts\補丁 %GV%.7z.001", Some(password)).unwrap();
    assert_eq!(command.get_program(), executable.as_os_str());
    assert_eq!(command.get_current_dir(), Some(paths.game_dir.as_path()));
    let actual = command.get_args().collect::<Vec<_>>();
    assert_eq!(actual[0], "x");
    assert_eq!(
        actual[1],
        format!("-o{}", paths.game_dir.display()).as_str()
    );
    assert_eq!(&actual[2..5], ["-y", "-aoa", "-spd"]);
    assert_eq!(actual[6], format!("-p\"{password}\"").as_str());
    assert_eq!(actual[7], "--");
    assert_eq!(actual[8], archive.as_os_str());
    assert_eq!(list.get_program(), command.get_program());
    assert_eq!(list.get_current_dir(), command.get_current_dir());
    let listing_args = list.get_args().collect::<Vec<_>>();
    assert_eq!(
        &listing_args[..5],
        ["l", "-slt", "-ba", "-sccUTF-8", "-spd"]
    );
    assert_eq!(&listing_args[6..], &actual[6..]);
    for bad in [r"..\Profile\patch.7z", r"link\補丁 %GV%.7z.001", "parts"] {
        assert!(patch_archive_command(&paths, bad, None).is_err());
    }
    for bad in ["不可回显\"\u{0}", "不可回显\t"] {
        let error =
            patch_archive_command(&paths, r"parts\補丁 %GV%.7z.001", Some(bad)).unwrap_err();
        assert!(error.contains("双引号或控制字符"));
        assert!(!error.contains("不可回显"));
    }
    assert!(!paths.profile_dir.exists());
}

#[test]
fn archive_patch_disables_ads_extraction_and_rejects_ads_paths() {
    let temp = TempSandboxDir::new("patch-7zip-ads");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    let tools = paths.runtime_dir.join("7zip");
    fs::create_dir_all(&input).unwrap();
    fs::create_dir_all(&tools).unwrap();
    fs::write(input.join("patch.7z"), []).unwrap();
    fs::write(tools.join("7z.exe"), []).unwrap();

    let (list, extract) = patch_archive_command(&paths, "patch.7z", None).unwrap();
    assert!(
        list.get_args()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "-sns")
    );
    assert!(
        extract
            .get_args()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "-sns-")
    );
    let error = validate_seven_zip_slt_listing(
        "Path = data.bin\nSize = 10\n\nPath = data.bin:metadata\nSize = 1\n\n",
    )
    .unwrap_err();
    assert!(error.contains("路径不安全"), "{error}");
}

#[test]
fn archive_preflight_accepts_safe_entries() {
    let listing = concat!(
        "Path = 数据\r\nAttributes = D drwxr-xr-x\r\n\r\n",
        "Path = 数据\\patch = v2.bin\r\nSize = 10\r\nAttributes = A -rw-r--r--\r\n",
        "Symbolic Link = \r\nHard Link = \r\n\r\n",
    );
    assert_eq!(validate_seven_zip_slt_listing(listing), Ok(()));
}

#[test]
fn archive_preflight_rejects_links_and_unsafe_paths() {
    for property in [
        "Symbolic Link = target",
        "Hard Link = target",
        "Mode = lrwxrwxrwx",
        "Attributes = ...L",
        "Attributes = A lrwxrwxrwx",
    ] {
        let listing = format!("Path = data.bin\n{property}\n\n");
        let error = validate_seven_zip_slt_listing(&listing).unwrap_err();
        assert!(error.contains("链接或重解析点"), "{property}: {error}");
    }
    for path in [
        "../escape.dll",
        r"C:\evil.exe",
        r"\\server\share\bad.bin",
        "bad:name",
    ] {
        let listing = format!("Path = {path}\nSize = 10\n\n");
        let error = validate_seven_zip_slt_listing(&listing).unwrap_err();
        assert!(error.contains("路径不安全"), "{path}: {error}");
    }
}

#[test]
fn archive_preflight_rejects_unverified_entries_and_enforces_entry_limit() {
    assert!(
        validate_seven_zip_slt_listing("Size = 1\n\n")
            .unwrap_err()
            .contains("缺少 Path")
    );
    let entry = "Path = file.bin\nSize = 1\n\n";
    assert_eq!(
        validate_seven_zip_slt_listing(&entry.repeat(MAX_ZIP_ENTRIES)),
        Ok(())
    );
    let error = validate_seven_zip_slt_listing(&entry.repeat(MAX_ZIP_ENTRIES + 1)).unwrap_err();
    assert!(error.contains("条目数超过"), "{error}");
}

#[test]
fn archive_preflight_rejects_nonzero_listing_exit() {
    let mut list = hidden_command("cmd.exe");
    list.args(["/d", "/c", "exit", "7"]);
    assert_eq!(
        preflight_patch_archive(list),
        Err("7-Zip 补丁预检失败（退出码 7）".into())
    );
}

fn parse_installer_line(line: &OsStr) -> Vec<OsString> {
    parse_test_wide_command_line(&line.encode_wide().chain([0]).collect::<Vec<_>>())
}

#[test]
fn installer_patch_builds_exe_and_msi_without_save_environment() {
    let temp = TempSandboxDir::new("patch-install-command");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    fs::create_dir_all(&input).unwrap();
    let args = complex_args();
    for name in ["补丁 程序.exe", "补丁 包.MSI", "补丁 包.cmd"] {
        fs::write(input.join(name), []).unwrap();
    }
    create_directory_junction(&input.join("link"), &input).unwrap();
    for name in [
        r"..\Profile\setup.exe",
        r"link\补丁 程序.exe",
        "补丁 包.cmd",
    ] {
        assert!(patch_installer_command(&paths, name, &args).is_err());
    }
    assert!(patch_installer_command(&paths, "补丁 程序.exe", &["bad\0".into()]).is_err());
    let (exe, line, _) = patch_installer_command(&paths, "补丁 程序.exe", &args).unwrap();
    let parsed = parse_installer_line(&line);
    assert_eq!(parsed[0], input.join("补丁 程序.exe").as_os_str());
    assert_eq!(
        &parsed[1..],
        args.iter().map(OsString::from).collect::<Vec<_>>()
    );
    let (msi, line, _) = patch_installer_command(&paths, "补丁 包.MSI", &args).unwrap();
    let parsed = parse_installer_line(&line);
    assert!(Path::new(&parsed[0]).ends_with("msiexec.exe"));
    assert_eq!(parsed[1], "/i");
    assert_eq!(parsed[2], input.join("补丁 包.MSI").as_os_str());
    assert_eq!(parsed[3], "/norestart");
    assert_eq!(
        &parsed[4..],
        args.iter().map(OsString::from).collect::<Vec<_>>()
    );
    for command in [exe, msi] {
        assert_eq!(command.get_current_dir(), Some(paths.game_dir.as_path()));
        assert_eq!(command.get_envs().len(), 0);
    }
    assert!(!paths.profile_dir.exists());
}

#[test]
fn msi_patch_quotes_property_values_with_installer_syntax() {
    let temp = TempSandboxDir::new("patch-msi-properties");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("patch.msi"), []).unwrap();
    let args = [
        r"INSTALLDIR=C:\Program Files\My Game",
        r#"DESCRIPTION=Game "Special" Edition"#,
        "_Label.1=left\tright",
        "LEVEL=3",
        "/qn",
        "9INVALID=two words",
    ]
    .map(String::from);
    let spec = LaunchSpec::new(
        "patch",
        "game",
        LaunchAction::PatchInstaller {
            installer_relative_path: "patch.msi".into(),
            installer_args: args.to_vec(),
        },
        vec![],
    );
    spec.validate().unwrap();
    let (_, line, _) = patch_installer_command(&paths, "patch.msi", &args).unwrap();
    let expected = concat!(
        r#" /norestart INSTALLDIR="C:\Program Files\My Game" DESCRIPTION="Game ""Special"" Edition""#,
        " _Label.1=\"left\tright\" LEVEL=3 /qn \"9INVALID=two words\"",
    );
    assert!(line.to_str().unwrap().ends_with(expected), "{line:?}");
}

#[test]
fn msi_patch_quotes_empty_property_value() {
    let command = hidden_command("msiexec.exe");
    let line = build_patch_installer_command_line(&command, &["MYPROP=".into()], true);
    assert_eq!(line, r#"msiexec.exe MYPROP="""#);
}

#[test]
fn nsis_patch_keeps_final_directory_argument_unquoted() {
    let temp = TempSandboxDir::new("patch-nsis-directory");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("patch.exe"), []).unwrap();
    let args = ["/S", r"/D=C:\Program Files\My Game"].map(String::from);
    let (_, line, _) = patch_installer_command(&paths, "patch.exe", &args).unwrap();
    assert!(
        line.to_str()
            .unwrap()
            .ends_with(r" /S /D=C:\Program Files\My Game"),
        "{line:?}"
    );
}

#[test]
fn exe_patch_escapes_nonfinal_or_quoted_directory_arguments() {
    let temp = TempSandboxDir::new("patch-exe-escaped-directory");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("patch.exe"), []).unwrap();
    for args in [
        [r"/D=C:\Program Files\My Game", "/S"],
        ["/S", r#"/D=C:\Program Files\"My Game""#],
        ["/S", r"/d=C:\Program Files\My Game"],
    ] {
        let (_, line, _) =
            patch_installer_command(&paths, "patch.exe", &args.map(String::from)).unwrap();
        assert_eq!(&parse_installer_line(&line)[1..], &args);
    }
}

#[test]
fn fixture_patch_installer() {
    let args = std::env::args().skip(4).collect::<Vec<_>>();
    if args.first().is_some_and(|arg| arg == "gv-patch-fixture") {
        assert_eq!(args[2..], complex_args());
        fs::write("patched.txt", b"fixture patch").unwrap();
        std::process::exit(args[1].parse().unwrap());
    }
}

#[test]
fn patch_installer_receipt_preserves_process_exit_and_never_uses_profile() {
    let temp = TempSandboxDir::new("patch-install-run");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let input = paths.sandbox_root.join("Input");
    fs::create_dir_all(&input).unwrap();
    fs::create_dir_all(&paths.spec_dir).unwrap();
    fs::create_dir_all(&paths.game_dir).unwrap();
    fs::copy(
        std::env::current_exe().unwrap(),
        input.join("Fixture patch.exe"),
    )
    .unwrap();

    let status = paths
        .sandbox_root
        .join(PATCH_STATUS_DIR_NAME)
        .join(AGENT_STATUS_FILENAME);
    for (code, success) in [(0, true), (3010, true), (1641, true), (1603, false)] {
        let mut args = [
            "--exact",
            "v11_04_tests::fixture_patch_installer",
            "--",
            "gv-patch-fixture",
        ]
        .map(String::from)
        .to_vec();
        args.push(code.to_string());
        args.extend(complex_args());
        let mut spec = LaunchSpec::new(
            "patch",
            "game",
            LaunchAction::PatchInstaller {
                installer_relative_path: "Fixture patch.exe".into(),
                installer_args: args,
            },
            RuntimeModuleId::ALL.to_vec(),
        );
        spec.capture_screenshots = true;
        fs::write(&paths.launch_spec_file, serde_json::to_vec(&spec).unwrap()).unwrap();
        let cli = CliOptions {
            phase: AgentPhase::LaunchGame,
            spec_path: paths.launch_spec_file.clone(),
            token: None,
        };
        assert_eq!(run_agent(&cli, &paths), Ok(code));
        let receipt: AgentStatusReceipt =
            read_json_limited(&status, MAX_AGENT_STATUS_BYTES, "补丁回执").unwrap();
        assert_eq!(
            receipt.state,
            if success {
                AgentLifecycleState::Completed
            } else {
                AgentLifecycleState::Failed
            }
        );
        assert_eq!(receipt.exit_code, Some(code));
        let diagnostics = receipt.diagnostics.unwrap();
        assert_eq!(diagnostics.exit_code, Some(code));
        assert!(diagnostics.pe_arch.is_some());
        assert!(diagnostics.phase_timings_ms.total_ms >= diagnostics.phase_timings_ms.game_run_ms);
        assert_eq!(
            fs::read(paths.game_dir.join("patched.txt")).unwrap(),
            b"fixture patch"
        );
        assert!(!paths.profile_dir.exists());
        assert!(!paths.user_profile_dir.exists());
    }
}

#[test]
fn patch_receipt_rejects_status_junction_into_profile() {
    let temp = TempSandboxDir::new("patch-status-reparse");
    let paths = AgentPaths::for_isolated_root(temp.path());
    fs::create_dir_all(&paths.spec_dir).unwrap();
    fs::create_dir_all(&paths.profile_dir).unwrap();
    fs::write(&paths.status_file, b"save sentinel").unwrap();
    let status = paths.sandbox_root.join(PATCH_STATUS_DIR_NAME);
    create_directory_junction(&status, &paths.profile_dir).unwrap();
    let spec = LaunchSpec::new(
        "patch",
        "game",
        LaunchAction::PatchArchive {
            archive_relative_path: "patch.zip".into(),
            password: None,
            password_file: None,
        },
        vec![],
    );
    fs::write(&paths.launch_spec_file, serde_json::to_vec(&spec).unwrap()).unwrap();
    for phase in [AgentPhase::SystemSetup, AgentPhase::LaunchGame] {
        let cli = CliOptions {
            phase,
            spec_path: paths.launch_spec_file.clone(),
            token: None,
        };
        assert!(run_agent(&cli, &paths).is_err());
    }
    assert_eq!(fs::read(&paths.status_file).unwrap(), b"save sentinel");
    assert_eq!(fs::read_dir(&paths.profile_dir).unwrap().count(), 1);
    assert!(!paths.game_dir.exists());
}

#[test]
fn screenshot_junction_is_literal_and_counts_direct_regular_files() {
    let temp = TempSandboxDir::new("screenshots-%GV%");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let target = paths.profile_dir.join("Screenshots");
    let user = paths.user_profile_dir.join(r"Pictures\Screenshots");
    setup_screenshot_bridge(&paths, &logger).unwrap();
    let baseline = setup_screenshot_bridge(&paths, &logger).unwrap();
    fs::write(user.join("one.png"), []).unwrap();
    fs::write(target.join("two.jpg"), []).unwrap();
    fs::create_dir(target.join("sub")).unwrap();
    fs::write(target.join(r"sub\three.png"), []).unwrap();
    create_directory_junction(&target.join("linked"), &target.join("sub")).unwrap();
    assert!(target.join("one.png").is_file());
    assert_eq!(count_screenshot_changes(&target, Some(&baseline)), Ok(2));
    assert!(count_screenshot_changes(&target.join("linked"), Some(&baseline)).is_err());
}

fn write_screenshot_history(paths: &AgentPaths) -> std::path::PathBuf {
    let target = paths.profile_dir.join("Screenshots");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("First.png"), b"old").unwrap();
    fs::write(target.join("Second.png"), b"old").unwrap();
    target
}

#[test]
fn screenshot_delta_ignores_history_and_case_only_renames() {
    let temp = TempSandboxDir::new("screenshots-unchanged");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let target = write_screenshot_history(&paths);
    let baseline = setup_screenshot_bridge(&paths, &logger).unwrap();
    assert_eq!(count_screenshot_changes(&target, Some(&baseline)), Ok(0));
    fs::rename(target.join("First.png"), target.join("temporary.png")).unwrap();
    fs::rename(target.join("temporary.png"), target.join("first.png")).unwrap();
    assert_eq!(count_screenshot_changes(&target, Some(&baseline)), Ok(0));
}

#[test]
fn screenshot_delta_counts_one_new_file_alongside_history() {
    let temp = TempSandboxDir::new("screenshots-new");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let target = write_screenshot_history(&paths);
    let baseline = setup_screenshot_bridge(&paths, &logger).unwrap();
    let user = paths.user_profile_dir.join(r"Pictures\Screenshots");
    fs::write(user.join("New.png"), b"new").unwrap();
    assert_eq!(count_screenshot_changes(&target, Some(&baseline)), Ok(1));
}

#[test]
fn screenshot_delta_counts_a_size_or_modified_time_change() {
    let temp = TempSandboxDir::new("screenshots-updated");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let target = write_screenshot_history(&paths);
    let file = target.join("First.png");
    let original_modified = fs::metadata(&file).unwrap().modified().unwrap();
    let baseline = setup_screenshot_bridge(&paths, &logger).unwrap();

    fs::write(&file, b"new").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(original_modified + Duration::from_secs(2))
        .unwrap();
    assert_eq!(count_screenshot_changes(&target, Some(&baseline)), Ok(1));

    fs::write(&file, b"new size").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(original_modified)
        .unwrap();
    assert_eq!(count_screenshot_changes(&target, Some(&baseline)), Ok(1));
}

#[test]
fn screenshot_delta_is_zero_when_bridge_fails_with_existing_history() {
    let temp = TempSandboxDir::new("screenshots-link-failure");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let target = write_screenshot_history(&paths);
    let user = paths.user_profile_dir.join(r"Pictures\Screenshots");
    let other = temp.path().join("other");
    fs::create_dir_all(user.parent().unwrap()).unwrap();
    fs::create_dir(&other).unwrap();
    create_directory_junction(&user, &other).unwrap();
    let result = setup_screenshot_bridge(&paths, &logger);
    assert!(result.is_err());
    assert_eq!(
        count_screenshot_changes(&target, result.ok().as_ref()),
        Ok(0)
    );
}

#[test]
fn screenshot_bridge_reuses_backup_rollback_on_failure() {
    let temp = TempSandboxDir::new("screenshot-rollback");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let user = paths.user_profile_dir.join(r"Pictures\Screenshots");
    fs::create_dir_all(&user).unwrap();
    fs::write(user.join("original.png"), b"keep").unwrap();
    let target = paths.profile_dir.join("Screenshots");
    let error = crate::bridge::bridge_unlocked_dir_with(&user, &target, &logger, |_, _| {
        Err("模拟联接失败".to_string())
    })
    .unwrap_err();
    assert_eq!(error, "模拟联接失败");
    assert_eq!(fs::read(user.join("original.png")).unwrap(), b"keep");
    assert!(!user.with_file_name("Screenshots_orig_bak").exists());
}

#[test]
fn oversized_receipt_compacts_lists_without_losing_final_diagnostics() {
    let temp = TempSandboxDir::new("diagnostics-compact");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let mut receipt = new_receipt("session", AgentPhase::LaunchGame, 1);
    receipt.state = AgentLifecycleState::Completed;
    crate::registry_sync::record_synced_keys(
        &mut receipt,
        (0..300)
            .map(|i| format!("{i}{}", "长".repeat(400)))
            .collect(),
    );
    receipt.candidate_executables = (0..300)
        .map(|i| format!("{i}{}.exe", "名".repeat(240)))
        .collect();
    write_status_receipt_atomic(&paths.status_file, &mut receipt).unwrap();
    let data = fs::read(&paths.status_file).unwrap();
    assert!(data.len() <= 64 * 1024);
    let written: AgentStatusReceipt = serde_json::from_slice(&data).unwrap();
    assert!(written.matches_session("session"));
    assert_eq!(written.state, AgentLifecycleState::Completed);
    assert_eq!(written.diagnostics.unwrap().registry_keys_captured, 300);
    assert_eq!(
        written.candidate_executables[0],
        receipt.candidate_executables[0]
    );
    assert!(written.synced_registry_keys.len() < 300);
}

#[test]
fn diagnostic_receipt_round_trips_all_fields_with_bounded_component_details() {
    let temp = TempSandboxDir::new("diagnostics");
    let paths = AgentPaths::for_isolated_root(temp.path());
    let mut receipt = new_receipt("session", AgentPhase::LaunchGame, 1);
    receipt.state = AgentLifecycleState::Completed;
    receipt.exit_code = Some(0);
    crate::registry_sync::record_synced_keys(
        &mut receipt,
        vec!["Vendor".into(), "Wow6432Node\\Studio".into()],
    );
    let summary = receipt.diagnostics.as_mut().unwrap();
    summary.pe_arch = Some("x86".into());
    summary.le_status = Some("applied".into());
    summary.fonts_loaded_count = 3;
    summary.screenshots_synced_count = 4;
    summary.exit_code = Some(0);
    summary.phase_timings_ms = RunPhaseTimingsMs {
        runtime_setup_ms: 11,
        bridge_setup_ms: 12,
        registry_import_ms: 13,
        game_run_ms: 14,
        flush_archive_ms: 15,
        total_ms: 65,
    };
    for component in RuntimeModuleId::ALL {
        record_runtime_result(
            summary,
            component,
            RuntimeSetupStatus::Skipped,
            "预装配",
            Instant::now(),
        );
        record_runtime_result(
            summary,
            component,
            RuntimeSetupStatus::Installed,
            &"字".repeat(4_096),
            Instant::now(),
        );
    }
    write_status_receipt_atomic(&paths.status_file, &mut receipt).unwrap();
    let bytes = fs::read(&paths.status_file).unwrap();
    assert!(bytes.len() < 8 * 1024, "{}", bytes.len());
    let actual: AgentStatusReceipt = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(actual, receipt);
    let diagnostics = actual.diagnostics.unwrap();
    assert_eq!(diagnostics.registry_keys_captured, 2);
    assert_eq!(
        diagnostics.runtime_results.len(),
        RuntimeModuleId::ALL.len()
    );
    assert!(diagnostics.runtime_results.iter().all(|entry| {
        entry.status == Some(RuntimeSetupStatus::Installed)
            && entry.detail.as_ref().unwrap().chars().count() <= 80
    }));
}
