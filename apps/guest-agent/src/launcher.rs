//! 目标游戏进程、断网沙盒隔离解压与安装向导拉起、Windows JobObject 进程树生命周期守护与运行期信号/定时刷盘器。

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

use galvault_core::pe::PeArchitecture;
use galvault_core::protocol::{
    installer_exit_succeeded, validate_archive_format_hint, validate_override_exe_relative_path,
    validate_patch_installer_args, validate_seven_zip_password,
};
use galvault_core::{
    AgentLifecycleState, AgentStatusReceipt, LaunchAction, LaunchSpec, MAX_ZIP_ENTRIES,
    RunDiagnosticsSummary, RuntimeModuleId, RuntimeSetupStatus, ensure_child_path,
    ensure_no_reparse_points_in_path, ensure_not_reparse_point, is_reparse_point_meta,
    validate_launch_args, validate_safe_relative_path,
};

use crate::bridge::{LockedAppDataSnapshot, archive_appdata};
use crate::logging::DebugLogger;
use crate::paths::{AgentPaths, build_atomic_temp_path, write_bytes_atomic};
use crate::registry_sync::{
    DEFAULT_REGISTRY_MUTEX_NAME, DEFAULT_REGISTRY_MUTEX_TIMEOUT, RegistryBaseline, RegistrySyncOps,
    Win32RegistrySyncOps, acknowledge_complete_signal_flush, claim_flush_signal_token,
    execute_guarded_flush_with_ops, record_synced_keys, remove_claim,
    sync_registry_diff_locked_with_ops,
};
use crate::runtime::RuntimeEnvInjection;
use crate::status::{
    FLUSH_SOURCE_SIGNAL_REGISTRY, elapsed_ms, record_runtime_result, write_status_receipt_atomic,
};
use crate::win32::{
    JobGameExit, JobProcess, ProcessExit, ProcessTreeJob, build_patch_installer_command_line,
    hidden_command, is_reparse_point, quote_windows_argument, same_windows_path,
};

/// 守护循环轮询唤醒间隔（严格遵循规范要求的 `500ms`）。
const MONITOR_POLL_INTERVAL: Duration = Duration::from_millis(500);
const FIRST_APPDATA_SCAN_DELAY: Duration = Duration::from_secs(5);
const LE_CHILD_DISCOVERY_INTERVAL: Duration = Duration::from_millis(10);
const LE_CHILD_FAST_DISCOVERY_INTERVAL: Duration = Duration::from_millis(2);
const LE_CHILD_FAST_DISCOVERY_WINDOW: Duration = Duration::from_millis(200);

const LE_CONFIG_FILE_NAME: &str = "LEConfig.xml";
const LE_REQUIRED_FILES: [&str; 3] = ["LEProc.exe", "LoaderDll.dll", "LocaleEmulator.dll"];

/// Locale Emulator 内置日语 Shift-JIS Profile 固定 GUID。
const LE_JAPANESE_PROFILE_GUID: &str = "69725c98-9d88-467d-8662-2c9d7e048b91";

/// 缺少 `RuntimePack\7zip` 组件却尝试解压 `.7z`、分卷或加密压缩包时的标准中文错误文案。
pub const ERR_SEVEN_ZIP_REQUIRED: &str = "缺少 7-Zip：分卷、非 ZIP 格式、指定格式或已提供密码的归档需要先在「运行库配件箱」准备 7-Zip 组件";

/// 相对路径分量数，含四级子目录和文件名。唯一包裹目录另计一层。
const MAX_CANDIDATE_SCAN_DEPTH: usize = 5;

/// 扫描 `C:\` 顶层新增安装目录时必须跳过的系统内置目录名（全部小写）。
const SYSTEM_DRIVE_ROOT_IGNORE_DIRS: [&str; 12] = [
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "galvault",
    "$recycle.bin",
    "$winreagent",
    "perflogs",
    "recovery",
    "system volume information",
    "config.msi",
];

/// 单次启动与进程树监控完成后的执行摘要。
#[derive(Debug, Clone)]
pub struct LaunchOutcome {
    pub exit: ProcessExit,
    pub candidate_executables: Vec<String>,
}

/// 安装向导启动前采集的外部目录顶层子项快照（用于智能识别默认装到 `Program Files` / 桌面等位置的新增游戏目录）。
#[derive(Debug, Clone, Default)]
pub struct InstallerWatchBaseline {
    entries_by_watch_dir: HashMap<PathBuf, Result<WatchRoot, String>>,
}

#[derive(Debug, Clone)]
enum WatchRoot {
    Absent,
    Present(HashSet<String>),
}

#[derive(Clone, Copy, Debug)]
enum ArchiveTool {
    SevenZip,
    Tar,
}

impl ArchiveTool {
    fn check_exit_code(self, code: i32) -> Result<(), String> {
        if code == 0 {
            return Ok(());
        }
        let detail = match (self, code) {
            (Self::SevenZip, 1) => "7-Zip 解压出现非致命警告，部分文件可能未解压，已停止导入",
            (Self::SevenZip, 2) => {
                "7-Zip 解压发生致命错误，请检查解压密码、压缩包完整性和分卷是否齐全"
            }
            (Self::SevenZip, 7) => "7-Zip 解压命令行参数错误",
            (Self::SevenZip, 8) => "沙盒内存不足，7-Zip 无法完成解压",
            (Self::SevenZip, 255) => "7-Zip 解压已被用户或系统中止",
            (Self::SevenZip, _) => "7-Zip 解压异常退出",
            (Self::Tar, _) => {
                "系统解压工具 tar.exe 解压失败，本次未提供密码，请检查压缩包完整性及是否需要密码"
            }
        };
        Err(format!("{detail}（退出码 {code}）"))
    }
}

#[cfg(test)]
#[test]
fn seven_zip_exit_codes_distinguish_warnings_and_failures() {
    assert!(ArchiveTool::SevenZip.check_exit_code(0).is_ok());
    for (code, message) in [
        (1, "非致命警告，部分文件可能未解压，已停止导入"),
        (2, "检查解压密码、压缩包完整性和分卷是否齐全"),
        (7, "命令行参数错误"),
        (8, "沙盒内存不足"),
        (255, "已被用户或系统中止"),
        (42, "7-Zip 解压异常退出"),
    ] {
        let error = ArchiveTool::SevenZip.check_exit_code(code).unwrap_err();
        assert!(error.contains(message), "{error}");
        assert!(error.ends_with(&format!("（退出码 {code}）")), "{error}");
    }
}

#[derive(Debug)]
pub(crate) struct SpawnedAction {
    process: InitialProcess,
    job: Option<ProcessTreeJob>,
    game_exit: Option<JobGameExit>,
    archive_tool: Option<ArchiveTool>,
    temp_payload: Option<TempPayload>,
}

#[derive(Debug)]
enum InitialProcess {
    Suspended(JobProcess),
    Import(Child),
}

impl InitialProcess {
    fn id(&self) -> u32 {
        match self {
            Self::Suspended(process) => process.id(),
            Self::Import(process) => process.id(),
        }
    }

    fn try_exit_code(&mut self) -> io::Result<Option<i32>> {
        match self {
            Self::Suspended(process) => process.try_exit_code(),
            Self::Import(process) => process
                .try_wait()
                .map(|status| status.map(|s| s.code().unwrap_or(-1))),
        }
    }
}

impl SpawnedAction {
    fn track_import(
        process: Child,
        archive_tool: ArchiveTool,
        temp_payload: Option<TempPayload>,
        logger: &DebugLogger,
    ) -> Self {
        let job = ProcessTreeJob::create().and_then(|job| {
            job.assign_child(&process)?;
            Ok(job)
        });
        let job = match job {
            Ok(job) => Some(job),
            Err(e) => {
                logger.warn(format!("{e}，回退为主进程句柄等待模式"));
                None
            }
        };
        Self {
            process: InitialProcess::Import(process),
            job,
            game_exit: None,
            archive_tool: Some(archive_tool),
            temp_payload,
        }
    }
}

/// LE v2.5.0.1 根据 Location 推导实际代码页和 LCID，CodePage 与 LocaleID 用于标明预期值。
fn build_japanese_le_config_xml() -> String {
    format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n",
            "<LEConfig>\r\n",
            "  <Profiles>\r\n",
            "    <Profile Name=\"GalVault 日语转区（Shift-JIS）\" Guid=\"{}\" MainMenu=\"false\">\r\n",
            "      <Parameter></Parameter>\r\n",
            "      <Location>ja-JP</Location>\r\n",
            "      <Timezone>Tokyo Standard Time</Timezone>\r\n",
            "      <RunAsAdmin>false</RunAsAdmin>\r\n",
            "      <RedirectRegistry>true</RedirectRegistry>\r\n",
            "      <IsAdvancedRedirection>false</IsAdvancedRedirection>\r\n",
            "      <RunWithSuspend>false</RunWithSuspend>\r\n",
            "      <CodePage>932</CodePage>\r\n",
            "      <LocaleID>1041</LocaleID>\r\n",
            "    </Profile>\r\n",
            "  </Profiles>\r\n",
            "</LEConfig>\r\n"
        ),
        LE_JAPANESE_PROFILE_GUID
    )
}

#[allow(clippy::permissions_set_readonly_false)] // 此模块仅用于 Windows，调整的是文件只读属性。
fn stage_locale_emulator(source: &Path, temp_parent: &Path) -> Result<PathBuf, String> {
    ensure_not_reparse_point(source).map_err(|e| e.to_string())?;
    for file in LE_REQUIRED_FILES {
        let path = source.join(file);
        ensure_not_reparse_point(&path).map_err(|e| e.to_string())?;
        if !path.is_file() {
            return Err(format!("运行库缺少可用的 {file}"));
        }
    }
    let local_dir = build_atomic_temp_path(&temp_parent.join("gv_le"))?;
    copy_directory_tree_safe(source, source, &local_dir)?;
    for file in LE_REQUIRED_FILES {
        if !local_dir.join(file).is_file() {
            return Err(format!("本地副本缺少 {file}"));
        }
    }

    let config_path = local_dir.join(LE_CONFIG_FILE_NAME);
    if config_path.is_file() {
        // Windows 文件复制可能保留发布包的只读属性，只调整沙盒本地副本。
        let mut permissions = std::fs::metadata(&config_path)
            .map_err(|e| e.to_string())?
            .permissions();
        if permissions.readonly() {
            permissions.set_readonly(false);
            std::fs::set_permissions(&config_path, permissions).map_err(|e| e.to_string())?;
        }
    }
    write_bytes_atomic(&config_path, build_japanese_le_config_xml().as_bytes())?;
    Ok(local_dir.join(LE_REQUIRED_FILES[0]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeStatus {
    Disabled,
    Applied,
    FallbackX64,
    FallbackMissing,
    FallbackUnknownPe,
}

impl LeStatus {
    fn diagnostic(self) -> (&'static str, RuntimeSetupStatus, &'static str) {
        use RuntimeSetupStatus::Skipped;
        match self {
            Self::Disabled => ("disabled", Skipped, "本次未启用日语转区"),
            Self::Applied => (
                "unconfirmed",
                Skipped,
                "已选择日语转区，等待确认目标游戏进程",
            ),
            Self::FallbackX64 => ("fallback_x64", Skipped, "目标为 x64，已回退直启"),
            Self::FallbackMissing => ("fallback_missing", Skipped, "转区组件不可用，已回退直启"),
            Self::FallbackUnknownPe => ("fallback_unknown_pe", Skipped, "目标架构未知，已回退直启"),
        }
    }
}

pub(crate) fn build_game_command(
    exe_path: &Path,
    args: &[String],
    working_dir: &Path,
    use_locale_emulator: bool,
    arch: Option<PeArchitecture>,
    paths: &AgentPaths,
    logger: &DebugLogger,
) -> (Command, LeStatus) {
    let status = if !use_locale_emulator {
        LeStatus::Disabled
    } else {
        match arch {
            Some(PeArchitecture::X86) => {
                let source = paths.runtime_dir.join("locale_emulator");
                let temp = paths.user_profile_dir.join(r"AppData\Local\Temp");
                match stage_locale_emulator(&source, &temp) {
                    Ok(le_proc) => {
                        logger.info(format!(
                            "通过本地 Locale Emulator 日语转区启动：{le_proc:?} -> {exe_path:?}"
                        ));
                        if exe_path.parent() != Some(working_dir) {
                            logger
                                .warn("Locale Emulator 固定使用游戏主程序所在目录作为游戏工作目录");
                        }
                        let mut command = Command::new(le_proc);
                        command
                            .arg("-runas")
                            .arg(LE_JAPANESE_PROFILE_GUID)
                            .arg(exe_path);
                        // LEProc 将解析后的参数按空格重新拼接，预先保留传给游戏的内层转义。
                        command.args(
                            args.iter()
                                .map(|arg| quote_windows_argument(OsStr::new(arg))),
                        );
                        command.current_dir(working_dir);
                        return (command, LeStatus::Applied);
                    }
                    Err(err) => logger.warn(format!("日语转区组件不可用：{err}")),
                }
                LeStatus::FallbackMissing
            }
            Some(PeArchitecture::X64) => {
                logger.warn("Locale Emulator 不支持 64 位（x64）游戏");
                LeStatus::FallbackX64
            }
            None => {
                logger.warn("无法识别游戏的 PE 位数");
                LeStatus::FallbackUnknownPe
            }
        }
    };
    if use_locale_emulator {
        logger.warn(format!("已回退为原生直启：{exe_path:?}"));
    }
    let mut command = Command::new(exe_path);
    command.args(args).current_dir(working_dir);
    (command, status)
}

/// 定位 `RuntimePack\7zip` 下的 `7z.exe` 或 `7za.exe`（优先完整插件版 `7z.exe`，其次独立版 `7za.exe`）。
pub fn locate_seven_zip_cli(runtime_dir: &Path) -> Option<PathBuf> {
    let seven_zip_root = runtime_dir.join("7zip");
    if !seven_zip_root.is_dir() {
        return None;
    }

    for direct_name in ["7z.exe", "7za.exe"] {
        let candidate = seven_zip_root.join(direct_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    // 兼容一层子目录结构（例如 x64\7za.exe）
    let mut fallback_7za: Option<PathBuf> = None;
    if let Ok(entries) = std::fs::read_dir(&seven_zip_root) {
        for entry in entries.flatten() {
            let sub = entry.path();
            if ensure_not_reparse_point(&sub).is_err() || !sub.is_dir() {
                continue;
            }
            let p_7z = sub.join("7z.exe");
            if p_7z.is_file() {
                return Some(p_7z);
            }
            if fallback_7za.is_none() {
                let p_7za = sub.join("7za.exe");
                if p_7za.is_file() {
                    fallback_7za = Some(p_7za);
                }
            }
        }
    }
    fallback_7za
}

/// 旧清单仅对以 .part 加十进制数字再加 .zip 结尾的名称保守处理。
pub(crate) fn has_legacy_part_zip_suffix(path: &Path) -> bool {
    let Some((prefix, digits)) = path
        .file_stem()
        .and_then(OsStr::to_str)
        .and_then(|stem| stem.rsplit_once('.'))
        .and_then(|(_, part)| part.split_at_checked(4))
    else {
        return false;
    };
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
        && prefix.eq_ignore_ascii_case("part")
        && !digits.is_empty()
        && digits.bytes().all(|c| c.is_ascii_digit())
}

fn can_use_tar(
    archive: &Path,
    password: Option<&str>,
    is_multi_part: bool,
    format_hint: Option<&str>,
    payload_offset: Option<u64>,
) -> Result<bool, String> {
    if payload_offset.is_some_and(|n| n > 0)
        || format_hint.is_some()
        || is_multi_part
        || password.is_some_and(|p| !p.is_empty())
        || !archive
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
    {
        return Ok(false);
    }
    // 旧清单可能已暂存传统 ZIP 数据卷，首个数据卷缺失时也不能按单卷回退。
    let Some(dir) = archive.parent() else {
        return Ok(false);
    };
    let Some(stem) = archive.file_stem().and_then(OsStr::to_str) else {
        return Ok(false);
    };
    for entry in directory_entries(dir)? {
        let name = entry?.file_name();
        if let Some((base, ext)) = name.to_str().and_then(|name| name.rsplit_once('.'))
            && base.eq_ignore_ascii_case(stem)
            && let Some(digits) = ext.strip_prefix(['z', 'Z'])
            && matches!(digits.len(), 2 | 3)
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
#[test]
fn zip_fallback_respects_explicit_volume_flags_and_legacy_suffixes() {
    let temp = crate::tests::TempSandboxDir::new("zip-flags");
    let file = temp.path().join("spec.json");
    for (name, flag, expected) in [
        ("Story.Part1.zip", Some(false), true),
        ("Story.Part1.zip", None, false),
        ("Story.Partners.zip", None, true),
        ("Story.part1.extra.zip", None, true),
        ("Story.zip", Some(true), false),
        ("Story.zip.001", Some(false), false),
    ] {
        let archive = temp.path().join(name);
        let mut raw = serde_json::json!({
            "specVersion": 1, "sessionNonce": "zip", "gameId": "zip",
            "action": { "kind": "extractArchive", "archiveSandboxPath": archive,
                        "outputSandboxDir": temp.path() },
            "runtimeModules": [], "registrySyncIntervalSecs": 30
        });
        if let Some(flag) = flag {
            raw["action"]["isMultiPart"] = flag.into();
        }
        std::fs::write(&file, serde_json::to_vec(&raw).unwrap()).unwrap();
        let LaunchAction::ExtractArchive { is_multi_part, .. } =
            crate::read_spec(&file).unwrap().action
        else {
            panic!("应读取解压动作")
        };
        assert_eq!(
            can_use_tar(&archive, None, is_multi_part, None, None).unwrap(),
            expected,
            "{name}"
        );
        assert!(!can_use_tar(&archive, Some("密码"), is_multi_part, None, None).unwrap());
        assert!(!can_use_tar(&archive, None, is_multi_part, Some("zip"), None).unwrap());
    }
    std::fs::write(temp.path().join("Story.Z02"), []).unwrap();
    assert!(!can_use_tar(&temp.path().join("Story.zip"), None, false, None, None).unwrap());
}

#[cfg(test)]
#[test]
fn embedded_zip_never_falls_back_to_tar() {
    let temp = crate::tests::TempSandboxDir::new("embedded-zip");
    let archive = temp.path().join("photo.zip");
    assert!(can_use_tar(&archive, None, false, None, Some(0)).unwrap());
    assert!(!can_use_tar(&archive, None, false, None, Some(1)).unwrap());
}

#[cfg(test)]
#[test]
fn single_zip_with_part_title_extracts_with_system_tar() {
    use std::fs;
    let temp = crate::tests::TempSandboxDir::new("zip-title");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    fs::create_dir(&paths.input_dir).unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let archive = paths.input_dir.join("Story.Part1.zip");
    fs::write(temp.path().join("story.txt"), b"chapter one").unwrap();
    let created = hidden_command(locate_system_tar_exe())
        .current_dir(temp.path())
        .arg("-acf")
        .arg(&archive)
        .arg("story.txt")
        .status()
        .unwrap();
    assert!(created.success());
    let spawn = |is_multi_part| {
        spawn_target_action(
            &LaunchAction::ExtractArchive {
                archive_sandbox_path: archive.display().to_string(),
                password: None,
                password_file: None,
                output_sandbox_dir: paths.game_dir.display().to_string(),
                is_multi_part,
                format_hint: None,
                payload_offset: None,
                payload_length: None,
            },
            &paths,
            &RuntimeEnvInjection::default(),
            &logger,
        )
    };
    assert_eq!(spawn(true).unwrap_err(), ERR_SEVEN_ZIP_REQUIRED);
    let mut action = spawn(false).unwrap();
    assert!(matches!(action.archive_tool, Some(ArchiveTool::Tar)));
    let InitialProcess::Import(child) = &mut action.process else {
        panic!("应由解压工具执行")
    };
    assert!(child.wait().unwrap().success());
    assert_eq!(
        fs::read(paths.game_dir.join("story.txt")).unwrap(),
        b"chapter one"
    );
    assert!(
        fs::read_to_string(logger.path())
            .unwrap()
            .contains("单卷 ZIP 未提供密码")
    );
}

fn locate_system_tar_exe() -> PathBuf {
    let sys_tar = PathBuf::from(r"C:\Windows\System32\tar.exe");
    if sys_tar.is_file() {
        sys_tar
    } else {
        PathBuf::from("tar.exe")
    }
}

/// 解析 `LaunchSpec.action` 并安全解析目标路径，拉起目标进程后
/// 通过 Windows JobObject 监控整个进程树，同时处理信号和定时存档刷盘。
#[allow(clippy::too_many_arguments)]
pub fn launch_and_monitor_action(
    spec_path: &Path,
    spec: &LaunchSpec,
    paths: &AgentPaths,
    runtime_env: &RuntimeEnvInjection,
    baseline: &RegistryBaseline,
    appdata_snapshot: &LockedAppDataSnapshot,
    receipt: &mut AgentStatusReceipt,
    screenshot_warning: Option<&str>,
    logger: &DebugLogger,
) -> Result<LaunchOutcome, String> {
    let installer_baseline = if matches!(spec.action, LaunchAction::RunInstaller { .. }) {
        Some(capture_installer_watch_baseline(
            &paths.installer_watch_dirs,
        ))
    } else {
        None
    };

    let archive_started = Instant::now();
    let SpawnedAction {
        process,
        job,
        game_exit,
        archive_tool,
        temp_payload,
    } = if matches!(spec.action, LaunchAction::RunGame { .. }) {
        spawn_game(
            spec,
            paths,
            runtime_env,
            receipt.diagnostics.get_or_insert_default(),
            logger,
        )?
    } else {
        spawn_target_action(&spec.action, paths, runtime_env, logger)?
    };
    receipt.state = AgentLifecycleState::GameRunning;
    receipt.game_pid = game_exit.is_none().then(|| process.id());
    receipt.message = Some(match &spec.action {
        LaunchAction::RunGame { .. } if game_exit.is_some() => {
            "已启动 LEProc.exe，等待确认目标游戏进程".to_string()
        }
        LaunchAction::RunGame { .. } => "目标进程已启动，正在监控整个游戏进程树".to_string(),
        LaunchAction::ExtractArchive { .. } => {
            "正在断网沙盒内静默拆解游戏压缩包，宿主机零执行".to_string()
        }
        LaunchAction::RunInstaller { .. } => {
            "已在断网沙盒桌面启动安装向导，等待安装进程树全部结束".to_string()
        }
        LaunchAction::PatchArchive { .. } | LaunchAction::PatchInstaller { .. } => {
            unreachable!("补丁动作走独立执行路径");
        }
    });
    if let Some(warning) = screenshot_warning {
        crate::warning_in_message(receipt, warning);
    }
    let exit = monitor_process_tree_loop(
        spec_path,
        spec,
        process,
        job.as_ref(),
        game_exit,
        paths,
        baseline,
        appdata_snapshot,
        receipt,
        logger,
    )?;
    // 进程树完全退出后再清除切片，不能在构造命令或启动进程后立即删除。
    drop(temp_payload);

    if let Some(code) = exit.target_exit_code {
        record_exit_code(receipt, code);
    }
    // 安装器失败时在归拢安装目录和扫描候选之前中止。
    if matches!(spec.action, LaunchAction::RunInstaller { .. })
        && let Some(exit_code) = exit.target_exit_code
        && !installer_exit_succeeded(exit_code)
    {
        return Err(format!("隔离安装程序异常退出（退出码 {exit_code}）"));
    }

    // 解压有警告也可能缺失文件，沿用仅允许退出码 0 的导入语义。
    if let Some(tool) = archive_tool {
        let exit_code = exit.target_exit_code.ok_or("未能读取解压工具退出码")?;
        let result = tool.check_exit_code(exit_code);
        if matches!(tool, ArchiveTool::SevenZip) {
            let (status, detail) = if result.is_ok() {
                (RuntimeSetupStatus::Installed, "7-Zip 解包完成")
            } else {
                (RuntimeSetupStatus::Failed, "7-Zip 解包未完成")
            };
            record_runtime_result(
                receipt.diagnostics.get_or_insert_default(),
                RuntimeModuleId::SevenZipCli,
                status,
                detail,
                archive_started,
            );
        }
        result?;
    }

    // 对于安装向导动作，若向导默认安装到了沙盒 Program Files / 桌面等位置，智能检测并归拢至 target_sandbox_dir
    if let (
        LaunchAction::RunInstaller {
            target_sandbox_dir, ..
        },
        Some(watch_base),
    ) = (&spec.action, installer_baseline.as_ref())
    {
        let target_dir = ensure_child_path(&paths.sandbox_root, Path::new(target_sandbox_dir))
            .map_err(|e| format!("校验安装目标目录边界失败：{}", e))?;
        consolidate_installer_external_dirs(
            &target_dir,
            &paths.installer_watch_dirs,
            watch_base,
            logger,
        )?;
    }

    let candidate_executables = collect_post_action_candidates(&spec.action, &paths.sandbox_root)?;

    Ok(LaunchOutcome {
        exit,
        candidate_executables,
    })
}

fn checked_child(root: &Path, relative: &Path) -> Result<PathBuf, String> {
    let path = root.join(relative);
    ensure_no_reparse_points_in_path(&path).map_err(|e| e.to_string())?;
    ensure_child_path(root, &path).map_err(|e| e.to_string())?;
    // 保留映射目录的沙盒盘符路径。
    Ok(path)
}

pub(crate) fn prepare_game_command(
    spec: &LaunchSpec,
    paths: &AgentPaths,
    runtime_env: &RuntimeEnvInjection,
    summary: &mut RunDiagnosticsSummary,
    logger: &DebugLogger,
) -> Result<(Command, PathBuf, LeStatus), String> {
    let LaunchAction::RunGame {
        exe_relative_path,
        args,
        working_dir_relative,
        use_locale_emulator,
    } = &spec.action
    else {
        unreachable!("仅游戏动作构造游戏命令");
    };
    validate_launch_args(&spec.launch_args).map_err(|e| e.to_string())?;
    if let Some(relative) = &spec.override_exe_relative_path {
        validate_override_exe_relative_path(relative).map_err(|e| e.to_string())?;
    }
    let (exe_path, working_dir) = resolve_run_game_paths(
        &paths.game_dir,
        spec.override_exe_relative_path
            .as_deref()
            .unwrap_or(exe_relative_path),
        working_dir_relative.as_deref(),
    )?;
    if !exe_path.is_file() {
        return Err(format!("目标游戏主程序不存在或不是文件：{exe_path:?}"));
    }
    if !working_dir.is_dir() {
        return Err(format!("目标游戏工作目录不存在或不是目录：{working_dir:?}"));
    }
    let arch = PeArchitecture::from_file(&exe_path)
        .inspect_err(|err| logger.warn(format!("无法识别目标 {exe_path:?} 的 PE 位数：{err}")))
        .ok();
    summary.pe_arch = arch.map(|arch| arch.subdir().to_string());
    let args: Vec<_> = args.iter().chain(&spec.launch_args).cloned().collect();
    let le_started = Instant::now();
    let (mut cmd, le_status) = build_game_command(
        &exe_path,
        &args,
        &working_dir,
        *use_locale_emulator,
        arch,
        paths,
        logger,
    );
    let (label, status, detail) = le_status.diagnostic();
    summary.le_status = Some(label.to_string());
    if *use_locale_emulator
        || spec
            .runtime_modules
            .contains(&RuntimeModuleId::LocaleEmulator)
    {
        record_runtime_result(
            summary,
            RuntimeModuleId::LocaleEmulator,
            status,
            detail,
            le_started,
        );
    }

    let env_started = Instant::now();
    let inherited_path = std::env::var_os("PATH");
    let openal_injected =
        runtime_env.apply_for_arch(&mut cmd, arch, inherited_path.as_deref(), logger);
    if spec.runtime_modules.contains(&RuntimeModuleId::OpenAlSoft) {
        let (status, detail) = if openal_injected {
            (RuntimeSetupStatus::Installed, "已注入与游戏位数匹配的 PATH")
        } else {
            (
                RuntimeSetupStatus::Skipped,
                "未注入架构专用 PATH，沿用沙盒系统目录",
            )
        };
        record_runtime_result(
            summary,
            RuntimeModuleId::OpenAlSoft,
            status,
            detail,
            env_started,
        );
    }
    // 继承客体原生 AppData，与 Shell API 共用同一套厂商目录联接。
    Ok((cmd, exe_path, le_status))
}

fn spawn_game(
    spec: &LaunchSpec,
    paths: &AgentPaths,
    runtime_env: &RuntimeEnvInjection,
    summary: &mut RunDiagnosticsSummary,
    logger: &DebugLogger,
) -> Result<SpawnedAction, String> {
    let (cmd, exe_path, le_status) =
        prepare_game_command(spec, paths, runtime_env, summary, logger)?;
    logger.info(format!(
        "正在启动目标游戏：{exe_path:?}（工作目录：{:?}）",
        cmd.get_current_dir()
    ));
    let started = Instant::now();
    let launched = ProcessTreeJob::create_game_job().and_then(|job| {
        let process = job.spawn_suspended(&cmd)?;
        Ok((job, process))
    });
    if launched.is_err() && le_status == LeStatus::Applied {
        summary.le_status = Some("failed".to_string());
        record_runtime_result(
            summary,
            RuntimeModuleId::LocaleEmulator,
            RuntimeSetupStatus::Failed,
            "转区进程启动失败",
            started,
        );
    }
    let (job, process) = launched?;
    let game_exit =
        (le_status == LeStatus::Applied).then(|| JobGameExit::new(process.id(), &exe_path));
    Ok(SpawnedAction {
        process: InitialProcess::Suspended(process),
        job: Some(job),
        game_exit,
        archive_tool: None,
        temp_payload: None,
    })
}

/// 仅在实际解压阶段消费密码，系统预装配阶段不得提前读取或删除。
fn read_archive_password(
    paths: &AgentPaths,
    legacy: Option<&str>,
    file: Option<&str>,
) -> Result<Option<String>, String> {
    use galvault_core::protocol::{ARCHIVE_PASSWORD_FILENAME, validate_password_source};
    validate_password_source(legacy, file).map_err(|e| e.to_string())?;
    if file.is_none() {
        return Ok(legacy.map(str::to_owned));
    }
    let path = paths.spec_dir.join(ARCHIVE_PASSWORD_FILENAME);
    ensure_no_reparse_points_in_path(&path).map_err(|e| format!("密码文件路径不安全：{e}"))?;
    let password = galvault_core::read_string_limited(&path, galvault_core::MAX_AGENT_STATUS_BYTES)
        .map_err(|_| "读取独立解压密码文件失败".to_string())?;
    // 正式 Spec 映射只读，宿主在命令返回时负责零覆写和删除。
    let _ = std::fs::remove_file(&path);
    if password.is_empty() {
        return Err("独立解压密码文件为空".into());
    }
    validate_seven_zip_password(&password)?;
    Ok(Some(password))
}

/// 启动普通导入的解压工具或安装器。
pub(crate) fn spawn_target_action(
    action: &LaunchAction,
    paths: &AgentPaths,
    runtime_env: &RuntimeEnvInjection,
    logger: &DebugLogger,
) -> Result<SpawnedAction, String> {
    let inherited_path = std::env::var_os("PATH");

    match action {
        LaunchAction::RunGame { .. } => unreachable!("游戏走独立启动路径"),
        LaunchAction::ExtractArchive {
            archive_sandbox_path,
            password,
            password_file,
            output_sandbox_dir,
            is_multi_part,
            format_hint,
            payload_offset,
            payload_length,
        } => {
            let format_hint = format_hint.as_deref();
            if let Some(hint) = format_hint {
                validate_archive_format_hint(hint).map_err(|e| e.to_string())?;
            }
            let password =
                read_archive_password(paths, password.as_deref(), password_file.as_deref())?;
            for path in [archive_sandbox_path, output_sandbox_dir] {
                ensure_no_reparse_points_in_path(Path::new(path))
                    .map_err(|e| format!("归档或解压目录路径不安全：{e}"))?;
            }
            let archive_path =
                ensure_child_path(&paths.sandbox_root, Path::new(archive_sandbox_path)).map_err(
                    |e| {
                        format!(
                            "压缩包沙盒路径校验失败（必须位于 {:?} 内）：{}",
                            paths.sandbox_root, e
                        )
                    },
                )?;
            let out_dir = ensure_child_path(&paths.sandbox_root, Path::new(output_sandbox_dir))
                .map_err(|e| {
                    format!(
                        "解压输出目录校验失败（必须位于 {:?} 内）：{}",
                        paths.sandbox_root, e
                    )
                })?;

            if !archive_path.is_file() {
                return Err(format!(
                    "待拆解的归档文件不存在或不是常规文件：{:?}",
                    archive_path
                ));
            }

            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("创建解压目标目录 {:?} 失败：{}", out_dir, e))?;

            if let Some(seven_zip) = locate_seven_zip_cli(&paths.runtime_dir) {
                ensure_no_reparse_points_in_path(&seven_zip)
                    .map_err(|e| format!("7-Zip 程序路径不安全：{e}"))?;
                let (mut cmd, temp_payload) = prepare_archive_command(
                    &seven_zip,
                    &archive_path,
                    &out_dir,
                    password.as_deref(),
                    format_hint,
                    ArchivePayload {
                        offset: payload_offset.unwrap_or(0),
                        length: *payload_length,
                    },
                    paths,
                )?;

                drop(password);
                logger.info(format!(
                    "正在隔离沙盒内调用 7-Zip ({:?}) 无窗解压：{:?} -> {:?}",
                    seven_zip, archive_path, out_dir
                ));
                let process = cmd
                    .spawn()
                    .map_err(|e| format!("启动 7-Zip CLI ({:?}) 失败：{}", seven_zip, e))?;
                Ok(SpawnedAction::track_import(
                    process,
                    ArchiveTool::SevenZip,
                    temp_payload,
                    logger,
                ))
            } else if payload_length.is_none()
                && can_use_tar(
                    &archive_path,
                    password.as_deref(),
                    *is_multi_part,
                    format_hint,
                    *payload_offset,
                )?
            {
                let tar_exe = locate_system_tar_exe();
                let mut cmd = hidden_command(&tar_exe);
                cmd.arg("-xf")
                    .arg(&archive_path)
                    .arg("-C")
                    .arg(&out_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());

                logger.info(format!(
                    "缺少 7-Zip，单卷 ZIP 未提供密码，尝试使用系统内置 tar.exe：{:?} -> {:?}",
                    archive_path, out_dir
                ));
                let process = cmd
                    .spawn()
                    .map_err(|e| format!("启动沙盒内置 tar.exe ({:?}) 解压失败：{}", tar_exe, e))?;
                Ok(SpawnedAction::track_import(
                    process,
                    ArchiveTool::Tar,
                    None,
                    logger,
                ))
            } else {
                logger.error(ERR_SEVEN_ZIP_REQUIRED);
                Err(ERR_SEVEN_ZIP_REQUIRED.to_string())
            }
        }
        LaunchAction::RunInstaller {
            installer_sandbox_path,
            args,
            target_sandbox_dir,
        } => {
            let installer_path =
                ensure_child_path(&paths.sandbox_root, Path::new(installer_sandbox_path)).map_err(
                    |e| {
                        format!(
                            "安装程序路径校验失败（必须位于 {:?} 内）：{}",
                            paths.sandbox_root, e
                        )
                    },
                )?;
            let target_dir = ensure_child_path(&paths.sandbox_root, Path::new(target_sandbox_dir))
                .map_err(|e| {
                    format!(
                        "安装目标目录校验失败（必须位于 {:?} 内）：{}",
                        paths.sandbox_root, e
                    )
                })?;

            if !installer_path.is_file() {
                return Err(format!(
                    "待运行的安装程序不存在或不是常规文件：{:?}",
                    installer_path
                ));
            }

            std::fs::create_dir_all(&target_dir)
                .map_err(|e| format!("创建安装目标目录 {:?} 失败：{}", target_dir, e))?;

            // 在交互式登录桌面会话（WinSta0\Default）下拉起安装程序，工作目录设为 C:\GalVault\Game
            let mut cmd = run_installer_command(&installer_path, args, &target_dir);
            runtime_env.apply_for_target(
                &mut cmd,
                &installer_path,
                inherited_path.as_deref(),
                logger,
            );

            let detail = installer_summary("普通安装器", &installer_path, &target_dir, args.len());
            logger.info(format!("正在启动{detail}"));
            spawn_tracked_installer(&cmd, ProcessTreeJob::spawn_suspended)
                .map_err(|e| format!("启动{detail}失败：{e}"))
        }
        LaunchAction::PatchArchive { .. } | LaunchAction::PatchInstaller { .. } => {
            unreachable!("补丁动作走独立执行路径")
        }
    }
}

fn resolve_patch_source(paths: &AgentPaths, relative: &str) -> Result<PathBuf, String> {
    let relative = validate_safe_relative_path(relative).map_err(|e| e.to_string())?;
    let source = checked_child(&paths.input_dir, &relative)?;
    if !source.is_file() {
        return Err(format!("补丁源不存在或不是常规文件：{source:?}"));
    }
    Ok(source)
}

fn validate_patch_game_dir(game_dir: &Path) -> Result<(), String> {
    ensure_no_reparse_points_in_path(game_dir).map_err(|e| e.to_string())?;
    // 覆盖写入前拒绝目标树内的现有重解析点。
    let mut pending = vec![game_dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries =
            std::fs::read_dir(&dir).map_err(|e| format!("读取补丁目标目录 {dir:?} 失败：{e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| e.to_string())?;
            if is_reparse_point_meta(&meta) {
                return Err(format!("补丁目标包含重解析点：{:?}", entry.path()));
            }
            if meta.is_dir() {
                pending.push(entry.path());
            }
        }
    }
    Ok(())
}

pub(crate) fn patch_archive_command(
    paths: &AgentPaths,
    relative: &str,
    password: Option<&str>,
) -> Result<(Command, Command), String> {
    let archive = resolve_patch_source(paths, relative)?;
    let tool = locate_seven_zip_cli(&paths.runtime_dir)
        .ok_or_else(|| "隔离应用压缩包补丁需要先准备 7-Zip 运行库组件".to_string())?;
    ensure_no_reparse_points_in_path(&tool).map_err(|e| e.to_string())?;
    let mut extract = seven_zip_command(&tool, &archive, &paths.game_dir, password, None, 0, true)?;
    extract.current_dir(&paths.game_dir);

    let mut list = hidden_command(&tool);
    list.args(["l", "-slt", "-ba", "-sccUTF-8", "-spd", "-sns"])
        .current_dir(&paths.game_dir)
        .stderr(Stdio::null());
    add_seven_zip_input(&mut list, &archive, password.unwrap_or_default(), None);
    Ok((list, extract))
}

pub(crate) fn validate_seven_zip_slt_listing(listing: &str) -> Result<(), String> {
    let mut entries = 0;
    let mut has_fields = false;
    let mut has_path = false;
    // -ba 不输出归档头；-slt 用空行分隔各条目。
    for line in listing.lines().chain([""]) {
        if line.is_empty() {
            if has_fields && !has_path {
                return Err("7-Zip 补丁清单条目缺少 Path 字段".to_string());
            }
            has_fields = false;
            has_path = false;
            continue;
        }
        let (field, value) = line
            .split_once(" = ")
            .ok_or_else(|| "7-Zip 补丁清单格式不合法".to_string())?;
        has_fields = true;
        if field == "Path" {
            if has_path {
                return Err("7-Zip 补丁清单条目包含重复 Path 字段".to_string());
            }
            entries += 1;
            if entries > MAX_ZIP_ENTRIES {
                return Err(format!("7-Zip 补丁条目数超过 {MAX_ZIP_ENTRIES}"));
            }
            validate_safe_relative_path(value)
                .map_err(|err| format!("7-Zip 补丁条目路径不安全：{err}"))?;
            has_path = true;
        }
        let is_link = match field {
            "Symbolic Link" | "Hard Link" => !value.is_empty(),
            "Mode" => value.trim_start().starts_with('l'),
            // 7-Zip 也会把 POSIX 模式附在 Windows 属性后面。
            "Attributes" => {
                value.contains('L')
                    || value
                        .split_ascii_whitespace()
                        .any(|attr| attr.starts_with('l'))
            }
            _ => false,
        };
        if is_link {
            return Err(format!("7-Zip 补丁包含链接或重解析点条目（{field}）"));
        }
    }
    Ok(())
}

pub(crate) fn preflight_patch_archive(mut list: Command) -> Result<(), String> {
    const MAX_LIST_BYTES: u64 = 16 * 1024 * 1024;
    let mut child = list
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|err| format!("启动 7-Zip 补丁预检失败：{err}"))?;
    let mut listing = Vec::new();
    let read = child
        .stdout
        .take()
        .expect("7-Zip 清单使用管道")
        .take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut listing);
    if read.is_err() || listing.len() as u64 > MAX_LIST_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(match read {
            Err(err) => format!("读取 7-Zip 补丁清单失败：{err}"),
            Ok(_) => "7-Zip 补丁清单超过 16 MiB".to_string(),
        });
    }
    let status = child
        .wait()
        .map_err(|err| format!("等待 7-Zip 补丁预检退出失败：{err}"))?;
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        return Err(format!("7-Zip 补丁预检失败（退出码 {code}）"));
    }
    let listing = std::str::from_utf8(&listing).map_err(|_| "7-Zip 补丁清单不是有效的 UTF-8")?;
    validate_seven_zip_slt_listing(listing)
}

pub(crate) fn patch_installer_command(
    paths: &AgentPaths,
    relative: &str,
    args: &[String],
) -> Result<(Command, OsString, Option<PeArchitecture>), String> {
    let installer = resolve_patch_source(paths, relative)?;
    if !installer
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("msi"))
    {
        return Err("补丁安装器必须使用 .exe 或 .msi 扩展名".to_string());
    }
    validate_patch_installer_args(&installer, args).map_err(|e| e.to_string())?;
    let is_msi = installer
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"));
    let mut cmd = installer_command(&installer);
    cmd.current_dir(&paths.game_dir);
    let command_line = build_patch_installer_command_line(&cmd, args, is_msi);
    let arch = PeArchitecture::from_file(Path::new(cmd.get_program())).ok();
    Ok((cmd, command_line, arch))
}

pub fn run_patch_action(
    spec: &LaunchSpec,
    paths: &AgentPaths,
    status_file: &Path,
    receipt: &mut AgentStatusReceipt,
    logger: &DebugLogger,
) -> Result<(), String> {
    let summary = receipt.diagnostics.get_or_insert_default();
    for &module in &spec.runtime_modules {
        if !summary
            .runtime_results
            .iter()
            .any(|item| item.component == Some(module))
        {
            record_runtime_result(
                summary,
                module,
                RuntimeSetupStatus::Skipped,
                "隔离补丁阶段未装配此组件",
                Instant::now(),
            );
        }
    }
    receipt.message = Some("正在应用隔离补丁".to_string());
    write_status_receipt_atomic(status_file, receipt)?;
    let started = Instant::now();
    let result = execute_patch_action(&spec.action, paths, receipt, logger);
    receipt
        .diagnostics
        .get_or_insert_default()
        .phase_timings_ms
        .game_run_ms = elapsed_ms(started);
    result
}

fn execute_patch_action(
    action: &LaunchAction,
    paths: &AgentPaths,
    receipt: &mut AgentStatusReceipt,
    logger: &DebugLogger,
) -> Result<(), String> {
    validate_patch_game_dir(&paths.game_dir)?;
    match action {
        LaunchAction::PatchArchive {
            archive_relative_path,
            password,
            password_file,
        } => {
            let started = Instant::now();
            let result = (|| {
                let password =
                    read_archive_password(paths, password.as_deref(), password_file.as_deref())?;
                let (list, mut command) =
                    patch_archive_command(paths, archive_relative_path, password.as_deref())?;
                drop(password);
                preflight_patch_archive(list)?;
                logger.info("正在通过 7-Zip 静默覆盖解包补丁");
                let mut child = command
                    .spawn()
                    .map_err(|e| format!("启动 7-Zip CLI 失败：{e}"))?;
                drop(command);
                receipt.game_pid = Some(child.id());
                let code = child
                    .wait()
                    .map_err(|e| format!("等待 7-Zip 退出失败：{e}"))?
                    .code()
                    .unwrap_or(-1);
                record_exit_code(receipt, code);
                ArchiveTool::SevenZip.check_exit_code(code)
            })();
            let (status, detail) = if result.is_ok() {
                (RuntimeSetupStatus::Installed, "7-Zip 覆盖解包完成")
            } else {
                (RuntimeSetupStatus::Failed, "7-Zip 补丁解包未完成")
            };
            record_runtime_result(
                receipt.diagnostics.get_or_insert_default(),
                RuntimeModuleId::SevenZipCli,
                status,
                detail,
                started,
            );
            result?;
            receipt.message = Some("压缩包补丁已覆盖写入游戏目录".to_string());
        }
        LaunchAction::PatchInstaller {
            installer_relative_path,
            installer_args,
        } => {
            let (command, command_line, arch) =
                patch_installer_command(paths, installer_relative_path, installer_args)?;
            receipt.diagnostics.get_or_insert_default().pe_arch =
                arch.map(|arch| arch.subdir().to_string());
            let job = ProcessTreeJob::create_game_job()?;
            let detail = installer_summary(
                "补丁安装器",
                &paths.input_dir.join(installer_relative_path),
                &paths.game_dir,
                installer_args.len(),
            );
            logger.info(format!("正在启动{detail}"));
            let process = job
                .spawn_suspended_with_command_line(&command, &command_line)
                .map_err(|e| format!("启动{detail}失败：{e}"))?;
            receipt.game_pid = Some(process.id());
            let code = process
                .wait_for_exit()
                .map_err(|e| format!("等待补丁安装器退出失败：{e}"))?;
            drop(process);
            record_exit_code(receipt, code);
            while job.active_processes()? != 0 {
                std::thread::sleep(MONITOR_POLL_INTERVAL);
            }
            if !patch_installer_exit_succeeded(code) {
                return Err(format!("补丁安装器异常退出（退出码 {code}）"));
            }
            receipt.message = Some(
                if code == 0 {
                    "隔离补丁安装已完成"
                } else {
                    "隔离补丁安装已完成，安装器返回重启状态"
                }
                .to_string(),
            );
        }
        _ => unreachable!("仅补丁动作进入独立执行路径"),
    }
    Ok(())
}

fn patch_installer_exit_succeeded(code: i32) -> bool {
    installer_exit_succeeded(code) || code == 1641
}

fn record_exit_code(receipt: &mut AgentStatusReceipt, code: i32) {
    receipt.exit_code = Some(code);
    receipt.diagnostics.get_or_insert_default().exit_code = Some(code);
}

const RAR5_MAGIC: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
const SEVEN_ZIP_SEARCH_LIMIT: u64 = 1_048_576;
const ZIP_SEARCH_LIMIT: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
struct ArchivePayload {
    offset: u64,
    length: Option<u64>,
}

/// 在同一句柄上复核属性、校验偏移并定位，避免先加头长度导致溢出。
fn open_archive_payload(archive: &Path, payload_offset: u64) -> Result<(File, u64), String> {
    ensure_no_reparse_points_in_path(archive).map_err(|e| format!("归档路径不安全：{e}"))?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(archive)
        .map_err(|e| format!("只读打开归档 {archive:?} 失败：{e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取归档 {archive:?} 属性失败：{e}"))?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(format!("归档必须为非重解析点的常规文件：{archive:?}"));
    }
    if payload_offset >= meta.len() {
        return Err(format!(
            "归档载荷偏移 {payload_offset} 越界，文件长度为 {} 字节",
            meta.len()
        ));
    }
    file.seek(SeekFrom::Start(payload_offset))
        .map_err(|e| format!("定位归档载荷失败：{e}"))?;
    Ok((file, meta.len()))
}

#[derive(Debug)]
struct TempPayload {
    path: PathBuf,
    logger: DebugLogger,
}

impl Drop for TempPayload {
    fn drop(&mut self) {
        // Windows 短暂共享占锁时有限重试，每次都重新确认临时路径未被重定向。
        for attempt in 0..5 {
            if let Err(e) = ensure_no_reparse_points_in_path(&self.path) {
                self.logger.warn(format!(
                    "临时归档路径复核失败，跳过清理 {:?}：{e}",
                    self.path
                ));
                return;
            }
            match std::fs::remove_file(&self.path) {
                Ok(()) => return,
                Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) && attempt < 4 => {
                    std::thread::sleep(Duration::from_millis(20 * (attempt + 1)));
                }
                Err(e) => {
                    self.logger
                        .warn(format!("删除临时归档 {:?} 失败：{e}", self.path));
                    return;
                }
            }
        }
    }
}

fn prepare_temp_payload(
    paths: &AgentPaths,
    archive: &Path,
    format_hint: Option<&str>,
    payload: ArchivePayload,
) -> Result<Option<TempPayload>, String> {
    prepare_payload_with_space_check(
        paths,
        archive,
        format_hint,
        payload,
        galvault_core::protocol::ensure_copy_space,
    )
}

fn prepare_payload_with_space_check(
    paths: &AgentPaths,
    archive: &Path,
    format_hint: Option<&str>,
    payload: ArchivePayload,
    check_space: impl FnOnce(&Path, u64) -> Result<(), String>,
) -> Result<Option<TempPayload>, String> {
    let strip_prefix =
        matches!(format_hint, Some("7z" | "rar")) && payload.offset > SEVEN_ZIP_SEARCH_LIMIT;
    if !strip_prefix && payload.length.is_none() {
        return Ok(None);
    }
    let (mut source, file_len) = open_archive_payload(archive, payload.offset)?;
    let len = payload.length.unwrap_or(file_len - payload.offset);
    let end = payload
        .offset
        .checked_add(len)
        .filter(|&end| len > 0 && end <= file_len)
        .ok_or_else(|| {
            format!(
                "归档载荷长度 {len} 越界，偏移 {}，文件长度 {file_len} 字节",
                payload.offset
            )
        })?;
    if end == file_len && !strip_prefix {
        return Ok(None);
    }
    let mut remaining = match format_hint {
        // ZIP/ZIP64 的目录可能使用绝对偏移，只截尾，让真正的 EOCD 注释抵达文件末尾。
        Some("zip") => {
            source
                .rewind()
                .map_err(|e| format!("定位 ZIP 文件头失败：{e}"))?;
            end
        }
        Some("7z" | "rar") => len,
        _ => return Err("指定归档载荷长度时必须明确指定 7z、zip 或 rar".into()),
    };
    let dir = paths.user_profile_dir.join(r"AppData\Local\Temp");
    ensure_no_reparse_points_in_path(&dir).map_err(|e| format!("沙盒临时目录不安全：{e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建沙盒临时目录失败：{e}"))?;
    ensure_no_reparse_points_in_path(&dir).map_err(|e| format!("沙盒临时目录不安全：{e}"))?;
    check_space(&dir, remaining)?;
    let path = build_atomic_temp_path(&dir.join("gv_payload"))?;
    let file = File::create_new(&path).map_err(|e| format!("创建临时归档失败：{e}"))?;
    // 仅接管本次独占创建的文件。复制失败时也先关闭写句柄，再析构守卫。
    let payload = TempPayload {
        path,
        logger: DebugLogger::new(
            &paths.debug_log_file,
            Some(galvault_core::AgentPhase::LaunchGame),
        ),
    };
    let mut output = file;
    let mut buffer = vec![0; 128 * 1024];
    while remaining > 0 {
        let n = remaining.min(buffer.len() as u64) as usize;
        source
            .read_exact(&mut buffer[..n])
            .map_err(|e| format!("读取归档载荷失败：{e}"))?;
        output
            .write_all(&buffer[..n])
            .map_err(|e| format!("写入临时归档失败：{e}"))?;
        remaining -= n as u64;
    }
    output
        .flush()
        .map_err(|e| format!("刷新临时归档失败：{e}"))?;
    Ok(Some(payload))
}

/// ZIP 即使截尾也保留原偏移，7z/RAR 的临时副本则从载荷起点开始。
fn prepare_archive_command(
    tool: &Path,
    archive: &Path,
    dest: &Path,
    password: Option<&str>,
    format_hint: Option<&str>,
    payload: ArchivePayload,
    paths: &AgentPaths,
) -> Result<(Command, Option<TempPayload>), String> {
    let temp = prepare_temp_payload(paths, archive, format_hint, payload)?;
    let input = temp.as_ref().map_or(archive, |temp| temp.path.as_path());
    let effective_offset = if temp.is_some() && format_hint != Some("zip") {
        0
    } else {
        payload.offset
    };
    let cmd = seven_zip_command(
        tool,
        input,
        dest,
        password,
        format_hint,
        effective_offset,
        false,
    )?;
    Ok((cmd, temp))
}

fn is_rar5_archive_header(archive: &Path, payload_offset: u64) -> Result<bool, String> {
    let (mut file, file_len) = open_archive_payload(archive, payload_offset)?;
    if file_len - payload_offset < RAR5_MAGIC.len() as u64 {
        return Err("归档载荷不足 8 字节，无法区分 RAR 版本".into());
    }
    let mut header = [0u8; 8];
    file.read_exact(&mut header)
        .map_err(|e| format!("读取归档 {archive:?} 文件头失败：{e}"))?;
    Ok(header == RAR5_MAGIC)
}

fn resolve_seven_zip_type_arg(
    archive: &Path,
    format_hint: &str,
    payload_offset: u64,
) -> Result<String, String> {
    validate_archive_format_hint(format_hint).map_err(|e| e.to_string())?;
    let arg = match format_hint {
        "7z" => "-t7z",
        "zip" if payload_offset > ZIP_SEARCH_LIMIT => {
            return Ok(format!("-tzip:s{payload_offset}"));
        }
        "zip" => "-tzip",
        "iso" => "-tiso",
        "tar" => "-ttar",
        "rar" => {
            if is_rar5_archive_header(archive, payload_offset)? {
                "-trar5"
            } else {
                "-trar"
            }
        }
        _ => unreachable!("已通过归档格式提示白名单校验"),
    };
    Ok(arg.to_owned())
}

pub(crate) fn seven_zip_command(
    tool: &Path,
    archive: &Path,
    dest: &Path,
    password: Option<&str>,
    format_hint: Option<&str>,
    payload_offset: u64,
    is_patch: bool,
) -> Result<Command, String> {
    let type_arg = format_hint
        .map(|hint| resolve_seven_zip_type_arg(archive, hint, payload_offset))
        .transpose()?;
    let password = password.unwrap_or_default();
    validate_seven_zip_password(password)?;
    let mut output = std::ffi::OsString::from("-o");
    output.push(dest);
    let mut cmd = hidden_command(tool);
    cmd.arg("x").arg(output).arg("-y");
    if is_patch {
        cmd.args(["-aoa", "-spd", "-sns-"]);
    }
    add_seven_zip_input(&mut cmd, archive, password, type_arg.as_deref());
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

#[cfg(test)]
mod payload_tests {
    use super::*;
    use std::fs;

    #[test]
    fn one_time_password_reaches_seven_zip_without_trimming_or_reuse() {
        use galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME;
        let dir = std::env::temp_dir().join(format!("gv-pwd-{}", std::process::id()));
        let paths = AgentPaths::for_isolated_root(&dir);
        fs::create_dir_all(&paths.spec_dir).unwrap();
        let file = paths.spec_dir.join(ARCHIVE_PASSWORD_FILENAME);
        let read = || read_archive_password(&paths, None, Some(ARCHIVE_PASSWORD_FILENAME));
        fs::write(&file, " 空格密码 ").unwrap();
        let password = read().unwrap();
        assert!(!file.exists());
        assert!(read().is_err());
        // 本地用不共享删除的只读句柄模拟映射拒绝删除，读取仍须成功。
        fs::write(&file, "只读密码").unwrap();
        let held = File::options()
            .read(true)
            .share_mode(1)
            .open(&file)
            .unwrap();
        assert_eq!(read().unwrap().as_deref(), Some("只读密码"));
        assert!(file.is_file());
        drop(held);
        fs::remove_file(&file).unwrap();
        let cmd = seven_zip_command(
            Path::new("7z.exe"),
            Path::new("a.zip"),
            &dir,
            password.as_deref(),
            None,
            0,
            false,
        )
        .unwrap();
        assert!(cmd.get_args().any(|a| a == "-p\" 空格密码 \""));
        assert!(read_archive_password(&paths, None, Some("../other")).is_err());
        fs::remove_dir(paths.spec_dir).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn tar_uses_seven_zip_and_never_the_system_zip_fallback() {
        let archive = Path::new("game.tar");
        assert_eq!(
            resolve_seven_zip_type_arg(archive, "tar", 0).unwrap(),
            "-ttar"
        );
        assert!(!can_use_tar(archive, None, false, None, None).unwrap());
    }

    #[test]
    fn bounded_zip_copies_through_the_comment_and_preserves_prefix_and_search_range() {
        let temp = crate::tests::TempSandboxDir::new("zip-tail");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("movie.mp4");
        for (offset, flag) in [
            (0, "-tzip"),
            (16, "-tzip"),
            (ZIP_SEARCH_LIMIT + 1, "-tzip:s8388609"),
        ] {
            let mut bytes = vec![0xa5; offset as usize];
            bytes.extend_from_slice(b"PK\x03\x04");
            bytes.extend_from_slice(&vec![0x42; 128 * 1024 + 3]);
            bytes.extend_from_slice(b"PK\x05\x06");
            bytes.extend([0; 16]);
            bytes.extend(211u16.to_le_bytes());
            bytes.extend([b'!'; 211]);
            let end = bytes.len();
            bytes.extend_from_slice(b"PK\x03\x04junkPK\x05\x06\0\0\0\x08mdat");
            fs::write(&archive, &bytes).unwrap();
            let prepare = |length| {
                prepare_archive_command(
                    Path::new("7z.exe"),
                    &archive,
                    &paths.game_dir,
                    None,
                    Some("zip"),
                    ArchivePayload {
                        offset,
                        length: Some(length),
                    },
                    &paths,
                )
            };
            let (cmd, guard) = prepare(end as u64 - offset).unwrap();
            let guard = guard.unwrap();
            let path = guard.path.clone();
            assert_eq!(cmd.get_args().nth(4).unwrap(), flag);
            assert_eq!(cmd.get_args().last().unwrap(), path.as_os_str());
            assert_eq!(
                path.parent().unwrap(),
                paths.user_profile_dir.join(r"AppData\Local\Temp")
            );
            assert_eq!(fs::read(&path).unwrap(), &bytes[..end]);
            drop(guard);
            assert!(!path.exists());
            assert_eq!(fs::read(&archive).unwrap(), bytes);
            let (cmd, guard) = prepare(bytes.len() as u64 - offset).unwrap();
            assert!(guard.is_none());
            assert_eq!(cmd.get_args().last().unwrap(), archive.as_os_str());
        }
    }

    #[test]
    fn bounded_7z_and_rar_copy_only_the_payload_even_with_a_short_prefix() {
        let temp = crate::tests::TempSandboxDir::new("bounded");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("movie.mkv");
        for (hint, bytes, flag) in [
            ("7z", b"7z\xbc\xaf'\x1cdata".as_slice(), "-t7z"),
            ("rar", RAR5_MAGIC.as_slice(), "-trar5"),
        ] {
            fs::write(&archive, [b"stub".as_slice(), bytes, b"trailer"].concat()).unwrap();
            let (cmd, guard) = prepare_archive_command(
                Path::new("7z.exe"),
                &archive,
                &paths.game_dir,
                None,
                Some(hint),
                ArchivePayload {
                    offset: 4,
                    length: Some(bytes.len() as u64),
                },
                &paths,
            )
            .unwrap();
            assert_eq!(cmd.get_args().nth(4).unwrap(), flag);
            let path = PathBuf::from(cmd.get_args().last().unwrap());
            assert_eq!(fs::read(&path).unwrap(), bytes);
            drop(guard);
            assert!(!path.exists());
        }
    }

    #[test]
    fn payload_space_check_counts_zip_prefix_and_stops_before_creation() {
        let temp = crate::tests::TempSandboxDir::new("payload-space");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("movie.mp4");
        fs::write(&archive, b"12345678").unwrap();
        let target = paths.user_profile_dir.join(r"AppData\Local\Temp");
        for (hint, expected) in [("zip", 7), ("7z", 4), ("rar", 4)] {
            let result = prepare_payload_with_space_check(
                &paths,
                &archive,
                Some(hint),
                ArchivePayload {
                    offset: 3,
                    length: Some(4),
                },
                |dir, bytes| {
                    assert_eq!(dir, target);
                    assert_eq!(bytes, expected);
                    Err("模拟空间不足".into())
                },
            );
            assert_eq!(result.err().as_deref(), Some("模拟空间不足"));
            assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        }
    }

    #[test]
    fn invalid_payload_lengths_fail_before_creating_a_temporary_file() {
        let temp = crate::tests::TempSandboxDir::new("payload-length");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("movie.mp4");
        fs::write(&archive, b"12345678").unwrap();
        for hint in ["zip", "7z", "rar"] {
            for (offset, len) in [(0, 0), (0, 9), (1, 8), (1, u64::MAX), (8, 1)] {
                let err = prepare_archive_command(
                    Path::new("7z.exe"),
                    &archive,
                    &paths.game_dir,
                    None,
                    Some(hint),
                    ArchivePayload {
                        offset,
                        length: Some(len),
                    },
                    &paths,
                )
                .unwrap_err();
                assert!(err.contains("越界"), "{err}");
            }
        }
        assert!(!paths.user_profile_dir.exists());
    }

    #[test]
    fn rar_type_uses_the_payload_signature_and_checks_remaining_length() {
        let temp = crate::tests::TempSandboxDir::new("rar-version");
        let archive = temp.path().join("movie.mkv");
        let prefix = b"\x1a\x45\xdf\xa3MKV";
        for (header, expected) in [
            (RAR5_MAGIC.as_slice(), "-trar5"),
            (b"Rar!\x1a\x07\x00x".as_slice(), "-trar"),
        ] {
            fs::write(&archive, [prefix.as_slice(), header].concat()).unwrap();
            let offset = prefix.len() as u64;
            assert_eq!(
                resolve_seven_zip_type_arg(&archive, "rar", offset).unwrap(),
                expected
            );
            for invalid in [offset + 1, offset + 8, u64::MAX] {
                assert!(is_rar5_archive_header(&archive, invalid).is_err());
            }
        }
    }

    #[test]
    fn large_7z_and_rar_use_only_the_payload_until_guard_drops() {
        let temp = crate::tests::TempSandboxDir::new("strip");
        let paths = AgentPaths::for_isolated_root(temp.path());
        fs::create_dir(&paths.input_dir).unwrap();
        let archive = paths.input_dir.join("movie.mkv");
        let offset = SEVEN_ZIP_SEARCH_LIMIT + 1;
        for (hint, signature, expected) in [
            ("7z", b"7z\xbc\xaf\x27\x1c".as_slice(), "-t7z"),
            ("rar", RAR5_MAGIC.as_slice(), "-trar5"),
            ("rar", b"Rar!\x1a\x07\x00".as_slice(), "-trar"),
        ] {
            let mut bytes = vec![0xa5; offset as usize];
            bytes.extend_from_slice(signature);
            bytes.extend_from_slice(&vec![0x42; 128 * 1024 + 3]);
            fs::write(&archive, &bytes).unwrap();
            let (cmd, guard) = prepare_archive_command(
                Path::new("7za.exe"),
                &archive,
                &paths.game_dir,
                None,
                Some(hint),
                ArchivePayload {
                    offset,
                    length: None,
                },
                &paths,
            )
            .unwrap();
            let path = PathBuf::from(cmd.get_args().last().unwrap());
            assert_eq!(cmd.get_args().nth(4).unwrap(), expected);
            assert_eq!(
                path.parent().unwrap(),
                paths.user_profile_dir.join(r"AppData\Local\Temp")
            );
            assert_eq!(fs::read(&path).unwrap(), &bytes[offset as usize..]);
            assert_eq!(fs::read(&archive).unwrap(), bytes);
            assert!(!paths.game_dir.exists());
            drop(guard);
            assert!(!path.exists());
        }
    }

    #[test]
    fn zip_keeps_large_prefix_and_search_limit_is_inclusive() {
        let temp = crate::tests::TempSandboxDir::new("direct");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("cover.jpg");
        let mut bytes = vec![0x42; SEVEN_ZIP_SEARCH_LIMIT as usize];
        bytes.extend_from_slice(&RAR5_MAGIC);
        fs::write(&archive, &bytes).unwrap();
        for (hint, offset, flag) in [
            ("zip", SEVEN_ZIP_SEARCH_LIMIT + 1, "-tzip"),
            ("7z", SEVEN_ZIP_SEARCH_LIMIT, "-t7z"),
            ("rar", SEVEN_ZIP_SEARCH_LIMIT, "-trar5"),
            ("7z", 0, "-t7z"),
        ] {
            let (cmd, guard) = prepare_archive_command(
                Path::new("7z.exe"),
                &archive,
                &paths.game_dir,
                None,
                Some(hint),
                ArchivePayload {
                    offset,
                    length: None,
                },
                &paths,
            )
            .unwrap();
            assert!(guard.is_none());
            assert_eq!(cmd.get_args().nth(4).unwrap(), flag);
            assert_eq!(cmd.get_args().last().unwrap(), archive.as_os_str());
        }
        assert_eq!(fs::read(archive).unwrap(), bytes);
        assert!(!paths.user_profile_dir.exists());
    }

    #[test]
    fn zip_expands_search_only_past_eight_mib_without_stripping() {
        let temp = crate::tests::TempSandboxDir::new("zip-window");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("cover.jpg");
        for (offset, expected) in [
            (8_388_607, "-tzip"),
            (8_388_608, "-tzip"),
            (8_388_609, "-tzip:s8388609"),
            (9_437_184, "-tzip:s9437184"),
        ] {
            let mut file = File::create(&archive).unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(b"PK\x03\x04").unwrap();
            drop(file);
            let (cmd, guard) = prepare_archive_command(
                Path::new("7z.exe"),
                &archive,
                &paths.game_dir,
                None,
                Some("zip"),
                ArchivePayload {
                    offset,
                    length: None,
                },
                &paths,
            )
            .unwrap();
            assert!(guard.is_none());
            assert_eq!(cmd.get_args().nth(4).unwrap(), expected);
            assert_eq!(cmd.get_args().last().unwrap(), archive.as_os_str());
            assert_eq!(fs::metadata(&archive).unwrap().len(), offset + 4);
            assert!(!paths.user_profile_dir.exists());
        }
        assert!(resolve_seven_zip_type_arg(&archive, "zip:s0", 9_437_184).is_err());
    }

    #[test]
    fn payload_cleanup_warns_on_persistent_sharing_violation_and_redirected_path() {
        let temp = crate::tests::TempSandboxDir::new("payload-warn");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("sample.bin");
        fs::write(&archive, b"prefix-payload").unwrap();
        let payload = prepare_temp_payload(
            &paths,
            &archive,
            Some("7z"),
            ArchivePayload {
                offset: 7,
                length: Some(4),
            },
        )
        .unwrap()
        .unwrap();
        let lock = File::options()
            .read(true)
            .share_mode(0)
            .open(&payload.path)
            .unwrap();
        drop(payload);
        drop(lock);
        let link = temp.path().join("link");
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), b"keep").unwrap();
        crate::win32::create_directory_junction(&link, &target).unwrap();
        drop(TempPayload {
            path: link.join("keep"),
            logger: DebugLogger::new(&paths.debug_log_file, None),
        });
        assert!(target.join("keep").is_file());
        fs::remove_dir(link).unwrap();
        let log = fs::read_to_string(paths.debug_log_file).unwrap();
        assert!(log.contains("WARN: 删除临时归档"), "{log}");
        assert!(log.contains("WARN: 临时归档路径复核失败"), "{log}");
    }

    #[test]
    fn payload_rejects_junctions_in_source_and_local_temp() {
        let temp = crate::tests::TempSandboxDir::new("payload-link");
        let paths = AgentPaths::for_isolated_root(temp.path());
        fs::create_dir(&paths.input_dir).unwrap();
        let archive = paths.input_dir.join("movie.mkv");
        let offset = SEVEN_ZIP_SEARCH_LIMIT + 1;
        File::create_new(&archive)
            .unwrap()
            .set_len(offset + 8)
            .unwrap();
        let linked = temp.path().join("linked");
        crate::win32::create_directory_junction(&linked, &paths.input_dir).unwrap();
        assert!(is_rar5_archive_header(&linked.join("movie.mkv"), offset).is_err());
        let local = paths.user_profile_dir.join(r"AppData\Local");
        fs::create_dir_all(&local).unwrap();
        crate::win32::create_directory_junction(&local.join("Temp"), &paths.input_dir).unwrap();
        let err = prepare_temp_payload(
            &paths,
            &archive,
            Some("7z"),
            ArchivePayload {
                offset,
                length: None,
            },
        )
        .unwrap_err();
        assert!(err.contains("临时目录不安全"), "{err}");
        assert_eq!(fs::read_dir(&paths.input_dir).unwrap().count(), 1);
    }

    #[test]
    fn invalid_offset_and_failed_command_leave_no_payload() {
        let temp = crate::tests::TempSandboxDir::new("bad-offset");
        let paths = AgentPaths::for_isolated_root(temp.path());
        let archive = temp.path().join("movie.mp4");
        let len = SEVEN_ZIP_SEARCH_LIMIT + 2;
        File::create_new(&archive).unwrap().set_len(len).unwrap();
        for offset in [len, u64::MAX] {
            assert!(
                prepare_temp_payload(
                    &paths,
                    &archive,
                    Some("7z"),
                    ArchivePayload {
                        offset,
                        length: None
                    }
                )
                .unwrap_err()
                .contains("越界")
            );
        }
        // 切片已创建，RAR 版本判断因仅剩一个字节失败。
        let err = prepare_archive_command(
            Path::new("7z.exe"),
            &archive,
            &paths.game_dir,
            None,
            Some("rar"),
            ArchivePayload {
                offset: len - 1,
                length: None,
            },
            &paths,
        )
        .unwrap_err();
        assert!(err.contains("不足 8 字节"));
        let dir = paths.user_profile_dir.join(r"AppData\Local\Temp");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 0);
    }
}

fn add_seven_zip_input(cmd: &mut Command, archive: &Path, password: &str, type_arg: Option<&str>) {
    // 7-Zip 使用自己的引号解析方式，保留密码末尾的反斜杠。
    cmd.raw_arg(format!("-p\"{password}\""));
    if let Some(flag) = type_arg {
        cmd.arg(flag);
    }
    cmd.arg("--").arg(archive);
}

fn installer_summary(kind: &str, installer: &Path, target: &Path, count: usize) -> String {
    format!("{kind}（程序：{installer:?}，目标目录：{target:?}，参数数量：{count}）")
}

fn installer_command(installer_path: &Path) -> Command {
    if installer_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("msi"))
    {
        let system_root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let mut cmd = Command::new(system_root.join("System32").join("msiexec.exe"));
        cmd.arg("/i").arg(installer_path).arg("/norestart");
        cmd
    } else {
        Command::new(installer_path)
    }
}

fn run_installer_command(installer_path: &Path, args: &[String], target_dir: &Path) -> Command {
    let mut cmd = installer_command(installer_path);
    // 安装归拢监视原生 Local\Programs，安装器也沿用沙盒的用户环境。
    cmd.args(args).current_dir(target_dir);
    cmd
}

fn spawn_tracked_installer(
    cmd: &Command,
    spawn: impl FnOnce(&ProcessTreeJob, &Command) -> Result<JobProcess, String>,
) -> Result<SpawnedAction, String> {
    let job = ProcessTreeJob::create_game_job()?;
    let process = spawn(&job, cmd)?;
    Ok(SpawnedAction {
        process: InitialProcess::Suspended(process),
        job: Some(job),
        game_exit: None,
        archive_tool: None,
        temp_payload: None,
    })
}

#[cfg(test)]
#[test]
fn game_command_inherits_both_native_appdata_paths() {
    let temp = crate::tests::TempSandboxDir::new("native-appdata");
    let paths = AgentPaths::for_isolated_root(temp.path());
    std::fs::create_dir(&paths.game_dir).unwrap();
    crate::tests::write_pe_fixture(&paths.game_dir.join("Game.exe"), 0x8664);
    let spec = LaunchSpec::new(
        "nonce",
        "game",
        LaunchAction::run_game("Game.exe", false),
        vec![],
    );
    let (cmd, _, _) = prepare_game_command(
        &spec,
        &paths,
        &RuntimeEnvInjection::default(),
        &mut RunDiagnosticsSummary::default(),
        &DebugLogger::new(&paths.debug_log_file, None),
    )
    .unwrap();
    assert!(
        cmd.get_envs()
            .all(|(key, _)| !key.eq_ignore_ascii_case("APPDATA")
                && !key.eq_ignore_ascii_case("LOCALAPPDATA"))
    );
}

#[cfg(test)]
#[test]
fn msi_uses_system_installer_with_original_package_as_one_argument() {
    let msi = Path::new(r"C:\GalVault\Input\My Game.MSI");
    let game_dir = Path::new(r"C:\GalVault\Game");
    let msi_arg = r"INSTALLDIR=C:\Program Files\My Game";
    let cmd = run_installer_command(msi, &[msi_arg.into()], game_dir);
    assert_eq!(
        Path::new(cmd.get_program()).file_name().unwrap(),
        "msiexec.exe"
    );
    assert_eq!(
        cmd.get_args().collect::<Vec<_>>(),
        ["/i", msi.to_str().unwrap(), "/norestart", msi_arg]
    );
    let exe = Path::new(r"C:\GalVault\Input\Setup.exe");
    let exe_args = ["", r"--dest=C:\Program Files\My Game\", r#"with"quote"#];
    let exe_cmd = run_installer_command(exe, &exe_args.map(str::to_owned), game_dir);
    assert_eq!(exe_cmd.get_program(), exe.as_os_str());
    assert_eq!(exe_cmd.get_args().collect::<Vec<_>>(), exe_args);
    for cmd in [&cmd, &exe_cmd] {
        assert_eq!(cmd.get_current_dir(), Some(game_dir));
        assert!(cmd.get_envs().next().is_none());
    }
}

#[cfg(test)]
#[test]
fn installer_failure_logs_keep_counts_and_omit_argument_values() {
    let temp = crate::tests::TempSandboxDir::new("installer-privacy");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    std::fs::create_dir_all(&paths.input_dir).unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    // 空文件无法创建进程，分别检查两条路径的启动日志和失败消息。
    let setup = paths.input_dir.join("Setup.exe");
    std::fs::write(&setup, []).unwrap();
    let args = vec!["KEY=不可外传".to_owned(), "/密钥".to_owned()];
    let normal = spawn_target_action(
        &LaunchAction::RunInstaller {
            installer_sandbox_path: setup.display().to_string(),
            target_sandbox_dir: paths.game_dir.display().to_string(),
            args: args.clone(),
        },
        &paths,
        &RuntimeEnvInjection::default(),
        &logger,
    )
    .unwrap_err();
    let mut receipt = crate::status::new_receipt("patch", galvault_core::AgentPhase::LaunchGame, 1);
    let patch = execute_patch_action(
        &LaunchAction::PatchInstaller {
            installer_relative_path: "Setup.exe".into(),
            installer_args: args,
        },
        &paths,
        &mut receipt,
        &logger,
    )
    .unwrap_err();
    let log = std::fs::read_to_string(logger.path()).unwrap();
    assert!(log.contains("普通安装器") && log.contains("补丁安装器"));
    for detail in [normal, patch, log] {
        assert!(
            detail.contains("参数数量：2") && detail.contains("Setup.exe"),
            "{detail}"
        );
        assert!(!detail.contains("不可外传") && !detail.contains("密钥"));
    }
}

#[cfg(test)]
#[test]
fn run_installer_aborts_when_suspended_launch_cannot_bind_job() {
    let cmd = Command::new("never-run.exe");
    let err = spawn_tracked_installer(&cmd, |_, actual_cmd| {
        assert_eq!(actual_cmd.get_program(), cmd.get_program());
        Err("绑定安装进程至 JobObject 失败".into())
    })
    .unwrap_err();
    assert_eq!(err, "绑定安装进程至 JobObject 失败");
}

/// 严格通过 `galvault_core::validate_safe_relative_path` 与 `ensure_child_path` 解析游戏路径与工作目录。
pub fn resolve_run_game_paths(
    game_root: &Path,
    exe_relative_path: &str,
    working_dir_relative: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    let safe_exe_rel = validate_safe_relative_path(exe_relative_path)
        .map_err(|e| format!("非法的游戏主程序相对路径：{}", e))?;
    let exe_path = checked_child(game_root, &safe_exe_rel)?;

    let working_dir = match working_dir_relative {
        Some(wd_rel) => {
            let safe_wd_rel = validate_safe_relative_path(wd_rel)
                .map_err(|e| format!("非法的工作目录相对路径：{}", e))?;
            checked_child(game_root, &safe_wd_rel)?
        }
        None => exe_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| game_root.to_path_buf()),
    };

    Ok((exe_path, working_dir))
}

#[derive(Default)]
pub(crate) struct FlushSignalState {
    retry_status: bool,
    pub(crate) last_signal_token: Option<String>,
    pending_retry: Option<String>,
    pub(crate) pending_claim: Option<PathBuf>,
}

impl FlushSignalState {
    /// 游戏退出后没有下一轮轮询。只补一次未完成的认领读取，避免遗留私有文件。
    pub(crate) fn finish_pending_claim(
        &mut self,
        poll: impl FnOnce(&mut Self) -> SignalFlush,
        logger: &DebugLogger,
    ) {
        if self.pending_claim.is_some() {
            poll(self);
            if let Some(claimed) = self.pending_claim.take() {
                logger.warn("游戏已退出，最后一次认领读取仍未完成，清理残留信号");
                remove_claim(&claimed, logger);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SignalFlush {
    Idle,
    Incomplete,
    Confirmed,
}

/// 新信号优先。未完成的请求留到下一轮自动重试一次，之后仍允许宿主重发同令牌。
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_flush_signal_if_present_with_ops<O: RegistrySyncOps>(
    spec_path: &Path,
    paths: &AgentPaths,
    appdata_snapshot: &LockedAppDataSnapshot,
    state: &mut FlushSignalState,
    receipt: &mut AgentStatusReceipt,
    mutex_name: &str,
    mutex_timeout: Duration,
    ops: &O,
    logger: &DebugLogger,
) -> SignalFlush {
    let retrying_claim = state.pending_claim.is_some();
    let signal = match claim_flush_signal_token(
        &paths.flush_signal_file,
        &mut state.pending_claim,
        logger,
    ) {
        Ok(token) => token,
        Err(err) => {
            logger.warn(format!("认领或读取刷盘信号失败：{err}"));
            if retrying_claim || state.pending_claim.is_some() {
                state.pending_retry = None;
                return SignalFlush::Incomplete;
            }
            // 公共路径异常时仍消费已有令牌的最后一次重试，之后放行周期归档。
            None
        }
    };
    let (raw_token, allow_retry) = match signal {
        Some(token) => {
            if !token.is_empty() && state.last_signal_token.as_deref() == Some(&token) {
                return SignalFlush::Idle;
            }
            state.pending_retry = None;
            (token, true)
        }
        None => match state.pending_retry.take() {
            Some(token) => (token, false),
            None => return SignalFlush::Idle,
        },
    };

    logger.info(format!(
        "响应刷盘信号（令牌={:?}），先刷盘注册表，再归档 AppData",
        raw_token
    ));

    let registry_result = execute_guarded_flush_with_ops(
        spec_path,
        paths,
        Some(&raw_token),
        FLUSH_SOURCE_SIGNAL_REGISTRY,
        mutex_name,
        mutex_timeout,
        ops,
        logger,
    );
    if registry_result
        .as_ref()
        .is_ok_and(|outcome| !outcome.ack.registry_exported)
    {
        // 新请求已经接管刷盘，迟到的旧请求也不能清空本轮诊断。
        logger.warn("已跳过序号落后的刷盘请求");
        return SignalFlush::Incomplete;
    }
    let archive_complete = record_appdata_archive(paths, appdata_snapshot, receipt, true, logger);
    let confirmation = registry_result.and_then(|outcome| {
        // 重试或复用兜底回执时保留已记录的注册表导出明细。
        if !outcome.reused_existing_ack {
            record_synced_keys(receipt, outcome.synced_keys);
        }
        if !archive_complete {
            return Err("AppData 归档不完整".to_string());
        }
        acknowledge_complete_signal_flush(paths, &outcome.ack, mutex_name, mutex_timeout, logger)
    });
    state.retry_status = !publish_running_status(paths, receipt, logger);
    match confirmation {
        Ok(true) => {
            if !raw_token.is_empty() {
                state.last_signal_token = Some(raw_token);
            }
            SignalFlush::Confirmed
        }
        Ok(false) => {
            // 回执已变化，避免下轮自动重试旧请求而覆盖更新的确认。
            logger.warn("刷盘回执已变化或不再有效，本轮未获完整确认");
            SignalFlush::Incomplete
        }
        Err(err) => {
            if allow_retry {
                state.pending_retry = Some(raw_token);
            }
            logger.warn(format!("信号刷盘未完成，令牌仍可重试：{err}"));
            SignalFlush::Incomplete
        }
    }
}

pub(crate) fn record_appdata_archive(
    paths: &AgentPaths,
    snapshot: &LockedAppDataSnapshot,
    receipt: &mut AgentStatusReceipt,
    force_verify: bool,
    logger: &DebugLogger,
) -> bool {
    let (migrated, reason) = archive_appdata(paths, snapshot, force_verify, logger);
    let complete = reason.is_none();
    receipt.diagnostics.get_or_insert_default().archive_error = reason;
    receipt.migrated_appdata_dirs.extend(migrated);
    receipt.migrated_appdata_dirs.sort();
    receipt.migrated_appdata_dirs.dedup();
    complete
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_periodic_saves(
    paths: &AgentPaths,
    baseline: &RegistryBaseline,
    expected_session_nonce: &str,
    appdata_snapshot: &LockedAppDataSnapshot,
    receipt: &mut AgentStatusReceipt,
    mutex_name: &str,
    ops: &impl RegistrySyncOps,
    logger: &DebugLogger,
) -> bool {
    match sync_registry_diff_locked_with_ops(
        baseline,
        expected_session_nonce,
        &paths.registry_dir,
        &paths.registry_file,
        mutex_name,
        DEFAULT_REGISTRY_MUTEX_TIMEOUT,
        ops,
        logger,
    ) {
        Ok(keys) => record_synced_keys(receipt, keys),
        Err(e) => logger.warn(format!("定时增量注册表刷盘遇到异常：{e}")),
    }
    record_appdata_archive(paths, appdata_snapshot, receipt, false, logger);
    publish_running_status(paths, receipt, logger)
}

fn record_le_target(
    receipt: &mut AgentStatusReceipt,
    target_pid: Option<u32>,
    wrapper_code: Option<i32>,
) {
    receipt.game_pid = target_pid;
    let summary = receipt.diagnostics.get_or_insert_default();
    let (label, status, mut detail) = match target_pid {
        Some(pid) => (
            "applied",
            RuntimeSetupStatus::Installed,
            format!("已确认转区目标游戏进程 PID={pid}"),
        ),
        None => (
            "unconfirmed",
            RuntimeSetupStatus::Skipped,
            "转区目标游戏进程未确认，跳过游玩计时、自动快照和旧快照淘汰".to_string(),
        ),
    };
    if let Some(code) = wrapper_code {
        detail.push_str(&format!("，LEProc.exe 退出码 {code}"));
    } else {
        receipt.message = Some(detail.clone());
    }
    summary.le_status = Some(label.to_string());
    record_runtime_result(
        summary,
        RuntimeModuleId::LocaleEmulator,
        status,
        &detail,
        Instant::now(),
    );
}

fn publish_running_status(
    paths: &AgentPaths,
    receipt: &mut AgentStatusReceipt,
    logger: &DebugLogger,
) -> bool {
    if let Err(err) = write_status_receipt_atomic(&paths.status_file, receipt) {
        logger.warn(format!("运行回执写入失败，将在下轮重试：{err}"));
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn monitor_process_tree_loop(
    spec_path: &Path,
    spec: &LaunchSpec,
    process: InitialProcess,
    job: Option<&ProcessTreeJob>,
    mut game_exit: Option<JobGameExit>,
    paths: &AgentPaths,
    baseline: &RegistryBaseline,
    appdata_snapshot: &LockedAppDataSnapshot,
    receipt: &mut AgentStatusReceipt,
    logger: &DebugLogger,
) -> Result<ProcessExit, String> {
    let require_job_accounting = matches!(process, InitialProcess::Suspended(_));
    let mut warned_query = false;
    let mut process = Some(process);
    let mut main_exit_code: Option<i32> = None;
    let sync_interval = Duration::from_secs(spec.registry_sync_interval_secs);
    let mut last_sync_at = Instant::now();
    let mut first_appdata_pending = matches!(spec.action, LaunchAction::RunGame { .. });
    let mut signal_state = FlushSignalState::default();
    let poll_signal = |state: &mut FlushSignalState, receipt: &mut AgentStatusReceipt| {
        handle_flush_signal_if_present_with_ops(
            spec_path,
            paths,
            appdata_snapshot,
            state,
            receipt,
            DEFAULT_REGISTRY_MUTEX_NAME,
            DEFAULT_REGISTRY_MUTEX_TIMEOUT,
            &Win32RegistrySyncOps,
            logger,
        )
    };

    let result = std::thread::scope(|scope| {
        // 初始回执也由同一线程写入，避免共享目录 I/O 阻塞短命转区子进程的发现。
        let mut initial_receipt = receipt.clone();
        let mut worker = Some(scope.spawn(move || {
            let state = FlushSignalState {
                retry_status: !publish_running_status(paths, &mut initial_receipt, logger),
                ..Default::default()
            };
            (initial_receipt, state, false)
        }));
        let mut next_save_poll = Instant::now();
        let fast_discovery_until = next_save_poll + LE_CHILD_FAST_DISCOVERY_WINDOW;
        let initial_code = loop {
            if let (Some(tracker), Some(job)) = (&mut game_exit, job)
                && let Err(err) = tracker.poll(job)
                && !warned_query
            {
                logger.warn(format!(
                    "查询转区游戏进程失败，不使用包装器退出码代替游戏结果：{err}"
                ));
                warned_query = true;
            }
            if let Some(task) = worker.take_if(|task| task.is_finished()) {
                let (updated_receipt, state, synced) = task
                    .join()
                    .map_err(|_| "运行期存档刷盘线程异常退出".to_string())?;
                *receipt = updated_receipt;
                signal_state = state;
                if synced {
                    last_sync_at = Instant::now();
                    first_appdata_pending = false;
                }
            }

            // 等正在写入的回执合并后再发布真实游戏 PID，避免旧副本覆盖确认结果。
            if worker.is_none()
                && receipt.game_pid.is_none()
                && let Some(pid) = game_exit.as_ref().and_then(JobGameExit::target_pid)
            {
                record_le_target(receipt, Some(pid), None);
                signal_state.retry_status = !publish_running_status(paths, receipt, logger);
            }

            // 信号和定时归档共用一个后台任务，复制和 reg.exe 执行期间主循环继续监控游戏。
            let elapsed = last_sync_at.elapsed();
            let periodic_due = elapsed >= sync_interval;
            let first_appdata_due = first_appdata_pending && elapsed >= FIRST_APPDATA_SCAN_DELAY;
            if worker.is_none() && Instant::now() >= next_save_poll {
                next_save_poll = Instant::now() + MONITOR_POLL_INTERVAL;
                if signal_state.retry_status
                    || periodic_due
                    || first_appdata_due
                    || signal_state.pending_retry.is_some()
                    || signal_state.pending_claim.is_some()
                    || std::fs::symlink_metadata(&paths.flush_signal_file).is_ok()
                {
                    if first_appdata_due {
                        first_appdata_pending = false;
                    }
                    let mut updated_receipt = receipt.clone();
                    let mut state = std::mem::take(&mut signal_state);
                    worker = Some(scope.spawn(move || {
                        let signal = poll_signal(&mut state, &mut updated_receipt);
                        // 信号失败时即使定时任务到期，也不推进成功时钟。
                        let periodic = periodic_due && signal == SignalFlush::Idle;
                        if periodic {
                            state.retry_status = !sync_periodic_saves(
                                paths,
                                baseline,
                                &spec.session_nonce,
                                appdata_snapshot,
                                &mut updated_receipt,
                                DEFAULT_REGISTRY_MUTEX_NAME,
                                &Win32RegistrySyncOps,
                                logger,
                            );
                        } else if signal == SignalFlush::Idle
                            && (first_appdata_due || state.retry_status)
                        {
                            if first_appdata_due {
                                // 首局尽早保存新厂商目录和散档，不提前执行注册表导出或推迟常规刷盘。
                                record_appdata_archive(
                                    paths,
                                    appdata_snapshot,
                                    &mut updated_receipt,
                                    false,
                                    logger,
                                );
                            }
                            state.retry_status =
                                !publish_running_status(paths, &mut updated_receipt, logger);
                        }
                        let synced = signal == SignalFlush::Confirmed || periodic;
                        (updated_receipt, state, synced)
                    }));
                }
            }

            // 检查主进程和 JobObject 进程树是否已全部结束。
            if let Some(initial) = &mut process
                && let Some(code) = initial
                    .try_exit_code()
                    .map_err(|e| format!("查询主进程退出状态失败：{e}"))?
            {
                let pid = initial.id();
                main_exit_code = Some(code);
                // Windows 在进程退出且所有引用释放后才从 JobObject 活动计数扣除该进程。
                process = None;
                logger.info(format!(
                    "目标初始进程 PID={pid} 已退出（退出码={code}），检查子孙进程树状态"
                ));
            }

            if let Some(final_code) = main_exit_code {
                let active = match job.map(ProcessTreeJob::active_processes).transpose() {
                    Ok(count) => count.unwrap_or(0),
                    Err(e) if !require_job_accounting => {
                        logger.warn(format!(
                            "读取 JobObject 活动进程计数失败（{e}），退回按主进程退出判断"
                        ));
                        0
                    }
                    Err(e) => return Err(e),
                };
                if active == 0 {
                    // 目标可能在本轮采样与 Job 清空之间退出，再查一次持有的目标句柄。
                    if let (Some(tracker), Some(job)) = (&mut game_exit, job)
                        && !tracker.is_discovering()
                        && let Err(e) = tracker.poll(job)
                    {
                        logger.warn(format!("读取转区游戏最终退出码失败：{e}"));
                    }
                    break final_code;
                }
            }

            let interval = if game_exit.as_ref().is_some_and(JobGameExit::is_discovering) {
                if Instant::now() < fast_discovery_until {
                    LE_CHILD_FAST_DISCOVERY_INTERVAL
                } else {
                    LE_CHILD_DISCOVERY_INTERVAL
                }
            } else {
                MONITOR_POLL_INTERVAL
            };
            std::thread::sleep(interval);
        };
        if let Some(task) = worker {
            let (updated_receipt, state, _) = task
                .join()
                .map_err(|_| "运行期存档刷盘线程异常退出".to_string())?;
            *receipt = updated_receipt;
            signal_state = state;
        }
        signal_state.finish_pending_claim(|state| poll_signal(state, receipt), logger);
        if let Some(tracker) = game_exit {
            let exit = tracker.finish(initial_code);
            record_le_target(receipt, tracker.target_pid(), exit.wrapper_exit_code);
            logger.info(format!(
                "转区进程树已退出，包装器退出码 {initial_code}，目标游戏退出码 {:?}",
                exit.target_exit_code
            ));
            return Ok(exit);
        }
        logger.info(format!("目标进程树已全部退出（退出码={initial_code}）"));
        Ok(ProcessExit::direct(initial_code))
    });
    // 回执写入等错误可能使监控提前返回。等待解压器释放正在读取的临时文件。
    if let Some(InitialProcess::Import(child)) = &mut process
        && let Err(e) = child.wait()
    {
        logger.warn(format!("监控提前返回后等待导入进程退出失败：{e}"));
    }
    result
}

#[cfg(test)]
#[test]
fn first_running_receipt_failure_retries_without_killing_game_and_archives_save() {
    use std::fs;
    let deadline = Instant::now() + Duration::from_secs(10);
    if let Some(save_file) = std::env::var_os("GV_TEST_WAIT_RUNNING_RECEIPT") {
        // 子进程只在看到重试成功的运行回执后写入本局进度。
        while !std::path::Path::new("agent_status.json").is_file() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::write(save_file, b"progress").unwrap();
        return;
    }
    let temp = crate::tests::TempSandboxDir::new("retry-running");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let snapshot = crate::bridge::prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let mut command = hidden_command(std::env::current_exe().unwrap());
    command.args(["--exact", "launcher::first_running_receipt_failure_retries_without_killing_game_and_archives_save"])
        .current_dir(&paths.profile_dir)
        .env("GV_TEST_WAIT_RUNNING_RECEIPT", paths.user_profile_dir.join(r"AppData\Local\progress.sav"));
    fs::create_dir(&paths.status_file).unwrap();
    let job = ProcessTreeJob::create_game_job().unwrap();
    let game = job.spawn_suspended(&command).unwrap();
    let mut receipt = crate::status::new_receipt("retry", galvault_core::AgentPhase::LaunchGame, 1);
    receipt.state = AgentLifecycleState::GameRunning;
    receipt.game_pid = Some(game.id());
    let baseline = serde_json::from_value(serde_json::json!({
        "sessionNonce": "retry", "historyImported": true, "capturedAtMs": 1
    }))
    .unwrap();
    let exit = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !fs::read_to_string(logger.path()).is_ok_and(|s| s.contains("运行回执写入失败"))
            {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            fs::remove_dir(&paths.status_file).unwrap();
        });
        monitor_process_tree_loop(
            &paths.launch_spec_file,
            &LaunchSpec::new(
                "retry",
                "game",
                LaunchAction::run_game("Game.exe", false),
                vec![],
            ),
            InitialProcess::Suspended(game),
            Some(&job),
            None,
            &paths,
            &baseline,
            &snapshot,
            &mut receipt,
            &logger,
        )
        .unwrap()
    });
    assert_eq!(exit.target_exit_code, Some(0));
    let running: AgentStatusReceipt =
        serde_json::from_slice(&fs::read(&paths.status_file).unwrap()).unwrap();
    assert_eq!(running.state, AgentLifecycleState::GameRunning);
    crate::archive_after_monitor(
        &LaunchAction::run_game("Game.exe", false),
        Ok(LaunchOutcome {
            exit,
            candidate_executables: vec![],
        }),
        &paths,
        &snapshot,
        &mut receipt,
        &logger,
        || Ok(vec![r"HKCU\Software\Vendor".into()]),
    )
    .unwrap();
    assert_eq!(receipt.synced_registry_keys, [r"HKCU\Software\Vendor"]);
    assert_eq!(
        fs::read(paths.save_subdir("AppData_Local").join("progress.sav")).unwrap(),
        b"progress"
    );
}

#[cfg(test)]
#[test]
fn wrapper_zero_alone_never_supplies_a_game_code_or_a_completed_receipt() {
    let temp = crate::tests::TempSandboxDir::new("le-receipt");
    let paths = AgentPaths::for_isolated_root(temp.path());
    paths.ensure_profile_skeleton().unwrap();
    let logger = DebugLogger::new(&paths.debug_log_file, None);
    let mut receipt = crate::status::new_receipt("le", galvault_core::AgentPhase::LaunchGame, 1);
    // 用只运行一个本地单测的短进程模拟返回 0 且不创建游戏子进程的包装器。
    let mut command = hidden_command(std::env::current_exe().unwrap());
    command.args([
        "--exact",
        "tests::t01_cli_args_parsing_defaults_and_validation",
    ]);
    let job = ProcessTreeJob::create_game_job().unwrap();
    let wrapper = job.spawn_suspended(&command).unwrap();
    let tracker = JobGameExit::new(wrapper.id(), &paths.game_dir.join("Game.exe"));
    let baseline = serde_json::from_value(serde_json::json!({
        "sessionNonce": "le", "historyImported": true, "capturedAtMs": 1
    }))
    .unwrap();
    let snapshot = crate::bridge::prepare_locked_appdata_bridge(&paths, &logger).unwrap();
    let vendor = paths.user_profile_dir.join(r"AppData\Roaming\Vendor");
    std::fs::create_dir(&vendor).unwrap();
    std::fs::write(vendor.join("slot.sav"), b"progress").unwrap();
    receipt.state = AgentLifecycleState::GameRunning;
    let exit = monitor_process_tree_loop(
        &paths.launch_spec_file,
        &LaunchSpec::new(
            "le",
            "game",
            LaunchAction::run_game("Game.exe", true),
            vec![],
        ),
        InitialProcess::Suspended(wrapper),
        Some(&job),
        Some(tracker),
        &paths,
        &baseline,
        &snapshot,
        &mut receipt,
        &logger,
    )
    .unwrap();
    assert_eq!(exit.wrapper_exit_code, Some(0));
    assert!(!exit.target_observed);
    assert_eq!(exit.target_exit_code, None);
    let complete = record_appdata_archive(&paths, &snapshot, &mut receipt, true, &logger);
    assert!(complete);
    assert_eq!(
        std::fs::read(
            paths
                .save_subdir("AppData_Roaming")
                .join(r"Vendor\slot.sav")
        )
        .unwrap(),
        b"progress"
    );
    let archived = crate::require_game_exit(Ok(()), complete, exit);
    crate::finish_launch_receipt(
        &paths.status_file,
        &LaunchAction::run_game("Game.exe", true),
        &mut receipt,
        archived,
        Instant::now(),
        &logger,
    )
    .unwrap_err();
    let written: AgentStatusReceipt = galvault_core::read_json_limited(
        &paths.status_file,
        galvault_core::MAX_AGENT_STATUS_BYTES,
        "读取转区回执",
    )
    .unwrap();
    assert!(written.le_target_unconfirmed());
    assert_eq!(written.game_pid, None);
    assert_eq!(written.exit_code, None);
    assert_eq!(written.diagnostics.unwrap().exit_code, None);
    assert_eq!(written.state, AgentLifecycleState::Failed);
    let detail = written.message.unwrap();
    assert!(detail.contains("已完成注册表和存档归档") && detail.contains("LEProc.exe 退出码 0"));
    assert!(crate::require_game_exit(Ok(()), true, ProcessExit::direct(0)).is_ok());
    let observed = ProcessExit {
        wrapper_exit_code: Some(17),
        target_observed: true,
        target_exit_code: Some(0),
    };
    assert!(crate::require_game_exit(Ok(()), true, observed).is_ok());
    assert!(
        crate::require_game_exit(
            Ok(()),
            true,
            ProcessExit {
                target_exit_code: None,
                ..observed
            }
        )
        .is_err()
    );
}

/// 采集安装向导启动前外部监控目录（如 `Program Files`、`Program Files (x86)`、桌面、`C:\`）的直接子目录基线。
pub fn capture_installer_watch_baseline(watch_dirs: &[PathBuf]) -> InstallerWatchBaseline {
    let entries_by_watch_dir = watch_dirs
        .iter()
        .map(|dir| {
            let names = installer_watch_root_present(dir).and_then(|present| {
                if !present {
                    return Ok(WatchRoot::Absent);
                }
                directory_entries(dir)?
                    .map(|entry| Ok(entry?.file_name().to_string_lossy().to_lowercase()))
                    .collect::<Result<_, String>>()
                    .map(WatchRoot::Present)
            });
            (dir.clone(), names)
        })
        .collect();
    InstallerWatchBaseline {
        entries_by_watch_dir,
    }
}

// 只有检查根目录时确认不存在才算空基线，后续枚举失败不能按空目录处理。
fn installer_watch_root_present(dir: &Path) -> Result<bool, String> {
    ensure_no_reparse_points_in_path(dir).map_err(|e| e.to_string())?;
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() && !is_reparse_point_meta(&meta) => Ok(true),
        Ok(_) => Err(format!("监控根 {dir:?} 不是普通目录或为重解析点")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("核验监控目录 {dir:?} 失败：{e}")),
    }
}

fn directory_entries(
    dir: &Path,
) -> Result<impl Iterator<Item = Result<std::fs::DirEntry, String>> + '_, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("枚举目录 {dir:?} 失败：{e}"))?;
    Ok(entries.map(move |entry| entry.map_err(|e| format!("读取目录 {dir:?} 的条目失败：{e}"))))
}

fn entry_metadata(path: &Path) -> Result<std::fs::Metadata, String> {
    std::fs::symlink_metadata(path).map_err(|e| format!("读取目录项 {path:?} 的元数据失败：{e}"))
}

/// 若安装向导未将游戏直接写入 `target_sandbox_dir`（`C:\GalVault\Game`），而是默认装入了沙盒的
/// `C:\Program Files`、`C:\Program Files (x86)`、桌面新增目录或 `C:\` 新增目录，
/// 自动检测含 `.exe` 的新增游戏目录并安全归拢拷入 `target_sandbox_dir`。
pub fn consolidate_installer_external_dirs(
    target_sandbox_dir: &Path,
    watch_dirs: &[PathBuf],
    baseline: &InstallerWatchBaseline,
    logger: &DebugLogger,
) -> Result<usize, String> {
    if !collect_candidate_executables_in_dir(target_sandbox_dir)?.is_empty() {
        return Ok(0);
    }

    let mut sources = Vec::new();
    let mut unknown = Vec::new();
    for watch_dir in watch_dirs {
        let known = match baseline.entries_by_watch_dir.get(watch_dir) {
            Some(Ok(root)) => {
                let present = installer_watch_root_present(watch_dir)?;
                match root {
                    WatchRoot::Absent if !present => continue,
                    WatchRoot::Absent => None,
                    WatchRoot::Present(names) => Some(names),
                }
            }
            other => {
                let reason = match other {
                    Some(Err(e)) => e.as_str(),
                    _ => "未采集基线",
                };
                let issue = format!("监控目录 {watch_dir:?} 基线未知，已跳过自动归拢：{reason}");
                logger.warn(&issue);
                unknown.push(issue);
                continue;
            }
        };
        let is_drive_root = watch_dir.parent().is_none();
        for entry in directory_entries(watch_dir)? {
            let entry = entry?;
            let lower = entry.file_name().to_string_lossy().to_lowercase();
            if known.is_some_and(|names| names.contains(&lower))
                || (is_drive_root && SYSTEM_DRIVE_ROOT_IGNORE_DIRS.contains(&lower.as_str()))
            {
                continue;
            }
            let path = entry.path();
            let meta = entry_metadata(&path)?;
            if meta.is_dir()
                && !is_reparse_point_meta(&meta)
                && !collect_candidate_executables_in_dir(&path)?.is_empty()
            {
                sources.push(path);
            }
        }
    }

    // 先确定全部落点，防止不同监控根中的同名目录在 Windows 上合并。
    sources.sort();
    let mut plan: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(sources.len());
    for (idx, src) in sources.into_iter().enumerate() {
        let name = src
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|name| validate_safe_relative_path(name).ok())
            .unwrap_or_else(|| PathBuf::from(format!("Installed_{}", idx + 1)));
        let dest = target_sandbox_dir.join(name);
        ensure_not_reparse_point(&dest).map_err(|e| format!("归拢目标目录不可用：{e}"))?;
        let dest = ensure_child_path(target_sandbox_dir, &dest)
            .map_err(|e| format!("归拢目标子目录边界校验失败：{e}"))?;
        for (other, planned) in &plan {
            if same_windows_path(&dest, planned)
                .map_err(|e| format!("比较归拢目标路径失败：{e}"))?
            {
                return Err(format!(
                    "归拢目标目录冲突：{other:?} 与 {src:?} 均指向 {dest:?}，未复制任何目录"
                ));
            }
        }
        plan.push((src, dest));
    }
    for (src, dest) in &plan {
        logger.info(format!(
            "正在将沙盒外部新增安装目录 {src:?} 归拢至 {dest:?}"
        ));
        copy_directory_tree_safe(src, src, dest)?;
    }
    if !unknown.is_empty() {
        return Err(format!(
            "安装归拢不完整，已复制 {} 个目录，保留来源。{}",
            plan.len(),
            unknown.join("；")
        ));
    }
    Ok(plan.len())
}

fn copy_directory_tree_safe(
    src_root: &Path,
    current_src: &Path,
    dst_root: &Path,
) -> Result<(), String> {
    std::fs::create_dir_all(dst_root)
        .map_err(|e| format!("创建归拢目录 {:?} 失败：{}", dst_root, e))?;

    for entry in directory_entries(current_src)? {
        let src_path = entry?.path();
        let meta = entry_metadata(&src_path)?;
        if is_reparse_point_meta(&meta) {
            continue;
        }
        let rel = src_path
            .strip_prefix(src_root)
            .map_err(|e| format!("归拢来源目录越界：{e}"))?;
        let safe_rel = validate_safe_relative_path(&rel.to_string_lossy())
            .map_err(|e| format!("归拢来源相对路径无效：{e}"))?;
        let dst_path = dst_root.join(safe_rel);
        if is_reparse_point(&dst_path)
            .map_err(|e| format!("查询归拢目标 {dst_path:?} 失败：{e}"))?
        {
            continue;
        }
        let dst_path = ensure_child_path(dst_root, &dst_path)
            .map_err(|e| format!("归拢目标路径校验失败：{e}"))?;

        if meta.is_dir() {
            std::fs::create_dir_all(&dst_path)
                .map_err(|e| format!("创建归拢子目录 {dst_path:?} 失败：{e}"))?;
            copy_directory_tree_safe(src_root, &src_path, dst_root)?;
        } else if meta.is_file() {
            std::fs::copy(&src_path, &dst_path).map_err(|e| {
                format!("归拢复制文件 {:?} -> {:?} 失败：{}", src_path, dst_path, e)
            })?;
        }
    }
    Ok(())
}

fn collect_post_action_candidates(
    action: &LaunchAction,
    sandbox_root: &Path,
) -> Result<Vec<String>, String> {
    let raw_scan_root = match action {
        LaunchAction::RunGame { .. } => return Ok(Vec::new()),
        LaunchAction::ExtractArchive {
            output_sandbox_dir, ..
        } => Path::new(output_sandbox_dir),
        LaunchAction::RunInstaller {
            target_sandbox_dir, ..
        } => Path::new(target_sandbox_dir),
        LaunchAction::PatchArchive { .. } | LaunchAction::PatchInstaller { .. } => {
            unreachable!("补丁动作走独立执行路径");
        }
    };

    let scan_root = ensure_child_path(sandbox_root, raw_scan_root)
        .map_err(|e| format!("候选扫描目录越出沙盒边界：{}", e))?;
    collect_candidate_executables_in_dir(&scan_root)
}

#[test]
fn candidate_depth_counts_four_subdirectories_inside_an_optional_wrapper() {
    let temp = crate::tests::TempSandboxDir::new("candidate-depth");
    let root = temp.path();
    std::fs::create_dir_all(root.join(r"A\B\C\D\E\F")).unwrap();
    for file in [
        r"A\B\C\D\Game.exe",
        r"A\B\C\D\E\Wrapped.exe",
        r"A\B\C\D\E\F\Deep.exe",
    ] {
        std::fs::write(root.join(file), b"MZ").unwrap();
    }
    assert_eq!(
        collect_candidate_executables_in_dir(root).unwrap(),
        [r"A\B\C\D\Game.exe", r"A\B\C\D\E\Wrapped.exe"]
    );
    std::fs::create_dir(root.join("Extra")).unwrap();
    std::fs::write(root.join(r"Extra\readme.txt"), b"doc").unwrap();
    assert_eq!(
        collect_candidate_executables_in_dir(root).unwrap(),
        [r"A\B\C\D\Game.exe"]
    );
}

/// 扫描目标目录下的候选 `.exe` 相对路径列表：
/// - 默认递归深度 `<= 4`；若顶层仅含唯一一个包裹子文件夹且无顶层 `.exe`，保留清晰相对路径并允许该包裹目录内部扫描深度 `<= 4`；
/// - 自动将 `unins*.exe`、`UnityCrashHandler*.exe` 等卸载/崩溃辅助程序排至末尾。
pub fn collect_candidate_executables_in_dir(scan_root: &Path) -> Result<Vec<String>, String> {
    let wrapper_stem_lower = inspect_single_top_wrapper(scan_root)?;
    let max_depth = if wrapper_stem_lower.is_some() {
        MAX_CANDIDATE_SCAN_DEPTH + 1
    } else {
        MAX_CANDIDATE_SCAN_DEPTH
    };

    let root_stem_lower = wrapper_stem_lower.unwrap_or_else(|| {
        scan_root
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default()
    });

    let mut raw_exes: Vec<(usize, String)> = Vec::new();
    scan_exe_relative_paths_bounded(scan_root, scan_root, 1, max_depth, &mut raw_exes)?;

    raw_exes.sort_by(|(depth_a, rel_a), (depth_b, rel_b)| {
        let key_a = exe_candidate_rank_key(*depth_a, rel_a, &root_stem_lower);
        let key_b = exe_candidate_rank_key(*depth_b, rel_b, &root_stem_lower);
        key_a.cmp(&key_b)
    });

    Ok(raw_exes.into_iter().map(|(_, rel)| rel).collect())
}

fn inspect_single_top_wrapper(scan_root: &Path) -> Result<Option<String>, String> {
    let mut subdirs: Vec<String> = Vec::new();
    for entry in directory_entries(scan_root)? {
        let entry = entry?;
        let path = entry.path();
        let meta = entry_metadata(&path)?;
        if is_reparse_point_meta(&meta) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return Ok(None);
        }
        if meta.is_dir() {
            subdirs.push(name);
        }
    }

    Ok((subdirs.len() == 1).then(|| subdirs[0].to_ascii_lowercase()))
}

fn scan_exe_relative_paths_bounded(
    root: &Path,
    current: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<(usize, String)>,
) -> Result<(), String> {
    let mut subdirs = Vec::new();
    for entry in directory_entries(current)? {
        let path = entry?.path();
        let meta = entry_metadata(&path)?;
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_dir() {
            if depth < max_depth {
                subdirs.push(path);
            }
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && let Ok(rel) = path.strip_prefix(root)
        {
            let rel_str = rel.to_string_lossy().into_owned();
            if validate_safe_relative_path(&rel_str).is_ok() {
                out.push((depth, rel_str));
            }
        }
    }

    subdirs.sort();
    for sub in subdirs {
        scan_exe_relative_paths_bounded(root, &sub, depth + 1, max_depth, out)?;
    }
    Ok(())
}

/// 候选主程序智能排序键：将 `unins*.exe`、`UnityCrashHandler*.exe` 等卸载/崩溃收集程序排后。
pub fn exe_candidate_rank_key(
    depth: usize,
    rel_path: &str,
    preferred_stem_lower: &str,
) -> (u8, usize, u8, String) {
    let lower_rel = rel_path.to_ascii_lowercase();
    let file_name = lower_rel.rsplit(['/', '\\']).next().unwrap_or(&lower_rel);
    let stem = file_name.strip_suffix(".exe").unwrap_or(file_name);

    let is_demoted_helper = stem.starts_with("unins")
        || stem.starts_with("uninstall")
        || stem.starts_with("unitycrashhandler")
        || stem.starts_with("ueprereqsetup")
        || stem.starts_with("ue4prereqsetup")
        || stem.starts_with("vcredist")
        || stem.starts_with("vc_redist")
        || stem.starts_with("dxsetup")
        || stem.starts_with("crashreport")
        || stem.starts_with("crashhandler")
        || stem == "oalinst"
        || stem == "notification_helper"
        || stem == "createdump";

    let is_secondary_config = matches!(stem, "config" | "settings" | "setup" | "keyconfig");

    let noise_tier = if is_demoted_helper {
        2u8
    } else if is_secondary_config {
        1u8
    } else {
        0u8
    };

    let prefer_rank = if !preferred_stem_lower.is_empty() && stem == preferred_stem_lower {
        0u8
    } else if matches!(
        stem,
        "game" | "start" | "rpg_rt" | "bgi" | "siglusengine" | "play"
    ) {
        1u8
    } else {
        2u8
    };

    (noise_tier, depth, prefer_rank, lower_rel)
}
