//! `galvault-guest-agent`: 运行于隔离沙盒内部的零外部依赖、零黑框原生守护程序。
//!
//! ## 三阶段执行模型（严格对齐 `ADR-0002`）
//! - `--phase system-setup`（`-r System`）：校验启动清单、创建档案目录骨架、执行系统级运行库预装配；
//! - `--phase launch-game`（`-r ExistingLogin`）：建立混合存档目录桥接、采集干净注册表基线并恢复历史 `.reg`、
//!   拉起目标游戏并基于 JobObject 守护整个游戏进程树（支持 30 秒定时与 `flush_now.signal` 实时增量刷盘），退出后完成终态刷盘与新增目录归档；
//! - `--phase flush-now`：读取持久化基线立即执行一次 `HKCU\Software` 差集原子刷盘。

#![cfg_attr(not(test), windows_subsystem = "windows")]

mod bridge;
mod launcher;
mod logging;
mod paths;
#[cfg(test)]
mod pe_verify;
mod registry_sync;
mod runtime;
mod status;
#[cfg(test)]
mod v11_04_tests;
mod win32;

use std::path::{Path, PathBuf};
use std::time::Instant;

use galvault_core::{
    AgentLifecycleState, AgentPhase, AgentStatusReceipt, LaunchAction, LaunchSpec,
    MAX_AGENT_STATUS_BYTES, SANDBOX_LAUNCH_SPEC_PATH, read_json_limited,
};

use crate::logging::{DebugLogger, now_epoch_ms};
use crate::paths::AgentPaths;
use crate::registry_sync::{
    DEFAULT_REGISTRY_MUTEX_NAME, DEFAULT_REGISTRY_MUTEX_TIMEOUT, record_synced_keys,
};
use crate::status::{FLUSH_SOURCE_FLUSH_NOW, elapsed_ms, new_receipt, write_status_receipt_atomic};

/// 命令行参数解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub phase: AgentPhase,
    pub spec_path: PathBuf,
    pub token: Option<String>,
}

/// 解析 `--phase <system-setup|launch-game|flush-now> [--spec <path>] [--token <token>]` 参数。
pub fn parse_cli_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut phase: Option<AgentPhase> = None;
    let mut spec_path = PathBuf::from(SANDBOX_LAUNCH_SPEC_PATH);
    let mut token: Option<String> = None;

    let mut iter = args.into_iter();
    while let Some(raw_arg) = iter.next() {
        let arg = raw_arg.as_ref();
        if arg == "--phase" {
            let val = iter
                .next()
                .ok_or_else(|| "参数 --phase 缺少阶段取值".to_string())?;
            phase = Some(AgentPhase::from_cli_arg(val.as_ref()).map_err(|e| e.to_string())?);
        } else if let Some(val) = arg.strip_prefix("--phase=") {
            phase = Some(AgentPhase::from_cli_arg(val).map_err(|e| e.to_string())?);
        } else if arg == "--spec" {
            let val = iter
                .next()
                .ok_or_else(|| "参数 --spec 缺少文件路径取值".to_string())?;
            if val.as_ref().trim().is_empty() {
                return Err("参数 --spec 文件路径不能为空".to_string());
            }
            spec_path = PathBuf::from(val.as_ref());
        } else if let Some(val) = arg.strip_prefix("--spec=") {
            if val.trim().is_empty() {
                return Err("参数 --spec 文件路径不能为空".to_string());
            }
            spec_path = PathBuf::from(val);
        } else if arg == "--token" {
            let val = iter
                .next()
                .ok_or_else(|| "参数 --token 缺少刷盘令牌取值".to_string())?;
            let trimmed = val.as_ref().trim();
            if trimmed.is_empty() {
                return Err("参数 --token 刷盘令牌不能为空".to_string());
            }
            token = Some(trimmed.to_string());
        } else if let Some(val) = arg.strip_prefix("--token=") {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                return Err("参数 --token 刷盘令牌不能为空".to_string());
            }
            token = Some(trimmed.to_string());
        } else {
            return Err(format!("不支持的命令行参数：{:?}", arg));
        }
    }

    let resolved_phase = phase
        .ok_or_else(|| "缺少必选参数 --phase <system-setup|launch-game|flush-now>".to_string())?;

    Ok(CliOptions {
        phase: resolved_phase,
        spec_path,
        token,
    })
}

fn is_patch_action(action: &LaunchAction) -> bool {
    matches!(
        action,
        LaunchAction::PatchArchive { .. } | LaunchAction::PatchInstaller { .. }
    )
}

pub(crate) fn should_auto_hide_taskbar(spec: &LaunchSpec) -> bool {
    spec.auto_hide_taskbar && matches!(spec.action, LaunchAction::RunGame { .. })
}

fn read_spec(spec_path: &Path) -> Result<LaunchSpec, String> {
    let bytes = galvault_core::read_file_limited(spec_path, MAX_AGENT_STATUS_BYTES)
        .map_err(|e| format!("读取启动指令清单 {spec_path:?} 失败：{e}"))?;
    let mut spec: LaunchSpec = serde_json::from_slice(&bytes)
        .map_err(|e| format!("解析启动指令清单 {spec_path:?} 失败：{e}"))?;
    // 仅对名称有歧义的旧清单检查字段是否缺失，不能把宿主明确写入的 false 当成缺省值。
    if let LaunchAction::ExtractArchive {
        archive_sandbox_path,
        is_multi_part,
        ..
    } = &mut spec.action
        && !*is_multi_part
        && launcher::has_legacy_part_zip_suffix(Path::new(archive_sandbox_path))
    {
        let raw: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("读取旧版分卷标记失败：{e}"))?;
        *is_multi_part = raw["action"].get("isMultiPart").is_none();
    }
    Ok(spec)
}

pub fn load_and_validate_spec(spec_path: &Path) -> Result<LaunchSpec, String> {
    let spec = read_spec(spec_path)?;
    spec.validate()
        .map_err(|e| format!("启动指令清单校验不通过：{e}"))?;
    Ok(spec)
}

fn run_agent(cli: &CliOptions, paths: &AgentPaths) -> Result<i32, String> {
    let started = Instant::now();
    // 先识别动作，无法识别清单时不选择玩家档案仓作为默认日志或回执目录。
    galvault_core::ensure_no_reparse_points_under_root(&paths.spec_dir, &cli.spec_path)
        .map_err(|e| e.to_string())?;
    galvault_core::ensure_no_reparse_points_in_path(&cli.spec_path).map_err(|e| e.to_string())?;
    let spec = read_spec(&cli.spec_path)?;
    let patch = is_patch_action(&spec.action);
    let (status_file, log_file) = if patch {
        let status_dir = paths.sandbox_root.join(paths::PATCH_STATUS_DIR_NAME);
        (
            status_dir.join(galvault_core::AGENT_STATUS_FILENAME),
            status_dir.join(paths::AGENT_DEBUG_LOG_NAME),
        )
    } else {
        (paths.status_file.clone(), paths.debug_log_file.clone())
    };
    if patch && cli.phase == AgentPhase::FlushNow {
        return Err("补丁会话不支持注册表刷盘".to_string());
    }
    let logger = DebugLogger::new(log_file, Some(cli.phase));
    let mut receipt = new_receipt(&spec.session_nonce, cli.phase, now_epoch_ms());
    if let Err(err) = spec.validate() {
        let err = format!("启动指令清单校验不通过：{err}");
        if cli.phase != AgentPhase::FlushNow {
            let _ = finish_launch_receipt(
                &status_file,
                &spec.action,
                &mut receipt,
                Err(err.clone()),
                started,
                &logger,
            );
        }
        return Err(err);
    }

    if patch && cli.phase == AgentPhase::LaunchGame {
        let result = launcher::run_patch_action(&spec, paths, &status_file, &mut receipt, &logger);
        return finish_launch_receipt(
            &status_file,
            &spec.action,
            &mut receipt,
            result,
            started,
            &logger,
        );
    }

    match cli.phase {
        AgentPhase::SystemSetup => {
            let summary = receipt.diagnostics.get_or_insert_default();
            let result = if patch {
                receipt.message = Some("补丁会话已就绪".to_string());
                Ok(())
            } else {
                let setup_started = Instant::now();
                let result = paths.ensure_profile_skeleton().and_then(|()| {
                    runtime::setup_runtime_modules(&spec.runtime_modules, paths, &logger, summary)
                });
                summary.phase_timings_ms.runtime_setup_ms = elapsed_ms(setup_started);
                receipt.message = Some("系统级环境与档案目录准备就绪".to_string());
                result
            };
            if result.is_ok() {
                receipt.state = AgentLifecycleState::SystemReady;
                receipt.exit_code = Some(0);
                receipt.finished_at_ms = Some(now_epoch_ms());
                summary.phase_timings_ms.total_ms = elapsed_ms(started);
                write_status_receipt_atomic(&status_file, &mut receipt)?;
                return Ok(0);
            }
            finish_launch_receipt(
                &status_file,
                &spec.action,
                &mut receipt,
                result,
                started,
                &logger,
            )
        }
        AgentPhase::LaunchGame => {
            run_launch_game(&cli.spec_path, &spec, paths, &mut receipt, started, &logger)
        }
        AgentPhase::FlushNow => {
            run_flush_now(&cli.spec_path, paths, cli.token.as_deref(), &logger).map(|()| 0)
        }
    }
}

fn run_launch_game(
    spec_path: &Path,
    spec: &LaunchSpec,
    paths: &AgentPaths,
    receipt: &mut AgentStatusReceipt,
    started: Instant,
    logger: &DebugLogger,
) -> Result<i32, String> {
    // SYSTEM 与 ExistingLogin 分进程执行，只合并本会话的系统级装配结果。
    if let Ok(previous) = read_json_limited::<AgentStatusReceipt>(
        &paths.status_file,
        MAX_AGENT_STATUS_BYTES,
        "读取系统预装配回执",
    ) && previous.matches_session(&spec.session_nonce)
        && previous.phase == AgentPhase::SystemSetup
        && previous.state == AgentLifecycleState::SystemReady
        && let Some(summary) = previous.diagnostics
    {
        receipt.diagnostics = Some(summary);
    }
    receipt
        .diagnostics
        .get_or_insert_default()
        .screenshots_synced_count = 0;
    receipt.message = Some("正在建立存档目录桥接与恢复历史注册表".to_string());
    write_status_receipt_atomic(&paths.status_file, receipt)?;

    let capture_screenshots =
        spec.capture_screenshots && matches!(spec.action, LaunchAction::RunGame { .. });
    let mut screenshot_warning = None;
    let exec_result = (|| -> Result<(), String> {
        // 先让重启的 Explorer 初始化原生目录，再采集 AppData 和注册表基线。
        if should_auto_hide_taskbar(spec)
            && let Err(err) = win32::enable_sandbox_taskbar_auto_hide(logger)
        {
            logger.warn(format!("沙盒任务栏自动隐藏未完成：{err}"));
        }

        let bridge_started = Instant::now();
        let snapshot = bridge::setup_hybrid_save_bridge(paths, logger);
        let screenshot_baseline = if snapshot.is_ok() && capture_screenshots {
            match bridge::setup_screenshot_bridge(paths, logger) {
                Ok(baseline) => Some(baseline),
                Err(err) => {
                    logger.warn(format!("截图目录联接或基线采集失败：{err}"));
                    screenshot_warning = Some("截图目录联接或基线采集失败，详情见客体日志");
                    None
                }
            }
        } else {
            None
        };
        receipt
            .diagnostics
            .get_or_insert_default()
            .phase_timings_ms
            .bridge_setup_ms = elapsed_ms(bridge_started);
        let appdata_snapshot = snapshot?;
        if matches!(spec.action, LaunchAction::RunGame { .. }) {
            appdata_snapshot.ensure_game_ready()?;
        }

        // RTP 路径须在采集干净基线前注入，避免将运行库误当存档导出。
        let runtime_started = Instant::now();
        let summary = receipt.diagnostics.get_or_insert_default();
        let runtime_env =
            runtime::prepare_session_runtime(&spec.runtime_modules, paths, logger, summary);
        summary.phase_timings_ms.runtime_setup_ms = summary
            .phase_timings_ms
            .runtime_setup_ms
            .saturating_add(elapsed_ms(runtime_started));
        let runtime_env = runtime_env?;

        let registry_started = Instant::now();
        let summary = receipt.diagnostics.get_or_insert_default();
        let baseline = registry_sync::initialize_session_registry_locked(
            &spec.session_nonce,
            &paths.baseline_file,
            &paths.registry_file,
            DEFAULT_REGISTRY_MUTEX_NAME,
            DEFAULT_REGISTRY_MUTEX_TIMEOUT,
            || {
                runtime::reassert_rtp_registry_entries(
                    &spec.runtime_modules,
                    paths,
                    logger,
                    summary,
                )
            },
            logger,
        );
        summary.phase_timings_ms.registry_import_ms = elapsed_ms(registry_started);
        let reg_baseline = baseline?;

        let game_started = Instant::now();
        let outcome = launcher::launch_and_monitor_action(
            spec_path,
            spec,
            paths,
            &runtime_env,
            &reg_baseline,
            &appdata_snapshot,
            receipt,
            screenshot_warning,
            logger,
        );
        receipt
            .diagnostics
            .get_or_insert_default()
            .phase_timings_ms
            .game_run_ms = elapsed_ms(game_started);
        let flush_started = Instant::now();
        let result = archive_after_monitor(
            &spec.action,
            outcome,
            paths,
            &appdata_snapshot,
            receipt,
            logger,
            || {
                registry_sync::sync_registry_diff_atomic(
                    &reg_baseline,
                    &spec.session_nonce,
                    &paths.registry_dir,
                    &paths.registry_file,
                    logger,
                )
            },
        );
        match bridge::count_screenshot_changes(
            &paths.profile_dir.join("Screenshots"),
            screenshot_baseline.as_ref(),
        ) {
            Ok(count) => {
                receipt
                    .diagnostics
                    .get_or_insert_default()
                    .screenshots_synced_count = count;
            }
            Err(err) => {
                logger.warn(format!("截图目录统计失败：{err}"));
                screenshot_warning.get_or_insert("截图目录统计失败，详情见客体日志");
            }
        }
        receipt
            .diagnostics
            .get_or_insert_default()
            .phase_timings_ms
            .flush_archive_ms = elapsed_ms(flush_started);
        result?;
        receipt.message = Some(
            match &spec.action {
                LaunchAction::RunGame { .. } => {
                    "游戏进程树已全部退出，完成终态注册表刷盘与存档归档"
                }
                LaunchAction::ExtractArchive { .. } => {
                    "断网沙盒隔离解压已完成，候选主程序已扫描写入回执"
                }
                LaunchAction::RunInstaller { .. } => {
                    "断网沙盒安装向导进程树已全部结束，安装产物与候选主程序已收集"
                }
                _ => unreachable!("补丁动作已独立分流"),
            }
            .to_string(),
        );
        Ok(())
    })();
    let exec_result = if let Some(warning) = screenshot_warning {
        warning_in_message(receipt, warning);
        exec_result.map_err(|err| format!("{err}；{warning}"))
    } else {
        exec_result
    };
    finish_launch_receipt(
        &paths.status_file,
        &spec.action,
        receipt,
        exec_result,
        started,
        logger,
    )
}

fn archive_after_monitor(
    action: &LaunchAction,
    outcome: Result<launcher::LaunchOutcome, String>,
    paths: &AgentPaths,
    snapshot: &bridge::LockedAppDataSnapshot,
    receipt: &mut AgentStatusReceipt,
    logger: &DebugLogger,
    export_registry: impl FnOnce() -> Result<Vec<String>, String>,
) -> Result<(), String> {
    // 进程恢复前的失败不能覆盖历史存档。已运行的游戏即使监控失败也要分别尝试两种归档。
    let game = matches!(action, LaunchAction::RunGame { .. });
    if outcome.is_err() && !(game && receipt.state == AgentLifecycleState::GameRunning) {
        return outcome.map(|_| ());
    }
    let registry = export_registry();
    let complete = launcher::record_appdata_archive(paths, snapshot, receipt, true, logger);
    if let Err(err) = &registry {
        let summary = receipt.diagnostics.get_or_insert_default();
        summary.registry_keys_captured = 0;
        let mut detail = format!("终态注册表导出失败：{err}");
        if let Some(appdata) = &summary.archive_error {
            detail.push_str(&format!("；{appdata}"));
        }
        summary.archive_error = Some(detail);
    }
    let registry = registry.map(|keys| record_synced_keys(receipt, keys));
    let result = match outcome {
        Ok(outcome) => {
            receipt.candidate_executables = outcome.candidate_executables;
            if game {
                require_game_exit(registry, complete, outcome.exit)
            } else {
                registry
            }
        }
        Err(err) => Err(match registry {
            Ok(()) => err,
            Err(reason) => format!("{err}；{reason}"),
        }),
    };
    require_appdata_archive(result, complete, snapshot)
}

fn warning_in_message(receipt: &mut AgentStatusReceipt, warning: &str) {
    let message = receipt.message.get_or_insert_with(String::new);
    if !message.contains(warning) {
        if !message.is_empty() {
            message.push('；');
        }
        message.push_str(warning);
    }
}

fn require_game_exit(
    registry: Result<(), String>,
    appdata_complete: bool,
    exit: win32::ProcessExit,
) -> Result<(), String> {
    if !exit.target_observed {
        let mut detail = "转区目标游戏进程未确认".to_string();
        if let Some(code) = exit.wrapper_exit_code {
            detail.push_str(&format!("，仅取得 LEProc.exe 退出码 {code}"));
        }
        return Err(match registry {
            Ok(()) if appdata_complete => {
                format!("{detail}，已完成注册表和存档归档，跳过游玩计时和自动快照")
            }
            Ok(()) => detail,
            Err(e) => format!("{detail}；{e}"),
        });
    }
    registry?;
    match exit.target_exit_code {
        Some(0) => Ok(()),
        Some(code) => Err(format!("游戏进程异常退出（退出码 {code}）")),
        None => Err("已确认转区目标游戏进程，但未能读取其退出码".into()),
    }
}

fn require_appdata_archive(
    result: Result<(), String>,
    complete: bool,
    snapshot: &bridge::LockedAppDataSnapshot,
) -> Result<(), String> {
    if complete {
        return result;
    }
    let detail = snapshot
        .issue_summary()
        .unwrap_or_else(|| "详情见客体日志".into());
    let message = format!("终态 AppData 归档不完整，{detail}");
    Err(match result {
        Ok(()) => message,
        Err(err) => format!("{err}；{message}"),
    })
}

fn finish_launch_receipt(
    status_file: &Path,
    action: &LaunchAction,
    receipt: &mut AgentStatusReceipt,
    result: Result<(), String>,
    started: Instant,
    logger: &DebugLogger,
) -> Result<i32, String> {
    let timings = &mut receipt.diagnostics.get_or_insert_default().phase_timings_ms;
    timings.total_ms = timings.total_ms.saturating_add(elapsed_ms(started));
    receipt.finished_at_ms = Some(now_epoch_ms());
    let fail = result.err();
    if let Some(err) = &fail {
        receipt.state = AgentLifecycleState::Failed;
        // 转区时缺失的游戏退出码保持为空，代理本身的失败仍通过进程返回值上报。
        if !matches!(
            receipt
                .diagnostics
                .as_ref()
                .and_then(|summary| summary.le_status.as_deref()),
            Some("applied" | "unconfirmed")
        ) {
            receipt.exit_code.get_or_insert(1);
        }
        receipt.message = Some(err.clone());
        logger.error(err);
    } else {
        receipt.state = AgentLifecycleState::Completed;
    }
    write_status_receipt_atomic(status_file, receipt).inspect_err(|e| logger.error(e))?;
    let code = receipt.exit_code.unwrap_or(1);
    if let Some(err) = fail {
        return match action {
            LaunchAction::PatchArchive { .. } | LaunchAction::PatchInstaller { .. }
                if code != 0 =>
            {
                Ok(code)
            }
            LaunchAction::RunInstaller { .. }
                if receipt.diagnostics.as_ref().is_some_and(|d| {
                    d.exit_code.is_some_and(|code| {
                        !galvault_core::protocol::installer_exit_succeeded(code)
                    })
                }) =>
            {
                Ok(code)
            }
            _ => Err(err),
        };
    }
    if is_patch_action(action) || matches!(action, LaunchAction::RunInstaller { .. }) {
        Ok(code)
    } else {
        Ok(0)
    }
}

/// 执行阶段 3：`flush-now`（严禁触碰主代理独占的 `agent_status.json`，仅在命名互斥锁保护下
/// 核对只读 `launch_spec.json` 与 `baseline_keys.json` 后原子导出注册表并写入 `flush_ack.json`）。
pub fn run_flush_now(
    spec_path: &Path,
    paths: &AgentPaths,
    cli_token: Option<&str>,
    logger: &DebugLogger,
) -> Result<(), String> {
    logger.info(format!(
        "开始执行 flush-now 紧急增量注册表刷盘阶段（spec={:?}，cliToken={:?}）",
        spec_path, cli_token
    ));
    let outcome = registry_sync::execute_guarded_flush(
        spec_path,
        paths,
        cli_token,
        FLUSH_SOURCE_FLUSH_NOW,
        DEFAULT_REGISTRY_MUTEX_NAME,
        DEFAULT_REGISTRY_MUTEX_TIMEOUT,
        logger,
    )?;
    logger.info(format!(
        "flush-now 阶段完成（会话={}，token={}，同步子键数={}）",
        outcome.ack.session_nonce,
        outcome.ack.token,
        outcome.synced_keys.len()
    ));
    Ok(())
}

fn main() {
    let paths = AgentPaths::sandbox_default();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_cli_args(&raw_args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(2);
        }
    };
    let exit_code = match run_agent(&cli, &paths) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            1
        }
    };
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

#[cfg(test)]
mod tests;
