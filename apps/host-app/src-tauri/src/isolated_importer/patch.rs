//! 独立断网补丁任务。仅允许写入游戏和回执目录，不挂载玩家档案仓。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use galvault_core::engine_detect::EngineDetectionResult;
use galvault_core::protocol::{installer_exit_succeeded, validate_override_exe_relative_path};
use galvault_core::{
    AGENT_STATUS_FILENAME, AgentLifecycleState, AgentPhase, AgentStatusReceipt, GUEST_SPEC_DIR,
    GpuMode, LAUNCH_SPEC_FILENAME, LaunchAction, LaunchSpec, MAX_AGENT_STATUS_BYTES,
    MappedFolderSpec, NetworkMode, RuntimeModuleId, SANDBOX_GAME_DIR, SANDBOX_GUEST_AGENT_EXE,
    SANDBOX_INPUT_DIR, SANDBOX_LAUNCH_SPEC_PATH, SANDBOX_RUNTIME_DIR, SandboxExecRequest,
    SandboxPolicy, SandboxProvider, SandboxRunAs, SandboxStartConfig, SecurityStatus, VaultLayout,
    ensure_no_reparse_points_in_path, paths_overlap, read_json_limited,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::source_args::{
    ClassifiedImportSource, FileSnapshot, classify_source, extract_safe_single_filename,
    parse_patch_installer_args, reject_reparse_points_in_tree, validate_archive_password,
};
use super::staging::{
    DirCleanupGuard, copy_files_readonly_stream_to_input, verify_seven_zip_module_status,
};
use super::{IsolatedImportManager, SANDBOX_PATCH_STATUS_DIR};
use crate::runtime_pack::{RuntimePackManager, RuntimeVerificationState};
use crate::sandbox_lifecycle::SandboxLease;

/// 断网沙盒内应用补丁的请求。安装参数使用 Windows 命令行文本。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyGamePatchRequest {
    pub game_id: String,
    pub patch_source_path: String,
    pub archive_password: Option<String>,
    pub installer_args: Option<String>,
    pub use_locale_emulator: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyGamePatchResult {
    pub game_id: String,
    pub exe_candidates: Vec<String>,
    pub engine_detection: Option<EngineDetectionResult>,
    pub main_exe_exists: bool,
    pub security_status: SecurityStatus,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_check_warning: Option<String>,
}

/// 沙盒已确认停止，可以复扫。补丁回执与临时目录清理分别报告。
pub(crate) struct PatchExecution {
    pub(crate) exit_code: Result<i32, String>,
    pub(crate) cleanup_warning: Option<String>,
}

impl IsolatedImportManager {
    pub(super) fn run_game_patch_internal(
        &self,
        vault: &VaultLayout,
        provider: &dyn SandboxProvider,
        runtime_pack: &RuntimePackManager,
        game_dir: &Path,
        req: ApplyGamePatchRequest,
        lease: &SandboxLease,
    ) -> Result<PatchExecution, String> {
        let (action, source_files, primary) = prepare_patch_source(&req)?;
        let runtime_dir = vault.runtime_pack_dir();
        for source in &source_files {
            ensure_no_reparse_points_in_path(source)
                .map_err(|e| format!("补丁源路径不安全：{e}"))?;
            if paths_overlap(source, game_dir).map_err(|e| e.to_string())?
                || paths_overlap(source, &runtime_dir).map_err(|e| e.to_string())?
            {
                return Err("请将补丁源移出游戏目录和 RuntimePack，再应用补丁".into());
            }
        }
        let is_archive = matches!(action, LaunchAction::PatchArchive { .. });
        let modules = if is_archive {
            let status = verify_seven_zip_module_status(vault, Some(runtime_pack))?;
            if status.verification_state == RuntimeVerificationState::Corrupted {
                return Err("7-Zip 运行库组件校验异常，请修复后重试隔离补丁".into());
            }
            if !status.installed {
                return Err("隔离应用压缩包补丁需要先准备 7-Zip 运行库组件".into());
            }
            vec![RuntimeModuleId::SevenZipCli]
        } else {
            vec![]
        };

        vault.ensure_vault_dirs().map_err(|e| e.to_string())?;
        self.ensure_guest_agent_ready(vault)?;
        let nonce = Uuid::new_v4().to_string();
        let work_dir = vault.specs_root().join(format!("_patch_{nonce}"));
        ensure_no_reparse_points_in_path(&work_dir).map_err(|e| e.to_string())?;
        fs::create_dir(&work_dir).map_err(|e| format!("创建隔离补丁工作目录失败：{e}"))?;
        let cleanup = DirCleanupGuard::new(work_dir.clone(), lease);

        let input_dir = work_dir.join("input");
        let spec_dir = work_dir.join("spec");
        let status_dir = work_dir.join("status");
        for dir in [&input_dir, &spec_dir, &status_dir] {
            fs::create_dir(dir).map_err(|e| format!("创建隔离补丁目录 {dir:?} 失败：{e}"))?;
        }
        copy_files_readonly_stream_to_input(&source_files, &input_dir, primary.as_ref())?;

        let spec = LaunchSpec::new(&nonce, &req.game_id, action, modules);
        spec.validate()
            .map_err(|e| format!("隔离补丁启动指令不合法：{e}"))?;
        let spec_json =
            serde_json::to_vec(&spec).map_err(|e| format!("序列化隔离补丁启动指令失败：{e}"))?;
        fs::write(spec_dir.join(LAUNCH_SPEC_FILENAME), spec_json)
            .map_err(|e| format!("写入隔离补丁启动指令失败：{e}"))?;

        // Status 和 Game 是唯一可写槽。三个工作子目录彼此平级，玩家档案仓不参与挂载。
        let config = SandboxStartConfig {
            policy: SandboxPolicy {
                gpu_mode: GpuMode::SoftwareOnly,
                network_mode: NetworkMode::Disabled,
                allow_clipboard: false,
                allow_audio_input: false,
                allow_video_input: false,
                game_dir_read_only: false,
                auto_snapshot_on_exit: false,
                enabled_runtime_modules: spec.runtime_modules,
                ..SandboxPolicy::default()
            },
            memory_mb: None,
            mapped_folders: [
                (runtime_dir.clone(), SANDBOX_RUNTIME_DIR, true),
                (spec_dir.clone(), GUEST_SPEC_DIR, true),
                (input_dir, SANDBOX_INPUT_DIR, true),
                (status_dir.clone(), SANDBOX_PATCH_STATUS_DIR, false),
                (game_dir.to_owned(), SANDBOX_GAME_DIR, false),
            ]
            .into_iter()
            .map(
                |(host_folder, sandbox_folder, read_only)| MappedFolderSpec {
                    host_folder,
                    sandbox_folder: sandbox_folder.into(),
                    read_only,
                },
            )
            .collect(),
        };
        config
            .validate()
            .map_err(|e| format!("隔离补丁挂载校验失败：{e}"))?;
        for root in [game_dir, &runtime_dir] {
            reject_reparse_points_in_tree(root)?;
        }

        let password_file = super::password::PasswordFile::create(
            &spec_dir,
            req.archive_password.as_deref(),
            lease,
        )?;
        drop(req.archive_password);
        let sandbox = lease
            .start(provider, &config)
            .map_err(|e| format!("启动断网补丁沙盒失败：{e}"))?;
        lease.patch_running(sandbox.id());
        let exec_result = provider
            .connect(sandbox.id())
            .map_err(|e| format!("连接隔离补丁沙盒失败：{e}"))
            .and_then(|()| self.exec_game_patch(&sandbox, lease));
        drop(password_file);
        lease.patch_stopping();
        let stopped = sandbox.stop(true);
        // 守卫会重试未确认的停止。以重试后的结果决定能否安全复扫。
        drop(sandbox);
        if let Err(err) = stopped
            && !lease.mounts_released()
        {
            return Err(format!(
                "隔离补丁沙盒停止未确认：{err}；游戏目录可能已被部分修改"
            ));
        }

        let exit_code = verify_patch_receipt(&status_dir, &nonce, is_archive, exec_result);
        let cleanup_warning = cleanup
            .finish()
            .err()
            .map(|err| format!("清理隔离补丁工作目录失败：{}（{err}）", work_dir.display()));
        Ok(PatchExecution {
            exit_code,
            cleanup_warning,
        })
    }

    fn exec_game_patch(
        &self,
        sandbox: &crate::sandbox_lifecycle::SandboxCleanupGuard<&dyn SandboxProvider>,
        lease: &SandboxLease,
    ) -> Result<i32, String> {
        // 补丁动作直接进入 LaunchGame，客体不装配游戏运行库或存档桥接。
        let request = SandboxExecRequest {
            run_as: SandboxRunAs::ExistingLogin,
            command: format!(
                "{SANDBOX_GUEST_AGENT_EXE} --phase {} --spec {SANDBOX_LAUNCH_SPEC_PATH}",
                AgentPhase::LaunchGame.as_cli_arg()
            ),
            working_directory: None,
        };
        let deadline = Instant::now() + self.tuning.existing_login_timeout;
        loop {
            if lease.shutting_down() {
                return Err("应用正在退出，隔离补丁已中止".into());
            }
            match sandbox.exec(&request) {
                Ok(code) => return Ok(code),
                Err(err) if err.is_session_not_ready() => {
                    if Instant::now() >= deadline {
                        return Err("等待隔离补丁沙盒交互桌面就绪超时".into());
                    }
                    std::thread::sleep(self.tuning.existing_login_poll_interval);
                }
                Err(err) => return Err(format!("执行隔离补丁失败：{err}")),
            }
        }
    }
}

fn prepare_patch_source(
    req: &ApplyGamePatchRequest,
) -> Result<(LaunchAction, Vec<PathBuf>, Option<FileSnapshot>), String> {
    if req.use_locale_emulator == Some(true) {
        return Err("当前客体补丁协议不支持 Locale Emulator 转区".into());
    }
    validate_archive_password(req.archive_password.as_deref())?;
    let source = Path::new(req.patch_source_path.trim());
    let probed = classify_source(source, false).map_err(|e| format!("补丁源不合法：{e}"))?;
    match probed.kind {
        ClassifiedImportSource::Archive {
            primary_archive,
            volume_files,
            ..
        } => {
            if req
                .installer_args
                .as_ref()
                .is_some_and(|args| !args.trim().is_empty())
            {
                return Err("压缩包补丁不接受安装器参数".into());
            }
            Ok((
                LaunchAction::PatchArchive {
                    archive_relative_path: extract_safe_single_filename(&primary_archive)?,
                    password: None,
                    password_file: req
                        .archive_password
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .map(|_| galvault_core::protocol::ARCHIVE_PASSWORD_FILENAME.into()),
                },
                volume_files,
                probed.primary,
            ))
        }
        ClassifiedImportSource::Installer {
            installer_path,
            companion_files,
            ..
        } => {
            if req
                .archive_password
                .as_ref()
                .is_some_and(|password| !password.is_empty())
            {
                return Err("安装器补丁不接受压缩包密码".into());
            }
            let installer_relative_path = extract_safe_single_filename(&installer_path)?;
            if installer_path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                validate_override_exe_relative_path(&installer_relative_path)
                    .map_err(|e| format!("补丁安装器文件名不合法：{e}"))?;
            }
            let installer_args = parse_patch_installer_args(
                &installer_path,
                req.installer_args.as_deref().unwrap_or_default(),
            )?;
            let files = std::iter::once(installer_path)
                .chain(companion_files)
                .collect();
            Ok((
                LaunchAction::PatchInstaller {
                    installer_relative_path,
                    installer_args,
                },
                files,
                None,
            ))
        }
        ClassifiedImportSource::ExtractedFolder { .. } => {
            Err("补丁源必须是压缩包或安装器文件".into())
        }
    }
}

fn verify_patch_receipt(
    status_dir: &Path,
    nonce: &str,
    is_archive: bool,
    exec_result: Result<i32, String>,
) -> Result<i32, String> {
    ensure_no_reparse_points_in_path(status_dir).map_err(|e| format!("补丁回执目录不安全：{e}"))?;
    let status_path = status_dir.join(AGENT_STATUS_FILENAME);
    if let Err(err) = fs::symlink_metadata(&status_path) {
        if err.kind() == std::io::ErrorKind::NotFound {
            let message = "缺少隔离补丁状态回执 agent_status.json";
            return Err(match exec_result {
                Ok(code) => format!("{message}（客体退出码 {code}）"),
                Err(detail) => format!("{message}：{detail}"),
            });
        }
        return Err(format!("检查补丁状态回执失败：{err}"));
    }
    let receipt: AgentStatusReceipt =
        read_json_limited(&status_path, MAX_AGENT_STATUS_BYTES, "解析隔离补丁状态回执")
            .map_err(|e| format!("读取隔离补丁状态回执失败：{e}"))?;
    if !receipt.matches_session(nonce) {
        return Err("隔离补丁状态回执的 session_nonce 不匹配".into());
    }
    if receipt.phase != AgentPhase::LaunchGame {
        return Err("隔离补丁状态回执不是 launch-game 阶段".into());
    }
    let code = receipt.exit_code.ok_or("隔离补丁状态回执缺少退出码")?;
    let detail = receipt.message.as_deref().unwrap_or("客体未提供详细信息");
    if is_archive && code != 0 {
        let reason = match code {
            1 => "出现警告，部分文件可能未解包",
            2 => "发生致命错误，请检查压缩包、密码或分卷完整性",
            7 => "命令行参数错误",
            8 => "沙盒内存不足",
            255 => "操作已被用户或系统中止",
            _ => "异常退出",
        };
        return Err(format!(
            "7-Zip 补丁失败（退出码 {code}，{reason}）：{detail}"
        ));
    }
    // 仅补丁安装器额外允许 1641，仍须核对客体退出码与回执一致。
    if !is_archive && !(installer_exit_succeeded(code) || code == 1641) {
        return Err(format!("补丁安装器失败（退出码 {code}）：{detail}"));
    }
    if receipt.state != AgentLifecycleState::Completed {
        return Err(format!(
            "隔离补丁回执未确认完成（{:?}，退出码 {code}）：{detail}",
            receipt.state
        ));
    }
    let exec_code = exec_result?;
    if exec_code != code {
        return Err(format!(
            "隔离补丁退出码不匹配（客体 {exec_code}，回执 {code}）"
        ));
    }
    Ok(code)
}
