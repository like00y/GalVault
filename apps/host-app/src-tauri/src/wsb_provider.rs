//! 基于 Windows 11 新版官方 `wsb.exe` CLI 的 `SandboxProvider` 生产实现（严格对齐 `ADR-0002`）。
//!
//! 关键工程防线：
//! 1. 所有子进程调用统一附加 `CREATE_NO_WINDOW`（`0x08000000`），杜绝控制台黑框闪烁；
//! 2. `connect` 强制将 `stdin/stdout/stderr` 全部重定向至 `Stdio::null()`，严防 `WindowsSandboxRemoteSession.exe` 句柄继承死锁；
//! 3. `exec` 精确识别退出码 `-2147023584`（`WSB_ERR_NO_SUCH_LOGON_SESSION`）以供上层 `ExistingLogin` 轮询重试；
//! 4. 短控制命令设有硬超时；`stop` 须通过有效的实例列表确认目标消失。

use std::collections::VecDeque;
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_BROKEN_PIPE, HANDLE};
use windows::Win32::System::Pipes::PeekNamedPipe;
use windows::core::HRESULT;

use crate::sandbox_lifecycle::{recover_unknown_start, same_sandbox_id};

use galvault_core::{
    CoreError, CoreResult, MappedFolderSpec, SandboxExecRequest, SandboxProvider,
    SandboxStartConfig, WSB_ERR_NO_SUCH_LOGON_SESSION, WsbRawExecOutput, WsbRawListOutput,
    WsbRawStartOutput, build_wsb_inline_xml, validate_mapped_folder,
};

/// Win32 `CREATE_NO_WINDOW` 进程创建标志，抑制子进程黑框弹出。
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const START_TIMEOUT: Duration = Duration::from_secs(60);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const SYSTEM_SETUP_TIMEOUT: Duration = Duration::from_secs(300);
const STOP_CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(250);
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(10);
const CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PROTOCOL_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIAGNOSTIC_BYTES: usize = 64 * 1024;
const TRUNCATION_MARK: &str = "【前段已截断】";

/// Windows 11 `wsb.exe` 沙盒隔离引擎实现。
#[derive(Debug, Clone)]
pub struct WsbProvider {
    wsb_binary: PathBuf,
}

impl Default for WsbProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl WsbProvider {
    /// 使用系统默认 `wsb.exe` 创建实例。
    pub fn new() -> Self {
        Self {
            wsb_binary: PathBuf::from("wsb.exe"),
        }
    }

    /// 使用指定的 CLI 可执行路径创建实例（供自定义环境或参数协议验证使用）。
    pub fn with_binary(wsb_binary: impl Into<PathBuf>) -> Self {
        Self {
            wsb_binary: wsb_binary.into(),
        }
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(&self.wsb_binary);
        cmd.stdin(Stdio::null()).creation_flags(CREATE_NO_WINDOW);
        cmd
    }

    fn list_with_timeout(&self, timeout: Duration) -> CoreResult<Vec<String>> {
        let output = run_short_command(
            self.base_command().args(["list", "--raw"]),
            "list",
            timeout,
            true,
        )?;
        parse_wsb_list_output(&output)
    }
}

impl SandboxProvider for WsbProvider {
    fn start(&self, config: &SandboxStartConfig) -> CoreResult<String> {
        let inline_xml = build_wsb_inline_xml(config)?;
        // 无法取得有效基线时，保留 list 错误并且不发出 start。
        let existing_ids = self.list()?;
        let mut child = spawn_command(
            self.base_command()
                .args(["start", "--config", &inline_xml, "--raw"]),
            "start",
            true,
        )?;

        let result = wait_short_command(&mut child, "start", START_TIMEOUT)
            .and_then(|output| parse_wsb_start_output(&output));
        confirm_failed_start(self, existing_ids, result)
    }

    fn connect(&self, sandbox_id: &str) -> CoreResult<()> {
        validate_non_empty_sandbox_id("connect", sandbox_id)?;

        // ADR-0002 红线：必须将 stdin/stdout/stderr 全部设为 Stdio::null()，
        // 严禁使用 .output() 捕获管道，防止 WindowsSandboxRemoteSession.exe 继承句柄永久死锁。
        let status = run_short_command(
            self.base_command().args(["connect", "--id", sandbox_id]),
            "connect",
            CONTROL_TIMEOUT,
            false,
        )?
        .status;

        if status.code() == Some(0) {
            Ok(())
        } else {
            Err(CoreError::SandboxProvider {
                operation: "connect",
                exit_code: status.code(),
                message: format!("连接沙盒桌面会话 [{sandbox_id}] 返回非零状态"),
            })
        }
    }

    fn exec(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        let args = build_wsb_exec_args(sandbox_id, request)?;
        // 普通游戏会话没有时间上限，输出仍需持续排空并受字节预算约束。
        let mut child = spawn_command(self.base_command().args(&args), "exec", true)?;
        let output = wait_command(&mut child, "exec", None)?;
        parse_wsb_exec_output(&output)
    }

    fn exec_until_gone(
        &self,
        sandbox_id: &str,
        request: &SandboxExecRequest,
        confirmed_gone: &mut dyn FnMut() -> bool,
    ) -> CoreResult<i32> {
        let args = build_wsb_exec_args(sandbox_id, request)?;
        let mut child = spawn_command(self.base_command().args(&args), "exec", true)?;
        let output = wait_command_until(&mut child, "exec", None, confirmed_gone)?;
        parse_wsb_exec_output(&output)
    }

    fn exec_with_timeout(
        &self,
        sandbox_id: &str,
        request: &SandboxExecRequest,
        timeout: Duration,
    ) -> CoreResult<i32> {
        let args = build_wsb_exec_args(sandbox_id, request)?;
        let mut child = spawn_command(self.base_command().args(&args), "exec", true)?;
        let output = wait_command(&mut child, "exec", Some(timeout))?;
        parse_wsb_exec_output(&output)
    }

    fn exec_system_setup(&self, sandbox_id: &str, request: &SandboxExecRequest) -> CoreResult<i32> {
        let args = build_wsb_exec_args(sandbox_id, request)?;
        let output = run_short_command(
            self.base_command().args(&args),
            "system-setup",
            SYSTEM_SETUP_TIMEOUT,
            true,
        )?;
        parse_wsb_exec_output(&output)
    }

    fn share(&self, sandbox_id: &str, folder: &MappedFolderSpec) -> CoreResult<()> {
        let args = build_wsb_share_args(sandbox_id, folder)?;
        let output = run_short_command(
            self.base_command().args(&args),
            "share",
            CONTROL_TIMEOUT,
            true,
        )?;

        // ADR-0002：share 成功时 stdout 为空字符串，仅检查进程退出码 == 0
        if output.status.code() == Some(0) {
            Ok(())
        } else {
            Err(CoreError::SandboxProvider {
                operation: "share",
                exit_code: output.status.code(),
                message: summarize_process_failure(&output),
            })
        }
    }

    fn list(&self) -> CoreResult<Vec<String>> {
        self.list_with_timeout(CONTROL_TIMEOUT)
    }

    fn stop(&self, sandbox_id: &str) -> CoreResult<()> {
        validate_non_empty_sandbox_id("stop", sandbox_id)?;
        let output = run_short_command(
            self.base_command()
                .args(["stop", "--id", sandbox_id, "--raw"]),
            "stop",
            CONTROL_TIMEOUT,
            true,
        )?;

        if !output.status.success() {
            return Err(CoreError::SandboxProvider {
                operation: "stop",
                exit_code: output.status.code(),
                message: summarize_process_failure(&output),
            });
        }
        confirm_sandbox_stopped(sandbox_id, STOP_CONFIRM_TIMEOUT, |remaining| {
            self.list_with_timeout(remaining.min(CONTROL_TIMEOUT))
        })
    }
}

fn run_short_command(
    command: &mut Command,
    operation: &'static str,
    timeout: Duration,
    capture: bool,
) -> CoreResult<Output> {
    let mut child = spawn_command(command, operation, capture)?;
    wait_short_command(&mut child, operation, timeout)
}

fn spawn_command(
    command: &mut Command,
    operation: &'static str,
    capture: bool,
) -> CoreResult<Child> {
    let output_stream = || {
        if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        }
    };
    command
        .stdout(output_stream())
        .stderr(output_stream())
        .spawn()
        .map_err(|e| CoreError::SandboxProvider {
            operation,
            exit_code: None,
            message: format!("调用 wsb {operation} 失败：{e}"),
        })
}

pub(crate) fn confirm_failed_start(
    provider: &dyn SandboxProvider,
    existing_ids: Vec<String>,
    result: CoreResult<String>,
) -> CoreResult<String> {
    let err = match result {
        Ok(id) if !existing_ids.iter().any(|old| same_sandbox_id(old, &id)) => return Ok(id),
        Ok(id) => CoreError::SandboxProvider {
            operation: "start",
            exit_code: Some(0),
            message: format!("wsb start 返回了启动前已存在的沙盒实例 [{id}]"),
        },
        Err(err) => err,
    };
    let mut candidate_ids = None;
    match recover_unknown_start(provider, &existing_ids, &mut candidate_ids, None) {
        Ok(()) => Err(err),
        Err(recovery) => Err(CoreError::SandboxStartUnconfirmed {
            existing_ids,
            candidate_ids,
            message: format!("{err}；{recovery}"),
        }),
    }
}

fn wait_short_command(
    child: &mut Child,
    operation: &'static str,
    timeout: Duration,
) -> CoreResult<Output> {
    wait_command(child, operation, Some(timeout))
}

fn wait_command(
    child: &mut Child,
    operation: &'static str,
    timeout: Option<Duration>,
) -> CoreResult<Output> {
    wait_command_until(child, operation, timeout, &mut || false)
}

fn wait_command_until(
    child: &mut Child,
    operation: &'static str,
    timeout: Option<Duration>,
    confirmed_gone: &mut dyn FnMut() -> bool,
) -> CoreResult<Output> {
    let deadline = timeout.map(|limit| Instant::now() + limit);
    let protocol = !matches!(operation, "share" | "stop");
    let mut message = match collect_command_output(child, deadline, protocol, confirmed_gone) {
        Ok(Some((output, exceeded))) => {
            if exceeded {
                return Err(protocol_limit_error(operation, output.status.code()));
            }
            return Ok(output);
        }
        Ok(None) if timeout.is_none() => "沙盒已确认销毁，外部执行命令未在宽限期内退出".into(),
        Ok(None) => format!(
            "wsb {operation} 命令超时（时限 {} 秒）",
            timeout.expect("仅限时命令会超时").as_secs_f64()
        ),
        Err(e) => format!("等待 wsb {operation} 或读取输出失败：{e}"),
    };

    if let Err(e) = terminate_and_reap_child(child, CHILD_REAP_TIMEOUT) {
        message.push_str(&format!("；{e}"));
    }
    Err(CoreError::SandboxProvider {
        operation,
        exit_code: None,
        message,
    })
}

fn terminate_and_reap_child(child: &mut Child, reap_timeout: Duration) -> Result<(), String> {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return Ok(());
    }
    if let Err(e) = child.kill() {
        // 子进程可能在检查和终止之间自行退出。
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }
        return Err(format!("强制终止子进程失败：{e}"));
    }

    // Windows 的强制终止是异步的，不能卡住上层沙盒清理。
    let deadline = Instant::now() + reap_timeout;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(e) => return Err(format!("强制终止后无法确认子进程退出：{e}")),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(PROCESS_POLL_INTERVAL.min(remaining));
    }
    Err(format!(
        "已发送强制终止，但未在回收时限（{reap_timeout:?}）内确认子进程退出，已停止阻塞等待并交由上层回收沙盒"
    ))
}

fn protocol_limit_error(operation: &'static str, exit_code: Option<i32>) -> CoreError {
    CoreError::SandboxProvider {
        operation,
        exit_code,
        message: format!(
            "wsb {operation} 的 JSON 协议输出超过 {MAX_PROTOCOL_BYTES} 字节上限，已拒绝解析"
        ),
    }
}

/// 每次只保留预算内的末段，超过预算也继续读取，避免子进程阻塞在满管道上。
struct PipeBuffer {
    bytes: VecDeque<u8>,
    limit: usize,
    truncated: bool,
}

impl PipeBuffer {
    fn new(limit: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            limit,
            truncated: false,
        }
    }

    fn append(&mut self, chunk: &[u8]) {
        let excess = (self.bytes.len() + chunk.len()).saturating_sub(self.limit);
        if excess != 0 {
            self.truncated = true;
            self.bytes.drain(..excess.min(self.bytes.len()));
        }
        self.bytes
            .extend(&chunk[chunk.len().saturating_sub(self.limit)..]);
    }

    fn finish(mut self, protocol: bool) -> Vec<u8> {
        if self.truncated && !protocol {
            self.bytes.drain(..TRUNCATION_MARK.len());
            for byte in TRUNCATION_MARK.bytes().rev() {
                self.bytes.push_front(byte);
            }
        }
        self.bytes.into()
    }
}

fn collect_command_output(
    child: &mut Child,
    mut deadline: Option<Instant>,
    protocol: bool,
    confirmed_gone: &mut dyn FnMut() -> bool,
) -> io::Result<Option<(Output, bool)>> {
    let mut stdout = PipeBuffer::new(if protocol {
        MAX_PROTOCOL_BYTES
    } else {
        MAX_DIAGNOSTIC_BYTES
    });
    let mut stderr = PipeBuffer::new(MAX_DIAGNOSTIC_BYTES);
    while deadline.is_none_or(|end| Instant::now() < end) {
        let status = child.try_wait()?;
        if status.is_none() && deadline.is_none() && confirmed_gone() {
            deadline = Some(Instant::now() + Duration::from_millis(250));
        }
        let read_stdout = drain_available(child.stdout.as_mut(), &mut stdout)?;
        let read_stderr = drain_available(child.stderr.as_mut(), &mut stderr)?;
        if !read_stdout && !read_stderr {
            if let Some(status) = status {
                let exceeded = protocol && stdout.truncated;
                return Ok(Some((
                    Output {
                        status,
                        stdout: stdout.finish(protocol),
                        stderr: stderr.finish(false),
                    },
                    exceeded,
                )));
            }
            thread::sleep(deadline.map_or(PROCESS_POLL_INTERVAL, |end| {
                PROCESS_POLL_INTERVAL.min(end.saturating_duration_since(Instant::now()))
            }));
        }
    }
    Ok(None)
}

#[allow(unsafe_code)]
fn drain_available(
    pipe: Option<&mut (impl Read + AsRawHandle)>,
    output: &mut PipeBuffer,
) -> io::Result<bool> {
    let Some(pipe) = pipe else {
        return Ok(false);
    };
    let mut available = 0;
    // SAFETY: 子进程输出管道句柄有效，本线程是唯一读取者，available 是有效的输出指针。
    match unsafe {
        PeekNamedPipe(
            HANDLE(pipe.as_raw_handle()),
            None,
            0,
            None,
            Some(&mut available),
            None,
        )
    } {
        Ok(()) => {}
        Err(e) if e.code() == HRESULT::from_win32(ERROR_BROKEN_PIPE.0) => return Ok(false),
        Err(e) => return Err(io::Error::other(e)),
    }

    // 只读取已缓冲的字节，后代进程即使继承了写句柄也不会阻塞等待 EOF。
    if available == 0 {
        return Ok(false);
    }
    let mut buf = [0; 8192];
    let count = (available as usize).min(buf.len());
    let read = pipe.read(&mut buf[..count])?;
    output.append(&buf[..read]);
    Ok(read != 0)
}

fn confirm_sandbox_stopped(
    sandbox_id: &str,
    timeout: Duration,
    mut list: impl FnMut(Duration) -> CoreResult<Vec<String>>,
) -> CoreResult<()> {
    let deadline = Instant::now() + timeout;
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let ids = list(remaining)?;
        if !ids.iter().any(|id| same_sandbox_id(id, sandbox_id)) {
            return Ok(());
        }
        thread::sleep(STOP_POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    Err(CoreError::SandboxProvider {
        operation: "stop",
        exit_code: None,
        message: format!("停止确认超时（{timeout:?}）：实例 [{sandbox_id}] 仍在活动列表中"),
    })
}

/// 构造 `wsb exec` 命令行参数序列（公开供单元测试核验参数顺序与工作目录开关）。
pub fn build_wsb_exec_args(
    sandbox_id: &str,
    request: &SandboxExecRequest,
) -> CoreResult<Vec<String>> {
    validate_non_empty_sandbox_id("exec", sandbox_id)?;
    if request.command.trim().is_empty() {
        return Err(CoreError::InvalidArgument {
            field: "request.command",
            reason: "沙盒内执行命令不能为空".to_string(),
        });
    }

    let mut args = vec![
        "exec".to_string(),
        "--id".to_string(),
        sandbox_id.to_string(),
        "-r".to_string(),
        request.run_as.as_wsb_arg().to_string(),
        "-c".to_string(),
        request.command.clone(),
    ];

    if let Some(wd) = &request.working_directory {
        let trimmed = wd.trim();
        if !trimmed.is_empty() {
            args.push("-d".to_string());
            args.push(trimmed.to_string());
        }
    }

    args.push("--raw".to_string());
    Ok(args)
}

/// 校验挂载安全性并构造 `wsb share` 命令行参数序列。
pub fn build_wsb_share_args(
    sandbox_id: &str,
    folder: &MappedFolderSpec,
) -> CoreResult<Vec<String>> {
    validate_non_empty_sandbox_id("share", sandbox_id)?;
    let norm_sandbox = validate_mapped_folder(folder)?;

    let mut args = vec![
        "share".to_string(),
        "--id".to_string(),
        sandbox_id.to_string(),
        "-f".to_string(),
        folder.host_folder.to_string_lossy().into_owned(),
        "-s".to_string(),
        norm_sandbox.to_string_lossy().into_owned(),
    ];
    if !folder.read_only {
        args.push("-w".to_string());
    }
    args.push("--raw".to_string());
    Ok(args)
}

fn parse_and_normalize_wsb_guid(operation: &'static str, raw: &str) -> CoreResult<String> {
    uuid::Uuid::try_parse(raw.trim())
        .map(|id| id.hyphenated().to_string())
        .map_err(|_| CoreError::SandboxProvider {
            operation,
            exit_code: Some(0),
            message: format!("wsb {operation} 返回了无效的沙盒实例 GUID，无法确认实例状态"),
        })
}

// 反序列化错误可能带回整段异常字段，诊断只保留错误类别和位置。
fn protocol_parse_error(operation: &'static str, error: serde_json::Error) -> CoreError {
    use serde_json::error::Category;
    let reason = match error.classify() {
        Category::Io => "读取失败",
        Category::Syntax => "语法错误",
        Category::Data => "字段或类型不符合协议",
        Category::Eof => "数据不完整",
    };
    CoreError::SandboxProvider {
        operation,
        exit_code: Some(0),
        message: format!(
            "解析 wsb {operation} 的 JSON 输出失败：{reason}（第 {} 行，第 {} 列）",
            error.line(),
            error.column()
        ),
    }
}

/// 解析 `wsb start --config <xml> --raw` 进程输出。
pub fn parse_wsb_start_output(output: &Output) -> CoreResult<String> {
    if output.stdout.len() > MAX_PROTOCOL_BYTES {
        return Err(protocol_limit_error("start", output.status.code()));
    }
    if output.status.code() != Some(0) {
        return Err(CoreError::SandboxProvider {
            operation: "start",
            exit_code: output.status.code(),
            message: summarize_process_failure(output),
        });
    }

    let parsed: WsbRawStartOutput =
        serde_json::from_slice(&output.stdout).map_err(|e| protocol_parse_error("start", e))?;

    parse_and_normalize_wsb_guid("start", &parsed.id)
}

/// 解析 `wsb exec ... --raw` 进程输出，专门归一化 `WSB_ERR_NO_SUCH_LOGON_SESSION`（`-2147023584`）。
pub fn parse_wsb_exec_output(output: &Output) -> CoreResult<i32> {
    if output.stdout.len() > MAX_PROTOCOL_BYTES {
        return Err(protocol_limit_error("exec", output.status.code()));
    }
    let host_code = output.status.code();
    if host_code != Some(0) {
        let msg = summarize_process_failure(output);
        let lower_msg = msg.to_ascii_lowercase();
        let effective_code = if host_code == Some(WSB_ERR_NO_SUCH_LOGON_SESSION)
            || lower_msg.contains("80070520")
            || lower_msg.contains("-2147023584")
        {
            Some(WSB_ERR_NO_SUCH_LOGON_SESSION)
        } else {
            host_code
        };

        return Err(CoreError::SandboxProvider {
            operation: "exec",
            exit_code: effective_code,
            message: msg,
        });
    }

    if output.stdout.trim_ascii_start().first() != Some(&b'{') {
        return Err(CoreError::SandboxProvider {
            operation: "exec",
            exit_code: host_code,
            message: "wsb exec --raw 未返回有效的 JSON 对象".to_string(),
        });
    }
    let parsed: WsbRawExecOutput =
        serde_json::from_slice(&output.stdout).map_err(|e| protocol_parse_error("exec", e))?;
    Ok(parsed.exit_code)
}

/// 解析 `wsb list --raw` 进程输出。
pub fn parse_wsb_list_output(output: &Output) -> CoreResult<Vec<String>> {
    if output.stdout.len() > MAX_PROTOCOL_BYTES {
        return Err(protocol_limit_error("list", output.status.code()));
    }
    if output.status.code() != Some(0) {
        return Err(CoreError::SandboxProvider {
            operation: "list",
            exit_code: output.status.code(),
            message: summarize_process_failure(output),
        });
    }

    let first = output
        .stdout
        .iter()
        .find(|byte| !byte.is_ascii_whitespace());
    if first != Some(&b'{') {
        return Err(CoreError::SandboxProvider {
            operation: "list",
            exit_code: output.status.code(),
            message: if first.is_none() {
                "wsb list --raw 的 stdout 为空，无法确认实例状态".to_string()
            } else {
                "wsb list --raw 未返回有效的 JSON 对象".to_string()
            },
        });
    }

    let invalid_list = |err| protocol_parse_error("list", err);
    let parsed: WsbRawListOutput = serde_json::from_slice(&output.stdout).map_err(invalid_list)?;
    // Serde 也接受以数组表示的结构体。仅对象条目符合 CLI 的实例列表契约。
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(invalid_list)?;
    if json["WindowsSandboxEnvironments"]
        .as_array()
        .is_none_or(|entries| entries.iter().any(|entry| !entry.is_object()))
    {
        return Err(CoreError::SandboxProvider {
            operation: "list",
            exit_code: output.status.code(),
            message: "wsb list --raw 的实例列表含非对象条目".to_string(),
        });
    }
    parsed
        .windows_sandbox_environments
        .into_iter()
        .map(|entry| parse_and_normalize_wsb_guid("list", &entry.id))
        .collect()
}

fn validate_non_empty_sandbox_id(operation: &'static str, sandbox_id: &str) -> CoreResult<()> {
    let trimmed = sandbox_id.trim();
    if trimmed.is_empty() {
        return Err(CoreError::SandboxProvider {
            operation,
            exit_code: None,
            message: "沙盒实例 ID 不能为空".to_string(),
        });
    }
    Ok(())
}

fn diagnostic_tail(bytes: &[u8], limit: usize) -> String {
    // 先限量再解码，非法字节产生的替代字符也计入最终消息预算。
    let tail = String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(limit)..]);
    if bytes.len() > limit || tail.len() > limit {
        let start =
            tail.ceil_char_boundary(tail.len().saturating_sub(limit - TRUNCATION_MARK.len()));
        format!("{TRUNCATION_MARK}{}", &tail[start..])
    } else {
        tail.trim().into()
    }
}

fn summarize_process_failure(output: &Output) -> String {
    let stderr = diagnostic_tail(&output.stderr, MAX_DIAGNOSTIC_BYTES);
    let stdout = diagnostic_tail(&output.stdout, MAX_DIAGNOSTIC_BYTES);
    match (stderr.is_empty(), stdout.is_empty()) {
        (false, false) => {
            let per_stream = (MAX_DIAGNOSTIC_BYTES - "标准错误：。标准输出：".len()) / 2;
            format!(
                "标准错误：{}。标准输出：{}",
                diagnostic_tail(stderr.as_bytes(), per_stream),
                diagnostic_tail(stdout.as_bytes(), per_stream)
            )
        }
        (false, true) => stderr,
        (true, false) => stdout,
        (true, true) => "wsb.exe 未输出错误详情".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::windows::process::ExitStatusExt;
    use std::process::ExitStatus;

    const TARGET: &str = "abcd1234-0001-4abc-8123-0123456789ab";
    const BRACED: &str = " {ABCD1234-0001-4ABC-8123-0123456789AB} ";
    const ACTIVE: &[u8] = br#"{"WindowsSandboxEnvironments":[
        {"Id":"{ABCD1234-0001-4ABC-8123-0123456789AB}"},
        {"Id":"abcd1234-0001-4abc-8123-0123456789ac"}]}"#;
    const OTHER: &[u8] =
        br#"{"WindowsSandboxEnvironments":[{"Id":"abcd1234-0001-4abc-8123-0123456789ac"}]}"#;
    const EMPTY: &[u8] = br#"{"WindowsSandboxEnvironments":[]}"#;

    #[test]
    fn start_xml_omits_memory_tag_for_legacy_configs() {
        let config: SandboxStartConfig =
            serde_json::from_str(r#"{"policy":{},"mappedFolders":[]}"#).unwrap();
        assert_eq!(config.memory_mb, None);
        assert_eq!(config.policy, galvault_core::SandboxPolicy::default());
        let xml = build_wsb_inline_xml(&config).unwrap();
        assert!(!xml.contains("MemoryInMB"));
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
    }

    #[test]
    fn start_xml_includes_an_explicit_memory_quota() {
        let config = SandboxStartConfig {
            memory_mb: Some(4096),
            ..SandboxStartConfig::default()
        };
        let xml = build_wsb_inline_xml(&config).unwrap();
        assert_eq!(xml.matches("<MemoryInMB>4096</MemoryInMB>").count(), 1);
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
    }

    #[test]
    fn start_rejects_out_of_range_memory_before_invoking_the_cli() {
        let provider = WsbProvider::with_binary("galvault-nonexistent-wsb-test.exe");
        for mb in [1024, 131072] {
            let config = SandboxStartConfig {
                memory_mb: Some(mb),
                ..SandboxStartConfig::default()
            };
            let error = provider.start(&config).unwrap_err();
            assert!(matches!(
                &error,
                CoreError::InvalidArgument {
                    field: "memory_mb",
                    ..
                }
            ));
            let message = error.to_string();
            assert!(
                message.contains("2048")
                    && message.contains("65536")
                    && message.contains(&mb.to_string())
            );
        }
    }
    const CHILD_MODE: &str = "GALVAULT_TEST_SHORT_COMMAND_CHILD_MODE";

    #[test]
    fn short_command_child_fixture() {
        match std::env::var(CHILD_MODE).as_deref() {
            Ok("wait") => thread::sleep(Duration::from_secs(30)),
            Ok("write") => {
                io::stdout().lock().write_all(&vec![b'o'; 131_072]).unwrap();
                io::stderr().lock().write_all(&vec![b'e'; 131_072]).unwrap();
                io::stderr().lock().write_all(b"-end").unwrap();
            }
            Ok("overflow") => {
                io::stdout()
                    .lock()
                    .write_all(&vec![b'x'; MAX_PROTOCOL_BYTES + 131_072])
                    .unwrap();
                io::stderr().lock().write_all(&vec![b'e'; 131_072]).unwrap();
            }
            _ => {}
        }
    }

    fn child_command(mode: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "wsb_provider::tests::short_command_child_fixture",
                "--nocapture",
            ])
            .env(CHILD_MODE, mode)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        command
    }

    #[test]
    fn short_command_timeout_kills_and_reaps_child() {
        let mut child = child_command("wait")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let error = wait_short_command(&mut child, "fixture", Duration::from_millis(150))
            .unwrap_err()
            .to_string();
        assert!(error.contains("命令超时"), "{error}");
        assert!(!error.contains("回收时限"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!child.try_wait().unwrap().expect("子进程应已回收").success());
    }

    #[test]
    fn hung_import_or_patch_exec_reaps_child_only_after_confirmed_destruction() {
        let mut child = spawn_command(&mut child_command("wait"), "exec", true).unwrap();
        let started = Instant::now();
        let error = wait_command_until(&mut child, "exec", None, &mut || {
            started.elapsed() >= Duration::from_millis(100)
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("确认销毁"), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(350));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(!child.try_wait().unwrap().unwrap().success());
    }

    #[test]
    fn child_reap_deadline_returns_without_blocking() {
        let mut child = spawn_command(&mut child_command("wait"), "fixture", false).unwrap();
        // 零预算使强制终止后的确认窗口确定过期，不依赖系统终止进程的速度。
        let started = Instant::now();
        let error = terminate_and_reap_child(&mut child, Duration::ZERO).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(error.contains("已发送强制终止") && error.contains("交由上层回收沙盒"));
        let output = wait_short_command(&mut child, "fixture", CHILD_REAP_TIMEOUT).unwrap();
        assert!(!output.status.success());
    }

    #[test]
    fn short_command_drains_both_pipes_beyond_buffer_capacity() {
        let output = run_short_command(
            &mut child_command("write"),
            "fixture",
            Duration::from_secs(10),
            true,
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stderr.len(), MAX_DIAGNOSTIC_BYTES);
        assert!(output.stderr.starts_with(TRUNCATION_MARK.as_bytes()));
        assert!(output.stderr.ends_with(b"-end"));
        let summary = summarize_process_failure(&output);
        assert!(summary.len() <= MAX_DIAGNOSTIC_BYTES);
        assert!(summary.contains(TRUNCATION_MARK) && summary.contains("-end"));
        assert!(
            output
                .stdout
                .windows(131_072)
                .any(|chunk| chunk.iter().all(|&b| b == b'o'))
        );
    }

    #[test]
    fn oversized_protocol_is_drained_then_rejected_even_for_unlimited_sessions() {
        for timeout in [Some(Duration::from_secs(20)), None] {
            let mut child = spawn_command(&mut child_command("overflow"), "exec", true).unwrap();
            let err = wait_command(&mut child, "exec", timeout)
                .unwrap_err()
                .to_string();
            assert!(err.contains("JSON 协议输出超过"), "{err}");
            assert!(child.try_wait().unwrap().unwrap().success());
        }
        let mut output = list_output(0, br#"{"ExitCode":0}"#);
        output.stdout.resize(MAX_PROTOCOL_BYTES, b' ');
        assert_eq!(parse_wsb_exec_output(&output).unwrap(), 0);
        output.stdout.push(b' ');
        assert!(parse_wsb_exec_output(&output).is_err());
        let summary = diagnostic_tail(&vec![0xff; MAX_DIAGNOSTIC_BYTES], MAX_DIAGNOSTIC_BYTES);
        assert!(summary.len() <= MAX_DIAGNOSTIC_BYTES && summary.starts_with(TRUNCATION_MARK));
    }

    #[test]
    fn protocol_parse_error_does_not_echo_an_oversized_field() {
        let raw = serde_json::to_vec(
            &serde_json::json!({"ExitCode": "x".repeat(2 * MAX_DIAGNOSTIC_BYTES)}),
        )
        .unwrap();
        let error = parse_wsb_exec_output(&list_output(0, &raw))
            .unwrap_err()
            .to_string();
        assert!(error.contains("不符合协议") && error.len() < MAX_DIAGNOSTIC_BYTES);
    }

    fn list_output(code: u32, stdout: &[u8]) -> Output {
        Output {
            status: ExitStatus::from_raw(code),
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn exec_requires_a_json_object_instead_of_a_positional_array() {
        let error = parse_wsb_exec_output(&list_output(0, b"[0]")).unwrap_err();
        assert!(error.to_string().contains("JSON 对象"));
        assert!(parse_wsb_exec_output(&list_output(0, b" \r\n[0]")).is_err());
        let valid = list_output(0, b" \r\n{\"ExitCode\":0}");
        assert_eq!(parse_wsb_exec_output(&valid).unwrap(), 0);
    }

    #[test]
    fn start_and_list_normalize_guid_formats() {
        for id in [BRACED, TARGET] {
            let start = serde_json::json!({"Id": id}).to_string();
            let list = serde_json::json!({"WindowsSandboxEnvironments": [{"Id": id}]}).to_string();
            assert_eq!(
                parse_wsb_start_output(&list_output(0, start.as_bytes())).unwrap(),
                TARGET
            );
            assert_eq!(
                parse_wsb_list_output(&list_output(0, list.as_bytes())).unwrap(),
                [TARGET]
            );
        }
    }

    #[test]
    fn invalid_id_invalidates_the_whole_list_and_stop_confirmation() {
        for invalid in ["", "  ", "mock-sb-001", "{broken}"] {
            let list = serde_json::json!({"WindowsSandboxEnvironments": [
                {"Id": "abcd1234-0001-4abc-8123-0123456789ac"}, {"Id": invalid}
            ]})
            .to_string();
            let output = list_output(0, list.as_bytes());
            let parse = || parse_wsb_list_output(&output);
            for result in [
                parse().map(|_| ()),
                confirm_sandbox_stopped(TARGET, Duration::from_secs(1), |_| parse()),
            ] {
                assert!(matches!(
                    result,
                    Err(CoreError::SandboxProvider {
                        operation: "list",
                        ..
                    })
                ));
            }
        }
    }

    #[test]
    fn list_requires_a_valid_explicit_instance_list() {
        for invalid in [
            &b""[..],
            b" \r\n",
            b"{bad JSON",
            b"{\"WindowsSandboxEnvironments\":[]} unexpected",
            b"{}",
            b"[[]]",
            b"{\"WindowsSandboxEnvironments\":null}",
            br#"{"WindowsSandboxEnvironments":[["abcd1234-0001-4abc-8123-0123456789ac"]]}"#,
            br#"{"WindowsSandboxEnvironments":[],"WindowsSandboxEnvironments":[{"Id":"abcd1234-0001-4abc-8123-0123456789ab"}]}"#,
            b"{\"WindowsSandboxEnvironments\":[{\"Id\":\" \"}]}",
        ] {
            assert!(
                parse_wsb_list_output(&list_output(0, invalid)).is_err(),
                "{invalid:?}"
            );
        }
        assert!(parse_wsb_list_output(&list_output(2, EMPTY)).is_err());
        assert!(
            parse_wsb_list_output(&list_output(0, EMPTY))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn stop_confirms_the_target_disappeared_even_if_others_remain() {
        let mut replies = [ACTIVE, ACTIVE, OTHER].into_iter();
        confirm_sandbox_stopped(BRACED, Duration::from_secs(2), |_| {
            parse_wsb_list_output(&list_output(0, replies.next().unwrap()))
        })
        .unwrap();
        assert_eq!(replies.len(), 0);
    }

    #[test]
    fn stop_errors_when_target_remains_or_list_fails() {
        let error = confirm_sandbox_stopped(TARGET, Duration::from_millis(20), |_| {
            parse_wsb_list_output(&list_output(0, ACTIVE))
        })
        .unwrap_err();
        assert!(error.to_string().contains("仍在活动列表中"));

        for (code, stdout) in [(2, EMPTY), (0, &b""[..]), (0, &b"{bad JSON"[..])] {
            let error = confirm_sandbox_stopped(TARGET, Duration::from_secs(1), |_| {
                parse_wsb_list_output(&list_output(code, stdout))
            })
            .unwrap_err();
            assert!(error.to_string().contains("list"), "{error}");
        }
        let error = confirm_sandbox_stopped(TARGET, Duration::from_secs(1), |_| {
            Err(CoreError::SandboxProvider {
                operation: "list",
                exit_code: None,
                message: "命令超时".to_string(),
            })
        })
        .unwrap_err();
        assert!(error.to_string().contains("命令超时"));
    }
}
