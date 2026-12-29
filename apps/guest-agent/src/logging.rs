//! 沙盒内运行诊断日志记录器（追加写入 `C:\GalVault\Profile\agent_debug.log`）。
//!
//! 由于 `wsb exec` 不转发沙盒内进程的 `stdout/stderr`，所有关键步骤耗时与异常原因
//! 统一追加落盘至 `agent_debug.log`，便于宿主机排障审计。

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use galvault_core::AgentPhase;

/// 获取当前 UTC 毫秒级时间戳。
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 获取当前 UTC RFC3339 时间戳字符串（例如 `2026-11-29T03:05:12.345Z`，零外部依赖）。
pub fn now_rfc3339_utc() -> String {
    format_epoch_ms_rfc3339(now_epoch_ms())
}

/// 将 UTC 毫秒级时间戳格式化为 RFC3339 字符串。
pub fn format_epoch_ms_rfc3339(epoch_ms: u64) -> String {
    let total_secs = epoch_ms / 1000;
    let ms = epoch_ms % 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil-from-days 算法（精确公历换算，无第三方时间库依赖）
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        year, month, day, hour, minute, second, ms
    )
}

/// 轻量级追加文件日志器。
#[derive(Debug, Clone)]
pub struct DebugLogger {
    log_path: PathBuf,
    phase_label: &'static str,
    pid: u32,
}

impl DebugLogger {
    /// 创建绑定到指定日志文件与执行阶段的日志记录器。
    pub fn new(log_path: impl Into<PathBuf>, phase: Option<AgentPhase>) -> Self {
        let phase_label = match phase {
            Some(AgentPhase::SystemSetup) => "system-setup",
            Some(AgentPhase::LaunchGame) => "launch-game",
            Some(AgentPhase::FlushNow) => "flush-now",
            None => "bootstrap",
        };
        Self {
            log_path: log_path.into(),
            phase_label,
            pid: std::process::id(),
        }
    }

    /// 返回日志文件路径。
    pub fn path(&self) -> &Path {
        &self.log_path
    }

    /// 记录普通运行信息。
    pub fn info(&self, message: impl AsRef<str>) {
        self.write_line("INFO", message.as_ref());
    }

    /// 记录非致命告警信息。
    pub fn warn(&self, message: impl AsRef<str>) {
        self.write_line("WARN", message.as_ref());
    }

    /// 记录严重错误信息。
    pub fn error(&self, message: impl AsRef<str>) {
        self.write_line("ERROR", message.as_ref());
    }

    fn write_line(&self, level: &str, message: &str) {
        if galvault_core::ensure_no_reparse_points_in_path(&self.log_path).is_err() {
            return;
        }
        if let Some(parent) = self.log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let line = format!(
            "[{}] [{}] [PID={}] {}: {}\r\n",
            now_epoch_ms(),
            self.phase_label,
            self.pid,
            level,
            message
        );
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
}
