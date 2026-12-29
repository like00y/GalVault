//! 状态回执（`agent_status.json`）与双路刷盘确认回执（`flush_ack.json`）构造及原子持久化封装。
//!
//! - `agent_status.json` 严格由主代理（`system-setup` / `launch-game`）独占写入；
//! - `flush_ack.json` 由双路刷盘（主代理信号响应与兜底 `flush-now`）独立原子写入，绝不覆盖主代理终态。

use std::path::Path;
use std::time::Instant;

use galvault_core::{
    AgentLifecycleState, AgentPhase, AgentStatusReceipt, FlushAck, MAX_AGENT_STATUS_BYTES,
    RunDiagnosticsSummary, RuntimeModuleId, RuntimeSetupDiagnostic, RuntimeSetupStatus,
    ensure_no_reparse_points_in_path,
};

use crate::logging::{now_epoch_ms, now_rfc3339_utc};
use crate::paths::write_bytes_atomic;

/// 主代理响应 `flush_now.signal` 时写入 `FlushAck.source` 的来源标识。
pub use galvault_core::protocol::FLUSH_SOURCE_MAIN_AGENT;

/// 主代理信号路径的注册表刷盘回执，AppData 尚未确认。
pub const FLUSH_SOURCE_SIGNAL_REGISTRY: &str = "signal-registry";

/// 兜底 `--phase flush-now` 子命令写入 `FlushAck.source` 的来源标识。
pub const FLUSH_SOURCE_FLUSH_NOW: &str = "flush-now";

/// 创建处于初始化状态的回执对象。
pub fn new_receipt(
    session_nonce: &str,
    phase: AgentPhase,
    started_at_ms: u64,
) -> AgentStatusReceipt {
    AgentStatusReceipt {
        session_nonce: session_nonce.to_string(),
        phase,
        state: AgentLifecycleState::Initializing,
        game_pid: None,
        exit_code: None,
        started_at_ms,
        updated_at_ms: started_at_ms,
        finished_at_ms: None,
        synced_registry_keys: Vec::new(),
        migrated_appdata_dirs: Vec::new(),
        candidate_executables: Vec::new(),
        message: None,
        diagnostics: Some(RunDiagnosticsSummary::default()),
    }
}

pub fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

pub fn record_runtime_result(
    summary: &mut RunDiagnosticsSummary,
    component: RuntimeModuleId,
    status: RuntimeSetupStatus,
    detail: &str,
    started: Instant,
) {
    let elapsed_ms = elapsed_ms(started);
    let entry = if let Some(entry) = summary
        .runtime_results
        .iter_mut()
        .find(|entry| entry.component == Some(component))
    {
        entry
    } else {
        summary
            .runtime_results
            .push(RuntimeSetupDiagnostic::default());
        summary.runtime_results.last_mut().unwrap()
    };
    entry.component = Some(component);
    entry.status = Some(status);
    entry.detail = Some(detail.chars().take(80).collect());
    entry.elapsed_ms = entry.elapsed_ms.saturating_add(elapsed_ms);
}

/// 将 `AgentStatusReceipt` 序列化为 UTF-8 JSON 并通过唯一 `.tmp` + `sync_all` + `rename` 原子写入。
pub fn write_status_receipt_atomic(
    status_path: &Path,
    receipt: &mut AgentStatusReceipt,
) -> Result<(), String> {
    receipt.updated_at_ms = now_epoch_ms();
    const COMPACT_TARGET_BYTES: usize = 64 * 1024;
    receipt.diagnostics.get_or_insert_default();
    let encode = |receipt: &AgentStatusReceipt| {
        serde_json::to_vec(receipt).map_err(|e| format!("序列化状态回执 JSON 失败：{e}"))
    };
    let mut bytes = encode(receipt)?;
    if bytes.len() >= COMPACT_TARGET_BYTES {
        // 保留终态、统计和候选排序，仅在回执膨胀时缩短路径明细。
        let mut compact = receipt.clone();
        if let Some(message) = &mut compact.message {
            *message = message.chars().take(512).collect();
        }
        for limit in [32, 16, 8, 4, 2, 1, 0] {
            compact.synced_registry_keys.truncate(limit);
            compact.migrated_appdata_dirs.truncate(limit);
            compact.candidate_executables.truncate(limit);
            bytes = encode(&compact)?;
            if bytes.len() < COMPACT_TARGET_BYTES {
                break;
            }
        }
    }
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_AGENT_STATUS_BYTES {
        return Err("状态回执超过宿主机 256 KiB 读取上限".to_string());
    }
    if let Some(parent) = status_path.parent() {
        ensure_no_reparse_points_in_path(parent).map_err(|e| e.to_string())?;
    }
    write_bytes_atomic(status_path, &bytes)
}

/// 构造 `FlushAck` 刷盘确认回执对象（自动填充当前 UTC RFC3339 时间戳）。
pub fn build_flush_ack(
    session_nonce: &str,
    token: &str,
    registry_exported: bool,
    synced_key_count: usize,
    source: &str,
    error: Option<String>,
) -> FlushAck {
    FlushAck {
        session_nonce: session_nonce.to_string(),
        token: token.to_string(),
        flushed_at: now_rfc3339_utc(),
        registry_exported,
        synced_key_count,
        source: Some(source.to_string()),
        error,
    }
}

/// 将 `FlushAck` 校验并序列化为 UTF-8 JSON，通过唯一临时文件原子写入 `flush_ack.json`。
pub fn write_flush_ack_atomic(ack_path: &Path, ack: &FlushAck) -> Result<(), String> {
    ack.validate()
        .map_err(|e| format!("刷盘确认回执 FlushAck 校验失败：{}", e))?;
    let mut bytes = serde_json::to_vec_pretty(ack)
        .map_err(|e| format!("序列化刷盘确认回执 JSON 失败：{}", e))?;
    bytes.push(b'\n');
    write_bytes_atomic(ack_path, &bytes)
}
