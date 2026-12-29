//! `HKCU\Software` 注册表基线采集、历史恢复门禁、跨进程命名互斥量串行化与增量差集 UTF-16LE 原子刷盘（严格对齐 `ADR-0002` 与 `P0-04`）。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use galvault_core::protocol::clean_registry_export_staging;
use galvault_core::{
    CoreError, FlushAck, MAX_AGENT_STATUS_BYTES, is_ignored_hkcu_software_key,
    is_ignored_wow6432_key, is_reparse_point_meta, read_json_limited, read_string_limited,
};
use serde::{Deserialize, Serialize};

use crate::logging::{DebugLogger, now_epoch_ms};
use crate::paths::{AgentPaths, next_unique_nonce, write_bytes_atomic};
use crate::status::{
    FLUSH_SOURCE_FLUSH_NOW, FLUSH_SOURCE_MAIN_AGENT, build_flush_ack, write_flush_ack_atomic,
};
use crate::win32::{NamedMutexGuard, enum_hkcu_subkeys, hidden_command, hkcu_subkey_exists};

const REG_HEADER_LINE: &str = "Windows Registry Editor Version 5.00";
const UTF16LE_BOM: u16 = 0xFEFF;
const ENTERBRAIN_ROOTS: [&str; 2] = [r"Software\Enterbrain", r"Software\Wow6432Node\Enterbrain"];

/// 默认跨进程注册表同步命名互斥量名称（仅在当前沙盒交互登录会话 `Local\` 命名空间内生效）。
pub const DEFAULT_REGISTRY_MUTEX_NAME: &str = r"Local\GalVaultGuestRegistrySyncMutex";

/// 获取注册表同步命名互斥量的默认等待超时，避免异常场景死等。
pub const DEFAULT_REGISTRY_MUTEX_TIMEOUT: Duration = Duration::from_secs(10);

/// `flush_now.signal` 信号文件限量读取字节上限（4 KiB，足以承载任意 UUID/令牌并防御恶意大文件）。
pub const MAX_FLUSH_SIGNAL_BYTES: u64 = 4 * 1024;

/// 底层注册表操作抽象（生产绑定真实 Win32 / `reg.exe`，单元测试可注入替身确保零污染宿主机注册表）。
pub trait RegistrySyncOps {
    fn enum_subkeys(&self, subkey_path: &str) -> Result<Vec<String>, String>;
    fn import_reg_file(&self, reg_file: &Path) -> Result<(), String>;
    /// 核验指定注册表键（如 `HKCU\Software\Leaf`）当前是否真实存在：
    /// - `Ok(true)`：子键存在；
    /// - `Ok(false)`：确证子键不存在（仅此情形允许在 `reg.exe export` 非零退出后安全跳过）；
    /// - `Err(_)`：核验过程本身失败（如权限受限）。
    fn reg_key_exists(&self, key_path: &str) -> Result<bool, String>;
    /// 将单个子键导出至 `part_path`：
    /// - `Ok(true)`：导出成功；
    /// - `Ok(false)`：`reg.exe export` 返回非零退出码（由上层结合 `reg_key_exists` 判定是否确已消失，否则中止刷盘）；
    /// - `Err(_)`：无法拉起 `reg.exe` 进程或发生致命导出错误。
    fn export_reg_key(
        &self,
        key_path: &str,
        part_path: &Path,
        logger: &DebugLogger,
    ) -> Result<bool, String>;
}

/// 生产环境真实 Win32 + `reg.exe` 注册表同步执行器。
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32RegistrySyncOps;

impl RegistrySyncOps for Win32RegistrySyncOps {
    fn enum_subkeys(&self, subkey_path: &str) -> Result<Vec<String>, String> {
        enum_hkcu_subkeys(subkey_path)
    }

    fn import_reg_file(&self, reg_file: &Path) -> Result<(), String> {
        let output = hidden_command("reg.exe")
            .arg("import")
            .arg(reg_file)
            .output()
            .map_err(|e| format!("启动 reg.exe import 失败：{}", e))?;

        if output.status.code() != Some(0) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            return Err(format!(
                "导入历史注册表 {:?} 失败（退出码 {:?}）：stdout={}, stderr={}",
                reg_file,
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            ));
        }
        Ok(())
    }

    fn reg_key_exists(&self, key_path: &str) -> Result<bool, String> {
        hkcu_subkey_exists(key_path)
    }

    fn export_reg_key(
        &self,
        key_path: &str,
        part_path: &Path,
        logger: &DebugLogger,
    ) -> Result<bool, String> {
        let output = hidden_command("reg.exe")
            .arg("export")
            .arg(key_path)
            .arg(part_path)
            .arg("/y")
            .output()
            .map_err(|e| format!("启动 reg.exe export [{}] 失败：{}", key_path, e))?;

        if output.status.code() != Some(0) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            logger.warn(format!(
                "reg.exe export [{}] 返回非零退出码 {:?}（stdout={}, stderr={}），将通过 RegOpenKeyExW 核验子键是否真实消失",
                key_path,
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            ));
            return Ok(false);
        }
        Ok(true)
    }
}

/// 导入历史注册表前采集的干净沙盒 `HKCU\Software` 基线快照。
///
/// 会同时原子持久化至 `C:\GalVault\Profile\Registry\baseline_keys.json`，
/// 供主代理信号响应与兜底 `--phase flush-now` 进程在获取命名互斥锁后共同校验。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryBaseline {
    /// 绑定本次会话只读 `launch_spec.json` 的唯一会话随机数（防旧会话残留基线抢跑）。
    #[serde(default)]
    pub session_nonce: String,
    /// 仅在本次会话历史 `game_hkcu.reg` 成功导入（或确认首次启动无历史文件）后置为 `true`。
    /// 在该标志为 `true` 前，任何刷盘路径严禁删除或覆写现有 `game_hkcu.reg`。
    #[serde(default)]
    pub history_imported: bool,
    pub captured_at_ms: u64,
    #[serde(default)]
    pub top_level_keys: Vec<String>,
    #[serde(default)]
    pub wow6432_keys: Vec<String>,
    /// RTP 注入可能先建好厂商根及 RGSS 容器，需记录它们下面的实际基线。
    #[serde(default)]
    pub enterbrain_keys: Vec<String>,
    /// 历史档案中明确出现的游戏子树，不包含厂商根或预置的运行库键。
    #[serde(default)]
    pub tracked_history_keys: Vec<String>,
    /// 历史厂商根的直属值不能通过单独导出游戏子树保存。
    #[serde(default)]
    pub tracked_history_vendor_roots_with_values: Vec<String>,
}

/// 一次受控刷盘（信号响应或 `flush-now`）的执行结果。
#[derive(Debug, Clone)]
pub struct FlushOutcome {
    pub ack: FlushAck,
    pub synced_keys: Vec<String>,
    /// 本次是否在互斥锁内幂等复用了同会话同令牌已成功的 `flush_ack.json`（未重复导出）。
    pub reused_existing_ack: bool,
}

/// 原子持久化注册表基线至 `baseline_keys.json`。
pub fn persist_baseline(baseline: &RegistryBaseline, baseline_file: &Path) -> Result<(), String> {
    write_bytes_atomic(baseline_file, &encode_baseline(baseline)?)
}

fn encode_baseline(baseline: &RegistryBaseline) -> Result<Vec<u8>, String> {
    let bytes =
        serde_json::to_vec(baseline).map_err(|e| format!("序列化注册表基线 JSON 失败：{}", e))?;
    if bytes.len() as u64 > MAX_AGENT_STATUS_BYTES {
        return Err(format!(
            "注册表基线编码后为 {} 字节，超过紧急刷盘读取上限 {MAX_AGENT_STATUS_BYTES} 字节，已中止初始化",
            bytes.len()
        ));
    }
    Ok(bytes)
}

#[test]
fn baseline_budget_includes_every_encoded_byte_and_preserves_previous_file() {
    let temp = crate::tests::TempSandboxDir::new("baseline-budget");
    let path = temp.path().join("baseline_keys.json");
    let mut baseline: RegistryBaseline = serde_json::from_str(r#"{"capturedAtMs":1,"sessionNonce":"测试","historyImported":true,"topLevelKeys":["转义\\键"]}"#).unwrap();
    let remaining = MAX_AGENT_STATUS_BYTES as usize - serde_json::to_vec(&baseline).unwrap().len();
    baseline.top_level_keys[0].push_str(&"a".repeat(remaining));
    persist_baseline(&baseline, &path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        MAX_AGENT_STATUS_BYTES
    );
    assert_eq!(load_persisted_baseline(&path).unwrap(), baseline);
    baseline.top_level_keys[0].push('b');
    let error = persist_baseline(&baseline, &path).unwrap_err();
    assert!(
        error.contains("超过紧急刷盘读取上限")
            && error.contains(&(MAX_AGENT_STATUS_BYTES + 1).to_string()),
        "{error}"
    );
    baseline.top_level_keys[0].pop();
    assert_eq!(load_persisted_baseline(&path).unwrap(), baseline);
}

/// 从磁盘限量加载已持久化的 `baseline_keys.json`（自动拒绝重解析点与超大恶意文件）。
pub fn load_persisted_baseline(baseline_file: &Path) -> Result<RegistryBaseline, String> {
    read_json_limited(
        baseline_file,
        MAX_AGENT_STATUS_BYTES,
        "读取并解析注册表基线文件 baseline_keys.json",
    )
    .map_err(|e| {
        format!(
            "读取注册表基线文件 {:?} 失败（请确认 launch-game 阶段已完成基线初始化）：{}",
            baseline_file, e
        )
    })
}

/// 严格校验基线是否满足当前会话可刷盘门禁：
/// 1. `baseline.session_nonce == expected_session_nonce`（拦截旧会话残留 `history_imported = true` 抢跑）；
/// 2. `baseline.history_imported == true`（拦截本次会话历史注册表导入完成前误删/覆写 `game_hkcu.reg`）。
pub fn verify_baseline_ready_for_session(
    baseline: &RegistryBaseline,
    expected_session_nonce: &str,
) -> Result<(), String> {
    if expected_session_nonce.trim().is_empty() {
        return Err("拒绝刷盘：当前会话 session_nonce 为空，已保护现有 game_hkcu.reg".to_string());
    }
    if baseline.session_nonce != expected_session_nonce {
        return Err(format!(
            "拒绝刷盘：注册表基线所属会话（{:?}）与当前只读启动清单会话（{:?}）不匹配，疑似旧会话残留基线，已保护现有 game_hkcu.reg",
            baseline.session_nonce, expected_session_nonce
        ));
    }
    if !baseline.history_imported {
        return Err(format!(
            "拒绝刷盘：当前会话（{:?}）历史注册表尚未导入完成（historyImported=false），已保护现有 game_hkcu.reg",
            expected_session_nonce
        ));
    }
    Ok(())
}

/// 在命名互斥锁保护下完成当前会话注册表初始化闭环：
/// 1. 采集干净基线并以 `history_imported = false` 原子落盘至 `baseline_keys.json`；
/// 2. 若历史 `game_hkcu.reg` 存在则导入恢复（仅将 `NotFound` 视作首次空注册表启动）；
/// 3. 若实际导入了历史注册表，调用 `on_history_imported` 重申 RTP 等运行时只读映射；
/// 4. 将基线更新为 `history_imported = true` 并再次原子落盘，放行后续刷盘门禁。
pub fn initialize_session_registry_locked<F>(
    session_nonce: &str,
    baseline_file: &Path,
    reg_file: &Path,
    mutex_name: &str,
    mutex_timeout: Duration,
    on_history_imported: F,
    logger: &DebugLogger,
) -> Result<RegistryBaseline, String>
where
    F: FnOnce(),
{
    initialize_session_registry_with_ops(
        session_nonce,
        baseline_file,
        reg_file,
        mutex_name,
        mutex_timeout,
        &Win32RegistrySyncOps,
        on_history_imported,
        logger,
    )
}

/// 可注入 `RegistrySyncOps` 的会话注册表初始化实现（供单元测试在零污染宿主机注册表下验证全流程）。
#[allow(clippy::too_many_arguments)]
pub fn initialize_session_registry_with_ops<O, F>(
    session_nonce: &str,
    baseline_file: &Path,
    reg_file: &Path,
    mutex_name: &str,
    mutex_timeout: Duration,
    ops: &O,
    on_history_imported: F,
    logger: &DebugLogger,
) -> Result<RegistryBaseline, String>
where
    O: RegistrySyncOps,
    F: FnOnce(),
{
    if session_nonce.trim().is_empty() {
        return Err("初始化注册表基线失败：session_nonce 不能为空".to_string());
    }

    let _guard = acquire_registry_mutex(mutex_name, mutex_timeout, logger)?;

    if let Some(registry_dir) = reg_file.parent() {
        clean_registry_export_staging(registry_dir);
    }

    let top_level_keys = ops.enum_subkeys("Software")?;
    let wow6432_keys = ops.enum_subkeys(r"Software\Wow6432Node")?;
    let enterbrain_keys = enum_enterbrain_children(ops, &top_level_keys, &wow6432_keys)?;

    let mut baseline = RegistryBaseline {
        session_nonce: session_nonce.to_string(),
        history_imported: false,
        captured_at_ms: now_epoch_ms(),
        top_level_keys,
        wow6432_keys,
        enterbrain_keys,
        tracked_history_keys: Vec::new(),
        tracked_history_vendor_roots_with_values: Vec::new(),
    };
    persist_baseline(&baseline, baseline_file)?;

    logger.info(format!(
        "已采集并持久化 HKCU\\Software 干净基线（会话={}，historyImported=false，顶层={} 项，Wow6432Node={} 项）",
        baseline.session_nonce,
        baseline.top_level_keys.len(),
        baseline.wow6432_keys.len()
    ));

    let history_bytes = prepare_historical_registry(reg_file, &mut baseline, logger)?;
    // 历史键也占用预算。先编码待发布的完整基线，导入成功前磁盘门禁仍为关闭状态。
    baseline.history_imported = true;
    let ready_bytes = encode_baseline(&baseline)?;
    let imported_history = history_bytes.is_some();
    if let Some(bytes) = history_bytes {
        // 仅将校验过的节写入客体临时目录，不回读或改写共享仓中的原始历史文件。
        let scratch = RegistryExportScratch::create()?;
        let filtered = scratch.0.join("history.reg");
        let len = bytes.len();
        std::fs::write(&filtered, bytes).map_err(|e| format!("写入历史注册表导入副本失败：{e}"))?;
        ops.import_reg_file(&filtered)?;
        logger.info(format!("已成功恢复历史注册表 {reg_file:?}（{len} 字节）"));
        on_history_imported();
    }

    write_bytes_atomic(baseline_file, &ready_bytes)?;
    logger.info(format!(
        "历史注册表恢复门禁已放行（会话={}，importedHistory={}，historyImported=true）",
        baseline.session_nonce, imported_history
    ));

    Ok(baseline)
}

/// 计算当前注册表相对初始基线新增/恢复的游戏厂商子键完整路径列表：
/// - 顶层：`(CurrentTop - BaselineTop - SystemIgnoreList - {"Wow6432Node"})` -> `HKCU\Software\<Key>`；
/// - 32位：`(CurrentWow64 - BaselineWow64 - SystemWow64IgnoreList)` -> `HKCU\Software\Wow6432Node\<SubKey>`。
pub fn compute_diff_registry_keys(
    baseline: &RegistryBaseline,
    current_top: &[String],
    current_wow64: &[String],
) -> Vec<String> {
    let baseline_top_lower: HashSet<String> = baseline
        .top_level_keys
        .iter()
        .map(|k| k.to_lowercase())
        .collect();
    let baseline_wow64_lower: HashSet<String> = baseline
        .wow6432_keys
        .iter()
        .map(|k| k.to_lowercase())
        .collect();

    let mut seen_lower = HashSet::new();
    let mut diff_paths = Vec::new();

    for key in current_top {
        if key.is_empty()
            || key.eq_ignore_ascii_case("Wow6432Node")
            || is_ignored_hkcu_software_key(key)
        {
            continue;
        }
        let lower = key.to_lowercase();
        if baseline_top_lower.contains(&lower) {
            continue;
        }
        let full_path = format!(r"HKCU\Software\{key}");
        if seen_lower.insert(full_path.to_lowercase()) {
            diff_paths.push(full_path);
        }
    }

    for sub in current_wow64 {
        if sub.is_empty() || is_ignored_wow6432_key(sub) {
            continue;
        }
        let lower = sub.to_lowercase();
        if baseline_wow64_lower.contains(&lower) {
            continue;
        }
        let full_path = format!(r"HKCU\Software\Wow6432Node\{sub}");
        if seen_lower.insert(full_path.to_lowercase()) {
            diff_paths.push(full_path);
        }
    }

    diff_paths.sort_by_key(|key| key.to_lowercase());
    diff_paths
}

/// 仅允许具体游戏子树。新厂商根由原有差集负责，历史节头不能扩大采集范围。
fn history_game_key(subkey: &str, baseline: &RegistryBaseline) -> Option<String> {
    let (software, path) = subkey.split_once('\\')?;
    if !software.eq_ignore_ascii_case("Software")
        || path.contains('\0')
        || path.split('\\').any(str::is_empty)
    {
        return None;
    }
    let (first, rest) = path.split_once('\\')?;
    let (vendor, key) = if first.eq_ignore_ascii_case("Wow6432Node") {
        let (vendor, _) = rest.split_once('\\')?;
        if is_ignored_wow6432_key(vendor) {
            return None;
        }
        (vendor, format!(r"HKCU\Software\Wow6432Node\{rest}"))
    } else {
        if is_ignored_hkcu_software_key(first) {
            return None;
        }
        (first, format!(r"HKCU\Software\{path}"))
    };

    if vendor.eq_ignore_ascii_case("Enterbrain") {
        // 允许预置 RGSS 容器下的游戏键，但不追踪预置 RTP 及其后代。
        let lower = key.to_lowercase();
        if baseline.enterbrain_keys.iter().any(|existing| {
            let existing = existing.to_lowercase();
            lower == existing
                || (existing.ends_with(r"\rtp")
                    && lower
                        .strip_prefix(&existing)
                        .is_some_and(|s| s.starts_with('\\')))
        }) {
            return None;
        }
    }
    Some(key)
}

fn registry_key_covered(lower: &str, covered: &HashSet<String>) -> bool {
    covered.contains(lower)
        || lower
            .match_indices('\\')
            .any(|(i, _)| covered.contains(&lower[..i]))
}

fn history_vendor_root(subkey: &str) -> Option<String> {
    let (software, path) = subkey.split_once('\\')?;
    if !software.eq_ignore_ascii_case("Software") {
        return None;
    }
    if let Some((branch, vendor)) = path.split_once('\\') {
        if branch.eq_ignore_ascii_case("Wow6432Node")
            && !vendor.is_empty()
            && !vendor.contains('\\')
            && !is_ignored_wow6432_key(vendor)
        {
            return Some(format!(r"HKCU\Software\Wow6432Node\{vendor}"));
        }
    } else if !path.is_empty()
        && !path.eq_ignore_ascii_case("Wow6432Node")
        && !is_ignored_hkcu_software_key(path)
    {
        return Some(format!(r"HKCU\Software\{path}"));
    }
    None
}

fn filter_and_track_history(body: &str, baseline: &mut RegistryBaseline) -> String {
    let mut keys = Vec::new();
    let mut vendor = None;
    let mut seen = HashSet::new();
    let mut filtered = String::new();
    let mut keep = false;
    // 只处理已通过格式校验的文本。被排除节的赋值和十六进制续行一并跳过。
    for line in body.lines() {
        if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            vendor = None;
            keep = false;
            if let Some((root, subkey)) = section.split_once('\\')
                && root.eq_ignore_ascii_case("HKEY_CURRENT_USER")
            {
                if let Some(key) = history_game_key(subkey, baseline) {
                    keys.push(key);
                    keep = true;
                } else if let Some(key) = history_vendor_root(subkey) {
                    // 厂商根只有直属值才纳入追踪，空容器由子节自行创建。
                    vendor = Some((key, line));
                }
            }
        } else if line.starts_with(['"', '@'])
            && let Some((root, header)) = vendor.take()
        {
            if seen.insert(root.to_lowercase()) {
                baseline.tracked_history_vendor_roots_with_values.push(root);
            }
            filtered.push_str(header);
            filtered.push_str("\r\n");
            keep = true;
        }
        if keep {
            filtered.push_str(line);
            filtered.push_str("\r\n");
        }
    }
    // 先考虑较短的路径，父节即使排在子节之后也只需导出一次。
    keys.sort_by_key(String::len);
    let mut covered = HashSet::new();
    keys.retain(|key| {
        let lower = key.to_lowercase();
        !registry_key_covered(&lower, &covered) && covered.insert(lower)
    });
    baseline.tracked_history_keys = keys;
    filtered
}

fn prepare_historical_registry(
    reg_file: &Path,
    baseline: &mut RegistryBaseline,
    logger: &DebugLogger,
) -> Result<Option<Vec<u8>>, String> {
    let meta = match std::fs::symlink_metadata(reg_file) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            logger.info("未发现历史 game_hkcu.reg，按首次游玩空注册表启动");
            return Ok(None);
        }
        Err(e) => {
            return Err(format!("检查历史注册表文件 {:?} 状态失败：{}", reg_file, e));
        }
    };

    if is_reparse_point_meta(&meta) {
        return Err(format!(
            "历史注册表文件 {:?} 为禁止的重解析点，拒绝导入",
            reg_file
        ));
    }
    if !meta.is_file() {
        return Err(format!("历史注册表路径 {:?} 不是普通文件", reg_file));
    }
    let bytes = std::fs::read(reg_file)
        .map_err(|e| format!("读取历史注册表文件 {reg_file:?} 失败：{e}"))?;
    let body = validated_reg_body(&bytes)
        .map_err(|e| format!("历史注册表文件 {reg_file:?} 格式非法：{e}"))?;
    let filtered = filter_and_track_history(&body, baseline);
    if filtered.is_empty() {
        logger.warn("历史注册表没有允许追踪的节，已跳过导入");
        return Ok(None);
    }
    Ok(Some(encode_reg_text(&format!(
        "{REG_HEADER_LINE}\r\n\r\n{filtered}"
    ))))
}

/// 在命名互斥锁保护下校验基线并执行一次注册表差集扫描、合并与原子刷盘（主代理定时与终态刷盘入口）。
pub fn record_synced_keys(receipt: &mut galvault_core::AgentStatusReceipt, keys: Vec<String>) {
    receipt
        .diagnostics
        .get_or_insert_default()
        .registry_keys_captured = u32::try_from(keys.len()).unwrap_or(u32::MAX);
    receipt.synced_registry_keys = keys;
}

pub fn sync_registry_diff_atomic(
    baseline: &RegistryBaseline,
    expected_session_nonce: &str,
    registry_dir: &Path,
    target_reg_file: &Path,
    logger: &DebugLogger,
) -> Result<Vec<String>, String> {
    sync_registry_diff_locked_with_ops(
        baseline,
        expected_session_nonce,
        registry_dir,
        target_reg_file,
        DEFAULT_REGISTRY_MUTEX_NAME,
        DEFAULT_REGISTRY_MUTEX_TIMEOUT,
        &Win32RegistrySyncOps,
        logger,
    )
}

/// 可注入互斥量名与 `RegistrySyncOps` 的加锁刷盘入口。
#[allow(clippy::too_many_arguments)]
pub fn sync_registry_diff_locked_with_ops<O: RegistrySyncOps>(
    baseline: &RegistryBaseline,
    expected_session_nonce: &str,
    registry_dir: &Path,
    target_reg_file: &Path,
    mutex_name: &str,
    mutex_timeout: Duration,
    ops: &O,
    logger: &DebugLogger,
) -> Result<Vec<String>, String> {
    let _guard = acquire_registry_mutex(mutex_name, mutex_timeout, logger)?;
    verify_baseline_ready_for_session(baseline, expected_session_nonce)?;
    sync_registry_diff_unlocked(baseline, registry_dir, target_reg_file, ops, logger)
}

/// 读取可选的 `flush_now.signal` 信号文件并去除首尾空白返回令牌；文件不存在时返回 `Ok(None)`。
fn read_flush_signal_token_optional(signal_file: &Path) -> Result<Option<String>, String> {
    match read_string_limited(signal_file, MAX_FLUSH_SIGNAL_BYTES) {
        Ok(raw) => Ok(Some(raw.trim().to_string())),
        Err(CoreError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(err) => Err(format!(
            "限量读取刷盘信号文件 {:?} 失败：{}",
            signal_file, err
        )),
    }
}

/// 主代理只处理本次改名认领的文件，宿主可以立即在原路径发布下一轮信号。
fn claim_flush_signal(signal_file: &Path) -> Result<Option<PathBuf>, String> {
    match std::fs::symlink_metadata(signal_file) {
        Ok(meta) if is_reparse_point_meta(&meta) || !meta.is_file() => {
            return Err(format!("刷盘信号 {signal_file:?} 为重解析点或不是普通文件"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("检查刷盘信号 {signal_file:?} 失败：{e}")),
    }
    let claimed = signal_file.with_file_name(format!(
        ".flush_now.claimed.{}.{}.tmp",
        std::process::id(),
        next_unique_nonce()
    ));
    match std::fs::rename(signal_file, &claimed) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("认领刷盘信号 {signal_file:?} 失败：{e}")),
    }
    Ok(Some(claimed))
}

pub(crate) fn remove_claim(claimed: &Path, logger: &DebugLogger) {
    let removed = if std::fs::symlink_metadata(claimed).is_ok_and(|meta| meta.is_dir()) {
        // 认领后若被换成目录，仅允许移除空目录或联接本身。
        std::fs::remove_dir(claimed)
    } else {
        std::fs::remove_file(claimed)
    };
    if let Err(e) = removed
        && e.kind() != std::io::ErrorKind::NotFound
    {
        logger.warn(format!("清理已认领的刷盘信号 {claimed:?} 失败：{e}"));
    }
}

/// 只在私有认领路径上重读一次，公共路径永远留给宿主发布下一条信号。
pub fn claim_flush_signal_token(
    signal_file: &Path,
    pending_claim: &mut Option<PathBuf>,
    logger: &DebugLogger,
) -> Result<Option<String>, String> {
    use std::io::ErrorKind;
    let public = match claim_flush_signal(signal_file) {
        Err(err) if pending_claim.is_some() => {
            logger.warn(format!("公共刷盘信号认领失败，继续重读已认领文件：{err}"));
            None
        }
        result => result?,
    };
    let (claimed, retry) = match public {
        Some(new) => {
            if let Some(old) = pending_claim.take() {
                remove_claim(&old, logger);
            }
            (new, false)
        }
        None => match pending_claim.take() {
            Some(old) => (old, true),
            None => return Ok(None),
        },
    };
    if std::fs::symlink_metadata(&claimed)
        .is_ok_and(|meta| is_reparse_point_meta(&meta) || !meta.is_file())
    {
        remove_claim(&claimed, logger);
        return Err(format!(
            "已认领的刷盘信号 {claimed:?} 为重解析点或不是普通文件"
        ));
    }
    let result = read_string_limited(&claimed, MAX_FLUSH_SIGNAL_BYTES);
    if !retry
        && let Err(CoreError::Io { source, .. }) = &result
        && !matches!(
            source.kind(),
            ErrorKind::InvalidData
                | ErrorKind::InvalidInput
                | ErrorKind::NotFound
                | ErrorKind::IsADirectory
        )
    {
        *pending_claim = Some(claimed);
    } else {
        remove_claim(&claimed, logger);
    }
    result
        .map(|raw| Some(raw.trim().to_owned()))
        .map_err(|err| format!("读取已认领的刷盘信号失败：{err}"))
}

/// 双路紧急刷盘统一受控入口（生产环境绑定 `Win32RegistrySyncOps`）：
/// 严格执行「先获取跨进程命名互斥锁 -> 再读取只读 `launch_spec.json` 获取权威 `session_nonce`
/// -> 再读取 `baseline_keys.json` 并双核 `session_nonce` 与 `history_imported` -> 导出并原子替换
/// `game_hkcu.reg` -> 原子写入独立 `flush_ack.json`（绝不触碰 `agent_status.json`）」。
pub fn execute_guarded_flush(
    spec_path: &Path,
    paths: &AgentPaths,
    explicit_token: Option<&str>,
    source: &'static str,
    mutex_name: &str,
    mutex_timeout: Duration,
    logger: &DebugLogger,
) -> Result<FlushOutcome, String> {
    execute_guarded_flush_with_ops(
        spec_path,
        paths,
        explicit_token,
        source,
        mutex_name,
        mutex_timeout,
        &Win32RegistrySyncOps,
        logger,
    )
}

/// 可注入 `RegistrySyncOps` 的双路受控刷盘实现。
#[allow(clippy::too_many_arguments)]
pub fn execute_guarded_flush_with_ops<O: RegistrySyncOps>(
    spec_path: &Path,
    paths: &AgentPaths,
    explicit_token: Option<&str>,
    source: &'static str,
    mutex_name: &str,
    mutex_timeout: Duration,
    ops: &O,
    logger: &DebugLogger,
) -> Result<FlushOutcome, String> {
    // 关键时序 1：必须先获取跨进程命名互斥锁，再读取只读 launch_spec.json 与基线文件
    let _guard = acquire_registry_mutex(mutex_name, mutex_timeout, logger)?;

    // 关键时序 2：在持锁状态下限量读取只读 launch_spec.json，获取本次会话权威 session_nonce
    let spec = crate::load_and_validate_spec(spec_path)?;
    if crate::is_patch_action(&spec.action) {
        return Err("补丁会话不支持注册表刷盘".to_string());
    }
    let current_nonce = spec.session_nonce.clone();

    // 显式参数和当前信号可用于幂等复用。独立刷盘使用新令牌。
    let (token, reusable) =
        resolve_flush_token_locked(explicit_token, &paths.flush_signal_file, source, logger);

    // 关键时序 2.5（双路幂等复用门禁）：若同会话同令牌已由另一路成功刷盘落盘 flush_ack.json（registryExported=true），
    // 直接在互斥锁内幂等复用该成功回执返回 Ok，绝不重复导出或因后续失败降级覆写既有成功回执。
    if reusable
        && let Ok(existing_ack) = read_json_limited::<FlushAck>(
            &paths.flush_ack_file,
            MAX_AGENT_STATUS_BYTES,
            "检查已有 flush_ack.json 以幂等复用同令牌成功回执",
        )
        && existing_ack.validate().is_ok()
        && existing_ack.matches_session(&current_nonce, Some(&token))
        && existing_ack.registry_exported
        && existing_ack.error.is_none()
    {
        logger.info(format!(
            "同会话同令牌已完成注册表刷盘，幂等复用既有成功回执（source={}，既有source={:?}，会话={}，token={}，同步子键数={}）",
            source,
            existing_ack.source,
            current_nonce,
            token,
            existing_ack.synced_key_count
        ));
        return Ok(FlushOutcome {
            ack: existing_ack,
            synced_keys: Vec::new(),
            reused_existing_ack: true,
        });
    }

    // 主代理和异步兜底都必须让位给更大的序号。旧版无序令牌沿用原有兼容规则。
    let fallback = source == FLUSH_SOURCE_FLUSH_NOW
        && explicit_token.is_some_and(|value| !value.trim().is_empty());
    let superseded = || {
        (fallback || parse_flush_token_seq(&token).is_some())
            && request_superseded_locked(paths, &current_nonce, &token, fallback)
    };
    let skipped = || FlushOutcome {
        // 只返回本地未确认状态，不发布回执，也不把其他令牌的成功算作本次成功。
        ack: build_flush_ack(&current_nonce, &token, false, 0, source, None),
        synced_keys: Vec::new(),
        reused_existing_ack: false,
    };
    if superseded() {
        return Ok(skipped());
    }

    let result = load_persisted_baseline(&paths.baseline_file).and_then(|baseline| {
        verify_baseline_ready_for_session(&baseline, &current_nonce)?;
        sync_registry_diff_unlocked(
            &baseline,
            &paths.registry_dir,
            &paths.registry_file,
            ops,
            logger,
        )
    });
    // 宿主发布信号不受来宾互斥锁约束，成功和失败回执落盘前都要再检查一次。
    if superseded() {
        return Ok(skipped());
    }
    match result {
        Ok(synced_keys) => {
            let ack = build_flush_ack(
                &current_nonce,
                &token,
                true,
                synced_keys.len(),
                source,
                None,
            );
            write_flush_ack_atomic(&paths.flush_ack_file, &ack)?;
            logger.info(format!(
                "双路受控刷盘完成（source={}，会话={}，token={}，同步子键数={}）",
                source,
                current_nonce,
                token,
                synced_keys.len()
            ));
            Ok(FlushOutcome {
                ack,
                synced_keys,
                reused_existing_ack: false,
            })
        }
        Err(err) => {
            logger.warn(format!("受控注册表刷盘失败（来源={}）：{}", source, err));
            let ack = build_flush_ack(&current_nonce, &token, false, 0, source, Some(err.clone()));
            let _ = write_flush_ack_atomic(&paths.flush_ack_file, &ack);
            Err(err)
        }
    }
}

fn parse_flush_token_seq(token: &str) -> Option<u64> {
    let (seq, suffix) = token.strip_prefix("seq-")?.split_once('-')?;
    if seq.len() != 16 || !seq.bytes().all(|b| b.is_ascii_hexdigit()) || suffix.is_empty() {
        return None;
    }
    u64::from_str_radix(seq, 16).ok()
}

fn request_superseded_locked(paths: &AgentPaths, nonce: &str, token: &str, fallback: bool) -> bool {
    let my_seq = parse_flush_token_seq(token);
    let signal = read_flush_signal_token_optional(&paths.flush_signal_file)
        .ok()
        .flatten();
    if let Some(current) = signal.as_deref()
        && !current.is_empty()
        && current != token
        && match (parse_flush_token_seq(current), my_seq) {
            (Some(signal_seq), Some(mine)) => signal_seq > mine,
            (None, None) => true,
            _ => false,
        }
    {
        return true;
    }
    let Ok(ack) = read_json_limited::<FlushAck>(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "核对刷盘回执序号",
    ) else {
        return false;
    };
    if !ack.matches_session(nonce, None) {
        return false;
    }
    if ack.token == token {
        return ack.source.as_deref() == Some(FLUSH_SOURCE_MAIN_AGENT);
    }
    match (parse_flush_token_seq(&ack.token), my_seq) {
        (Some(ack_seq), Some(mine)) => ack_seq > mine,
        // 旧版令牌无法排序，只有当前信号明确指向自己时才可替换不同令牌的回执。
        _ => fallback && signal.as_deref() != Some(token),
    }
}

fn acquire_registry_mutex(
    mutex_name: &str,
    mutex_timeout: Duration,
    logger: &DebugLogger,
) -> Result<NamedMutexGuard, String> {
    let guard = NamedMutexGuard::acquire(mutex_name, mutex_timeout)?;
    if guard.was_abandoned() {
        logger.warn(format!(
            "命名互斥锁 {:?} 返回 WAIT_ABANDONED（前序持锁进程可能异常退出），已安全接管所有权",
            mutex_name
        ));
    }
    Ok(guard)
}

/// 仅当同会话同令牌的完整回执已存在或成功写入时返回真。保留其他请求的回执。
pub fn acknowledge_complete_signal_flush(
    paths: &AgentPaths,
    registry_ack: &FlushAck,
    mutex_name: &str,
    mutex_timeout: Duration,
    logger: &DebugLogger,
) -> Result<bool, String> {
    let _guard = acquire_registry_mutex(mutex_name, mutex_timeout, logger)?;
    let ack: FlushAck = read_json_limited(
        &paths.flush_ack_file,
        MAX_AGENT_STATUS_BYTES,
        "读取待确认的刷盘回执",
    )
    .map_err(|e| e.to_string())?;
    ack.validate().map_err(|e| format!("刷盘回执无效：{e}"))?;
    if !ack.matches_session(&registry_ack.session_nonce, Some(&registry_ack.token))
        || !ack.registry_exported
        || ack.error.is_some()
    {
        return Ok(false);
    }
    if ack.source.as_deref() != Some(FLUSH_SOURCE_MAIN_AGENT) {
        let complete = build_flush_ack(
            &ack.session_nonce,
            &ack.token,
            true,
            ack.synced_key_count,
            FLUSH_SOURCE_MAIN_AGENT,
            None,
        );
        write_flush_ack_atomic(&paths.flush_ack_file, &complete)?;
    }
    Ok(true)
}

fn resolve_flush_token_locked(
    explicit_token: Option<&str>,
    signal_file: &Path,
    source: &str,
    logger: &DebugLogger,
) -> (String, bool) {
    if let Some(token) = explicit_token.map(str::trim).filter(|t| !t.is_empty()) {
        return (token.to_string(), true);
    }

    // 仅无显式令牌的兜底进程可旁读信号。主代理认领空令牌后也不能再读原路径。
    if source == FLUSH_SOURCE_FLUSH_NOW {
        match read_flush_signal_token_optional(signal_file) {
            Ok(Some(sig)) if !sig.is_empty() => return (sig, true),
            Ok(_) => {}
            Err(err) => logger.warn(format!("读取信号文件令牌失败，改用兜底令牌：{err}")),
        }
    }

    (
        format!("{source}-{}-{}", std::process::id(), next_unique_nonce()),
        false,
    )
}

fn sync_registry_diff_unlocked<O: RegistrySyncOps>(
    baseline: &RegistryBaseline,
    registry_dir: &Path,
    target_reg_file: &Path,
    ops: &O,
    logger: &DebugLogger,
) -> Result<Vec<String>, String> {
    for root in &baseline.tracked_history_vendor_roots_with_values {
        let lower = root.to_lowercase();
        let (name, keys) = if let Some(name) = lower.strip_prefix(r"hkcu\software\wow6432node\") {
            (name, &baseline.wow6432_keys)
        } else if let Some(name) = lower.strip_prefix(r"hkcu\software\") {
            (name, &baseline.top_level_keys)
        } else {
            return Err(format!(
                "无效的历史厂商根 [{root}]，已保留现有 game_hkcu.reg"
            ));
        };
        if keys.iter().any(|key| key.to_lowercase() == name) {
            return Err(format!(
                "注册表导出不完整：预置厂商根 [{root}] 的直属值无法安全单独导出，已保留原 game_hkcu.reg"
            ));
        }
    }

    std::fs::create_dir_all(registry_dir)
        .map_err(|e| format!("确保注册表持久化目录 {:?} 存在失败：{}", registry_dir, e))?;
    // 导出期间所有键都消失时只重采一次，避免用不稳定的空结果覆盖旧档。
    for _ in 0..2 {
        let diff_keys = collect_diff_keys(baseline, ops)?;
        if diff_keys.is_empty() {
            return commit_empty_registry_export(target_reg_file);
        }
        let synced = export_specific_keys_with_ops(&diff_keys, target_reg_file, ops, logger)?;
        if !synced.is_empty() {
            return Ok(synced);
        }
    }
    Err("注册表导出不完整：连续两轮差集键均在导出时消失，已保留原 game_hkcu.reg".into())
}

fn collect_diff_keys(
    baseline: &RegistryBaseline,
    ops: &impl RegistrySyncOps,
) -> Result<Vec<String>, String> {
    let current_top = ops.enum_subkeys("Software")?;
    let current_wow64 = ops.enum_subkeys(r"Software\Wow6432Node")?;
    let mut diff_keys = compute_diff_registry_keys(baseline, &current_top, &current_wow64);

    // 对已存在的 RTP 厂商根继续求子键差集。仅导出新增子树，避开预注入的 RTP 固定键。
    let mut covered: HashSet<String> = diff_keys.iter().map(|k| k.to_lowercase()).collect();
    let baseline_keys: HashSet<_> = baseline
        .enterbrain_keys
        .iter()
        .map(|k| k.to_lowercase())
        .collect();
    for key in enum_enterbrain_children(ops, &current_top, &current_wow64)? {
        let lower = key.to_lowercase();
        if baseline_keys.contains(&lower) || registry_key_covered(&lower, &covered) {
            continue;
        }
        covered.insert(lower);
        diff_keys.push(key);
    }

    for key in &baseline.tracked_history_keys {
        // 紧急刷盘会从共享目录重读基线，仍须限制到允许的游戏子树。
        if key
            .strip_prefix(r"HKCU\")
            .and_then(|s| history_game_key(s, baseline))
            .as_ref()
            != Some(key)
        {
            return Err(format!(
                "历史追踪键 [{key}] 超出允许范围，已保留现有 game_hkcu.reg"
            ));
        }
        let lower = key.to_lowercase();
        if registry_key_covered(&lower, &covered) {
            continue;
        }
        if ops.reg_key_exists(key).map_err(|err| {
            format!("核验历史注册表子键 [{key}] 失败（{err}），已保留现有 game_hkcu.reg")
        })? {
            covered.insert(lower);
            diff_keys.push(key.clone());
        }
    }

    Ok(diff_keys)
}

fn enum_enterbrain_children(
    ops: &impl RegistrySyncOps,
    top: &[String],
    wow: &[String],
) -> Result<Vec<String>, String> {
    let mut keys = Vec::new();
    for (root, siblings) in ENTERBRAIN_ROOTS.into_iter().zip([top, wow]) {
        if !siblings
            .iter()
            .any(|key| key.eq_ignore_ascii_case("Enterbrain"))
        {
            continue;
        }
        for child in ops.enum_subkeys(root)? {
            let path = format!(r"{root}\{child}");
            keys.push(format!(r"HKCU\{path}"));
            if ["RGSS", "RGSS2", "RGSS3"]
                .iter()
                .any(|branch| child.eq_ignore_ascii_case(branch))
            {
                for leaf in ops.enum_subkeys(&path)? {
                    keys.push(format!(r"HKCU\{path}\{leaf}"));
                }
            }
        }
    }
    Ok(keys)
}

/// 将指定的一组注册表键导出合并并通过唯一 `PID+nonce` 临时文件原子落盘至 `target_reg_file`。
fn export_specific_keys_with_ops<O: RegistrySyncOps>(
    diff_keys: &[String],
    target_reg_file: &Path,
    ops: &O,
    logger: &DebugLogger,
) -> Result<Vec<String>, String> {
    let scratch = RegistryExportScratch::create()?;
    let mut exported_blobs = Vec::with_capacity(diff_keys.len());
    let mut synced_keys = Vec::with_capacity(diff_keys.len());

    for (idx, key_path) in diff_keys.iter().enumerate() {
        let part_path = scratch.0.join(format!("{idx}.reg"));
        let exported_ok = ops.export_reg_key(key_path, &part_path, logger)?;
        if !exported_ok {
            match ops.reg_key_exists(key_path) {
                Ok(false) => {
                    logger.info(format!(
                        "已核验注册表子键 [{}] 确已消失，安全跳过该子键导出",
                        key_path
                    ));
                    continue;
                }
                Ok(true) => {
                    return Err(format!(
                        "导出注册表子键 [{}] 失败但核验该键仍存在，已中止本次刷盘并保留现有 game_hkcu.reg",
                        key_path
                    ));
                }
                Err(check_err) => {
                    return Err(format!(
                        "导出注册表子键 [{}] 失败且核验子键存在性出错（{}），已中止本次刷盘并保留现有 game_hkcu.reg",
                        key_path, check_err
                    ));
                }
            }
        }

        let bytes = std::fs::read(&part_path)
            .map_err(|e| format!("读取导出片段 {part_path:?} 失败：{e}"))?;

        exported_blobs.push(bytes);
        synced_keys.push(key_path.clone());
    }

    if exported_blobs.is_empty() {
        return Ok(synced_keys);
    }

    let merged_path = scratch.0.join("merged.reg");
    std::fs::write(&merged_path, merge_utf16le_reg_blobs(&exported_blobs)?)
        .map_err(|e| format!("写入沙盒本地合并文件失败：{e}"))?;
    let merged_bytes =
        std::fs::read(&merged_path).map_err(|e| format!("读取沙盒本地合并文件失败：{e}"))?;
    validated_reg_body(&merged_bytes).map_err(|e| format!("合并注册表文件校验失败：{e}"))?;
    // 持久化目录只接收经校验的数据，同卷 .tmp 暂存名的最终后缀符合哨兵规则。
    write_bytes_atomic(target_reg_file, &merged_bytes)?;

    logger.info(format!(
        "已完成注册表增量原子刷盘（共 {} 个子键，{} 字节）",
        synced_keys.len(),
        merged_bytes.len()
    ));
    Ok(synced_keys)
}

fn commit_empty_registry_export(target_reg_file: &Path) -> Result<Vec<String>, String> {
    match std::fs::remove_file(target_reg_file) {
        Ok(()) => Ok(Vec::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!(
            "注册表导出为空，清理旧文件 {target_reg_file:?} 失败：{e}"
        )),
    }
}

struct RegistryExportScratch(PathBuf);

impl RegistryExportScratch {
    fn create() -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "gv_reg_export_{}_{}",
            std::process::id(),
            next_unique_nonce()
        ));
        std::fs::create_dir(&dir)
            .map_err(|e| format!("创建沙盒本地注册表暂存目录 {dir:?} 失败：{e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for RegistryExportScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 将多份由 `reg.exe export` 生成的 UTF-16LE（带 `0xFF 0xFE` BOM）`.reg` 二进制块无损合并为单份合法 `.reg` 文件：
/// - 严格保留唯一开头 UTF-16LE BOM（`0xFF 0xFE`）与唯一首行 `Windows Registry Editor Version 5.00`；
/// - 剥离后续每个子文件中的重复 BOM 与首行声明；
/// - 保留注册表键名、值和十六进制续行，只调整片段之间的换行。
pub fn merge_utf16le_reg_blobs(blobs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if blobs.is_empty() {
        return Err("没有可合并的 .reg 导出片段".to_string());
    }
    let mut merged = format!("{REG_HEADER_LINE}\r\n\r\n");
    for (idx, raw) in blobs.iter().enumerate() {
        let body = validated_reg_body(raw)
            .map_err(|e| format!("第 {} 份 .reg 导出片段无效：{e}", idx + 1))?;
        merged.push_str(&body);
        merged.push_str("\r\n\r\n");
    }
    Ok(encode_reg_text(&merged))
}

fn encode_reg_text(text: &str) -> Vec<u8> {
    std::iter::once(UTF16LE_BOM)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn validated_reg_body(raw: &[u8]) -> Result<String, String> {
    let Some(encoded) = raw.strip_prefix(&UTF16LE_BOM.to_le_bytes()) else {
        return Err("缺少 UTF-16 LE BOM".to_string());
    };
    if !encoded.len().is_multiple_of(2) {
        return Err("UTF-16 LE 字节数不完整".to_string());
    }
    let units: Vec<_> = encoded
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&p| u16::from_le_bytes(p))
        .collect();
    let decoded = String::from_utf16(&units).map_err(|e| format!("UTF-16 LE 编码损坏：{e}"))?;
    let Some((header, body)) = decoded.split_once('\n') else {
        return Err("缺少完整的注册表文件头".to_string());
    };
    if header.strip_suffix('\r').unwrap_or(header) != REG_HEADER_LINE {
        return Err("注册表版本头无效".to_string());
    }
    let mut in_key = false;
    let mut has_subkey = false;
    let mut hex_continuation = false;
    for (i, line) in body.lines().enumerate() {
        let invalid = || format!("第 {} 行注册表内容无效", i + 2);
        if line.contains(['\0', '\r']) {
            return Err(invalid());
        }
        if hex_continuation {
            let bytes = line.trim_start_matches([' ', '\t']);
            if bytes.is_empty() {
                return Err(invalid());
            }
            hex_continuation = validate_hex_bytes(bytes).ok_or_else(invalid)?;
        } else if line.is_empty() || line.starts_with(';') {
            continue;
        } else if let Some(key) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            // 历史导出可能带有空的用户根节头。仍拒绝根下直接写值、删除根和仅有根节的文件。
            if key.eq_ignore_ascii_case("HKEY_CURRENT_USER") {
                in_key = false;
                continue;
            }
            let key = key.strip_prefix('-').unwrap_or(key);
            let valid_key = key.split_once('\\').is_some_and(|(root, subkey)| {
                !subkey.is_empty()
                    && [
                        "HKEY_CURRENT_USER",
                        "HKEY_LOCAL_MACHINE",
                        "HKEY_CLASSES_ROOT",
                        "HKEY_USERS",
                        "HKEY_CURRENT_CONFIG",
                    ]
                    .iter()
                    .any(|known| root.eq_ignore_ascii_case(known))
            });
            if !valid_key {
                return Err(invalid());
            }
            in_key = true;
            has_subkey = true;
        } else if in_key {
            hex_continuation = validate_reg_value(line).ok_or_else(invalid)?;
        } else {
            return Err(invalid());
        }
    }
    if !has_subkey || hex_continuation {
        return Err("注册表文件没有完整的键段或十六进制续行".to_string());
    }
    Ok(body.trim_matches(['\r', '\n']).to_owned())
}

fn validate_reg_value(line: &str) -> Option<bool> {
    let value = line
        .strip_prefix('@')
        .or_else(|| after_reg_quoted_string(line))?
        .strip_prefix('=')?;
    if value == "-" || after_reg_quoted_string(value) == Some("") {
        return Some(false);
    }
    if let Some(dword) = value.strip_prefix("dword:") {
        return (dword.len() == 8 && dword.bytes().all(|b| b.is_ascii_hexdigit())).then_some(false);
    }
    let (kind, bytes) = value.split_once(':')?;
    let typed_hex = kind
        .strip_prefix("hex(")
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(|s| !s.is_empty() && s.len() <= 8 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    if kind == "hex" || typed_hex {
        return validate_hex_bytes(bytes);
    }
    None
}

fn after_reg_quoted_string(line: &str) -> Option<&str> {
    let content = line.strip_prefix('"')?;
    let mut escaped = false;
    for (i, c) in content.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(&content[i + 1..]);
        }
    }
    None
}

fn validate_hex_bytes(line: &str) -> Option<bool> {
    if line.is_empty() {
        return Some(false);
    }
    let continuation = line.strip_suffix(",\\");
    continuation
        .unwrap_or(line)
        .split(',')
        .all(|byte| byte.len() == 2 && byte.bytes().all(|b| b.is_ascii_hexdigit()))
        .then_some(continuation.is_some())
}
