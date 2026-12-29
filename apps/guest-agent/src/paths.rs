//! 沙盒内部固定挂载路径与可注入运行环境配置。
//!
//! 生产环境下严格对齐 `galvault-core` 中的 `C:\GalVault\*` 常量契约；
//! 单元测试中可构造指向临时隔离目录的 `AgentPaths`，确保测试绝不污染宿主机真实目录。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(test)]
use galvault_core::{
    AGENT_STATUS_FILENAME, FLUSH_ACK_FILENAME, FLUSH_SIGNAL_FILENAME, LAUNCH_SPEC_FILENAME,
};
use galvault_core::{
    GUEST_SPEC_DIR, SANDBOX_AGENT_STATUS_PATH, SANDBOX_FLUSH_ACK_PATH, SANDBOX_FLUSH_SIGNAL_PATH,
    SANDBOX_GAME_DIR, SANDBOX_INPUT_DIR, SANDBOX_LAUNCH_SPEC_PATH, SANDBOX_PROFILE_DIR,
    SANDBOX_REGISTRY_DIR, SANDBOX_REGISTRY_FILE, SANDBOX_ROOT, SANDBOX_RUNTIME_DIR,
    SANDBOX_SAVES_DIR, SAVE_SUBDIR_NAMES, ensure_not_reparse_point,
};

static ATOMIC_TEMP_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 补丁回执目录由宿主机独立挂载，沿用导入动作的回执文件名。
pub const PATCH_STATUS_DIR_NAME: &str = "Status";

/// 沙盒内运行诊断日志文件名。
pub const AGENT_DEBUG_LOG_NAME: &str = "agent_debug.log";

/// 沙盒内 `HKCU\Software` 初始干净基线快照文件名（供 `flush-now` 阶段跨进程共享同一基线）。
pub const REGISTRY_BASELINE_FILE_NAME: &str = "baseline_keys.json";

/// 默认沙盒交互登录账户用户目录（当环境变量 `USERPROFILE` 意外缺失时的回退值）。
pub const DEFAULT_SANDBOX_USER_PROFILE: &str = r"C:\Users\WDAGUtilityAccount";

/// 守护程序运行期使用的完整路径集合。
#[derive(Debug, Clone)]
pub struct AgentPaths {
    pub sandbox_root: PathBuf,
    pub runtime_dir: PathBuf,
    pub spec_dir: PathBuf,
    pub launch_spec_file: PathBuf,
    pub game_dir: PathBuf,
    pub input_dir: PathBuf,
    pub profile_dir: PathBuf,
    pub saves_dir: PathBuf,
    pub registry_dir: PathBuf,
    pub registry_file: PathBuf,
    pub baseline_file: PathBuf,
    pub status_file: PathBuf,
    pub debug_log_file: PathBuf,
    pub flush_signal_file: PathBuf,
    pub flush_ack_file: PathBuf,
    pub user_profile_dir: PathBuf,
    pub installer_watch_dirs: Vec<PathBuf>,
}

impl AgentPaths {
    /// 构造标准沙盒生产环境路径布局（严格遵循 `ADR-0002` 与 `galvault-core` 路径契约）。
    pub fn sandbox_default() -> Self {
        let profile_dir = PathBuf::from(SANDBOX_PROFILE_DIR);
        let registry_dir = PathBuf::from(SANDBOX_REGISTRY_DIR);
        let user_profile_dir = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SANDBOX_USER_PROFILE));

        let installer_watch_dirs = vec![
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\Program Files (x86)"),
            user_profile_dir
                .join("AppData")
                .join("Local")
                .join("Programs"),
            user_profile_dir.join("Desktop"),
            PathBuf::from(r"C:\Users\Public\Desktop"),
            PathBuf::from(r"C:\"),
        ];

        Self {
            sandbox_root: PathBuf::from(SANDBOX_ROOT),
            runtime_dir: PathBuf::from(SANDBOX_RUNTIME_DIR),
            spec_dir: PathBuf::from(GUEST_SPEC_DIR),
            launch_spec_file: PathBuf::from(SANDBOX_LAUNCH_SPEC_PATH),
            game_dir: PathBuf::from(SANDBOX_GAME_DIR),
            input_dir: PathBuf::from(SANDBOX_INPUT_DIR),
            debug_log_file: profile_dir.join(AGENT_DEBUG_LOG_NAME),
            baseline_file: registry_dir.join(REGISTRY_BASELINE_FILE_NAME),
            profile_dir,
            saves_dir: PathBuf::from(SANDBOX_SAVES_DIR),
            registry_dir,
            registry_file: PathBuf::from(SANDBOX_REGISTRY_FILE),
            status_file: PathBuf::from(SANDBOX_AGENT_STATUS_PATH),
            flush_signal_file: PathBuf::from(SANDBOX_FLUSH_SIGNAL_PATH),
            flush_ack_file: PathBuf::from(SANDBOX_FLUSH_ACK_PATH),
            user_profile_dir,
            installer_watch_dirs,
        }
    }

    /// 基于指定的根测试目录构造完全隔离的路径集合（供本地自动化单元测试使用）。
    #[cfg(test)]
    pub fn for_isolated_root(root: &Path) -> Self {
        let spec_dir = root.join("Spec");
        let launch_spec_file = spec_dir.join(LAUNCH_SPEC_FILENAME);
        let profile_dir = root.join("Profile");
        let saves_dir = profile_dir.join("Saves");
        let registry_dir = profile_dir.join("Registry");
        let user_profile_dir = root.join("UserProfile");
        let installer_watch_dirs = vec![
            root.join("ProgramFiles"),
            root.join("ProgramFilesX86"),
            user_profile_dir
                .join("AppData")
                .join("Local")
                .join("Programs"),
            user_profile_dir.join("Desktop"),
        ];
        Self {
            sandbox_root: root.to_path_buf(),
            runtime_dir: root.join("RuntimePack"),
            spec_dir,
            launch_spec_file,
            game_dir: root.join("Game"),
            input_dir: root.join("Input"),
            debug_log_file: profile_dir.join(AGENT_DEBUG_LOG_NAME),
            baseline_file: registry_dir.join(REGISTRY_BASELINE_FILE_NAME),
            registry_file: registry_dir.join("game_hkcu.reg"),
            status_file: profile_dir.join(AGENT_STATUS_FILENAME),
            flush_signal_file: profile_dir.join(FLUSH_SIGNAL_FILENAME),
            flush_ack_file: profile_dir.join(FLUSH_ACK_FILENAME),
            profile_dir,
            saves_dir,
            registry_dir,
            user_profile_dir,
            installer_watch_dirs,
        }
    }

    /// 返回 `Saves` 下的 5 个标准存档子目录完整路径。
    pub fn save_subdirs(&self) -> [PathBuf; 5] {
        SAVE_SUBDIR_NAMES.map(|name| self.saves_dir.join(name))
    }

    /// 确保 `Profile\Saves\{5个标准子目录}` 与 `Profile\Registry` 均已创建。
    pub fn ensure_profile_skeleton(&self) -> Result<(), String> {
        for dir in self
            .save_subdirs()
            .iter()
            .chain([&self.profile_dir, &self.registry_dir])
        {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("创建档案仓目录 {:?} 失败：{}", dir, e))?;
        }
        Ok(())
    }

    /// 返回指定标准存档子目录的路径（例如 `"AppData_Roaming"`）。
    pub fn save_subdir(&self, subdir_name: &str) -> PathBuf {
        self.saves_dir.join(subdir_name)
    }
}

/// 生成进程内严格递增且融合高精度时间扰动的唯一短 nonce，用于隔离并发临时文件。
pub fn next_unique_nonce() -> String {
    let seq = ATOMIC_TEMP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seq.rotate_left(17);
    format!("{:x}-{:08x}", seq, (mixed >> 32) as u32)
}

/// 为原子写入目标构造带 `PID + 唯一 nonce` 的同级临时文件路径：
/// - 若目标包含扩展名（如 `game_hkcu.reg`），输出 `game_hkcu.<pid>.<nonce>.reg.tmp`；
/// - 否则输出 `<file_name>.<pid>.<nonce>.tmp`。
pub fn build_atomic_temp_path(target_path: &Path) -> Result<PathBuf, String> {
    let pid = std::process::id();
    let nonce = next_unique_nonce();
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("无效的目标文件路径：{:?}", target_path))?;

    let tmp_name = match (
        target_path.file_stem().and_then(|s| s.to_str()),
        target_path.extension().and_then(|e| e.to_str()),
    ) {
        (Some(stem), Some(ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{}.{}.{}.{}.tmp", stem, pid, nonce, ext)
        }
        _ => format!("{}.{}.{}.tmp", file_name, pid, nonce),
    };
    Ok(target_path.with_file_name(tmp_name))
}

/// 原子写入字节数据到目标文件：先拒绝目标重解析点，再写入同级唯一 `PID+nonce` `.tmp` 文件并调用 `sync_all()` 刷盘，
/// 关闭句柄后再原子覆盖重命名为最终路径（对 Windows 短暂共享占锁做有限退避重试）。
pub fn write_bytes_atomic(target_path: &Path, content: &[u8]) -> Result<(), String> {
    ensure_not_reparse_point(target_path)
        .map_err(|e| format!("拒绝向重解析点目标 {:?} 执行原子写入：{}", target_path, e))?;

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("创建父目录 {:?} 失败：{}", parent, e))?;
    }

    let tmp_path = build_atomic_temp_path(target_path)?;

    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("创建唯一临时文件 {:?} 失败：{}", tmp_path, e))?;
        if let Err(e) = file.write_all(content) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("写入临时文件 {:?} 失败：{}", tmp_path, e));
        }
        if let Err(e) = file.sync_all() {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("刷盘临时文件 {:?} 失败：{}", tmp_path, e));
        }
    }

    const MAX_RENAME_ATTEMPTS: usize = 5;
    let mut last_err = None;
    for attempt in 0..MAX_RENAME_ATTEMPTS {
        match std::fs::rename(&tmp_path, target_path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let is_transient_sharing = e.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(e.raw_os_error(), Some(5 | 32));
                last_err = Some(e);
                if is_transient_sharing && attempt + 1 < MAX_RENAME_ATTEMPTS {
                    std::thread::sleep(Duration::from_millis(20 * (attempt as u64 + 1)));
                    continue;
                }
                break;
            }
        }
    }

    let _ = std::fs::remove_file(&tmp_path);
    Err(format!(
        "原子重命名临时文件 {:?} -> {:?} 失败：{}",
        tmp_path,
        target_path,
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "未知 I/O 错误".to_string())
    ))
}
