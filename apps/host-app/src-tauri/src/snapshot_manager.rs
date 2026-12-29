//! 单游戏存档与注册表 ZIP 快照时光机引擎（`snapshot_manager.rs`）。
//!
//! 职责与安全红线：
//! 1. 快照物理隔离在宿主机独占的 `<Vault>\Snapshots\<GameID>\`（绝不挂载进沙盒），在锁内逐项预检并幂等迁移旧版 `<Vault>\Profiles\<GameID>\Snapshots\`；
//! 2. 打包 Profile 的 `Saves/`、`Registry/`，以及可写游戏本体内声明的 `GameLocal/<rel>/`，执行条目、字节和重解析点限制并记录 SHA-256；
//! 3. 自动快照（`SnapshotKind::Auto`）按单游戏严格滚动保留最近 `MAX_AUTO_SNAPSHOTS_PER_GAME`（10）份，打包超限或失败时在落盘提交与淘汰旧快照前中止并清理临时文件；
//! 4. 手动带备注快照（`SnapshotKind::Manual`）永久保留，绝不被自动淘汰逻辑误删；
//! 5. 一键安全回滚（`restore_snapshot_zip_to_profile_checked`）基于**单次已打开文件句柄**先核验 SHA-256（防 TOCTOU）再 `seek(0)` 解压，强制 `MAX_ZIP_ENTRIES` 与剩余总字节前置预算 `take(remaining + 1)`，逐条目执行 `validate_safe_relative_path` 防 Zip-Slip 校验并事务性原子切换。

mod migration_create;
mod restore_swap;
mod transfer;

pub use migration_create::{
    create_snapshot_in_vault, create_snapshot_in_vault_with_entry_limit,
    create_snapshot_in_vault_with_limits, create_snapshot_in_vault_with_zip_limits,
    delete_snapshot_in_vault, migrate_legacy_snapshots_if_needed, prune_excess_auto_snapshots,
};
pub(crate) use restore_swap::{check_game_snapshot, restore_game_snapshot};
pub use restore_swap::{
    restore_snapshot_zip_to_profile, restore_snapshot_zip_to_profile_checked,
    restore_snapshot_zip_to_profile_verified,
};
pub(crate) use transfer::{export_snapshot, import_save, stored_snapshot_path};

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use galvault_core::{
    CoreResult, GameProfile, GameStorageMode, MAX_ZIP_CENTRAL_DIRECTORY_BYTES, MAX_ZIP_ENTRIES,
    VaultLayout, ensure_child_path, ensure_no_reparse_points_under_root, ensure_not_reparse_point,
    is_reparse_point_meta, validate_local_save_subdirs, validate_safe_relative_path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 单份快照允许的最大打包/解压总字节上限（2 GiB，打包与回滚共用预算，确保落盘快照必定可安全回滚）。
const MAX_RESTORE_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// 单条目允许的最大打包/解压字节上限（512 MiB，打包与回滚共用预算）。
const MAX_RESTORE_ENTRY_BYTES: u64 = 512 * 1024 * 1024;

/// 未登记 ZIP 的磁盘大小上限，给本地文件头、中央目录与压缩开销预留空间。
const MAX_LEGACY_ZIP_BYTES: u64 = MAX_RESTORE_TOTAL_BYTES + 2 * MAX_ZIP_CENTRAL_DIRECTORY_BYTES;

/// 流式计算 SHA-256 缓冲区大小（64 KiB）。
const SHA256_BUF_BYTES: usize = 64 * 1024;

/// 默认手动快照备注文本。
pub const DEFAULT_MANUAL_SNAPSHOT_NOTE: &str = "手动存档点";

/// 默认退出自动快照备注文本。
pub const DEFAULT_AUTO_SNAPSHOT_NOTE: &str = "退出游戏自动备份";

pub(crate) const READ_ONLY_LOCAL_RESTORE: &str =
    "快照包含本体存档，请先关闭本体只读后再回滚本体存档子目录";
const LOCAL_SAVE_MANIFEST_PREFIX: &str = "GalVault localSaveSubdirs v1\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotExportResult {
    pub dest_zip_path: PathBuf,
    pub size_bytes: u64,
    pub snapshot_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportExternalSaveRequest {
    pub game_id: String,
    pub source_path: PathBuf,
    pub target_slot: ExternalSaveTargetSlot,
    #[serde(default)]
    pub replace_existing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ExternalSaveTargetSlot {
    AppDataRoaming,
    AppDataLocal,
    AppDataLocalLow,
    Documents,
    SavedGames,
    LocalSaveSubdir { relative_path: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportExternalSaveResult {
    pub backup_snapshot_id: String,
    pub imported_file_count: usize,
    pub imported_bytes: u64,
    pub target_path: PathBuf,
}

#[derive(Clone, Copy)]
struct SaveLimits {
    entries: usize,
    central_directory_bytes: u64,
    entry_bytes: u64,
    total_bytes: u64,
}

impl Default for SaveLimits {
    fn default() -> Self {
        Self {
            entries: MAX_ZIP_ENTRIES,
            central_directory_bytes: MAX_ZIP_CENTRAL_DIRECTORY_BYTES,
            entry_bytes: MAX_RESTORE_ENTRY_BYTES,
            total_bytes: MAX_RESTORE_TOTAL_BYTES,
        }
    }
}

#[derive(Default)]
struct SaveBudget {
    limits: SaveLimits,
    entries: usize,
    files: usize,
    bytes: u64,
    central_directory_bytes: u64,
}

impl SaveBudget {
    /// 仅按最终 ZIP 的 UTF-8 条目名计费。目录的结尾斜杠也占一个字节。
    fn check_zip_entry(&mut self, name: &str, is_directory: bool, size: u64) -> Result<(), String> {
        self.check(Path::new(name), is_directory, size)?;
        self.central_directory_bytes += 46 + name.len() as u64 + u64::from(is_directory);
        if self.central_directory_bytes > self.limits.central_directory_bytes {
            return Err(format!(
                "安全拦截：快照 ZIP 中央目录超出上限 {} 字节",
                self.limits.central_directory_bytes
            ));
        }
        Ok(())
    }

    fn check(&mut self, path: &Path, is_directory: bool, size: u64) -> Result<u64, String> {
        self.entries += 1;
        if self.entries > self.limits.entries {
            return Err(format!(
                "安全拦截：存档条目数超出上限 {}",
                self.limits.entries
            ));
        }
        if is_directory && size != 0 {
            return Err(format!("安全拦截：存档目录条目 {path:?} 含有文件数据"));
        }
        if size > self.limits.entry_bytes {
            return Err(format!(
                "安全拦截：存档单文件 {path:?} 体积超出允许上限（{} 字节）",
                self.limits.entry_bytes
            ));
        }
        let limit = self
            .limits
            .entry_bytes
            .min(self.limits.total_bytes - self.bytes);
        if size > limit {
            return Err(format!(
                "安全拦截：存档总解压体积超出总字节上限（{} 字节），至少超出 {} 字节",
                self.limits.total_bytes,
                size - limit
            ));
        }
        self.bytes += size;
        self.files += usize::from(!is_directory);
        Ok(limit)
    }
}

pub(crate) fn raw_game_root(vault: &VaultLayout, game: &GameProfile) -> PathBuf {
    match &game.storage_mode {
        GameStorageMode::ManagedInVault => vault.games_dir().join(&game.game_id),
        GameStorageMode::ExternalReference { root_dir } => root_dir.clone(),
    }
}

fn checked_child(root: &Path, relative: &Path) -> Result<PathBuf, String> {
    checked_child_path(root, relative).map_err(|e| e.to_string())
}

fn checked_child_path(root: &Path, relative: &Path) -> CoreResult<PathBuf> {
    let path = root.join(relative);
    ensure_no_reparse_points_under_root(root, &path)?;
    ensure_child_path(root, &path)
}

fn optional_directory(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_reparse_point_meta(&meta) => {
            Err(format!("安全拦截：存档目录 {path:?} 为重解析点"))
        }
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(format!("存档路径 {path:?} 不是普通目录")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("检查存档目录 {path:?} 失败：{err}")),
    }
}

/// 从句柄再次校验普通文件类型。Windows 打开时禁止跟随叶节点重解析点及并发写入。
fn open_save_file(path: &Path) -> Result<File, String> {
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .share_mode(FILE_SHARE_READ.0)
        .open(path)
        .map_err(|e| format!("打开存档文件 {path:?} 失败：{e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取存档文件 {path:?} 元数据失败：{e}"))?;
    if is_reparse_point_meta(&meta) || !meta.is_file() {
        return Err(format!(
            "安全拦截：存档文件 {path:?} 为重解析点或非普通文件"
        ));
    }
    Ok(file)
}

/// 校验快照标识符格式安全性（仅允许 ASCII 字母、数字、`-` 与 `_`，长度 `1..=80`）。
pub fn validate_snapshot_id(snapshot_id: &str) -> Result<(), String> {
    let trimmed = snapshot_id.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(format!("非法的快照 ID 长度：{:?}", snapshot_id));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("快照 ID 包含非法字符：{:?}", snapshot_id));
    }
    Ok(())
}

/// 基于任意已打开的读取流计算精确小写 64 位 SHA-256 摘要（可用于同句柄校验消除 TOCTOU）。
pub fn compute_reader_sha256<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; SHA256_BUF_BYTES];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("读取数据流计算 SHA-256 失败：{e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

/// 校验文件非重解析点后计算其精确小写 64 位 SHA-256 摘要。
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    ensure_not_reparse_point(path)
        .map_err(|e| format!("安全拦截：计算哈希的目标为重解析点：{e}"))?;
    let mut file =
        File::open(path).map_err(|e| format!("打开文件 {:?} 计算 SHA-256 失败：{e}", path))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("读取文件 {:?} 元数据失败：{e}", path))?;
    if !meta.is_file() {
        return Err(format!("路径 {:?} 不是普通文件，无法计算 SHA-256", path));
    }
    compute_reader_sha256(&mut file)
}

/// 已提交操作的清理结果。残留不改变业务提交结果。
#[derive(Debug, Default)]
pub(crate) struct DirectoryCleanup {
    pub(crate) residual_dirs: Vec<PathBuf>,
    pub(crate) first_error: Option<String>,
}

impl DirectoryCleanup {
    pub(crate) fn report(&self, operation: &str) {
        if let Some(warning) = self.warning(operation) {
            eprintln!("{warning}");
        }
    }

    pub(crate) fn warning(&self, operation: &str) -> Option<String> {
        self.first_error.as_ref().map(|error| {
            let paths = self
                .residual_dirs
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>();
            format!(
                "警告：{operation}已提交，残留目录为 {}。首个清理错误：{error}",
                paths.join("、")
            )
        })
    }
}

/// 只接受本次提交明确移出的根目录，绝不按前缀搜集旧备份。
pub(crate) fn cleanup_committed_dirs<'a>(
    dirs: impl IntoIterator<Item = &'a Path>,
) -> DirectoryCleanup {
    let mut cleanup = DirectoryCleanup::default();
    for dir in dirs {
        if let Err(err) = remove_directory(dir, true) {
            cleanup.first_error.get_or_insert(err);
            cleanup.residual_dirs.push(dir.to_owned());
        }
    }
    cleanup
}

const BACKUP_PREFIX: &str = "_save_backup_";

/// 常规清理没有删除切换备份的权限，补偿失败时其原名即为保留标记。
pub fn remove_dir_all_force(target_dir: &Path) -> Result<(), String> {
    remove_directory(target_dir, false)
}

fn remove_directory(dir: &Path, committed: bool) -> Result<(), String> {
    let path = crate::sentinel::to_verbatim_path(dir);
    remove_tree_entry(&path, true, committed)
}

/// 从根开始使用扩展路径，保留尾部句点和空格。只移除重解析点本身。
fn remove_tree_entry(path: &Path, root: bool, committed: bool) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("检查待清理路径 {} 失败：{e}", path.display())),
    };
    if is_reparse_point_meta(&meta) {
        let remove = if meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        };
        return remove.map_err(|e| format!("移除重解析点 {} 失败：{e}", path.display()));
    }
    if root && !meta.is_dir() {
        return Err(format!("待清理路径 {} 不是目录", path.display()));
    }
    if meta.is_dir()
        && !committed
        && path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix(BACKUP_PREFIX))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(format!("保留未确认提交的恢复备份 {}", path.display()));
    }
    if meta.permissions().readonly() {
        clear_readonly_if_needed(path)
            .map_err(|e| format!("清除 {} 的只读属性失败：{e}", path.display()))?;
    }
    if !meta.is_dir() {
        return fs::remove_file(path).map_err(|e| format!("清理文件 {} 失败：{e}", path.display()));
    }
    let entries =
        fs::read_dir(path).map_err(|e| format!("遍历待清理目录 {} 失败：{e}", path.display()))?;
    let mut first_error = None;
    for entry in entries {
        let result = entry
            .map_err(|e| format!("读取目录 {} 的条目失败：{e}", path.display()))
            .and_then(|entry| remove_tree_entry(&entry.path(), false, false));
        if let Err(err) = result {
            first_error.get_or_insert(err);
        }
    }
    if let Some(err) = first_error {
        return Err(err);
    }
    fs::remove_dir(path).map_err(|e| format!("清理目录 {} 失败：{e}", path.display()))
}

fn clear_readonly_if_needed(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_point_meta(&meta) {
        return Ok(());
    }
    let mut perms = meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn declared_local_dirs(game: &GameProfile) -> Result<Vec<PathBuf>, String> {
    validate_local_save_subdirs(&game.policy.local_save_subdirs)
        .map_err(|e| e.to_string())?
        .iter()
        .map(|sub| validate_safe_relative_path(sub).map_err(|e| e.to_string()))
        .collect()
}

fn is_zip_path(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("zip"))
}

fn path_to_slash_string(p: &Path) -> String {
    let mut parts = Vec::new();
    for comp in p.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests;
