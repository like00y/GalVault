//! 同句柄核验、恢复计划、暂存解压与目录切换。回滚和外部存档导入共用逆序补偿逻辑。

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use galvault_core::{
    GameProfile, SAVE_SUBDIR_NAMES, VaultLayout, ensure_no_reparse_points_in_path, paths_overlap,
    validate_local_save_subdirs, validate_safe_relative_path,
};
use uuid::Uuid;

use super::{
    BACKUP_PREFIX, DirectoryCleanup, LOCAL_SAVE_MANIFEST_PREFIX, READ_ONLY_LOCAL_RESTORE,
    SaveBudget, checked_child, cleanup_committed_dirs, compute_reader_sha256, declared_local_dirs,
    open_save_file, optional_directory, path_to_slash_string, raw_game_root, remove_dir_all_force,
};
use crate::sentinel::{check_save_entry, check_zip_save_entry, open_save_zip};

/// 安全校验并将指定 ZIP 快照文件一键回滚至 `<Vault>\Profiles\<GameID>\{Saves, Registry}`（不强制额外 SHA-256 核验，供测试或底层调用兼容）。
pub fn restore_snapshot_zip_to_profile(
    vault: &VaultLayout,
    game_id: &str,
    zip_path: &Path,
) -> Result<(), String> {
    restore_snapshot_zip_to_profile_checked(vault, game_id, zip_path, None, false)
}

/// 基于同一已打开文件句柄完成 SHA-256 完整性核验与回滚（消除校验与解压间的 TOCTOU）。
pub fn restore_snapshot_zip_to_profile_verified(
    vault: &VaultLayout,
    game_id: &str,
    zip_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    restore_snapshot_zip_to_profile_checked(vault, game_id, zip_path, expected_sha256, false)
}

/// 同句柄核验 SHA-256 + 可选干净性审查 + 条目数与前置总字节预算限制的安全回滚核心实现。
///
/// 防护机制：
/// - 校验目标 `zip_path` 与单游戏目录链路不含重解析点；
/// - 仅调用一次 `File::open(zip_path)`：若提供非空 `expected_sha256`，直接基于该同一句柄流式算摘要并比对，再 `seek(0)` 供 `ZipArchive` 读取；历史空摘要向后兼容放行并输出告警日志；
/// - 强制条目数 `<= MAX_ZIP_ENTRIES`（20_000），单文件上限 512 MiB，且每次解压以 `take(remaining_total.min(512 MiB) + 1)` 拦截超限；
/// - 逐条目调用 `validate_safe_relative_path` 拦截 `..`、绝对路径、盘符、ADS 与保留设备名（防 Zip-Slip），仅放行 `Saves/` 与 `Registry/` 前缀；
/// - 若 `require_clean == true`，在同一句柄解析出的 `ZipArchive` 上同步执行 `inspect_zip_archive_is_clean` 拒绝任何带毒快照；
/// - 先完整解压至同级临时 staging 区，全部通过后再三阶段原子替换正式目录。
pub fn restore_snapshot_zip_to_profile_checked(
    vault: &VaultLayout,
    game_id: &str,
    zip_path: &Path,
    expected_sha256: Option<&str>,
    require_clean: bool,
) -> Result<(), String> {
    restore_game_snapshot(
        vault,
        game_id,
        None,
        zip_path,
        expected_sha256,
        require_clean,
        || Ok(()),
    )
}

pub(super) fn open_verified_snapshot(
    zip_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<File, String> {
    ensure_no_reparse_points_in_path(zip_path).map_err(|e| e.to_string())?;
    let mut file = open_save_file(zip_path)?;
    if let Some(expected) = expected_sha256 {
        if expected.trim().is_empty() {
            eprintln!(
                "[GalVault][WARN] 快照 {zip_path:?} 缺少历史 SHA-256 摘要，继续执行路径与内容边界校验"
            );
        } else {
            let actual = compute_reader_sha256(&mut file)?;
            if !actual.eq_ignore_ascii_case(expected.trim()) {
                return Err(format!(
                    "安全拦截：快照 {zip_path:?} 的 SHA-256 完整性校验失败"
                ));
            }
            file.rewind()
                .map_err(|e| format!("重置快照文件偏移失败：{e}"))?;
        }
    }
    Ok(file)
}

pub(super) struct SaveZipEntry {
    pub(super) relative: PathBuf,
    pub(super) is_directory: bool,
    pub(super) size: u64,
    pub(super) limit: u64,
}

pub(super) fn snapshot_plan(
    archive: &mut zip::ZipArchive<impl Read + Seek>,
    game: Option<&GameProfile>,
    require_clean: bool,
) -> Result<(Vec<SaveZipEntry>, Vec<PathBuf>), String> {
    let mut entries = Vec::with_capacity(archive.len());
    let mut affected = HashSet::new();
    let mut declarations = game
        .map(declared_local_dirs)
        .transpose()?
        .unwrap_or_default();
    declarations.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    if let Some(manifest) = archive
        .comment()
        .strip_prefix(LOCAL_SAVE_MANIFEST_PREFIX.as_bytes())
    {
        let covered: Vec<String> =
            serde_json::from_slice(manifest).map_err(|e| format!("快照本体存档清单无效：{e}"))?;
        for sub in validate_local_save_subdirs(&covered).map_err(|e| e.to_string())? {
            if game.is_some_and(|game| game.policy.game_dir_read_only) {
                return Err(READ_ONLY_LOCAL_RESTORE.to_string());
            }
            check_save_entry(&sub, false)?;
            let relative = validate_safe_relative_path(&sub).map_err(|e| e.to_string())?;
            let declared = declarations
                .iter()
                .find(|path| {
                    relative_suffix(&relative, path).is_some_and(|rest| rest.as_os_str().is_empty())
                })
                .ok_or_else(|| format!("快照本体存档子目录 {sub:?} 未在当前策略中声明"))?;
            affected.insert(declared.clone());
        }
    }
    let mut budget = SaveBudget::default();
    let mut names = HashSet::new();
    for index in 0..archive.len() {
        let entry = archive
            .by_index_raw(index)
            .map_err(|e| format!("读取快照第 {index} 个条目失败：{e}"))?;
        let (relative, is_directory) = check_zip_save_entry(&entry, true, require_clean)?;
        let mut parts = relative.components();
        let relative = if parts
            .next()
            .is_some_and(|head| head.as_os_str().eq_ignore_ascii_case("GameLocal"))
        {
            if parts.as_path().as_os_str().is_empty() && !is_directory {
                return Err("安全拦截：不允许将 GameLocal 目录覆盖为普通文件".into());
            }
            if game.is_some_and(|game| game.policy.game_dir_read_only) {
                return Err(READ_ONLY_LOCAL_RESTORE.to_string());
            }
            check_save_entry(entry.name(), false)?;
            let subpath = parts.as_path();
            let Some((declared, suffix)) = declarations.iter().find_map(|declared| {
                relative_suffix(subpath, declared).map(|suffix| (declared, suffix))
            }) else {
                return Err(format!(
                    "安全拦截：快照条目 {:?} 不属于游戏已声明的本体存档子目录",
                    entry.name()
                ));
            };
            if suffix.as_os_str().is_empty() && !is_directory {
                return Err(format!(
                    "安全拦截：快照条目 {:?} 将本体存档目录覆盖为文件",
                    entry.name()
                ));
            }
            affected.insert(declared.clone());
            Path::new("GameLocal").join(declared).join(suffix)
        } else {
            enforce_saves_or_registry_prefix(&relative, is_directory)?
        };
        if !names.insert(path_to_slash_string(&relative).to_lowercase()) {
            return Err(format!("安全拦截：快照包含重复条目 {:?}", entry.name()));
        }
        let size = entry.size();
        let limit = budget.check(&relative, is_directory, size)?;
        entries.push(SaveZipEntry {
            relative,
            is_directory,
            size,
            limit,
        });
    }

    let mut roots = Vec::new();
    for declared in declarations
        .into_iter()
        .rev()
        .filter(|path| affected.contains(path))
    {
        if !roots
            .iter()
            .any(|parent: &PathBuf| relative_suffix(&declared, parent).is_some())
        {
            roots.push(declared);
        }
    }
    Ok((entries, roots))
}

pub(super) fn relative_suffix(path: &Path, prefix: &Path) -> Option<PathBuf> {
    let mut parts = path.components();
    for expected in prefix.components() {
        if parts.next()?.as_os_str().to_string_lossy().to_lowercase()
            != expected.as_os_str().to_string_lossy().to_lowercase()
        {
            return None;
        }
    }
    Some(parts.as_path().to_path_buf())
}

pub(crate) fn check_game_snapshot(
    game: &GameProfile,
    zip_path: &Path,
    expected_sha256: &str,
) -> Result<(), String> {
    let file = open_verified_snapshot(zip_path, Some(expected_sha256))?;
    let mut archive = open_save_zip(file)?;
    snapshot_plan(&mut archive, Some(game), true)?;
    Ok(())
}

/// 预检同一文件句柄，完整暂存各目录，再替换现用目录并复扫。
pub(crate) fn restore_game_snapshot(
    vault: &VaultLayout,
    game_id: &str,
    game: Option<&GameProfile>,
    zip_path: &Path,
    expected_sha256: Option<&str>,
    require_clean: bool,
    verify: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    vault
        .ensure_game_paths_no_reparse_points(game_id)
        .map_err(|e| e.to_string())?;
    let file = open_verified_snapshot(zip_path, expected_sha256)?;
    let mut archive = open_save_zip(file)?;
    let (entries, roots) = snapshot_plan(&mut archive, game, require_clean)
        .map_err(|err| format!("拒绝回滚：{err}"))?;
    let profile = vault.profile_dir(game_id).map_err(|e| e.to_string())?;
    let profile_parent = vault.profiles_dir();
    fs::create_dir_all(&profile_parent).map_err(|e| format!("准备档案仓目录失败：{e}"))?;
    let staging = TempSaveTree::new(&profile_parent)?;

    let mut swaps = Vec::new();
    for name in ["Saves", "Registry"] {
        let staged = staging.0.join(name);
        fs::create_dir(&staged).map_err(|e| format!("创建回滚暂存目录失败：{e}"))?;
        swaps.push(SaveDirSwap::new(
            profile.join(name),
            Some(staged),
            &profile_parent,
        ));
    }
    for sub in SAVE_SUBDIR_NAMES {
        fs::create_dir(staging.0.join("Saves").join(sub))
            .map_err(|e| format!("创建回滚临时存档骨架失败：{e}"))?;
    }

    let local_staging = if let Some(game) = game.filter(|_| !roots.is_empty()) {
        let game_root = raw_game_root(vault, game);
        ensure_no_reparse_points_in_path(&game_root).map_err(|e| e.to_string())?;
        let local = TempSaveTree::new(&game_root)?;
        Some((local, game_root))
    } else {
        None
    };

    for (index, entry) in entries.iter().enumerate() {
        let stage = if entry.relative.starts_with("GameLocal") {
            let (local, _) = local_staging.as_ref().ok_or("缺少本体存档暂存目录")?;
            &local.0
        } else {
            &staging.0
        };
        extract_save_entry(&mut archive, index, entry, stage)?;
    }
    if let Some((local, game_root)) = &local_staging {
        for relative in roots {
            let live = checked_child(game_root, &relative)?;
            for swap in &swaps {
                if paths_overlap(&swap.live, &live).map_err(|e| e.to_string())? {
                    return Err(format!("快照目标目录 {live:?} 与其他回滚目录重叠"));
                }
            }
            // 已声明但未解包出目录时只备份现用目录，恢复快照中的缺失状态。
            let staged = local.0.join("GameLocal").join(&relative);
            let staged = optional_directory(&staged)?.then_some(staged);
            swaps.push(SaveDirSwap::new(live, staged, game_root));
        }
    }
    switch_save_dirs(&mut swaps, verify, |from, to| fs::rename(from, to))?.report("快照回滚");
    Ok(())
}

pub(super) fn extract_save_entry(
    archive: &mut zip::ZipArchive<impl Read + Seek>,
    index: usize,
    entry: &SaveZipEntry,
    stage: &Path,
) -> Result<(), String> {
    let target = checked_child(stage, &entry.relative)?;
    if entry.is_directory {
        return fs::create_dir_all(&target)
            .map_err(|e| format!("创建存档暂存目录 {target:?} 失败：{e}"));
    }
    let input = archive
        .by_index(index)
        .map_err(|e| format!("读取 ZIP 存档 {:?} 失败：{e}", entry.relative))?;
    copy_save_entry(input, &target, entry.size, entry.limit, false)
}

pub(super) fn copy_save_entry(
    input: impl Read,
    target: &Path,
    size: u64,
    limit: u64,
    overwrite: bool,
) -> Result<(), String> {
    let parent = target.parent().ok_or("存档暂存文件缺少父目录")?;
    fs::create_dir_all(parent).map_err(|e| format!("创建存档暂存父目录 {parent:?} 失败：{e}"))?;
    let mut options = OpenOptions::new();
    options.write(true);
    if overwrite {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut output = options
        .open(target)
        .map_err(|e| format!("写入存档暂存文件 {target:?} 失败：{e}"))?;
    let copied = io::copy(&mut input.take(limit.saturating_add(1)), &mut output)
        .map_err(|e| format!("复制或解压存档 {target:?} 失败：{e}"))?;
    if copied > limit || copied != size {
        return Err(format!(
            "安全拦截：存档文件 {target:?} 实际体积超限或与预期不符"
        ));
    }
    output
        .flush()
        .map_err(|e| format!("刷新存档暂存文件 {target:?} 失败：{e}"))
}

pub(super) struct TempSaveTree(pub(super) PathBuf);

impl TempSaveTree {
    pub(super) fn new(parent: &Path) -> Result<Self, String> {
        let dir = parent.join(format!("_save_stage_{}", Uuid::new_v4().simple()));
        fs::create_dir(&dir).map_err(|e| format!("创建存档暂存目录 {dir:?} 失败：{e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for TempSaveTree {
    fn drop(&mut self) {
        if let Err(err) = remove_dir_all_force(&self.0) {
            eprintln!(
                "警告：存档暂存目录残留于 {}。首个清理错误：{err}",
                self.0.display()
            );
        }
    }
}

pub(super) struct SaveDirSwap {
    live: PathBuf,
    staged: Option<PathBuf>,
    pub(super) backup: PathBuf,
    backed_up: bool,
    applied: bool,
}

impl SaveDirSwap {
    pub(super) fn new(live: PathBuf, staged: Option<PathBuf>, backup_parent: &Path) -> Self {
        let backup = backup_parent.join(format!("{BACKUP_PREFIX}{}", Uuid::new_v4().simple()));
        Self {
            live,
            staged,
            backup,
            backed_up: false,
            applied: false,
        }
    }
}

fn prepare_swap_parents(path: &Path, created: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut dir = path.parent();
    while let Some(parent) = dir {
        if optional_directory(parent)? {
            break;
        }
        missing.push(parent);
        dir = parent.parent();
    }
    for parent in missing.into_iter().rev() {
        fs::create_dir(parent).map_err(|e| format!("创建存档目录 {parent:?} 失败：{e}"))?;
        created.push(parent.to_path_buf());
    }
    Ok(())
}

/// 先备份全部现用目录，再应用已经完整暂存的目录。补偿失败保留原始备份。
pub(super) fn switch_save_dirs(
    dirs: &mut [SaveDirSwap],
    verify: impl FnOnce() -> Result<(), String>,
    mut rename: impl FnMut(&Path, &Path) -> io::Result<()>,
) -> Result<DirectoryCleanup, String> {
    if dirs.iter().any(|dir| dir.applied || dir.backed_up) {
        return Err("目录切换计划已使用，拒绝复用以保护原始备份".into());
    }
    let mut created = Vec::new();
    let result = (|| {
        for dir in &mut *dirs {
            ensure_no_reparse_points_in_path(&dir.live).map_err(|e| e.to_string())?;
            if dir.staged.is_some() {
                prepare_swap_parents(&dir.live, &mut created)?;
            }
            if optional_directory(&dir.live)? {
                rename(&dir.live, &dir.backup)
                    .map_err(|e| format!("备份现用目录 {:?} 失败：{e}", dir.live))?;
                dir.backed_up = true;
            }
        }
        for dir in &mut *dirs {
            if let Some(staged) = &dir.staged {
                rename(staged, &dir.live)
                    .map_err(|e| format!("应用存档目录 {:?} 失败：{e}", dir.live))?;
                dir.applied = true;
            }
        }
        verify()
    })();

    if let Err(err) = result {
        let mut failures = Vec::new();
        for dir in dirs.iter().rev() {
            let restore = (|| {
                if dir.applied
                    && let Some(staged) = &dir.staged
                {
                    rename(&dir.live, staged)?;
                }
                if dir.backed_up {
                    rename(&dir.backup, &dir.live)?;
                }
                Ok::<_, io::Error>(())
            })();
            if let Err(cause) = restore {
                failures.push(format!(
                    "无法恢复 {:?}，请检查备份 {:?}：{cause}",
                    dir.live, dir.backup
                ));
            }
        }
        for path in created.iter().rev() {
            if let Err(cause) = fs::remove_dir(path) {
                failures.push(format!("无法清理新建的存档父目录 {path:?}：{cause}"));
            }
        }
        return if failures.is_empty() {
            Err(err)
        } else {
            Err(format!(
                "致命错误：存档操作失败且补偿失败。{err}；{}",
                failures.join("；")
            ))
        };
    }

    // 只有全部切换和复扫成功，才能清理本次确实移出的目录。
    Ok(cleanup_committed_dirs(
        dirs.iter()
            .filter(|dir| dir.backed_up)
            .map(|dir| dir.backup.as_path()),
    ))
}

/// 强制校验快照内部相对路径必须以 `Saves` 或 `Registry` 作为顶层目录，并返回首段大小写规范化后的路径。
fn enforce_saves_or_registry_prefix(
    safe_rel: &Path,
    is_dir_entry: bool,
) -> Result<PathBuf, String> {
    let mut comps = safe_rel.components();
    let Some(Component::Normal(first_os)) = comps.next() else {
        return Err(format!(
            "安全拦截：快照路径 {:?} 缺失有效首段组件",
            safe_rel
        ));
    };

    let first_str = first_os.to_string_lossy();
    let canonical_head = if first_str.eq_ignore_ascii_case("Saves") {
        "Saves"
    } else if first_str.eq_ignore_ascii_case("Registry") {
        "Registry"
    } else {
        return Err(format!(
            "安全拦截：快照仅允许包含 Saves/ 或 Registry/ 下的条目，拒绝越界路径 {:?}",
            safe_rel
        ));
    };

    let mut rebuilt = PathBuf::from(canonical_head);
    let mut sub_count = 0usize;
    for c in comps {
        match c {
            Component::Normal(seg) => {
                rebuilt.push(seg);
                sub_count += 1;
            }
            _ => {
                return Err(format!(
                    "安全拦截：快照路径 {:?} 包含非法路径组件",
                    safe_rel
                ));
            }
        }
    }

    let standard_save_dir = canonical_head == "Saves"
        && sub_count == 1
        && rebuilt.file_name().is_some_and(|name| {
            SAVE_SUBDIR_NAMES
                .iter()
                .any(|sub| name.eq_ignore_ascii_case(sub))
        });
    if !is_dir_entry && (sub_count == 0 || standard_save_dir) {
        return Err(format!(
            "安全拦截：不允许将快照目录 {:?} 覆盖为普通文件",
            safe_rel
        ));
    }

    Ok(rebuilt)
}
