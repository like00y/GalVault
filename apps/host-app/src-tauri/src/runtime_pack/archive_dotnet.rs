//! 安全解压、暂存文件摘要与 .NET 双架构合并校验。

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use galvault_core::{
    MAX_ZIP_ENTRIES, RuntimeModuleId, VaultLayout, ensure_child_path,
    ensure_no_reparse_points_under_root, ensure_not_reparse_point, is_reparse_point_meta,
    validate_safe_relative_path,
};

use super::manifest::{
    RECEIPT_FILE_NAME, RuntimeFileDigest, RuntimeModuleManifestEntry, RuntimeModuleReceipt,
    RuntimeVerificationState, evaluate_receipt_verification_state,
};
use super::verify_download::{
    STREAM_BUFFER_BYTES, compute_file_sha256_hex, has_any_entries, is_dangerous_runtime_file,
    resolve_module_dir,
};

/// 单次 ZIP 解压允许的最大累计字节上限（2 GiB），防御 Zip Bomb 耗尽磁盘。
pub(super) const MAX_ZIP_EXTRACT_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// 在宿主机纯静态流式解压 `.zip` 归档，严格拦截 `..` 路径穿越（Zip-Slip）、绝对路径、保留设备名、
/// 符号链接/重解析点、条目总数泛洪（`<= MAX_ZIP_ENTRIES`）与前置剩余字节预算（`take(remaining + 1)`）。
pub(super) fn extract_zip_safely(zip_path: &Path, dest_dir: &Path) -> Result<(), String> {
    extract_zip_safely_with_limits(
        zip_path,
        dest_dir,
        MAX_ZIP_ENTRIES,
        MAX_ZIP_EXTRACT_TOTAL_BYTES,
    )
}

/// 带显式条目上限与累计字节预算的宿主机安全 ZIP 解压实现（供生产调用与单测边界验证共用）。
pub fn extract_zip_safely_with_limits(
    zip_path: &Path,
    dest_dir: &Path,
    max_entries: usize,
    max_total_bytes: u64,
) -> Result<(), String> {
    ensure_not_reparse_point(zip_path)
        .map_err(|e| format!("安全拦截：待解压 ZIP 文件包含重解析点：{e}"))?;
    ensure_not_reparse_point(dest_dir)
        .map_err(|e| format!("安全拦截：ZIP 解压目标根目录包含重解析点：{e}"))?;

    let file =
        File::open(zip_path).map_err(|e| format!("打开 ZIP 归档 {:?} 失败：{e}", zip_path))?;
    let mut archive = crate::sentinel::open_preflighted_zip(file, max_entries)
        .map_err(|e| format!("解析 ZIP 归档 {:?} 失败：{e}", zip_path))?;

    if archive.len() > max_entries {
        return Err(format!(
            "安全拦截：ZIP 归档条目总数 {} 超过上限 {}",
            archive.len(),
            max_entries
        ));
    }

    let mut total_written: u64 = 0;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("读取 ZIP 条目 #{idx} 失败：{e}"))?;

        let raw_name = entry.name().to_string();
        if entry.is_symlink() {
            return Err(format!(
                "安全拦截：ZIP 归档包含禁止的符号链接条目 {:?}",
                raw_name
            ));
        }

        let is_dir_entry = entry.is_dir() || raw_name.ends_with('/') || raw_name.ends_with('\\');
        let trimmed_rel = raw_name.trim_end_matches(['/', '\\']);
        if trimmed_rel.is_empty() {
            continue;
        }

        let safe_rel = validate_safe_relative_path(trimmed_rel).map_err(|e| {
            format!(
                "安全拦截（疑似 Zip-Slip 路径穿越）：ZIP 条目 {:?} 校验失败：{e}",
                raw_name
            )
        })?;

        let raw_out_path = dest_dir.join(&safe_rel);
        ensure_no_reparse_points_under_root(dest_dir, &raw_out_path).map_err(|e| {
            format!(
                "安全拦截：ZIP 解压目标路径 {:?} 命中重解析点：{e}",
                raw_name
            )
        })?;
        let out_path = ensure_child_path(dest_dir, &raw_out_path).map_err(|e| {
            format!(
                "安全拦截：ZIP 条目 {:?} 越出解压目标目录边界：{e}",
                raw_name
            )
        })?;

        if is_dir_entry {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("创建解压子目录 {:?} 失败：{e}", out_path))?;
            continue;
        }

        let remaining_budget = max_total_bytes.saturating_sub(total_written);
        if entry.size() > remaining_budget {
            return Err(format!(
                "安全拦截：ZIP 条目 {:?} 声明体积 {} 字节超过剩余解压预算 {} 字节（上限 {} 字节）",
                raw_name,
                entry.size(),
                remaining_budget,
                max_total_bytes
            ));
        }

        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建解压父目录 {:?} 失败：{e}", parent))?;
        }

        let mut out_file = File::create(&out_path)
            .map_err(|e| format!("创建解压文件 {:?} 失败：{e}", out_path))?;

        let mut limited_reader = (&mut entry).take(remaining_budget.saturating_add(1));
        let mut buf = vec![0u8; STREAM_BUFFER_BYTES];
        loop {
            let n = limited_reader
                .read(&mut buf)
                .map_err(|e| format!("流式解压条目 {:?} 失败：{e}", raw_name))?;
            if n == 0 {
                break;
            }
            total_written = total_written.saturating_add(n as u64);
            if total_written > max_total_bytes {
                drop(out_file);
                let _ = fs::remove_file(&out_path);
                return Err(format!(
                    "安全拦截：ZIP 解压累计体积超过 {} 字节安全上限",
                    max_total_bytes
                ));
            }
            out_file
                .write_all(&buf[..n])
                .map_err(|e| format!("写入解压文件 {:?} 失败：{e}", out_path))?;
        }
    }

    Ok(())
}

pub(super) fn stage_raw_file_safely(
    source_file: &Path,
    dest_dir: &Path,
    target_file_name: &str,
) -> Result<(), String> {
    let safe_rel = validate_safe_relative_path(target_file_name)
        .map_err(|e| format!("原始单文件目标名 {:?} 不安全：{e}", target_file_name))?;
    if safe_rel.components().count() != 1 {
        return Err(format!(
            "原始单文件目标名必须是不含子目录的文件名：{target_file_name}"
        ));
    }
    let out_path = ensure_child_path(dest_dir, &dest_dir.join(&safe_rel))
        .map_err(|e| format!("原始单文件目标路径越界：{e}"))?;
    fs::copy(source_file, &out_path)
        .map_err(|e| format!("复制原始运行库文件至 {:?} 失败：{e}", out_path))?;
    Ok(())
}

/// 整棵回收树共享剩余预算，保留本机已安装的 .NET 另一架构时不传入预算。
pub(super) struct SandboxCopyBudget {
    pub file_limit: u64,
    pub remaining: u64,
}

pub(super) fn copy_clean_tree_to_staged(
    src_root: &Path,
    dst_root: &Path,
    mut budget: Option<SandboxCopyBudget>,
) -> Result<(), String> {
    ensure_not_reparse_point(src_root)
        .map_err(|e| format!("安全拦截：待复制源根目录 {:?} 包含重解析点：{e}", src_root))?;
    ensure_not_reparse_point(dst_root)
        .map_err(|e| format!("安全拦截：目标暂存根目录 {:?} 包含重解析点：{e}", dst_root))?;
    copy_dir_recursive_checked(src_root, src_root, dst_root, &mut budget)
}

fn copy_dir_recursive_checked(
    src_base: &Path,
    current_src: &Path,
    dst_base: &Path,
    budget: &mut Option<SandboxCopyBudget>,
) -> Result<(), String> {
    let entries = fs::read_dir(current_src)
        .map_err(|e| format!("读取沙盒拆包输出目录 {:?} 失败：{e}", current_src))?;

    for item in entries {
        let entry = item.map_err(|e| format!("读取输出目录条目失败：{e}"))?;
        let path = entry.path();
        let file_name = entry.file_name();
        let file_name_lossy = file_name.to_string_lossy();

        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("检查沙盒输出文件 {:?} 元数据失败：{e}", path))?;
        if is_reparse_point_meta(&meta) {
            return Err(format!(
                "安全拦截：沙盒输出目录包含符号链接或重解析点 {:?}",
                path
            ));
        }

        // 跳过我们自己创建的空 `extracted` 容器子目录（当回退扫描 sandbox_output_host 时）
        if current_src == src_base
            && file_name_lossy.eq_ignore_ascii_case("extracted")
            && meta.is_dir()
            && !has_any_entries(&path)?
        {
            continue;
        }

        let rel = path
            .strip_prefix(src_base)
            .map_err(|e| format!("计算沙盒输出相对路径失败：{e}"))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let safe_rel = validate_safe_relative_path(&rel_str)
            .map_err(|e| format!("沙盒输出相对路径 {:?} 不安全：{e}", rel_str))?;
        let dst_path = ensure_child_path(dst_base, &dst_base.join(&safe_rel))
            .map_err(|e| format!("沙盒输出目标路径越界：{e}"))?;

        if meta.is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("创建目标子目录 {:?} 失败：{e}", dst_path))?;
            copy_dir_recursive_checked(src_base, &path, dst_base, budget)?;
        } else if meta.is_file() {
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("创建目标父目录 {:?} 失败：{e}", parent))?;
            }
            if let Some(budget) = budget {
                if meta.len() > budget.remaining {
                    return Err(format!(
                        "安全拦截：沙盒拆包产物累计大小超过上限，剩余 {} 字节，无法回收 {rel_str:?}",
                        budget.remaining
                    ));
                }
                // 实际写流同样限额，文件在读取期间增长也不能突破累计预算。
                let limit = budget.file_limit.min(budget.remaining);
                let copied = super::verify_download::copy_regular_file_stream_checked(
                    &path, &dst_path, limit,
                )?;
                budget.remaining -= copied;
            } else {
                fs::copy(&path, &dst_path)
                    .map_err(|e| format!("迁入提取文件 {dst_path:?} 失败：{e}"))?;
            }
        }
    }

    Ok(())
}

/// 递归收集模块目录下除 `.galvault_receipt.json` 外的全部文件及其大小、SHA-256（按相对路径升序排列）。
pub(super) fn collect_module_files_readonly(
    module_dir: &Path,
) -> Result<Vec<RuntimeFileDigest>, String> {
    ensure_not_reparse_point(module_dir).map_err(|e| {
        format!(
            "安全拦截：待校验模块根目录 {:?} 包含重解析点：{e}",
            module_dir
        )
    })?;
    let mut list = Vec::new();
    collect_files_digest_recursive(module_dir, module_dir, &mut list)?;
    list.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(list)
}

fn collect_files_digest_recursive(
    root: &Path,
    current: &Path,
    out: &mut Vec<RuntimeFileDigest>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(current).map_err(|e| format!("读取模块目录 {:?} 失败：{e}", current))?;

    for item in entries {
        let entry = item.map_err(|e| format!("遍历模块目录失败：{e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取模块文件元数据 {:?} 失败：{e}", path))?;

        if is_reparse_point_meta(&meta) {
            return Err(format!("模块目录内检出非法符号链接或重解析点：{:?}", path));
        }

        if meta.is_dir() {
            collect_files_digest_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("剥离模块根前缀失败：{e}"))?;
            let rel_slash = rel.to_string_lossy().replace('\\', "/");
            if rel_slash.eq_ignore_ascii_case(RECEIPT_FILE_NAME) {
                continue;
            }
            validate_safe_relative_path(&rel_slash)
                .map_err(|e| format!("模块目录内包含非法文件路径 {:?}：{e}", rel_slash))?;
            let sha256 = compute_file_sha256_hex(&path)?;
            out.push(RuntimeFileDigest {
                relative_path: rel_slash,
                size_bytes: meta.len(),
                sha256,
            });
        }
    }

    Ok(())
}

pub(super) fn contains_dangerous_script_files(
    files: &[RuntimeFileDigest],
    module_id: RuntimeModuleId,
) -> bool {
    files
        .iter()
        .any(|f| is_dangerous_runtime_file(Path::new(&f.relative_path), module_id))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DotNetPeerArch {
    X86,
    X64,
}

fn is_dotnet_x86_rel_path(rel_slash: &str) -> bool {
    rel_slash
        .split('/')
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case("x86"))
}

/// 用既有 `.NET` 回执核验暂存副本中待保留架构的全部文件：
/// 1. 旧回执必须存在、非重解析点、可解析且自身对应 `Verified` 状态；
/// 2. 待保留架构下的全部常规文件必须 100% 登记在旧回执 `files` 清单中，无漏登、无多出、无缺失、无重解析点、无危险脚本；
/// 3. 逐文件大小与 SHA-256 必须与旧回执精确匹配；任一异常立即中止，绝不将已损坏的旧架构洗白为 `Verified`。
pub(super) fn verify_existing_dotnet_peer_arch_integrity(
    existing_dir: &Path,
    staged_content_dir: &Path,
    entry: &RuntimeModuleManifestEntry,
    peer_arch: DotNetPeerArch,
) -> Result<(), String> {
    let arch_label = match peer_arch {
        DotNetPeerArch::X86 => "x86",
        DotNetPeerArch::X64 => "x64",
    };

    let receipt_path = existing_dir.join(RECEIPT_FILE_NAME);
    let receipt_meta = fs::symlink_metadata(&receipt_path).map_err(|e| {
        format!(
            "安全拦截：已有 .NET 运行库目录缺少完整性回执 {RECEIPT_FILE_NAME}（{e}），拒绝合并保留未验证的 {arch_label} 架构文件"
        )
    })?;
    if is_reparse_point_meta(&receipt_meta) || !receipt_meta.is_file() {
        return Err(format!(
            "安全拦截：已有 .NET 回执 {RECEIPT_FILE_NAME} 为重解析点或非普通文件，拒绝合并保留 {arch_label} 架构"
        ));
    }

    let raw_receipt =
        galvault_core::read_string_limited(&receipt_path, super::MAX_RUNTIME_RECEIPT_BYTES)
            .map_err(|e| format!("读取已有 .NET 回执 {RECEIPT_FILE_NAME} 失败：{e}"))?;
    let old_receipt: RuntimeModuleReceipt = serde_json::from_str(&raw_receipt).map_err(|e| {
        format!(
            "安全拦截：已有 .NET 回执 {RECEIPT_FILE_NAME} 已损坏无法解析（{e}），拒绝合并保留 {arch_label} 架构"
        )
    })?;

    if old_receipt.module_id != RuntimeModuleId::DotNetXna || old_receipt.files.is_empty() {
        return Err(format!(
            "安全拦截：已有 .NET 回执内容无效（moduleId={:?}，文件数={}），拒绝合并保留 {arch_label} 架构",
            old_receipt.module_id,
            old_receipt.files.len()
        ));
    }

    let old_state = evaluate_receipt_verification_state(entry, &old_receipt);
    if old_state != RuntimeVerificationState::Verified {
        return Err(format!(
            "安全拦截：已有 .NET 回执当前校验状态为 {:?}（非 Verified），拒绝通过单架构导入合并洗白既有 {arch_label} 架构",
            old_state
        ));
    }

    let mut expected_peer_files: Vec<RuntimeFileDigest> = Vec::new();
    let mut seen_expected = HashSet::new();
    for item in &old_receipt.files {
        validate_safe_relative_path(&item.relative_path).map_err(|e| {
            format!(
                "安全拦截：已有 .NET 回执包含非法文件路径 {:?}（{e}），拒绝合并",
                item.relative_path
            )
        })?;
        ensure_child_path(
            staged_content_dir,
            &staged_content_dir.join(&item.relative_path),
        )
        .map_err(|e| {
            format!(
                "安全拦截：已有 .NET 回执登记路径 {:?} 越界（{e}），拒绝合并",
                item.relative_path
            )
        })?;
        let belongs_to_peer = match peer_arch {
            DotNetPeerArch::X86 => is_dotnet_x86_rel_path(&item.relative_path),
            DotNetPeerArch::X64 => !is_dotnet_x86_rel_path(&item.relative_path),
        };
        if belongs_to_peer {
            if !seen_expected.insert(item.relative_path.to_ascii_lowercase()) {
                return Err(format!(
                    "安全拦截：已有 .NET 回执对 {arch_label} 文件 {:?} 存在重复登记，拒绝合并",
                    item.relative_path
                ));
            }
            expected_peer_files.push(item.clone());
        }
    }

    if expected_peer_files.is_empty() {
        return Err(format!(
            "安全拦截：已有 .NET 回执中缺少任何 {arch_label} 架构文件完整性证据，拒绝合并保留"
        ));
    }
    expected_peer_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    let mut actual_peer_files = Vec::new();
    match peer_arch {
        DotNetPeerArch::X86 => {
            let x86_dir = staged_content_dir.join("x86");
            ensure_not_reparse_point(&x86_dir)
                .map_err(|e| format!("安全拦截：暂存 .NET x86 子目录包含重解析点：{e}"))?;
            collect_files_digest_recursive(staged_content_dir, &x86_dir, &mut actual_peer_files)?;
        }
        DotNetPeerArch::X64 => {
            collect_dotnet_x64_files_digest_readonly(staged_content_dir, &mut actual_peer_files)?;
        }
    }
    actual_peer_files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    if contains_dangerous_script_files(&actual_peer_files, RuntimeModuleId::DotNetXna) {
        return Err(format!(
            "安全拦截：已有 .NET {arch_label} 架构目录检出危险脚本文件，拒绝合并保留"
        ));
    }

    if actual_peer_files.len() != expected_peer_files.len() {
        return Err(format!(
            "安全拦截：已有 .NET {arch_label} 架构文件完整性校验失败（磁盘 {} 个文件，回执登记 {} 个文件，存在漏登、多出或缺失文件），已中止合并以防洗白损坏文件",
            actual_peer_files.len(),
            expected_peer_files.len()
        ));
    }

    for (actual, expected) in actual_peer_files.iter().zip(expected_peer_files.iter()) {
        if actual.relative_path != expected.relative_path
            || actual.size_bytes != expected.size_bytes
            || !actual.sha256.eq_ignore_ascii_case(&expected.sha256)
        {
            return Err(format!(
                "安全拦截：已有 .NET {arch_label} 架构文件 {:?} 与旧回执摘要不符（期望 {:?} {}B / {}，实际 {:?} {}B / {}），已中止合并保留并维持损坏告警",
                actual.relative_path,
                expected.relative_path,
                expected.size_bytes,
                expected.sha256,
                actual.relative_path,
                actual.size_bytes,
                actual.sha256
            ));
        }
    }

    Ok(())
}

fn collect_dotnet_x64_files_digest_readonly(
    existing_root: &Path,
    out: &mut Vec<RuntimeFileDigest>,
) -> Result<(), String> {
    ensure_not_reparse_point(existing_root)
        .map_err(|e| format!("安全拦截：已有 .NET 根目录包含重解析点：{e}"))?;
    let entries = fs::read_dir(existing_root)
        .map_err(|e| format!("读取已有 .NET 目录 {:?} 失败：{e}", existing_root))?;

    for item in entries {
        let entry = item.map_err(|e| format!("读取已有 .NET 目录项失败：{e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.eq_ignore_ascii_case("x86") || name_str.eq_ignore_ascii_case(RECEIPT_FILE_NAME)
        {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取已有 .NET 条目 {:?} 元数据失败：{e}", path))?;
        if is_reparse_point_meta(&meta) {
            return Err(format!("安全拦截：已有 .NET 目录包含重解析点 {:?}", path));
        }
        if meta.is_dir() {
            collect_files_digest_recursive(existing_root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(existing_root)
                .map_err(|e| format!("剥离 .NET 根前缀失败：{e}"))?;
            let rel_slash = rel.to_string_lossy().replace('\\', "/");
            validate_safe_relative_path(&rel_slash)
                .map_err(|e| format!("已有 .NET 文件路径 {:?} 非法：{e}", rel_slash))?;
            let sha256 = compute_file_sha256_hex(&path)?;
            out.push(RuntimeFileDigest {
                relative_path: rel_slash,
                size_bytes: meta.len(),
                sha256,
            });
        }
    }

    Ok(())
}

fn has_existing_dotnet_x64_entries(existing_root: &Path) -> Result<bool, String> {
    let entries = fs::read_dir(existing_root)
        .map_err(|e| format!("读取已有 .NET 目录 {:?} 失败：{e}", existing_root))?;
    for item in entries {
        let entry = item.map_err(|e| format!("读取已有 .NET 目录项失败：{e}"))?;
        let name_str = entry.file_name().to_string_lossy().into_owned();
        if name_str.eq_ignore_ascii_case("x86") || name_str.eq_ignore_ascii_case(RECEIPT_FILE_NAME)
        {
            continue;
        }
        return Ok(true);
    }
    Ok(false)
}

/// 本地导入单架构 `.NET` 包时，先复制另一架构，再用旧回执核验暂存副本，
/// 防止单架构包整体覆写完整双架构目录，也严防把已损坏的另一架构洗白为 `Verified`。
pub(super) fn preserve_existing_dotnet_peer_arch(
    vault: &VaultLayout,
    entry: &RuntimeModuleManifestEntry,
    staged_content_dir: &Path,
) -> Result<(), String> {
    let target_dir = resolve_module_dir(vault, RuntimeModuleId::DotNetXna)?;
    let target_meta = match fs::symlink_metadata(&target_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("检查已有 .NET 目录 {:?} 失败：{e}", target_dir)),
    };
    if is_reparse_point_meta(&target_meta) {
        return Err(format!(
            "安全拦截：已有 .NET 运行库目录 {:?} 为重解析点",
            target_dir
        ));
    }
    if !target_meta.is_dir() {
        return Err(format!(
            "安全拦截：已有 .NET 运行库路径 {:?} 不是合法目录",
            target_dir
        ));
    }

    let staged_has_root_dotnet = staged_content_dir.join("dotnet.exe").is_file();
    let staged_has_x86 = staged_content_dir.join("x86").is_dir();

    if staged_has_root_dotnet && !staged_has_x86 {
        // 本次仅导入 x64。已有 x86 内容复制到暂存目录后再校验。
        let existing_x86 = target_dir.join("x86");
        let x86_meta = match fs::symlink_metadata(&existing_x86) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("检查已有 .NET x86 目录失败：{e}")),
        };
        if is_reparse_point_meta(&x86_meta) || !x86_meta.is_dir() {
            return Err(format!(
                "安全拦截：已有 .NET x86 路径 {:?} 为重解析点或非目录",
                existing_x86
            ));
        }
        let mut children =
            fs::read_dir(&existing_x86).map_err(|e| format!("读取已有 .NET x86 目录失败：{e}"))?;
        if children
            .next()
            .transpose()
            .map_err(|e| format!("读取已有 .NET x86 目录项失败：{e}"))?
            .is_none()
        {
            return Ok(());
        }
        let dst_x86 = ensure_child_path(staged_content_dir, &staged_content_dir.join("x86"))
            .map_err(|e| format!("校验暂存 .NET x86 目录边界失败：{e}"))?;
        fs::create_dir_all(&dst_x86).map_err(|e| format!("创建暂存 .NET x86 目录失败：{e}"))?;
        copy_clean_tree_to_staged(&existing_x86, &dst_x86, None)?;
        verify_existing_dotnet_peer_arch_integrity(
            &target_dir,
            staged_content_dir,
            entry,
            DotNetPeerArch::X86,
        )?;
    } else if !staged_has_root_dotnet && staged_has_x86 {
        // 本次仅导入 x86。已有 x64 内容复制到暂存目录后再校验。
        if has_existing_dotnet_x64_entries(&target_dir)? {
            copy_existing_dotnet_x64_entries(&target_dir, staged_content_dir)?;
            verify_existing_dotnet_peer_arch_integrity(
                &target_dir,
                staged_content_dir,
                entry,
                DotNetPeerArch::X64,
            )?;
        }
    }

    Ok(())
}

fn copy_existing_dotnet_x64_entries(
    existing_root: &Path,
    staged_content_dir: &Path,
) -> Result<(), String> {
    ensure_not_reparse_point(existing_root)
        .map_err(|e| format!("安全拦截：已有 .NET 根目录包含重解析点：{e}"))?;
    let entries = fs::read_dir(existing_root)
        .map_err(|e| format!("读取已有 .NET 目录 {:?} 失败：{e}", existing_root))?;

    for item in entries {
        let entry = item.map_err(|e| format!("读取已有 .NET 目录项失败：{e}"))?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.eq_ignore_ascii_case("x86") || name_str.eq_ignore_ascii_case(RECEIPT_FILE_NAME)
        {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("读取已有 .NET 条目 {:?} 元数据失败：{e}", path))?;
        if is_reparse_point_meta(&meta) {
            return Err(format!("安全拦截：已有 .NET 目录包含重解析点 {:?}", path));
        }

        let safe_rel = validate_safe_relative_path(&name_str)
            .map_err(|e| format!("已有 .NET 条目名 {:?} 不安全：{e}", name_str))?;
        let dst_path = ensure_child_path(staged_content_dir, &staged_content_dir.join(&safe_rel))
            .map_err(|e| format!("合并保留 .NET x64 目标路径越界：{e}"))?;

        if meta.is_dir() {
            fs::create_dir_all(&dst_path)
                .map_err(|e| format!("创建保留 .NET x64 子目录 {:?} 失败：{e}", dst_path))?;
            copy_clean_tree_to_staged(&path, &dst_path, None)?;
        } else if meta.is_file() {
            fs::copy(&path, &dst_path)
                .map_err(|e| format!("保留复制 .NET x64 文件 {:?} 失败：{e}", dst_path))?;
        }
    }

    Ok(())
}
