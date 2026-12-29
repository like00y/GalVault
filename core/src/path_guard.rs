//! 路径规范化、防路径穿越、保留设备名拦截、重解析点防线与双向重叠校验。

use std::path::{Component, Path, PathBuf};

use crate::error::{CoreError, CoreResult};

/// 游戏唯一标识符允许的最大字符长度。
pub const MAX_GAME_ID_LEN: usize = 64;

/// Windows 文件属性位：`FILE_ATTRIBUTE_REPARSE_POINT`（涵盖 Symlink、目录联接 Junction、挂载点等）。
pub const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// 基于 `std::fs::Metadata` 判断文件或目录是否为重解析点（在 Windows 上同时检测 `is_symlink()` 与
/// `FILE_ATTRIBUTE_REPARSE_POINT`，解决 Rust `is_symlink()` 遗漏 NTFS Junction 等重解析点的问题）。
pub fn is_reparse_point_meta(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// 查询路径对应的原始目录项是否为重解析点（不跟随链接；路径不存在时返回 `Ok(false)`）。
pub fn is_reparse_point_path(path: &Path) -> CoreResult<bool> {
    match symlink_metadata_optional(path)? {
        Some(meta) => Ok(is_reparse_point_meta(&meta)),
        None => Ok(false),
    }
}

/// 校验单个路径自身不为重解析点（若路径尚未创建则放行；若命中重解析点返回 [`CoreError::ReparsePointDetected`]）。
pub fn ensure_not_reparse_point(path: &Path) -> CoreResult<()> {
    if is_reparse_point_path(path)? {
        return Err(CoreError::ReparsePointDetected {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

/// 在调用 `canonicalize` 之前，逐级校验从 `root` 到 `target` 之间每一级已存在的路径组件均非重解析点。
///
/// 典型用途：校验 `<Vault>` 固定根及其单游戏子目录（如 `Profiles/<GameID>`、`Games/<GameID>`、
/// `Snapshots/<GameID>`、`Specs/<GameID>`），防御攻击者将 `Profiles/A` 替换为指向 `Profiles/B` 的
/// NTFS Junction（此类同根内跳转无法仅凭 `canonicalize` 后前缀检查识破）。
pub fn ensure_no_reparse_points_under_root(root: &Path, target: &Path) -> CoreResult<()> {
    validate_no_nul_or_ads_in_path(root)?;
    validate_no_nul_or_ads_in_path(target)?;

    if !is_windows_or_platform_absolute(root) {
        return Err(CoreError::UnsafeRelativePath {
            path: root.display().to_string(),
            reason: "边界根目录 root 必须为绝对路径",
        });
    }
    if contains_parent_dir_component(root) {
        return Err(CoreError::UnsafeRelativePath {
            path: root.display().to_string(),
            reason: "根目录路径不允许包含 '..' 组件",
        });
    }
    if contains_parent_dir_component(target) {
        return Err(CoreError::UnsafeRelativePath {
            path: target.display().to_string(),
            reason: "目标路径不允许包含 '..' 组件",
        });
    }

    let joined_target = if is_windows_or_platform_absolute(target) {
        target.to_path_buf()
    } else {
        root.join(target)
    };

    let lex_root = lexical_normalize(root)?;
    let lex_target = lexical_normalize(&joined_target)?;

    let root_tokens = path_comparison_tokens(&lex_root);
    let target_tokens = path_comparison_tokens(&lex_target);
    if target_tokens.len() < root_tokens.len()
        || !tokens_equal_prefix_case_insensitive(&root_tokens, &target_tokens)
    {
        return Err(CoreError::PathOutOfBounds {
            root: lex_root,
            candidate: lex_target,
        });
    }

    // 1. 先检查 root 自身
    match symlink_metadata_optional(&lex_root)? {
        None => return Ok(()),
        Some(meta) if is_reparse_point_meta(&meta) => {
            return Err(CoreError::ReparsePointDetected { path: lex_root });
        }
        Some(_) => {}
    }

    // 2. 逐级向下推进至 target，遇不存在组件提前结束，遇任一重解析点立即拒绝
    let mut cur = lex_root;
    for seg in &target_tokens[root_tokens.len()..] {
        cur.push(seg);
        match symlink_metadata_optional(&cur)? {
            None => return Ok(()),
            Some(meta) if is_reparse_point_meta(&meta) => {
                return Err(CoreError::ReparsePointDetected { path: cur });
            }
            Some(_) => {}
        }
    }

    Ok(())
}

/// 在调用 `canonicalize` 之前，逐级校验绝对路径磁盘根之下每一级已存在组件均非重解析点。
///
/// 拒绝包含 `..` 的路径，避免攻击者利用 `junction\..\sibling` 绕过逐级检查。
pub fn ensure_no_reparse_points_in_path(path: &Path) -> CoreResult<()> {
    validate_no_nul_or_ads_in_path(path)?;
    if !is_windows_or_platform_absolute(path) {
        return Err(CoreError::UnsafeRelativePath {
            path: path.display().to_string(),
            reason: "待校验路径必须为绝对路径",
        });
    }
    if contains_parent_dir_component(path) {
        return Err(CoreError::UnsafeRelativePath {
            path: path.display().to_string(),
            reason: "路径不允许包含 '..' 组件",
        });
    }

    let lex = lexical_normalize(path)?;
    let mut prefix_part: Option<String> = None;
    let mut has_root = false;
    let mut normal_segs: Vec<String> = Vec::new();

    for comp in lex.components() {
        match comp {
            Component::Prefix(p) => {
                prefix_part = Some(p.as_os_str().to_string_lossy().into_owned());
            }
            Component::RootDir => has_root = true,
            Component::Normal(seg) => normal_segs.push(seg.to_string_lossy().into_owned()),
            Component::CurDir | Component::ParentDir => {}
        }
    }

    let mut cur = PathBuf::new();
    if let Some(pref) = prefix_part {
        if has_root {
            cur.push(format!(r"{}\", pref));
        } else {
            cur.push(pref);
        }
    } else if has_root {
        cur.push(std::path::MAIN_SEPARATOR_STR);
    }

    for seg in normal_segs {
        cur.push(&seg);
        match symlink_metadata_optional(&cur)? {
            None => return Ok(()),
            Some(meta) if is_reparse_point_meta(&meta) => {
                return Err(CoreError::ReparsePointDetected { path: cur });
            }
            Some(_) => {}
        }
    }

    Ok(())
}

/// 规范化宿主机绝对路径（校验无 NUL/ADS，若路径或其祖先已存在则解析真实物理路径并剥离 `\\?\` 扩展前缀）。
pub fn normalize_host_path(path: &Path) -> CoreResult<PathBuf> {
    validate_no_nul_or_ads_in_path(path)?;
    if !is_windows_or_platform_absolute(path) {
        return Err(CoreError::UnsafeRelativePath {
            path: path.display().to_string(),
            reason: "宿主机路径必须为绝对路径",
        });
    }
    resolve_hybrid_path(path)
}

/// 判断两个宿主机绝对路径是否存在双向重叠（相同、前者为后者祖先或后者为前者祖先）。
///
/// 统一处理 Windows 大小写不敏感、`/` 与 `\` 混用、尾随分隔符、`\\?\` 扩展前缀、盘符路径以及
/// 尚未创建的叶节点父目录规整，彻底防御组件前缀欺骗（如 `Games\g1` 与 `Games\g10` 判定为不重叠）。
pub fn paths_overlap(a: &Path, b: &Path) -> CoreResult<bool> {
    let norm_a = normalize_host_path(a)?;
    let norm_b = normalize_host_path(b)?;
    let tokens_a = path_comparison_tokens(&norm_a);
    let tokens_b = path_comparison_tokens(&norm_b);
    Ok(tokens_overlap_case_insensitive(&tokens_a, &tokens_b))
}

/// 校验 `game_id` 合法性：
/// - 长度必须在 `1..=64` 之间；
/// - 仅允许 ASCII 字母（`a-z`、`A-Z`）、数字（`0-9`）、连字符 `-` 与下划线 `_`；
/// - 严禁 `.`、`..`、`/`、`\`、`:` 以及 Windows 保留设备名（如 `CON`、`NUL`、`COM1`）。
pub fn validate_game_id(id: &str) -> CoreResult<()> {
    if id.is_empty() {
        return Err(CoreError::InvalidGameId {
            id: id.to_string(),
            reason: "不能为空字符串",
        });
    }
    if id.len() > MAX_GAME_ID_LEN {
        return Err(CoreError::InvalidGameId {
            id: id.to_string(),
            reason: "长度不能超过 64 个字符",
        });
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CoreError::InvalidGameId {
            id: id.to_string(),
            reason: "仅允许包含 ASCII 字母、数字、'-' 与 '_'",
        });
    }
    if is_windows_reserved_device_name(id) {
        return Err(CoreError::ReservedDeviceName {
            path: id.to_string(),
            component: id.to_string(),
        });
    }
    Ok(())
}

/// 判断单个路径组件是否命中 Windows 保留设备名（大小写不敏感，支持识别 `CON.txt` 等带扩展名变体）。
pub fn is_windows_reserved_device_name(component: &str) -> bool {
    let trimmed = component.trim_end_matches([' ', '.']);
    if trimmed.is_empty() {
        return false;
    }
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let lower = stem.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// 校验并规范化相对路径：
/// - 拒绝空路径、NUL 字节与控制字符；
/// - 拒绝绝对路径、UNC 根路径、盘符前缀（如 `C:foo` / `C:\foo`）；
/// - 拒绝 `..` 父目录穿越与 `.` 当前目录伪组件；
/// - 拒绝组件内含 `:`（Windows NTFS 备用数据流 ADS）及非法文件名字符；
/// - 拒绝组件以空格或 `.` 结尾（防 NTFS 静默截断绕过）；
/// - 拒绝 Windows 保留设备名（`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`）。
pub fn validate_safe_relative_path(rel: &str) -> CoreResult<PathBuf> {
    if rel.is_empty() || rel.trim().is_empty() {
        return Err(CoreError::UnsafeRelativePath {
            path: rel.to_string(),
            reason: "相对路径不能为空",
        });
    }
    if rel.bytes().any(|b| b == 0 || b < 0x20) {
        return Err(CoreError::UnsafeRelativePath {
            path: rel.to_string(),
            reason: "包含 NUL 字节或非法控制字符",
        });
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(CoreError::UnsafeRelativePath {
            path: rel.to_string(),
            reason: "不允许使用绝对路径或根路径前缀",
        });
    }
    // 识别盘符前缀（例如 "C:game.exe" 或 "D:\game.exe"）
    let bytes = rel.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        // 区分形如 "a:stream" 的单字母文件 ADS 还是盘符：若紧跟分隔符或仅有盘符，明确报盘符前缀；
        // 即便没有分隔符（如 "C:relative"），在 Windows 下也是驱动器相对路径，严禁放行。
        return Err(CoreError::UnsafeRelativePath {
            path: rel.to_string(),
            reason: "不允许携带 Windows 盘符前缀",
        });
    }

    let mut normalized = PathBuf::new();
    for raw_part in rel.split(['/', '\\']) {
        if raw_part.is_empty() {
            return Err(CoreError::UnsafeRelativePath {
                path: rel.to_string(),
                reason: "不允许包含连续分隔符或尾部空组件",
            });
        }
        if raw_part == "." || raw_part == ".." {
            return Err(CoreError::UnsafeRelativePath {
                path: rel.to_string(),
                reason: "不允许包含 '.' 或 '..' 目录穿越组件",
            });
        }
        if raw_part.contains(':') {
            return Err(CoreError::AlternateDataStream {
                path: rel.to_string(),
                component: raw_part.to_string(),
            });
        }
        if raw_part.ends_with(' ') || raw_part.ends_with('.') {
            return Err(CoreError::UnsafeRelativePath {
                path: rel.to_string(),
                reason: "路径组件不能以空格或句点结尾",
            });
        }
        if raw_part
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(CoreError::UnsafeRelativePath {
                path: rel.to_string(),
                reason: "路径组件包含 Windows 非法文件名字符",
            });
        }
        if is_windows_reserved_device_name(raw_part) {
            return Err(CoreError::ReservedDeviceName {
                path: rel.to_string(),
                component: raw_part.to_string(),
            });
        }
        normalized.push(raw_part);
    }

    if normalized.as_os_str().is_empty() {
        return Err(CoreError::UnsafeRelativePath {
            path: rel.to_string(),
            reason: "规范化后路径为空",
        });
    }

    Ok(normalized)
}

/// 校验游戏本体内的存档子目录，返回统一使用反斜杠的 Windows 相对路径。
pub fn sanitize_local_save_subdir(rel: &str) -> CoreResult<String> {
    if rel.chars().any(char::is_control) {
        return Err(CoreError::UnsafeRelativePath {
            path: rel.to_string(),
            reason: "存档子目录不能包含控制字符",
        });
    }
    validate_safe_relative_path(rel)?;
    Ok(rel.replace('/', "\\"))
}

/// 只按客体命名空间解释路径，绝不查询宿主机的同名目录。
pub(crate) fn ensure_child_sandbox_path(candidate: &str) -> CoreResult<PathBuf> {
    normalize_sandbox_path_lexical(crate::protocol::SANDBOX_ROOT, candidate)
}

fn normalize_sandbox_path_lexical(root: &str, candidate: &str) -> CoreResult<PathBuf> {
    let normalized = candidate.replace('/', "\\");
    let relative = normalized
        .get(..root.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(root))
        .and_then(|_| normalized[root.len()..].strip_prefix('\\'))
        .ok_or_else(|| CoreError::PathOutOfBounds {
            root: root.into(),
            candidate: candidate.into(),
        })?;
    // 先检查原始组件，防止路径规范化提前消解穿越、点号或空组件。
    validate_safe_relative_path(relative)?;
    for part in relative.split('\\') {
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end_matches(' ');
        if is_windows_reserved_device_name(stem)
            || matches!(
                stem.to_ascii_lowercase().as_str(),
                "conin$" | "conout$" | "com¹" | "com²" | "com³" | "lpt¹" | "lpt²" | "lpt³"
            )
        {
            return Err(CoreError::ReservedDeviceName {
                path: candidate.into(),
                component: part.into(),
            });
        }
    }
    Ok(PathBuf::from(format!(r"{root}\{relative}")))
}

/// 严格校验 `candidate` 是否位于 `root` 目录边界内部的**真子路径**，并返回规范化后的安全绝对路径：
/// - 采用组件级匹配而非字符串前缀匹配，彻底防御 `D:\Vault\Games\g1` 与 `D:\Vault\Games\g10` 前缀欺骗；
/// - 兼容目标路径尚不存在时的词法规范化，以及路径（或其祖先）已存在时的 `canonicalize` 符号链接逃逸检测；
/// - 同步拦截候选子组件中的 NTFS 备用数据流（`:`）与 Windows 保留设备名。
pub fn ensure_child_path(root: &Path, candidate: &Path) -> CoreResult<PathBuf> {
    validate_no_nul_or_ads_in_path(root)?;
    validate_no_nul_or_ads_in_path(candidate)?;

    if !is_windows_or_platform_absolute(root) {
        return Err(CoreError::UnsafeRelativePath {
            path: root.display().to_string(),
            reason: "边界根目录 root 必须为绝对路径",
        });
    }

    let joined_candidate = if is_windows_or_platform_absolute(candidate) {
        candidate.to_path_buf()
    } else {
        root.join(candidate)
    };

    let resolved_root = resolve_hybrid_path(root)?;
    let resolved_candidate = resolve_hybrid_path(&joined_candidate)?;

    let root_tokens = path_comparison_tokens(&resolved_root);
    let cand_tokens = path_comparison_tokens(&resolved_candidate);

    if cand_tokens.len() <= root_tokens.len() {
        return Err(CoreError::PathOutOfBounds {
            root: resolved_root,
            candidate: resolved_candidate,
        });
    }

    for (r_tok, c_tok) in root_tokens.iter().zip(cand_tokens.iter()) {
        if !r_tok.eq_ignore_ascii_case(c_tok) && r_tok.to_lowercase() != c_tok.to_lowercase() {
            return Err(CoreError::PathOutOfBounds {
                root: resolved_root,
                candidate: resolved_candidate,
            });
        }
    }

    // 检查超出 root 之后的每个子组件，拦截保留设备名与非法尾部截断字符
    for sub_comp in &cand_tokens[root_tokens.len()..] {
        if is_windows_reserved_device_name(sub_comp) {
            return Err(CoreError::ReservedDeviceName {
                path: candidate.display().to_string(),
                component: sub_comp.clone(),
            });
        }
    }

    Ok(resolved_candidate)
}

/// 仅在 Windows 上展开路径中已存在前缀的 8.3 短文件名（如 `RUNNER~1` -> `runneradmin`），
/// 使用 `GetLongPathNameW` 绝不跟随符号链接或目录联接，遇到不存在或失败时原样回退。
pub(crate) fn expand_short_path_preserving_reparse_points(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;

        fn query_long_path(existing: &Path) -> Option<PathBuf> {
            let wide: Vec<u16> = existing
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut buf = vec![0u16; wide.len().max(260)];
            loop {
                // SAFETY: `wide` 为以 NUL 结尾的 UTF-16 路径，`buf` 为有效可写缓冲区且传入精确长度。
                #[allow(unsafe_code)]
                let written =
                    unsafe { GetLongPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
                if written == 0 {
                    return None;
                }
                let written = written as usize;
                if written < buf.len() {
                    return Some(PathBuf::from(OsString::from_wide(&buf[..written])));
                }
                buf.resize(written, 0);
            }
        }

        let mut tail = Vec::new();
        for cur in path.ancestors() {
            if cur.as_os_str().is_empty() {
                break;
            }
            if let Some(long_base) = query_long_path(cur) {
                let mut out = long_base;
                for seg in tail.into_iter().rev() {
                    out.push(seg);
                }
                return out;
            }
            if let Some(name) = cur.file_name() {
                tail.push(name);
            }
        }
    }
    path.to_path_buf()
}

/// 纯词法规范化路径（消解 `.` 与 `..`，剥离 `\\?\` 扩展前缀，不访问磁盘）。
pub(crate) fn lexical_normalize(path: &Path) -> CoreResult<PathBuf> {
    let raw_lossy = path.to_string_lossy();
    let clean_str = strip_verbatim_prefix_str(&raw_lossy);
    let clean_path = Path::new(clean_str.as_ref());

    let mut prefix_part: Option<String> = None;
    let mut has_root = false;
    let mut stack: Vec<String> = Vec::new();

    for comp in clean_path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix_part = Some(p.as_os_str().to_string_lossy().into_owned());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() && !has_root {
                    return Err(CoreError::UnsafeRelativePath {
                        path: path.display().to_string(),
                        reason: "相对路径越出顶层边界",
                    });
                }
            }
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(CoreError::AlternateDataStream {
                        path: path.display().to_string(),
                        component: s.into_owned(),
                    });
                }
                stack.push(s.into_owned());
            }
        }
    }

    let mut out = PathBuf::new();
    if let Some(pref) = prefix_part {
        if has_root {
            out.push(format!(r"{}\", pref));
        } else {
            out.push(pref);
        }
    } else if has_root {
        out.push(std::path::MAIN_SEPARATOR_STR);
    }

    for seg in stack {
        out.push(seg);
    }
    Ok(out)
}

/// 优先规范化已存在的原路径，避免提前消解 `..` 掩盖符号链接或目录联接的物理跳转。
/// 仅对确认不存在的路径回溯并规范化最深已存在祖先，再拼回尚未创建的子路径。
pub(crate) fn resolve_hybrid_path(path: &Path) -> CoreResult<PathBuf> {
    resolve_hybrid_path_with(path, Path::try_exists)
}

fn resolve_hybrid_path_with(
    path: &Path,
    mut try_exists: impl FnMut(&Path) -> std::io::Result<bool>,
) -> CoreResult<PathBuf> {
    let mut probe = |candidate: &Path| {
        try_exists(candidate)
            .map_err(|e| CoreError::io(format!("查询路径是否存在 {candidate:?}"), e))
    };
    if probe(path)? {
        let canon = std::fs::canonicalize(path)
            .map_err(|e| CoreError::io(format!("规范化路径 {:?}", path), e))?;
        return lexical_normalize(&canon);
    }

    let lex = lexical_normalize(path)?;
    let mut tail_segments = Vec::new();
    for cur in lex.ancestors() {
        if cur.as_os_str().is_empty() {
            break;
        }
        // 词法规范化未改变原路径时，复用首次查询已确认的缺失结果。
        if cur.as_os_str() != path.as_os_str() && probe(cur)? {
            let canon = std::fs::canonicalize(cur)
                .map_err(|e| CoreError::io(format!("规范化祖先路径 {:?}", cur), e))?;
            let mut base = lexical_normalize(&canon)?;
            base.extend(tail_segments.into_iter().rev());
            return Ok(base);
        }
        if let Some(name) = cur.file_name() {
            tail_segments.push(name);
        }
    }
    Ok(lex)
}

pub(crate) fn is_windows_or_platform_absolute(path: &Path) -> bool {
    if path.is_absolute() {
        return true;
    }
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || s.starts_with(r"\\")
}

pub(crate) fn validate_no_nul_or_ads_in_path(path: &Path) -> CoreResult<()> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.bytes().any(|b| b == 0) {
        return Err(CoreError::UnsafeRelativePath {
            path: raw.into_owned(),
            reason: "路径为空或包含 NUL 字节",
        });
    }

    let stripped = strip_verbatim_prefix_str(&raw);
    // 允许开头的盘符 "C:"，后续任何普通组件出现 ':' 均视为 NTFS ADS
    let rest = if stripped.len() >= 2
        && stripped.as_bytes()[0].is_ascii_alphabetic()
        && stripped.as_bytes()[1] == b':'
    {
        &stripped[2..]
    } else {
        stripped.as_ref()
    };

    for seg in rest.split(['/', '\\']) {
        if seg.contains(':') {
            let component = seg.to_string();
            return Err(CoreError::AlternateDataStream {
                path: raw.into_owned(),
                component,
            });
        }
    }
    Ok(())
}

pub(crate) fn strip_verbatim_prefix_str(s: &str) -> std::borrow::Cow<'_, str> {
    if let Some(unc_tail) = s.strip_prefix(r"\\?\UNC\") {
        std::borrow::Cow::Owned(format!(r"\\{}", unc_tail))
    } else if let Some(tail) = s.strip_prefix(r"\\?\") {
        std::borrow::Cow::Borrowed(tail)
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

pub(crate) fn path_comparison_tokens(path: &Path) -> Vec<String> {
    let mut tokens = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => tokens.push(p.as_os_str().to_string_lossy().into_owned()),
            Component::RootDir => tokens.push("\\".to_string()),
            Component::Normal(seg) => tokens.push(seg.to_string_lossy().into_owned()),
            Component::CurDir | Component::ParentDir => {}
        }
    }
    tokens
}

pub(crate) fn token_eq_case_insensitive(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

pub(crate) fn tokens_equal_prefix_case_insensitive(prefix: &[String], full: &[String]) -> bool {
    if prefix.is_empty() || full.len() < prefix.len() {
        return false;
    }
    prefix
        .iter()
        .zip(full.iter())
        .all(|(a, b)| token_eq_case_insensitive(a, b))
}

pub(crate) fn tokens_overlap_case_insensitive(a: &[String], b: &[String]) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let min_len = a.len().min(b.len());
    a[..min_len]
        .iter()
        .zip(b[..min_len].iter())
        .all(|(x, y)| token_eq_case_insensitive(x, y))
}

pub(crate) fn contains_parent_dir_component(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let clean = strip_verbatim_prefix_str(&raw);
    Path::new(clean.as_ref())
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn symlink_metadata_optional(path: &Path) -> CoreResult<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CoreError::io(
            format!("读取路径元数据（不跟随重解析点）{:?}", path),
            err,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn sandbox_paths_reject_invalid_roots_and_components_before_normalization() {
        assert_eq!(
            ensure_child_sandbox_path("c:/galvault/Game/游戏.exe").unwrap(),
            PathBuf::from(r"C:\GalVault\Game\游戏.exe")
        );
        for path in [
            r"C:\GalVault",
            r"C:\GalVault2\Game",
            r"C:GalVault\Game",
            r"Game\game.exe",
            r"\\?\C:\GalVault\Game",
            r"C:\GalVault\Game\..\Input",
            r"C:\GalVault\.\Game",
            r"C:\GalVault\Game\file:ads",
            r"C:\GalVault\Input\NUL.txt",
            r"C:\GalVault\COM¹",
            r"C:\GalVault\PRN .txt",
            r"C:\GalVault\Game.",
            r"C:\GalVault\bad?name",
        ] {
            assert!(ensure_child_sandbox_path(path).is_err(), "错误放行 {path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn sandbox_validation_is_independent_of_a_same_named_host_directory() {
        use std::fs;
        let root = std::env::temp_dir().join(format!("galvault-lexical-{}", std::process::id()));
        let child = root.join("Input");
        let target = child.join("setup.exe");
        let validate = || {
            normalize_sandbox_path_lexical(root.to_str().unwrap(), target.to_str().unwrap())
                .unwrap()
        };
        assert!(!root.exists());
        assert_eq!(validate(), target);
        fs::create_dir_all(&child).unwrap();
        assert_eq!(validate(), target);
        fs::remove_dir(&child).unwrap();
        // 宿主机同名位置甚至可能是普通文件，不能让客体路径因此失效。
        fs::write(&child, b"host").unwrap();
        assert_eq!(validate(), target);
        fs::remove_file(child).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn existing_path_is_canonicalized() {
        let path = Path::new("Cargo.toml");
        let canon = std::fs::canonicalize(path).unwrap();
        assert_eq!(
            resolve_hybrid_path(path).unwrap(),
            lexical_normalize(&canon).unwrap()
        );
    }

    #[test]
    fn missing_suffix_is_appended_to_the_nearest_existing_ancestor() {
        let parent = Path::new("src");
        let canon = lexical_normalize(&std::fs::canonicalize(parent).unwrap()).unwrap();
        let missing = parent.join("尚未创建");
        for target in [missing.clone(), missing.join("存档.sav")] {
            let mut probes = Vec::new();
            let resolved = resolve_hybrid_path_with(&target, |cur| {
                probes.push(cur.to_path_buf());
                cur.try_exists()
            })
            .unwrap();
            assert_eq!(resolved, canon.join(target.strip_prefix(parent).unwrap()));
            assert_eq!(
                probes,
                target
                    .ancestors()
                    .take_while(|p| !p.as_os_str().is_empty())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn permission_denied_stops_at_the_target_or_intermediate_directory() {
        let parent = Path::new("上级").join("受限目录");
        let target = parent.join("存档.sav");
        for denied in [&target, &parent] {
            let mut probes = Vec::new();
            let result = resolve_hybrid_path_with(&target, |cur| {
                probes.push(cur.to_path_buf());
                if cur == denied {
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "拒绝查询"))
                } else {
                    Ok(false)
                }
            });
            let Err(CoreError::Io { context, source }) = result else {
                panic!("必须保留权限错误，实际结果为 {result:?}");
            };
            assert_eq!(probes.last(), Some(denied));
            assert!(context.contains(&format!("{denied:?}")));
            assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(source.to_string(), "拒绝查询");
        }
    }

    #[test]
    fn unavailable_volume_preserves_the_original_os_error() {
        // 模拟 Windows 设备未就绪，无需访问真实卷。
        const ERROR_NOT_READY: i32 = 21;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .last()
            .unwrap();
        let result = resolve_hybrid_path_with(&root.join("存档.sav"), |cur| {
            if cur == root {
                Err(io::Error::from_raw_os_error(ERROR_NOT_READY))
            } else {
                Ok(false)
            }
        });
        let Err(CoreError::Io { context, source }) = result else {
            panic!("必须保留卷查询错误，实际结果为 {result:?}");
        };
        assert!(context.contains(&format!("{root:?}")));
        assert_eq!(source.raw_os_error(), Some(ERROR_NOT_READY));
    }
}
