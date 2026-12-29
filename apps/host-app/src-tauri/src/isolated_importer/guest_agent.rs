//! 游戏启动与隔离导入共用的守护程序定位、校验与同步。

use std::fs;
use std::path::{Path, PathBuf};

use crate::runtime_pack::compute_file_sha256_hex;
use galvault_core::{
    GUEST_AGENT_EXE_NAME, ensure_no_reparse_points_in_path, ensure_not_reparse_point,
};

// 集成测试（含正式优化的真机冒烟）由开发依赖启用测试隔离标记。发行构建不读取环境覆盖。
const ALLOW_DEV_AGENT: bool =
    cfg!(any(test, debug_assertions)) || galvault_core::ISOLATED_TEST_PATH_EXEMPTION_ENABLED;

pub(crate) fn missing_agent_message() -> String {
    if ALLOW_DEV_AGENT {
        format!(
            "未找到沙盒守护程序 {GUEST_AGENT_EXE_NAME}（请先构建 galvault-guest-agent 或设置环境变量 {ENV_GUEST_AGENT_BIN}）"
        )
    } else {
        format!("未找到随包守护程序 {GUEST_AGENT_EXE_NAME}，请修复安装")
    }
}

#[path = "../guest_agent_binary.rs"]
mod guest_agent_binary;

/// 环境变量：显式指定宿主机已编译的 `galvault-guest-agent.exe` 源二进制路径。
pub const ENV_GUEST_AGENT_BIN: &str = "GALVAULT_GUEST_AGENT_BIN";

pub(crate) fn locate_guest_agent_source(guest_agent_override: Option<&Path>) -> Option<PathBuf> {
    let installed = locate_installed_guest_agent(
        guest_agent_override,
        ALLOW_DEV_AGENT
            .then(|| std::env::var(ENV_GUEST_AGENT_BIN).ok())
            .flatten()
            .as_deref(),
        std::env::current_exe().ok().as_deref(),
    );

    // 4. 只有测试和调试构建可以回溯工作区，正式版不编入源码目录。
    #[cfg(any(test, debug_assertions))]
    let installed = installed.or_else(locate_workspace_guest_agent);
    installed
}

fn locate_installed_guest_agent(
    guest_agent_override: Option<&Path>,
    env_bin: Option<&str>,
    host_exe: Option<&Path>,
) -> Option<PathBuf> {
    // 1. 显式注入路径优先
    if let Some(custom) = guest_agent_override
        && custom.is_file()
    {
        return std::path::absolute(custom).ok();
    }

    // 2. 开发和测试允许相对路径。转为绝对路径，不提前解析重解析点。
    if let Some(env_bin) = env_bin {
        let p = PathBuf::from(env_bin.trim());
        if p.is_file() {
            return std::path::absolute(p).ok();
        }
    }

    // 3. 当前宿主机可执行文件同级目录及 resources 子目录
    host_exe.and_then(locate_bundled_guest_agent_from_exe)
}

#[cfg(any(test, debug_assertions))]
fn locate_workspace_guest_agent() -> Option<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
    {
        let rel_candidates = [
            r"target\x86_64-pc-windows-msvc\release",
            r"target\release",
            r"target\x86_64-pc-windows-msvc\debug",
            r"target\debug",
        ];
        for rel in rel_candidates {
            let cand = workspace_root.join(rel).join(GUEST_AGENT_EXE_NAME);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    None
}

fn is_same_physical_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn should_copy_binary(src: &Path, dest: &Path, expected: &str) -> Result<bool, String> {
    match fs::metadata(dest) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(format!("读取目标守护程序属性失败：{e}")),
        Ok(meta) => Ok(
            meta.len() != fs::metadata(src).map_err(|e| e.to_string())?.len()
                || compute_file_sha256_hex(dest)? != expected,
        ),
    }
}

fn verify_copied_binary(target: &Path, expected: &str) -> Result<(), String> {
    validate_guest_agent_target_path(target)?;
    if compute_file_sha256_hex(target)? != expected {
        return Err("复制后沙盒守护程序 SHA-256 与源文件不一致，已中止启动".into());
    }
    Ok(())
}

fn validate_guest_agent_target_path(target_path: &Path) -> Result<(), String> {
    ensure_not_reparse_point(target_path)
        .map_err(|e| format!("安全拦截：目标守护程序路径为重解析点：{e}"))?;
    if let Some(parent) = target_path.parent() {
        ensure_not_reparse_point(parent)
            .map_err(|e| format!("安全拦截：RuntimePack 目录为重解析点：{e}"))?;
    }
    Ok(())
}

pub(crate) fn validate_existing_guest_agent(target_path: &Path) -> Result<(), String> {
    validate_guest_agent_target_path(target_path)?;
    guest_agent_binary::validate_guest_agent_binary(target_path)
}

pub(crate) fn sync_validated_guest_agent(
    source_bin: &Path,
    target_path: &Path,
) -> Result<(), String> {
    validate_guest_agent_target_path(target_path)?;
    ensure_no_reparse_points_in_path(source_bin)
        .map_err(|e| format!("守护程序源路径不安全：{e}"))?;
    guest_agent_binary::validate_guest_agent_binary(source_bin)?;
    if is_same_physical_path(source_bin, target_path) {
        return Ok(());
    }
    let expected = compute_file_sha256_hex(source_bin)?;
    if should_copy_binary(source_bin, target_path, &expected)? {
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建 RuntimePack 目录 {:?} 失败：{e}", parent))?;
        }
        fs::copy(source_bin, target_path).map_err(|e| {
            format!(
                "同步沙盒守护程序 {:?} -> {:?} 失败：{e}",
                source_bin, target_path
            )
        })?;
        verify_copied_binary(target_path, &expected)?;
    }
    guest_agent_binary::validate_guest_agent_binary(target_path)
}

/// 从任意宿主机安装路径下的主程序文件（或安装根目录）精准定位随包内置的 `galvault-guest-agent.exe`。
///
/// 依次探测：
/// 1. 同级目录 `<InstallDir>\galvault-guest-agent.exe`
/// 2. 标准 Tauri 资源目录 `<InstallDir>\resources\galvault-guest-agent.exe`
/// 3. 兼容嵌套资源目录 `<InstallDir>\resources\resources\galvault-guest-agent.exe`
pub fn locate_bundled_guest_agent_from_exe(host_exe_or_dir: &Path) -> Option<PathBuf> {
    let install_dir = if host_exe_or_dir.is_dir() {
        host_exe_or_dir
    } else {
        host_exe_or_dir.parent()?
    };

    [
        install_dir.join(GUEST_AGENT_EXE_NAME),
        install_dir.join("resources").join(GUEST_AGENT_EXE_NAME),
        install_dir
            .join("resources")
            .join("resources")
            .join(GUEST_AGENT_EXE_NAME),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_length_newer_agent_is_replaced_and_copy_hash_is_rechecked() {
        let root = std::env::temp_dir().join(format!("galvault-agent-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let src = root.join("source.exe");
        let dest = root.join("dest.exe");
        let mut pe = [0u8; 512];
        pe[..2].copy_from_slice(b"MZ");
        pe[60] = 64;
        pe[64..66].copy_from_slice(b"PE");
        pe[70] = 1;
        pe[84] = 112;
        pe[86] = 2;
        pe[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        fs::write(&src, pe).unwrap();
        let expected = compute_file_sha256_hex(&src).unwrap();
        pe[511] = 1;
        fs::write(&dest, pe).unwrap();
        fs::File::options()
            .write(true)
            .open(&src)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        assert!(should_copy_binary(&src, &dest, &expected).unwrap());
        assert!(
            verify_copied_binary(&dest, &expected)
                .unwrap_err()
                .contains("SHA-256")
        );
        sync_validated_guest_agent(&src, &dest).unwrap();
        assert_eq!(fs::read(&src).unwrap(), fs::read(&dest).unwrap());
        assert!(!should_copy_binary(&src, &dest, &expected).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn installed_agent_prefers_override_then_environment_without_workspace() {
        let root = std::env::temp_dir().join(format!("galvault-agent-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let explicit = root.join("指定程序.exe");
        let from_env = root.join("环境变量 程序.exe");
        let bundled = root.join(GUEST_AGENT_EXE_NAME);
        for path in [&explicit, &from_env, &bundled] {
            fs::write(path, []).unwrap();
        }

        // 只测相对路径定位，不运行文件或修改进程环境。
        let relative = locate_installed_guest_agent(None, Some(r".\Cargo.toml"), None).unwrap();
        assert_eq!(
            relative,
            std::env::current_dir().unwrap().join("Cargo.toml")
        );
        // 直接传入环境变量值，避免修改并行测试共用的进程环境。
        let env_bin = format!("  {}  ", from_env.display());
        let host = root.join("galvault-host.exe");
        let locate = || locate_installed_guest_agent(Some(&explicit), Some(&env_bin), Some(&host));
        assert_eq!(locate().as_ref(), Some(&explicit));
        fs::remove_file(&explicit).unwrap();
        assert_eq!(locate().as_ref(), Some(&from_env));
        fs::remove_file(&from_env).unwrap();
        assert_eq!(locate().as_ref(), Some(&bundled));
        fs::remove_file(&bundled).unwrap();
        assert_eq!(locate(), None);
        fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn bundled_agent_follows_install_layout_without_workspace() {
        let root = std::env::temp_dir().join(format!("galvault-install-{}", uuid::Uuid::new_v4()));
        let host = root.join("galvault-host.exe");
        let resources = root.join("resources");
        let nested = resources.join("resources");
        fs::create_dir_all(&nested).unwrap();
        for dir in [&nested, &resources, &root] {
            let agent = dir.join(GUEST_AGENT_EXE_NAME);
            fs::write(&agent, []).unwrap();
            assert_eq!(locate_bundled_guest_agent_from_exe(&host), Some(agent));
        }
        fs::remove_dir_all(root).unwrap();
    }
}
