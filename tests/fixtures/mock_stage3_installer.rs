//! 第三关（`v0.8-fortress`）真机端到端冒烟验证用极简无害模拟安装器（`MockSetup.exe`）。
//!
//! 宿主机零执行：仅在强制断网的 Windows Sandbox 内由 `guest-agent`（`LaunchAction::RunInstaller`）启动。
//! 当作为安装程序运行时，向当前工作目录（`C:\GalVault\Game`）释放无害可执行程序 `InstalledApp.exe`
//! 及安装来源审计证据文件 `install_receipt.json`，随后以状态码 `0` 自动退出。

#![windows_subsystem = "windows"]

use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建目录 {:?} 失败：{e}", parent))?;
    }
    let mut f = File::create(path).map_err(|e| format!("创建文件 {:?} 失败：{e}", path))?;
    f.write_all(bytes)
        .map_err(|e| format!("写入文件 {:?} 失败：{e}", path))?;
    f.sync_all()
        .map_err(|e| format!("刷盘文件 {:?} 失败：{e}", path))?;
    Ok(())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn try_main() -> Result<(), String> {
    let self_exe = env::current_exe().map_err(|e| format!("获取自身路径失败：{e}"))?;
    let exe_name = self_exe
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    // 若已作为释放后的 InstalledApp.exe 运行，则直接无害退出
    if exe_name == "installedapp.exe" {
        return Ok(());
    }

    let cwd = env::current_dir().map_err(|e| format!("获取安装工作目录失败：{e}"))?;
    let self_bytes = fs::read(&self_exe).map_err(|e| format!("读取自身镜像失败：{e}"))?;

    let target_app = cwd.join("InstalledApp.exe");
    write_synced(&target_app, &self_bytes)?;

    let receipt = format!(
        "{{\n  \"installerExe\": \"{}\",\n  \"installedTo\": \"{}\"\n}}\n",
        json_escape(&self_exe.to_string_lossy()),
        json_escape(&target_app.to_string_lossy())
    );
    write_synced(&cwd.join("install_receipt.json"), receipt.as_bytes())?;
    Ok(())
}

fn main() {
    if let Err(err) = try_main() {
        let _ = fs::write(r"C:\GalVault\Profile\mock_setup_error.log", err.as_bytes());
        std::process::exit(1);
    }
}
