//! v1.1 窗口二真机冒烟用的无依赖模拟游戏。

#![cfg_attr(not(test), windows_subsystem = "windows")]

use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

pub const LAUNCH_ARG: &str = "--v11-smoke";
pub const SCREENSHOT_NAME: &str = "wsb_capture.png";
pub const LOCAL_SAVE: &[u8] = b"GalVault v1.1 smoke local save\n";
pub const PROFILE_SAVE: &[u8] = b"GalVault v1.1 smoke AppData save\n";

// 1×1 灰度 PNG，含 IHDR、IDAT、IEND 各块及其 CRC。
pub const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\
    \x00\x00\x00\x0dIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x00\x00\x00\x00\x3a\x7e\x9b\x55\
    \x00\x00\x00\x0dIDAT\x78\x01\x01\x02\x00\xfd\xff\x00\x00\x00\x02\x00\x01\x7e\x05\x0d\xd2\
    \x00\x00\x00\x00IEND\xae\x42\x60\x82";

fn env_path(name: &str) -> io::Result<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("缺少 {name}")))
}

fn write_synced(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut file = File::create(dir.join(name))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn run() -> io::Result<()> {
    if !env::args_os().skip(1).any(|arg| arg == LAUNCH_ARG) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "缺少 --v11-smoke",
        ));
    }

    let exe = env::current_exe()?;
    let game_dir = exe.parent().expect("模拟游戏可执行文件应有父目录");
    let pictures = env_path("USERPROFILE")?.join("Pictures");
    let appdata = env_path("APPDATA")?;
    write_synced(&pictures.join("Screenshots"), SCREENSHOT_NAME, PNG)?;
    write_synced(&game_dir.join("savedata"), "slot1.dat", LOCAL_SAVE)?;
    write_synced(
        &appdata.join("GalVaultV11Smoke"),
        "profile_save.txt",
        PROFILE_SAVE,
    )?;
    thread::sleep(Duration::from_millis(800));
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("模拟游戏失败：{err}");
            ExitCode::FAILURE
        }
    }
}
