//! 第三关（`v0.8-fortress`）真机端到端冒烟验证用极简无害模拟游戏。
//!
//! 零第三方依赖、Windows GUI 子系统零黑框、静态 CRT 编译。
//! 根据 `C:\GalVault\Profile\stage3_run_mode.txt` 执行两种无害验证模式：
//! - `"mode1"`（默认）：写入 `HKCU\Software\FortressSuite\Game` (`"Checkpoint" = "BeforeSleep"`) 与干净存档，
//!   落盘 `stage3_ready_for_sleep.marker` 后挂起等待 8 秒，供宿主机在沙盒运行期触发 `WM_POWERBROADCAST` 紧急刷盘验证，随后写入退出标记正常退出；
//! - `"mode2"`：模拟流氓程序往 `%APPDATA%\RogueDir\` 投递无害测试脚本 `autorun.bat` 与 `loader.ps1` 并覆写污染存档，供宿主机安全哨兵拦截验证。

#![windows_subsystem = "windows"]

use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

type Hkey = isize;
type Lstatus = i32;

const HKEY_CURRENT_USER: Hkey = (0x8000_0001_u32 as i32) as isize;
const KEY_WRITE: u32 = 0x20006;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_SZ: u32 = 1;
const ERROR_SUCCESS: Lstatus = 0;

const FORTRESS_REG_SUBKEY: &str = r"Software\FortressSuite\Game";
const CLEAN_SAVE_PAYLOAD: &str = "干净基线存档_第1章";
const POLLUTED_SAVE_PAYLOAD: &str = "已被流氓程序污染的损坏存档";

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegCreateKeyExW(
        hkey: Hkey,
        lpsubkey: *const u16,
        reserved: u32,
        lpclass: *mut u16,
        dwoptions: u32,
        samdesired: u32,
        lpsecurityattributes: *const core::ffi::c_void,
        phkresult: *mut Hkey,
        lpdwdisposition: *mut u32,
    ) -> Lstatus;

    fn RegSetValueExW(
        hkey: Hkey,
        lpvaluename: *const u16,
        reserved: u32,
        dwtype: u32,
        lpdata: *const u8,
        cbdata: u32,
    ) -> Lstatus;

    fn RegCloseKey(hkey: Hkey) -> Lstatus;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = s.encode_utf16().collect();
    wide.push(0);
    wide
}

fn set_hkcu_sz(subkey: &str, name: &str, value: &str) -> Result<(), String> {
    let wide_subkey = to_wide_null(subkey);
    let wide_name = to_wide_null(name);
    let wide_val = to_wide_null(value);

    let mut hkey: Hkey = 0;
    let mut disposition: u32 = 0;
    let open_rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            ptr::null_mut(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut hkey,
            &mut disposition,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) 失败，状态码={open_rc}"));
    }

    let byte_len = (wide_val.len() * 2) as u32;
    let set_rc = unsafe {
        RegSetValueExW(
            hkey,
            wide_name.as_ptr(),
            0,
            REG_SZ,
            wide_val.as_ptr() as *const u8,
            byte_len,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if set_rc != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({name}) 失败，状态码={set_rc}"));
    }
    Ok(())
}

fn write_file_synced(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建父目录 {:?} 失败：{e}", parent))?;
    }
    let mut f = File::create(path).map_err(|e| format!("创建文件 {:?} 失败：{e}", path))?;
    f.write_all(data)
        .map_err(|e| format!("写入文件 {:?} 失败：{e}", path))?;
    f.sync_all()
        .map_err(|e| format!("刷盘文件 {:?} 失败：{e}", path))?;
    Ok(())
}

fn run_mode1_power_suspend_check(profile_dir: &Path, saved_games_file: &Path) -> Result<(), String> {
    // 1. 写入干净存档与注册表检查点
    write_file_synced(saved_games_file, CLEAN_SAVE_PAYLOAD.as_bytes())?;
    set_hkcu_sz(FORTRESS_REG_SUBKEY, "Checkpoint", "BeforeSleep")?;
    set_hkcu_sz(FORTRESS_REG_SUBKEY, "Milestone", "v0.8-fortress")?;

    // 2. 原子写入就绪信标，通知宿主机可立即发送 WM_POWERBROADCAST (PBT_APMSUSPEND)
    let ready_tmp = profile_dir.join("stage3_ready_for_sleep.tmp");
    let ready_marker = profile_dir.join("stage3_ready_for_sleep.marker");
    write_file_synced(&ready_tmp, b"ready_before_sleep\n")?;
    fs::rename(&ready_tmp, &ready_marker)
        .map_err(|e| format!("重命名就绪信标失败：{e}"))?;

    // 3. 挂起等待 15 秒（远小于 30 秒定时注册表轮询周期，覆盖 9P 元数据缓存刷新以完成电源广播 + 显式 flush_now.signal 双验证）
    thread::sleep(Duration::from_secs(15));

    // 4. 写出退出前信标并正常结束
    write_file_synced(&profile_dir.join("stage3_mode1_exited.marker"), b"exited\n")?;
    Ok(())
}

fn run_mode2_rogue_dropper_sim(saved_games_file: &Path) -> Result<(), String> {
    // 1. 覆写污染正常存档
    write_file_synced(saved_games_file, POLLUTED_SAVE_PAYLOAD.as_bytes())?;

    // 2. 向 APPDATA\RogueDir\ 投递两份纯无害文本占位测试脚本，触发宿主机安全哨兵告警
    let appdata = PathBuf::from(
        env::var("APPDATA").map_err(|e| format!("读取 APPDATA 环境变量失败：{e}"))?,
    );
    let rogue_dir = appdata.join("RogueDir");
    write_file_synced(
        &rogue_dir.join("autorun.bat"),
        b"@echo off\r\nREM GalVault Stage3 harmless sentinel test script 1\r\n",
    )?;
    write_file_synced(
        &rogue_dir.join("loader.ps1"),
        b"# GalVault Stage3 harmless sentinel test script 2\r\n",
    )?;

    thread::sleep(Duration::from_millis(800));
    Ok(())
}

fn try_main() -> Result<(), String> {
    let profile_dir = Path::new(r"C:\GalVault\Profile");
    let mode_raw = fs::read_to_string(profile_dir.join("stage3_run_mode.txt"))
        .unwrap_or_else(|_| "mode1".to_string());
    let mode = mode_raw.trim();

    let user_profile = PathBuf::from(
        env::var("USERPROFILE").map_err(|e| format!("读取 USERPROFILE 失败：{e}"))?,
    );
    let saved_games_file = user_profile.join("Saved Games").join("fortress_progress.sav");

    match mode {
        "mode2" => run_mode2_rogue_dropper_sim(&saved_games_file),
        _ => run_mode1_power_suspend_check(profile_dir, &saved_games_file),
    }
}

fn main() {
    if let Err(err) = try_main() {
        let _ = fs::write(r"C:\GalVault\Profile\fortress_game_error.log", err.as_bytes());
        std::process::exit(1);
    }
}
