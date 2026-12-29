//! 供真机端到端冒烟测试使用的极简无害模拟游戏（零第三方依赖、Windows GUI 子系统零黑框、静态 CRT 编译）。
//!
//! 根据只读游戏目录中的 `C:\GalVault\Game\round_mode.txt` 区分两轮测试行为：
//! - `round1`：验证断网阻断、只读挂载拒绝写入、向 5 大存档目录及硬编码厂商目录写入存档、
//!   向 `HKCU\Software\GalVaultSmokeVendor\MockGalgame` 写入日文与简体中文键值，停留约 2.2 秒后正常退出；
//! - `round2`：在全新沙盒中验证上一轮全部存档与日中注册表键值 100% 原样恢复无乱码，
//!   随后向 `Saved Games\hardkill_check.bin` 写入 64KB 校验数据，写出就绪标志后保持运行 30 秒等待宿主机强关沙盒。

#![windows_subsystem = "windows"]

use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

type Hkey = isize;
type Lstatus = i32;

const HKEY_CURRENT_USER: Hkey = (0x8000_0001_u32 as i32) as isize;
const KEY_READ: u32 = 0x20019;
const KEY_WRITE: u32 = 0x20006;
const REG_OPTION_NON_VOLATILE: u32 = 0;
const REG_SZ: u32 = 1;
const ERROR_SUCCESS: Lstatus = 0;

const REG_SUBKEY: &str = r"Software\GalVaultSmokeVendor\MockGalgame";
const REG_VAL_JP_NAME: &str = "JpChapter";
const REG_VAL_CN_NAME: &str = "CnSlot";
const EXPECTED_JP_TEXT: &str = "セーブデータ_第一章";
const EXPECTED_CN_TEXT: &str = "星炬测试存档_01";

const HARDKILL_BIN_SIZE: usize = 64 * 1024;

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

    fn RegOpenKeyExW(
        hkey: Hkey,
        lpsubkey: *const u16,
        uloptions: u32,
        samdesired: u32,
        phkresult: *mut Hkey,
    ) -> Lstatus;

    fn RegSetValueExW(
        hkey: Hkey,
        lpvaluename: *const u16,
        reserved: u32,
        dwtype: u32,
        lpdata: *const u8,
        cbdata: u32,
    ) -> Lstatus;

    fn RegQueryValueExW(
        hkey: Hkey,
        lpvaluename: *const u16,
        lpreserved: *mut u32,
        lptype: *mut u32,
        lpdata: *mut u8,
        lpcbdata: *mut u32,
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

fn query_hkcu_sz(subkey: &str, name: &str) -> Result<String, String> {
    let wide_subkey = to_wide_null(subkey);
    let wide_name = to_wide_null(name);

    let mut hkey: Hkey = 0;
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_rc != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({subkey}) 失败，状态码={open_rc}"));
    }

    let mut val_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let size_rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            ptr::null_mut(),
            &mut val_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };
    if size_rc != ERROR_SUCCESS {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return Err(format!(
            "RegQueryValueExW 获取长度({name})失败，状态码={size_rc}"
        ));
    }

    let u16_cap = ((byte_len as usize) + 1) / 2 + 1;
    let mut buf = vec![0u16; u16_cap];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let read_rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_bytes,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if read_rc != ERROR_SUCCESS {
        return Err(format!(
            "RegQueryValueExW 读取内容({name})失败，状态码={read_rc}"
        ));
    }
    if val_type != REG_SZ {
        return Err(format!("注册表值 {name} 类型非 REG_SZ，实际={val_type}"));
    }

    let unit_count = (actual_bytes as usize) / 2;
    let mut slice = &buf[..unit_count];
    while slice.last() == Some(&0) {
        slice = &slice[..slice.len() - 1];
    }
    String::from_utf16(slice).map_err(|e| format!("注册表值 {name} UTF-16 解码失败：{e}"))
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

fn write_atomic_json(path: &Path, content: &str) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    write_file_synced(&tmp, content.as_bytes())?;
    fs::rename(&tmp, path).map_err(|e| format!("重命名 {:?} -> {:?} 失败：{e}", tmp, path))
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn deterministic_hardkill_payload() -> Vec<u8> {
    let mut data = vec![0u8; HARDKILL_BIN_SIZE];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(131).wrapping_add(17)) ^ (i >> 5)) as u8;
    }
    data
}

fn save_targets() -> Result<Vec<(&'static str, PathBuf, &'static str)>, String> {
    let appdata = PathBuf::from(env::var("APPDATA").map_err(|e| format!("读取 APPDATA 失败：{e}"))?);
    let local_appdata = PathBuf::from(
        env::var("LOCALAPPDATA").map_err(|e| format!("读取 LOCALAPPDATA 失败：{e}"))?,
    );
    let user_profile = PathBuf::from(
        env::var("USERPROFILE").map_err(|e| format!("读取 USERPROFILE 失败：{e}"))?,
    );

    Ok(vec![
        (
            "appdata_roaming",
            appdata.join("GalVaultSmoke").join("roaming.sav"),
            "appdata_roaming_v1_星炬",
        ),
        (
            "appdata_local",
            local_appdata.join("GalVaultSmoke").join("local.sav"),
            "appdata_local_v1_虚质",
        ),
        (
            "documents",
            user_profile
                .join("Documents")
                .join("GalVaultSmoke")
                .join("documents.sav"),
            "documents_v1_拉海洛",
        ),
        (
            "saved_games",
            user_profile
                .join("Saved Games")
                .join("GalVaultSmoke")
                .join("saved_games.sav"),
            "saved_games_v1_セーブ",
        ),
        (
            "locallow",
            user_profile
                .join("AppData")
                .join("LocalLow")
                .join("GalVaultSmoke")
                .join("locallow.sav"),
            "appdata_locallow_v1_データ",
        ),
        (
            "hardcoded_roaming_vendor",
            user_profile
                .join("AppData")
                .join("Roaming")
                .join("MockHardcodedVendor")
                .join("slot.sav"),
            "hardcoded_vendor_slot_v1",
        ),
    ])
}

fn is_access_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5)
}

fn run_round_1() -> Result<(), String> {
    // 1. 验证断网强制阻断：连接外网 1.1.1.1:53 必须失败
    let target_addr = SocketAddr::from(([1, 1, 1, 1], 53));
    let net_res = TcpStream::connect_timeout(&target_addr, Duration::from_millis(1500));
    let network_blocked = net_res.is_err();
    let network_os_err = net_res
        .as_ref()
        .err()
        .and_then(|e| e.raw_os_error())
        .unwrap_or(0);

    // 2. 验证只读挂载目录写入拦截：RuntimePack、只读 Game 与只读 Spec 目录均须返回 AccessDenied，
    // 且沙盒内看不到宿主机快照仓与旧版 Profile/launch_spec.json
    let rt_probe = fs::write(r"C:\GalVault\RuntimePack\probe.txt", b"denied-check");
    let runtime_pack_denied = rt_probe.as_ref().err().is_some_and(is_access_denied);

    let game_probe = fs::write(r"C:\GalVault\Game\probe.txt", b"denied-check");
    let game_dir_denied = game_probe.as_ref().err().is_some_and(is_access_denied);

    let spec_file_readable = Path::new(r"C:\GalVault\Spec\launch_spec.json").is_file();
    let spec_probe = fs::write(r"C:\GalVault\Spec\probe.txt", b"denied-check");
    let spec_dir_denied = spec_probe.as_ref().err().is_some_and(is_access_denied);
    let legacy_profile_spec_absent = !Path::new(r"C:\GalVault\Profile\launch_spec.json").exists();
    let snapshots_hidden_from_sandbox = !Path::new(r"C:\GalVault\Profile\Snapshots").exists()
        && !Path::new(r"C:\GalVault\Snapshots").exists();

    // 3. 向 5 大标准存档路径及硬编码 %USERPROFILE%\AppData\Roaming\MockHardcodedVendor\slot.sav 写入存档
    for (_label, path, text) in save_targets()? {
        write_file_synced(&path, text.as_bytes())?;
    }

    // 4. 向 HKCU\Software\GalVaultSmokeVendor\MockGalgame 写入日文与简体中文键值
    set_hkcu_sz(REG_SUBKEY, REG_VAL_JP_NAME, EXPECTED_JP_TEXT)?;
    set_hkcu_sz(REG_SUBKEY, REG_VAL_CN_NAME, EXPECTED_CN_TEXT)?;

    // 写出第 1 轮结构化证据供宿主机断言
    let evidence_json = format!(
        concat!(
            "{{\n",
            "  \"round\": 1,\n",
            "  \"networkBlocked\": {},\n",
            "  \"networkOsError\": {},\n",
            "  \"runtimePackDenied\": {},\n",
            "  \"gameDirDenied\": {},\n",
            "  \"specFileReadable\": {},\n",
            "  \"specDirDenied\": {},\n",
            "  \"legacyProfileSpecAbsent\": {},\n",
            "  \"snapshotsHiddenFromSandbox\": {},\n",
            "  \"savesWritten\": true,\n",
            "  \"registryWritten\": true\n",
            "}}\n"
        ),
        network_blocked,
        network_os_err,
        runtime_pack_denied,
        game_dir_denied,
        spec_file_readable,
        spec_dir_denied,
        legacy_profile_spec_absent,
        snapshots_hidden_from_sandbox
    );
    write_atomic_json(
        Path::new(r"C:\GalVault\Profile\e2e_round1_evidence.json"),
        &evidence_json,
    )?;

    // 停留约 2.2 秒后正常退出，确保游玩时长统计 > 0 秒
    thread::sleep(Duration::from_millis(2200));
    Ok(())
}

fn run_round_2() -> Result<(), String> {
    // 1. 验证上一轮全部 6 份存档在全新沙盒内 100% 原样恢复
    let mut all_saves_restored = true;
    let mut mismatch_detail = String::new();

    for (label, path, expected_text) in save_targets()? {
        match fs::read_to_string(&path) {
            Ok(actual) if actual == expected_text => {}
            Ok(actual) => {
                all_saves_restored = false;
                mismatch_detail.push_str(&format!(
                    "[{label} 内容不匹配: 期望={expected_text}, 实际={actual}] "
                ));
            }
            Err(err) => {
                all_saves_restored = false;
                mismatch_detail.push_str(&format!("[{label} 读取失败 {:?}: {err}] ", path));
            }
        }
    }

    // 2. 验证日文与简体中文注册表键值原样恢复无乱码
    let jp_actual = query_hkcu_sz(REG_SUBKEY, REG_VAL_JP_NAME).unwrap_or_else(|e| format!("ERR:{e}"));
    let cn_actual = query_hkcu_sz(REG_SUBKEY, REG_VAL_CN_NAME).unwrap_or_else(|e| format!("ERR:{e}"));
    let jp_match = jp_actual == EXPECTED_JP_TEXT;
    let cn_match = cn_actual == EXPECTED_CN_TEXT;

    // 3. 向 Saved Games（桥接至 Saves\SavedGames）写入 64KB 校验数据
    let user_profile = PathBuf::from(
        env::var("USERPROFILE").map_err(|e| format!("读取 USERPROFILE 失败：{e}"))?,
    );
    let hardkill_path = user_profile.join("Saved Games").join("hardkill_check.bin");
    let payload = deterministic_hardkill_payload();
    write_file_synced(&hardkill_path, &payload)?;

    // 4. 写出就绪标志后保持运行 30 秒，等待宿主机立即调用 stop_active_game() 强关测试
    let ready_json = format!(
        concat!(
            "{{\n",
            "  \"round\": 2,\n",
            "  \"allSavesRestored\": {},\n",
            "  \"saveMismatchDetail\": \"{}\",\n",
            "  \"jpRegistryMatch\": {},\n",
            "  \"cnRegistryMatch\": {},\n",
            "  \"jpActual\": \"{}\",\n",
            "  \"cnActual\": \"{}\",\n",
            "  \"hardkillWrittenBytes\": {}\n",
            "}}\n"
        ),
        all_saves_restored,
        json_escape(&mismatch_detail),
        jp_match,
        cn_match,
        json_escape(&jp_actual),
        json_escape(&cn_actual),
        payload.len()
    );
    write_atomic_json(
        Path::new(r"C:\GalVault\Profile\e2e_round2_ready.json"),
        &ready_json,
    )?;

    thread::sleep(Duration::from_secs(30));
    Ok(())
}

fn try_main() -> Result<(), String> {
    let mode_raw = fs::read_to_string(r"C:\GalVault\Game\round_mode.txt")
        .map_err(|e| format!("读取轮次配置文件 C:\\GalVault\\Game\\round_mode.txt 失败：{e}"))?;
    match mode_raw.trim() {
        "round1" => run_round_1(),
        "round2" => run_round_2(),
        other => Err(format!("未知的测试轮次模式：{other:?}")),
    }
}

fn main() {
    if let Err(err) = try_main() {
        let _ = fs::write(r"C:\GalVault\Profile\mock_galgame_error.log", err.as_bytes());
        std::process::exit(1);
    }
}
