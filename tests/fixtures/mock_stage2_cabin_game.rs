//! 第二关（`v0.5-cabin` 精装游戏舱）真机端到端冒烟验证用极简无害模拟游戏。
//!
//! 零第三方依赖、Windows GUI 子系统零黑框、静态 CRT 编译，且编译期链接内嵌彩色 `.res` 图标资源。
//! 在真实 Windows Sandbox 内验证：
//! 1. 子进程 `PATH` 环境变量已前置注入对应架构的 OpenAL 目录，其中的 `OpenAL32.dll` 可读；
//! 2. `HKCU\Software\Enterbrain\RGSS3\RTP` 下 `RPGVXAce` 已精确指向 `C:\GalVault\RuntimePack\rpgmaker_rtp\vxace` 且 `Window.png` 可读；
//! 3. `C:\GalVault\RuntimePack` 挂载严格只读拒绝篡改；
//! 4. 向 `%USERPROFILE%\Saved Games\route_a.sav`（桥接至 `Saves\SavedGames\route_a.sav`）写入 `"分支A干净存档"`；
//! 5. 向 `HKCU\Software\Stage2Vendor\CabinGame` 写入游戏自身专属注册表键值，随后正常退出。

#![windows_subsystem = "windows"]

use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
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

#[cfg(target_arch = "x86_64")]
const EXPECTED_OPENAL_DIR: &str = r"C:\GalVault\RuntimePack\openal_soft\x64";
#[cfg(target_arch = "x86")]
const EXPECTED_OPENAL_DIR: &str = r"C:\GalVault\RuntimePack\openal_soft\x86";
const EXPECTED_RTP_SUBKEY: &str = r"Software\Enterbrain\RGSS3\RTP";
const EXPECTED_RTP_VALUE_NAME: &str = "RPGVXAce";
const EXPECTED_RTP_DIR: &str = r"C:\GalVault\RuntimePack\rpgmaker_rtp\vxace";

const GAME_REG_SUBKEY: &str = r"Software\Stage2Vendor\CabinGame";
const ROUTE_A_CLEAN_SAVE: &str = "分支A干净存档";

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

    let u16_cap = (byte_len as usize).div_ceil(2) + 1;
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

fn is_access_denied(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(5)
}

fn try_main() -> Result<(), String> {
    // 1. 验证子进程 PATH 已前置包含对应架构的 OpenAL 目录。
    let path_raw = env::var("PATH").unwrap_or_default();
    let segments: Vec<String> = env::split_paths(&path_raw)
        .map(|p| {
            p.to_string_lossy()
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        })
        .collect();

    let expected_openal_lower = EXPECTED_OPENAL_DIR.to_ascii_lowercase();
    let openal_idx = segments.iter().position(|s| s == &expected_openal_lower);
    let sys32_idx = segments
        .iter()
        .position(|s| s == r"c:\windows\system32");

    let openal_in_path = openal_idx.is_some();
    let openal_prepended = match (openal_idx, sys32_idx) {
        (Some(o), Some(s)) => o < s,
        (Some(0), None) => true,
        _ => false,
    };
    let openal_dll_readable = Path::new(EXPECTED_OPENAL_DIR).join("OpenAL32.dll").is_file();

    // 2. 验证 HKCU\Software\Enterbrain\RGSS3\RTP 下 RPGVXAce 指向只读 RTP 仓
    let rtp_actual =
        query_hkcu_sz(EXPECTED_RTP_SUBKEY, EXPECTED_RTP_VALUE_NAME).unwrap_or_else(|e| format!("ERR:{e}"));
    let rtp_matched = rtp_actual
        .trim_end_matches('\\')
        .eq_ignore_ascii_case(EXPECTED_RTP_DIR);
    let rtp_window_png_readable = Path::new(EXPECTED_RTP_DIR)
        .join("Graphics")
        .join("System")
        .join("Window.png")
        .is_file();
    let font_file_readable = Path::new(r"C:\GalVault\RuntimePack\fonts\NotoSansCJKjp-Regular.otf")
        .is_file();

    // 3. 验证只读 RuntimePack、只读 Spec 拒绝篡改写入，且沙盒内看不到快照仓与旧版 Profile/launch_spec.json
    let tamper_res = fs::write(
        Path::new(EXPECTED_OPENAL_DIR).join("tamper_probe.txt"),
        b"blocked",
    );
    let runtime_pack_denied = tamper_res.as_ref().err().is_some_and(is_access_denied);

    let spec_file_readable = Path::new(r"C:\GalVault\Spec\launch_spec.json").is_file();
    let spec_tamper_res = fs::write(r"C:\GalVault\Spec\tamper_probe.txt", b"blocked");
    let spec_dir_denied = spec_tamper_res.as_ref().err().is_some_and(is_access_denied);
    let legacy_profile_spec_absent = !Path::new(r"C:\GalVault\Profile\launch_spec.json").exists();
    let snapshots_hidden_from_sandbox = !Path::new(r"C:\GalVault\Profile\Snapshots").exists()
        && !Path::new(r"C:\GalVault\Snapshots").exists();

    // 4. 向 Saved Games\route_a.sav（桥接至 Saves\SavedGames\route_a.sav）写入干净分支存档
    let user_profile = PathBuf::from(
        env::var("USERPROFILE").map_err(|e| format!("读取 USERPROFILE 失败：{e}"))?,
    );
    let route_a_path = user_profile.join("Saved Games").join("route_a.sav");
    write_file_synced(&route_a_path, ROUTE_A_CLEAN_SAVE.as_bytes())?;

    // 5. 写入游戏自身专属注册表 HKCU\Software\Stage2Vendor\CabinGame
    set_hkcu_sz(GAME_REG_SUBKEY, "RouteState", ROUTE_A_CLEAN_SAVE)?;
    set_hkcu_sz(GAME_REG_SUBKEY, "Milestone", "v0.5-cabin")?;

    let evidence_json = format!(
        concat!(
            "{{\n",
            "  \"openalInPath\": {},\n",
            "  \"openalPrepended\": {},\n",
            "  \"openalDllReadable\": {},\n",
            "  \"rtpActual\": \"{}\",\n",
            "  \"rtpMatched\": {},\n",
            "  \"rtpWindowPngReadable\": {},\n",
            "  \"fontFileReadable\": {},\n",
            "  \"runtimePackDenied\": {},\n",
            "  \"specFileReadable\": {},\n",
            "  \"specDirDenied\": {},\n",
            "  \"legacyProfileSpecAbsent\": {},\n",
            "  \"snapshotsHiddenFromSandbox\": {},\n",
            "  \"routeASaveWritten\": true,\n",
            "  \"gameRegistryWritten\": true\n",
            "}}\n"
        ),
        openal_in_path,
        openal_prepended,
        openal_dll_readable,
        json_escape(&rtp_actual),
        rtp_matched,
        rtp_window_png_readable,
        font_file_readable,
        runtime_pack_denied,
        spec_file_readable,
        spec_dir_denied,
        legacy_profile_spec_absent,
        snapshots_hidden_from_sandbox,
    );
    write_atomic_json(
        Path::new(r"C:\GalVault\Profile\e2e_stage2_evidence.json"),
        &evidence_json,
    )?;

    thread::sleep(Duration::from_millis(1600));
    Ok(())
}

fn main() {
    if let Err(err) = try_main() {
        let _ = fs::write(r"C:\GalVault\Profile\cabin_game_error.log", err.as_bytes());
        std::process::exit(1);
    }
}
