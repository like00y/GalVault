//! Win32 原生系统接口安全封装（隐藏窗口进程构造、注册表读写枚举、Job Object 进程树监控与重解析点检测）。
//!
//! 本模块集中隔离全部底层 `unsafe` FFI 调用，向上层业务模块提供 100% 内存安全的 Rust 接口。

#![allow(unsafe_code)]

use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::{offset_of, size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Component, Path, PathBuf, Prefix};
use std::process::{Child, Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use galvault_core::is_reparse_point_meta;
use galvault_core::protocol::split_msi_property;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FALSE,
    GENERIC_WRITE, HANDLE, HWND, INVALID_HANDLE_VALUE, WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::CompareStringOrdinal;
use windows_sys::Win32::Graphics::Gdi::AddFontResourceW;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE,
    KEY_WRITE, REG_BINARY, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateMutexW, CreateProcessW, GetExitCodeProcess,
    INFINITE, OpenProcess, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, ReleaseMutex, ResumeThread, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{ABM_SETSTATE, ABS_AUTOHIDE, APPBARDATA, SHAppBarMessage};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetWindowThreadProcessId};

use crate::logging::DebugLogger;

/// Win32 进程创建标志：禁止为控制台子进程分配或弹出黑色命令行窗口。
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const GAME_CREATION_FLAGS: u32 = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;

/// NTFS 系统文件属性位。
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;

/// 构造强制附加 `CREATE_NO_WINDOW`（`0x08000000`）与空标准输入的外部命令，确保全程零黑框闪烁。
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null());
    cmd
}

/// 直接写入 NTFS 目录联接，路径按 UTF-16 原样传入系统。
pub fn create_directory_junction(link_path: &Path, target_path: &Path) -> Result<(), String> {
    // 保留 Windows Sandbox 映射目录的盘符路径，避免 canonicalize 穿透至映射后端。
    let target = std::path::absolute(target_path)
        .map_err(|e| format!("解析联接目标 {target_path:?} 失败：{e}"))?;
    if !matches!(
        target.components().next(),
        Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    ) {
        return Err(format!("目录联接目标必须使用本地盘符路径：{target:?}"));
    }

    let target_units: Vec<u16> = target.as_os_str().encode_wide().collect();
    let verbatim_prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
    let print_name = target_units
        .strip_prefix(verbatim_prefix.as_slice())
        .unwrap_or(&target_units);
    let substitute_name: Vec<u16> = r"\??\"
        .encode_utf16()
        .chain(print_name.iter().copied())
        .collect();
    let link_units: Vec<u16> = link_path.as_os_str().encode_wide().collect();
    let data_len = 8 + 2 * (substitute_name.len() + 1 + print_name.len() + 1);
    if data_len + 8 > 16 * 1024 || print_name.contains(&0) || link_units.contains(&0) {
        return Err(format!(
            "目录联接路径无效或超长：{link_path:?} -> {target:?}"
        ));
    }

    // 挂载点缓冲区的字符串偏移和长度以字节计，长度不含终止符。
    let mut buffer = Vec::with_capacity(data_len + 8);
    buffer.extend(IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
    for field in [
        data_len,
        0,
        0,
        substitute_name.len() * 2,
        (substitute_name.len() + 1) * 2,
        print_name.len() * 2,
    ] {
        buffer.extend((field as u16).to_le_bytes());
    }
    for unit in substitute_name
        .into_iter()
        .chain([0])
        .chain(print_name.iter().copied())
        .chain([0])
    {
        buffer.extend(unit.to_le_bytes());
    }
    let link_wide: Vec<u16> = link_units.into_iter().chain([0]).collect();
    let failure = |e| format!("建立目录联接 {link_path:?} -> {target:?} 失败：{e}");
    // SAFETY: 路径以空码元结尾，安全属性为空以继承父目录。
    if unsafe { CreateDirectoryW(link_wide.as_ptr(), null()) } == 0 {
        return Err(failure(io::Error::last_os_error()));
    }
    if let Err(err) = set_mount_point(&link_wide, &buffer) {
        let err = failure(err);
        return match std::fs::remove_dir(link_path) {
            Ok(()) => Err(err),
            Err(cleanup) if cleanup.kind() == io::ErrorKind::NotFound => Err(err),
            Err(cleanup) => Err(format!("{err}；清理联接目录 {link_path:?} 失败：{cleanup}")),
        };
    }
    Ok(())
}

fn set_mount_point(link_wide: &[u16], buffer: &[u8]) -> io::Result<()> {
    // SAFETY: 调用方传入已创建的目录及以空码元结尾的路径；标志使句柄直指目录自身。
    let handle = unsafe {
        CreateFileW(
            link_wide.as_ptr(),
            GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW 已返回有效且独占的句柄，转交给 OwnedHandle 关闭。
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut returned = 0;
    // SAFETY: 缓冲区在同步调用期间保持有效，长度已受 Win32 上限约束。
    let result = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast(),
            buffer.len() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 检查路径本身（不穿透符号链接）是否为 NTFS 重解析点（Junction 或 Symlink）。
pub fn is_reparse_point(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(is_reparse_point_meta(&meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// 按盘符路径比较，统一扩展前缀、分隔符与大小写，不穿透沙盒映射目录。
pub(crate) fn same_windows_path(left: &Path, right: &Path) -> io::Result<bool> {
    fn units(path: &Path) -> io::Result<Vec<u16>> {
        let absolute = std::path::absolute(path)?;
        let mut units: Vec<_> = absolute.as_os_str().encode_wide().collect();
        if matches!(absolute.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::VerbatimDisk(_)))
        {
            units.drain(..4);
        }
        Ok(units)
    }
    Ok(left.is_absolute()
        && right.is_absolute()
        && compare_windows_names(&units(left)?, &units(right)?) == Ordering::Equal)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// 按 Windows 参数解析规则转义单个参数，保留原始 UTF-16 和末尾反斜杠。
pub fn quote_windows_argument(arg: &OsStr) -> OsString {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let units: Vec<_> = arg.encode_wide().collect();
    let quoted = units.is_empty() || units.iter().any(|&c| c == 32 || c == 9);
    let mut output = Vec::new();
    if quoted {
        output.push(QUOTE);
    }
    let mut backslashes = 0;
    for c in units {
        if c == BACKSLASH {
            backslashes += 1;
        } else {
            let count = if c == QUOTE {
                2 * backslashes + 1
            } else {
                backslashes
            };
            output.extend(std::iter::repeat_n(BACKSLASH, count));
            output.push(c);
            backslashes = 0;
        }
    }
    output.extend(std::iter::repeat_n(
        BACKSLASH,
        if quoted { 2 * backslashes } else { backslashes },
    ));
    if quoted {
        output.push(QUOTE);
    }
    OsString::from_wide(&output)
}

fn checked_wide_null(text: &OsStr, field: &str) -> Result<Vec<u16>, String> {
    let mut wide: Vec<_> = text.encode_wide().collect();
    if wide.contains(&0) {
        return Err(format!("{field}包含空字符"));
    }
    wide.push(0);
    Ok(wide)
}

fn windows_command_string(command: &Command) -> OsString {
    let mut line = quote_windows_argument(command.get_program());
    for arg in command.get_args() {
        line.push(" ");
        line.push(quote_windows_argument(arg));
    }
    line
}

pub(crate) fn build_patch_installer_command_line(
    command: &Command,
    args: &[String],
    is_msi: bool,
) -> OsString {
    let mut line = windows_command_string(command);
    for (index, arg) in args.iter().enumerate() {
        line.push(" ");
        if is_msi
            && let Some((property, value)) = split_msi_property(arg)
            && (value.is_empty() || value.contains([' ', '\t', '"']))
        {
            line.push(format!(r#"{property}="{}""#, value.replace('"', r#""""#)));
        } else if !is_msi
            && index + 1 == args.len()
            && arg.starts_with("/D=")
            && !arg.contains('"')
            && !arg.chars().any(char::is_control)
        {
            // NSIS 将命令行末尾 /D= 之后的内容原样读为安装目录。
            line.push(arg);
        } else {
            line.push(quote_windows_argument(OsStr::new(arg)));
        }
    }
    line
}

#[cfg(test)]
fn build_command_line(command: &Command) -> Result<Vec<u16>, String> {
    checked_wide_null(&windows_command_string(command), "进程命令行")
}

#[cfg(test)]
pub(crate) fn parse_test_command_line(command: &Command) -> Vec<OsString> {
    parse_test_wide_command_line(&build_command_line(command).unwrap())
}

#[cfg(test)]
pub(crate) fn parse_test_wide_command_line(line: &[u16]) -> Vec<OsString> {
    assert_eq!(line.last(), Some(&0));
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn CommandLineToArgvW(command_line: *const u16, argc: *mut i32) -> *mut *mut u16;
    }

    let mut argc = 0;
    // 安全性：命令行已用 NUL 结尾，系统返回同一块分配中的参数数组及字符串。
    unsafe {
        let argv = CommandLineToArgvW(line.as_ptr(), &mut argc);
        assert!(!argv.is_null());
        let arguments = std::slice::from_raw_parts(argv, argc as usize)
            .iter()
            .map(|&argument| {
                let len = (0..).take_while(|&i| *argument.add(i) != 0).count();
                OsString::from_wide(std::slice::from_raw_parts(argument, len))
            })
            .collect();
        windows_sys::Win32::Foundation::LocalFree(argv.cast());
        arguments
    }
}

type WideEnvironment = Vec<(Vec<u16>, Vec<u16>)>;

fn inherited_environment() -> Result<WideEnvironment, String> {
    // 安全性：系统返回独立的双空字符结尾的环境块，读取结束后用配套 API 释放。
    let block = unsafe { GetEnvironmentStringsW() };
    if block.is_null() {
        return Err(format!(
            "读取沙盒环境变量失败：{}",
            io::Error::last_os_error()
        ));
    }
    let mut environment = Vec::new();
    let mut cursor = block;
    unsafe {
        while *cursor != 0 {
            let start = cursor;
            while *cursor != 0 {
                cursor = cursor.add(1);
            }
            let entry = std::slice::from_raw_parts(start, cursor.offset_from(start) as usize);
            // 跳过首字符查找分隔符，以保留 =C: 等 Windows 当前驱动器目录项。
            if let Some(separator) = entry.iter().skip(1).position(|&c| c == b'=' as u16) {
                environment.push((
                    entry[..separator + 1].to_vec(),
                    entry[separator + 2..].to_vec(),
                ));
            }
            cursor = cursor.add(1);
        }
        FreeEnvironmentStringsW(block);
    }
    Ok(environment)
}

pub(crate) fn compare_windows_names(left: &[u16], right: &[u16]) -> Ordering {
    // 安全性：传入两个有效 UTF-16 缓冲区及其长度，按 Windows 不区分大小写的序数比较。
    unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            left.len() as i32,
            right.as_ptr(),
            right.len() as i32,
            1,
        )
    }
    .cmp(&2)
}

fn encode_environment_block<'a>(
    mut environment: WideEnvironment,
    overrides: impl Iterator<Item = (&'a OsStr, Option<&'a OsStr>)>,
) -> Result<Vec<u16>, String> {
    environment.sort_by(|(left, _), (right, _)| compare_windows_names(left, right));
    for (name, value) in overrides {
        let name: Vec<_> = name.encode_wide().collect();
        if name.is_empty() || name.contains(&0) || name.contains(&(b'=' as u16)) {
            return Err("子进程环境变量名称无效".to_string());
        }
        let index = environment.binary_search_by(|(key, _)| compare_windows_names(key, &name));
        if let Ok(index) = index {
            environment.remove(index);
        }
        if let Some(value) = value {
            let mut value = checked_wide_null(value, "子进程环境变量值")?;
            value.pop();
            environment.insert(index.unwrap_or_else(|i| i), (name, value));
        }
    }

    let mut block = Vec::new();
    for (name, value) in environment {
        block.extend(name);
        block.push(b'=' as u16);
        block.extend(value);
        block.push(0);
    }
    block.resize((block.len() + 1).max(2), 0);
    Ok(block)
}

fn set_root_string_value(
    root_key: HKEY,
    root_label: &str,
    subkey_path: &str,
    value_name: &str,
    data: &str,
    expandable: bool,
) -> Result<(), String> {
    let wide_subkey = to_wide_null(subkey_path);
    let wide_name = to_wide_null(value_name);
    let wide_data = to_wide_null(data);
    let value_type = if expandable { REG_EXPAND_SZ } else { REG_SZ };

    let mut hkey: HKEY = null_mut();
    // SAFETY: `wide_subkey` 以 `\0` 结尾，指针在调用栈帧内有效，`hkey` 接收打开或创建的句柄。
    let open_status = unsafe {
        RegCreateKeyExW(
            root_key,
            wide_subkey.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            null(),
            &mut hkey,
            null_mut(),
        )
    };
    if open_status != ERROR_SUCCESS {
        return Err(format!(
            "打开/创建注册表键 {}\\{} 失败（Win32 错误码 {}）",
            root_label, subkey_path, open_status
        ));
    }

    let byte_len = (wide_data.len() * size_of::<u16>()) as u32;
    // SAFETY: `hkey` 已成功打开，`wide_name` 与 `wide_data` 均为合法 UTF-16 以 `\0` 结尾缓冲区，`byte_len` 为精确字节长度。
    let set_status = unsafe {
        RegSetValueExW(
            hkey,
            wide_name.as_ptr(),
            0,
            value_type,
            wide_data.as_ptr() as *const u8,
            byte_len,
        )
    };
    // SAFETY: 无论写入成功与否，均立即关闭 `RegCreateKeyExW` 返回的有效句柄。
    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if set_status != ERROR_SUCCESS {
        return Err(format!(
            "写入注册表键值 {}\\{}\\[{}] 失败（Win32 错误码 {}）",
            root_label, subkey_path, value_name, set_status
        ));
    }
    Ok(())
}

/// 在 `HKEY_CURRENT_USER` 指定子键下写入字符串键值（支持 `REG_SZ` 与 `REG_EXPAND_SZ`）。
pub fn set_hkcu_string_value(
    subkey_path: &str,
    value_name: &str,
    data: &str,
    expandable: bool,
) -> Result<(), String> {
    set_root_string_value(
        HKEY_CURRENT_USER,
        "HKCU",
        subkey_path,
        value_name,
        data,
        expandable,
    )
}

/// 在 `HKEY_LOCAL_MACHINE` 指定子键下写入字符串键值（支持 `REG_SZ` 与 `REG_EXPAND_SZ`）。
pub fn set_hklm_string_value(
    subkey_path: &str,
    value_name: &str,
    data: &str,
    expandable: bool,
) -> Result<(), String> {
    set_root_string_value(
        HKEY_LOCAL_MACHINE,
        "HKLM",
        subkey_path,
        value_name,
        data,
        expandable,
    )
}

/// 调用 Win32 `AddFontResourceW` 将只读挂载目录下的字体文件（`.ttf`/`.otf`/`.ttc`）
/// 动态加载至当前交互桌面会话（`WinSta0\Default`）GDI 字体表，无需复制入 `C:\Windows\Fonts`。
///
/// 返回本次成功加载的字体面（Font Face）数量。
pub fn add_font_resource_session(font_path: &Path) -> Result<u32, String> {
    let wide_path: Vec<u16> = font_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `wide_path` 为合法以 `\0` 结尾的 UTF-16 路径缓冲区，指针在当前调用期间有效。
    let added_faces = unsafe { AddFontResourceW(wide_path.as_ptr()) };
    if added_faces <= 0 {
        return Err(format!(
            "AddFontResourceW 加载字体文件 {:?} 失败（返回值={}）",
            font_path, added_faces
        ));
    }
    Ok(added_faces as u32)
}

/// 枚举 `HKEY_CURRENT_USER` 指定子键下的全部直接一级子键名称。
/// 若目标子键尚不存在（如空沙盒中不存在 `Wow6432Node`），安全返回空列表。
pub fn enum_hkcu_subkeys(subkey_path: &str) -> Result<Vec<String>, String> {
    let wide_subkey = to_wide_null(subkey_path);
    let mut hkey: HKEY = null_mut();

    // SAFETY: `wide_subkey` 为合法 UTF-16 以 `\0` 结尾字符串，仅请求只读 `KEY_READ` 权限。
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_status == ERROR_FILE_NOT_FOUND {
        return Ok(Vec::new());
    }
    if open_status != ERROR_SUCCESS {
        return Err(format!(
            "打开注册表键 HKCU\\{} 失败（Win32 错误码 {}）",
            subkey_path, open_status
        ));
    }

    let mut subkeys = Vec::new();
    let mut index: u32 = 0;
    let mut name_buf = [0u16; 512];

    loop {
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `hkey` 有效，`name_buf` 容量 512 远超注册表最大键名限制（255 字符），`name_len` 传入容量并接收实际字符数。
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };

        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            // SAFETY: 发生错误退出前确保释放注册表句柄。
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            return Err(format!(
                "枚举注册表键 HKCU\\{} 第 {} 项失败（Win32 错误码 {}）",
                subkey_path, index, status
            ));
        }

        let key_name = std::ffi::OsString::from_wide(&name_buf[..name_len as usize])
            .to_string_lossy()
            .into_owned();
        subkeys.push(key_name);
        index += 1;
    }

    // SAFETY: 枚举结束，关闭已打开的 `hkey`。
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    Ok(subkeys)
}

/// 通过 Win32 `RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ, &mut hkey)` 精确核验指定 `HKCU` 子键是否存在：
/// - `ERROR_SUCCESS`：立即关闭句柄并返回 `Ok(true)`；
/// - `ERROR_FILE_NOT_FOUND`：确证子键不存在，返回 `Ok(false)`；
/// - 其他 Win32 错误码（如权限拒绝）：返回明确 `Err(...)`，绝不误判为键不存在。
pub fn hkcu_subkey_exists(key_path: &str) -> Result<bool, String> {
    let subkey = match key_path.split_once('\\') {
        Some((root, subkey))
            if root.eq_ignore_ascii_case("HKCU")
                || root.eq_ignore_ascii_case("HKEY_CURRENT_USER") =>
        {
            subkey
        }
        _ => key_path,
    };
    if subkey.is_empty() || subkey.contains('\0') {
        return Err(format!("非法的 HKCU 注册表子键路径：{:?}", key_path));
    }

    let wide_subkey = to_wide_null(subkey);
    let mut hkey: HKEY = null_mut();
    // SAFETY: `wide_subkey` 为以 `\0` 结尾的合法 UTF-16 字符串，仅请求只读 `KEY_READ` 权限。
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    match status {
        ERROR_SUCCESS => {
            // SAFETY: `RegOpenKeyExW` 返回 `ERROR_SUCCESS` 时 `hkey` 为有效注册表句柄，须立即关闭。
            unsafe {
                let _ = RegCloseKey(hkey);
            }
            Ok(true)
        }
        ERROR_FILE_NOT_FOUND => Ok(false),
        other => Err(format!(
            "核验注册表子键 [{}] 存在性失败（Win32 错误码 {}）",
            key_path, other
        )),
    }
}

pub(crate) const STUCK_RECTS3_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StuckRects3";
pub(crate) const STUCK_RECTS3_VALUE_NAME: &str = "Settings";
pub(crate) const STUCK_RECTS3_STATE_INDEX: usize = 8;
pub(crate) const STUCK_RECTS3_AUTOHIDE_FLAG: u8 = 0x01;

pub(crate) fn is_stuck_rects_auto_hide_enabled(bytes: &[u8]) -> bool {
    bytes
        .get(STUCK_RECTS3_STATE_INDEX)
        .is_some_and(|state| state & STUCK_RECTS3_AUTOHIDE_FLAG != 0)
}

pub(crate) fn apply_stuck_rects_auto_hide(bytes: &mut [u8]) -> Result<bool, String> {
    if is_stuck_rects_auto_hide_enabled(bytes) {
        return Ok(false);
    }
    let state = bytes
        .get_mut(STUCK_RECTS3_STATE_INDEX)
        .ok_or_else(|| "StuckRects3 的 Settings 长度不足，跳过修改".to_string())?;
    *state |= STUCK_RECTS3_AUTOHIDE_FLAG;
    Ok(true)
}

struct HkcuKey<'a> {
    handle: HKEY,
    logger: &'a DebugLogger,
}

impl<'a> HkcuKey<'a> {
    fn open(subkey: &str, access: u32, logger: &'a DebugLogger) -> Result<Self, String> {
        let path = to_wide_null(subkey);
        let mut key = null_mut();
        // 安全性：路径以空码元结尾，仅打开已有子键，成功后由本对象关闭。
        let status =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, access, &mut key) };
        if status != ERROR_SUCCESS {
            return Err(format!(r"打开 HKCU\{subkey} 失败（错误码 {status}）"));
        }
        Ok(Self {
            handle: key,
            logger,
        })
    }
}

impl Drop for HkcuKey<'_> {
    fn drop(&mut self) {
        // 安全性：独占成功打开的注册表句柄，所有返回路径都只关闭一次。
        let status = unsafe { RegCloseKey(self.handle) };
        if status != ERROR_SUCCESS {
            self.logger
                .warn(format!("关闭任务栏注册表句柄失败（错误码 {status}）"));
        }
    }
}

fn read_hkcu_binary_value(key: &HkcuKey<'_>, name: &str) -> Result<Vec<u8>, String> {
    let wide_name = to_wide_null(name);
    let query = |buffer: Option<&mut [u8]>| {
        let (ptr, mut len) =
            buffer.map_or((null_mut(), 0), |buf| (buf.as_mut_ptr(), buf.len() as u32));
        let mut kind = 0;
        // 安全性：首次传空指针查询长度，第二次提供同等容量的可写缓冲区。
        let status = unsafe {
            RegQueryValueExW(
                key.handle,
                wide_name.as_ptr(),
                null(),
                &mut kind,
                ptr,
                &mut len,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(format!("读取注册表值 {name} 失败（错误码 {status}）"));
        }
        if kind != REG_BINARY {
            return Err(format!("注册表值 {name} 类型不是 REG_BINARY，跳过修改"));
        }
        Ok(len as usize)
    };
    let size = query(None)?;
    if size > 64 * 1024 {
        return Err(format!("注册表值 {name} 超过 64 KiB，跳过修改"));
    }
    let mut bytes = vec![0; size];
    if query(Some(&mut bytes))? != size {
        return Err(format!("读取期间注册表值 {name} 长度变化，跳过修改"));
    }
    Ok(bytes)
}

fn write_hkcu_binary_value(
    key: &HkcuKey<'_>,
    name: &str,
    original: &[u8],
    bytes: &[u8],
) -> Result<(), String> {
    // Explorer 可能异步更新设置，写前复核类型和原值，避免覆盖其他位的变化。
    if bytes.len() != original.len() || read_hkcu_binary_value(key, name)? != original {
        return Err(format!("注册表值 {name} 已变化，跳过覆盖"));
    }
    let wide_name = to_wide_null(name);
    // 安全性：已核验现有二进制值和长度上限，数据在调用期间有效。
    let status = unsafe {
        RegSetValueExW(
            key.handle,
            wide_name.as_ptr(),
            0,
            REG_BINARY,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("写入注册表值 {name} 失败（错误码 {status}）"));
    }
    Ok(())
}

fn find_taskbar() -> HWND {
    // 安全性：类名是以空码元结尾的常量，不限制窗口标题。
    unsafe { FindWindowW(windows_sys::w!("Shell_TrayWnd"), null()) }
}

fn wait_for_taskbar(previous: HWND, timeout: Duration) -> Option<HWND> {
    let start = Instant::now();
    loop {
        let tray = find_taskbar();
        if !tray.is_null() && tray != previous {
            return Some(tray);
        }
        let remaining = timeout.checked_sub(start.elapsed())?;
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

fn window_process_id(hwnd: HWND) -> Option<u32> {
    let mut pid = 0u32;
    // 安全性：传入有效窗口句柄与可写 PID 指针，只读取所属进程号。
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    (pid != 0).then_some(pid)
}

enum AppBarReply {
    Succeeded,
    Rejected,
    TimedOut,
}

fn request_taskbar_auto_hide(tray: HWND) -> Result<AppBarReply, String> {
    // 壳进程无响应时也要按时继续。工作线程只发消息，不写注册表、不重启桌面。
    let (send, recv) = std::sync::mpsc::channel();
    let tray = tray as usize;
    std::thread::Builder::new()
        .spawn(move || {
            // 安全性：窗口句柄只传给系统，不解引用。其余字段均可置零。
            let mut data = APPBARDATA {
                cbSize: size_of::<APPBARDATA>() as u32,
                hWnd: tray as HWND,
                lParam: ABS_AUTOHIDE as isize,
                ..unsafe { zeroed() }
            };
            // 安全性：结构体在同步调用期间保持有效。
            let ok = unsafe { SHAppBarMessage(ABM_SETSTATE, &mut data) } != 0;
            let _ = send.send(ok);
        })
        .map_err(|e| format!("创建任务栏设置线程失败：{e}"))?;
    match recv.recv_timeout(Duration::from_secs(1)) {
        Ok(true) => Ok(AppBarReply::Succeeded),
        Ok(false) => Ok(AppBarReply::Rejected),
        Err(_) => Ok(AppBarReply::TimedOut),
    }
}

fn stop_sandbox_explorer_pid(pid: u32) -> Result<(), String> {
    let pid_arg = pid.to_string();
    let mut child = hidden_command("taskkill.exe")
        .args(["/F", "/PID", &pid_arg])
        .spawn()
        .map_err(|e| format!("启动 taskkill.exe 失败：{e}"))?;
    // 安全性：子进程在等待期间持有有效句柄，仅等待 taskkill，最多两秒。
    let result = unsafe { WaitForSingleObject(child.as_raw_handle(), 2000) };
    if result != WAIT_OBJECT_0 {
        let reason = if result == WAIT_TIMEOUT {
            "等待 taskkill.exe 超时".to_string()
        } else {
            format!("等待 taskkill.exe 失败：{}", io::Error::last_os_error())
        };
        child
            .kill()
            .map_err(|e| format!("{reason}，终止失败：{e}"))?;
        return Err(reason);
    }
    match child.try_wait() {
        Ok(Some(status)) if status.success() => Ok(()),
        Ok(Some(status)) => Err(format!("结束沙盒任务栏进程 PID={pid} 失败（{status}）")),
        Ok(None) => Err("taskkill.exe 尚未退出".into()),
        Err(e) => Err(format!("读取 taskkill.exe 退出状态失败：{e}")),
    }
}

/// 仅供沙盒交互会话使用。先核验系统设置，只有确实改写了自动隐藏位才定向重启任务栏进程。
pub fn enable_sandbox_taskbar_auto_hide(logger: &DebugLogger) -> Result<(), String> {
    let hwnd = wait_for_taskbar(null_mut(), Duration::from_secs(3))
        .ok_or_else(|| "等待沙盒任务栏就绪超时，跳过自动隐藏".to_string())?;
    match request_taskbar_auto_hide(hwnd)? {
        AppBarReply::Succeeded => {}
        AppBarReply::Rejected => logger.warn("任务栏自动隐藏 API 未生效，改用注册表核验"),
        AppBarReply::TimedOut => {
            return Err("等待任务栏自动隐藏响应超时，为避免与桌面竞争已跳过回退写入".into());
        }
    }

    let open = |access| HkcuKey::open(STUCK_RECTS3_SUBKEY, access, logger);
    let original = read_hkcu_binary_value(&open(KEY_QUERY_VALUE)?, STUCK_RECTS3_VALUE_NAME)?;
    let mut bytes = original.clone();
    if !apply_stuck_rects_auto_hide(&mut bytes)? {
        logger.info("已核验沙盒任务栏自动隐藏，无需重启资源管理器");
        return Ok(());
    }
    let explorer_pid = window_process_id(hwnd)
        .ok_or_else(|| "无法识别沙盒任务栏所属进程 PID，跳过桌面重启".to_string())?;
    write_hkcu_binary_value(
        &open(KEY_QUERY_VALUE | KEY_SET_VALUE)?,
        STUCK_RECTS3_VALUE_NAME,
        &original,
        &bytes,
    )?;

    if let Err(err) = stop_sandbox_explorer_pid(explorer_pid) {
        if find_taskbar() == hwnd {
            return Err(err);
        }
        // 即使 taskkill 异常返回，原任务栏窗口已销毁时仍须检查桌面是否恢复。
        logger.warn(err);
    }

    // 先给予系统 AutoRestartShell 充足窗口自动拉起新桌面，避免重复启动弹出文件夹窗口。
    if wait_for_taskbar(hwnd, Duration::from_millis(1500)).is_none() {
        let current = find_taskbar();
        if current == hwnd {
            return Err("原沙盒任务栏进程未退出，自动隐藏变更将在下次壳重载生效".into());
        }
        if current.is_null() {
            drop(
                hidden_command("explorer.exe")
                    .spawn()
                    .map_err(|e| format!("重启沙盒资源管理器失败：{e}"))?,
            );
            wait_for_taskbar(hwnd, Duration::from_millis(2000))
                .ok_or_else(|| "等待沙盒任务栏恢复超时".to_string())?;
        }
    }
    logger.info("已写入沙盒任务栏自动隐藏设置，资源管理器已恢复");
    Ok(())
}

/// Windows JobObject 进程树统计句柄封装。
#[derive(Debug)]
pub struct ProcessTreeJob {
    handle: OwnedHandle,
}

impl ProcessTreeJob {
    /// 创建用于隔离导入的匿名 JobObject。
    pub fn create() -> Result<Self, String> {
        // SAFETY: 传入双空指针创建匿名默认 Job Object，失败时返回空句柄。
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(format!(
                "创建进程树监控 JobObject 失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        // 安全性：成功返回的 JobObject 句柄由本对象独占并在析构时关闭。
        Ok(Self {
            handle: unsafe { OwnedHandle::from_raw_handle(handle) },
        })
    }

    pub fn create_game_job() -> Result<Self, String> {
        let job = Self::create()?;
        // 安全性：限制结构体只包含整数，零初始化表示未设置限制。
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // 安全性：JobObject 句柄和限制结构体在调用期间均有效。
        let ok = unsafe {
            SetInformationJobObject(
                job.handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == FALSE {
            return Err(format!(
                "设置游戏 JobObject 关闭时终止进程树失败：{}",
                io::Error::last_os_error()
            ));
        }
        Ok(job)
    }

    /// 挂起创建，绑定整个游戏进程树后才允许运行主线程。
    /// `Command` 用于携带程序、参数、工作目录及继承环境的覆盖项。
    pub fn spawn_suspended(&self, command: &Command) -> Result<JobProcess, String> {
        self.spawn_suspended_with_command_line(command, &windows_command_string(command))
    }

    /// 使用调用方已编码的命令行，同时保留相同的挂起与 JobObject 绑定流程。
    pub(crate) fn spawn_suspended_with_command_line(
        &self,
        command: &Command,
        command_line: &OsStr,
    ) -> Result<JobProcess, String> {
        let (process, thread) = JobProcess::create_suspended(command, command_line)?;
        process.bind_and_resume(self.handle.as_raw_handle(), thread.as_raw_handle())?;
        Ok(process)
    }

    /// 将已启动的子进程加入当前 Job Object，使其后续派生的所有子孙进程自动纳入统计。
    pub fn assign_child(&self, child: &Child) -> Result<(), String> {
        let proc_handle = child.as_raw_handle() as HANDLE;
        // SAFETY: `self.handle` 为有效 Job 句柄，`proc_handle` 为存活子进程句柄。
        let ok = unsafe { AssignProcessToJobObject(self.handle.as_raw_handle(), proc_handle) };
        if ok == FALSE {
            return Err(format!(
                "绑定游戏进程 PID={} 至 JobObject 失败：{}",
                child.id(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// 查询当前 Job Object 内仍在运行的活动进程总数（`BasicAccountingInformation.ActiveProcesses`）。
    pub fn active_processes(&self) -> Result<u32, String> {
        Ok(self.accounting()?.ActiveProcesses)
    }

    fn process_ids(&self) -> io::Result<Vec<u32>> {
        const HEADER_WORDS: usize =
            offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList) / size_of::<usize>();
        let mut buffer = vec![0usize; HEADER_WORDS + 8];
        loop {
            let list = buffer
                .as_mut_ptr()
                .cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
            let size = u32::try_from(std::mem::size_of_val(buffer.as_slice()))
                .map_err(io::Error::other)?;
            // 安全性：缓冲区与 PID 数组同对齐，至少容纳头部和一个 PID。
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.as_raw_handle(),
                    JobObjectBasicProcessIdList,
                    list.cast(),
                    size,
                    null_mut(),
                )
            };
            if ok == FALSE {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                    return Err(err);
                }
                // 安全性：ERROR_MORE_DATA 时系统已填写头部的已绑定进程数。
                let assigned = unsafe { (*list).NumberOfAssignedProcesses } as usize;
                buffer.resize((HEADER_WORDS + assigned).max(buffer.len() * 2), 0);
                continue;
            }
            // 安全性：查询成功且 PID 数量经下方切片范围校验。
            let written = unsafe { (*list).NumberOfProcessIdsInList } as usize;
            let pids = buffer
                .get(HEADER_WORDS..HEADER_WORDS + written)
                .ok_or_else(|| io::Error::other("JobObject 返回的 PID 数量无效"))?;
            return Ok(pids.iter().map(|&pid| pid as u32).collect());
        }
    }

    fn accounting(&self) -> Result<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, String> {
        // SAFETY: `JOBOBJECT_BASIC_ACCOUNTING_INFORMATION` 为纯数值 POD 结构体，零初始化合法。
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        // SAFETY: 传入精确结构体大小与可写指针，读取基本计数统计信息。
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle.as_raw_handle(),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if ok == FALSE {
            return Err(format!(
                "查询 JobObject 活动进程数失败：{}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(info)
    }
}

/// 已创建的游戏初始进程，保留句柄用于独立采集退出码。
#[derive(Debug)]
pub struct JobProcess {
    handle: OwnedHandle,
    pid: u32,
}

impl JobProcess {
    fn create_suspended(
        command: &Command,
        command_line: &OsStr,
    ) -> Result<(Self, OwnedHandle), String> {
        let executable = command.get_program();
        let application = checked_wide_null(executable, "目标程序路径")?;
        let mut command_line = checked_wide_null(command_line, "进程命令行")?;
        let current_dir = command
            .get_current_dir()
            .map(|path| checked_wide_null(path.as_os_str(), "工作目录"))
            .transpose()?;
        let environment = encode_environment_block(inherited_environment()?, command.get_envs())?;
        // 安全性：两个结构体只包含整数和裸指针，零初始化表示使用默认配置及空输出句柄。
        let (mut startup, mut info): (STARTUPINFOW, PROCESS_INFORMATION) = unsafe { zeroed() };
        startup.cb = size_of::<STARTUPINFOW>() as u32;
        // 安全性：所有输入缓冲区均按 Win32 约定编码，命令行可写，进程和线程句柄由输出结构体接收。
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                FALSE,
                GAME_CREATION_FLAGS,
                environment.as_ptr().cast(),
                current_dir.as_ref().map_or(null(), |dir| dir.as_ptr()),
                &startup,
                &mut info,
            )
        };
        if ok == FALSE {
            return Err(format!(
                "挂起创建目标进程 {executable:?} 失败：{}",
                io::Error::last_os_error()
            ));
        }
        // 安全性：CreateProcessW 成功后两个句柄均有效且由调用者独占。
        let (handle, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(info.hProcess),
                OwnedHandle::from_raw_handle(info.hThread),
            )
        };
        Ok((
            Self {
                handle,
                pid: info.dwProcessId,
            },
            thread,
        ))
    }

    fn bind_and_resume(&self, job: HANDLE, thread: HANDLE) -> Result<(), String> {
        let process = self.handle.as_raw_handle();
        // 安全性：进程由本对象持有，JobObject 和主线程在调用期间有效，系统负责验证句柄。
        let failure = unsafe {
            if AssignProcessToJobObject(job, process) == FALSE {
                format!(
                    "绑定游戏进程 PID={} 至 JobObject 失败：{}",
                    self.pid,
                    io::Error::last_os_error()
                )
            } else {
                match ResumeThread(thread) {
                    1 => return Ok(()),
                    u32::MAX => format!(
                        "恢复游戏进程 PID={} 的主线程失败：{}",
                        self.pid,
                        io::Error::last_os_error()
                    ),
                    count => format!(
                        "恢复游戏进程 PID={} 的主线程时，挂起计数异常（{count}）",
                        self.pid
                    ),
                }
            }
        };
        // 安全性：失败时立即终止已创建的进程，调用者持有的两个句柄随后自动关闭。
        unsafe {
            let terminated = TerminateProcess(process, 1);
            if terminated != FALSE {
                WaitForSingleObject(process, INFINITE);
            } else {
                let error = io::Error::last_os_error();
                if WaitForSingleObject(process, 0) != WAIT_OBJECT_0 {
                    return Err(format!("{failure}；终止该进程失败：{error}"));
                }
            }
        }
        Err(failure)
    }

    pub fn id(&self) -> u32 {
        self.pid
    }

    fn open_in_job(pid: u32, job: &ProcessTreeJob) -> Option<Self> {
        // 安全性：仅请求读取进程信息及等候退出所需的权限。
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                FALSE,
                pid,
            )
        };
        if handle.is_null() {
            return None;
        }
        // 安全性：OpenProcess 成功后句柄由本对象独占。
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut belongs = FALSE;
        // 安全性：两个句柄均有效。复核成员资格，避免枚举和打开之间发生 PID 重用。
        let ok = unsafe {
            IsProcessInJob(
                handle.as_raw_handle(),
                job.handle.as_raw_handle(),
                &mut belongs,
            )
        };
        (ok != FALSE && belongs != FALSE).then_some(Self { handle, pid })
    }

    fn image_path(&self, buffer: &mut [u16]) -> Option<PathBuf> {
        let mut written = buffer.len() as u32;
        // 安全性：进程句柄有效，缓冲区可写，长度以 UTF-16 码元计。
        let ok = unsafe {
            QueryFullProcessImageNameW(
                self.handle.as_raw_handle(),
                0,
                buffer.as_mut_ptr(),
                &mut written,
            )
        };
        (ok != FALSE).then(|| PathBuf::from(OsString::from_wide(&buffer[..written as usize])))
    }

    pub fn try_exit_code(&self) -> io::Result<Option<i32>> {
        self.exit_code_with_timeout(0)
    }

    pub fn wait_for_exit(&self) -> io::Result<i32> {
        self.exit_code_with_timeout(INFINITE)?
            .ok_or_else(|| io::Error::other("进程退出等待未返回退出码"))
    }

    fn exit_code_with_timeout(&self, timeout_ms: u32) -> io::Result<Option<i32>> {
        let process = self.handle.as_raw_handle();
        // 安全性：进程句柄在调用期间有效，只有收到退出信号后才读取退出码。
        unsafe {
            match WaitForSingleObject(process, timeout_ms) {
                WAIT_OBJECT_0 => {
                    let mut code = 0;
                    if GetExitCodeProcess(process, &mut code) == FALSE {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(Some(code as i32))
                }
                WAIT_TIMEOUT => Ok(None),
                _ => Err(io::Error::last_os_error()),
            }
        }
    }
}

/// 直启时初始进程就是目标。转区时包装器退出码不能替代游戏退出码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessExit {
    pub wrapper_exit_code: Option<i32>,
    pub target_observed: bool,
    pub target_exit_code: Option<i32>,
}

impl ProcessExit {
    pub fn direct(code: i32) -> Self {
        Self {
            wrapper_exit_code: None,
            target_observed: true,
            target_exit_code: Some(code),
        }
    }
}

/// 仅追踪同一 Job 内映像完整路径与指定游戏相符的进程。
#[derive(Debug)]
pub struct JobGameExit {
    wrapper_pid: u32,
    target_path: PathBuf,
    target_pid: Option<u32>,
    process: Option<JobProcess>,
    target_exit_code: Option<i32>,
}

impl JobGameExit {
    pub fn new(wrapper_pid: u32, target_path: &Path) -> Self {
        Self {
            wrapper_pid,
            target_path: target_path.to_owned(),
            target_pid: None,
            process: None,
            target_exit_code: None,
        }
    }

    pub fn target_pid(&self) -> Option<u32> {
        self.target_pid
    }

    pub fn is_discovering(&self) -> bool {
        self.target_pid.is_none()
    }

    pub fn poll(&mut self, job: &ProcessTreeJob) -> io::Result<()> {
        if self.is_discovering() {
            let mut image_buffer = [0u16; 32_768];
            for pid in job.process_ids()? {
                if pid == self.wrapper_pid {
                    continue;
                }
                let Some(process) = JobProcess::open_in_job(pid, job) else {
                    continue;
                };
                let Some(image) = process.image_path(&mut image_buffer) else {
                    continue;
                };
                if same_windows_path(&image, &self.target_path)? {
                    self.target_pid = Some(pid);
                    self.process = Some(process);
                    break;
                }
            }
        }
        if let Some(process) = &self.process {
            let result = process.try_exit_code();
            if !matches!(result, Ok(None)) {
                // 即使读取退出码失败也释放句柄，保留已经观察到的目标身份。
                self.process = None;
                self.target_exit_code = result?;
            }
        }
        Ok(())
    }

    pub fn finish(&self, wrapper_exit_code: i32) -> ProcessExit {
        ProcessExit {
            wrapper_exit_code: Some(wrapper_exit_code),
            target_observed: self.target_pid.is_some(),
            target_exit_code: self.target_exit_code,
        }
    }
}

/// Windows 跨进程命名互斥量 RAII 守卫（基于 `CreateMutexW` + `WaitForSingleObject`）。
///
/// - 严格采用 `bInitialOwner = FALSE` 后显式带超时等待，杜绝同名互斥量已存在时所有权语义歧义；
/// - 正确接管 `WAIT_OBJECT_0` 与 `WAIT_ABANDONED`（前序持锁进程异常崩溃时仍可安全接管并释放）；
/// - 等待超时（`WAIT_TIMEOUT`）或失败（`WAIT_FAILED`）时立即关闭句柄并返回错误，绝不死等；
/// - 因内部持有原始 `HANDLE` 指针自动为 `!Send + !Sync`，在编译期保证释放与获取在同一线程完成。
pub struct NamedMutexGuard {
    handle: HANDLE,
    abandoned: bool,
}

impl NamedMutexGuard {
    /// 创建或打开指定名称的 Windows 命名互斥量，并在 `timeout` 时限内获取所有权。
    pub fn acquire(name: &str, timeout: Duration) -> Result<Self, String> {
        if name.trim().is_empty() || name.contains('\0') {
            return Err(format!("非法的命名互斥量名称：{:?}", name));
        }
        let wide_name = to_wide_null(name);

        // SAFETY: `wide_name` 以 `\0` 结尾，在调用期间有效；`bInitialOwner = FALSE` 后统一通过 WaitForSingleObject 获取所有权。
        let handle = unsafe { CreateMutexW(null(), FALSE, wide_name.as_ptr()) };
        if handle.is_null() {
            return Err(format!(
                "创建/打开命名互斥量 {:?} 失败：{}",
                name,
                std::io::Error::last_os_error()
            ));
        }

        // 将超时上限钳位至 u32::MAX - 1，绝不意外传入 INFINITE（0xFFFF_FFFF）造成无限死等。
        let timeout_ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
        // SAFETY: `handle` 为 CreateMutexW 返回的有效非空内核对象句柄。
        let wait_result = unsafe { WaitForSingleObject(handle, timeout_ms) };

        match wait_result {
            WAIT_OBJECT_0 => Ok(Self {
                handle,
                abandoned: false,
            }),
            WAIT_ABANDONED => Ok(Self {
                handle,
                abandoned: true,
            }),
            WAIT_TIMEOUT => {
                // SAFETY: 未获得互斥量所有权，仅需关闭句柄避免泄漏。
                unsafe {
                    let _ = CloseHandle(handle);
                }
                Err(format!(
                    "等待跨进程命名互斥量 {:?} 超时（{}ms）",
                    name, timeout_ms
                ))
            }
            WAIT_FAILED => {
                let os_err = std::io::Error::last_os_error();
                // SAFETY: 等待失败未持有所有权，立即关闭句柄。
                unsafe {
                    let _ = CloseHandle(handle);
                }
                Err(format!("等待跨进程命名互斥量 {:?} 失败：{}", name, os_err))
            }
            other => {
                // SAFETY: 未知返回码不持有锁，关闭句柄并报错。
                unsafe {
                    let _ = CloseHandle(handle);
                }
                Err(format!(
                    "等待跨进程命名互斥量 {:?} 返回异常状态码：0x{:08X}",
                    name, other
                ))
            }
        }
    }

    /// 返回本次获取是否属于接管前序异常终止进程遗留的 `WAIT_ABANDONED` 状态。
    pub fn was_abandoned(&self) -> bool {
        self.abandoned
    }
}

impl Drop for NamedMutexGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: 仅在 WaitForSingleObject 返回 WAIT_OBJECT_0 或 WAIT_ABANDONED 后构造 Self，
            // 当前线程严格持有互斥量所有权，析构时必须先 ReleaseMutex 再 CloseHandle。
            unsafe {
                let _ = ReleaseMutex(self.handle);
                let _ = CloseHandle(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stuck_rects_auto_hide_changes_only_one_bit_and_is_idempotent() {
        let mut bytes = [0xa5; 48];
        bytes[8] = 0x02;
        let mut expected = bytes;
        expected[8] = 0x03;
        assert!(!is_stuck_rects_auto_hide_enabled(&bytes));
        assert_eq!(apply_stuck_rects_auto_hide(&mut bytes), Ok(true));
        assert_eq!(bytes, expected);
        assert!(is_stuck_rects_auto_hide_enabled(&bytes));
        assert_eq!(apply_stuck_rects_auto_hide(&mut bytes), Ok(false));
        assert_eq!(bytes, expected);
    }

    #[test]
    fn stuck_rects_auto_hide_rejects_short_values_without_touching_them() {
        for mut bytes in [vec![], vec![0xff; 8]] {
            let original = bytes.clone();
            assert!(!is_stuck_rects_auto_hide_enabled(&bytes));
            assert!(apply_stuck_rects_auto_hide(&mut bytes).is_err());
            assert_eq!(bytes, original);
        }
        let mut smallest = [0xfe; 9];
        assert_eq!(apply_stuck_rects_auto_hide(&mut smallest), Ok(true));
        assert_eq!(smallest[8], 0xff);
    }

    const ARGS: &[&str] = &[
        "",
        "空 格\t值",
        r#"反斜杠\"和引号"#,
        r"末尾 反斜杠\",
        r"无空格\",
    ];
    #[test]
    fn escaped_arguments_round_trip_through_command_line_to_argv_w() {
        let program = r"C:\路径 有空格\ゲーム.exe";
        let expected = [
            "",
            "有 空格",
            "含\t制表符",
            "内\"引号",
            r"末尾 空格\\",
            r"无空格\\",
            r#"三条\\\"之后"#,
            r#"\""#,
            "中文 日本語 🎮",
        ];
        let mut command = Command::new(program);
        command.args(expected);
        let parsed = parse_test_command_line(&command);
        assert_eq!(
            parsed,
            std::iter::once(program)
                .chain(expected)
                .map(OsString::from)
                .collect::<Vec<_>>()
        );
    }

    const FIXTURE: &str = "win32::tests::job_child_fixture";

    fn child_command(role: &str) -> Command {
        let mut cmd = hidden_command(std::env::current_exe().unwrap());
        cmd.args(["--exact", FIXTURE, "--"])
            .args(ARGS)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .env("GV_JOB_CHILD_ROLE", role)
            .env("JAVA_HOME", r"C:\日语 路径\Java")
            .env("DOTNET_ROOT_X86", r"C:\运行库\x86")
            .env("DOTNET_ROOT_X64", r"C:\运行库\x64");
        cmd
    }

    fn wait_for_active_count(job: &ProcessTreeJob, expected: u32) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let active = job.active_processes().unwrap();
            if active == expected {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "JobObject 活动进程数为 {active}，预期为 {expected}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn job_child_fixture() {
        match std::env::var("GV_JOB_CHILD_ROLE").as_deref() {
            Ok("launcher") => {
                let args: Vec<_> = std::env::args().skip(4).collect();
                assert_eq!(args, ARGS);
                assert_eq!(
                    std::env::current_dir().unwrap(),
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                );
                assert_eq!(std::env::var("JAVA_HOME").unwrap(), r"C:\日语 路径\Java");
                assert_eq!(std::env::var("DOTNET_ROOT_X86").unwrap(), r"C:\运行库\x86");
                assert_eq!(std::env::var("DOTNET_ROOT_X64").unwrap(), r"C:\运行库\x64");
                for key in ["SystemRoot", "WINDIR", "PATH"] {
                    assert!(!std::env::var_os(key).unwrap().is_empty());
                }
                assert!(
                    std::env::var("PATH")
                        .unwrap()
                        .starts_with(r"C:\运行库\bin;")
                );
                // 模拟快退启动器，子进程继承 JobObject 后独立存活。
                let child = child_command("waiting").spawn().unwrap();
                assert_ne!(child.id(), 0);
                std::process::exit(23);
            }
            Ok("waiting") => std::thread::sleep(Duration::from_secs(20)),
            Ok("quick") => std::process::exit(23),
            Ok("locale-launcher") => {
                let mut game = child_command("locale-game").spawn().unwrap();
                assert_eq!(game.wait().unwrap().code(), Some(57));
                std::process::exit(0);
            }
            Ok("locale-game") => {
                std::thread::sleep(Duration::from_millis(150));
                std::process::exit(57);
            }
            Ok("console") => {
                // 安全性：只查询当前进程是否关联了控制台。
                let code_page = unsafe { windows_sys::Win32::System::Console::GetConsoleCP() };
                std::process::exit(i32::from(code_page == 0));
            }
            _ => {}
        }
    }

    #[test]
    fn locale_launcher_uses_the_job_child_exit_code() {
        let job = ProcessTreeJob::create_game_job().unwrap();
        let launcher = job
            .spawn_suspended(&child_command("locale-launcher"))
            .unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut tracked = JobGameExit::new(launcher.id(), &exe);
        let other_path = exe
            .with_file_name("OtherGame")
            .join(exe.file_name().unwrap());
        let mut unrelated = JobGameExit::new(launcher.id(), &other_path);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut launcher_code = None;
        let mut launcher = Some(launcher);
        loop {
            tracked.poll(&job).unwrap();
            unrelated.poll(&job).unwrap();
            if let Some(process) = &launcher
                && let Some(code) = process.try_exit_code().unwrap()
            {
                launcher_code = Some(code);
                launcher = None;
            }
            if launcher_code.is_some() && job.active_processes().unwrap() == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "等待 Job 内游戏子进程退出超时"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(launcher_code, Some(0));
        let result = tracked.finish(launcher_code.unwrap());
        assert_eq!(result.wrapper_exit_code, Some(0));
        assert!(result.target_observed);
        assert_eq!(result.target_exit_code, Some(57));
        let unmatched = unrelated.finish(launcher_code.unwrap());
        assert_eq!(unmatched.wrapper_exit_code, Some(0));
        assert!(!unmatched.target_observed);
        assert_eq!(unmatched.target_exit_code, None);

        let no_child = job.spawn_suspended(&child_command("quick")).unwrap();
        let mut tracked = JobGameExit::new(no_child.id(), &exe);
        tracked.poll(&job).unwrap();
        let code = no_child.exit_code_with_timeout(5_000).unwrap().unwrap();
        assert_eq!(tracked.finish(code).wrapper_exit_code, Some(23));
        assert_eq!(tracked.finish(code).target_exit_code, None);
    }

    #[test]
    fn image_matching_normalizes_the_full_windows_path() {
        let exe = Path::new(r"C:\Game\Bin\Start.exe");
        assert!(same_windows_path(exe, Path::new(r"\\?\c:\GAME\bin\start.exe")).unwrap());
        assert!(same_windows_path(exe, Path::new(r"C:/Game/./Bin/Start.exe")).unwrap());
        assert!(!same_windows_path(exe, Path::new(r"C:\Other\Bin\Start.exe")).unwrap());
        assert!(!same_windows_path(exe, Path::new("Start.exe")).unwrap());
    }

    #[test]
    fn game_creation_flags_leave_the_console_available() {
        assert_eq!(
            GAME_CREATION_FLAGS,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT
        );
        assert_eq!(GAME_CREATION_FLAGS & CREATE_NO_WINDOW, 0);
        let job = ProcessTreeJob::create_game_job().unwrap();
        let game = job.spawn_suspended(&child_command("console")).unwrap();
        assert_eq!(game.exit_code_with_timeout(5_000).unwrap(), Some(0));
    }

    #[test]
    fn game_job_tracks_fast_launcher_and_closes_running_process() {
        let mut path = OsString::from(r"C:\运行库\bin;");
        path.push(std::env::var_os("PATH").unwrap());
        let mut launcher = child_command("launcher");
        launcher.env("Path", path);
        let job = ProcessTreeJob::create_game_job().unwrap();
        let launcher = job.spawn_suspended(&launcher).unwrap();
        assert_eq!(launcher.exit_code_with_timeout(5_000).unwrap(), Some(23));
        drop(launcher);
        let accounting = job.accounting().unwrap();
        assert!(
            accounting.TotalProcesses >= 2,
            "快退启动器的子进程应已加入同一个 JobObject"
        );
        assert!(
            accounting.ActiveProcesses >= 1,
            "启动器退出后仍应有活动进程"
        );

        let waiting = job.spawn_suspended(&child_command("waiting")).unwrap();
        assert_eq!(waiting.try_exit_code().unwrap(), None);
        drop(job);
        assert!(waiting.exit_code_with_timeout(5_000).unwrap().is_some());
    }

    #[test]
    fn suspended_process_is_terminated_on_bind_or_resume_failure() {
        for fail_bind in [true, false] {
            let job = ProcessTreeJob::create_game_job().unwrap();
            let command = child_command("quick");
            let (process, thread) =
                JobProcess::create_suspended(&command, &windows_command_string(&command)).unwrap();
            assert_eq!(process.exit_code_with_timeout(100).unwrap(), None);
            let (job_handle, thread_handle, expected_error) = if fail_bind {
                (null_mut(), thread.as_raw_handle(), "绑定游戏进程")
            } else {
                (job.handle.as_raw_handle(), null_mut(), "主线程失败")
            };
            let error = process
                .bind_and_resume(job_handle, thread_handle)
                .unwrap_err();
            assert!(error.contains(expected_error), "{error}");
            assert_eq!(process.try_exit_code().unwrap(), Some(1));
            drop(thread);
            drop(process);
            wait_for_active_count(&job, 0);
        }
    }

    #[test]
    fn environment_block_keeps_inherited_values_and_overrides_case_insensitively() {
        let inherited = [
            ("WINDIR", r"C:\Windows"),
            ("Path", "old"),
            ("SystemRoot", r"C:\Windows"),
            ("é变量", "旧值"),
            ("=C:", r"C:\工作目录"),
            ("DROP", "old"),
        ]
        .map(|(key, value)| (key.encode_utf16().collect(), value.encode_utf16().collect()));
        let overrides = [
            ("path", Some("中文;原 PATH")),
            ("É变量", Some("新值")),
            ("java_home", Some("")),
            ("Drop", None),
        ]
        .map(|(key, value)| (OsStr::new(key), value.map(OsStr::new)));
        let actual = encode_environment_block(inherited.into(), overrides.into_iter()).unwrap();
        let expected: Vec<_> = "=C:=C:\\工作目录\0java_home=\0path=中文;原 PATH\0SystemRoot=C:\\Windows\0WINDIR=C:\\Windows\0É变量=新值\0\0"
            .encode_utf16().collect();
        assert_eq!(actual, expected);
        assert_eq!(
            encode_environment_block(Vec::new(), std::iter::empty()).unwrap(),
            [0, 0]
        );
    }

    #[test]
    fn command_line_quotes_program_and_arguments_and_rejects_nul() {
        let mut cmd = Command::new(r"C:\游戏 目录\Game.exe");
        cmd.args(["", r#"a\"b"#, r"末尾 空格\", "plain"]);
        let line = build_command_line(&cmd).unwrap();
        assert_eq!(line.last(), Some(&0));
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\游戏 目录\Game.exe" "" a\\\"b "末尾 空格\\" plain"#
        );
        cmd.arg("含\0空字符");
        assert!(build_command_line(&cmd).unwrap_err().contains("空字符"));
    }
}
