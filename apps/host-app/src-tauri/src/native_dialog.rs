//! 基于 Win32 COM 的原生文件与文件夹选择框、文件保存框。
//!
//! ## 设计约束与线程安全保障
//! 1. 始终在独立新建的 OS 线程（`std::thread::Builder::spawn`）内以 STA 模式（`COINIT_APARTMENTTHREADED`）
//!    初始化 COM 并打开模态对话框，严禁在 Tokio 异步工作线程直接切换或污染 COM 套间状态；
//! 2. `CoInitializeEx` 返回 `S_OK` 或 `S_FALSE` 均由 `ComApartmentGuard` 在作用域退出时严格配对 `CoUninitialize`；
//! 3. 用户点击取消或关闭窗口（`HRESULT::from_win32(ERROR_CANCELLED.0)`，即 `0x800704C7`）时优雅返回 `Ok(None)`；
//! 4. 返回路径统一校验无 NUL 空字符并自动剥离 `\\?\` / `\\?\UNC\` 扩展前缀。

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::thread;

use windows::Win32::Foundation::{ERROR_CANCELLED, HWND, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT,
    FOS_PATHMUSTEXIST, FOS_PICKFOLDERS, FileOpenDialog, FileSaveDialog, IFileDialog,
    IFileSaveDialog, IShellItem, SHCreateItemFromParsingName, SIGDN_FILESYSPATH,
};
use windows::core::{HRESULT, Interface, PCWSTR, PWSTR};

/// 前端传入的文件对话框过滤器业务分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDialogFilterKind {
    /// 导入游戏压缩包或安装程序。
    ImportPackage,
    /// 选择自定义封面海报图片。
    CoverImage,
    /// 导入本地官方运行库包或老版 RTP 安装包。
    RuntimePackage,
    /// 导入外部 ZIP 存档或导出快照。
    SnapshotZip,
}

/// 单项 Win32 文件对话框过滤器描述（纯数据结构，支持无头离线单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogFilterSpec {
    pub name: &'static str,
    pub pattern: &'static str,
}

/// 解析前端传入的 `filter_kind` 字符串。
pub fn parse_file_dialog_filter_kind(raw: &str) -> Result<FileDialogFilterKind, String> {
    match raw {
        "importPackage" => Ok(FileDialogFilterKind::ImportPackage),
        "coverImage" => Ok(FileDialogFilterKind::CoverImage),
        "runtimePackage" => Ok(FileDialogFilterKind::RuntimePackage),
        "snapshotZip" => Ok(FileDialogFilterKind::SnapshotZip),
        other => Err(format!(
            "不支持的文件选择过滤器类型：{other:?}（支持 importPackage、coverImage、runtimePackage、snapshotZip）"
        )),
    }
}

/// 根据业务过滤器分类生成对应的 Win32 `COMDLG_FILTERSPEC` 描述列表。
pub fn filter_specs_for_kind(kind: FileDialogFilterKind) -> Vec<DialogFilterSpec> {
    match kind {
        FileDialogFilterKind::ImportPackage => vec![
            DialogFilterSpec {
                name: "游戏压缩包或安装程序",
                pattern: "*.zip;*.7z;*.rar;*.iso;*.tar;*.001;*.exe;*.msi",
            },
            DialogFilterSpec {
                name: "所有文件",
                pattern: "*.*",
            },
        ],
        FileDialogFilterKind::CoverImage => vec![DialogFilterSpec {
            name: "封面海报图片",
            pattern: "*.png;*.jpg;*.jpeg;*.webp;*.bmp;*.gif;*.ico",
        }],
        FileDialogFilterKind::RuntimePackage => vec![DialogFilterSpec {
            name: "官方运行库包",
            pattern: "*.zip;*.exe;*.msi",
        }],
        FileDialogFilterKind::SnapshotZip => vec![DialogFilterSpec {
            name: "ZIP 存档",
            pattern: "*.zip",
        }],
    }
}

/// 判断 COM 返回的 `HRESULT` 是否为用户主动取消对话框（`0x800704C7`）。
pub fn is_dialog_cancelled_hresult(hr: HRESULT) -> bool {
    hr == HRESULT::from_win32(ERROR_CANCELLED.0)
}

/// 清洗并校验对话框选中的文件系统路径：拒绝 NUL 字符与空路径，剥离 `\\?\` 前缀。
pub fn sanitize_selected_dialog_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("所选路径包含非法空字符（NUL）".to_string());
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("所选路径不能为空".to_string());
    }

    let cleaned = if trimmed
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"\\?\UNC\"))
    {
        format!(r"\\{}", &trimmed[8..])
    } else if let Some(stripped) = trimmed.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        trimmed.to_string()
    };

    if cleaned.trim().is_empty() {
        return Err("剥离长路径前缀后路径为空".to_string());
    }

    Ok(cleaned)
}

/// 预处理可选初始目录：仅当路径无 NUL 且在宿主机上真实存在且为文件夹时返回规范路径。
pub fn prepare_optional_default_dir(default_dir: Option<&str>) -> Option<PathBuf> {
    let raw = default_dir?;
    let cleaned = sanitize_selected_dialog_path(raw).ok()?;
    let path = PathBuf::from(cleaned);
    if Path::new(&path).is_dir() {
        Some(path)
    } else {
        None
    }
}

/// 将 UTF-8 字符串编码为以 `0` 结尾的 UTF-16 缓冲区，包含内部 NUL 时返回错误。
pub fn encode_wide_null(input: &str) -> Result<Vec<u16>, String> {
    if input.contains('\0') {
        return Err("原生对话框文本参数不能包含空字符（NUL）".to_string());
    }
    Ok(input.encode_utf16().chain(std::iter::once(0)).collect())
}

/// 打开宿主机原生 Win32 COM 文件夹选择框（独立 STA 线程阻塞执行，取消返回 `Ok(None)`）。
pub fn pick_folder_blocking(
    title: Option<String>,
    default_dir: Option<String>,
    owner: Option<isize>,
) -> Result<Option<String>, String> {
    validate_optional_dialog_text(title.as_deref(), "对话框标题")?;
    validate_optional_dialog_text(default_dir.as_deref(), "初始目录")?;

    spawn_sta_file_dialog(DialogMode::Folder, Vec::new(), title, default_dir, owner)
}

/// 打开宿主机原生 Win32 COM 文件选择框（独立 STA 线程阻塞执行，取消返回 `Ok(None)`）。
pub fn pick_file_blocking(
    filter_kind_raw: &str,
    title: Option<String>,
    default_dir: Option<String>,
    owner: Option<isize>,
) -> Result<Option<String>, String> {
    let kind = parse_file_dialog_filter_kind(filter_kind_raw)?;
    validate_optional_dialog_text(title.as_deref(), "对话框标题")?;
    validate_optional_dialog_text(default_dir.as_deref(), "初始目录")?;

    let specs = filter_specs_for_kind(kind);
    spawn_sta_file_dialog(DialogMode::Open, specs, title, default_dir, owner)
}

/// 打开原生保存框，默认使用 ZIP 过滤器和扩展名。
pub fn pick_save_file_dialog(
    filter_kind: Option<String>,
    title: Option<String>,
    default_dir: Option<String>,
    default_file_name: Option<String>,
    default_extension: Option<String>,
    owner: Option<isize>,
) -> Result<Option<String>, String> {
    validate_optional_dialog_text(title.as_deref(), "对话框标题")?;
    validate_optional_dialog_text(default_dir.as_deref(), "初始目录")?;
    let file_name = default_file_name
        .map(|name| {
            let path =
                galvault_core::validate_safe_relative_path(&name).map_err(|e| e.to_string())?;
            if path.components().count() != 1 {
                return Err("默认文件名必须为单个文件名".to_string());
            }
            encode_wide_null(&name)
        })
        .transpose()?;
    let ext = default_extension.as_deref().unwrap_or("zip");
    let ext = ext.strip_prefix('.').unwrap_or(ext);
    if ext.is_empty() || !ext.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err("默认扩展名必须由字母或数字组成".to_string());
    }
    let kind = parse_file_dialog_filter_kind(filter_kind.as_deref().unwrap_or("snapshotZip"))?;
    spawn_sta_file_dialog(
        DialogMode::Save {
            file_name,
            extension: encode_wide_null(ext)?,
        },
        filter_specs_for_kind(kind),
        title,
        default_dir,
        owner,
    )
}

fn validate_optional_dialog_text(value: Option<&str>, label: &str) -> Result<(), String> {
    if let Some(s) = value
        && s.contains('\0')
    {
        return Err(format!("{label}包含非法空字符（NUL）"));
    }
    Ok(())
}

enum DialogMode {
    Folder,
    Open,
    Save {
        file_name: Option<Vec<u16>>,
        extension: Vec<u16>,
    },
}

fn spawn_sta_file_dialog(
    mode: DialogMode,
    filters: Vec<DialogFilterSpec>,
    title: Option<String>,
    default_dir: Option<String>,
    owner: Option<isize>,
) -> Result<Option<String>, String> {
    let join_handle = thread::Builder::new()
        .name("galvault-com-dialog".to_string())
        .spawn(move || run_com_dialog_on_sta(mode, &filters, title, default_dir, owner))
        .map_err(|e| format!("创建原生文件对话框 STA 线程失败：{e}"))?;

    join_handle
        .join()
        .map_err(|_| "原生文件对话框 STA 线程意外中止".to_string())?
}

// 跨线程传递句柄值，在 STA 线程内转换成 COM 使用的 HWND。
fn owner_hwnd(owner: Option<isize>) -> HWND {
    HWND(owner.unwrap_or_default() as *mut c_void)
}

struct ComApartmentGuard;

impl Drop for ComApartmentGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: 仅在当前线程成功调用 `CoInitializeEx` 返回 `S_OK` 或 `S_FALSE` 后构造本守卫，退出时严格一对一配对释放。
        unsafe {
            CoUninitialize();
        }
    }
}

struct CoTaskMemPwstrGuard(PWSTR);

impl Drop for CoTaskMemPwstrGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 来自 `IShellItem::GetDisplayName` 分配的 COM 任务内存，使用 `CoTaskMemFree` 释放一次。
            unsafe {
                CoTaskMemFree(Some(self.0.0 as *const c_void));
            }
        }
    }
}

#[allow(unsafe_code)]
fn run_com_dialog_on_sta(
    mode: DialogMode,
    filters: &[DialogFilterSpec],
    title: Option<String>,
    default_dir: Option<String>,
    owner: Option<isize>,
) -> Result<Option<String>, String> {
    // SAFETY: 在专属新建 OS 线程上首次初始化 STA 单线程套间，`pvreserved` 固定传 `None`。
    let init_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    if init_hr != S_OK && init_hr != S_FALSE {
        return Err(format!(
            "初始化 COM STA 套间失败（HRESULT: 0x{:08X}）",
            init_hr.0 as u32
        ));
    }
    let _com_guard = ComApartmentGuard;

    // SAFETY: 当前线程已完成 STA 初始化，实例化系统内置对话框 COM 组件。
    let dialog: IFileDialog = match &mode {
        DialogMode::Save { .. } => {
            let save: IFileSaveDialog =
                unsafe { CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|e| format!("创建系统原生文件保存对话框失败：{e}"))?;
            save.cast()
        }
        _ => unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) },
    }
    .map_err(|e| format!("创建系统原生文件对话框失败：{e}"))?;

    // SAFETY: `dialog` 为有效 COM 接口指针，读取并追加文件系统安全选项且禁止改变进程当前工作目录。
    let base_options =
        unsafe { dialog.GetOptions() }.map_err(|e| format!("读取原生文件对话框选项失败：{e}"))?;
    let mode_options = match mode {
        DialogMode::Folder => FOS_PICKFOLDERS,
        DialogMode::Open => FOS_FILEMUSTEXIST,
        DialogMode::Save { .. } => FOS_OVERWRITEPROMPT,
    };
    let merged_options =
        base_options | mode_options | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
    // SAFETY: `dialog` 有效，写入合法 `FILEOPENDIALOGOPTIONS` 标志位组合。
    unsafe { dialog.SetOptions(merged_options) }
        .map_err(|e| format!("应用原生文件对话框选项失败：{e}"))?;

    if !filters.is_empty() {
        let encoded_pairs: Vec<(Vec<u16>, Vec<u16>)> = filters
            .iter()
            .map(|spec| {
                Ok((
                    encode_wide_null(spec.name)?,
                    encode_wide_null(spec.pattern)?,
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;

        let raw_specs: Vec<COMDLG_FILTERSPEC> = encoded_pairs
            .iter()
            .map(|(name_w, pat_w)| COMDLG_FILTERSPEC {
                pszName: PCWSTR(name_w.as_ptr()),
                pszSpec: PCWSTR(pat_w.as_ptr()),
            })
            .collect();

        // SAFETY: `encoded_pairs` 在 `SetFileTypes` 调用期间保持存活，所有 `PCWSTR` 均以 NUL 结尾。
        unsafe { dialog.SetFileTypes(&raw_specs) }
            .map_err(|e| format!("设置原生文件对话框类型过滤失败：{e}"))?;
        // SAFETY: `SetFileTypeIndex` 为 1-based 索引，`raw_specs` 非空，索引 `1` 合法。
        unsafe { dialog.SetFileTypeIndex(1) }
            .map_err(|e| format!("设置默认文件过滤器索引失败：{e}"))?;
    }

    if let DialogMode::Save {
        file_name,
        extension,
    } = &mode
    {
        // SAFETY: 文件名和扩展名是 NUL 结尾的 UTF-16，缓冲区覆盖本次调用。
        unsafe { dialog.SetDefaultExtension(PCWSTR(extension.as_ptr())) }
            .map_err(|e| format!("设置默认保存扩展名失败：{e}"))?;
        if let Some(file_name) = file_name {
            unsafe { dialog.SetFileName(PCWSTR(file_name.as_ptr())) }
                .map_err(|e| format!("设置默认保存文件名失败：{e}"))?;
        }
    }

    if let Some(clean_title) = title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let wide_title = encode_wide_null(clean_title)?;
        // SAFETY: `wide_title` 为合法 NUL 结尾 UTF-16 切片，生命周期覆盖本次调用。
        unsafe { dialog.SetTitle(PCWSTR(wide_title.as_ptr())) }
            .map_err(|e| format!("设置原生文件对话框标题失败：{e}"))?;
    }

    if let Some(valid_dir) = prepare_optional_default_dir(default_dir.as_deref())
        && let Ok(wide_dir) = encode_wide_null(&valid_dir.to_string_lossy())
    {
        // SAFETY: `wide_dir` 为已验证存在的目录路径且以 NUL 结尾；若解析失败可安全忽略，不影响对话框打开。
        let folder_item_res: windows::core::Result<IShellItem> =
            unsafe { SHCreateItemFromParsingName(PCWSTR(wide_dir.as_ptr()), None) };
        if let Ok(folder_item) = folder_item_res {
            // SAFETY: `folder_item` 为有效的 `IShellItem` 目录实例。
            let _ = unsafe { dialog.SetFolder(&folder_item) };
        }
    }

    // SAFETY: 主窗句柄由 Tauri 提供，无窗口上下文使用空句柄。Show 在当前 STA 线程打开模态对话框。
    if let Err(err) = unsafe { dialog.Show(owner_hwnd(owner)) } {
        if is_dialog_cancelled_hresult(err.code()) {
            return Ok(None);
        }
        return Err(format!("打开系统原生文件选择对话框失败：{err}"));
    }

    // SAFETY: `Show` 已返回 `S_OK`，此时可安全读取用户选中的 `IShellItem`。
    let result_item =
        unsafe { dialog.GetResult() }.map_err(|e| format!("读取文件选择对话框返回项失败：{e}"))?;

    // SAFETY: 请求文件系统真实路径字符串，返回的 `PWSTR` 由 `CoTaskMemPwstrGuard` 负责释放。
    let raw_pwstr = unsafe { result_item.GetDisplayName(SIGDN_FILESYSPATH) }
        .map_err(|e| format!("读取所选路径显示名称失败：{e}"))?;
    let mem_guard = CoTaskMemPwstrGuard(raw_pwstr);

    if mem_guard.0.is_null() {
        return Err("系统文件对话框返回了空路径指针".to_string());
    }

    // SAFETY: `mem_guard.0` 非空且由系统 API 保证以 `0u16` 结尾，在 `mem_guard` 释放前复制为 Rust `String`。
    let selected_raw = unsafe {
        let mut len = 0usize;
        while *mem_guard.0.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(mem_guard.0.0, len);
        String::from_utf16_lossy(slice)
    };

    sanitize_selected_dialog_path(&selected_raw).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialog_owner_preserves_handle_and_defaults_to_null() {
        assert_eq!(owner_hwnd(Some(0x1234)).0 as isize, 0x1234);
        assert!(owner_hwnd(None).0.is_null());
        assert!(owner_hwnd(Some(0)).0.is_null());
    }

    #[test]
    fn snapshot_save_dialog_filters_zip_and_rejects_invalid_defaults() {
        let kind = parse_file_dialog_filter_kind("snapshotZip").unwrap();
        assert_eq!(filter_specs_for_kind(kind)[0].pattern, "*.zip");
        assert!(
            pick_save_file_dialog(
                None,
                None,
                None,
                Some("../state.zip".to_string()),
                None,
                None
            )
            .is_err()
        );
        assert!(
            pick_save_file_dialog(None, None, None, None, Some("zip;exe".to_string()), None)
                .is_err()
        );
    }
}
