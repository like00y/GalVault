//! 双阶段秒级免安装运行库动态装配模块（`system-setup` + `launch-game`）。
//!
//! 严格遵循「宿主机零安装、沙盒内只读映射免安装生效」架构准则：
//! 1. **阶段 1（`system-setup`, `SYSTEM` 身份）**：
//!    - 扫描 `RuntimePack\lav_filters`（含根目录与 `x86`/`x64` 子目录）下的 `.ax` DirectShow 滤镜，
//!      按 PE 架构静默调用对应系统目录的 `regsvr32.exe`；
//!    - 校验并补齐两个系统目录中的 OpenAL32.dll。
//!    - 对已就绪的 RPG Maker RTP 预写入 `HKLM\SOFTWARE\WOW6432Node\Enterbrain\...` 系统级路径映射。
//! 2. **阶段 2（`launch-game`, `ExistingLogin` 交互桌面会话 `WinSta0\Default`）**：
//!    - 扫描 `RuntimePack\fonts` 下全部 `.ttf`/`.otf`/`.ttc` 日文字体，调用 `AddFontResourceW` 毫秒级挂载进当前桌面会话字体表；
//!    - 在采集 `HKCU\Software` 游戏存档注册表基线**之前**，写入 Enterbrain 标准 RTP 路径映射（`HKCU` + `HKLM`），
//!      确保只读运行库 RTP 注册表项自动纳入干净基线排除集，绝不被误当成游戏存档导出至 `game_hkcu.reg`；
//!    - 构造 [`RuntimeEnvInjection`]，在拉起目标游戏子进程时前置注入绿色 DLL 搜索路径（`dx9_vcredist`、`openal_soft` 等）
//!      及 `DOTNET_ROOT`、`JAVA_HOME` 环境变量。

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use galvault_core::RuntimeSetupStatus::{Failed, Installed, Skipped};
use galvault_core::pe::PeArchitecture;
use galvault_core::runtime_layout::{find_rtp_root, find_runtime_root};
use galvault_core::{
    RunDiagnosticsSummary, RuntimeModuleId, RuntimeSetupStatus, is_reparse_point_meta,
};

use crate::logging::DebugLogger;
use crate::paths::{AgentPaths, write_bytes_atomic};
use crate::status::record_runtime_result;
use crate::win32::{
    add_font_resource_session, hidden_command, set_hkcu_string_value, set_hklm_string_value,
};

/// 支持动态挂载的字体文件扩展名（全部小写）。
const SUPPORTED_FONT_EXTENSIONS: [&str; 3] = ["ttf", "otf", "ttc"];
const OPENAL_DLL: &str = "OpenAL32.dll";

/// 子进程绿色运行库环境变量注入载荷。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeEnvInjection {
    /// 按优先级排列的现有运行库目录及其架构限制。
    prepend_path_dirs: Vec<(PathBuf, Option<PeArchitecture>)>,
    /// `.NET Desktop Runtime` 64 位免安装根目录（`DOTNET_ROOT_X64`）。
    pub dotnet_root_x64: Option<PathBuf>,
    /// `.NET Desktop Runtime` 32 位免安装子目录（`DOTNET_ROOT_X86`）。
    pub dotnet_root_x86: Option<PathBuf>,
    /// `Adoptium OpenJDK` 免安装根目录（`JAVA_HOME`）。
    pub java_home: Option<PathBuf>,
    openal_root: Option<PathBuf>,
}

impl RuntimeEnvInjection {
    /// 按目标程序的 PE 架构构造子进程环境。
    pub fn apply_for_target(
        &self,
        cmd: &mut Command,
        target: &Path,
        inherited_path: Option<&OsStr>,
        logger: &DebugLogger,
    ) {
        let arch = PeArchitecture::from_file(target).ok();
        self.apply_for_arch(cmd, arch, inherited_path, logger);
    }

    pub fn apply_for_arch(
        &self,
        cmd: &mut Command,
        arch: Option<PeArchitecture>,
        inherited_path: Option<&OsStr>,
        logger: &DebugLogger,
    ) -> bool {
        let mut openal_injected = false;
        let mut path_dirs: Vec<_> = self
            .prepend_path_dirs
            .iter()
            .filter(|(_, required)| arch.is_none() || required.is_none() || *required == arch)
            .map(|(dir, _)| dir.clone())
            .collect();
        if self.openal_root.is_some()
            || self.dotnet_root_x64.is_some()
            || self.dotnet_root_x86.is_some()
        {
            match arch {
                Some(arch) => {
                    if let Some(root) = &self.openal_root {
                        match validated_openal_dll(root, arch) {
                            Ok(_) => {
                                path_dirs.push(root.join(arch.subdir()));
                                openal_injected = true;
                            }
                            Err(err) => logger.warn(format!(
                                "OpenAL 跳过 {} PATH 注入，使用沙盒系统目录：{err}",
                                arch.subdir()
                            )),
                        }
                    }
                    let dotnet_root = match arch {
                        PeArchitecture::X86 => &self.dotnet_root_x86,
                        PeArchitecture::X64 => &self.dotnet_root_x64,
                    };
                    if let Some(root) = dotnet_root {
                        cmd.env("DOTNET_ROOT", root);
                        path_dirs.push(root.clone());
                    }
                }
                None => logger.warn("目标 PE 位数未知，跳过 OpenAL 和 .NET 架构专用 PATH 注入"),
            }
        }
        if !path_dirs.is_empty() {
            cmd.env("PATH", compose_path_env(&path_dirs, inherited_path));
        }
        if let Some(dotnet_dir) = &self.dotnet_root_x64 {
            cmd.env("DOTNET_ROOT_X64", dotnet_dir);
        }
        if let Some(dotnet_x86_dir) = &self.dotnet_root_x86 {
            cmd.env("DOTNET_ROOT_X86", dotnet_x86_dir);
            cmd.env("DOTNET_ROOT(x86)", dotnet_x86_dir);
        }
        if self.dotnet_root_x64.is_some() || self.dotnet_root_x86.is_some() {
            cmd.env("DOTNET_MULTILEVEL_LOOKUP", "0");
        }
        if let Some(java_dir) = &self.java_home {
            cmd.env("JAVA_HOME", java_dir);
        }
        openal_injected
    }
}

/// 单项 RPG Maker 历代 RTP 免安装注册表路径映射定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpRegistryMapping {
    pub module: RuntimeModuleId,
    /// `HKEY_CURRENT_USER` 下的 Enterbrain RTP 子键路径。
    pub hkcu_subkey: &'static str,
    /// `HKEY_LOCAL_MACHINE`（32 位 WOW64 节点）下的 Enterbrain RTP 子键路径。
    pub hklm_wow6432_subkey: &'static str,
    /// 标准 RTP 键名（`"Standard"` / `"RPGVX"` / `"RPGVXAce"`）。
    pub value_name: &'static str,
    /// 沙盒内只读挂载的 RTP 素材目录完整路径。
    pub rtp_dir: PathBuf,
}

/// 可替换的底层系统副作用执行器（生产环境绑定真实 Win32 / `regsvr32.exe`，单元测试可注入替身以保证宿主机零污染）。
pub trait RuntimeSystemOps {
    fn register_ax_filter(&mut self, regsvr32: &Path, ax_path: &Path) -> Result<(), String>;
    fn load_session_font(&mut self, font_path: &Path) -> Result<u32, String>;
    fn write_hkcu_sz(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), String>;
    fn write_hklm_sz(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), String>;

    /// 在沙盒 `system-setup`（`SYSTEM` 身份）阶段，将只读挂载仓内缺失的 x86/x64 核心 DLL
    /// 预置补充进沙盒 `C:\Windows\SysWOW64` 与 `C:\Windows\System32`（单测替身默认空实现绝不触碰宿主机）。
    fn stage_system_dlls(
        &mut self,
        _x86_dir: &Path,
        _x64_dir: &Path,
    ) -> Result<(usize, usize), String> {
        Ok((0, 0))
    }

    fn stage_openal_dll(&mut self, _source: &Path, _arch: PeArchitecture) -> Result<bool, String> {
        Ok(false)
    }
}

/// 将 `src_dir` 下所有目标目录 `dst_dir` 尚不存在的 `.dll` 文件补充复制过去（绝不覆盖已存在的系统文件）。
pub fn copy_missing_dlls_to_dir(src_dir: &Path, dst_dir: &Path) -> Result<usize, String> {
    if !src_dir.is_dir() || !dst_dir.is_dir() {
        return Ok(0);
    }
    let entries = std::fs::read_dir(src_dir)
        .map_err(|e| format!("读取运行库 DLL 源目录 {:?} 失败：{}", src_dir, e))?;

    let mut copied_count = 0usize;
    for item in entries.flatten() {
        let src_path = item.path();
        if !src_path.is_file() {
            continue;
        }
        let is_dll = src_path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"));
        if !is_dll {
            continue;
        }
        let Some(file_name) = src_path.file_name() else {
            continue;
        };
        let dst_path = dst_dir.join(file_name);
        if dst_path.exists() {
            continue;
        }
        std::fs::copy(&src_path, &dst_path).map_err(|e| {
            format!(
                "复制 {:?} 至沙盒系统目录 {:?} 失败：{}",
                src_path, dst_path, e
            )
        })?;
        copied_count += 1;
    }
    Ok(copied_count)
}

struct RealRuntimeSystemOps;

impl RuntimeSystemOps for RealRuntimeSystemOps {
    fn register_ax_filter(&mut self, regsvr32: &Path, ax_path: &Path) -> Result<(), String> {
        let status = hidden_command(regsvr32)
            .arg("/s")
            .arg(ax_path)
            .status()
            .map_err(|e| format!("启动 {regsvr32:?} 注册 {ax_path:?} 失败：{e}"))?;

        if !status.success() {
            return Err(format!(
                "{regsvr32:?} 注册 {ax_path:?} 失败，退出码 {:?}",
                status.code()
            ));
        }
        Ok(())
    }

    fn load_session_font(&mut self, font_path: &Path) -> Result<u32, String> {
        add_font_resource_session(font_path)
    }

    fn write_hkcu_sz(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), String> {
        set_hkcu_string_value(subkey, name, value, false)
    }

    fn write_hklm_sz(&mut self, subkey: &str, name: &str, value: &str) -> Result<(), String> {
        set_hklm_string_value(subkey, name, value, false)
    }

    fn stage_system_dlls(
        &mut self,
        x86_dir: &Path,
        x64_dir: &Path,
    ) -> Result<(usize, usize), String> {
        let staged_x86 =
            copy_missing_dlls_to_dir(x86_dir, sandbox_system_dir(PeArchitecture::X86))?;
        let staged_x64 =
            copy_missing_dlls_to_dir(x64_dir, sandbox_system_dir(PeArchitecture::X64))?;
        Ok((staged_x86, staged_x64))
    }

    fn stage_openal_dll(&mut self, source: &Path, arch: PeArchitecture) -> Result<bool, String> {
        stage_openal_dll_at(source, &sandbox_system_dir(arch).join(OPENAL_DLL), arch)
    }
}

fn sandbox_system_dir(arch: PeArchitecture) -> &'static Path {
    Path::new(match arch {
        PeArchitecture::X86 => r"C:\Windows\SysWOW64",
        PeArchitecture::X64 => r"C:\Windows\System32",
    })
}

fn validated_openal_dll(root: &Path, arch: PeArchitecture) -> Result<PathBuf, String> {
    let source = root.join(arch.subdir()).join(OPENAL_DLL);
    let actual = PeArchitecture::from_file(&source)
        .map_err(|e| format!("读取 OpenAL DLL {source:?} 的 PE 头失败：{e}"))?;
    if actual != arch {
        return Err(format!(
            "OpenAL DLL {source:?} 位数不匹配：需为 {}，实际为 {}",
            arch.subdir(),
            actual.subdir()
        ));
    }
    Ok(source)
}

#[cfg_attr(windows, allow(clippy::permissions_set_readonly_false))]
pub(super) fn stage_openal_dll_at(
    source: &Path,
    target: &Path,
    arch: PeArchitecture,
) -> Result<bool, String> {
    let readonly_permissions = match fs::symlink_metadata(target) {
        Ok(meta) => {
            if !meta.is_file() || is_reparse_point_meta(&meta) {
                return Err(format!("拒绝覆盖非常规 OpenAL DLL 路径 {target:?}"));
            }
            if PeArchitecture::from_file(target).is_ok_and(|actual| actual == arch) {
                return Ok(false);
            }
            Some(meta.permissions()).filter(|p| p.readonly())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("检查沙盒 OpenAL DLL {target:?} 失败：{e}")),
    };
    let content = fs::read(source).map_err(|e| format!("读取 OpenAL DLL {source:?} 失败：{e}"))?;
    if let Some(permissions) = &readonly_permissions {
        let mut writable = permissions.clone();
        writable.set_readonly(false);
        fs::set_permissions(target, writable)
            .map_err(|e| format!("解除沙盒 OpenAL DLL {target:?} 的只读属性失败：{e}"))?;
    }
    if let Err(err) = write_bytes_atomic(target, &content) {
        if let Some(permissions) = readonly_permissions {
            fs::set_permissions(target, permissions)
                .map_err(|e| format!("{err}；恢复 {target:?} 的只读属性失败：{e}"))?;
        }
        return Err(err);
    }
    Ok(true)
}

/// 阶段 1（`system-setup`, `-r System`）：执行系统级运行库预装配（LAV Filters 静默 COM 注册 + RTP `HKLM` 预映射）。
pub fn setup_runtime_modules(
    modules: &[RuntimeModuleId],
    paths: &AgentPaths,
    logger: &DebugLogger,
    summary: &mut RunDiagnosticsSummary,
) -> Result<(), String> {
    setup_runtime_modules_with_ops(modules, paths, logger, &mut RealRuntimeSystemOps, summary)
}

/// 带自定义系统操作后端的系统级预装配实现。
pub fn setup_runtime_modules_with_ops(
    modules: &[RuntimeModuleId],
    paths: &AgentPaths,
    logger: &DebugLogger,
    ops: &mut impl RuntimeSystemOps,
    summary: &mut RunDiagnosticsSummary,
) -> Result<(), String> {
    let mut modules = dedup_modules(modules);
    // LAV 静默注册前先补齐 VC++ 与 DirectX DLL。
    modules.sort_by_key(|module| match module {
        RuntimeModuleId::VcRedistDx9 => 0,
        RuntimeModuleId::OpenAlSoft => 1,
        RuntimeModuleId::LavFilters => 2,
        _ => 3,
    });
    for module in modules {
        let started = Instant::now();
        let root = paths.runtime_dir.join(module.subdir_name());
        let (status, detail) = match module {
            RuntimeModuleId::VcRedistDx9 => {
                let x86_dir = root.join("x86");
                let x64_dir = root.join("x64");
                if !x86_dir.is_dir() && !x64_dir.is_dir() {
                    (Skipped, "缺少双架构 DLL 目录".to_string())
                } else {
                    match ops.stage_system_dlls(&x86_dir, &x64_dir) {
                        Ok((x86, x64)) => (
                            Installed,
                            format!("系统目录补齐 x86 {x86} 个、x64 {x64} 个 DLL"),
                        ),
                        Err(err) => {
                            logger.warn(format!("VC++ 与 DirectX 9.0c 系统目录预置告警：{err}"));
                            (Failed, "系统目录补齐失败".to_string())
                        }
                    }
                }
            }
            RuntimeModuleId::OpenAlSoft if root.is_dir() => {
                let mut ready = 0;
                for arch in [PeArchitecture::X86, PeArchitecture::X64] {
                    let target = sandbox_system_dir(arch).join(OPENAL_DLL);
                    match validated_openal_dll(&root, arch)
                        .and_then(|source| ops.stage_openal_dll(&source, arch))
                    {
                        Ok(changed) => {
                            ready += 1;
                            logger.info(format!(
                                "沙盒 OpenAL DLL 已就绪 {target:?}（写入={changed}）"
                            ));
                        }
                        Err(err) => logger.warn(format!(
                            "跳过沙盒 OpenAL DLL {target:?} 的系统目录补齐：{err}"
                        )),
                    }
                }
                (
                    if ready == 2 { Installed } else { Failed },
                    format!("OpenAL 系统 DLL 就绪 {ready}/2 个架构"),
                )
            }
            RuntimeModuleId::LavFilters => register_lav_filters(&root, ops, logger),
            RuntimeModuleId::RpgMakerXpRtp
            | RuntimeModuleId::RpgMakerVxRtp
            | RuntimeModuleId::RpgMakerVxAceRtp => {
                if let Some(mapping) =
                    resolve_rtp_registry_mappings(&[module], &paths.runtime_dir).pop()
                {
                    let dir = mapping.rtp_dir.to_string_lossy();
                    match ops.write_hklm_sz(mapping.hklm_wow6432_subkey, mapping.value_name, &dir) {
                        Ok(()) => (Installed, "系统 RTP 注册表路径已预置".to_string()),
                        Err(err) => {
                            logger.warn(format!("预置 RTP 系统注册表失败：{err}"));
                            (Failed, "系统 RTP 注册表路径预置失败".to_string())
                        }
                    }
                } else {
                    (Skipped, "未找到可用的 RTP 目录".to_string())
                }
            }
            _ if !root.is_dir() => (Skipped, "运行库目录未就绪".to_string()),
            _ => (Skipped, "留待交互会话按需启用".to_string()),
        };
        logger.info(format!("{}：{detail}", module.display_name()));
        record_runtime_result(summary, module, status, &detail, started);
    }
    Ok(())
}

fn register_lav_filters(
    root: &Path,
    ops: &mut impl RuntimeSystemOps,
    logger: &DebugLogger,
) -> (RuntimeSetupStatus, String) {
    let filters = discover_lav_filter_ax_files(root);
    if filters.is_empty() {
        return (Skipped, "未找到 LAV 滤镜文件".to_string());
    }
    let mut registered = 0;
    for filter in &filters {
        let result = PeArchitecture::from_file(filter)
            .map_err(|e| e.to_string())
            .and_then(|arch| {
                ops.register_ax_filter(&sandbox_system_dir(arch).join("regsvr32.exe"), filter)
            });
        match result {
            Ok(()) => registered += 1,
            Err(err) => logger.warn(format!("LAV 滤镜 {filter:?} 注册告警：{err}")),
        }
    }
    let status = if registered == filters.len() {
        Installed
    } else {
        Failed
    };
    (
        status,
        format!("已注册 {registered}/{} 个 LAV 滤镜", filters.len()),
    )
}

/// 阶段 2（`launch-game`, `-r ExistingLogin`）：在交互桌面会话执行毫秒级字体动态挂载、
/// RTP 注册表注入（位于存档基线采集之前！）并构造子进程绿色 DLL 环境变量注入表。
pub fn prepare_session_runtime(
    modules: &[RuntimeModuleId],
    paths: &AgentPaths,
    logger: &DebugLogger,
    summary: &mut RunDiagnosticsSummary,
) -> Result<RuntimeEnvInjection, String> {
    prepare_session_runtime_with_ops(modules, paths, logger, &mut RealRuntimeSystemOps, summary)
}

/// 带自定义系统操作后端的交互桌面会话装配实现。
pub fn prepare_session_runtime_with_ops(
    modules: &[RuntimeModuleId],
    paths: &AgentPaths,
    logger: &DebugLogger,
    ops: &mut impl RuntimeSystemOps,
    summary: &mut RunDiagnosticsSummary,
) -> Result<RuntimeEnvInjection, String> {
    let modules = dedup_modules(modules);
    if modules.contains(&RuntimeModuleId::NotoCjkJpFonts) {
        let started = Instant::now();
        let fonts = discover_font_files(
            &paths
                .runtime_dir
                .join(RuntimeModuleId::NotoCjkJpFonts.subdir_name()),
        );
        let mut loaded_files = 0usize;
        let mut loaded_faces = 0u32;
        for font_path in &fonts {
            match ops.load_session_font(font_path) {
                Ok(faces) => {
                    loaded_files += 1;
                    loaded_faces = loaded_faces.saturating_add(faces);
                }
                Err(err) => logger.warn(format!("动态挂载字体告警：{err}")),
            }
        }
        summary.fonts_loaded_count = loaded_faces;
        let status = if fonts.is_empty() {
            Skipped
        } else if loaded_files == fonts.len() {
            Installed
        } else {
            Failed
        };
        let detail = format!(
            "加载 {loaded_files}/{} 个字体文件，共 {loaded_faces} 个字体面",
            fonts.len()
        );
        logger.info(format!("思源日文字体：{detail}"));
        record_runtime_result(
            summary,
            RuntimeModuleId::NotoCjkJpFonts,
            status,
            &detail,
            started,
        );
    }

    apply_rtp_registry_mappings_with_ops(&modules, &paths.runtime_dir, logger, ops, summary);
    Ok(build_runtime_env_injection(
        &modules,
        &paths.runtime_dir,
        Some(summary),
    ))
}

/// 历史注册表导入后再次写入 RTP 路径，避免历史路径覆盖本会话挂载位置。
pub fn reassert_rtp_registry_entries(
    modules: &[RuntimeModuleId],
    paths: &AgentPaths,
    logger: &DebugLogger,
    summary: &mut RunDiagnosticsSummary,
) {
    apply_rtp_registry_mappings_with_ops(
        modules,
        &paths.runtime_dir,
        logger,
        &mut RealRuntimeSystemOps,
        summary,
    );
}

fn apply_rtp_registry_mappings_with_ops(
    modules: &[RuntimeModuleId],
    runtime_dir: &Path,
    logger: &DebugLogger,
    ops: &mut impl RuntimeSystemOps,
    summary: &mut RunDiagnosticsSummary,
) {
    for module in dedup_modules(modules).into_iter().filter(|module| {
        matches!(
            module,
            RuntimeModuleId::RpgMakerXpRtp
                | RuntimeModuleId::RpgMakerVxRtp
                | RuntimeModuleId::RpgMakerVxAceRtp
        )
    }) {
        let started = Instant::now();
        let (status, detail) =
            if let Some(mapping) = resolve_rtp_registry_mappings(&[module], runtime_dir).pop() {
                let dir = mapping.rtp_dir.to_string_lossy();
                let user_written = ops
                    .write_hkcu_sz(mapping.hkcu_subkey, mapping.value_name, &dir)
                    .inspect_err(|err| logger.warn(format!("写入 RTP HKCU 路径失败：{err}")))
                    .is_ok();
                let system_written = ops
                    .write_hklm_sz(mapping.hklm_wow6432_subkey, mapping.value_name, &dir)
                    .inspect_err(|err| logger.warn(format!("写入 RTP HKLM 路径失败：{err}")))
                    .is_ok();
                if user_written || system_written {
                    (
                        Installed,
                        if user_written {
                            "已映射当前用户的 RTP 路径"
                        } else {
                            "仅已映射系统 RTP 路径"
                        },
                    )
                } else {
                    (Failed, "RTP 注册表路径写入失败")
                }
            } else {
                (Skipped, "未找到可用的 RTP 目录")
            };
        record_runtime_result(summary, module, status, detail, started);
    }
}

/// 扫描 `lav_filters` 目录（覆盖根目录、`x86`、`x64` 及一级架构子目录）下的全部 `.ax` DirectShow 滤镜文件。
pub fn discover_lav_filter_ax_files(lav_root: &Path) -> Vec<PathBuf> {
    if !lav_root.is_dir() {
        return Vec::new();
    }

    let mut search_dirs = vec![
        lav_root.to_path_buf(),
        lav_root.join("x86"),
        lav_root.join("x64"),
    ];
    if let Ok(entries) = std::fs::read_dir(lav_root) {
        let mut extra_subdirs = Vec::new();
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                extra_subdirs.push(p);
            }
        }
        extra_subdirs.sort_by_key(|p| p.to_string_lossy().to_ascii_lowercase());
        search_dirs.extend(extra_subdirs);
    }

    let mut seen_lower = HashSet::new();
    let mut result = Vec::new();

    for dir in search_dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut dir_ax_files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("ax"))
            })
            .collect();

        // 标准三大件按 Splitter -> Video -> Audio 优先排序，其余按文件名字典序
        dir_ax_files.sort_by(|a, b| {
            let rank = |p: &Path| -> u8 {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                match name.as_str() {
                    "lavsplitter.ax" => 0,
                    "lavvideo.ax" => 1,
                    "lavaudio.ax" => 2,
                    _ => 3,
                }
            };
            rank(a).cmp(&rank(b)).then_with(|| {
                a.to_string_lossy()
                    .to_ascii_lowercase()
                    .cmp(&b.to_string_lossy().to_ascii_lowercase())
            })
        });

        for ax in dir_ax_files {
            let key = ax.to_string_lossy().to_ascii_lowercase();
            if seen_lower.insert(key) {
                result.push(ax);
            }
        }
    }

    result
}

/// 递归枚举 `fonts` 目录下所有受支持的字体文件（`.ttf` / `.otf` / `.ttc`）。
pub fn discover_font_files(fonts_root: &Path) -> Vec<PathBuf> {
    if !fonts_root.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    collect_fonts_recursive(fonts_root, 0, &mut found);
    found.sort_by(|a, b| {
        a.to_string_lossy()
            .to_ascii_lowercase()
            .cmp(&b.to_string_lossy().to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });
    found.dedup_by(|a, b| {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    });
    found
}

fn collect_fonts_recursive(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if galvault_core::is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_dir() {
            collect_fonts_recursive(&path, depth + 1, out);
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    let lower = ext.to_ascii_lowercase();
                    SUPPORTED_FONT_EXTENSIONS.contains(&lower.as_str())
                })
        {
            out.push(path);
        }
    }
}

/// 解析已启用模块中的 RPG Maker 历代 RTP 标准 Enterbrain 注册表映射条目。
pub fn resolve_rtp_registry_mappings(
    modules: &[RuntimeModuleId],
    runtime_dir: &Path,
) -> Vec<RtpRegistryMapping> {
    dedup_modules(modules)
        .into_iter()
        .filter_map(|module| {
            let (hkcu_subkey, hklm_wow6432_subkey, value_name) = match module {
                RuntimeModuleId::RpgMakerXpRtp => (
                    r"Software\Enterbrain\RGSS\RTP",
                    r"SOFTWARE\WOW6432Node\Enterbrain\RGSS\RTP",
                    "Standard",
                ),
                RuntimeModuleId::RpgMakerVxRtp => (
                    r"Software\Enterbrain\RGSS2\RTP",
                    r"SOFTWARE\WOW6432Node\Enterbrain\RGSS2\RTP",
                    "RPGVX",
                ),
                RuntimeModuleId::RpgMakerVxAceRtp => (
                    r"Software\Enterbrain\RGSS3\RTP",
                    r"SOFTWARE\WOW6432Node\Enterbrain\RGSS3\RTP",
                    "RPGVXAce",
                ),
                _ => return None,
            };
            let rtp_dir = find_rtp_root(&runtime_dir.join(module.subdir_name()))?;
            Some(RtpRegistryMapping {
                module,
                hkcu_subkey,
                hklm_wow6432_subkey,
                value_name,
                rtp_dir,
            })
        })
        .collect()
}

/// 根据已启用的绿色运行库模块与实际磁盘挂载目录，计算子进程环境变量注入表。
pub fn build_runtime_env_injection(
    modules: &[RuntimeModuleId],
    runtime_dir: &Path,
    mut summary: Option<&mut RunDiagnosticsSummary>,
) -> RuntimeEnvInjection {
    let mut injection = RuntimeEnvInjection::default();
    let mut seen_lower = HashSet::new();

    let mut push_existing_dir = |candidate: PathBuf, arch| {
        if candidate.is_dir() {
            let key = candidate.to_string_lossy().to_ascii_lowercase();
            if seen_lower.insert(key) {
                injection.prepend_path_dirs.push((candidate, arch));
            }
        }
    };

    for module in dedup_modules(modules) {
        let started = Instant::now();
        let mod_dir = runtime_dir.join(module.subdir_name());

        match module {
            RuntimeModuleId::VcRedistDx9 => {
                for arch in [PeArchitecture::X64, PeArchitecture::X86] {
                    push_existing_dir(mod_dir.join(arch.subdir()), Some(arch));
                }
                push_existing_dir(mod_dir.join("bin"), None);
                push_existing_dir(mod_dir.clone(), None);
            }
            RuntimeModuleId::OpenAlSoft if mod_dir.is_dir() => {
                injection.openal_root = Some(mod_dir.clone());
            }
            RuntimeModuleId::DotNetXna => {
                let x64_subdir = mod_dir.join("x64");
                injection.dotnet_root_x64 = [mod_dir.clone(), x64_subdir]
                    .into_iter()
                    .find(|dir| dir.join("dotnet.exe").is_file());
                let x86_subdir = mod_dir.join("x86");
                if x86_subdir.join("dotnet.exe").is_file() {
                    injection.dotnet_root_x86 = Some(x86_subdir);
                }
            }
            RuntimeModuleId::AdoptiumOpenJdk => {
                if let Some(root) =
                    find_runtime_root(&mod_dir, |dir| dir.join("bin/java.exe").is_file())
                {
                    push_existing_dir(root.join("bin"), None);
                    injection.java_home = Some(root);
                }
            }
            _ => {}
        }
        if let Some(summary) = summary.as_deref_mut() {
            let previous = summary
                .runtime_results
                .iter()
                .find(|entry| entry.component == Some(module));
            let result = match module {
                RuntimeModuleId::VcRedistDx9 if mod_dir.is_dir() => {
                    if previous.is_some_and(|entry| entry.status == Some(Failed)) {
                        Some((Failed, "系统补齐失败，已配置 PATH 回退"))
                    } else {
                        Some((Installed, "已配置 VC++ 与 DirectX 的 PATH"))
                    }
                }
                RuntimeModuleId::DotNetXna
                    if injection.dotnet_root_x64.is_some()
                        || injection.dotnet_root_x86.is_some() =>
                {
                    Some((Installed, "已配置可用架构的 .NET 环境"))
                }
                RuntimeModuleId::AdoptiumOpenJdk if injection.java_home.is_some() => {
                    Some((Installed, "已配置 JAVA_HOME 与 PATH"))
                }
                RuntimeModuleId::OpenAlSoft
                    if injection.openal_root.is_some() && previous.is_none() =>
                {
                    Some((Skipped, "待按游戏架构配置 OpenAL"))
                }
                _ if previous.is_none() => Some((Skipped, "本阶段未启用该组件")),
                _ => None,
            };
            if let Some((status, detail)) = result {
                record_runtime_result(summary, module, status, detail, started);
            }
        }
    }

    injection
}

/// 将绿色运行库目录前置拼接至继承的 `PATH` 环境变量前，自动剥离空段并对前置路径去重。
pub fn compose_path_env(prepend_dirs: &[PathBuf], inherited_path: Option<&OsStr>) -> OsString {
    let mut segments: Vec<OsString> = Vec::new();
    let mut seen_lower: HashSet<String> = HashSet::new();

    for dir in prepend_dirs {
        let raw = dir.as_os_str();
        if raw.is_empty() {
            continue;
        }
        let lower = raw.to_string_lossy().to_ascii_lowercase();
        if seen_lower.insert(lower) {
            segments.push(raw.to_os_string());
        }
    }

    if let Some(existing) = inherited_path {
        for part in std::env::split_paths(existing) {
            let raw = part.as_os_str();
            if raw.is_empty() {
                continue;
            }
            let lower = raw.to_string_lossy().to_ascii_lowercase();
            if seen_lower.insert(lower) {
                segments.push(raw.to_os_string());
            }
        }
    }

    let mut out = OsString::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push(";");
        }
        out.push(seg);
    }
    out
}

fn dedup_modules(modules: &[RuntimeModuleId]) -> Vec<RuntimeModuleId> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(modules.len());
    for &m in modules {
        if seen.insert(m) {
            out.push(m);
        }
    }
    out
}
