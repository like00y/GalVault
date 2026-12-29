//! 断网沙盒拆包、运行库原子安装、回执核验与暂存清理。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use galvault_core::pe::PeArchitecture;
use galvault_core::{
    GpuMode, MappedFolderSpec, NetworkMode, RuntimeModuleId, SANDBOX_INPUT_DIR,
    SANDBOX_PROFILE_DIR, SandboxExecRequest, SandboxPolicy, SandboxProvider, SandboxRunAs,
    SandboxStartConfig, VaultLayout, ensure_child_path, ensure_no_reparse_points_under_root,
    ensure_not_reparse_point, is_reparse_point_meta, validate_safe_relative_path,
};
use uuid::Uuid;

use super::archive_dotnet::{
    MAX_ZIP_EXTRACT_TOTAL_BYTES, SandboxCopyBudget, collect_module_files_readonly,
    contains_dangerous_script_files, copy_clean_tree_to_staged,
};
use super::manifest::{
    RECEIPT_FILE_NAME, RuntimeFileDigest, RuntimeInstallOrigin, RuntimeModuleManifestEntry,
    RuntimeModuleReceipt, RuntimeModuleStatus, RuntimeVerificationState, build_status_dto,
    evaluate_receipt_verification_state,
};
use super::verify_download::{
    MICROSOFT_PUBLISHER_ORG, cleanup_empty_staging_root, collect_files_by_name_ci,
    extract_lowercase_extension, has_any_entries, inspect_authenticode_signature, module_slug,
    resolve_asset_extract_dir, resolve_module_dir, sanitize_extracted_tree,
    validate_single_file_name,
};
use crate::sandbox_lifecycle::SandboxLease;

const RUNTIME_SANDBOX_EXTRACT_TIMEOUT: Duration = Duration::from_secs(900);

pub(super) struct StagedInstallerInput<'a> {
    pub(super) host_file: &'a Path,
    pub(super) sandbox_file_name: String,
}

/// 通过 `SandboxProvider` 启动强制断网、禁用 vGPU、最小挂载的一次性隔离沙盒拆解安装包或 RTP ZIP。
///
/// 关键隔离保证：
/// - 宿主机零执行：仅将校验通过的安装包复制到独立 `sandbox_input` 暂存目录，绝不直接暴露用户外部目录（如 `Desktop`）；
/// - `C:\GalVault\Input` 强制只读（`read_only = true`）；
/// - `C:\GalVault\Profile` 挂载至独立 `sandbox_output` 暂存目录，沙盒销毁后再经宿主机净化迁入正式目录。
pub(super) fn extract_installers_in_offline_sandbox(
    lease: &SandboxLease,
    provider: &dyn SandboxProvider,
    installers: &[StagedInstallerInput<'_>],
    entry: &RuntimeModuleManifestEntry,
    job_dir: &Path,
    staged_content_dir: &Path,
) -> Result<(), String> {
    if installers.is_empty() {
        return Ok(());
    }

    let sandbox_input_host = ensure_child_path(job_dir, &job_dir.join("sandbox_input"))
        .map_err(|e| format!("构造沙盒输入暂存路径失败：{e}"))?;
    let sandbox_output_host = ensure_child_path(job_dir, &job_dir.join("sandbox_output"))
        .map_err(|e| format!("构造沙盒输出暂存路径失败：{e}"))?;
    let extracted_host =
        ensure_child_path(&sandbox_output_host, &sandbox_output_host.join("extracted"))
            .map_err(|e| format!("构造沙盒提取输出子目录失败：{e}"))?;

    fs::create_dir_all(&sandbox_input_host)
        .map_err(|e| format!("创建沙盒输入暂存目录失败：{e}"))?;
    fs::create_dir_all(&extracted_host).map_err(|e| format!("创建沙盒输出暂存目录失败：{e}"))?;

    let mut sandbox_file_names = Vec::with_capacity(installers.len());
    for item in installers {
        let safe_name = validate_single_file_name(&item.sandbox_file_name, entry.module_id)?;
        let staged_installer =
            ensure_child_path(&sandbox_input_host, &sandbox_input_host.join(&safe_name))
                .map_err(|e| format!("校验沙盒输入文件路径失败：{e}"))?;
        fs::copy(item.host_file, &staged_installer).map_err(|e| {
            format!(
                "复制安装包 {:?} 至隔离输入目录失败：{e}",
                item.sandbox_file_name
            )
        })?;
        sandbox_file_names.push(item.sandbox_file_name.clone());
    }

    let policy = SandboxPolicy {
        gpu_mode: GpuMode::SoftwareOnly,
        network_mode: NetworkMode::Disabled,
        allow_clipboard: false,
        allow_audio_input: false,
        allow_video_input: false,
        game_dir_read_only: true,
        use_locale_emulator: false,
        auto_snapshot_on_exit: false,
        enabled_runtime_modules: Vec::new(),
        ..SandboxPolicy::default()
    };

    let start_config = SandboxStartConfig {
        policy,
        memory_mb: None,
        mapped_folders: vec![
            MappedFolderSpec {
                host_folder: sandbox_input_host,
                sandbox_folder: SANDBOX_INPUT_DIR.to_string(),
                read_only: true,
            },
            MappedFolderSpec {
                host_folder: sandbox_output_host.clone(),
                sandbox_folder: SANDBOX_PROFILE_DIR.to_string(),
                read_only: false,
            },
        ],
    };

    let sandbox_guard = lease
        .start(provider, &start_config)
        .map_err(|e| format!("启动断网拆包沙盒失败：{e}"))?;
    lease.running();
    let command = build_sandbox_extraction_command(entry, &sandbox_file_names);
    let exec_req = SandboxExecRequest {
        run_as: SandboxRunAs::System,
        command,
        working_directory: Some(SANDBOX_PROFILE_DIR.to_string()),
    };

    let exit_code = provider
        .exec_with_timeout(
            sandbox_guard.id(),
            &exec_req,
            RUNTIME_SANDBOX_EXTRACT_TIMEOUT,
        )
        .map_err(|e| format!("在断网沙盒内执行静默拆包命令失败：{e}"))?;

    if exit_code != 0 {
        return Err(format!(
            "断网沙盒拆解安装包返回非零退出码（ExitCode={exit_code}）"
        ));
    }

    // 显式停止沙盒并释放文件锁后再整理宿主机暂存输出目录
    lease.settling();
    sandbox_guard
        .stop(false)
        .map_err(|e| format!("停止断网拆包沙盒失败，已中止迁入共享输出：{e}"))?;
    // 沙盒可替换输出目录。连首次探测空目录也不得穿过重解析点。
    ensure_no_reparse_points_under_root(job_dir, &extracted_host)
        .map_err(|e| format!("安全拦截：拆包输出根目录包含重解析点：{e}"))?;
    let source_tree = if has_any_entries(&extracted_host)? {
        extracted_host
    } else {
        sandbox_output_host
    };

    copy_clean_tree_to_staged(
        &source_tree,
        staged_content_dir,
        Some(SandboxCopyBudget {
            file_limit: super::MAX_SINGLE_ASSET_DOWNLOAD_BYTES,
            remaining: if entry.module_id.is_rpg_maker_rtp() {
                MAX_ZIP_EXTRACT_TOTAL_BYTES
            } else {
                u64::MAX
            },
        }),
    )?;
    Ok(())
}

// CP932 不可用时由同一 ZIP 读取器使用默认编码，始终按实际字节限制写入。
const RTP_ZIP: &str = r"
function Expand-RtpZip($zipPath, $destDir) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem;
    Add-Type -AssemblyName System.IO.Compression;
    $encoding = try { [System.Text.Encoding]::GetEncoding(932) } catch { $null };
    $root = [IO.Path]::GetFullPath($destDir).TrimEnd('\') + '\';
    New-Item -ItemType Directory -Force -Path $root | Out-Null;
    $zip = [IO.Compression.ZipFile]::Open($zipPath, [IO.Compression.ZipArchiveMode]::Read, $encoding);
    try {
        $remaining = 2GB;
        $buffer = [byte[]]::new(128KB);
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName;
            if ([IO.Path]::IsPathRooted($name) -or $name.Contains(':')) { throw 'RTP ZIP 条目路径非法' };
            $target = [IO.Path]::GetFullPath([IO.Path]::Combine($root, $name));
            if (-not $target.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw 'RTP ZIP 条目越界' };
            if ($entry.Length -gt 512MB -or $entry.Length -gt $remaining) { throw 'RTP ZIP 单文件或累计大小超过上限' };
            if ($name.EndsWith('/') -or $name.EndsWith('\')) {
                New-Item -ItemType Directory -Force -Path $target | Out-Null;
            } else {
                New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($target)) | Out-Null;
                $reader = $entry.Open();
                try {
                    $writer = [IO.File]::Open($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write);
                    try {
                        $left = $entry.Length;
                        while (($n = $reader.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            if ($n -gt $left) { throw 'RTP ZIP 实际体积超过声明值' };
                            $writer.Write($buffer, 0, $n);
                            $left -= $n;
                            $remaining -= $n
                        };
                        if ($left -ne 0) { throw 'RTP ZIP 文件长度不符' }
                    } finally { $writer.Dispose() }
                } finally { $reader.Dispose() }
            }
        }
    } finally { $zip.Dispose() }
};";

// BinaryReader 只读至 4 MiB 或文件末尾。去掉 NUL 后可同时匹配 ASCII 和 UTF-16 的框架标记。
const RTP_EXE: &str = r"
function Invoke-RtpExeInstaller($exePath, $outDir) {
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($exePath));
    try { $bytes = $reader.ReadBytes(4MB) } finally { $reader.Dispose() };
    $header = [Text.Encoding]::ASCII.GetString($bytes).Replace([string][char]0, '');
    if ($header.Contains('Inno Setup')) {
        Invoke-CheckedInstaller $exePath @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-') @(0,3010)
    } elseif ($header.Contains('InstallShield')) {
        Invoke-CheckedInstaller $exePath @('/s','/v/qn') @(0,3010)
    } else {
        Invoke-CheckedInstaller $exePath @('/S','/V/qn',('/D=' + $outDir)) @(0,3010)
    }
};";

// 先按 Guest Agent 的注册表映射定位素材根目录，兼容未写入注册表的离线安装器。
const RTP_COLLECT: &str = r"
function Copy-RtpTree($dir) {
    $prefix = [IO.Path]::GetFullPath($dir).TrimEnd('\') + '\';
    if (($outDir + '\').StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return };
    Copy-Item -Path ([WildcardPattern]::Escape($prefix) + '*') -Destination $outDir -Recurse -Force -Exclude 'unins*.exe','unins*.dat'
};
$found = $false;
foreach ($base in 'HKLM:\SOFTWARE\WOW6432Node\', 'HKLM:\SOFTWARE\', 'HKCU:\Software\') {
    $dir = (Get-ItemProperty -LiteralPath ($base + $subkey) -Name $valueName -ErrorAction SilentlyContinue).$valueName;
    if ($dir -and (Test-Path -LiteralPath $dir -PathType Container) -and (Get-ChildItem -LiteralPath $dir -Force | Select-Object -First 1)) {
        Copy-RtpTree $dir;
        $found = $true;
        break
    }
};
$assets = Get-ChildItem -LiteralPath ($outDir + '\Graphics'),($outDir + '\Audio') -Force -ErrorAction SilentlyContinue | Select-Object -First 1;
if (-not $found -or -not $assets) {
    foreach ($dir in 'C:\Program Files (x86)\Common Files\Enterbrain','C:\Program Files\Common Files\Enterbrain',
        'C:\Program Files (x86)\Common Files\KADOKAWA','C:\Program Files\Common Files\KADOKAWA','C:\Enterbrain') {
        if (Test-Path -LiteralPath $dir -PathType Container) { Copy-RtpTree $dir }
    }
};
Get-ChildItem 'C:\Windows\System32','C:\Windows\SysWOW64' -File -Filter 'RGSS*.dll' -ErrorAction SilentlyContinue | Copy-Item -Destination $outDir -Force;
Get-ChildItem -LiteralPath $outDir -Recurse -File -Force | Where-Object { $_.Name -match '^unins.*\.(exe|dat)$' } | Remove-Item -Force";

/// 针对不同运行库安装包构造沙盒内（`System` 身份）静默拆解命令（支持单实例多包合并拆解）。
pub(super) fn build_sandbox_extraction_command(
    entry: &RuntimeModuleManifestEntry,
    sandbox_file_names: &[String],
) -> String {
    let primary_file_name = sandbox_file_names
        .first()
        .map(String::as_str)
        .unwrap_or("local_installer.exe");
    let sandbox_installer = format!(
        r"{}\{}",
        SANDBOX_INPUT_DIR,
        primary_file_name.replace('\'', "''")
    );
    let sandbox_out = format!(r"{}\extracted", SANDBOX_PROFILE_DIR);

    // 每个工具显式指定可接受的状态，失败时立即传出原码，禁止继续收集残缺产物。
    // 允许重启提示的分支仍须经过暂存标志文件检查和正式目录回执复核。
    const CHECKED_INSTALLER: &str = concat!(
        "$ErrorActionPreference='Stop'; ",
        "function Invoke-CheckedInstaller($file, $installArgs, $acceptedCodes) { ",
        "$p = Start-Process -FilePath $file -ArgumentList $installArgs -Wait -PassThru; ",
        "$code = $p.ExitCode; if ($null -eq $code) { throw '未取得安装程序退出码' }; ",
        "if ($code -notin $acceptedCodes) { Write-Error -ErrorAction Continue ('安装程序 ' + $file + ' 异常退出，退出码 ' + $code); exit $code }; ",
        "if ($code -eq 3010) { Write-Warning ('安装程序 ' + $file + ' 返回 3010，需重启，仍将核验产物') } }; "
    );
    let wrap = |body: String| {
        format!(
            r#"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "{CHECKED_INSTALLER}{body}""#
        )
    };
    let msi_command = |path: &str| {
        format!(
            r#"$dq = [char]34; Invoke-CheckedInstaller 'msiexec.exe' @('/a',($dq + {path} + $dq),'/qn',('TARGETDIR=' + $dq + '{sandbox_out}' + $dq)) @(0,3010)"#
        )
    };
    let extension = extract_lowercase_extension(Path::new(primary_file_name));
    let direct_msi = sandbox_file_names.len() == 1 && extension.as_deref() == Some("msi");
    if direct_msi && !entry.module_id.is_rpg_maker_rtp() {
        return wrap(msi_command(&format!("'{sandbox_installer}'")));
    }

    let rtp_command = |subkey: &str, value_name: &str| {
        let install = if direct_msi {
            msi_command(&format!("'{sandbox_installer}'"))
        } else if extension.as_deref() == Some("zip") {
            let msi = msi_command("$msi.FullName");
            format!(
                r"{RTP_ZIP} {RTP_EXE}
                $zipDir = 'C:\Windows\Temp\gv_rtp_zip';
                Expand-RtpZip '{sandbox_installer}' $zipDir;
                $msi = Get-ChildItem -LiteralPath $zipDir -Recurse -File -Filter '*.msi' | Select-Object -First 1;
                $exe = Get-ChildItem -LiteralPath $zipDir -Recurse -File -Filter '*.exe' | Sort-Object {{ $_.Name -match 'setup' }}, Length -Descending | Select-Object -First 1;
                if ($msi) {{ {msi} }}
                elseif ($exe) {{ Invoke-RtpExeInstaller $exe.FullName $outDir }}
                else {{ Copy-Item -Path ($zipDir + '\*') -Destination $outDir -Recurse -Force }}"
            )
        } else {
            format!("{RTP_EXE} Invoke-RtpExeInstaller '{sandbox_installer}' $outDir")
        };
        format!(
            r"$outDir = '{sandbox_out}';
            New-Item -ItemType Directory -Force -Path $outDir | Out-Null;
            {install};
            $subkey = '{subkey}'; $valueName = '{value_name}';
            {RTP_COLLECT}"
        )
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ")
    };

    wrap(match entry.module_id {
        RuntimeModuleId::VcRedistDx9 => format!(
            concat!(
                r#"$inDir='{0}'; $outDir='{1}'; "#,
                r#"$vcCodes=0,3010,1638,-2147023258; "#,
                r#"function Install-DirectX($file) {{ "#,
                r#"New-Item -ItemType Directory -Force -Path 'C:\Windows\Temp\gv_dx9' | Out-Null; "#,
                r#"Invoke-CheckedInstaller $file @('/Q','/T:C:\Windows\Temp\gv_dx9') 0; "#,
                r#"$dxSetup='C:\Windows\Temp\gv_dx9\DXSETUP.exe'; "#,
                r#"if (-not (Test-Path -LiteralPath $dxSetup -PathType Leaf)) {{ throw 'DirectX 解包后缺少 DXSETUP.exe' }}; "#,
                r#"Invoke-CheckedInstaller $dxSetup '/silent' @(0,3010) }}; "#,
                r#"New-Item -ItemType Directory -Force -Path ($outDir + '\x64'),($outDir + '\x86') | Out-Null; "#,
                r#"$vcArgs='/install','/quiet','/norestart'; "#,
                r#"foreach ($name in @('vc_redist.x64.exe','vc_redist.x86.exe')) {{ "#,
                r#"$file=Join-Path $inDir $name; if (Test-Path -LiteralPath $file) {{ Invoke-CheckedInstaller $file $vcArgs $vcCodes }} }}; "#,
                r#"$dxRedist=Join-Path $inDir 'directx_Jun2010_redist.exe'; "#,
                r#"if (Test-Path -LiteralPath $dxRedist) {{ Install-DirectX $dxRedist }}; "#,
                r#"if (Test-Path ($inDir + '\local_installer.exe')) {{ "#,
                r#"$file=Join-Path $inDir 'local_installer.exe'; $vi = (Get-Item -LiteralPath $file).VersionInfo; "#,
                r#"if ($vi.ProductName -match 'DirectX' -or $vi.FileDescription -match 'DirectX' -or $vi.InternalName -match 'wextract') {{ "#,
                r#"Install-DirectX $file }} else {{ Invoke-CheckedInstaller $file $vcArgs $vcCodes }} "#,
                r#"}}; "#,
                r#"$dllRegex = '^(vcruntime140|msvcp140|concrt140|vccorlib140|vcomp140|mfc140|d3dx9_|d3dx10_|d3dx11_|d3dcompiler_|xinput1_|xaudio2_|x3daudio1_|xapofx1_).*\.dll$'; "#,
                r#"Get-ChildItem 'C:\Windows\System32' -File -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -match $dllRegex }} | Copy-Item -Destination ($outDir + '\x64') -Force; "#,
                r#"if (Test-Path 'C:\Windows\SysWOW64') {{ Get-ChildItem 'C:\Windows\SysWOW64' -File -ErrorAction SilentlyContinue | Where-Object {{ $_.Name -match $dllRegex }} | Copy-Item -Destination ($outDir + '\x86') -Force }}"#,
            ),
            SANDBOX_INPUT_DIR, sandbox_out
        ),
        RuntimeModuleId::SevenZipCli => format!(
            concat!(
                r#"New-Item -ItemType Directory -Force -Path '{1}' | Out-Null; "#,
                r#"Invoke-CheckedInstaller '{0}' @('/S','/D={1}') 0; "#,
                r#"if (-not (Test-Path '{1}\7z.exe') -and (Test-Path 'C:\Program Files\7-Zip\7z.exe')) {{ Copy-Item 'C:\Program Files\7-Zip\*' -Destination '{1}' -Recurse -Force }}; "#,
                r#"Remove-Item '{1}\Uninstall.exe' -Force -ErrorAction SilentlyContinue"#
            ),
            sandbox_installer, sandbox_out
        ),
        RuntimeModuleId::RpgMakerXpRtp => rtp_command(r"Enterbrain\RGSS\RTP", "Standard"),
        RuntimeModuleId::RpgMakerVxRtp => rtp_command(r"Enterbrain\RGSS2\RTP", "RPGVX"),
        RuntimeModuleId::RpgMakerVxAceRtp => rtp_command(r"Enterbrain\RGSS3\RTP", "RPGVXAce"),
        _ => {
            let joined_args = if entry.silent_install_args.is_empty() {
                format!(r#"'/S','/D={sandbox_out}'"#)
            } else {
                entry
                    .silent_install_args
                    .iter()
                    .map(|a| format!("'{}'", a.replace('\'', "''")))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            format!("Invoke-CheckedInstaller '{sandbox_installer}' @({joined_args}) 0")
        }
    })
}

pub(super) struct InstallSource {
    pub(super) origin: RuntimeInstallOrigin,
    pub(super) source_package_sha256: String,
    pub(super) authenticode_verified: bool,
    pub(super) authenticode_publisher: Option<String>,
}

/// 处理暂存内容并写入回执，正式目录通过复核后才清理旧版。
pub(super) fn post_process_and_commit_module(
    manager: &super::RuntimePackManager,
    extraction: Option<&SandboxLease>,
    vault: &VaultLayout,
    entry: &RuntimeModuleManifestEntry,
    staged_content_dir: &Path,
    source: InstallSource,
    before_verify: impl FnOnce(),
) -> Result<RuntimeModuleStatus, String> {
    let InstallSource {
        origin,
        source_package_sha256,
        mut authenticode_verified,
        mut authenticode_publisher,
    } = source;
    ensure_not_reparse_point(staged_content_dir)
        .map_err(|e| format!("安全拦截：暂存内容根目录包含重解析点：{e}"))?;

    // 1. 清理危险自启动文件（autorun.inf、脚本及纯素材 RTP 中多余的 .exe）并拦截重解析点
    sanitize_extracted_tree(staged_content_dir, entry.module_id)?;

    // 2. 将 OpenAL Soft 两种位数的 DLL 分目录归一化。
    if entry.module_id == RuntimeModuleId::OpenAlSoft {
        normalize_openal_soft_layout(staged_content_dir)?;
    }

    // 3. 微软 .NET 免安装 ZIP 包（含 x64 根目录与 x86 子目录）：解压后强制对全部 dotnet.exe 核验
    //    Microsoft Corporation Authenticode 数字签名；任一失败必须立即报错中止并由调用方清理暂存目录！
    if entry.module_id == RuntimeModuleId::DotNetXna {
        let mut dotnet_exes = Vec::new();
        collect_files_by_name_ci(staged_content_dir, "dotnet.exe", &mut dotnet_exes)?;
        if dotnet_exes.is_empty() {
            return Err(
                "组件「.NET Desktop Runtime」解压产物缺少核心 dotnet.exe，已中止入库并清理暂存目录"
                    .to_string(),
            );
        }
        for exe in &dotnet_exes {
            let info = inspect_authenticode_signature(exe).map_err(|e| {
                format!(
                    "核验 .NET 核心文件 {:?} 数字签名时出错，已中止入库：{e}",
                    exe
                )
            })?;
            let publisher_ok = info.trusted
                && info
                    .signer_organization
                    .as_deref()
                    .is_some_and(|org| org.trim().eq_ignore_ascii_case(MICROSOFT_PUBLISHER_ORG));
            if !publisher_ok {
                let actual_org = info
                    .signer_organization
                    .as_deref()
                    .or(info.signer_display_name.as_deref())
                    .unwrap_or("<无有效签名>");
                return Err(format!(
                    "安全拦截：.NET 解压产物 {:?} 未通过 {MICROSOFT_PUBLISHER_ORG:?} Authenticode 数字签名校验（trusted={}, 实际签名者={actual_org:?}），已中止入库并清理暂存目录",
                    exe.file_name().unwrap_or_default(),
                    info.trusted
                ));
            }
        }
        authenticode_verified = true;
        authenticode_publisher = Some(MICROSOFT_PUBLISHER_ORG.to_string());
    }

    // 4. 收集全部有效内容文件的 SHA-256 指纹并检查核心标志文件
    let files = collect_module_files_readonly(staged_content_dir)?;
    if files.is_empty() {
        return Err(format!(
            "组件「{}」拆解后未提取到任何有效运行库文件",
            entry.module_id.display_name()
        ));
    }

    for sentinel in &entry.key_sentinel_files {
        if !sentinel_matches_files(&files, entry.module_id, sentinel) {
            return Err(format!(
                "组件「{}」缺少核心标志文件 {:?}，已中止入库以防不完整或冒名包污染",
                entry.module_id.display_name(),
                sentinel
            ));
        }
    }

    if entry.module_id == RuntimeModuleId::LavFilters {
        let single_arch = (origin == RuntimeInstallOrigin::LocalImportVerified)
            .then(|| lav_single_asset_arch(entry, &source_package_sha256))
            .flatten();
        let arches = [PeArchitecture::X64, PeArchitecture::X86];
        for arch in arches
            .into_iter()
            .filter(|arch| single_arch.is_none_or(|a| a == *arch))
        {
            if !lav_arch_sentinels_present(&files, entry, arch) {
                return Err(format!(
                    "LAV Filters 缺少 {} 滤镜或配套 DLL，已中止入库",
                    arch.subdir()
                ));
            }
        }
        if let Some(arch) = single_arch {
            let installed = resolve_module_dir(vault, entry.module_id)?;
            if arches
                .iter()
                .any(|other| *other != arch && installed.join(other.subdir()).exists())
                || (arch == PeArchitecture::X86 && installed.join("LAVVideo.ax").exists())
            {
                return Err(
                    "单架构 LAV Filters 导入会覆盖另一架构，请在配件箱下载完整双架构配方"
                        .to_string(),
                );
            }
        }
    }

    // 5. 生成 `.galvault_receipt.json`
    let receipt = RuntimeModuleReceipt {
        module_id: entry.module_id,
        version: entry.version.clone(),
        installed_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        origin,
        source_package_sha256,
        authenticode_verified,
        authenticode_publisher,
        files,
    };

    let expected_state = evaluate_receipt_verification_state(entry, &receipt);
    super::rtp::validate_output(
        staged_content_dir,
        entry.module_id,
        &receipt.files,
        expected_state,
    )?;
    let receipt_json =
        serde_json::to_string_pretty(&receipt).map_err(|e| format!("序列化运行库回执失败：{e}"))?;
    if receipt_json.len() as u64 > super::MAX_RUNTIME_RECEIPT_BYTES {
        return Err(format!(
            "运行库回执大小 {} 字节超过上限 {} 字节，已中止安装",
            receipt_json.len(),
            super::MAX_RUNTIME_RECEIPT_BYTES
        ));
    }
    fs::write(staged_content_dir.join(RECEIPT_FILE_NAME), receipt_json)
        .map_err(|e| format!("写入运行库回执文件失败：{e}"))?;

    // 6. 先保留旧版，再迁入并复核正式目录，避免来源凭据降级或回执丢失。
    let target_dir = resolve_module_dir(vault, entry.module_id)?;
    if let Some(parent) = target_dir.parent() {
        ensure_no_reparse_points_under_root(vault.root(), parent)
            .map_err(|e| format!("安全拦截：运行库父目录包含重解析点：{e}"))?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建运行库父目录 {:?} 失败：{e}", parent))?;
    }

    let backup_dir = target_dir.with_file_name(format!(
        ".bak-{}-{}",
        module_slug(entry.module_id),
        Uuid::new_v4()
    ));

    // 正式目录复核时会重新读取文件清单，提前释放暂存清单。
    drop(receipt.files);
    // 先等已有核验读完，再独占沙盒槽，直到正式目录复核或回滚结束。
    let _write = manager.modules[&entry.module_id]
        .installed
        .write()
        .map_err(|_| "运行库组件上次切换异常，无法发布".to_string())?;
    let _publication = manager
        .coordinator
        .reserve_runtime_publication(extraction)?;
    commit_staged_directory(
        staged_content_dir,
        &target_dir,
        &backup_dir,
        |from, to| fs::rename(from, to),
        || {
            before_verify();
            let status = manager.verify_module_locked(vault, entry.module_id)?;
            match status.verification_state {
                RuntimeVerificationState::Corrupted => return Err("新目录内容或回执损坏".into()),
                RuntimeVerificationState::NotInstalled => return Err("未检测到已安装的组件".into()),
                RuntimeVerificationState::Verified | RuntimeVerificationState::UnverifiedLocal => {}
            }
            if status.verification_state != expected_state
                || status.installed_source_sha256.as_deref() != Some(&receipt.source_package_sha256)
            {
                return Err("新目录的来源校验结果或回执与本次安装不符".into());
            }
            Ok(status)
        },
    )
}

pub(super) fn commit_staged_directory(
    staged_content_dir: &Path,
    target_dir: &Path,
    backup_dir: &Path,
    rename: impl Fn(&Path, &Path) -> std::io::Result<()>,
    verify: impl FnOnce() -> Result<RuntimeModuleStatus, String>,
) -> Result<RuntimeModuleStatus, String> {
    let had_existing = match fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if is_reparse_point_meta(&meta) {
                return Err(format!(
                    "安全拦截：正式运行库目标目录 {:?} 为重解析点",
                    target_dir
                ));
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(format!(
                "检查正式运行库目标目录 {:?} 元数据失败：{e}",
                target_dir
            ));
        }
    };
    if had_existing {
        rename(target_dir, backup_dir)
            .map_err(|e| format!("备份旧版运行库目录 {:?} 失败：{e}", target_dir))?;
    }

    let restore = |reason: String| {
        if !had_existing {
            return reason;
        }
        match rename(backup_dir, target_dir) {
            Ok(()) => format!("{reason}，已恢复旧版运行库目录"),
            Err(err) => format!(
                "{reason}，恢复旧版运行库目录失败：{err}。旧备份路径：{}",
                backup_dir.display()
            ),
        }
    };
    rename(staged_content_dir, target_dir).map_err(|err| {
        restore(format!(
            "迁入正式运行库目录 {} 失败：{err}",
            target_dir.display()
        ))
    })?;

    let status = verify().map_err(|err| {
        let mut reason = format!("运行库目录 {} 完整性校验失败：{err}", target_dir.display());
        // 移回本次任务的暂存目录，由原有守卫清理，旧备份始终在暂存目录之外。
        if let Err(move_err) = rename(target_dir, staged_content_dir) {
            reason.push_str(&format!("，移走不合格的新目录失败：{move_err}"));
        }
        restore(reason)
    })?;

    if had_existing && let Err(err) = fs::remove_dir_all(backup_dir) {
        eprintln!(
            "警告：运行库已通过校验，但清理旧备份目录 {} 失败：{err}",
            backup_dir.display()
        );
    }
    Ok(status)
}

fn normalize_openal_soft_layout(staged_dir: &Path) -> Result<(), String> {
    let mut candidates = Vec::new();
    collect_files_by_name_ci(staged_dir, "soft_oal.dll", &mut candidates)?;
    for (source_dir, expected_arch) in [
        ("Win32", PeArchitecture::X86),
        ("Win64", PeArchitecture::X64),
    ] {
        let mut sources = candidates.iter().filter(|p| {
            p.parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name.eq_ignore_ascii_case(source_dir))
        });
        let src = sources
            .next()
            .ok_or_else(|| format!("OpenAL Soft 缺少 {source_dir}/soft_oal.dll"))?;
        if sources.next().is_some() {
            return Err(format!("OpenAL Soft 包含多份 {source_dir}/soft_oal.dll"));
        }
        let actual_arch = PeArchitecture::from_file(src)
            .map_err(|e| format!("OpenAL Soft {source_dir}/soft_oal.dll 的 PE 头无效：{e}"))?;
        if actual_arch != expected_arch {
            return Err(format!(
                "OpenAL Soft {source_dir}/soft_oal.dll 位数不匹配：需为 {}，实际为 {}",
                expected_arch.subdir(),
                actual_arch.subdir()
            ));
        }
        let target_dir = resolve_asset_extract_dir(staged_dir, Some(expected_arch.subdir()))?;
        fs::copy(src, target_dir.join("OpenAL32.dll"))
            .map_err(|e| format!("复制 OpenAL Soft {} DLL 失败：{e}", expected_arch.subdir()))?;
    }

    match fs::remove_file(staged_dir.join("OpenAL32.dll")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("清理根目录残留 OpenAL32.dll 失败：{e}")),
    }
    Ok(())
}

/// 只读核验单个组件的磁盘状态，绝不创建或修改任何文件。
pub(super) fn inspect_entry_readonly(
    vault: &VaultLayout,
    entry: &RuntimeModuleManifestEntry,
) -> Result<RuntimeModuleStatus, String> {
    inspect_entry_with_receipt_limit(vault, entry, super::MAX_RUNTIME_RECEIPT_BYTES)
}

pub(super) fn inspect_entry_with_receipt_limit(
    vault: &VaultLayout,
    entry: &RuntimeModuleManifestEntry,
    receipt_limit: u64,
) -> Result<RuntimeModuleStatus, String> {
    let module_dir = match resolve_module_dir(vault, entry.module_id) {
        Ok(dir) => dir,
        Err(_) => {
            return Ok(build_status_dto(
                entry,
                None,
                0,
                RuntimeVerificationState::Corrupted,
            ));
        }
    };

    match fs::symlink_metadata(&module_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(build_status_dto(
                entry,
                None,
                0,
                RuntimeVerificationState::NotInstalled,
            ));
        }
        Err(_) => {
            return Ok(build_status_dto(
                entry,
                None,
                0,
                RuntimeVerificationState::Corrupted,
            ));
        }
        Ok(meta) => {
            if is_reparse_point_meta(&meta) || !meta.is_dir() {
                return Ok(build_status_dto(
                    entry,
                    None,
                    0,
                    RuntimeVerificationState::Corrupted,
                ));
            }
        }
    }

    let receipt_path = module_dir.join(RECEIPT_FILE_NAME);
    let receipt_meta = match fs::symlink_metadata(&receipt_path) {
        Ok(m) => Some(m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => {
            return Ok(build_status_dto(
                entry,
                None,
                0,
                RuntimeVerificationState::Corrupted,
            ));
        }
    };
    if let Some(meta) = &receipt_meta
        && (is_reparse_point_meta(meta) || !meta.is_file())
    {
        return Ok(build_status_dto(
            entry,
            None,
            0,
            RuntimeVerificationState::Corrupted,
        ));
    }
    let has_receipt_file = receipt_meta.is_some();

    let disk_files = match collect_module_files_readonly(&module_dir) {
        Ok(files) => files,
        Err(_) => {
            return Ok(build_status_dto(
                entry,
                None,
                0,
                RuntimeVerificationState::Corrupted,
            ));
        }
    };

    if disk_files.is_empty() && !has_receipt_file {
        return Ok(build_status_dto(
            entry,
            None,
            0,
            RuntimeVerificationState::NotInstalled,
        ));
    }

    let total_bytes: u64 = disk_files.iter().map(|f| f.size_bytes).sum();
    let installed_status = |receipt, mut state| {
        if state != RuntimeVerificationState::Corrupted
            && super::rtp::validate_output(&module_dir, entry.module_id, &disk_files, state)
                .is_err()
        {
            state = RuntimeVerificationState::Corrupted;
        }
        let mut status = build_status_dto(entry, receipt, total_bytes, state);
        status.needs_dual_arch_upgrade = status.installed
            && entry.module_id == RuntimeModuleId::LavFilters
            && !lav_dual_arch_present(&disk_files, entry);
        status
    };

    if !has_receipt_file {
        // 目录非空但缺失回执文件：若全部标志文件存在且不含高危脚本则视为 UnverifiedLocal，否则视为 Corrupted
        let state = if module_sentinels_present(&disk_files, entry, None)
            && !contains_dangerous_script_files(&disk_files, entry.module_id)
        {
            RuntimeVerificationState::UnverifiedLocal
        } else {
            RuntimeVerificationState::Corrupted
        };
        return Ok(installed_status(None, state));
    }

    let raw_receipt = match galvault_core::read_string_limited(&receipt_path, receipt_limit) {
        Ok(s) => s,
        Err(_) => {
            return Ok(build_status_dto(
                entry,
                None,
                total_bytes,
                RuntimeVerificationState::Corrupted,
            ));
        }
    };

    let receipt: RuntimeModuleReceipt = match serde_json::from_str(&raw_receipt) {
        Ok(r) => r,
        Err(_) => {
            return Ok(build_status_dto(
                entry,
                None,
                total_bytes,
                RuntimeVerificationState::Corrupted,
            ));
        }
    };

    if receipt.module_id != entry.module_id || receipt.files.is_empty() {
        return Ok(build_status_dto(
            entry,
            Some(&receipt),
            total_bytes,
            RuntimeVerificationState::Corrupted,
        ));
    }

    // 核验磁盘实际文件列表与回执记录是否一一对应且每个文件 SHA-256 完全一致
    if !verify_files_against_receipt(&module_dir, &disk_files, &receipt, entry) {
        return Ok(build_status_dto(
            entry,
            Some(&receipt),
            total_bytes,
            RuntimeVerificationState::Corrupted,
        ));
    }

    let state = evaluate_receipt_verification_state(entry, &receipt);
    Ok(installed_status(Some(&receipt), state))
}

fn verify_files_against_receipt(
    module_dir: &Path,
    disk_files: &[RuntimeFileDigest],
    receipt: &RuntimeModuleReceipt,
    entry: &RuntimeModuleManifestEntry,
) -> bool {
    if disk_files.len() != receipt.files.len() {
        return false;
    }

    if contains_dangerous_script_files(disk_files, entry.module_id) {
        return false;
    }

    if !module_sentinels_present(disk_files, entry, Some(receipt)) {
        return false;
    }

    let mut expected_sorted = receipt.files.clone();
    expected_sorted.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));

    for (actual, expected) in disk_files.iter().zip(expected_sorted.iter()) {
        if validate_safe_relative_path(&expected.relative_path).is_err() {
            return false;
        }
        if ensure_child_path(module_dir, &module_dir.join(&expected.relative_path)).is_err() {
            return false;
        }
        if actual.relative_path != expected.relative_path
            || actual.size_bytes != expected.size_bytes
            || !actual.sha256.eq_ignore_ascii_case(&expected.sha256)
        {
            return false;
        }
    }

    true
}

fn lav_single_asset_arch(
    entry: &RuntimeModuleManifestEntry,
    source_sha256: &str,
) -> Option<PeArchitecture> {
    let matches = |sha: Option<&str>| {
        sha.is_some_and(|expected| expected.trim().eq_ignore_ascii_case(source_sha256.trim()))
    };
    if matches(entry.expected_sha256.as_deref()) {
        Some(PeArchitecture::X64)
    } else if entry.additional_assets.iter().any(|asset| {
        asset.extract_subdir.as_deref() == Some("x86") && matches(asset.expected_sha256.as_deref())
    }) {
        Some(PeArchitecture::X86)
    } else {
        None
    }
}

fn lav_arch_sentinels_present(
    files: &[RuntimeFileDigest],
    entry: &RuntimeModuleManifestEntry,
    arch: PeArchitecture,
) -> bool {
    entry
        .key_sentinel_files
        .iter()
        .map(String::as_str)
        .chain(["avcodec-lav-61.dll"])
        .all(|name| {
            let expected = format!("{}/{name}", arch.subdir());
            files
                .iter()
                .any(|file| file.relative_path.eq_ignore_ascii_case(&expected))
        })
}

fn module_sentinels_present(
    files: &[RuntimeFileDigest],
    entry: &RuntimeModuleManifestEntry,
    receipt: Option<&RuntimeModuleReceipt>,
) -> bool {
    if entry.module_id != RuntimeModuleId::LavFilters {
        return entry
            .key_sentinel_files
            .iter()
            .all(|sentinel| sentinel_matches_files(files, entry.module_id, sentinel));
    }

    let single_arch = receipt.and_then(|r| lav_single_asset_arch(entry, &r.source_package_sha256));
    // 旧版 x64 主包直接解压到模块根目录，仍按旧回执校验三枚滤镜。
    if (receipt.is_none() || single_arch == Some(PeArchitecture::X64))
        && entry.key_sentinel_files.iter().all(|name| {
            files
                .iter()
                .any(|file| file.relative_path.eq_ignore_ascii_case(name))
        })
        && !files.iter().any(|file| {
            file.relative_path.split_once('/').is_some_and(|(head, _)| {
                head.eq_ignore_ascii_case("x64") || head.eq_ignore_ascii_case("x86")
            })
        })
    {
        return true;
    }
    if let (Some(arch), Some(receipt)) = (single_arch, receipt)
        && receipt.origin == RuntimeInstallOrigin::LocalImportVerified
    {
        return lav_arch_sentinels_present(files, entry, arch);
    }
    lav_dual_arch_present(files, entry)
}

fn lav_dual_arch_present(files: &[RuntimeFileDigest], entry: &RuntimeModuleManifestEntry) -> bool {
    lav_arch_sentinels_present(files, entry, PeArchitecture::X64)
        && lav_arch_sentinels_present(files, entry, PeArchitecture::X86)
}

fn sentinel_matches_files(
    files: &[RuntimeFileDigest],
    module_id: RuntimeModuleId,
    sentinel: &str,
) -> bool {
    // Guest 直接从模块根目录读取 Locale Emulator 的三个必需文件。
    if module_id == RuntimeModuleId::LocaleEmulator {
        return files
            .iter()
            .any(|f| f.relative_path.eq_ignore_ascii_case(sentinel));
    }
    let norm_sentinel = sentinel.replace('\\', "/");
    // 兼容 7-Zip 官方安装包提取产出的 7z.exe 与 7z-extra 独立命令行包中的 7za.exe
    if norm_sentinel.eq_ignore_ascii_case("7z.exe") || norm_sentinel.eq_ignore_ascii_case("7za.exe")
    {
        return files.iter().any(|f| {
            let tail = f
                .relative_path
                .rsplit('/')
                .next()
                .unwrap_or(&f.relative_path);
            tail.eq_ignore_ascii_case("7z.exe") || tail.eq_ignore_ascii_case("7za.exe")
        });
    }
    if norm_sentinel.contains('/') {
        let suffix = format!("/{}", norm_sentinel.to_ascii_lowercase());
        files.iter().any(|f| {
            f.relative_path.eq_ignore_ascii_case(&norm_sentinel)
                || f.relative_path.to_ascii_lowercase().ends_with(&suffix)
        })
    } else {
        files.iter().any(|f| {
            let tail = f
                .relative_path
                .rsplit('/')
                .next()
                .unwrap_or(&f.relative_path);
            tail.eq_ignore_ascii_case(&norm_sentinel)
        })
    }
}

pub(super) struct TempPathGuard<'a> {
    path: PathBuf,
    is_dir: bool,
    lease: Option<&'a SandboxLease>,
}

impl<'a> TempPathGuard<'a> {
    pub(super) fn file(path: PathBuf) -> Self {
        Self {
            path,
            is_dir: false,
            lease: None,
        }
    }

    pub(super) fn job(path: PathBuf, lease: Option<&'a SandboxLease>) -> Self {
        Self {
            path,
            is_dir: true,
            lease,
        }
    }
}

impl Drop for TempPathGuard<'_> {
    fn drop(&mut self) {
        if self.is_dir {
            let path = std::mem::take(&mut self.path);
            let cleanup = move || {
                if let Err(err) = fs::remove_dir_all(&path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    eprintln!("清理运行库暂存目录 {path:?} 失败：{err}");
                }
            };
            if let Some(lease) = self.lease {
                lease.cleanup_after_stop(cleanup);
            } else {
                cleanup();
            }
        } else if let Err(err) = fs::remove_file(&self.path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("清理运行库临时文件「{}」失败：{err}", self.path.display());
        }
    }
}

pub(super) struct StagingRootCleanupGuard<'a> {
    vault: &'a VaultLayout,
    lease: Option<&'a SandboxLease>,
}

impl<'a> StagingRootCleanupGuard<'a> {
    pub(super) fn new(vault: &'a VaultLayout, lease: Option<&'a SandboxLease>) -> Self {
        Self { vault, lease }
    }
}

impl Drop for StagingRootCleanupGuard<'_> {
    fn drop(&mut self) {
        if let Some(lease) = self.lease {
            let vault = self.vault.clone();
            lease.cleanup_after_stop(move || cleanup_empty_staging_root(&vault));
        } else {
            cleanup_empty_staging_root(self.vault);
        }
    }
}
