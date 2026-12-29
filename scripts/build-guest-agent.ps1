<#
.SYNOPSIS
    构建零外部依赖、零黑框的沙盒守护程序 galvault-guest-agent.exe（强制静态 CRT 链接）。

.DESCRIPTION
    严格遵循 ADR-0002 决策二：
    1. 守护程序通过 -C target-feature=+crt-static 实现零动态 CRT 依赖。宿主机沿用 Tauri 默认构建配置，仅注入路径重映射参数；
    2. 编译 x86_64-pc-windows-msvc Release 单文件产物，校验 PE GUI 子系统、静态 CRT 和本机路径；
    3. 可选通过 -CopyToDir 将编译出的静态单文件同步复制至指定 RuntimePack 目录。
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$CopyToDir = ""
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\build-sanitization.ps1')

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$TargetTriple = "x86_64-pc-windows-msvc"
if (-not [string]::IsNullOrWhiteSpace($CopyToDir)) {
    $CopyToDir = Resolve-BuildDirectory $CopyToDir
}

Invoke-WithBuildDirectories -RepoRoot $RepoRoot -WorkingDir $RepoRoot -Build {
    $BinaryPath = Join-Path $env:CARGO_TARGET_DIR "$TargetTriple\release\galvault-guest-agent.exe"
    $PathMap = Get-BuildPathMap -RepoRoot $RepoRoot
    Write-Host "[GalVault] 正在以静态 CRT (+crt-static) 构建 galvault-guest-agent ($TargetTriple, Release)..." -ForegroundColor Cyan

    Invoke-WithBuildRustFlags -PathMap $PathMap -ExtraFlags '-C', 'target-feature=+crt-static' -Build {
        cargo build --locked --quiet --release -p galvault-guest-agent --target $TargetTriple --target-dir $env:CARGO_TARGET_DIR
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build 构建失败，退出码：$LASTEXITCODE"
        }
    }

    if (-not (Test-Path -LiteralPath $BinaryPath)) {
        throw "未找到预期构建产物 galvault-guest-agent.exe"
    }

    # 快速自检 PE Subsystem（2 = WINDOWS_GUI）与动态 CRT 字符串零残留
    $Bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    $PeOffset = [System.BitConverter]::ToInt32($Bytes, 0x3C)
    $Subsystem = [System.BitConverter]::ToUInt16($Bytes, $PeOffset + 24 + 68)
    if ($Subsystem -ne 2) {
        throw "PE 子系统校验失败：期望 IMAGE_SUBSYSTEM_WINDOWS_GUI (2)，实际为 $Subsystem"
    }

    $AsciiText = [System.Text.Encoding]::ASCII.GetString($Bytes)
    foreach ($Library in @('VCRUNTIME140', 'api-ms-win-crt-', 'ucrtbase.dll')) {
        if ($AsciiText.IndexOf($Library, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "静态 CRT 校验失败：产物中检出 $Library 引用。"
        }
    }

    Assert-BinaryNoLocalPathLeak -BinaryPath $BinaryPath -PathMap $PathMap
    $FileInfo = Get-Item -LiteralPath $BinaryPath
    $SizeKB = [Math]::Round($FileInfo.Length / 1KB, 1)
    $Sha256 = (Get-FileHash -LiteralPath $BinaryPath -Algorithm SHA256).Hash

    Write-Host "[GalVault] 静态单文件构建与零黑框/零动态CRT自检通过：" -ForegroundColor Green
    Write-Host "  - 输出文件 : $($FileInfo.Name)"
    Write-Host "  - 文件大小 : $SizeKB KB ($($FileInfo.Length) 字节)"
    Write-Host "  - 子系统   : WINDOWS_GUI (Subsystem=2, 零控制台黑框)"
    Write-Host "  - SHA-256  : $Sha256"

    if (-not [string]::IsNullOrWhiteSpace($CopyToDir)) {
        [IO.Directory]::CreateDirectory($CopyToDir) | Out-Null
        $DestFile = Join-Path $CopyToDir "galvault-guest-agent.exe"
        Copy-Item -LiteralPath $BinaryPath -Destination $DestFile -Force
        if ((Get-FileHash -LiteralPath $DestFile -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Sha256) {
            throw '守护程序复制后 SHA-256 不一致，已停止构建。'
        }
    }
}
