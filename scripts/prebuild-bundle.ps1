<#
.SYNOPSIS
    Tauri 2 正式打包前置构建钩子（由 tauri.conf.json beforeBuildCommand 自动触发）。

.DESCRIPTION
    1. 调用 scripts/build-guest-agent.ps1 以 +crt-static 与 WINDOWS_GUI 编译最新沙盒守护程序，
       并自动同步至 apps/host-app/src-tauri/resources/galvault-guest-agent.exe 供安装包内置封装；
    2. 执行前端 TypeScript 类型检查与 Vite 生产环境静态资源打包。
#>
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'lib\build-sanitization.ps1')
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$GuestAgentBuildScript = Join-Path $PSScriptRoot "build-guest-agent.ps1"
$TauriResourcesDir = Join-Path $RepoRoot "apps\host-app\src-tauri\resources"
$HostAppDir = Join-Path $RepoRoot "apps\host-app"

Write-Host "[GalVault Bundle] 步骤 1/2：构建并内置零黑框静态守护程序 galvault-guest-agent.exe..." -ForegroundColor Cyan
& $GuestAgentBuildScript -CopyToDir $TauriResourcesDir

$BundledAgent = Join-Path $TauriResourcesDir "galvault-guest-agent.exe"
$TargetDir = Get-BuildTargetDir -RepoRoot $RepoRoot
$GuestBinary = Join-Path $TargetDir 'x86_64-pc-windows-msvc\release\galvault-guest-agent.exe'
$PathMap = Get-BuildPathMap -RepoRoot $RepoRoot
Assert-GuestResource -GuestBinary $GuestBinary -Resource $BundledAgent -PathMap $PathMap

Write-Host "[GalVault Bundle] 步骤 2/2：执行宿主机前端 TypeScript 校验与 Vite 生产构建..." -ForegroundColor Cyan
Push-Location -LiteralPath $HostAppDir
try {
    & npm.cmd run build --loglevel=error
    if ($LASTEXITCODE -ne 0) {
        throw "前端构建失败，退出码：$LASTEXITCODE"
    }
}
finally {
    Pop-Location
}

Write-Host "[GalVault Bundle] 前置构建与资源封装准备完成。" -ForegroundColor Green
