# 宿主机沿用 Tauri 默认构建配置，仅注入路径重映射参数。
# 前置钩子只为守护程序注入 -C target-feature=+crt-static，实现零动态 CRT 依赖。
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\build-sanitization.ps1')

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$HostAppDir = Join-Path $RepoRoot 'apps\host-app'
$TauriCmd = Join-Path $HostAppDir 'node_modules\.bin\tauri.cmd'
$TauriArgs = $args
Assert-BundleArguments -TauriArgs $TauriArgs
if (-not [string]::IsNullOrWhiteSpace($env:CARGO_BUILD_TARGET)) {
    throw '正式打包不支持 CARGO_BUILD_TARGET，请清除此变量后重试，以免自检目录与实际产物不一致。'
}
if (-not (Test-Path -LiteralPath $TauriCmd -PathType Leaf)) {
    throw '未找到本地 Tauri 命令，请先在 apps/host-app 运行 npm.cmd ci。'
}

Invoke-WithBuildDirectories -RepoRoot $RepoRoot -WorkingDir $HostAppDir -Build {
    $TargetDir = $env:CARGO_TARGET_DIR
    $PathMap = Get-BuildPathMap -RepoRoot $RepoRoot
    Invoke-WithBuildRustFlags -PathMap $PathMap -Build {
        # PowerShell 5.1 会将原生命令的标准错误包装成错误记录，按进程退出码判断构建结果。
        $PreviousPreference = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            & $TauriCmd build @TauriArgs 2>&1 | ForEach-Object {
                Write-Host (Format-BuildLog -Line "$_" -PathMap $PathMap)
            }
        }
        finally {
            $ErrorActionPreference = $PreviousPreference
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Tauri 打包失败，退出码：$LASTEXITCODE"
        }
    }

    $HostBinary = Join-Path $TargetDir 'release\galvault-host.exe'
    $GuestBinary = Join-Path $TargetDir 'x86_64-pc-windows-msvc\release\galvault-guest-agent.exe'
    Assert-BinaryNoLocalPathLeak -BinaryPath $HostBinary -PathMap $PathMap
    Assert-BinaryNoLocalPathLeak -BinaryPath $GuestBinary -PathMap $PathMap
    $Resource = Join-Path $HostAppDir 'src-tauri\resources\galvault-guest-agent.exe'
    Assert-GuestResource -GuestBinary $GuestBinary -Resource $Resource -PathMap $PathMap
}
