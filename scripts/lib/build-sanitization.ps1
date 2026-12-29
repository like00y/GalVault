# 两个正式构建入口共用同一组路径，避免编译和自检的范围不一致。
function Resolve-BuildDirectory {
    param([Parameter(Mandatory)][string]$Directory)

    # 以调用处为基准，允许尚未创建、含空格或方括号的目录。
    $Full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Directory)
    $Full = [IO.Path]::GetFullPath($Full)
    if ($Full.Length -gt [IO.Path]::GetPathRoot($Full).Length) {
        $Full = $Full.TrimEnd('\', '/')
    }
    return $Full
}

function Get-BuildTargetDir {
    param([Parameter(Mandatory)][string]$RepoRoot)
    if ([string]::IsNullOrWhiteSpace($env:CARGO_TARGET_DIR)) {
        return Resolve-BuildDirectory (Join-Path $RepoRoot 'target')
    }
    return Resolve-BuildDirectory $env:CARGO_TARGET_DIR
}

function Get-BuildCargoHome {
    if ([string]::IsNullOrWhiteSpace($env:CARGO_HOME)) {
        return Resolve-BuildDirectory (Join-Path $HOME '.cargo')
    }
    return Resolve-BuildDirectory $env:CARGO_HOME
}

function Invoke-WithBuildDirectories {
    param(
        [Parameter(Mandatory)][string]$RepoRoot,
        [Parameter(Mandatory)][string]$WorkingDir,
        [Parameter(Mandatory)][scriptblock]$Build
    )

    $OriginalHome = $env:CARGO_HOME
    $OriginalTarget = $env:CARGO_TARGET_DIR
    $CargoHome = Get-BuildCargoHome
    $TargetDir = Get-BuildTargetDir -RepoRoot $RepoRoot
    Push-Location -LiteralPath $WorkingDir
    try {
        # 先固定调用目录下的绝对路径，再传给 Cargo、Tauri 及其前置钩子。
        $env:CARGO_HOME = $CargoHome
        $env:CARGO_TARGET_DIR = $TargetDir
        & $Build
    }
    finally {
        $env:CARGO_HOME = $OriginalHome
        $env:CARGO_TARGET_DIR = $OriginalTarget
        Pop-Location
    }
}

function Assert-BundleArguments {
    param([string[]]$TauriArgs)

    # 只接收不改变构建位置的打包选项，禁止向 Cargo 透传额外参数。
    $BundleValues = '(?:msi|nsis|updater)(?:,(?:msi|nsis|updater))*'
    $ReadingBundles = $false
    foreach ($Arg in $TauriArgs) {
        if ($ReadingBundles -and $Arg -cmatch "^$BundleValues\z") { continue }
        $ReadingBundles = $Arg -cin @('-b', '--bundles')
        if ($ReadingBundles -or $Arg -cmatch "^(-b|--bundles)=$BundleValues\z") { continue }
        if ($Arg -cin @('--verbose', '--no-sign', '--ci', '--no-bundle') -or $Arg -cmatch '^-v+\z') { continue }
        throw "正式打包不支持参数「$Arg」。仅允许 --bundles（-b）、--verbose（-v）、--no-sign、--ci、--no-bundle，禁止更改构建目标、配置或输出路径。"
    }
}

function Get-BuildPathMap {
    param([Parameter(Mandatory)][string]$RepoRoot)

    $CargoHome = Get-BuildCargoHome
    $TargetDir = Get-BuildTargetDir -RepoRoot $RepoRoot
    $RustSysroot = & rustc --print sysroot
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($RustSysroot)) {
        throw '无法获取 Rust 工具链根目录，已停止构建。'
    }

    # rustc 优先采用最后匹配的规则，按通用到具体排列。目录重合时保留后者。
    $Roots = [ordered]@{
        '/user' = $env:USERPROFILE
        '/cargo' = $CargoHome
        '/rust' = $RustSysroot
        '/galvault' = $RepoRoot
    }
    # 默认 target 已被仓库根覆盖，自定义输出目录单独映射并参与扫描。
    if ($TargetDir -ne (Resolve-BuildDirectory (Join-Path $RepoRoot 'target'))) {
        $Roots['/target'] = $TargetDir
    }
    $PathMap = [ordered]@{}
    foreach ($Alias in $Roots.Keys) {
        if ([string]::IsNullOrWhiteSpace($Roots[$Alias])) { continue }
        $Prefix = Resolve-BuildDirectory $Roots[$Alias]
        $PathMap.Remove($Prefix)
        $PathMap[$Prefix] = $Alias
    }
    $SortedMap = [ordered]@{}
    foreach ($Prefix in $PathMap.Keys | Sort-Object -Property Length) {
        $SortedMap[$Prefix] = $PathMap[$Prefix]
    }
    return $SortedMap
}

function Invoke-WithBuildRustFlags {
    param(
        [Parameter(Mandatory)][System.Collections.IDictionary]$PathMap,
        [string[]]$ExtraFlags = @(),
        [Parameter(Mandatory)][scriptblock]$Build
    )

    $Flags = @($ExtraFlags)
    foreach ($Prefix in $PathMap.Keys) {
        $Variants = @($Prefix)
        if ($Prefix -match '^[a-z]:') {
            $Variants = @(
                $Prefix.Substring(0, 1).ToUpperInvariant() + $Prefix.Substring(1)
                $Prefix.Substring(0, 1).ToLowerInvariant() + $Prefix.Substring(1)
            )
        }
        foreach ($Variant in $Variants) {
            foreach ($Source in @($Variant, $Variant.Replace('\', '/')) | Select-Object -Unique) {
                $Flags += "--remap-path-prefix=$Source=$($PathMap[$Prefix])"
            }
        }
    }

    $OriginalRustFlags = $env:RUSTFLAGS
    $OriginalEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
    try {
        # 单元分隔符保留路径中的空格。Cargo 将编译参数计入指纹，规则变更会自动重编。
        $env:RUSTFLAGS = $null
        $env:CARGO_ENCODED_RUSTFLAGS = $Flags -join [char]0x1F
        & $Build
    }
    finally {
        $env:CARGO_ENCODED_RUSTFLAGS = $OriginalEncodedFlags
        $env:RUSTFLAGS = $OriginalRustFlags
    }
}

function Assert-BinaryNoLocalPathLeak {
    param(
        [Parameter(Mandatory)][string]$BinaryPath,
        [Parameter(Mandatory)][System.Collections.IDictionary]$PathMap
    )

    if (-not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        throw "未找到预期构建产物：$([IO.Path]::GetFileName($BinaryPath))"
    }
    $Bytes = [IO.File]::ReadAllBytes($BinaryPath)
    $Name = [IO.Path]::GetFileName($BinaryPath)
    if ($Bytes.Length -eq 0) { throw "构建产物为空，无法检查路径：$Name" }

    # 同时检查有损 ASCII 路径。UTF-16LE 字符串在二进制中可能从奇数字节开始。
    foreach ($Encoding in @([Text.Encoding]::ASCII, [Text.Encoding]::UTF8, [Text.Encoding]::Unicode)) {
        for ($Offset = 0; $Offset -lt $Encoding.GetByteCount('A'); $Offset++) {
            $Text = $Encoding.GetString($Bytes, $Offset, $Bytes.Length - $Offset).Replace('/', '\')
            foreach ($Prefix in $PathMap.Keys) {
                $Needle = $Encoding.GetString($Encoding.GetBytes($Prefix))
                $Escaped = $Needle.Replace('\', '\\')
                if ($Text.IndexOf($Needle, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
                    $Text.IndexOf($Escaped, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    throw "发现本机路径泄露：$Name 包含应映射为 $($PathMap[$Prefix]) 的路径（$($Encoding.WebName)）。"
                }
            }
        }
    }
    Write-Host "[GalVault] $Name 本机路径自检通过，$($PathMap.Count) 个目录均为零命中（ASCII、UTF-8、UTF-16LE）。" -ForegroundColor Green
}

function Assert-GuestResource {
    param(
        [Parameter(Mandatory)][string]$GuestBinary,
        [Parameter(Mandatory)][string]$Resource,
        [Parameter(Mandatory)][System.Collections.IDictionary]$PathMap
    )

    foreach ($File in @($GuestBinary, $Resource)) {
        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
            throw '缺少守护程序编译产物或内嵌资源，已停止打包。'
        }
    }
    $Expected = (Get-FileHash -LiteralPath $GuestBinary -Algorithm SHA256 -ErrorAction Stop).Hash
    $Actual = (Get-FileHash -LiteralPath $Resource -Algorithm SHA256 -ErrorAction Stop).Hash
    if (-not $Expected -or $Actual -ne $Expected) {
        throw '内嵌守护程序与编译产物 SHA-256 不一致，已停止打包。'
    }
    Assert-BinaryNoLocalPathLeak -BinaryPath $Resource -PathMap $PathMap
    Write-Host '[GalVault] 内嵌守护程序 SHA-256 一致。' -ForegroundColor Green
}

function Format-BuildLog {
    param([string]$Line, [System.Collections.IDictionary]$PathMap)
    foreach ($Prefix in $PathMap.Keys | Sort-Object -Property Length -Descending) {
        $Pattern = [regex]::Escape($Prefix).Replace('\\', '[\\/]+')
        $Line = $Line -replace $Pattern, $PathMap[$Prefix]
    }
    return $Line
}
