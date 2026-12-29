<#
    仅测试构建辅助函数与脚本语法，不启动打包或运行产物。
#>
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Scripts = Join-Path $Root 'scripts'
. (Join-Path $Scripts 'lib\build-sanitization.ps1')

function Assert-BuildTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

function Assert-BuildRejection {
    param([scriptblock]$Action, [string]$Reason)
    try { & $Action }
    catch {
        if ($_.Exception.Message.Contains($Reason)) { return }
        throw
    }
    throw "没有按预期拒绝：$Reason"
}

function Test-RelativeBuildPaths {
    $env:CARGO_HOME = '.\临时\..\缓存 [1]\'
    $env:CARGO_TARGET_DIR = '.\临时\..\目标 [2]\'
    $HomeDir = Join-Path $Root '缓存 [1]'
    $OutputDir = Join-Path $Root '目标 [2]'
    $BeforeFlags = $env:CARGO_ENCODED_RUSTFLAGS
    Invoke-WithBuildDirectories -RepoRoot $Root -WorkingDir $Scripts -Build {
        Assert-BuildTest ($env:CARGO_HOME -eq $HomeDir -and $env:CARGO_TARGET_DIR -eq $OutputDir) '切换目录改变了相对路径'
        $Map = Get-BuildPathMap -RepoRoot $Root
        Assert-BuildTest ($Map[$HomeDir] -eq '/cargo' -and $Map[$OutputDir] -eq '/target') '缺少自定义路径'
        $Keys = @($Map.Keys)
        for ($Index = 1; $Index -lt $Keys.Count; $Index++) {
            Assert-BuildTest ($Keys[$Index - 1].Length -le $Keys[$Index].Length) '重映射规则顺序错误'
        }
        Invoke-WithBuildRustFlags -PathMap $Map -Build {
            $Flags = $env:CARGO_ENCODED_RUSTFLAGS -split [char]31
            foreach ($Prefix in $Map.Keys) {
                foreach ($Variant in @($Prefix, $Prefix.Replace('\', '/'))) {
                    Assert-BuildTest ($Flags -ccontains "--remap-path-prefix=$Variant=$($Map[$Prefix])") '缺少完整重映射规则'
                }
            }
        }
        $Log = Format-BuildLog -Line "$HomeDir $($OutputDir.Replace('\','\\')) $($Root.Replace('\','/'))" -PathMap $Map
        Assert-BuildTest ($Log -ceq '/cargo /target /galvault') '控制台仍显示本机路径'
    }
    Assert-BuildTest ($env:CARGO_HOME -eq '.\临时\..\缓存 [1]\' -and $env:CARGO_TARGET_DIR -eq '.\临时\..\目标 [2]\') '环境变量未还原'
    Assert-BuildTest ($env:CARGO_ENCODED_RUSTFLAGS -eq $BeforeFlags) '编译参数未还原'
}

function Test-PathLeaksAndResourceHash {
    $Map = [ordered]@{
        'C:\User A' = '/user'
        'C:\缓存目录' = '/cargo'
        'C:\工具链' = '/rust'
        'C:\Project' = '/galvault'
        'C:\自定义 [目标]' = '/target'
    }
    $Binary = Join-Path $TestDir '编译 [1].bin'
    $Resource = Join-Path $TestDir '资源 [2].bin'
    foreach ($Prefix in $Map.Keys) {
        foreach ($Variant in @($Prefix.ToLowerInvariant(), $Prefix.Replace('\','/'), $Prefix.Replace('\','\\'))) {
            foreach ($Encoding in @([Text.Encoding]::ASCII, [Text.Encoding]::UTF8, [Text.Encoding]::Unicode)) {
                foreach ($Offset in 0, 1) {
                    $Bytes = [byte[]]::new($Offset) + $Encoding.GetBytes($Variant)
                    [IO.File]::WriteAllBytes($Binary, $Bytes)
                    Assert-BuildRejection { Assert-BinaryNoLocalPathLeak -BinaryPath $Binary -PathMap $Map } '路径泄露'
                }
            }
        }
    }
    Copy-Item -LiteralPath $Binary -Destination $Resource
    Assert-BuildRejection { Assert-GuestResource -GuestBinary $Binary -Resource $Resource -PathMap $Map } '路径泄露'
    [IO.File]::WriteAllBytes($Binary, [byte[]](1,2,3))
    [IO.File]::WriteAllBytes($Resource, [byte[]](1,2,4))
    Assert-BuildRejection { Assert-GuestResource -GuestBinary $Binary -Resource $Resource -PathMap $Map } 'SHA-256'
    Copy-Item -LiteralPath $Binary -Destination $Resource -Force
    Assert-GuestResource -GuestBinary $Binary -Resource $Resource -PathMap $Map
}

function Test-BuildScriptPaths {
    foreach ($File in Get-ChildItem -LiteralPath $Scripts -Filter '*.ps1' -File -Recurse) {
        $ParseErrors = $null
        $Ast = [System.Management.Automation.Language.Parser]::ParseFile($File.FullName, [ref]$null, [ref]$ParseErrors)
        Assert-BuildTest ($ParseErrors.Count -eq 0) "$($File.Name) 脚本语法错误"
        if ($File.Name -ne 'prebuild-bundle.ps1') { continue }
        $Commands = $Ast.FindAll({
            param($Node)
            $Node -is [System.Management.Automation.Language.CommandAst] -and
                $Node.GetCommandName() -in @('Test-Path','Get-Item','Copy-Item','New-Item','Resolve-Path','Push-Location')
        }, $true)
        foreach ($Command in $Commands) {
            Assert-BuildTest ($Command.CommandElements.ParameterName -contains 'LiteralPath') '预构建路径未使用 LiteralPath'
        }
    }
}

$BeforeHome = $env:CARGO_HOME
$BeforeTarget = $env:CARGO_TARGET_DIR
$TestDir = Join-Path $Root ("target\test-build-[{0}]" -f [guid]::NewGuid())
Push-Location -LiteralPath $Root
try {
    [IO.Directory]::CreateDirectory($TestDir) | Out-Null
    Test-RelativeBuildPaths
    Test-PathLeaksAndResourceHash
    Test-BuildScriptPaths
    Write-Host '构建路径、泄露扫描、内嵌资源和脚本语法测试通过。'
}
finally {
    $env:CARGO_HOME = $BeforeHome
    $env:CARGO_TARGET_DIR = $BeforeTarget
    Pop-Location
    foreach ($Name in '编译 [1].bin','资源 [2].bin') {
        $Path = Join-Path $TestDir $Name
        if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path }
    }
    [IO.Directory]::Delete($TestDir)
}
