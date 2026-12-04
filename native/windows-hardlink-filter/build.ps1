param(
    [Parameter(Mandatory)][string]$CompilerRoot,
    [Parameter(Mandatory)][string]$WdkRoot,
    [Parameter(Mandatory)][string]$SdkRoot,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$KitVersion = '10.0.26100.0',
    [switch]$PackageSymbols
)

$ErrorActionPreference = 'Stop'
$out = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
$compiler = Join-Path $CompilerRoot 'bin\Hostx64\x64\cl.exe'
$linker = Join-Path $CompilerRoot 'bin\Hostx64\x64\link.exe'
$compilerInclude = Join-Path $CompilerRoot 'include'
$kitInclude = Join-Path $SdkRoot "Include\$KitVersion"
$kitLib = Join-Path $SdkRoot "Lib\$KitVersion"
$kernelInclude = Join-Path $WdkRoot "Include\$KitVersion\km"
$kernelLib = Join-Path $WdkRoot "Lib\$KitVersion\km\x64"

foreach ($required in @($compiler, $linker, "$kernelInclude\fltKernel.h", "$kernelLib\FltMgr.lib",
        "$kitInclude\shared\ntdef.h", "$kitInclude\ucrt\ctype.h")) {
    if (!(Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Missing x64 build input: $required"
    }
}

$common = @('/nologo', '/TC', '/std:c11', '/O2', '/W4', '/WX', '/external:W0',
    "/external:I$compilerInclude", "/external:I$kitInclude\shared", "/external:I$kitInclude\ucrt")
$driverObj = Join-Path $out 'hardlink_filter.obj'
$guardObj = Join-Path $out 'project_guard.obj'
$driverName = if ($PackageSymbols) { 'HermesProjectGuard' } else { 'HermesHardlinkLab' }
$driverImage = Join-Path $out "$driverName.sys"
$driverFlags = @('/kernel', '/GS', '/Zl', '/D_AMD64_', '/DNTDDI_VERSION=0x0A000010',
    '/D_WIN32_WINNT=0x0A00', "/external:I$kernelInclude", '/c')
if ($PackageSymbols) { $driverFlags += @('/Z7','/DHERMES_REQUIRE_PROJECT_GUARD') }
& $compiler @common @driverFlags "/Fo$driverObj" (Join-Path $PSScriptRoot 'hardlink_filter.c')
if ($LASTEXITCODE -ne 0) { throw 'Minifilter compilation failed' }
& $compiler @common @driverFlags "/Fo$guardObj" (Join-Path $PSScriptRoot 'project_guard.c')
if ($LASTEXITCODE -ne 0) { throw 'Project guard compilation failed' }

$driverLink = @('/NOLOGO', '/MACHINE:X64', '/DRIVER', '/SUBSYSTEM:NATIVE', '/ENTRY:GsDriverEntry',
    '/NODEFAULTLIB', '/BREPRO', '/DYNAMICBASE', '/NXCOMPAT', '/INTEGRITYCHECK',
    "/OUT:$driverImage", "/LIBPATH:$kernelLib", $driverObj, $guardObj, 'FltMgr.lib', 'ntoskrnl.lib',
    'BufferOverflowFastFailK.lib')
if ($PackageSymbols) {
    $driverLink += @('/DEBUG:FULL', '/OPT:REF', '/OPT:ICF', "/PDB:$out\HermesProjectGuard.private.pdb",
        '/PDBALTPATH:HermesProjectGuard.pdb', "/PDBSTRIPPED:$out\HermesProjectGuard.pdb")
}
& $linker @driverLink
if ($LASTEXITCODE -ne 0) { throw 'Minifilter link failed' }

$policyObj = Join-Path $out 'test_policy.obj'
$policyTest = Join-Path $out 'test_policy.exe'
& $compiler @common /MT /c "/Fo$policyObj" (Join-Path $PSScriptRoot 'test_policy.c')
if ($LASTEXITCODE -ne 0) { throw 'Policy test compilation failed' }

$policyLink = @('/NOLOGO', '/MACHINE:X64', '/SUBSYSTEM:CONSOLE', "/OUT:$policyTest",
    "/LIBPATH:$CompilerRoot\lib\x64", "/LIBPATH:$kitLib\ucrt\x64",
    "/LIBPATH:$kitLib\um\x64", $policyObj)
& $linker @policyLink
if ($LASTEXITCODE -ne 0) { throw 'Policy test link failed' }

& $policyTest
if ($LASTEXITCODE -ne 0) { throw 'Policy test failed' }

if ($PackageSymbols) {
    $sources = [ordered]@{}
    foreach ($leaf in @('hardlink_filter.c','hardlink_policy.h','project_guard.c','project_guard.h','build.ps1')) {
        $sources[$leaf] = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $leaf) -Algorithm SHA256).Hash
    }
    $artifacts = [ordered]@{}
    foreach ($leaf in @('HermesProjectGuard.sys','HermesProjectGuard.pdb')) {
        $artifacts[$leaf] = (Get-FileHash -LiteralPath (Join-Path $out $leaf) -Algorithm SHA256).Hash
    }
    [ordered]@{ sources = $sources; artifacts = $artifacts } | ConvertTo-Json -Depth 3 |
        Set-Content -LiteralPath (Join-Path $out 'project-guard-build.json') -Encoding utf8
}

Get-FileHash -LiteralPath $driverImage -Algorithm SHA256
