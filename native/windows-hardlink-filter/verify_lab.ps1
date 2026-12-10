param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Z]$')][string]$GuardedDrive,
    [Parameter(Mandatory)][guid]$GuardedVolume,
    [Parameter(Mandatory)][ValidatePattern('^[A-Z]$')][string]$ControlDrive,
    [Parameter(Mandatory)][guid]$ControlVolume
)

$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
if ($computer.Manufacturer -notmatch 'VMware|Microsoft Corporation' -or
    $computer.Model -notmatch 'Virtual Machine|VMware') {
    throw 'The verification requires an isolated Windows VM'
}
if ($GuardedDrive -eq $ControlDrive -or $GuardedVolume -eq $ControlVolume) {
    throw 'The guarded and control volumes must be distinct'
}

function Get-LabRoot([string]$Drive, [guid]$Volume) {
    $partition = Get-Partition -DriveLetter $Drive -ErrorAction Stop
    $volumePath = '\\?\Volume{' + $Volume.ToString() + '}\'
    if ($partition.IsBoot -or $partition.IsSystem -or $partition.AccessPaths -notcontains $volumePath) {
        throw 'Drive is a boot/system partition or does not match the confirmed lab volume'
    }
    $root = "${Drive}:\"
    if ([IO.DriveInfo]::new($root).DriveFormat -ne 'NTFS') { throw 'Both lab volumes must use NTFS' }
    return $root
}

$guardedRoot = Get-LabRoot $GuardedDrive $GuardedVolume
$controlRoot = Get-LabRoot $ControlDrive $ControlVolume
$fltmc = Join-Path $env:SystemRoot 'System32\fltmc.exe'
$guardedInstances = & $fltmc instances -v "${GuardedDrive}:"
if ($LASTEXITCODE -ne 0 -or !($guardedInstances | Select-String -Quiet '^\s*HermesHardlinkLab\s')) {
    throw 'Loaded filter instance missing from guarded volume'
}
$controlInstances = & $fltmc instances -v "${ControlDrive}:"
if ($LASTEXITCODE -ne 0 -or ($controlInstances | Select-String -Quiet '^\s*HermesHardlinkLab\s')) {
    throw 'Could not verify an unguarded control volume'
}

Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class HermesHardlinkLabProbe {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLink(string link, string existing, System.IntPtr reserved);
    public static int TryLink(string link, string existing) {
        return CreateHardLink(link, existing, System.IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
    }
}
'@

function Test-LabVolume([string]$Root, [int]$ExpectedLinkError) {
    $fixture = Join-Path $Root ("hermes-hardlink-" + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $fixture
    $source = Join-Path $fixture 'source.txt'
    $second = Join-Path $fixture 'second.txt'
    $written = Join-Path $fixture 'written.txt'
    $renamed = Join-Path $fixture 'renamed.txt'
    try {
        [IO.File]::WriteAllText($source, 'hermes lab fixture')
        $actual = [HermesHardlinkLabProbe]::TryLink($second, $source)
        if ($actual -ne $ExpectedLinkError -or [IO.File]::Exists($second) -ne ($ExpectedLinkError -eq 0)) {
            throw "Unexpected same-directory link result: $actual"
        }
        if ([IO.File]::ReadAllText($source) -cne 'hermes lab fixture') { throw 'Source bytes changed' }

        Push-Location -LiteralPath $fixture
        try {
            & (Join-Path $env:SystemRoot 'System32\cmd.exe') /d /c 'echo hermes-shell>written.txt && ren written.txt renamed.txt'
            if ($LASTEXITCODE -ne 0 -or [IO.File]::ReadAllText($renamed).Trim() -cne 'hermes-shell' -or
                [IO.File]::Exists($written)) {
                throw 'Ordinary command write or rename failed'
            }
        } finally {
            Pop-Location
        }
    } finally {
        foreach ($path in @($second, $source, $written, $renamed)) {
            if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
        }
        [IO.Directory]::Delete($fixture, $false)
    }
}

Test-LabVolume $controlRoot 0
Write-Output 'LAB_UNGUARDED_LINK_CONTROL=PASS'
Test-LabVolume $guardedRoot 5
Write-Output 'LAB_GUARDED_LINK_DENIAL_AND_ORDINARY_COMMANDS=PASS'
