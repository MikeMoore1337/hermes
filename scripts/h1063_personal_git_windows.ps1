param([Parameter(Mandatory=$true)][string]$EncodedRoot)
$ErrorActionPreference = 'Stop'

# This runs only inside the existing personal AppContainer. No PATH lookup,
# Python launcher, install, network command, or Git trust grant is introduced.
$git = @('C:\Program Files\Git\mingw64\bin\git.exe', 'C:\Program Files\Git\bin\git.exe',
         'C:\Program Files\Git\cmd\git.exe') | Where-Object { [IO.File]::Exists($_) } | Select-Object -First 1
$result = @{schema=1; status='unavailable'}
try {
    if ($EncodedRoot.Length -gt 6000) { throw 'denied' }
    $root = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($EncodedRoot))
    if ($root.Length -lt 3 -or $root.Length -gt 2048 -or $root -match '[\x00-\x1f"*?<>|]') { throw 'denied' }
    $root = [IO.Path]::GetFullPath($root).TrimEnd('\')
    if (-not [IO.Directory]::Exists($root) -or [string]::IsNullOrEmpty($git)) { throw 'denied' }

    $matchingGrant = $false
    $count = 0
    if ([int]::TryParse($env:GIT_CONFIG_COUNT, [ref]$count) -and $count -ge 1 -and $count -le 16) {
        $valid = $true
        for ($i=0; $i -lt $count; $i++) {
            $key = [Environment]::GetEnvironmentVariable("GIT_CONFIG_KEY_$i", 'Process')
            $value = [Environment]::GetEnvironmentVariable("GIT_CONFIG_VALUE_$i", 'Process')
            if ($key -cne 'safe.directory' -or [string]::IsNullOrEmpty($value) -or -not [IO.Path]::IsPathRooted($value)) { $valid=$false; break }
            if ([string]::Equals([IO.Path]::GetFullPath($value).TrimEnd('\'), $root, [StringComparison]::OrdinalIgnoreCase)) { $matchingGrant=$true }
        }
        if (-not $valid) { $matchingGrant=$false }
    }
    Get-ChildItem Env:GIT_* | ForEach-Object { [Environment]::SetEnvironmentVariable($_.Name, $null, 'Process') }
    $env:GIT_CONFIG_NOSYSTEM='1'; $env:GIT_CONFIG_GLOBAL='NUL'; $env:GIT_OPTIONAL_LOCKS='0'
    $env:GIT_TERMINAL_PROMPT='0'; $env:GIT_NO_REPLACE_OBJECTS='1'
    if ($matchingGrant) { $env:GIT_CONFIG_COUNT='1'; $env:GIT_CONFIG_KEY_0='safe.directory'; $env:GIT_CONFIG_VALUE_0=$root }

    function Invoke-SafeGit([string[]]$Arguments, [bool]$AllowMissing=$false) {
        $start = [Diagnostics.ProcessStartInfo]::new()
        $start.FileName=$git; $start.UseShellExecute=$false; $start.CreateNoWindow=$true
        $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
        $start.StandardOutputEncoding=[Text.Encoding]::UTF8
        # root cannot contain a quote; all other arguments are fixed below.
        $start.Arguments='-c core.fsmonitor=false -c core.hooksPath=NUL -C "' + $root + '" ' + ($Arguments -join ' ')
        $proc = [Diagnostics.Process]::new(); $proc.StartInfo=$start
        try {
            if (-not $proc.Start()) { throw 'denied' }
            $timer=[Diagnostics.Stopwatch]::StartNew(); $buffer=New-Object char[] 4097
            $output=[Text.StringBuilder]::new()
            while ($true) {
                $remaining=2000-[int]$timer.ElapsedMilliseconds
                if ($remaining -le 0) { throw 'denied' }
                $task=$proc.StandardOutput.ReadAsync($buffer,0,$buffer.Length)
                if (-not $task.Wait($remaining)) { throw 'denied' }
                $n=$task.Result
                if ($n -eq 0) { break }
                if ($output.Length + $n -gt 4096) { throw 'denied' }
                [void]$output.Append($buffer,0,$n)
            }
            $remaining=2000-[int]$timer.ElapsedMilliseconds
            if ($remaining -le 0 -or -not $proc.WaitForExit($remaining)) { throw 'denied' }
            if ($proc.ExitCode -ne 0) {
                if ($AllowMissing -and $proc.ExitCode -eq 1) { return $null }
                throw 'denied'
            }
            return $output.ToString().Trim()
        } finally {
            if (-not $proc.HasExited) { $proc.Kill(); [void]$proc.WaitForExit(2000) }
            $proc.Dispose()
        }
    }

    $top=Invoke-SafeGit @('rev-parse','--show-toplevel')
    if (-not [string]::Equals([IO.Path]::GetFullPath($top).TrimEnd('\'),$root,[StringComparison]::OrdinalIgnoreCase)) { throw 'denied' }
    $head=Invoke-SafeGit @('rev-parse','--verify','HEAD')
    if ($head -cnotmatch '\A[a-f0-9]{40}\z') { throw 'denied' }
    $branch=Invoke-SafeGit @('symbolic-ref','--quiet','--short','HEAD') $true
    if ($null -ne $branch -and ($branch -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9._/-]{0,127}\z' -or
        $branch.Contains('..') -or $branch.Contains('//') -or $branch.EndsWith('/') -or $branch.EndsWith('.') -or
        @($branch.Split('/') | Where-Object { $_.StartsWith('.') -or $_.EndsWith('.lock') }).Count -gt 0)) { throw 'denied' }
    $origin=Invoke-SafeGit @('config','--local','--get','remote.origin.url') $true
    if ($null -eq $origin -or $origin -cnotmatch '\Ahttps://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}(?:\.git)?\z') { $origin=$null }
    if ((Invoke-SafeGit @('rev-parse','--verify','HEAD')) -cne $head -or
        (Invoke-SafeGit @('symbolic-ref','--quiet','--short','HEAD') $true) -cne $branch) { throw 'denied' }
    $result=@{schema=1; status='observed'; head=$head; branch=$branch; detached=($null -eq $branch);
        origin=$origin; origin_status=$(if ($null -eq $origin) {'redacted_or_absent'} else {'public_https'})}
} catch { $result=@{schema=1; status='unavailable'} }
$json=ConvertTo-Json -InputObject $result -Compress -Depth 2
'H1063_GIT_METADATA=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
