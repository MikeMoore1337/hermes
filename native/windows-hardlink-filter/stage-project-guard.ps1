param(
    [Parameter(Mandatory)][string]$BuildDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$InfVerif,
    [Parameter(Mandatory)][string]$Inf2Cat,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory)][ValidatePattern('^[0-9]{4}-[0-9]{2}-[0-9]{2}$')][string]$DriverDate,
    [Parameter(Mandatory)][ValidatePattern('^[0-9]{1,5}(\.[0-9]{1,5}){3}$')][string]$DriverVersion,
    [Parameter(Mandatory)][ValidatePattern('^3[6-8][0-9]{4}(\.[0-9]+)?$')][string]$Altitude
)

$ErrorActionPreference = 'Stop'
if (($DriverVersion.Split('.') | Where-Object { [int]$_ -gt 65535 })) {
    throw 'Invalid INF DriverVer component'
}
$date = [datetime]::ParseExact($DriverDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
$driverVer = $date.ToString('MM/dd/yyyy',[Globalization.CultureInfo]::InvariantCulture) + ',' + $DriverVersion
$build = (Resolve-Path -LiteralPath $BuildDirectory).Path
$infVerifier = (Resolve-Path -LiteralPath $InfVerif).Path
$catalogTool = (Resolve-Path -LiteralPath $Inf2Cat).Path
$makeCab = Join-Path ([Environment]::SystemDirectory) 'makecab.exe'
$binary = 'HermesProjectGuard.sys'
$symbols = 'HermesProjectGuard.pdb'
$inf = 'HermesProjectGuard.inf'
$catalog = 'HermesProjectGuard.cat'
$cab = 'HermesProjectGuard-signing-input.cab'
$beforeSigning = @($binary,$symbols,$inf,$catalog)
$driverSources = @('hardlink_filter.c','hardlink_policy.h','project_guard.c','project_guard.h','build.ps1')
$packageSources = $driverSources + @('project-guard.inf.in','stage-project-guard.ps1')
& git -C $PSScriptRoot diff --quiet $SourceCommit -- @packageSources
if ($LASTEXITCODE -ne 0) { throw 'Package sources differ from the requested Git commit' }
$buildReceipt = Get-Content -LiteralPath (Join-Path $build 'project-guard-build.json') -Raw | ConvertFrom-Json -AsHashtable
foreach ($leaf in $driverSources) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot $leaf) -Algorithm SHA256).Hash
    if ($actual -ne $buildReceipt.sources[$leaf]) { throw "Driver build differs from current source: $leaf" }
}
foreach ($leaf in @($binary,$symbols)) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $build $leaf) -Algorithm SHA256).Hash
    if ($actual -ne $buildReceipt.artifacts[$leaf]) { throw "Driver build artifact differs from build receipt: $leaf" }
}
if (Test-Path -LiteralPath $OutputDirectory) { throw 'Choose a new output directory' }
$out = (New-Item -ItemType Directory -Path $OutputDirectory).FullName
$package = (New-Item -ItemType Directory -Path (Join-Path $out 'package')).FullName

foreach ($leaf in @($binary,$symbols)) {
    Copy-Item -LiteralPath (Join-Path $build $leaf) -Destination $package
    if ((Get-FileHash -LiteralPath (Join-Path $package $leaf) -Algorithm SHA256).Hash -ne $buildReceipt.artifacts[$leaf]) {
        throw "Copied driver artifact differs from build receipt: $leaf"
    }
}
$template = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'project-guard.inf.in'))
$rendered = $template.Replace('@DRIVER_VERSION@',$driverVer).Replace('@PACKAGE_ALTITUDE@',$Altitude)
$infPath = Join-Path $package $inf
[IO.File]::WriteAllText($infPath,$rendered,[Text.Encoding]::ASCII)

& $infVerifier /h $infPath
if ($LASTEXITCODE -ne 0) { throw 'InfVerif rejected the package INF' }
& $catalogTool "/driver:$package" /os:10_GE_X64 /uselocaltime
if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath (Join-Path $package $catalog) -PathType Leaf)) {
    throw 'Inf2Cat failed to generate the catalog'
}

$directives = @(
    '.OPTION EXPLICIT',
    '.Set Cabinet=on',
    '.Set Compress=on',
    '.Set CompressionType=MSZIP',
    ".Set CabinetNameTemplate=$cab",
    '.Set DiskDirectoryTemplate=.',
    '.Set InfFileName=makecab.inf',
    '.Set RptFileName=makecab.rpt',
    '.Set DestinationDir=HermesProjectGuard'
)
$directives += $beforeSigning | ForEach-Object { "`"package\$_`"" }
[IO.File]::WriteAllLines((Join-Path $out 'package.ddf'),$directives,[Text.Encoding]::ASCII)
Push-Location $out
try {
    & $makeCab /F package.ddf
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $cab -PathType Leaf)) {
        throw 'MakeCab failed to create the signing input'
    }
} finally { Pop-Location }

$hashes = [ordered]@{}
foreach ($leaf in $beforeSigning) {
    $hashes["package/$leaf"] = (Get-FileHash -LiteralPath (Join-Path $package $leaf) -Algorithm SHA256).Hash.ToLowerInvariant()
}
$hashes[$cab] = (Get-FileHash -LiteralPath (Join-Path $out $cab) -Algorithm SHA256).Hash.ToLowerInvariant()
[ordered]@{
    source_commit = $SourceCommit
    driver_version = $driverVer
    altitude = $Altitude
    signature_state = 'unsigned_signing_input'
    sha256 = $hashes
} | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $out 'package-receipt.json') -Encoding utf8
