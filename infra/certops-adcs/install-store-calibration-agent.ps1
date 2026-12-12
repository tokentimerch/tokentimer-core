# Private member step called after the signed transfer and local member admission.
# Hold the four original media handles while the separate native owner runs.
param(
    [Parameter(Mandatory)][string]$Launcher,
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][string]$Manifest,
    [Parameter(Mandatory)][string]$Sbom,
    [Parameter(Mandatory)][string]$MediaSha256,
    [Parameter(Mandatory)][string]$LauncherSha256,
    [Parameter(Mandatory)][string]$ManifestSha256,
    [Parameter(Mandatory)][string]$SbomSha256,
    [Parameter(Mandatory)][string]$PublisherLeafSha256,
    [Parameter(Mandatory)][string]$ApiOrigin,
    [Parameter(Mandatory)][guid]$WorkspaceId,
    [Parameter(Mandatory)][string]$ObservationRunId,
    [Parameter(Mandatory)][string]$ExpiresAt
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or $ObservationRunId -cnotmatch '^[0-9a-f]{32}$') {
    throw 'The owned disposable Store member and observation run are required'
}
$expiry = [DateTimeOffset]::Parse($ExpiresAt,[Globalization.CultureInfo]::InvariantCulture)
if ($expiry -le [DateTimeOffset]::UtcNow) { throw 'The installation lease elapsed' }
$origin = [uri]$ApiOrigin
if ($origin.Scheme -cne 'https' -or $origin.GetLeftPart([UriPartial]::Authority) -cne $ApiOrigin -or $origin.UserInfo) {
    throw 'A bare HTTPS controller origin is required'
}
$hostInfo = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
if (-not $hostInfo.PartOfDomain -or $hostInfo.Domain -ine 'lab.certops.test' -or
    $os.BuildNumber -ne '20348' -or $os.ProductType -ne 3 -or (Get-WindowsFeature -Name Web-Server).Installed -or
    $null -ne (Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'")) {
    throw 'A fresh Windows Server 2022 member without IIS or the agent is required'
}
if (-not (Test-ComputerSecureChannel)) { throw 'Domain trust unavailable' }
$null = & (Join-Path $env:SystemRoot 'System32/certutil.exe') -config 'tt-ca.lab.certops.test\TTQualificationRoot' -ping 2>&1
if ($LASTEXITCODE -ne 0) { throw 'CA RPC ping failed for the caller identity' }

. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    $held.Add((Open-VerifiedStoreCalibrationFile $Launcher $LauncherSha256))
    $held.Add((Open-VerifiedStoreCalibrationFile $Archive $MediaSha256))
    $held.Add((Open-VerifiedStoreCalibrationFile $Manifest $ManifestSha256))
    $held.Add((Open-VerifiedStoreCalibrationFile $Sbom $SbomSha256))
    Confirm-StoreCalibrationPublisher $Launcher $PublisherLeafSha256
    if ($expiry -le [DateTimeOffset]::UtcNow) { throw 'The installation lease elapsed' }
    [Console]::WriteLine('{"type":"held"}')
    [Console]::Out.Flush()
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected input during Store installation media custody' }
} finally {
    foreach ($stream in $held) { $stream.Dispose() }
}
