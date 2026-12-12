param(
  [Parameter(Mandatory)][guid]$ExpectedCaVmId,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedEntrySha256,
  [ValidatePattern('(?-i:^[a-f0-9]{64}$)')][string]$ProductManifestSha256,
  [ValidateSet('recover-issued','approve-pending')][string]$ProductScenario = 'recover-issued',
  [ValidatePattern('^[A-Za-z0-9+/]{1,2048}={0,2}$')][string]$RestartBindingBase64
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false,$true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false,$true)
if ($ProductManifestSha256) {
  . (Join-Path $PSScriptRoot 'store-controlled-ca-recovery-restricted-commands.ps1')
} else {
  . (Join-Path $PSScriptRoot 'store-calibration-ca-restricted-commands.ps1')
}
$root = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration'
$session = $null
$binding = $null
$started = $false
$failed = $false

function Invoke-OriginalCaCommand([string]$Operation,[string]$Ready='',[string]$Frame='') {
  $pipeline = New-StoreCaRestrictedPipeline -Operation $Operation -Binding $binding -OriginalReadyFrame $Ready -ChallengeFrame $Frame
  try {
    $pipeline.Runspace = $session.Runspace
    $result = @($pipeline.Invoke())
    if ($pipeline.HadErrors -or $result.Count -ne 1 -or $result[0].PSObject.BaseObject -isnot [string]) {
      throw 'Original restricted CA role refused the command'
    }
    [string]$result[0].PSObject.BaseObject
  } finally { $pipeline.Dispose() }
}

try {
  if ($ProductScenario -cnotin @('recover-issued','approve-pending') -or
      ($ProductScenario -ceq 'approve-pending' -and !$ProductManifestSha256)) { throw 'Original pending CA manifest required' }
  if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test') {
    throw 'Original isolated qualification member required'
  }
  if ($RestartBindingBase64) {
    if ($ProductManifestSha256) { throw 'Fresh restricted CA role is audit-only' }
    $data = [Text.UTF8Encoding]::new($false,$true).GetString(
      [Convert]::FromBase64String($RestartBindingBase64)) | ConvertFrom-Json
  } else {
    $descriptorPath = Join-Path $root 'ca-endpoint-binding.json'
    $descriptor = Get-Item -LiteralPath $descriptorPath -Force
    if ($descriptor.PSIsContainer -or ($descriptor.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $descriptor.Length -gt 8192 -or $descriptor.Length -lt 10) { throw 'Original restricted CA descriptor required' }
    $data = Get-Content -LiteralPath $descriptorPath -Raw | ConvertFrom-Json
  }
  $binding = @{
    caVmId = [string]$data.caVmId; entrySha256 = [string]$data.entrySha256; preparationSha256 = [string]$data.preparationSha256
    memberMachineSid = [string]$data.memberMachineSid; lifetimeId = [string]$data.lifetimeId
    baselineSha256 = [string]$data.baselineSha256; signerSpkiSha256 = [string]$data.signerSpkiSha256
  }
  Assert-StoreCaCommandBinding -Binding $binding
  if ($binding.caVmId -cne $ExpectedCaVmId.ToString() -or $binding.entrySha256 -cne $ExpectedEntrySha256) {
    throw 'Restricted CA binding differs from the original Windows member input'
  }
  $session = New-PSSession -ComputerName 'tt-ca.lab.certops.test' -Authentication Kerberos -ConfigurationName 'TokenTimerStoreCalibrationCa' `
    -SessionOption (New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 5000 -IdleTimeout 300000)
  $started = $true
  $ready = Invoke-OriginalCaCommand 'Start'
  Assert-StoreCaNativeReadiness -Binding $binding -OriginalReadyFrame $ready
  $native = (ConvertFrom-Json -InputObject $ready).native | ConvertTo-Json -Compress
  [Console]::WriteLine($native)
  [Console]::Out.Flush()
  while ($null -ne ($request = [Console]::ReadLine())) {
    if ($ProductManifestSha256 -and $request.StartsWith('{"scope":', [StringComparison]::Ordinal)) {
      $response = Invoke-StoreCaRecoveryExportFrame -OriginalSession $session -Binding $binding `
        -ManifestSha256 $ProductManifestSha256 -Frame $request -ProductScenario $ProductScenario
    } else {
      $response = Invoke-OriginalCaCommand 'Read' $ready $request
    }
    if ($response.Length -lt 2 -or $response.Length -gt 45000 -or $response[0] -cne '{' -or $response -match '[\r\n]') {
      throw 'Invalid original CA response frame'
    }
    [Console]::WriteLine($response)
    [Console]::Out.Flush()
  }
} catch {
  $failed = $true
} finally {
  if ($session) {
    try {
      if ($started -and (Invoke-OriginalCaCommand 'Stop') -cne 'CERTOPS_STORE_CA_ROLE_STOPPED') { $failed = $true }
    } catch { $failed = $true }
    finally { Remove-PSSession -Session $session }
  }
}
if ($failed) {
  [Console]::Error.WriteLine('CERTOPS_STORE_CA_CHANNEL_FAILED')
  exit 1
}
