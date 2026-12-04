param(
  [Parameter(Mandatory)][string]$RunDirectory,
  [Parameter(Mandatory)][string]$MemberVmId,
  [Parameter(Mandatory)][string]$MemberResourceId,
  [Parameter(Mandatory)][DateTimeOffset]$ExpiresAt
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
  throw 'Original ACME LocalSystem custody probe required'
}
$evidence = [Console]::In.ReadLine()
if ($evidence -cnotmatch '^[A-Za-z0-9+/=]{4,131072}$') { throw 'Original bounded ACME retention evidence required' }
. (Join-Path $PSScriptRoot 'store-acme-member-host.ps1')
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')
Confirm-AcmeStoreMemberRunDirectory $RunDirectory
Confirm-AcmeStoreMember $MemberVmId $MemberResourceId $ExpiresAt
$role = Split-Path -Parent $RunDirectory
$node = Join-Path $RunDirectory 'tools\node-v24.22.3-win-x64\node.exe'
$held = [Collections.Generic.List[IDisposable]]::new()
try {
  $held.Add((Open-VerifiedStoreCalibrationFile $node '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6' 256MB))
  foreach ($name in @('controller.pem','custody-relay.pem','custody-relay-key.pem')) {
    $file = Join-Path $role $name
    Confirm-AcmeStoreMemberAcl $file
    $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $held.Add((Open-VerifiedStoreCalibrationFile $file $digest 16384))
  }
  $result = @($evidence | & $node (Join-Path $PSScriptRoot 'store-acme-retention-arm-readback.cjs') --probe 2>$null)
  if ($LASTEXITCODE -ne 0 -or $result.Count -ne 1 -or $result[0] -cne 'ACME_RETENTION_MTLS_PROBE_VERIFIED') {
    throw 'Original ACME stock mTLS retention probe refused'
  }
  $result[0]
} finally {
  for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
}
