param(
  [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9+/=]{4,4096}$')][string]$Binding,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$Nonce
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
  throw 'Original ACME LocalSystem custody role required'
}
function Read-OriginalAcmeVm([string]$Field) {
  Invoke-RestMethod -UseBasicParsing -TimeoutSec 5 -Headers @{Metadata='true'} `
    -Uri "http://169.254.169.254/metadata/instance/compute/${Field}?api-version=2021-02-01&format=text"
}
function Confirm-OriginalAcmeRolePath([string]$Path) {
  $item = Get-Item -LiteralPath $Path -Force
  $acl = Get-Acl -LiteralPath $Path
  $trusted = @('S-1-5-18','S-1-5-32-544')
  if ($item.FullName -cne $Path -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
      @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted
      }).Count) { throw 'Original ACME custody role path differs' }
  return $item
}
$expected = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Binding)) | ConvertFrom-Json
$now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
if ($expected.scope -cne 'certops-acme-retention-binding-v1' -or $now -lt $expected.createdUnixMs -or
    $now -ge $expected.expiresUnixMs) { throw 'Original ACME custody lease required' }
$vm = Read-OriginalAcmeVm 'vmId'
$id = Read-OriginalAcmeVm 'resourceId'
$resource = "/subscriptions/$($expected.subscriptionId)/resourceGroups/$($expected.resourceGroup)/providers/Microsoft.Compute/virtualMachines/windows-agent"
if ($vm -ine $expected.memberVmId -or $id -ine $resource) { throw 'Original ACME member identity differs' }
$root = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration'
$item = Confirm-OriginalAcmeRolePath $root
if (-not $item.PSIsContainer -or -not (Get-Acl -LiteralPath $root).AreAccessRulesProtected) {
  throw 'Original protected ACME custody directory required'
}
$config = Confirm-OriginalAcmeRolePath (Join-Path $root 'controller.json')
$public = Confirm-OriginalAcmeRolePath (Join-Path $root 'custody-relay.pem')
$private = Confirm-OriginalAcmeRolePath (Join-Path $root 'custody-relay-key.pem')
if ($config.PSIsContainer -or $public.PSIsContainer -or $private.PSIsContainer -or
    $config.Length -lt 1 -or $config.Length -gt 16384 -or $public.Length -lt 1 -or $public.Length -gt 16384) {
  throw 'Bounded ACME role custody files required'
}
$local = (Get-Content -LiteralPath $config.FullName -Raw | ConvertFrom-Json).binding
$names = @($expected.PSObject.Properties.Name)
if (Compare-Object $names @($local.PSObject.Properties.Name) -CaseSensitive) { throw 'Original ACME member custody binding differs' }
foreach ($name in $names) {
  if ($local.$name -cne $expected.$name) { throw 'Original ACME member custody binding differs' }
}
$pem = Get-Content -LiteralPath $public.FullName -Raw
$body = [regex]::Match($pem,'\A-----BEGIN CERTIFICATE-----\s+([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----\s*\z')
if (-not $body.Success) { throw 'Original ACME relay public certificate required' }
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($body.Groups[1].Value))
$hash = [Security.Cryptography.SHA256]::Create()
try { $pin = [BitConverter]::ToString($hash.ComputeHash($certificate.RawData)).Replace('-','').ToLowerInvariant() }
finally { $certificate.Dispose(); $hash.Dispose() }
$now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
if ($now -ge $expected.expiresUnixMs) { throw 'ACME custody lease expired before ARM readback' }
$record = [ordered]@{scope='certops-acme-retention-peer-readback-v1';resourceId=$id;vmId=$vm;nonce=$Nonce
  observedUnixMs=$now;requestSha256=$expected.requestSha256;relayLeafSha256=$pin}
'CERTOPS_ACME_RETENTION_PEER=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Compress)))
