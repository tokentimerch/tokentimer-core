param(
  [Parameter(Mandatory)][string]$RunDirectory,
  [Parameter(Mandatory)][string]$MemberVmId,
  [Parameter(Mandatory)][string]$MemberResourceId,
  [Parameter(Mandatory)][string]$ReceiverRunId,
  [Parameter(Mandatory)][string]$RequestSha256,
  [Parameter(Mandatory)][string]$PreparationSha256,
  [Parameter(Mandatory)][string]$MediaSource,
  [Parameter(Mandatory)][string]$CustodySha256,
  [Parameter(Mandatory)][string]$ExpiresAt
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
  throw 'ACME recipient generation requires the original LocalSystem member'
}
$requestBase64 = [Console]::In.ReadLine()
if ($requestBase64 -cnotmatch '^[A-Za-z0-9+/=]{4,43692}$') { throw 'Original bounded ACME recipient request required' }
. (Join-Path $PSScriptRoot 'store-acme-member-host.ps1')
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')

function Hash-AcmeRecipientBytes([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Read-AcmeRecipientAclHash([string]$Path) {
  Confirm-AcmeStoreMemberAcl $Path
  $sections = [Security.AccessControl.AccessControlSections]::Access -bor [Security.AccessControl.AccessControlSections]::Owner
  Hash-AcmeRecipientBytes ([Text.Encoding]::UTF8.GetBytes((Get-Acl -LiteralPath $Path).GetSecurityDescriptorSddlForm($sections)))
}

function Invoke-AcmeAgeKeygen([string]$Path,[string[]]$KeygenArgs,[DateTimeOffset]$Expiry) {
  $time = [Math]::Min(5000,[Math]::Floor(($Expiry - [DateTimeOffset]::UtcNow).TotalMilliseconds))
  if ($time -le 0) { throw 'Original ACME lease expired before AGE possession check' }
  $start = [Diagnostics.ProcessStartInfo]::new($Path)
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  foreach ($argument in $KeygenArgs) { $start.ArgumentList.Add($argument) }
  $child = [Diagnostics.Process]::Start($start)
  try {
    $stdout = $child.StandardOutput.ReadToEndAsync()
    $stderr = $child.StandardError.ReadToEndAsync()
    if (-not $child.WaitForExit([int]$time) -or $child.ExitCode -ne 0) { throw 'ACME age-keygen did not complete' }
    $null = $stderr.GetAwaiter().GetResult()
    return $stdout.GetAwaiter().GetResult().Trim()
  } finally {
    if (-not $child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
    $child.Dispose()
  }
}

$expiry = [DateTimeOffset]::Parse($ExpiresAt,[Globalization.CultureInfo]::InvariantCulture)
Confirm-AcmeStoreMemberRunDirectory $RunDirectory
Confirm-AcmeStoreMember $MemberVmId $MemberResourceId $expiry
$roleRoot = Split-Path -Parent $RunDirectory
$roleAcl = Read-AcmeRecipientAclHash $roleRoot
$profile = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'store-acme-age-runtime.json') | ConvertFrom-Json
$archive = Join-Path $RunDirectory 'age.zip'
$directory = Join-Path $RunDirectory 'age'
$binaries = Join-Path $directory 'age'
$age = Join-Path $binaries 'age.exe'
$keygen = Join-Path $binaries 'age-keygen.exe'
$identity = Join-Path $directory 'identity.agekey'
$descriptor = Join-Path $directory 'recipient.json'
$node = Join-Path $RunDirectory 'tools\node-v24.22.3-win-x64\node.exe'
$guard = [Collections.Generic.List[IDisposable]]::new()
try {
  if (Test-Path -LiteralPath $directory) { throw 'Original ACME recipient directory is already present' }
  $guard.Add((Open-VerifiedStoreCalibrationFile $archive $profile.archiveSha256 64MB))
  Expand-Archive -LiteralPath $archive -DestinationPath $directory
  Confirm-AcmeStoreMemberDirectory $directory
  Confirm-AcmeStoreMemberDirectory $binaries
  $guard.Add((Open-VerifiedStoreCalibrationFile $age $profile.ageSha256 32MB))
  $guard.Add((Open-VerifiedStoreCalibrationFile $keygen $profile.keygenSha256 32MB))
  $guard.Add((Open-VerifiedStoreCalibrationFile $node '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6' 256MB))
  $null = Invoke-AcmeAgeKeygen $keygen @('-o',$identity) $expiry
  $identityAcl = Read-AcmeRecipientAclHash $identity
  $identitySha = (Get-FileHash -LiteralPath $identity -Algorithm SHA256).Hash.ToLowerInvariant()
  $guard.Add((Open-VerifiedStoreCalibrationFile $identity $identitySha 4096))
  $recipient = Invoke-AcmeAgeKeygen $keygen @('-y',$identity) $expiry
  $derive = Join-Path $PSScriptRoot 'store-acme-receiver-recipient.cjs'
  $reply = @($requestBase64 | & $node $derive $RequestSha256 $ReceiverRunId $MemberVmId $PreparationSha256 $ExpiresAt $MediaSource $CustodySha256 $recipient 2>$null)
  if ($LASTEXITCODE -ne 0 -or $reply.Count -ne 1) { throw 'Original ACME recipient does not bind to the approved request' }
  $binding = $reply[0] | ConvertFrom-Json -AsHashtable
  $public = [ordered]@{scope='acme-store-member-recipient-v1';vmId=$MemberVmId;receiverRunId=$ReceiverRunId;receiverAttempt='1'
    expiresAt=$ExpiresAt;manifestSha256=$binding.manifestSha256;ageSha256=$profile.ageSha256;identitySha256=$identitySha
    recipientSha256=$binding.recipientSha256}
  $bytes = [Text.Encoding]::UTF8.GetBytes(($public | ConvertTo-Json -Compress))
  $stream = [IO.File]::Open($descriptor,'CreateNew','Write','None')
  try { $stream.Write($bytes); $stream.Flush($true) } finally { $stream.Dispose() }
  $recordSha = Hash-AcmeRecipientBytes $bytes
  $guard.Add((Open-VerifiedStoreCalibrationFile $descriptor $recordSha 4096))
  if ((Invoke-AcmeAgeKeygen $keygen @('-y',$identity) $expiry) -cne $recipient -or
      (Read-AcmeRecipientAclHash $roleRoot) -cne $roleAcl -or (Read-AcmeRecipientAclHash $identity) -cne $identityAcl) {
    throw 'ACME recipient possession or protected ACL readback changed'
  }
  if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original ACME lease expired before recipient readback' }
  [ordered]@{scope='acme-store-member-recipient-readback-v1';manifestSha256=$binding.manifestSha256
    recipientRecordSha256=$recordSha;recipientSha256=$binding.recipientSha256;ageSha256=$profile.ageSha256
    archiveSha256=$profile.archiveSha256;keygenSha256=$profile.keygenSha256;publicRecipient=$recipient
    roleAclSha256=$roleAcl;identityAclSha256=$identityAcl;possessionVerified=$true} | ConvertTo-Json -Compress
} finally {
  for ($index = $guard.Count - 1; $index -ge 0; $index--) { $guard[$index].Dispose() }
}
