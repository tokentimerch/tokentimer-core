param(
  [Parameter(Mandatory)][ValidateSet('cng','security',IgnoreCase=$false)][string]$Source,
  [Parameter(Mandatory)][string]$RoleRoot,
  [Parameter(Mandatory)][string]$MediaStage,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedNativeRoleSha256,
  [Parameter(Mandatory)][long]$ExpiresUnixMs,
  [Parameter(Mandatory)][long]$ObserverDeadlineUnixMs
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$role = $null
try {
  if ($env:CERTOPS_ADCS_DISPOSABLE_LAB -cne '1' -or
      $RoleRoot -cne 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration') { throw 'Exact disposable member required' }
  $run = Split-Path -Parent $MediaStage
  if ((Resolve-Path -LiteralPath $MediaStage).Path -cne $MediaStage -or (Split-Path -Leaf $MediaStage) -cne 'media' -or
      (Split-Path -Parent $run) -cne $RoleRoot -or (Split-Path -Leaf $run) -cnotmatch '^run-[a-f0-9]{32}$') {
    throw 'Original private media directory required'
  }
  $config = Join-Path $MediaStage 'native-role.json'
  $file = Get-Item -LiteralPath $config -Force
  if ($file.Length -gt 65536 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      (Get-FileHash -LiteralPath $config).Hash -ine $ExpectedNativeRoleSha256) { throw 'Original member roles changed' }
  $native = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json -AsHashtable
  if ([long]$native.binding.expiresUnixMs -ne $ExpiresUnixMs) { throw 'Original audit lease changed' }
  $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
  if ($ExpiresUnixMs -le $now -or $ExpiresUnixMs - $now -gt 28800000 -or
      $ObserverDeadlineUnixMs -le $now -or $ObserverDeadlineUnixMs -gt $ExpiresUnixMs -or
      $ObserverDeadlineUnixMs - $now -gt 14400000) { throw 'Original bounded audit role deadline required' }
  $selection = $native.audit[$Source]
  if ($selection.roleSid -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') { throw 'Original restricted reader SID required' }
  $program = Join-Path $MediaStage 'security-observer-reader.exe'
  . (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')
  $held = Open-VerifiedStoreCalibrationFile $program $native.auditProgram.sha256
  try {
    Confirm-StoreCalibrationPublisher $program $native.auditProgram.publisherLeafSha256
    $acl = Get-Acl -LiteralPath $program
    $grant = [Security.AccessControl.FileSystemAccessRule]::new(
      [Security.Principal.SecurityIdentifier]::new($selection.roleSid),
      [Security.AccessControl.FileSystemRights]::ReadAndExecute, [Security.AccessControl.AccessControlType]::Allow)
    $acl.SetAccessRule($grant)
    Set-Acl -LiteralPath $program -AclObject $acl
    $credential = Import-Clixml -LiteralPath (Join-Path $RoleRoot "audit-$Source.xml")
    if ($credential -isnot [PSCredential] -or $credential.UserName -cne $selection.account) {
      throw 'Original restricted reader identity differs'
    }
    Add-Type -Path (Join-Path $PSScriptRoot 'store-calibration-audit-role.cs')
    $secret = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($credential.Password)
    try {
      $role = [ProtectedRolePipeProcess]::Start($selection.account,$selection.roleSid,$secret,$program,'',$env:ProgramData)
    } finally { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($secret) }
    $remaining = $ObserverDeadlineUnixMs - [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    if ($remaining -le 0 -or $remaining -gt 14400000) { throw 'Original audit lease elapsed' }
    [Console]::Out.WriteLine((@{pid=$role.ProcessId;createdFileTime=$role.CreationFileTime()} | ConvertTo-Json -Compress))
    [Console]::Out.Flush()
    $code = $role.Relay([Console]::OpenStandardInput(),[Console]::OpenStandardOutput(),[Console]::OpenStandardError(),[int]$remaining)
    exit $code
  } finally { $held.Dispose() }
} catch {
  [Console]::Error.WriteLine('CERTOPS_STORE_AUDIT_ROLE_FAILED')
  exit 1
} finally { if ($role) { $role.Dispose() } }
