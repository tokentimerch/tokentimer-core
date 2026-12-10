param(
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$SourceCommit,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$SourceArchiveSha256,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$RequestSha256,
  [Parameter(Mandatory)][ValidateLength(4,43692)][string]$RequestBase64,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PreparationSha256,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$MediaSource,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$CustodySha256,
  [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]{0,15}$')][string]$ReceiverRunId,
  [Parameter(Mandatory)][string]$MemberVmId,
  [Parameter(Mandatory)][string]$MemberResourceId,
  [Parameter(Mandatory)][string]$ExpiresAt,
  [Parameter(Mandatory)][ValidatePattern('^run-[a-f0-9]{32}$')][string]$RunName,
  [ValidatePattern('^[A-Za-z0-9+/=]{0,131072}$')][string]$RetentionAdmissionBase64 = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$expiry = [DateTimeOffset]::Parse($ExpiresAt,[Globalization.CultureInfo]::InvariantCulture)
$requestBytes = [Convert]::FromBase64String($RequestBase64)
$requestHash = [Security.Cryptography.SHA256]::Create()
try { $requestDigest = [BitConverter]::ToString($requestHash.ComputeHash($requestBytes)).Replace('-','').ToLowerInvariant() }
finally { $requestHash.Dispose() }
if ($requestDigest -cne $RequestSha256) { throw 'Original approved ACME request bytes differ' }
$request = [Text.Encoding]::UTF8.GetString($requestBytes) | ConvertFrom-Json
if (($null -ne $request.PSObject.Properties['retention']) -ne (-not [string]::IsNullOrEmpty($RetentionAdmissionBase64))) {
  throw 'Original approved ACME retention ARM readbacks required'
}

# CERTOPS_REVIEWED_STORE_BOOTSTRAP_FUNCTIONS

if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or
    [DateTimeOffset]::UtcNow -ge $expiry -or
    (Read-StoreInstance 'vmId') -ine $MemberVmId -or
    (Read-StoreInstance 'resourceId') -ine $MemberResourceId -or
    (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test' -or
    (Get-CimInstance Win32_OperatingSystem).BuildNumber -cne '20348' -or
    $env:PROCESSOR_ARCHITECTURE -cne 'AMD64' -or
    (Get-WindowsFeature -Name Web-Server).Installed -or (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue)) {
  throw 'Original uninstalled no-IIS LocalSystem member required'
}
$roleRoot = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration'
$trusted = @('S-1-5-18','S-1-5-32-544')
$rootAcl = [Security.AccessControl.DirectorySecurity]::new()
$rootAcl.SetAccessRuleProtection($true,$false)
$rootAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-18'))
foreach ($sid in $trusted) {
  $entry = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),
    'FullControl','ContainerInherit,ObjectInherit','None','Allow')
  $rootAcl.AddAccessRule($entry)
}
foreach ($path in @('C:\ProgramData','C:\ProgramData\TokenTimer',$roleRoot)) {
  if ($path -cne 'C:\ProgramData' -and -not (Test-Path -LiteralPath $path)) {
    [void][IO.Directory]::CreateDirectory($path,$rootAcl)
  }
  $directory = Get-Item -LiteralPath $path
  if (-not $directory.PSIsContainer -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Original protected ACME path required'
  }
}
$acl = Get-Acl -LiteralPath $roleRoot
if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
      $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted
    }).Count) { throw 'Original protected ACME role ownership required' }

$run = Join-Path $roleRoot $RunName
if (Test-Path -LiteralPath $run) { throw 'Original ACME runtime directory already exists' }
New-Item -ItemType Directory -Path $run -ErrorAction Stop | Out-Null
$success = $false
try {
  $sourceZip = Join-Path $run 'source.zip'
  $nodeZip = Join-Path $run 'node.zip'
  $pwshZip = Join-Path $run 'pwsh.zip'
  $sourceDir = Join-Path $run 'source'
  $tools = Join-Path $run 'tools'
  $pwshDir = Join-Path $run 'pwsh'
  $nodeArchiveSha = 'e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f'
  $nodeExeSha = '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'
  Get-StoreBootstrapArchive "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$SourceCommit" $sourceZip $SourceArchiveSha256 0
  Get-StoreBootstrapArchive 'https://nodejs.org/dist/v24.22.3/node-v24.22.3-win-x64.zip' $nodeZip $nodeArchiveSha 0
  Get-StoreBootstrapArchive 'https://github.com/PowerShell/PowerShell/releases/download/v7.6.9/PowerShell-7.6.9-win-x64.zip' $pwshZip `
    'ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d' 2
  Expand-Archive -LiteralPath $sourceZip -DestinationPath $sourceDir
  Expand-Archive -LiteralPath $nodeZip -DestinationPath $tools
  Expand-Archive -LiteralPath $pwshZip -DestinationPath $pwshDir
  $node = Join-Path $tools 'node-v24.22.3-win-x64\node.exe'
  Assert-StoreHash $node $nodeExeSha
  $reviewed = Join-Path $sourceDir "tokentimer-core-$SourceCommit\infra\certops-adcs"
  $pwsh = Join-Path $pwshDir 'pwsh.exe'
  if ($RetentionAdmissionBase64) {
    $probe = Join-Path $reviewed 'probe-store-acme-member-retention.ps1'
    $probeReply = @($RetentionAdmissionBase64 | & $pwsh -NoProfile -NonInteractive -File $probe -RunDirectory $run `
      -MemberVmId $MemberVmId -MemberResourceId $MemberResourceId -ExpiresAt $ExpiresAt 2>$null)
    if ($LASTEXITCODE -ne 0 -or $probeReply.Count -ne 1 -or $probeReply[0] -cne 'ACME_RETENTION_MTLS_PROBE_VERIFIED') {
      throw 'Original ACME retention probe did not succeed'
    }
  }
  $profile = Get-Content -Raw -LiteralPath (Join-Path $reviewed 'store-acme-python-runtime.json') | ConvertFrom-Json
  $pythonZip = Join-Path $run "python-$($profile.version)-embed-amd64.zip"
  Get-StoreBootstrapArchive $profile.source $pythonZip $profile.archiveSha256 0
  if ((Get-Item -LiteralPath $pythonZip).Length -ne $profile.archiveBytes) { throw 'Approved CPython archive length differs' }
  $install = Join-Path $reviewed 'install-acme-member-python.ps1'
  $reply = @(& $pwsh -NoProfile -NonInteractive -File $install -RunDirectory $run -MemberVmId $MemberVmId `
    -MemberResourceId $MemberResourceId -ExpiresAt $ExpiresAt 2>$null)
  if ($LASTEXITCODE -ne 0 -or $reply.Count -ne 1) { throw 'Original CPython member readback failed' }
  $python = $reply[0] | ConvertFrom-Json
  $ageProfile = Get-Content -Raw -LiteralPath (Join-Path $reviewed 'store-acme-age-runtime.json') | ConvertFrom-Json
  Get-StoreBootstrapArchive $ageProfile.source (Join-Path $run 'age.zip') $ageProfile.archiveSha256 2
  $installRecipient = Join-Path $reviewed 'install-store-acme-member-recipient.ps1'
  $ageReply = @($RequestBase64 | & $pwsh -NoProfile -NonInteractive -File $installRecipient -RunDirectory $run -MemberVmId $MemberVmId `
    -MemberResourceId $MemberResourceId -ReceiverRunId $ReceiverRunId -RequestSha256 $RequestSha256 `
    -PreparationSha256 $PreparationSha256 -MediaSource $MediaSource -CustodySha256 $CustodySha256 -ExpiresAt $ExpiresAt 2>$null)
  if ($LASTEXITCODE -ne 0 -or $ageReply.Count -ne 1) { throw 'Original ACME AGE possession and ACL readback failed' }
  $recipient = $ageReply[0] | ConvertFrom-Json
  Assert-StoreLease
  $result = [ordered]@{ scope = 'store-acme-member-runtime-readback-v1'; sourceCommit = $SourceCommit
    sourceArchiveSha256 = $SourceArchiveSha256; requestSha256 = $RequestSha256; receiverRunId = $ReceiverRunId
    memberVmId = $MemberVmId; memberResourceId = $MemberResourceId; expiresAt = $ExpiresAt; runDirectory = $run; recipient = $recipient
    runtime = [ordered]@{ node = [ordered]@{ archiveSha256 = $nodeArchiveSha; executableSha256 = $nodeExeSha; path = $node }
      python = $python } }
  if ($RetentionAdmissionBase64) {
    $admission = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($RetentionAdmissionBase64))
    $bootstrap = [ordered]@{scope='acme-store-member-bootstrap-readback-v1';requestSha256=$RequestSha256
      receiverRunId=$ReceiverRunId;receiverAttempt='1';preparationSha256=$PreparationSha256
      memberVmId=$MemberVmId;expiresAt=$ExpiresAt;windowsBuild='20348';architecture='x64'
      runDirectory=$run;recipient=$recipient;runtime=$result.runtime} | ConvertTo-Json -Depth 8 -Compress
    $retainer = Join-Path $reviewed 'store-acme-retention-arm-readback.cjs'
    $retained = @('{"admission":' + $admission + ',"bootstrap":' + $bootstrap + '}' |
      & $node $retainer --retain-bootstrap 2>$null)
    if ($LASTEXITCODE -ne 0 -or $retained.Count -ne 1 -or $retained[0] -cnotmatch '^[a-f0-9]{64}$') {
      throw 'Original ACME bootstrap retention and signed reopen did not succeed'
    }
    $result['bootstrapSha256'] = $retained[0]
  }
  $output = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($result | ConvertTo-Json -Depth 4 -Compress)))
  if ($output.Length -gt 3320) { throw 'Original runtime readback exceeds its output budget' }
  $success = $true
  'CERTOPS_STORE_ACME_RUNTIME=' + $output
} finally {
  if (-not $success) {
    $item = Get-Item -LiteralPath $run
    if ($item.FullName -cne $run -or (Split-Path -Parent $item.FullName) -cne $roleRoot -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'ACME runtime cleanup path changed' }
    Remove-Item -LiteralPath $run -Recurse -Force
  }
}
