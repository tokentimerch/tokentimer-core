param([Parameter(Mandatory)][string]$ContinuationBase64)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$stage = 'identity'
$scratch = $null
$created = $false
$auditPolicyParent = $null
$auditPolicy = $null
$ok = $false
$nativeReceiptRefs = $null
$nativeObservationReadback = $null
$result = [ordered]@{stage=$stage;cleanupVerified=$false}

function Read-StoreInstance([string]$Path) {
  Invoke-RestMethod -UseBasicParsing -TimeoutSec 5 -Headers @{Metadata='true'} `
    -Uri "http://169.254.169.254/metadata/instance/compute/${Path}?api-version=2021-02-01&format=text"
}
function Assert-StoreHash([string]$File,[string]$Expected) {
  if ($Expected -cnotmatch '^[a-f0-9]{64}$' -or (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Expected) {
    throw 'Protected Store file digest mismatch'
  }
}
function Assert-StoreLease {
  if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original Store calibration lease expired' }
}
function Get-StoreBootstrapArchive([string]$Uri,[string]$File,[string]$Expected,[int]$Redirects) {
  Assert-StoreLease
  Invoke-WebRequest -UseBasicParsing -Uri $Uri -MaximumRedirection $Redirects -TimeoutSec 150 -OutFile $File
  Assert-StoreHash $File $Expected
}
function Test-StorePrivateDns {
  $dns = @((Resolve-DnsName -Name $data.receiver.blobHostname -Type A -DnsOnly -ErrorAction Stop) |
    Where-Object Type -eq 'A' | Select-Object -ExpandProperty IPAddress -Unique)
  if ($dns.Count -ne 1 -or $dns[0] -cne $data.receiver.endpointPrivateAddress) {
    throw 'Receiver DNS did not resolve exclusively to the admitted private endpoint'
  }
}

try {
  if ($ContinuationBase64.Length -gt 16000) { throw 'Oversized Store continuation' }
  $compressed = [IO.MemoryStream]::new([Convert]::FromBase64String($ContinuationBase64))
  $expanded = [IO.MemoryStream]::new()
  try {
    $reader = [IO.Compression.GZipStream]::new($compressed,[IO.Compression.CompressionMode]::Decompress)
    try {
      $buffer = [byte[]]::new(4096)
      while (($count = $reader.Read($buffer,0,$buffer.Length)) -gt 0) {
        if ($expanded.Length + $count -gt 100000) { throw 'Oversized original Store continuation' }
        $expanded.Write($buffer,0,$count)
      }
    } finally { $reader.Dispose() }
    $data = [Text.UTF8Encoding]::new($false,$true).GetString($expanded.ToArray()) | ConvertFrom-Json
  } finally { $expanded.Dispose(); $compressed.Dispose() }
  $result.manifestSha256 = $data.approval.manifestSha256
  $result.memberVmId = $data.prepared.memberVmId
  $expiry = [DateTimeOffset]::Parse($data.receiver.expiresAt,[Globalization.CultureInfo]::InvariantCulture)
  Assert-StoreLease
  if ((Read-StoreInstance 'vmId') -ine $data.prepared.memberVmId -or
      (Read-StoreInstance 'resourceId') -ine $data.memberResourceId -or
      $data.workflowCommit -cnotmatch '^[a-f0-9]{40}$' -or $data.ciphertextSha256 -cnotmatch '^[a-f0-9]{64}$' -or
      $data.receiver.blobHostname -cnotmatch '^ttstore[a-z0-9]{13}\.blob\.core\.windows\.net$' -or
      $data.receiver.endpointPrivateAddress -cnotmatch '^10\.64\.0\.[0-9]{1,3}$' -or
      [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or
      (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test' -or
      (Get-CimInstance Win32_OperatingSystem).BuildNumber -cne '20348' -or
      (Get-WindowsFeature -Name Web-Server).Installed -or (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue)) {
    throw 'Original uninstalled no-IIS member required'
  }

  $stage = 'bootstrap'
  # The same-lease receiver owner provisions this directory and keeps the age
  # recipient identity and the controller binding here, outside the media blob.
  $roleRoot = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration'
  $roleItem = Get-Item -LiteralPath $roleRoot -Force
  foreach ($ancestor in @('C:\ProgramData','C:\ProgramData\TokenTimer')) {
    $item = Get-Item -LiteralPath $ancestor -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Unexpected ancestor of the protected Store role directory'
    }
  }
  $roleAcl = Get-Acl -LiteralPath $roleRoot
  $roleOwner = $roleAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  if (-not $roleItem.PSIsContainer -or ($roleItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      -not $roleAcl.AreAccessRulesProtected -or $roleOwner -notin @('S-1-5-18','S-1-5-32-544')) {
    throw 'Original protected Store role directory required'
  }
  foreach ($rule in $roleAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
    if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')) {
      throw 'Unexpected Store role directory access'
    }
  }
  $scratch = Join-Path $roleRoot ('run-' + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $scratch | Out-Null
  $created = $true
  $sourceZip = Join-Path $scratch 'source.zip'
  $nodeZip = Join-Path $scratch 'node.zip'
  $pwshZip = Join-Path $scratch 'pwsh.zip'
  Get-StoreBootstrapArchive "https://codeload.github.com/tokentimerch/tokentimer-core/zip/$($data.workflowCommit)" $sourceZip $data.sourceArchiveSha256 0
  Get-StoreBootstrapArchive 'https://nodejs.org/dist/v24.22.3/node-v24.22.3-win-x64.zip' $nodeZip `
    'e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f' 0
  Get-StoreBootstrapArchive 'https://github.com/PowerShell/PowerShell/releases/download/v7.6.9/PowerShell-7.6.9-win-x64.zip' $pwshZip `
    'ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d' 2
  Expand-Archive -LiteralPath $sourceZip -DestinationPath (Join-Path $scratch 'source')
  Expand-Archive -LiteralPath $nodeZip -DestinationPath (Join-Path $scratch 'tools')
  Expand-Archive -LiteralPath $pwshZip -DestinationPath (Join-Path $scratch 'pwsh')
  $source = Join-Path $scratch "source\tokentimer-core-$($data.workflowCommit)"
  $nodeExe = Join-Path $scratch 'tools\node-v24.22.3-win-x64\node.exe'
  Assert-StoreHash $nodeExe '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'
  $env:PATH = (Join-Path $scratch 'pwsh') + ';' + $env:PATH
  $env:CERTOPS_ADCS_DISPOSABLE_LAB = '1'

  $stage = 'private-intake'
  Test-StorePrivateDns
  $requestUri = 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F'
  $token = Invoke-RestMethod -UseBasicParsing -TimeoutSec 5 -Uri $requestUri -Headers @{Metadata='true'}
  $ciphertext = Join-Path $scratch 'handoff.age'
  $blobUri = "https://$($data.receiver.blobHostname)/store-media/store-calibration-$($data.ciphertextSha256).age"
  try {
    $headers = @{Authorization="Bearer $($token.access_token)";'x-ms-version'='2023-11-03'}
    $client = [Net.HttpWebRequest]::Create($blobUri)
    $client.Proxy = $null
    $client.AllowAutoRedirect = $false
    $client.Timeout = 30000
    $client.ReadWriteTimeout = 30000
    foreach ($header in $headers.GetEnumerator()) { $client.Headers[$header.Key] = $header.Value }
    $response = $client.GetResponse()
    try {
      if ([int]$response.StatusCode -ne 200 -or $response.ContentLength -lt 1 -or $response.ContentLength -gt (256MB)) {
        throw 'Original ciphertext was unavailable or unbounded'
      }
      $stream = $response.GetResponseStream()
      $output = [IO.File]::Open($ciphertext,'CreateNew','Write','None')
      try {
        $buffer = [byte[]]::new(65536)
        $size = 0L
        while (($count = $stream.Read($buffer,0,$buffer.Length)) -gt 0) {
          Assert-StoreLease
          $size += $count
          if ($size -gt $response.ContentLength) { throw 'The sealed handoff exceeded its declared length' }
          $output.Write($buffer,0,$count)
        }
        if ($size -ne $response.ContentLength) { throw 'Incomplete sealed handoff' }
        $output.Flush($true)
      } finally { $output.Dispose(); $stream.Dispose() }
    } finally { $response.Dispose() }
  } finally { $token = $null; $headers = $null }
  Test-StorePrivateDns
  Assert-StoreHash $ciphertext $data.ciphertextSha256

  $stage = 'staged-media'
  $metadataPath = Join-Path $scratch 'continuation.json'
  [IO.File]::WriteAllText($metadataPath,($data | ConvertTo-Json -Depth 15 -Compress),[Text.UTF8Encoding]::new($false))
  & (Join-Path $scratch 'pwsh\pwsh.exe') -NoProfile -NonInteractive -File `
    (Join-Path $source 'infra/certops-adcs/unseal-store-calibration-media.ps1') `
    -MetadataPath $metadataPath -RoleRoot $roleRoot -Ciphertext $ciphertext -Stage (Join-Path $scratch 'media')
  if ($LASTEXITCODE -ne 0) { throw 'Scoped sealed media staging failed' }
  $stage = 'native-runtime'
  Assert-StoreLease
  $result.nativeFailurePhase = 'audit-readers'
  $result.commandLineAuditRestored = $false
  . (Join-Path $source 'infra/certops-adcs/store-calibration-process-audit.ps1')
  $auditPolicyParent = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',$true)
  $auditPolicy = Enable-StoreCalibrationProcessAudit $auditPolicyParent
  $result.nativeFailurePhase = 'unavailable'
  $previousPreference = $ErrorActionPreference
  try {
    # Windows PowerShell can terminate on redirected native stderr with Stop.
    $ErrorActionPreference = 'Continue'
    $native = @(& $nodeExe (Join-Path $source 'infra/certops-adcs/run-store-calibration-member.cjs') `
      $metadataPath $roleRoot (Join-Path $scratch 'media') 2>$null)
    $nativeExitCode = $LASTEXITCODE
  } finally { $ErrorActionPreference = $previousPreference }
  if ($nativeExitCode -ne 0 -or $native.Count -ne 1) {
    if ($nativeExitCode -ne 0 -and $native.Count -eq 1 -and $native[0] -is [string]) {
      if ($native[0] -cmatch '\ACERTOPS_STORE_MEMBER_EXECUTION_FAILED=(pre-admission|github-receiver|controller-tls|media|issuance|ca-reader|audit-readers|etw|checkpoint-relay|installation|drainage|cleanup)\z') {
        $result.nativeFailurePhase = $Matches[1]
      } elseif ($native[0] -cmatch '\ACERTOPS_STORE_MEMBER_EXECUTION_FAILED=audit-readers:((?:cng|security):(?:role-key|probe-ready|role-launch|reader-ready|cng-stimulus|marker-stimulus|startup-evidence|receipt-flush|receipt-readback|receipt-flush-no-response|receipt-flush-http-status|receipt-flush-response-format|receipt-flush-response-proof|receipt-flush-write-reply|receipt-flush-window|startup-child-error|startup-child-exit|startup-child-stderr|startup-child-stderr-before-delivery|startup-child-stderr-delivery-pending|startup-child-stderr-ack-written|startup-peer-broker|startup-peer-reader|startup-peer-input-unavailable|startup-peer-input-wire|startup-peer-event-signal|startup-peer-evt-next|startup-peer-evt-next-stale|startup-peer-evt-next-invalid-position|startup-peer-evt-next-access-denied|startup-peer-evt-next-invalid-handle|startup-peer-evt-next-invalid-parameter|startup-peer-evt-next-incomplete-result|startup-peer-event-render|startup-peer-event-validation|startup-peer-audit-transition|startup-peer-cursor|startup-peer-output-wire|startup-peer-deadline|startup-child-close|startup-framing|startup-catchup-timeout|startup-ending-ack|startup-create|startup-open|startup-publication|startup-cursor))\z') {
        $result.nativeFailurePhase = 'audit-readers'
        $result.nativeAuditFailureStep = $Matches[1]
      } elseif ($native[0] -cmatch '\ACERTOPS_STORE_MEMBER_EXECUTION_FAILED=etw:(role-config|file-guard|actor-spawn|actor-config|actor-ready|actor-pipes|bind-loss|bind-loss-wire|bind-loss-identity|bind-loss-pid|bind-loss-filetime|bind-loss-image|bind-loss-sid|bind-loss-broker|bind-loss-ancestry|bind-loss-trace|bind-loss-actor|bind-loss-timeout|bind-loss-ack|bind-loss-reader-ended|bind-loss-reader-deadline|bind-loss-reader-owner-ended|bind-loss-reader-broker-error|bind-loss-reader-broker-exit|bind-loss-reader-broker-close|bind-loss-reader-pipe-error|bind-loss-reader-protocol|bind-loss-reader-command-write|bind-loss-reader-ack-write|bind-loss-reader-receipt-flush|bind-loss-reader-receipt-readback|bind-loss-reader-stderr-ack-pending|bind-loss-reader-stderr-ack-written|bind-loss-reader-peer-broker|bind-loss-reader-peer-reader|bind-loss-reader-peer-input-unavailable|bind-loss-reader-peer-input-wire|bind-loss-reader-peer-event-signal|bind-loss-reader-peer-evt-next|bind-loss-reader-peer-evt-next-stale|bind-loss-reader-peer-evt-next-invalid-position|bind-loss-reader-peer-evt-next-access-denied|bind-loss-reader-peer-evt-next-invalid-handle|bind-loss-reader-peer-evt-next-invalid-parameter|bind-loss-reader-peer-evt-next-incomplete-result|bind-loss-reader-peer-event-render|bind-loss-reader-peer-event-validation|bind-loss-reader-peer-audit-transition|bind-loss-reader-peer-cursor|bind-loss-reader-peer-output-wire|bind-loss-reader-peer-deadline|process-trace-ready|process-trace-binding)\z') {
        $result.nativeFailurePhase = 'etw'
        $result.nativeEtwFailureStep = $Matches[1]
      } elseif ($native[0] -cmatch '\ACERTOPS_STORE_MEMBER_EXECUTION_FAILED=installation:(guard-held|scm-before|invoke|prepared|publication)(?::(drain|read-after))?\z') {
        $result.nativeFailurePhase = 'installation'
        $result.nativeInstallationFailureStep = $Matches[1]
        if ($Matches.ContainsKey(2)) { $result.nativeInstallationRollbackFailureStep = $Matches[2] }
      }
    }
    throw 'Original member execution failed'
  }
  $result.Remove('nativeFailurePhase')
  $stage = 'calibration'
  $proof = $native | ConvertFrom-Json
  if ($proof.evidenceSha256 -cnotmatch '^[a-f0-9]{64}$' -or $proof.evidenceReceiptId -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Independently reopened native drainage result required'
  }
  . (Join-Path $source 'infra/certops-adcs/store-calibration-receipt-refs.ps1')
  $nativeReceiptRefs = Read-StoreNativeReceiptRefs $proof.nativeReceiptRefs $proof.evidenceReceiptId $proof.evidenceSha256
  if ($proof.PSObject.Properties.Name -ccontains 'nativeObservationReadback') {
    $nativeObservationReadback = Read-StoreNativeObservationReadback $proof.nativeObservationReadback $nativeReceiptRefs $proof.evidenceReceiptId $proof.evidenceSha256
  }
  $result.evidenceSha256 = $proof.evidenceSha256
  $result.evidenceReceiptId = $proof.evidenceReceiptId
  $ok = $true
} catch {
  # Underlying HTTP errors and private runtime details stay on the member.
  $ok = $false
} finally {
  try {
    if ($auditPolicy) {
      Restore-StoreCalibrationProcessAudit $auditPolicy
      $result.commandLineAuditRestored = $true
    }
  } catch { $ok = $false }
  finally { if ($auditPolicyParent) { $auditPolicyParent.Dispose() } }
  if ($created) {
    try {
      $service = Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'"
      if ($null -ne $service) { throw 'The original service still requires verified cleanup' }
      if ((Resolve-Path -LiteralPath $scratch).Path -cne $scratch -or
          (Split-Path -Parent $scratch) -cne $roleRoot -or
          (Split-Path -Leaf $scratch) -cnotmatch '^run-[a-f0-9]{32}$' -or
          ((Get-Item -LiteralPath $scratch -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          @(Get-ChildItem -LiteralPath $scratch -Force -Attributes ReparsePoint -Recurse).Count) {
        throw 'Private Store scratch ownership changed'
      }
      Remove-Item -LiteralPath $scratch -Recurse -Force
      $result.stagingCleanupVerified = -not (Test-Path -LiteralPath $scratch)
      $result.cleanupVerified = $ok -and $result.stagingCleanupVerified -and $result.commandLineAuditRestored
    } catch { $result.cleanupVerified = $false }
  }
  $result.stage = if ($ok -and $result.cleanupVerified) { 'complete' } else { $stage }
  if ($result.stage -ceq 'complete') {
    $result.nativeReceiptRefs = $nativeReceiptRefs
    if ($null -ne $nativeObservationReadback) { $result.nativeObservationReadback = $nativeObservationReadback }
  }
  $json = $result | ConvertTo-Json -Depth 4 -Compress
  Write-Output ('CERTOPS_STORE_CALIBRATION_RESULT=' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))
}
if ($result.stage -cne 'complete') { exit 1 }
