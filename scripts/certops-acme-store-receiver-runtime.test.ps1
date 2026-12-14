$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$source = Join-Path $PSScriptRoot '../infra/certops-adcs'
. (Join-Path $source 'store-noiis-prepare-guard.ps1')
. (Join-Path $source 'arm-operation.ps1')
. (Join-Path $source 'store-acme-receiver-runtime.ps1')

function Require-Refusal([scriptblock]$Operation, [string]$Message) {
  try { & $Operation | Out-Null } catch {
    if ($_.Exception.Message -notlike "*$Message*") { throw }
    return
  }
  throw "Unexpected ACME acceptance for $Message"
}

$env:GITHUB_RUN_ID = '921'
$env:GITHUB_SHA = 'a' * 40
$env:STORE_REVIEWED_WORKFLOW_SHA = $env:GITHUB_SHA
$rawRequest = 'offline ARM command fixture'
$requestBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($rawRequest))
$env:STORE_CALIBRATION_MANIFEST_SHA256 = Get-CertOpsStoreHash $rawRequest
$env:AZURE_SUBSCRIPTION_ID = '11111111-1111-4111-8111-111111111111'
$env:AZURE_CLIENT_ID = '22222222-2222-4222-8222-222222222222'
$vm = '33333333-3333-4333-8333-333333333333'
$now = [DateTimeOffset]::Parse('2030-01-01T00:00:00Z')
$expiry = '2030-01-01T01:00:00.0000000+00:00'
$profile = Get-Content -Raw -LiteralPath (Join-Path $source 'store-acme-python-runtime.json') | ConvertFrom-Json -AsHashtable
$runtime = @{node = @{archiveSha256 = 'e612af99f626ab415ea225af6bce5c971feb448cb5cae250bb1c3fa50c5f7d9f'
    executableSha256 = '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'}
  python = @{archiveSha256 = $profile.archiveSha256; executableSha256 = $profile.executableSha256}}
$binding = @{
  workflowCommit = $env:GITHUB_SHA
  requestBase64 = $requestBase64
  approval = @{reviewer='tokentimerch';runId=$env:GITHUB_RUN_ID;attempt='1';manifestSha256=$env:STORE_CALIBRATION_MANIFEST_SHA256}
  prepared = @{scope='store-preparation-inputs-only';memberVmId=$vm; preparationDigest=('c'*64)
    mediaSource=('e'*40);custodyDigest=('d'*64);resourceGroup='tt-certops-800-1';prepareRunId='800';prepareAttempt='1';expiresAt=$expiry}
  registration = @{runId='800';runAttempt='1';resourceGroup='tt-certops-800-1';expiresAt=$expiry
    subscriptionSha256=(Get-CertOpsStoreHash $env:AZURE_SUBSCRIPTION_ID)
    provisionClientSha256=(Get-CertOpsStoreHash $env:AZURE_CLIENT_ID); cleanupClientSha256=('d'*64)}
  request = @{member=@{memberVmId=$vm;preparationSha256=('c'*64);expiresAt=$expiry};runtime=$runtime}
}
$sourceHash = 'e' * 64
$runName = 'run-' + ('f' * 32)
$command = New-StoreAcmeRuntimeCommand $binding $sourceHash $vm $runName $now
$guest = Get-StoreAcmeRuntimeGuestScript
$tokens = $null
$errors = $null
[void][Management.Automation.Language.Parser]::ParseInput($guest,[ref]$tokens,[ref]$errors)
if ($errors.Count -or $guest -notmatch 'function Get-StoreBootstrapArchive' -or
    $guest -notmatch 'install-acme-member-python\.ps1' -or $guest -notmatch 'install-store-acme-member-recipient\.ps1' -or
    $guest -match 'CERTOPS_REVIEWED_STORE_BOOTSTRAP_FUNCTIONS') {
  throw 'The exact Stock acquisition and ACME installers must be in the executable guest'
}

Require-Refusal { New-StoreAcmeRuntimeCommand $binding '' $vm $runName $now } 'source archive'
Require-Refusal { New-StoreAcmeRuntimeCommand $binding $sourceHash 'wrong' $runName $now } 'Windows member'
Require-Refusal { New-StoreAcmeRuntimeCommand $binding $sourceHash $vm $runName ($now.AddHours(1)) } 'lease expired'
$invalid = $binding.Clone()
$invalid.approval = $null
Require-Refusal { New-StoreAcmeRuntimeCommand $invalid $sourceHash $vm $runName $now } 'protected ACME approval'
$invalid = $binding.Clone()
$invalid.requestBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('changed'))
Require-Refusal { New-StoreAcmeRuntimeCommand $invalid $sourceHash $vm $runName $now } 'request bytes changed'
$invalid = $binding.Clone()
$invalid.workflowCommit = 'b' * 40
Require-Refusal { New-StoreAcmeRuntimeCommand $invalid $sourceHash $vm $runName $now } 'source archive'
$invalid = $binding.Clone()
$invalid.registration = $binding.registration.Clone()
$invalid.registration.resourceGroup = 'tt-certops-801-1'
Require-Refusal { New-StoreAcmeRuntimeCommand $invalid $sourceHash $vm $runName $now } 'provisioning identity and scope'

$dir = 'C:\ProgramData\TokenTimer\CertOpsStoreCalibration\' + $runName
$record = @{
  scope='store-acme-member-runtime-readback-v1'; sourceCommit=$command.SourceCommit; sourceArchiveSha256=$sourceHash
  requestSha256=$command.RequestSha256; receiverRunId=$command.ReceiverRunId; memberVmId=$vm
  memberResourceId=$command.MemberResourceId; expiresAt=$expiry; runDirectory=$dir
  recipient=@{possessionVerified=$true; roleAclSha256=('1'*64);identityAclSha256=('2'*64)}
  runtime=@{node=$runtime.node + @{path="$dir\tools\node-v24.22.3-win-x64\node.exe"}
    python=$runtime.python + @{path="$dir\tools\python\python.exe"}}
}
function New-RuntimeTestResponse($Record) {
  $json = $Record | ConvertTo-Json -Depth 5 -Compress
  [pscustomobject]@{value=@(@{code='ComponentStatus/StdOut/succeeded';message=('CERTOPS_STORE_ACME_RUNTIME='+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)))})}
}

# Intercept the terminal ARM transport while exercising the maintained Windows
# Run Command body and protected guest envelope.
function Invoke-CertOpsArmOperation {
  param($Uri,$SubscriptionId,$Body,$RefreshAuthentication,$TimeoutSeconds,$PollSeconds)
  $expected = "https://management.azure.com$($command.MemberResourceId)/runCommand?api-version=2024-07-01"
  $action = $Body | ConvertFrom-Json -AsHashtable
  if ($Uri -cne $expected -or $SubscriptionId -cne $env:AZURE_SUBSCRIPTION_ID -or $TimeoutSeconds -ne 240 -or
      $action.commandId -cne 'RunPowerShellScript' -or $action.parameters.Count -ne 0 -or $action.script.Count -ne 1) {
    throw 'ACME ARM action escaped the original Windows member'
  }
  $envelope = [regex]::Match($action.script[0],"certopsGuestEnvelope='([A-Za-z0-9+/=]+)'")
  if (-not $envelope.Success) { throw 'Maintained stock parameter envelope missing' }
  $decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($envelope.Groups[1].Value)) |
    ConvertFrom-Json -AsHashtable
  if ($decoded.script -cne $guest -or $decoded.parameters.Count -ne $command.Count) { throw 'Guest command changed in ARM' }
  foreach ($entry in $decoded.parameters) {
    if ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($entry.valueBase64)) -cne $command[$entry.name]) {
      throw 'Protected ACME guest parameter changed'
    }
  }
  return New-RuntimeTestResponse $record
}
$arguments = @($command.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
$response = Invoke-CertOpsVmRunCommand -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $binding.registration.resourceGroup `
  -Machine windows-agent -Script $guest -Parameters $arguments -TimeoutSeconds 240
$seen = Read-StoreAcmeRuntimeReadback $response $command $runtime $now
if ($seen.runtime.python.executableSha256 -cne $profile.executableSha256) { throw 'Verified runtime evidence differs' }
$empty = @{value=@(@{code='ComponentStatus/StdOut/succeeded';message=''})}
Require-Refusal { Read-StoreAcmeRuntimeReadback $empty $command $runtime $now } 'attestation required'
$errorStatus = @{value=@(@{code='ComponentStatus/StdOut/failed';message=$response.value[0].message})}
Require-Refusal { Read-StoreAcmeRuntimeReadback $errorStatus $command $runtime $now } 'Successful original'
foreach ($name in @('sourceArchiveSha256','memberVmId','expiresAt','requestSha256')) {
  $substitution = $record.Clone()
  $substitution[$name] = 'substituted'
  $altered = New-RuntimeTestResponse $substitution
  Require-Refusal { Read-StoreAcmeRuntimeReadback $altered $command $runtime $now } "differs for $name"
}
$substitution = $record.Clone()
$substitution.recipient = @{possessionVerified=$true; roleAclSha256=('1'*64)}
$altered = New-RuntimeTestResponse $substitution
Require-Refusal { Read-StoreAcmeRuntimeReadback $altered $command $runtime $now } 'possession and ACL attestation required'
'ACME_RECEIVER_RUNTIME_CONTRACT_PASSED'
