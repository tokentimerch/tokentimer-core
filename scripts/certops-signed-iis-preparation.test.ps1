# Run the real IIS preparation branch and cleanup decision with local doubles.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$infra = Join-Path $repo 'infra/certops-adcs'
. (Join-Path $infra 'signed-iis-preparation.ps1')
. (Join-Path $infra 'store-noiis-prepare-guard.ps1')

$env:GITHUB_ACTIONS = 'true'
$env:GITHUB_REPOSITORY = 'tokentimerch/tokentimer-core'
$env:GITHUB_REF = 'refs/heads/main'
$env:GITHUB_WORKFLOW_REF = 'tokentimerch/tokentimer-core/.github/workflows/certops-enterprise-adcs-qualification.yml@refs/heads/main'
$env:GITHUB_EVENT_NAME = 'workflow_dispatch'
$env:GITHUB_SHA = 'a' * 40
$env:GITHUB_RUN_ID = '420'
$env:GITHUB_RUN_ATTEMPT = '1'
$env:QUALIFICATION_SCOPE = 'signed-iis-prepare'
$env:AZURE_SUBSCRIPTION_ID = '10000000-0000-4000-8000-000000000001'
$cleanupClient = '10000000-0000-4000-8000-000000000002'
$prepareClient = '10000000-0000-4000-8000-000000000003'
$caId = '10000000-0000-4000-8000-000000000004'
$memberId = '10000000-0000-4000-8000-000000000005'
$ResourceGroup = 'tt-certops-420-1'
$env:LAB_GROUP = $ResourceGroup
$Location = 'swedencentral'
$Language = 'en-US'
$password = 'fixture-password'
$candidateSha = $env:GITHUB_SHA
$createdAt = [DateTimeOffset]::UtcNow.AddMinutes(-10)
$expiresAt = $createdAt.AddHours(4).ToString('o')
$groupId = "/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$ResourceGroup"
$mode = 'active'
$scheduleConclusion = 'success'
$fixtureAzureTrace = [Collections.Generic.List[string]]::new()
$script:guests = @()
$script:teardowns = @()
$script:failOrigin = $false
$script:wrongVm = $false
$script:wrongExpiry = $false

function Invoke-RestMethod {
  param([uri]$Uri,[hashtable]$Headers,[int]$TimeoutSec,[int]$MaximumRedirection)
  if ($Uri.Host -cne 'api.github.com' -or $TimeoutSec -ne 15 -or $MaximumRedirection -ne 0 -or $Headers.ContainsKey('Authorization')) {
    throw 'Unexpected fixture GitHub operation'
  }
  if ($Uri.AbsolutePath -ceq '/repos/tokentimerch/tokentimer-core/actions/workflows/certops-adcs-lab-janitor.yml') {
    return [pscustomobject]@{id=21;state=$mode;path='.github/workflows/certops-adcs-lab-janitor.yml'}
  }
  if ($Uri.AbsolutePath -ceq '/repos/tokentimerch/tokentimer-core/actions/workflows/21/runs' -and
      $Uri.Query -ceq '?branch=main&event=schedule&status=completed&per_page=1') {
    return [pscustomobject]@{workflow_runs=@([pscustomobject]@{
      id=22;workflow_id=21;status='completed';conclusion=$scheduleConclusion;event='schedule';head_branch='main'
      repository=[pscustomobject]@{full_name='tokentimerch/tokentimer-core'}
    })}
  }
  throw 'Unexpected fixture public metadata coordinate'
}
function az {
  $global:LASTEXITCODE = 0
  $pair = $args[0..1] -join ' '
  $fixtureAzureTrace.Add($pair)
  if ($pair -ceq 'account show') { return $env:AZURE_SUBSCRIPTION_ID }
  if ($pair -ceq 'group list') {
    if ($env:AZURE_CLIENT_ID -cne $cleanupClient) { throw 'Janitor was read under the provisioner identity' }
    return (@(@{name='tt-certops-100-1';purpose='certops-adcs-qualification';expiresAt=$createdAt.ToString('o')}) | ConvertTo-Json -AsArray)
  }
  if ($pair -notin @('group show','vm show') -or
      $args[[array]::IndexOf($args,'--subscription')+1] -cne $env:AZURE_SUBSCRIPTION_ID) {
    throw 'Unexpected or mutating fixture Azure call'
  }
  $resource = $args[[array]::IndexOf($args,'--name')+1]
  $tags = @{purpose='certops-adcs-qualification';candidateSha=$candidateSha;expiresAt=$expiresAt}
  if ($pair -ceq 'group show' -and $resource -ceq $ResourceGroup) {
    $tags.createdAt = $createdAt.ToString('o')
    if ($script:wrongExpiry) { $tags.expiresAt = $createdAt.AddHours(8).ToString('o') }
    return (@{id=$groupId;name=$ResourceGroup;location=$Location;properties=@{provisioningState='Succeeded'};tags=$tags} |
      ConvertTo-Json -Depth 5 -Compress)
  }
  if ($pair -ceq 'vm show' -and $resource -cin @('domain-ca','windows-agent') -and
      $args[[array]::IndexOf($args,'--resource-group')+1] -ceq $ResourceGroup) {
    $id = if ($resource -ceq 'domain-ca') { $caId } else { $memberId }
    $vmResourceId = "$groupId/providers/Microsoft.Compute/virtualMachines/$resource"
    if ($script:wrongVm -and $resource -ceq 'windows-agent') { $vmResourceId = $vmResourceId.Replace($ResourceGroup,'tt-certops-420-2') }
    return (@{id=$vmResourceId;vmId=$id;provisioningState='Succeeded';tags=$tags} | ConvertTo-Json -Depth 4 -Compress)
  }
  throw 'Unexpected fixture target'
}
function Invoke-Stage($Machine,$Script,$Marker,$Parameters) {
  $name = [IO.Path]::GetFileName($Script)
  if ($name -cnotin @('domain-member.ps1','domain-verify.ps1','language-verify.ps1')) { throw 'Preparation reached an installation or test stage' }
  if ($name -ceq 'domain-member.ps1' -and 'IisMode=required' -cnotin $Parameters) { throw 'Expected the IIS member profile' }
  $script:guests += $name
}
function Restart-LabMachine([string]$Name) {
  if ($Name -cne 'windows-agent') { throw 'Unexpected fixture restart' }
  $script:guests += 'restart-member'
}
function Refresh-LabAuthentication { throw 'Fixture cannot obtain credentials' }
function Invoke-CertOpsSignedIisOrigin {
  param($SubscriptionId,$ResourceGroup,$PrepareRunId,$PrepareAttempt,$CandidateSha,$CaVmId,$MemberVmId,
    $LeaseCreatedAt,$LeaseExpiresAt,$RefreshAuthentication)
  if ($CaVmId -cne $caId -or $MemberVmId -cne $memberId -or $CandidateSha -cne $candidateSha -or
      $LeaseCreatedAt -cne $createdAt.ToString('o') -or $LeaseExpiresAt -cne $expiresAt) {
    throw 'Wrong originally scoped origin inputs'
  }
  $script:guests += 'origin-readback'
  if ($script:failOrigin) { throw 'Fixture CA proof failed' }
  $ca = '{"scope":"signed-iis-ca-origin-readback","fixture":true}'
  $member = '{"scope":"signed-iis-member-origin-readback","fixture":true}'
  [pscustomobject]@{
    caReceiptBytes=[Text.Encoding]::UTF8.GetBytes($ca);caReceiptSha256=(Get-CertOpsIisTextSha256 $ca)
    memberReceiptBytes=[Text.Encoding]::UTF8.GetBytes($member);memberReceiptSha256=(Get-CertOpsIisTextSha256 $member)
  }
}
function Invoke-FakeCleanup([string]$ResourceGroup,[string]$HoldForDiagnosis) {
  if ($ResourceGroup -cne $env:LAB_GROUP) { throw 'Cleanup target changed' }
  $script:teardowns += $HoldForDiagnosis
}
function Assert-Refused([scriptblock]$Action,[string]$Message) {
  try { & $Action; throw 'Expected a refusal' }
  catch { if ($_.Exception.Message -cne $Message) { throw } }
}

$provision = Join-Path $infra 'provision-lab.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($provision,[ref]$null,[ref]$null)
$blocks = @($ast.FindAll({
  param($node)
  $node -is [Management.Automation.Language.IfStatementAst] -and $node.Clauses[0].Item1.Extent.Text -ceq '$prepareSignedIis' -and
    $node.Extent.Text.Contains('Write-CertOpsIisPreparationReceipt')
},$true))
if ($blocks.Count -ne 1) { throw 'Expected exactly one actual preparation-only branch' }
$body = $blocks[0].Extent.Text.Replace('$PSScriptRoot','$infra')
$early = [scriptblock]::Create($body + [Environment]::NewLine + '$script:continued = $true')
$yaml = [IO.File]::ReadAllText((Join-Path $repo '.github/workflows/certops-enterprise-adcs-qualification.yml'))
$cleanup = [regex]::Match($yaml,'(?ms)^      - name: Destroy owned temporary resources\r?\n.*?^        run: \|\r?\n(?<run>(?:^          [^\r\n]*\r?\n)+)')
if (-not $cleanup.Success -or @([regex]::Matches($cleanup.Groups['run'].Value,'\./infra/certops-adcs/remove-owned-lab\.ps1')).Count -ne 1) {
  throw 'Missing original fallback cleanup command'
}
$teardown = [scriptblock]::Create($cleanup.Groups['run'].Value.Replace('./infra/certops-adcs/remove-owned-lab.ps1','Invoke-FakeCleanup'))

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('tt-signed-iis-preparation-fixture-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory $fixture
Push-Location $fixture
try {
  $env:GITHUB_OUTPUT = Join-Path $fixture 'output'
  $env:AZURE_CLIENT_ID = $cleanupClient
  Write-CertOpsIisJanitorProof $ResourceGroup
  $lines = Get-Content -LiteralPath $env:GITHUB_OUTPUT
  $env:IIS_JANITOR_PROOF = $lines[0].Substring('proof='.Length)
  $env:IIS_JANITOR_PROOF_SHA256 = $lines[1].Substring('sha256='.Length)
  if (($fixtureAzureTrace -join ',') -cne 'account show,group list') { throw 'Unexpected stock janitor resource read sequence' }
  $mode = 'disabled_manually'
  Assert-Refused { Write-CertOpsIisJanitorProof $ResourceGroup } 'Stock independent AD CS expiry janitor is unavailable'
  $mode = 'active'
  $scheduleConclusion = 'failure'
  Assert-Refused { Write-CertOpsIisJanitorProof $ResourceGroup } 'Stock expiry janitor has no successful latest completed main schedule'
  $scheduleConclusion = 'success'
  $env:AZURE_CLIENT_ID = $prepareClient
  $null = Read-CertOpsIisJanitorProof $ResourceGroup
  $env:AZURE_CLIENT_ID = $cleanupClient
  Assert-Refused { Read-CertOpsIisJanitorProof $ResourceGroup } 'IIS cleanup proof differs from the independently configured owner or subscription'
  $env:AZURE_CLIENT_ID = $prepareClient
  $oldRegistration = @{resourceGroup=$ResourceGroup;workflowCommit=$candidateSha;expiresAt=$expiresAt}
  if ((Read-CertOpsStoreMemberVmId -Registration $oldRegistration) -cne $memberId) {
    throw 'Historical no-IIS member coordinate changed'
  }

  $prepareSignedIis = $false
  $script:continued = $false
  & $early
  if (-not $script:continued -or $script:guests.Count -ne 0) { throw 'Historical path was diverted into the IIS preparation' }
  $prepareSignedIis = $true
  $script:continued = $false
  $script:wrongVm = $true
  Assert-Refused { & $early } 'Prepared Store member ownership or immutable VM ID could not be proven'
  if ($script:guests.Count -ne 0) { throw 'A substituted member reached a guest' }
  $script:wrongVm = $false
  $script:failOrigin = $true
  Assert-Refused { & $early } 'Fixture CA proof failed'
  $receiptPath = 'qualification-results/signed-iis-preparation.json'
  if (Test-Path -LiteralPath $receiptPath) { throw 'A failed preparation published a receipt' }
  $script:failOrigin = $false
  $script:guests = @()
  & $early
  if ($script:continued -or ($script:guests -join ',') -cne 'domain-member.ps1,restart-member,domain-verify.ps1,language-verify.ps1,language-verify.ps1,origin-readback') {
    throw 'IIS preparation did not stop before the worker and agent'
  }
  $originalReceipt = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $receiptPath).Path)
  $retained = $originalReceipt | ConvertFrom-Json -AsHashtable -DateKind String
  $cleanupFromArtifact = [Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($retained.cleanupProofBase64))
  if ($cleanupFromArtifact -cne $env:IIS_JANITOR_PROOF -or
      (Get-CertOpsIisTextSha256 $cleanupFromArtifact) -cne $retained.cleanupProofSha256) {
    throw 'The original janitor proof bytes were not retained'
  }

  $env:IIS_ORIGIN_ARTIFACT_ID = '999'
  $env:IIS_ORIGIN_ARTIFACT_DIGEST = 'd' * 64
  $lines = Get-Content -LiteralPath $env:GITHUB_OUTPUT
  $env:IIS_ORIGIN_RECEIPT_SHA256 = $lines[-1].Substring('receipt_sha256='.Length)
  Write-CertOpsIisPreparationHandoff $ResourceGroup
  $handoffLine = (Get-Content -LiteralPath $env:GITHUB_OUTPUT)[-1]
  $env:IIS_HANDOFF = $handoffLine.Substring('handoff='.Length)
  $env:IIS_EXPECTED_HANDOFF = '{0}:{1}:{2}' -f $env:IIS_ORIGIN_RECEIPT_SHA256,$env:IIS_ORIGIN_ARTIFACT_ID,$env:IIS_ORIGIN_ARTIFACT_DIGEST
  $env:IIS_HANDOFF_OK = '1'
  $env:HOLD_FOR_DIAGNOSIS = '0'
  & $teardown
  if ($script:teardowns.Count -ne 0) { throw 'Successful verified handoff destroyed its original lease' }

  $env:IIS_HANDOFF_OK = '0'
  $env:HOLD_FOR_DIAGNOSIS = '1'
  & $teardown
  $env:IIS_HANDOFF_OK = '1'
  $env:IIS_EXPECTED_HANDOFF = ''
  & $teardown
  $env:QUALIFICATION_SCOPE = 'operator-acceptance'
  & $teardown
  $env:HOLD_FOR_DIAGNOSIS = '0'
  & $teardown
  if (($script:teardowns -join ',') -cne '0,0,1,0') { throw 'The failed handoff or historical cleanup changed' }
  $env:QUALIFICATION_SCOPE = 'signed-iis-prepare'
  $script:wrongExpiry = $true
  Assert-Refused { Write-CertOpsIisPreparationHandoff $ResourceGroup } 'IIS preparation group, ownership or live stock expiry eligibility differs'
  $script:wrongExpiry = $false
  foreach ($substitution in @($null,[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"substituted":true}')))) {
    $tampered = $originalReceipt | ConvertFrom-Json -AsHashtable -DateKind String
    if ($null -eq $substitution) { $tampered.Remove('cleanupProofBase64') } else { $tampered.cleanupProofBase64 = $substitution }
    $tamperedJson = $tampered | ConvertTo-Json -Compress
    [IO.File]::WriteAllText((Resolve-Path -LiteralPath $receiptPath).Path,$tamperedJson)
    $env:IIS_ORIGIN_RECEIPT_SHA256 = Get-CertOpsIisTextSha256 $tamperedJson
    Assert-Refused { Write-CertOpsIisPreparationHandoff $ResourceGroup } 'IIS preparation handoff no longer names the original protected lease or janitor'
  }
  [IO.File]::WriteAllText((Resolve-Path -LiteralPath $receiptPath).Path,$originalReceipt)
  $env:IIS_ORIGIN_RECEIPT_SHA256 = Get-CertOpsIisTextSha256 $originalReceipt
  Add-Content -LiteralPath $receiptPath -Value 'fixture mismatch'
  Assert-Refused { Write-CertOpsIisPreparationHandoff $ResourceGroup } 'IIS preparation receipt changed before handoff'
  Write-Output 'Signed IIS preparation fixture: historical cleanup, verified pre-agent handoff, and fail-closed preparation/retention'
} finally {
  Pop-Location
  $expectedRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
  $resolved = (Resolve-Path -LiteralPath $fixture).Path
  if (-not $resolved.StartsWith($expectedRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing to remove fixture outside temporary scope' }
  Remove-Item -LiteralPath $resolved -Recurse -Force
}
