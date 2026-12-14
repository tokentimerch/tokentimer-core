param([Parameter(Mandatory)][string]$FixtureDirectory)

$ErrorActionPreference = 'Stop'
$infra = (Resolve-Path (Join-Path $PSScriptRoot '../../infra/certops-adcs')).Path
. (Join-Path $infra 'signed-iis-preparation.ps1')
. (Join-Path $infra 'Invoke-SignedIisOrigin.ps1')
foreach ($reader in 'Read-SignedIisCaOrigin.ps1','Read-SignedIisMemberOrigin.ps1') {
  $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $infra $reader),[ref]$null,[ref]$null)
  foreach ($declaration in $ast.EndBlock.Statements) {
    if ($declaration -is [Management.Automation.Language.FunctionDefinitionAst]) {
      . ([scriptblock]::Create($declaration.Extent.Text))
    }
  }
}

$env:GITHUB_ACTIONS = 'true'
$env:GITHUB_REPOSITORY = 'tokentimerch/tokentimer-core'
$env:GITHUB_REF = 'refs/heads/main'
$env:GITHUB_WORKFLOW_REF = 'tokentimerch/tokentimer-core/.github/workflows/certops-enterprise-adcs-qualification.yml@refs/heads/main'
$env:GITHUB_EVENT_NAME = 'workflow_dispatch'
$env:QUALIFICATION_SCOPE = 'signed-iis-prepare'
$env:GITHUB_SHA = 'a' * 40
$env:GITHUB_RUN_ID = '420'
$env:GITHUB_RUN_ATTEMPT = '1'
$env:AZURE_SUBSCRIPTION_ID = '10000000-0000-4000-8000-000000000001'
$provisionClient = '10000000-0000-4000-8000-000000000002'
$cleanupClient = '10000000-0000-4000-8000-000000000005'
$group = 'tt-certops-420-1'
$groupId = "/subscriptions/$env:AZURE_SUBSCRIPTION_ID/resourceGroups/$group"
$caId = '10000000-0000-4000-8000-000000000003'
$memberId = '10000000-0000-4000-8000-000000000004'
$lease = [DateTimeOffset]::UtcNow.AddMinutes(-1)
$createdAt = $lease.ToString('o')
$expiresAt = $lease.AddHours(4).ToString('o')
$location = 'swedencentral'
$rootSha = 'b' * 64
$memberAccountSha = 'd' * 64
$tags = @{purpose='certops-adcs-qualification';createdAt=$createdAt;expiresAt=$expiresAt;candidateSha=$env:GITHUB_SHA}
$armGroup = @{id=$groupId;name=$group;location=$location;properties=@{provisioningState='Succeeded'};tags=$tags}

# Only the OS, Azure and janitor reads are fixture boundaries.
function Get-SignedIisCaLocalSid { 'S-1-5-18' }
function Get-SignedIisLocalSid { 'S-1-5-18' }
function Assert-SignedIisOriginalCaVm($Expected, $Group) { if ($Group -cne 'tt-certops-420-1') { throw 'Fixture CA group changed' } }
function Assert-SignedIisOriginalVm($Expected, $Group) { if ($Group -cne 'tt-certops-420-1') { throw 'Fixture member group changed' } }
function Get-CimInstance($Class) {
  if ($Class -cne 'Win32_ComputerSystem') { throw 'Unexpected fixture computer lookup' }
  @{Name='tt-ca';PartOfDomain=$true;Domain='lab.certops.test'}
}
function Read-SignedIisActiveCaThumbprint { 'A' * 40 }
function Read-SignedIisPublicCaCertificate($Thumbprint) { ,([byte[]](1,2,3)) }
function Get-SignedIisPublicCaFingerprint($Der,$Thumbprint) { $rootSha }
function Read-SignedIisRootCaSha256 { $rootSha }
function Read-SignedIisCaMemberSidSha256 { $memberAccountSha }
function Read-SignedIisMemberMachineSidSha256 { $memberAccountSha }
function Read-SignedIisWindowsBuild { '20348' }
function Get-CertOpsIisJanitorWorkflow { @{id='99'} }
function Invoke-RestMethod($Uri, $Headers, $TimeoutSec, $MaximumRedirection) {
  if ($Uri -cne 'https://api.github.com/repos/tokentimerch/tokentimer-core/actions/workflows/99/runs?branch=main&event=schedule&status=completed&per_page=1' -or
      $Headers.ContainsKey('Authorization') -or $TimeoutSec -ne 15 -or $MaximumRedirection -ne 0) {
    throw 'Unexpected fixture janitor lookup'
  }
  @{workflow_runs=@(@{id=100;workflow_id='99';status='completed';conclusion='success';event='schedule';head_branch='main';
    repository=@{full_name='tokentimerch/tokentimer-core'}})}
}
function az {
  $global:LASTEXITCODE = 0
  switch -CaseSensitive ($args[0..1] -join ' ') {
    'account show' {
      if ($env:AZURE_CLIENT_ID -cne $cleanupClient) { throw 'Janitor lost its independent identity' }
      $env:AZURE_SUBSCRIPTION_ID
    }
    'group list' {
      if ($env:AZURE_CLIENT_ID -cne $cleanupClient) { throw 'Unexpected fixture cleanup listing' }
      '[]'
    }
    'group show' {
      if ($env:AZURE_CLIENT_ID -cne $provisionClient) { throw 'Preparation lost its own identity' }
      $armGroup | ConvertTo-Json -Compress
    }
    default { throw 'Unexpected fixture Azure operation' }
  }
}
function Invoke-CertOpsVmRunCommand($SubscriptionId,$ResourceGroup,$Machine,$Script,$Parameters,$TimeoutSeconds,$RefreshAuthentication) {
  if ($ResourceGroup -cne $group -or $SubscriptionId -cne $env:AZURE_SUBSCRIPTION_ID) { throw 'Fixture guest target changed' }
  $expected = @{}
  foreach ($param in $Parameters) {
    $pair = $param.Split('=',2)
    $expected[$pair[0]] = if ($pair[0] -in 'SubscriptionId','CaVmId','MemberVmId') { [guid]$pair[1] } else { $pair[1] }
  }
  switch -CaseSensitive ($Machine) {
    'domain-ca' {
      if ($expected.CaVmId -ne [guid]$caId) { throw 'Fixture CA ID changed' }
      $marker='CERTOPS_SIGNED_IIS_CA_ORIGIN'
      $guest=Read-SignedIisCaOrigin $expected
    }
    'windows-agent' {
      if ($expected.MemberVmId -ne [guid]$memberId) { throw 'Fixture member ID changed' }
      $marker='CERTOPS_SIGNED_IIS_ORIGIN'
      $guest=Read-SignedIisMemberOrigin $expected
    }
    default { throw 'Unexpected fixture guest target' }
  }
  $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($guest | ConvertTo-Json -Compress)))
  [pscustomobject]@{status='Succeeded';value=@([pscustomobject]@{message="$marker=$encoded"})}
}

Push-Location -LiteralPath $FixtureDirectory
try {
  $env:GITHUB_OUTPUT = Join-Path $FixtureDirectory 'step-output.txt'
  $env:AZURE_CLIENT_ID = $cleanupClient
  Write-CertOpsIisJanitorProof $group
  $output = Get-Content -LiteralPath $env:GITHUB_OUTPUT
  $env:IIS_JANITOR_PROOF = $output[0].Substring('proof='.Length)
  $env:IIS_JANITOR_PROOF_SHA256 = $output[1].Substring('sha256='.Length)
  $env:AZURE_CLIENT_ID = $provisionClient
  Assert-CertOpsIisPreparationWorkflow $group
  $origin = Invoke-CertOpsSignedIisOrigin -SubscriptionId $env:AZURE_SUBSCRIPTION_ID -ResourceGroup $group `
    -PrepareRunId $env:GITHUB_RUN_ID -PrepareAttempt $env:GITHUB_RUN_ATTEMPT -CandidateSha $env:GITHUB_SHA `
    -CaVmId $caId -MemberVmId $memberId -LeaseCreatedAt $createdAt -LeaseExpiresAt $expiresAt `
    -RefreshAuthentication { throw 'Fixture may never refresh authentication' }
  Write-CertOpsIisPreparationReceipt $group $location $createdAt $expiresAt $origin
  $zip = Join-Path $FixtureDirectory 'preparation.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory((Join-Path $FixtureDirectory 'qualification-results'),$zip)
  $env:IIS_ORIGIN_RECEIPT_SHA256 = @(Get-Content -LiteralPath $env:GITHUB_OUTPUT)[-1].Substring('receipt_sha256='.Length)
  $env:IIS_ORIGIN_ARTIFACT_ID = '501'
  $env:IIS_ORIGIN_ARTIFACT_DIGEST = (Get-FileHash -LiteralPath $zip).Hash.ToLowerInvariant()
  Write-CertOpsIisPreparationHandoff $group
  $handoff = (Get-Content -LiteralPath $env:GITHUB_OUTPUT)[-1].Substring('handoff='.Length)
  @{
    prepareSha=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT
    handoff=$handoff;workflowRef=$env:GITHUB_WORKFLOW_REF;subscriptionId=$env:AZURE_SUBSCRIPTION_ID
    provisionClientId=$provisionClient
    memberMachineSidSha256=$memberAccountSha
    janitorProofBase64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($env:IIS_JANITOR_PROOF))
    arm=@{
      group=$armGroup
      ca=@{id="$groupId/providers/Microsoft.Compute/virtualMachines/domain-ca";vmId=$caId;provisioningState='Succeeded';tags=$tags}
      member=@{id="$groupId/providers/Microsoft.Compute/virtualMachines/windows-agent";vmId=$memberId;provisioningState='Succeeded';tags=$tags}
    }
  } | ConvertTo-Json -Compress -Depth 8
} finally { Pop-Location }
