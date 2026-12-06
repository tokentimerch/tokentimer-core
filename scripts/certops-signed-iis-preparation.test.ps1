# Run the real IIS preparation branch and cleanup decision with local doubles.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$infra = Join-Path $repo 'infra/certops-adcs'
. (Join-Path $infra 'signed-iis-preparation.ps1')
. (Join-Path $infra 'Invoke-SignedIisOrigin.ps1')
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
$script:includeCaNativeRole = $false
$script:originBytes = @{}
$publicStageData = @{}
$receipts = [Collections.Generic.List[string]]::new()
$WindowsVersion = '2022'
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
  if ($name -like 'certops-iis-templates-*.ps1') {
    $expectedCases = [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $infra 'safety-cases.json')))
    if ($Machine -cne 'domain-ca' -or $Marker -cne 'CERTOPS_STAGE=isolated-template-matrix-published' -or
        ![IO.File]::ReadAllText($Script).Contains($expectedCases)) { throw 'Unexpected prepared IIS template stage' }
    $script:guests += 'templates.ps1'
    return
  }
  $stages = [ordered]@{
    'domain-member.ps1' = 'windows-agent:CERTOPS_STAGE=member-joined-reboot-required'
    'domain-verify.ps1' = 'windows-agent:CERTOPS_STAGE=domain-member-ca-rpc-verified'
    'language-verify.ps1' = "${Machine}:CERTOPS_STAGE=installed-language-verified"
    'windows-tools.ps1' = 'windows-agent:CERTOPS_STAGE=isolated-candidate-windows-tools-built'
    'browser-windows-tools.ps1' = 'windows-agent:CERTOPS_STAGE=locked-domain-browser-ready'
    'Protect-SignedIisAcceptanceRuntime.ps1' = 'windows-agent:CERTOPS_STAGE=protected-signed-iis-acceptance-runtime'
  }
  if ($Machine -cnotin @('domain-ca','windows-agent') -or $stages[$name] -cne "${Machine}:$Marker") {
    throw 'Preparation reached an unreviewed stage'
  }
  if ($name -ceq 'domain-member.ps1' -and 'IisMode=required' -cnotin $Parameters) { throw 'Expected the IIS member profile' }
  if ($name -cin @('windows-tools.ps1','browser-windows-tools.ps1') -and 'SignedIisRuntimeOnly=1' -cnotin $Parameters) {
    throw 'IIS preparation must build tools without installing the service'
  }
  if ($name -ceq 'Protect-SignedIisAcceptanceRuntime.ps1') {
    if ("MemberVmId=$memberId" -cnotin $Parameters -or "LeaseExpiresAt=$expiresAt" -cnotin $Parameters) {
      throw 'Runtime was not bound to the original member and lease'
    }
    $runtime = [ordered]@{
      scope = 'signed-iis-acceptance-runtime-v1'; resourceGroupSha256 = Get-CertOpsIisTextSha256 $groupId
      memberVmIdSha256 = Get-CertOpsIisTextSha256 $memberId; workflowCommit = $candidateSha; expiresAt = $expiresAt
      tlsSha256 = $script:fixtureControllerTlsSha256; runtimeSha256 = 'e' * 64; browserRuntimeSha256 = 'f' * 64
      serviceAbsent = $true; officerProtected = $true
    } | ConvertTo-Json -Compress
    $publicStageData.CERTOPS_IIS_RUNTIME = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($runtime))
  }
  $script:guests += $name
}
function Restart-LabMachine([string]$Name) {
  if ($Name -cne 'windows-agent') { throw 'Unexpected fixture restart' }
  $script:guests += 'restart-member'
}
function Start-ControlPlane { $script:guests += 'control-plane-start' }
function Refresh-LabAuthentication { $script:guests += 'fixture-auth-refresh' }

function Invoke-CertOpsVmRunCommand {
  param($SubscriptionId,$ResourceGroup,$Machine,[string]$Script,[string[]]$Parameters,$TimeoutSeconds,$RefreshAuthentication)
  if ($SubscriptionId -cne $env:AZURE_SUBSCRIPTION_ID -or $ResourceGroup -cne $env:LAB_GROUP -or
      $TimeoutSeconds -le 0 -or $TimeoutSeconds -gt ($createdAt.AddHours(4) - [DateTimeOffset]::UtcNow).TotalSeconds) {
    throw 'Wrong originally scoped ARM input'
  }
  switch -CaseSensitive ($Machine) {
    'control-plane' {
      if ($Script -cne [IO.File]::ReadAllText((Join-Path $infra 'browser-control-plane.sh')) -or
          "candidate=$candidateSha" -cnotin $Parameters) { throw 'Unexpected dashboard bootstrap' }
      $script:guests += 'dashboard-ready'
      return [pscustomobject]@{ value = @([pscustomobject]@{ message = 'CERTOPS_STAGE=private-same-origin-dashboard-ready' }) }
    }
    'domain-ca' { $file = 'Read-SignedIisCaOrigin.ps1'; $marker = 'CERTOPS_SIGNED_IIS_CA_ORIGIN' }
    'windows-agent' { $file = 'Read-SignedIisMemberOrigin.ps1'; $marker = 'CERTOPS_SIGNED_IIS_ORIGIN' }
    default { throw 'Unexpected fixture ARM target' }
  }
  if ($Script -cne [IO.File]::ReadAllText((Join-Path $infra $file)) -or
      "CandidateSha=$candidateSha" -cnotin $Parameters -or "LeaseExpiresAt=$expiresAt" -cnotin $Parameters) {
    throw 'Unexpected original IIS reader or lease'
  }
  $rootCa = 'c' * 64
  $memberSidSha256 = 'a' * 64
  $common = @{
    memberMachineSidSha256 = $memberSidSha256
    prepareRunId = $env:GITHUB_RUN_ID; prepareAttempt = $env:GITHUB_RUN_ATTEMPT; candidateSha = $candidateSha
    resourceGroupSha256 = Get-CertOpsIisTextSha256 $groupId
    leaseCreatedAt = $createdAt.ToString('o'); leaseExpiresAt = $expiresAt; observedAt = [DateTimeOffset]::UtcNow.AddSeconds(-1).ToString('o')
  }
  if ($Machine -ceq 'domain-ca') {
    if ("CaVmId=$caId" -cnotin $Parameters) { throw 'Unexpected original IIS CA identity' }
    $caState = if ($script:failOrigin) { 'Stopped' } else { 'Running' }
    $receipt = $common + @{
      scope = 'signed-iis-ca-origin-readback'; caVmIdSha256 = Get-CertOpsIisTextSha256 $caId
      certSvcState = $caState; rootCaCertificateSha256 = $rootCa
    }
    if ($script:includeCaNativeRole) { $receipt.nativeAdmission = $true }
  } else {
    if ("MemberVmId=$memberId" -cnotin $Parameters -or "RootCaCertificateSha256=$rootCa" -cnotin $Parameters -or
        "MemberMachineSidSha256=$memberSidSha256" -cnotin $Parameters) {
      throw 'Member readback did not pin the original CA root and member'
    }
    $receipt = $common + @{
      scope = 'signed-iis-member-origin-readback'; memberVmIdSha256 = Get-CertOpsIisTextSha256 $memberId
      observedRootCaCertificateSha256 = $rootCa; localSystem = $true; ownedDomain = $true
      agentServiceAbsent = $true; webServerInstalled = $true; windowsBuild = '20348'
    }
  }
  $script:guests += $file
  $bytes = [Text.Encoding]::UTF8.GetBytes(($receipt | ConvertTo-Json -Compress))
  $script:originBytes[$Machine] = $bytes
  [pscustomobject]@{ status = 'Succeeded'; value = @([pscustomobject]@{ message = "$marker=" + [Convert]::ToBase64String($bytes) }) }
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
foreach ($name in @('New-TemplateStageScript','Get-SignedIisPreparationStageTimeout')) {
  $matches = @($ast.FindAll({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
  },$true))
  if ($matches.Count -ne 1) { throw 'Expected one stock preparation helper' }
  . ([scriptblock]::Create($matches[0].Extent.Text))
}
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
  $env:RUNNER_TEMP = $fixture
  $key = [Security.Cryptography.RSA]::Create(2048)
  try {
    $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=fixture.invalid',$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1),[DateTimeOffset]::UtcNow.AddHours(1))
    try {
      $controllerPem = $certificate.ExportCertificatePem()
      $script:fixtureControllerTlsSha256 = $certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant()
      $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($controllerPem)
      try { if ($publicCertificate.HasPrivateKey) { throw 'Expected strictly public controller PEM' } }
      finally { $publicCertificate.Dispose() }
    } finally { $certificate.Dispose() }
    $other = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=other.fixture.invalid',$key,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $certificate = $other.CreateSelfSigned([DateTimeOffset]::UtcNow.AddHours(-1),[DateTimeOffset]::UtcNow.AddHours(1))
    try {
      if ($certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -ceq $script:fixtureControllerTlsSha256) {
        throw 'Expected a different valid controller certificate for the substitution test'
      }
      $otherPem = $certificate.ExportCertificatePem()
    } finally { $certificate.Dispose() }
  } finally { $key.Dispose() }
  $controllerPemPath = Join-Path $fixture 'certops-api-public.pem'
  [IO.File]::WriteAllText($controllerPemPath,$controllerPem)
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
  [IO.File]::WriteAllText($controllerPemPath,$otherPem)
  try { Assert-Refused { & $early } 'Public IIS runtime receipt does not bind the prepared controller TLS certificate' }
  finally { [IO.File]::WriteAllText($controllerPemPath,$controllerPem) }
  if ($script:guests[-1] -cne 'Protect-SignedIisAcceptanceRuntime.ps1' -or
      (Test-Path -LiteralPath 'qualification-results/signed-iis-preparation.json')) {
    throw 'A substituted TLS certificate reached origin readback or receipt publication'
  }
  $script:failOrigin = $true
  Assert-Refused { & $early } 'IIS origin receipt differs from the provisioner binding for certSvcState'
  if ($script:guests[-1] -cne 'Read-SignedIisCaOrigin.ps1') { throw 'Member readback ran before CA origin was verified' }
  $receiptPath = 'qualification-results/signed-iis-preparation.json'
  if (Test-Path -LiteralPath $receiptPath) { throw 'A failed preparation published a receipt' }
  $script:failOrigin = $false
  $script:includeCaNativeRole = $true
  Assert-Refused { & $early } 'Unexpected IIS origin receipt schema'
  if (Test-Path -LiteralPath $receiptPath) { throw 'The origin reader published an unexpected native role' }
  $script:includeCaNativeRole = $false
  $script:guests = @()
  & $early
  $expectedStages = @('domain-member.ps1','restart-member','domain-verify.ps1','language-verify.ps1','language-verify.ps1',
    'templates.ps1','control-plane-start','fixture-auth-refresh','dashboard-ready','windows-tools.ps1',
    'browser-windows-tools.ps1','Protect-SignedIisAcceptanceRuntime.ps1','Read-SignedIisCaOrigin.ps1','Read-SignedIisMemberOrigin.ps1')
  if ($script:continued -or ($script:guests -join ',') -cne ($expectedStages -join ',')) {
    throw 'IIS preparation did not stop before the worker and agent'
  }
  $originalReceipt = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $receiptPath).Path)
  $retained = $originalReceipt | ConvertFrom-Json -AsHashtable -DateKind String
  $cleanupFromArtifact = [Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($retained.cleanupProofBase64))
  if ($cleanupFromArtifact -cne $env:IIS_JANITOR_PROOF -or
      (Get-CertOpsIisTextSha256 $cleanupFromArtifact) -cne $retained.cleanupProofSha256) {
    throw 'The original janitor proof bytes were not retained'
  }

  foreach ($retainedOrigin in @(@{ prefix='ca'; machine='domain-ca' },@{ prefix='member'; machine='windows-agent' })) {
    $raw = $script:originBytes[$retainedOrigin.machine]
    if ($retained[$retainedOrigin.prefix + 'ReceiptBase64'] -cne [Convert]::ToBase64String($raw) -or
        $retained[$retainedOrigin.prefix + 'ReceiptSha256'] -cne (Get-CertOpsIisOriginSha256 $raw)) {
      throw 'The original IIS CA or member receipt bytes were not retained'
    }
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
  Write-Output 'Signed IIS preparation fixture: public TLS pin and substitution, exact CA/member receipts, and fail-closed preparation/retention'
} finally {
  Pop-Location
  $expectedRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
  $resolved = (Resolve-Path -LiteralPath $fixture).Path
  if (-not $resolved.StartsWith($expectedRoot,[StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing to remove fixture outside temporary scope' }
  Remove-Item -LiteralPath $resolved -Recurse -Force
}
