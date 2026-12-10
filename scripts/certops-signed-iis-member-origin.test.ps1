# Exercise the real guest receipt guards. OS, IMDS and CA RPC are doubled.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$path = Join-Path $PSScriptRoot '../infra/certops-adcs/Read-SignedIisMemberOrigin.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($declaration in $ast.EndBlock.Statements) {
  if ($declaration -is [Management.Automation.Language.FunctionDefinitionAst]) {
    . ([scriptblock]::Create($declaration.Extent.Text))
  }
}

$now = [DateTimeOffset]::UtcNow
$inputOrigin = @{
  PrepareRunId = '100'
  PrepareAttempt = '2'
  CandidateSha = 'a' * 40
  SubscriptionId = [guid]'10000000-0000-4000-8000-000000000001'
  MemberVmId = [guid]'10000000-0000-4000-8000-000000000002'
  LeaseCreatedAt = $now.AddHours(-1).ToString('o')
  LeaseExpiresAt = $now.AddHours(3).ToString('o')
  RootCaCertificateSha256 = 'b' * 64
  MemberMachineSidSha256 = 'd' * 64
}

function Reset-OriginFixture {
  $script:metadata = @{
    subscriptionId = $inputOrigin.SubscriptionId.ToString('D')
    resourceGroupName = 'tt-certops-100-2'
    name = 'windows-agent'
    vmId = $inputOrigin.MemberVmId.ToString('D')
    tagsList = @(
      [pscustomobject]@{ name = 'purpose'; value = 'certops-adcs-qualification' }
      [pscustomobject]@{ name = 'candidateSha'; value = $inputOrigin.CandidateSha }
      [pscustomobject]@{ name = 'expiresAt'; value = $inputOrigin.LeaseExpiresAt }
    )
  }
  $script:requests = @()
  $script:machine = [pscustomobject]@{ PartOfDomain = $true; Domain = 'lab.certops.test'; SystemType = 'x64-based PC' }
  $script:os = [pscustomobject]@{ ProductType = 3; BuildNumber = '20348' }
  $script:sid = 'S-1-5-18'
  $script:secureChannel = $true
  $script:feature = [pscustomobject]@{ Installed = $true }
  $script:agent = $null
  $script:memberAccountSha256 = $inputOrigin.MemberMachineSidSha256
  $script:caDigest = $inputOrigin.RootCaCertificateSha256
  $script:caReads = 0
  $script:afterCa = {}
}

function Invoke-RestMethod {
  param([switch]$UseBasicParsing,[int]$TimeoutSec,[int]$MaximumRedirection,[hashtable]$Headers,[uri]$Uri)
  $part = $Uri.Segments[-1]
  $format = if ($part -ceq 'tagsList') { 'json' } else { 'text' }
  if ($Uri.Scheme -cne 'http' -or $Uri.Host -cne '169.254.169.254' -or $Uri.Port -ne 80 -or
      $Uri.AbsolutePath -cne "/metadata/instance/compute/$part" -or
      $Uri.Query -cne "?api-version=2021-02-01&format=$format" -or
      $Headers.Count -ne 1 -or $Headers.Metadata -cne 'true' -or $TimeoutSec -ne 5 -or
      $MaximumRedirection -ne 0 -or -not $UseBasicParsing -or -not $metadata.ContainsKey($part)) {
    throw 'Test observed an unauthorized metadata request'
  }
  $script:requests += $part
  if ($part -ceq 'tagsList') { ,$metadata[$part] } else { $metadata[$part] }
}
function Get-SignedIisLocalSid { $script:sid }
function Test-ComputerSecureChannel { $script:secureChannel }
function Get-CimInstance {
  param([string]$ClassName,[string]$Filter)
  switch -CaseSensitive ($ClassName) {
    'Win32_ComputerSystem' { $script:machine }
    'Win32_OperatingSystem' { $script:os }
    'Win32_Service' {
      if ($Filter -cne "Name='TokenTimerAgent'") { throw 'Unexpected service lookup' }
      $script:agent
    }
    default { throw 'Unexpected CIM read' }
  }
}
function Get-WindowsFeature {
  [CmdletBinding()]param([string]$Name)
  if ($Name -cne 'Web-Server') { throw 'Unexpected feature lookup' }
  $script:feature
}
function Read-SignedIisMemberMachineSidSha256 { $script:memberAccountSha256 }
function Read-SignedIisRootCaSha256 {
  $script:caReads++
  . $script:afterCa
  $script:caDigest
}

function Assert-OriginRefused([hashtable]$Expected, [string]$Message, [int]$ExpectedCaReads) {
  try {
    $null = Read-SignedIisMemberOrigin $Expected
    throw 'Expected a refusal before issuing any receipt'
  } catch {
    if ($_.Exception.Message -cne $Message) { throw }
  }
  if ($script:caReads -ne $ExpectedCaReads) { throw 'Earlier guard did not bound the CA read' }
}

Reset-OriginFixture
$proof = Read-SignedIisMemberOrigin $inputOrigin
$observed = [DateTimeOffset]::Parse($proof.observedAt,[Globalization.CultureInfo]::InvariantCulture)
$rawGroupId = '/subscriptions/' + $inputOrigin.SubscriptionId.ToString('D') + '/resourceGroups/tt-certops-100-2'
if ($proof.scope -cne 'signed-iis-member-origin-readback' -or $proof.prepareRunId -cne '100' -or
    $proof.prepareAttempt -cne '2' -or $proof.candidateSha -cne $inputOrigin.CandidateSha -or
    $proof.leaseCreatedAt -cne $inputOrigin.LeaseCreatedAt -or $proof.leaseExpiresAt -cne $inputOrigin.LeaseExpiresAt -or
    $observed -lt $now -or $observed -ge $now.AddHours(3) -or
    $proof.windowsBuild -cne '20348' -or -not $proof.localSystem -or -not $proof.ownedDomain -or
    -not $proof.webServerInstalled -or -not $proof.agentServiceAbsent -or
    $proof.observedRootCaCertificateSha256 -cne $inputOrigin.RootCaCertificateSha256 -or
    $proof.memberMachineSidSha256 -cne $inputOrigin.MemberMachineSidSha256 -or
    $proof.resourceGroupSha256 -cne (Get-SignedIisSha256 ([Text.Encoding]::UTF8.GetBytes($rawGroupId))) -or
    $proof.memberVmIdSha256 -cne (Get-SignedIisSha256 ([Text.Encoding]::ASCII.GetBytes($inputOrigin.MemberVmId.ToString('D')))) -or
    ($script:requests -join ',') -cne 'subscriptionId,resourceGroupName,name,vmId,tagsList,subscriptionId,resourceGroupName,name,vmId,tagsList' -or
    $script:caReads -ne 1) {
  throw 'The origin receipt did not retain the exact independently pinned scope'
}
$json = $proof | ConvertTo-Json -Compress
if ($json.Contains($inputOrigin.SubscriptionId.ToString('D')) -or $json.Contains($inputOrigin.MemberVmId.ToString('D')) -or
    $json.Contains('tt-certops-100-2')) { throw 'Receipt exposed raw Azure resource identifiers' }

Reset-OriginFixture
$script:memberAccountSha256 = 'f' * 64
Assert-OriginRefused $inputOrigin 'IIS member AD account differs from the original CA readback' 0
Reset-OriginFixture
$script:afterCa = { $script:memberAccountSha256 = 'f' * 64 }
Assert-OriginRefused $inputOrigin 'IIS member AD account changed during readback' 1

Reset-OriginFixture
$expired = $inputOrigin.Clone()
$expired.LeaseCreatedAt = $now.AddHours(-5).ToString('o')
$expired.LeaseExpiresAt = $now.AddHours(-1).ToString('o')
Assert-OriginRefused $expired 'Original IIS qualification lease is inactive' 0
if ($script:requests.Count) { throw 'An expired lease reached metadata' }
$wrongDuration = $inputOrigin.Clone()
$wrongDuration.LeaseExpiresAt = $now.AddHours(5).ToString('o')
Assert-OriginRefused $wrongDuration 'Unsupported IIS qualification lease duration' 0

Reset-OriginFixture
$script:metadata.tagsList[2].value = $now.AddHours(4).ToString('o')
Assert-OriginRefused $inputOrigin 'Original IIS member purpose, candidate or lease tag differs' 0
Reset-OriginFixture
$script:metadata.tagsList[1].value = 'c' * 40
Assert-OriginRefused $inputOrigin 'Original IIS member purpose, candidate or lease tag differs' 0
Reset-OriginFixture
$script:metadata.tagsList += [pscustomobject]@{ name = 'expiresAt'; value = $inputOrigin.LeaseExpiresAt }
Assert-OriginRefused $inputOrigin 'Original IIS member purpose, candidate or lease tag differs' 0
Reset-OriginFixture
$script:metadata.vmId = '10000000-0000-4000-8000-000000000003'
Assert-OriginRefused $inputOrigin 'Original IIS member VM identity differs' 0
Reset-OriginFixture
$script:metadata.resourceGroupName = 'tt-certops-100-1'
Assert-OriginRefused $inputOrigin 'Original IIS member VM identity differs' 0
Reset-OriginFixture
$script:afterCa = { $script:metadata.vmId = '10000000-0000-4000-8000-000000000003' }
Assert-OriginRefused $inputOrigin 'Original IIS member VM identity differs' 1

Reset-OriginFixture
$script:sid = 'S-1-5-19'
Assert-OriginRefused $inputOrigin 'Expected the protected IIS command under LocalSystem' 0
Reset-OriginFixture
$script:secureChannel = $false
Assert-OriginRefused $inputOrigin 'Expected the original x64 Windows Server domain member' 0
Reset-OriginFixture
$script:os.ProductType = 1
Assert-OriginRefused $inputOrigin 'Expected the original x64 Windows Server domain member' 0
Reset-OriginFixture
$script:feature.Installed = $false
Assert-OriginRefused $inputOrigin 'Web-Server must be installed on the original IIS member' 0
Reset-OriginFixture
$script:agent = [pscustomobject]@{ Name = 'TokenTimerAgent' }
Assert-OriginRefused $inputOrigin 'Expected the IIS member before any agent service installation' 0
Reset-OriginFixture
$script:afterCa = { $script:agent = [pscustomobject]@{ Name = 'TokenTimerAgent' } }
Assert-OriginRefused $inputOrigin 'Expected the IIS member before any agent service installation' 1
Reset-OriginFixture
$script:afterCa = { $script:feature.Installed = $false }
Assert-OriginRefused $inputOrigin 'Web-Server must be installed on the original IIS member' 1
Reset-OriginFixture
$script:afterCa = { $script:os.BuildNumber = '26100' }
Assert-OriginRefused $inputOrigin 'Windows build differs after the IIS origin readback' 1

Reset-OriginFixture
$script:caDigest = 'c' * 64
Assert-OriginRefused $inputOrigin 'IIS member root CA differs from the independently pinned certificate' 1
Write-Output 'IIS origin fixture: exact receipt and 19 fail-closed cases'
