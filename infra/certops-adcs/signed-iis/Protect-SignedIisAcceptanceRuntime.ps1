<# Runs on the original disposable member through the stock provisioning command.
The existing forest credential stays as a DPAPI LocalSystem record under the IIS role.
Only the runtime, TLS and member readback are eligible for the preparation proof. #>
param(
  [Parameter(Mandatory)][string]$DomainPassword,
  [Parameter(Mandatory)][string]$ResourceGroup,
  [Parameter(Mandatory)][string]$SubscriptionId,
  [Parameter(Mandatory)][string]$CandidateSha,
  [Parameter(Mandatory)][string]$MemberVmId,
  [Parameter(Mandatory)][string]$LeaseCreatedAt,
  [Parameter(Mandatory)][string]$LeaseExpiresAt
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$utf8=[Text.UTF8Encoding]::new($false,$true)
function Get-SignedIisRuntimeSha([byte[]]$Bytes) {
  $hash=[Security.Cryptography.SHA256]::Create()
  try { return [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
  finally { $hash.Dispose() }
}
$uuid='^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
if ($DomainPassword.Length -lt 16 -or $DomainPassword.Length -gt 256 -or $ResourceGroup -cnotmatch '^tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$' -or
    $SubscriptionId -cnotmatch $uuid -or $MemberVmId -cnotmatch $uuid -or $CandidateSha -cnotmatch '^[a-f0-9]{40}$' -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18' -or
    (Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test' -or !(Get-WindowsFeature Web-Server).Installed -or
    (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue)) {
  throw 'Original pre-install LocalSystem IIS member required'
}
$created=[DateTimeOffset]::ParseExact($LeaseCreatedAt,'o',[Globalization.CultureInfo]::InvariantCulture)
$expiry=[DateTimeOffset]::ParseExact($LeaseExpiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
if ($created.Offset -ne [TimeSpan]::Zero -or $expiry.Offset -ne [TimeSpan]::Zero -or ($expiry-$created).TotalHours -notin @(4,8) -or
    [DateTimeOffset]::UtcNow -lt $created -or $expiry -le [DateTimeOffset]::UtcNow.AddMinutes(30)) {
  throw 'Original IIS runtime lease has insufficient remaining time'
}

Add-Type -AssemblyName System.Net.Http
$handler=[Net.Http.HttpClientHandler]::new()
$handler.UseProxy=$false
$handler.AllowAutoRedirect=$false
$client=[Net.Http.HttpClient]::new($handler)
try {
  $client.Timeout=[TimeSpan]::FromSeconds(5)
  $client.MaxResponseContentBufferSize=32768
  $client.DefaultRequestHeaders.Add('Metadata','true')
  $vm=$client.GetStringAsync('http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01').GetAwaiter().GetResult() |
    ConvertFrom-Json
} finally { $client.Dispose() }
$group="/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
if ($vm.name -cne 'windows-agent' -or $vm.vmId -ine $MemberVmId -or
    $vm.resourceId -ine "$group/providers/Microsoft.Compute/virtualMachines/windows-agent") { throw 'Wrong original IIS member runtime' }
foreach ($tag in @{purpose='certops-adcs-qualification';candidateSha=$CandidateSha;expiresAt=$LeaseExpiresAt}.GetEnumerator()) {
  $readback=@($vm.tagsList | Where-Object name -CEQ $tag.Key)
  if ($readback.Count -ne 1 -or $readback[0].value -cne $tag.Value) { throw 'Original IIS runtime ownership differs' }
}

$runtime='C:\ttqualification'
$runtimePath=Join-Path $runtime 'runtime.json'
$browserPath=Join-Path $runtime 'browser-runtime.json'
$publicTls=Join-Path $runtime 'api-public.pem'
foreach ($path in $runtimePath,$browserPath,$publicTls) {
  $item=Get-Item -LiteralPath $path -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 2 -or $item.Length -gt 65536) {
    throw 'Expected the original bounded IIS runtime record'
  }
}
$runtimeBytes=[IO.File]::ReadAllBytes($runtimePath)
$binding=$utf8.GetString($runtimeBytes) | ConvertFrom-Json
$browser=Get-Content -LiteralPath $browserPath -Raw | ConvertFrom-Json
if ($binding.candidateSha -cne $CandidateSha -or $browser.candidateSha -cne $CandidateSha -or
    $binding.buildMode -cne 'signed-iis-harness-only' -or
    $binding.source -cne "$runtime\source\tokentimer-core-$CandidateSha" -or
    $binding.node -cne "$runtime\tools\node-v24.22.3-win-x64\node.exe" -or
    $browser.browserCache -cne "$runtime\browser-cache" -or
    !(Test-Path -LiteralPath $binding.node -PathType Leaf) -or !(Test-Path -LiteralPath $binding.source -PathType Container)) {
  throw 'Original IIS runtime source or browser differs'
}
$pem=[IO.File]::ReadAllText($publicTls)
$certificates=[regex]::Matches($pem,'-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----')
if ($certificates.Count -ne 1) { throw 'Expected the original HTTPS controller certificate' }
$tls=[Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($certificates[0].Groups[1].Value))
try { $tlsSha=Get-SignedIisRuntimeSha $tls.RawData } finally { $tls.Dispose() }

$role='C:\ProgramData\TokenTimer\CertOpsSignedIis'
$sids=@('S-1-5-18','S-1-5-32-544')
foreach ($directory in @('C:\ProgramData','C:\ProgramData\TokenTimer')) {
  $null=[IO.Directory]::CreateDirectory($directory)
  $item=Get-Item -LiteralPath $directory -Force
  if (!$item.PSIsContainer -or $item.FullName -cne $directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Original private IIS runtime path differs'
  }
}
if (!(Test-Path -LiteralPath $role)) {
  $acl=[Security.AccessControl.DirectorySecurity]::new()
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($sids[0]))
  foreach ($sid in $sids) {
    $rule=[Security.AccessControl.FileSystemAccessRule]::new(
      [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
  }
  $null=[IO.Directory]::CreateDirectory($role,$acl)
}
$item=Get-Item -LiteralPath $role -Force
$acl=Get-Acl -LiteralPath $role
if (!$item.PSIsContainer -or $item.FullName -cne $role -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    !$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
      $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $sids
    }).Count) { throw 'Original IIS runtime role is not protected' }

$receipt=[ordered]@{scope='signed-iis-acceptance-runtime-v1';resourceGroupSha256=(Get-SignedIisRuntimeSha ($utf8.GetBytes($group)));
  memberVmIdSha256=(Get-SignedIisRuntimeSha ($utf8.GetBytes($MemberVmId)));workflowCommit=$CandidateSha;expiresAt=$LeaseExpiresAt;
  tlsSha256=$tlsSha;runtimeSha256=(Get-SignedIisRuntimeSha $runtimeBytes);
  browserRuntimeSha256=(Get-SignedIisRuntimeSha ([IO.File]::ReadAllBytes($browserPath)));serviceAbsent=$true;officerProtected=$true}
$receiptBytes=$utf8.GetBytes(($receipt|ConvertTo-Json -Compress))
$receiptSha=Get-SignedIisRuntimeSha $receiptBytes
$credentialPath=Join-Path $role 'acceptance-officer.dpapi'
$receiptPath=Join-Path $role 'acceptance-runtime.json'
if ((Test-Path -LiteralPath $credentialPath) -or (Test-Path -LiteralPath $receiptPath)) {
  throw 'The original IIS runtime credential and receipt must be new'
}
Add-Type -AssemblyName System.Security
$plain=$utf8.GetBytes($DomainPassword)
$DomainPassword=$null
$protected=$null
$credentialCreated=$false
$receiptCreated=$false
$verified=$false
try {
  $protected=[Security.Cryptography.ProtectedData]::Protect($plain,$utf8.GetBytes($receiptSha),[Security.Cryptography.DataProtectionScope]::CurrentUser)
  [Array]::Clear($plain,0,$plain.Length)
  $store=[IO.File]::Open($credentialPath,'CreateNew','Write','None')
  $credentialCreated=$true
  try { $store.Write($protected,0,$protected.Length);$store.Flush($true) } finally { $store.Dispose() }
  $readback=[IO.File]::Open($receiptPath,'CreateNew','Write','None')
  $receiptCreated=$true
  try { $readback.Write($receiptBytes,0,$receiptBytes.Length);$readback.Flush($true) } finally { $readback.Dispose() }
  if ((Get-FileHash -LiteralPath $receiptPath).Hash.ToLowerInvariant() -cne $receiptSha -or
      (Get-FileHash -LiteralPath $credentialPath).Hash.ToLowerInvariant() -cne (Get-SignedIisRuntimeSha $protected) -or
      [DateTimeOffset]::UtcNow -ge $expiry.AddMinutes(-30)) {
    throw 'Original IIS runtime did not survive exact bounded readback'
  }
  $verified=$true
} finally {
  [Array]::Clear($plain,0,$plain.Length)
  if ($protected) { [Array]::Clear($protected,0,$protected.Length) }
  if (!$verified) {
    if ($receiptCreated) { Remove-Item -LiteralPath $receiptPath -Force }
    if ($credentialCreated) { Remove-Item -LiteralPath $credentialPath -Force }
  }
}
Write-Output ('CERTOPS_IIS_RUNTIME=' + [Convert]::ToBase64String($receiptBytes))
Write-Output 'CERTOPS_STAGE=protected-signed-iis-acceptance-runtime'
