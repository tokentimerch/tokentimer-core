#Requires -Version 7.5
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$PlanPath,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PlanSha256,
  [Parameter(Mandatory)][string]$ToolkitPath,
  [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ToolkitSha256
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
$utf8=[Text.UTF8Encoding]::new($false,$true)
$shaPattern='^[a-f0-9]{64}$'

function Get-SignedIisIntakeSha([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Read-SignedIisIntakeBytes([string]$Path,[string]$Digest,[int]$Limit) {
  $item=Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -lt 2 -or
      $item.Length -gt $Limit) { throw 'Expected bounded original IIS intake bytes' }
  $bytes=[IO.File]::ReadAllBytes($item.FullName)
  if ($bytes.Length -ne $item.Length -or (Get-SignedIisIntakeSha $bytes) -cne $Digest) { throw 'Original IIS intake bytes differ' }
  return ,$bytes
}
function Assert-SignedIisPrivatePath([string]$Path,[switch]$Directory) {
  $item=Get-Item -LiteralPath $Path -Force
  if ($item.FullName -cne $Path -or $item.PSIsContainer -ne [bool]$Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Original IIS recipient path differs'
  }
  $acl=Get-Acl -LiteralPath $Path
  $sids=@('S-1-5-18','S-1-5-32-544')
  if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or ($Directory -and !$acl.AreAccessRulesProtected) -or
      @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $sids
      }).Count) { throw 'Original IIS recipient ACL differs' }
}
function Read-SignedIisIntakeMemberSid {
  if ($env:COMPUTERNAME -ine 'tt-agent' -or !(Test-ComputerSecureChannel)) {
    throw 'Expected the original IIS member secure channel'
  }
  $account=[Security.Principal.NTAccount]::new('TTQUAL','TT-AGENT$')
  $account.Translate([Security.Principal.SecurityIdentifier])
}
function Get-VerifiedSignedIisIntakeSidSha256([System.Collections.IDictionary]$IntakePlan) {
  if (!$IntakePlan.Contains('memberMachineSidSha256')) { return }
  $expected=$IntakePlan['memberMachineSidSha256']
  if ($expected -isnot [string] -or $expected -cnotmatch '^[a-f0-9]{64}$') {
    throw 'Invalid original IIS intake member account digest'
  }
  Assert-SignedIisLiveIntake
  $sid=Read-SignedIisIntakeMemberSid
  Assert-SignedIisLiveIntake
  if (!$sid.IsAccountSid() -or $sid.Value -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') {
    throw 'Original IIS intake member account SID is unavailable'
  }
  $measured=Get-SignedIisIntakeSha ([Text.Encoding]::ASCII.GetBytes($sid.Value))
  if ($measured -cne $expected) { throw 'Original IIS intake member AD account differs' }
  $measured
}
function Assert-SignedIisLiveIntake {
  $now=[DateTimeOffset]::UtcNow
  if ($now -lt $created -or $now -ge $expiry) { throw 'Original IIS intake lease expired' }
}

$kit=$utf8.GetString((Read-SignedIisIntakeBytes $ToolkitPath $ToolkitSha256 4096)) | ConvertFrom-Json -AsHashtable -DateKind String
$plan=$utf8.GetString((Read-SignedIisIntakeBytes $PlanPath $PlanSha256 8192)) | ConvertFrom-Json -AsHashtable -DateKind String
if ($kit.scope -cne 'signed-iis-private-intake-toolkit-v1' -or $plan.scope -cne 'signed-iis-private-intake-plan-v1' -or
    $plan.intakeToolkitSha256 -cne $ToolkitSha256 -or $plan.receiverWorkflowCommit -cne $kit.receiverWorkflowCommit -or
    $plan.receiverWorkflowCommit -cnotmatch '^[a-f0-9]{40}$' -or $plan.prepareWorkflowCommit -cnotmatch '^[a-f0-9]{40}$' -or
    $plan.subscriptionId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
    $plan.resourceGroupId -cnotmatch ('^/subscriptions/' + [regex]::Escape($plan.subscriptionId) +
      '/resourceGroups/tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}$') -or
    $plan.receiverRunId -cnotmatch '^[1-9][0-9]{0,15}$' -or $plan.receiverAttempt -cne '1' -or
    $plan.blobHostname -cnotmatch '^ttstore[a-z0-9]{13}\.blob\.core\.windows\.net$' -or
    $plan.endpointPrivateAddress -cnotmatch '^10\.64\.0\.(?:[7-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$' -or
    $plan.ciphertextSha256 -cnotmatch $shaPattern -or $plan.blobName -cne ("store-calibration-" + $plan.ciphertextSha256 + '.age') -or
    $plan.ciphertextBytes -isnot [long] -or $plan.ciphertextBytes -lt 22 -or $plan.ciphertextBytes -gt 256MB) {
  throw 'Original protected IIS intake inputs differ'
}
if ($plan.Contains('acceptanceRuntimeSha256') -and $plan.acceptanceRuntimeSha256 -cnotmatch $shaPattern) {
  throw 'Original IIS acceptance runtime digest is invalid'
}
$liveStaged=$plan.Contains('acceptanceRuntimeSha256') -and $kit.Contains('installedLifetimeSha256')
if ($plan.Contains('custodyReceiptBase64') -ne $liveStaged -or
    ($liveStaged -and $plan['custodyReceiptBase64'] -cnotmatch '^[a-zA-Z0-9+/=]{4,5464}$')) {
  throw 'The live IIS staged readback requires the exact custody receipt'
}
foreach ($name in @('resourceGroupSha256','receiverReadbackSha256','manifestSha256','memberVmIdSha256','memberPrincipalSha256',
    'readerReceiptSha256','descriptorSha256','recipientSha256','custodyReceiptSha256','putReceiptSha256','writerReceiptSha256')) {
  if ($plan[$name] -cnotmatch $shaPattern) { throw 'Original signed IIS intake binding is incomplete' }
}
if ((Get-SignedIisIntakeSha ($utf8.GetBytes($plan.resourceGroupId))) -cne $plan.resourceGroupSha256) {
  throw 'Original IIS resource group digest differs'
}
$created=[DateTimeOffset]::ParseExact($plan.leaseCreatedAt,'o',[Globalization.CultureInfo]::InvariantCulture)
$expiry=[DateTimeOffset]::ParseExact($plan.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
if ($created.Offset -ne [TimeSpan]::Zero -or $expiry.Offset -ne [TimeSpan]::Zero -or ($expiry-$created).TotalHours -notin @(4,8)) {
  throw 'Unexpected IIS intake lease'
}
Assert-SignedIisLiveIntake
$filesPath=@{
  (Join-Path $PSScriptRoot '../store-calibration-file-guard.ps1')=$kit.fileGuardSha256
  (Join-Path $PSScriptRoot 'Stage-SignedIisZip.ps1')=$kit.stageSha256
  (Join-Path $PSScriptRoot 'Assert-SignedIisZipEntries.ps1')=$kit.zipGuardSha256
  $PSCommandPath=$kit.payloadSha256
}
foreach ($path in $filesPath.Keys) {
  $null=Read-SignedIisIntakeBytes $path $filesPath[$path] 65536
}
. (Join-Path $PSScriptRoot '../store-calibration-file-guard.ps1')
. (Join-Path $PSScriptRoot 'Assert-SignedIisZipEntries.ps1')
$limits=Get-CertOpsSignedIisZipEntryLimits $plan.version
if ($plan.files.Count -ne $limits.Count) { throw 'The original IIS intake needs eight signed entries' }
foreach ($name in $plan.files.Keys) {
  if (!$limits.ContainsKey($name) -or $plan.files[$name] -cnotmatch $shaPattern) { throw 'Unexpected IIS media file in approved intake' }
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try { if ($identity.User.Value -cne 'S-1-5-18') { throw 'The original IIS intake requires LocalSystem' } }
finally { $identity.Dispose() }
if ((Get-CimInstance Win32_ComputerSystem).Domain -ine 'lab.certops.test' -or !(Get-Service W3SVC -ErrorAction SilentlyContinue) -or
    (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue)) { throw 'Expected the original joined IIS member before service installation' }

function Read-SignedIisImds([string]$Uri,[int]$Limit) {
  $handler=[Net.Http.HttpClientHandler]::new()
  $handler.UseProxy=$false
  $handler.AllowAutoRedirect=$false
  $client=[Net.Http.HttpClient]::new($handler)
  try {
    $client.Timeout=[TimeSpan]::FromSeconds(5)
    $client.MaxResponseContentBufferSize=$Limit
    $client.DefaultRequestHeaders.Add('Metadata','true')
    return $client.GetStringAsync($Uri).GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable -DateKind String
  } finally { $client.Dispose() }
}
$vm=Read-SignedIisImds 'http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01' 32768
$expectedTags=@{purpose='certops-adcs-qualification';candidateSha=$plan.prepareWorkflowCommit;expiresAt=$plan.expiresAt}
if ($vm.name -cne 'windows-agent' -or $vm.resourceId -ine ($plan.resourceGroupId + '/providers/Microsoft.Compute/virtualMachines/windows-agent') -or
    (Get-SignedIisIntakeSha ($utf8.GetBytes(([string]$vm.vmId).ToLowerInvariant()))) -cne $plan.memberVmIdSha256) {
  throw 'Original IIS member identity differs'
}
foreach ($name in $expectedTags.Keys) {
  $tags=@($vm.tagsList | Where-Object name -CEQ $name)
  if ($tags.Count -ne 1 -or $tags[0].value -cne $expectedTags[$name]) { throw 'Original IIS member ownership tag differs' }
}

function Assert-SignedIisPrivateDns {
  $records=@(Resolve-DnsName -Name $plan.blobHostname -Type A -DnsOnly -ErrorAction Stop |
    Where-Object Type -EQ 'A' | Select-Object -ExpandProperty IPAddress -Unique)
  if ($records.Count -ne 1 -or $records[0] -cne $plan.endpointPrivateAddress) { throw 'The original IIS Blob DNS differs' }
}
function Receive-SignedIisCiphertext([string]$File) {
  Assert-SignedIisLiveIntake
  Assert-SignedIisPrivateDns
  $token=$null
  $request=$null
  $response=$null
  $client=$null
  $cancel=[Threading.CancellationTokenSource]::new([int][Math]::Min(175000,($expiry-[DateTimeOffset]::UtcNow).TotalMilliseconds))
  try {
    $token=(Read-SignedIisImds 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F' 32768).access_token
    if ($token -cnotmatch '^[a-zA-Z0-9_.-]{100,16000}$' -or $token.Split('.').Count -ne 3) { throw 'Original IIS Storage token unavailable' }
    $encoded=$token.Split('.')[1].Replace('-','+').Replace('_','/')
    $padding=(4-$encoded.Length%4)%4
    $claims=$utf8.GetString([Convert]::FromBase64String($encoded + ('='*$padding))) | ConvertFrom-Json -AsHashtable
    if ($claims.aud -cnotin @('https://storage.azure.com','https://storage.azure.com/') -or
        (Get-SignedIisIntakeSha ($utf8.GetBytes(([string]$claims.oid).ToLowerInvariant()))) -cne $plan.memberPrincipalSha256) {
      throw 'The Storage token belongs to another IIS member identity'
    }
    # Connect directly to the approved endpoint while keeping the original
    # Blob DNS name for SNI and the platform certificate checks.
    if (!('TokenTimer.CertOps.IisBlobConnection' -as [type])) {
      Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
namespace TokenTimer.CertOps {
  public static class IisBlobConnection {
    public static SocketsHttpHandler Create(string host, IPAddress address) {
      return new SocketsHttpHandler {
        AllowAutoRedirect = false, UseProxy = false, ConnectTimeout = TimeSpan.FromSeconds(10),
        ConnectCallback = (context, cancellation) =>
          context.DnsEndPoint.Host == host && context.DnsEndPoint.Port == 443
            ? Connect(address, cancellation)
            : throw new IOException("Unexpected IIS Blob endpoint")
      };
    }
    private static async ValueTask<Stream> Connect(IPAddress address, CancellationToken cancellation) {
      var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
      try {
        await socket.ConnectAsync(new IPEndPoint(address, 443), cancellation);
        return new NetworkStream(socket, ownsSocket: true);
      } catch {
        socket.Dispose();
        throw;
      }
    }
  }
}
'@
    }
    $handler=[TokenTimer.CertOps.IisBlobConnection]::Create($plan.blobHostname,[Net.IPAddress]::Parse($plan.endpointPrivateAddress))
    $client=[Net.Http.HttpClient]::new($handler)
    $uri="https://$($plan.blobHostname)/store-media/$($plan.blobName)"
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$uri)
    $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
    $request.Headers.Add('x-ms-version','2023-11-03')
    $request.Headers.Add('x-ms-date',[DateTimeOffset]::UtcNow.ToString('R',[Globalization.CultureInfo]::InvariantCulture))
    $response=$client.SendAsync($request,[Net.Http.HttpCompletionOption]::ResponseHeadersRead,$cancel.Token).GetAwaiter().GetResult()
    [Collections.Generic.IEnumerable[string]]$metadata=$null
    if ([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentLength -ne $plan.ciphertextBytes -or
        !$response.Headers.TryGetValues('x-ms-meta-envelope_sha256',[ref]$metadata) -or @($metadata).Count -ne 1 -or
        @($metadata)[0] -cne $plan.ciphertextSha256) { throw 'The exact ciphertext Blob or declared length differs' }
    $stream=$response.Content.ReadAsStreamAsync($cancel.Token).GetAwaiter().GetResult()
    $output=[IO.File]::Open($File,'CreateNew','Write','None')
    try {
      $buffer=[byte[]]::new(65536)
      $size=0L
      while (($read=$stream.ReadAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()) -gt 0) {
        Assert-SignedIisLiveIntake
        $size+=$read
        if ($size -gt $plan.ciphertextBytes) { throw 'The original IIS ciphertext exceeded its bound' }
        $output.Write($buffer,0,$read)
      }
      if ($size -ne $plan.ciphertextBytes) { throw 'Incomplete original IIS ciphertext' }
      $output.Flush($true)
    } finally { $output.Dispose();$stream.Dispose() }
  } finally {
    $token=$null
    if ($response) { $response.Dispose() }
    if ($request) { $request.Dispose() }
    if ($client) { $client.Dispose() }
    $cancel.Dispose()
  }
  Assert-SignedIisPrivateDns
}

function Unseal-SignedIisCiphertext([string]$Cipher,[string]$Zip,$Recipient) {
  $age=Join-Path $roleRoot 'age.exe'
  $secret=Join-Path $roleRoot 'identity.agekey'
  Assert-SignedIisPrivatePath $secret
  $holds=[Collections.Generic.List[IDisposable]]::new()
  $child=$null
  $cancel=$null
  try {
    $holds.Add((Open-VerifiedStoreCalibrationFile $Cipher $plan.ciphertextSha256 256MB))
    $holds.Add((Open-VerifiedStoreCalibrationFile $age $Recipient.ageSha256 32MB))
    $holds.Add((Open-VerifiedStoreCalibrationFile $secret $Recipient.identitySha256 4096))
    Assert-SignedIisLiveIntake
    $parameters=[Diagnostics.ProcessStartInfo]::new($age)
    $parameters.UseShellExecute=$false
    $parameters.CreateNoWindow=$true
    $parameters.RedirectStandardOutput=$true
    $parameters.RedirectStandardError=$true
    foreach ($arg in @('-d','-i',$secret,$Cipher)) { $parameters.ArgumentList.Add($arg) }
    $cancel=[Threading.CancellationTokenSource]::new([int][Math]::Min(175000,($expiry-[DateTimeOffset]::UtcNow).TotalMilliseconds))
    $child=[Diagnostics.Process]::Start($parameters)
    $err=$child.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null,$cancel.Token)
    $zipStream=[IO.File]::Open($Zip,'CreateNew','Write','None')
    try {
      $buffer=[byte[]]::new(65536)
      $size=0L
      $stdout=$child.StandardOutput.BaseStream
      while (($read=$stdout.ReadAsync($buffer,0,$buffer.Length,$cancel.Token).GetAwaiter().GetResult()) -gt 0) {
        Assert-SignedIisLiveIntake
        $size+=$read
        if ($size -gt 256MB) { throw 'Decrypted IIS ZIP exceeded its bound' }
        $zipStream.Write($buffer,0,$read)
      }
      $null=$child.WaitForExitAsync($cancel.Token).GetAwaiter().GetResult()
      $null=$err.GetAwaiter().GetResult()
      if ($child.ExitCode -ne 0 -or $size -lt 22) { throw 'The original IIS recipient did not unseal the approved media' }
      $zipStream.Flush($true)
    } finally { $zipStream.Dispose() }
  } finally {
    if ($child) {
      if (!$child.HasExited) { $child.Kill($true);$null=$child.WaitForExit(5000) }
      $child.Dispose()
    }
    if ($cancel) { $cancel.Dispose() }
    for ($idx=$holds.Count-1;$idx -ge 0;$idx--) { $holds[$idx].Dispose() }
  }
}

function Invoke-SignedIisLiveStagedReadback([string]$Media, $RuntimeReceipt) {
  Assert-SignedIisLiveIntake
  $source='C:\ttqualification\source\tokentimer-core-' + $plan.prepareWorkflowCommit
  $node='C:\ttqualification\tools\node-v24.22.3-win-x64\node.exe'
  $program=Join-Path $source 'scripts\signed-iis-installed-lifetime.cjs'
  $inputs=@{
    $node='86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6'
    'C:\ttqualification\runtime.json'=$RuntimeReceipt.runtimeSha256
    $program=$kit.installedLifetimeSha256
    (Join-Path $source 'scripts\rehearse-windows-boundaries.js')=$kit.rehearsalSha256
    (Join-Path $source 'scripts\certops-adcs-store-media-preflight.js')=$kit.mediaPreflightSha256
    (Join-Path $source 'infra\certops-adcs\store-noiis-controller-pins.json')=$kit.controllerPinsSha256
    $PlanPath=$PlanSha256
  }
  $holds=[Collections.Generic.List[IDisposable]]::new()
  try {
    foreach ($file in $inputs.Keys) {
      Assert-SignedIisLiveIntake
      $bound=65536
      if ($file -ceq $node) { $bound=128MB }
      $holds.Add((Open-VerifiedStoreCalibrationFile $file $inputs[$file] $bound))
    }
    foreach ($name in $limits.Keys) {
      Assert-SignedIisLiveIntake
      $holds.Add((Open-VerifiedStoreCalibrationFile (Join-Path $Media $name) $plan.files[$name] $limits[$name]))
    }
    $launch=[Diagnostics.ProcessStartInfo]::new($node)
    $launch.UseShellExecute=$false
    $launch.CreateNoWindow=$true
    $launch.RedirectStandardOutput=$true
    $launch.RedirectStandardError=$true
    $launch.WorkingDirectory=$source
    $launch.Environment.Clear()
    $launch.Environment['SystemRoot']=$env:SystemRoot
    foreach ($arg in @($program,'--verify-live-intake',$PlanPath,$PlanSha256,$Media)) { $launch.ArgumentList.Add($arg) }
    $child=[Diagnostics.Process]::Start($launch)
    try {
      $output=$child.StandardOutput.ReadToEndAsync()
      $errorOutput=$child.StandardError.ReadToEndAsync()
      $child.WaitForExit()
      Assert-SignedIisLiveIntake
      $reply=$output.GetAwaiter().GetResult().TrimEnd([char]10,[char]13)
      if ($child.ExitCode -ne 0 -or $errorOutput.GetAwaiter().GetResult().Length -or $utf8.GetByteCount($reply) -gt 2048) {
        throw 'The original IIS live staged readback failed'
      }
      $readback=$reply | ConvertFrom-Json -AsHashtable
      $stem='tokentimer-agent-' + $plan.version + '-windows-amd64'
      if ($readback.scope -cne 'signed-iis-live-intake-staged-readback-v1' -or $readback.planSha256 -cne $PlanSha256 -or
          $readback.manifestSha256 -cne $plan.manifestSha256 -or $readback.memberVmIdSha256 -cne $plan.memberVmIdSha256 -or
          $readback.packageSha256 -cne $plan.files[$stem+'.tgz'] -or
          $readback.inventorySha256 -cne $plan.files[$stem+'.inventory.json'] -or
          $readback.installedFilesSha256 -cnotmatch $shaPattern -or $readback.qualificationPassed -cne $false) {
        throw 'The live IIS staged readback is outside the approved intake'
      }
      $bytes=$utf8.GetBytes($reply)
      return @{sha256=(Get-SignedIisIntakeSha $bytes);base64=[Convert]::ToBase64String($bytes)}
    } finally { $child.Dispose() }
  } finally {
    for ($i=$holds.Count-1;$i -ge 0;$i--) { $holds[$i].Dispose() }
  }
}

$roleRoot='C:\ProgramData\TokenTimer\CertOpsSignedIis'
Assert-SignedIisPrivatePath $roleRoot -Directory
$descriptorPath=Join-Path $roleRoot 'recipient.json'
Assert-SignedIisPrivatePath $descriptorPath
$descriptorHold=Open-VerifiedStoreCalibrationFile $descriptorPath $plan.descriptorSha256 4096
try {
  $buffer=[byte[]]::new($descriptorHold.Stream.Length)
  $descriptorHold.Stream.ReadExactly($buffer)
  $recipient=$utf8.GetString($buffer) | ConvertFrom-Json -AsHashtable
  if ($recipient.scope -cne 'signed-iis-member-recipient-v1' -or $recipient.receiverRunId -cne $plan.receiverRunId -or
      $recipient.receiverAttempt -cne $plan.receiverAttempt -or $recipient.manifestSha256 -cne $plan.manifestSha256 -or
      $recipient.memberVmIdSha256 -cne $plan.memberVmIdSha256 -or $recipient.recipientSha256 -cne $plan.recipientSha256 -or
      (Get-SignedIisIntakeSha ($utf8.GetBytes($recipient.recipient))) -cne $plan.recipientSha256 -or
      $recipient.ageSha256 -cne '2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0') {
    throw 'The original bound IIS recipient descriptor differs'
  }
  $scratch=Join-Path $roleRoot ('.intake-' + [guid]::NewGuid().ToString('N'))
  $null=New-Item -ItemType Directory -Path $scratch
  $phase='private-blob'
  $receipt=[ordered]@{scope='signed-iis-member-intake-readback-v1';planSha256=$PlanSha256;manifestSha256=$plan.manifestSha256;
    receiverRunId=$plan.receiverRunId;ciphertextSha256=$plan.ciphertextSha256;status='failed';qualificationPassed=$false;
    serviceAbsentBefore=$true;serviceAbsentAfter=$false;mediaVerified=$false;cleanupVerified=$false}
  try {
    $cipher=Join-Path $scratch 'handoff.age'
    $zip=Join-Path $scratch 'handoff.zip'
    $media=Join-Path $scratch 'media'
    $phase='member-account'
    $null=Get-VerifiedSignedIisIntakeSidSha256 $plan
    $phase='private-blob'
    Receive-SignedIisCiphertext $cipher
    $phase='age-unseal'
    Unseal-SignedIisCiphertext $cipher $zip $recipient
    $phase='staged-media'
    & (Join-Path $PSScriptRoot 'Stage-SignedIisZip.ps1') -ZipPath $zip -Stage $media -Version $plan.version
    foreach ($name in $limits.Keys) {
      Assert-SignedIisLiveIntake
      $file=Open-VerifiedStoreCalibrationFile (Join-Path $media $name) $plan.files[$name] $limits[$name]
      $file.Dispose()
    }
    if (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue) { throw 'Agent unexpectedly appeared during IIS intake' }
    if ($plan.Contains('acceptanceRuntimeSha256')) {
      $phase='acceptance-runtime'
      Assert-SignedIisLiveIntake
      $runtimeReceiptPath=Join-Path $roleRoot 'acceptance-runtime.json'
      Assert-SignedIisPrivatePath $runtimeReceiptPath
      $heldRuntime=Open-VerifiedStoreCalibrationFile $runtimeReceiptPath $plan.acceptanceRuntimeSha256 4096
      try {
        $runtimeBytes=[byte[]]::new($heldRuntime.Stream.Length)
        $heldRuntime.Stream.ReadExactly($runtimeBytes)
        $runtimeReceipt=$utf8.GetString($runtimeBytes) | ConvertFrom-Json -AsHashtable -DateKind String
        if ($runtimeReceipt.scope -cne 'signed-iis-acceptance-runtime-v1' -or
            $runtimeReceipt.resourceGroupSha256 -cne $plan.resourceGroupSha256 -or
            $runtimeReceipt.memberVmIdSha256 -cne $plan.memberVmIdSha256 -or
            $runtimeReceipt.workflowCommit -cne $plan.prepareWorkflowCommit -or $runtimeReceipt.expiresAt -cne $plan.expiresAt -or
            $runtimeReceipt.serviceAbsent -ne $true -or $runtimeReceipt.officerProtected -ne $true) {
          throw 'The original IIS runtime and intake differ'
        }
        foreach ($name in @('tlsSha256','runtimeSha256','browserRuntimeSha256')) {
          if ($runtimeReceipt[$name] -cnotmatch $shaPattern) { throw 'The original IIS acceptance runtime is incomplete' }
        }
        Assert-SignedIisPrivatePath (Join-Path $roleRoot 'acceptance-officer.dpapi')
        $receipt.acceptanceRuntimeSha256=$plan.acceptanceRuntimeSha256
        if ($liveStaged) {
          $phase='live-staged-readback'
          $readback=Invoke-SignedIisLiveStagedReadback $media $runtimeReceipt
          $receipt.liveStagedReadbackSha256=$readback.sha256
          $receipt.liveStagedReadbackBase64=$readback.base64
        }
      } finally { $heldRuntime.Dispose() }
    }
    if (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue) { throw 'Agent unexpectedly appeared during IIS intake' }
    $phase='member-account'
    $memberSidSha256=Get-VerifiedSignedIisIntakeSidSha256 $plan
    if ($null -ne $memberSidSha256) { $receipt.memberMachineSidSha256=$memberSidSha256 }
    $receipt.serviceAbsentAfter=$true
    $receipt.mediaVerified=$true
    $receipt.status='passed'
  } catch { $receipt.failurePhase=$phase }
  finally {
    try {
      if ((Resolve-Path -LiteralPath $scratch).Path -cne $scratch -or (Split-Path -Parent $scratch) -cne $roleRoot -or
          (Split-Path -Leaf $scratch) -cnotmatch '^\.intake-[a-f0-9]{32}$' -or
          ((Get-Item -LiteralPath $scratch -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
          @(Get-ChildItem -LiteralPath $scratch -Recurse -Force -Attributes ReparsePoint).Count) { throw 'Private IIS intake scratch changed' }
      Remove-Item -LiteralPath $scratch -Recurse -Force
      $receipt.cleanupVerified=!(Test-Path -LiteralPath $scratch)
    } catch { $receipt.cleanupVerified=$false }
    if (!$receipt.cleanupVerified) { $receipt.status='failed';$receipt.failurePhase='cleanup' }
  }
  $receipt | ConvertTo-Json -Compress
} finally { $descriptorHold.Dispose() }
