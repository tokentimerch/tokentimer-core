param(
  [Parameter(Mandatory)][string]$PlanBase64,[Parameter(Mandatory)][string]$PlanSha256,
  [Parameter(Mandatory)][string]$ToolkitBase64,[Parameter(Mandatory)][string]$ToolkitSha256,
  [Parameter(Mandatory)][string]$FilesBase64
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Set-StrictMode -Version Latest
$utf8=[Text.UTF8Encoding]::new($false,$true)
function Get-SignedIisIntakeWrapperSha([byte[]]$Bytes) {
  $hash=[Security.Cryptography.SHA256]::Create()
  try { return [BitConverter]::ToString($hash.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
  finally { $hash.Dispose() }
}
function Read-SignedIisIntakeWrapperBytes([string]$Encoded,[string]$Digest,[int]$Limit) {
  if ($Digest -cnotmatch '^[a-f0-9]{64}$' -or $Encoded.Length -gt 4*[Math]::Ceiling($Limit/3)) { throw 'IIS intake guest inputs exceed bounds' }
  $bytes=[Convert]::FromBase64String($Encoded)
  if ($bytes.Length -lt 2 -or $bytes.Length -gt $Limit -or [Convert]::ToBase64String($bytes) -cne $Encoded -or
      (Get-SignedIisIntakeWrapperSha $bytes) -cne $Digest) { throw 'IIS intake guest input bytes changed' }
  return ,$bytes
}
$kitBytes=Read-SignedIisIntakeWrapperBytes $ToolkitBase64 $ToolkitSha256 4096
$planBytes=Read-SignedIisIntakeWrapperBytes $PlanBase64 $PlanSha256 8192
$kit=$utf8.GetString($kitBytes) | ConvertFrom-Json
$plan=$utf8.GetString($planBytes) | ConvertFrom-Json
if ($kit.scope -cne 'signed-iis-private-intake-toolkit-v1' -or $plan.scope -cne 'signed-iis-private-intake-plan-v1' -or
    $plan.intakeToolkitSha256 -cne $ToolkitSha256 -or $plan.receiverWorkflowCommit -cne $kit.receiverWorkflowCommit -or
    (Get-SignedIisIntakeWrapperSha ($utf8.GetBytes([IO.File]::ReadAllText($PSCommandPath)))) -cne $kit.guestSha256 -or
    $kit.pwshArchiveSha256 -cne 'ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d' -or
    $kit.pwshExeSha256 -cne '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233' -or $FilesBase64.Length -gt 230000) {
  throw 'Original IIS intake guest toolkit differs'
}
$encoded=[Convert]::FromBase64String($FilesBase64)
if ($encoded.Length -gt 170000 -or [Convert]::ToBase64String($encoded) -cne $FilesBase64) { throw 'Unbounded IIS intake guest files' }
$files=$utf8.GetString($encoded) | ConvertFrom-Json
if (@($files.PSObject.Properties).Count -ne 4) { throw 'Expected four pinned IIS intake files' }
$expiry=[DateTimeOffset]::ParseExact($plan.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
if ($expiry.Offset -ne [TimeSpan]::Zero -or $expiry -le [DateTimeOffset]::UtcNow.AddMinutes(4) -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
  throw 'Original IIS intake needs a live LocalSystem lease'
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
  $vm=$client.GetStringAsync('http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01').GetAwaiter().GetResult() | ConvertFrom-Json
} finally { $client.Dispose() }
if ($vm.name -cne 'windows-agent' -or $vm.resourceId -ine ($plan.resourceGroupId + '/providers/Microsoft.Compute/virtualMachines/windows-agent') -or
    (Get-SignedIisIntakeWrapperSha ($utf8.GetBytes(([string]$vm.vmId).ToLowerInvariant()))) -cne $plan.memberVmIdSha256) {
  throw 'Original IIS guest identity differs before runtime setup'
}
$role='C:\ProgramData\TokenTimer\CertOpsSignedIis'
$paths=@('C:\ProgramData','C:\ProgramData\TokenTimer',$role)
foreach ($path in $paths) {
  $item=Get-Item -LiteralPath $path -Force
  if (!$item.PSIsContainer -or $item.FullName -cne $path -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Original IIS intake role path differs'
  }
}
$acl=Get-Acl -LiteralPath $role
$sids=@('S-1-5-18','S-1-5-32-544')
if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
      $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $sids
    }).Count) { throw 'Original IIS intake role ACL differs' }

$work=Join-Path $role ('.intake-run-' + [Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
try {
  $infra=Join-Path $work 'certops-adcs'
  $source=Join-Path $infra 'signed-iis'
  $null=New-Item -ItemType Directory -Path $source -Force
  $paths=@{
    payload=(Join-Path $source 'Receive-SignedIisPrivateMedia.ps1')
    stage=(Join-Path $source 'Stage-SignedIisZip.ps1')
    zipGuard=(Join-Path $source 'Assert-SignedIisZipEntries.ps1')
    fileGuard=(Join-Path $infra 'store-calibration-file-guard.ps1')
  }
  foreach ($name in $paths.Keys) {
    [IO.File]::WriteAllBytes($paths[$name],(Read-SignedIisIntakeWrapperBytes $files.$name $kit.($name + 'Sha256') 65536))
  }
  $planPath=Join-Path $work 'plan.json'
  $kitPath=Join-Path $work 'toolkit.json'
  [IO.File]::WriteAllBytes($planPath,$planBytes)
  [IO.File]::WriteAllBytes($kitPath,$kitBytes)
  [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip=Join-Path $work 'pwsh.zip'
  $uri='https://github.com/PowerShell/PowerShell/releases/download/v7.6.9/PowerShell-7.6.9-win-x64.zip'
  Invoke-WebRequest -UseBasicParsing -Uri $uri -MaximumRedirection 2 -TimeoutSec 130 -OutFile $zip
  if ((Get-FileHash -LiteralPath $zip).Hash -ine $kit.pwshArchiveSha256) { throw 'Reviewed IIS PowerShell archive differs' }
  $runtime=Join-Path $work 'pwsh'
  [IO.Compression.ZipFile]::ExtractToDirectory($zip,$runtime)
  $pwsh=Join-Path $runtime 'pwsh.exe'
  $exe=Get-Item -LiteralPath $pwsh -Force
  if ($exe.PSIsContainer -or ($exe.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Reviewed IIS PowerShell image differs' }
  $held=[IO.File]::Open($pwsh,'Open','Read','Read')
  try {
    if ((Get-FileHash -InputStream $held).Hash -ine $kit.pwshExeSha256 -or [DateTimeOffset]::UtcNow -ge $expiry) {
      throw 'Reviewed IIS PowerShell image or lease differs'
    }
    $arguments=@('-PlanPath',$planPath,'-PlanSha256',$PlanSha256,'-ToolkitPath',$kitPath,'-ToolkitSha256',$ToolkitSha256)
    $reply=& $pwsh -NoProfile -NonInteractive -File $paths.payload @arguments
    if ($LASTEXITCODE -ne 0 -or @($reply).Count -ne 1 -or $reply -isnot [string] -or $utf8.GetByteCount($reply) -gt 2048) {
      throw 'Original IIS media intake did not produce one bounded receipt'
    }
  } finally { $held.Dispose() }
} finally {
  if ((Resolve-Path -LiteralPath $work).Path -cne $work -or (Split-Path -Parent $work) -cne $role -or
      (Split-Path -Leaf $work) -cnotmatch '^\.intake-run-[a-f0-9]{32}$' -or
      ((Get-Item -LiteralPath $work -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      @(Get-ChildItem -LiteralPath $work -Recurse -Force -Attributes ReparsePoint).Count) { throw 'Original IIS guest scratch changed' }
  Remove-Item -LiteralPath $work -Recurse -Force
}
'CERTOPS_SIGNED_IIS_INTAKE=' + [Convert]::ToBase64String($utf8.GetBytes($reply))
