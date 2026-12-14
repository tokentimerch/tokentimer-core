[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReadbackPath,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$ApprovedReadbackSha256,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$')][string]$SubscriptionId
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-OriginalSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

$readback = Get-Item -LiteralPath $ReadbackPath -Force
if ($readback.PSIsContainer -or ($readback.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $readback.Length -lt 2 -or $readback.Length -gt 4096) { throw 'Bounded IIS receiver readback required' }
$raw = [IO.File]::ReadAllBytes($readback.FullName)
if ($raw.Length -ne $readback.Length -or (Get-OriginalSha256 $raw) -cne $ApprovedReadbackSha256) {
    throw 'IIS receiver readback changed'
}
$binding = [Text.UTF8Encoding]::new($false,$true).GetString($raw) | ConvertFrom-Json
if ($binding.scope -cne 'signed-iis-receiver-bootstrap-readback-v1' -or $binding.reviewer -cne 'tokentimerch' -or
    $binding.attempt -cne '1' -or $binding.runId -cnotmatch '^[1-9][0-9]{0,15}$' -or
    $binding.prepareRunId -cnotmatch '^[1-9][0-9]{0,15}$' -or $binding.prepareAttempt -cnotmatch '^[1-9][0-9]{0,15}$') {
    throw 'Exact IIS approval and preparation bindings required'
}
foreach ($pin in @($binding.originReceiptSha256,$binding.manifestSha256,$binding.memberVmIdSha256,
        $binding.rootCaCertificateSha256,$binding.resourceGroupSha256)) {
    if ($pin -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid IIS origin digest' }
}
$ExpiresAt = if ($binding.expiresAt -is [DateTime]) { [DateTimeOffset]$binding.expiresAt }
    else { [DateTimeOffset]::Parse($binding.expiresAt, [Globalization.CultureInfo]::InvariantCulture) }
$now = [DateTimeOffset]::UtcNow
$group = "/subscriptions/$SubscriptionId/resourceGroups/tt-certops-$($binding.prepareRunId)-$($binding.prepareAttempt)"
if ($ExpiresAt -le $now.AddMinutes(20) -or $ExpiresAt -gt $now.AddHours(8) -or
    (Get-OriginalSha256 ([Text.Encoding]::UTF8.GetBytes($group))) -cne $binding.resourceGroupSha256 -or
    [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne 'S-1-5-18') {
    throw 'Original live IIS member and LocalSystem context required'
}
Add-Type -AssemblyName System.Net.Http
$handler = [Net.Http.HttpClientHandler]::new()
$handler.UseProxy = $false
$handler.AllowAutoRedirect = $false
$client = [Net.Http.HttpClient]::new($handler)
try {
    $client.Timeout = [TimeSpan]::FromSeconds(4)
    $client.MaxResponseContentBufferSize = 16384
    $client.DefaultRequestHeaders.Add('Metadata','true')
    $uri = 'http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01'
    $vm = $client.GetStringAsync($uri).GetAwaiter().GetResult() | ConvertFrom-Json
} finally { $client.Dispose() }
$memberId = ([string]$vm.vmId).ToLowerInvariant()
if ($vm.name -cne 'windows-agent' -or $vm.resourceId -ine "$group/providers/Microsoft.Compute/virtualMachines/windows-agent" -or
    $memberId -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or
    (Get-OriginalSha256 ([Text.Encoding]::UTF8.GetBytes($memberId))) -cne $binding.memberVmIdSha256 -or
    (Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 5).Domain -ine 'lab.certops.test' -or
    !(Get-WindowsFeature -Name Web-Server).Installed -or (Get-Service TokenTimerAgent -ErrorAction SilentlyContinue)) {
    throw 'The original uninstalled IIS member differs'
}
$roots = @(Get-ChildItem -Path Cert:\LocalMachine\Root | Where-Object {
    (Get-OriginalSha256 $_.RawData) -ceq $binding.rootCaCertificateSha256
})
if ($roots.Count -ne 1) { throw 'The original IIS CA trust readback differs' }

$root = 'C:\ProgramData\TokenTimer\CertOpsSignedIis'
foreach ($ancestor in 'C:\ProgramData','C:\ProgramData\TokenTimer') {
  if (!(Test-Path -LiteralPath $ancestor)) { [IO.Directory]::CreateDirectory($ancestor) | Out-Null }
  $item = Get-Item -LiteralPath $ancestor -Force
  if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected role root ancestor' }
}
$sids = @('S-1-5-18','S-1-5-32-544')
if (!(Test-Path -LiteralPath $root)) {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true,$false)
  $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($sids[0]))
  foreach ($sid in $sids) {
    $identity = [Security.Principal.SecurityIdentifier]::new($sid)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
  }
  [IO.Directory]::CreateDirectory($root) | Out-Null
  Set-Acl -LiteralPath $root -AclObject $acl
}
$directory = Get-Item -LiteralPath $root -Force
$acl = Get-Acl -LiteralPath $root
if (!$directory.PSIsContainer -or $directory.FullName -cne $root -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    !$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or
    @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
      $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $sids
    }).Count) { throw 'Protected member role directory required' }

$archiveSha = 'f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7'
$ageSha = '2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0'
$keygenSha = '1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c'
$outputs = @('age.exe','age-keygen.exe','identity.agekey')
foreach ($file in $outputs) {
  if (Test-Path -LiteralPath (Join-Path $root $file)) { throw 'Store member AGE bootstrap must be fresh' }
}
$scratch = Join-Path $root ('.recipient-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $scratch | Out-Null
$created = [Collections.Generic.List[string]]::new()
$complete = $false
function Invoke-StoreKeyGenerator([string]$Program, [string]$Arguments) {
  $startup = New-Object Diagnostics.ProcessStartInfo
  $startup.FileName = $Program
  $startup.Arguments = $Arguments
  $startup.UseShellExecute = $false
  $startup.CreateNoWindow = $true
  $startup.RedirectStandardOutput = $true
  $startup.RedirectStandardError = $true
  $process = [Diagnostics.Process]::Start($startup)
  try {
    $output = $process.StandardOutput.ReadToEndAsync()
    $diagnostic = $process.StandardError.ReadToEndAsync()
    if (!$process.WaitForExit(15000)) { $process.Kill(); throw 'Original AGE key generator timed out' }
    if ($process.ExitCode) { throw 'Original AGE key generator failed' }
    $null = $diagnostic.GetAwaiter().GetResult()
    return $output.GetAwaiter().GetResult().Trim()
  } finally { $process.Dispose() }
}
try {
  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = Join-Path $scratch 'age.zip'
  Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-windows-amd64.zip' `
    -MaximumRedirection 2 -TimeoutSec 120 -OutFile $zip
  if ((Get-FileHash -LiteralPath $zip).Hash -ine $archiveSha) { throw 'Official AGE ZIP differs' }
  $archive = [IO.Compression.ZipFile]::OpenRead($zip)
  try {
    foreach ($file in $outputs[0..1]) {
      $entry = $archive.GetEntry('age/' + $file)
      if ($null -eq $entry -or $entry.Length -le 0 -or $entry.Length -gt 32MB) { throw 'Unexpected AGE program' }
      [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,(Join-Path $scratch $file))
    }
  } finally { $archive.Dispose() }
  $keygen = Join-Path $scratch 'age-keygen.exe'
  if ((Get-FileHash -LiteralPath (Join-Path $scratch 'age.exe')).Hash -ine $ageSha -or
      (Get-FileHash -LiteralPath $keygen).Hash -ine $keygenSha) { throw 'Official AGE programs differ' }
  $key = Join-Path $scratch 'identity.agekey'
  $null = Invoke-StoreKeyGenerator $keygen ('-o "' + $key + '"')
  $keyAcl = Get-Acl -LiteralPath $key
  if ($keyAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $sids -or
      @($keyAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $sids
      }).Count) { throw 'Original member AGE file inherited unexpected access' }
  $recipient = Invoke-StoreKeyGenerator $keygen ('-y "' + $key + '"')
  if ($recipient -cnotmatch '^age1[0-9a-z]{58}$' -or [DateTimeOffset]::UtcNow -ge $ExpiresAt) {
    throw 'Original AGE public recipient or lease differs'
  }
  foreach ($file in $outputs) {
    $dest = Join-Path $root $file
    [IO.File]::Move((Join-Path $scratch $file),$dest)
    $created.Add($dest)
  }
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $recipientHash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($recipient))).Replace('-','').ToLowerInvariant() }
  finally { $sha.Dispose() }
  $complete = $true
  [ordered]@{scope='signed-iis-age-bootstrap-public-v1';preparationSha256=$binding.originReceiptSha256;
    receiverRunId=$binding.runId;receiverAttempt=$binding.attempt;manifestSha256=$binding.manifestSha256;
    memberVmIdSha256=$binding.memberVmIdSha256;receiverReadbackSha256=$ApprovedReadbackSha256;
    ageArchiveSha256=$archiveSha;ageSha256=$ageSha;ageKeygenSha256=$keygenSha;recipient=$recipient;recipientSha256=$recipientHash} | ConvertTo-Json -Compress
} finally {
  if (!$complete) { foreach ($file in $created) { Remove-Item -LiteralPath $file -Force } }
  foreach ($file in @('age.zip') + $outputs) {
    $path = Join-Path $scratch $file
    if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
  }
  [IO.Directory]::Delete($scratch)
}
