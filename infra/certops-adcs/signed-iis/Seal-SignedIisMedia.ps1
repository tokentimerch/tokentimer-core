#Requires -Version 7.5

[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$PlanPath,
  [Parameter(Mandatory)][string]$PlanSha256,
  [Parameter(Mandatory)][string]$MediaRoot,
  [Parameter(Mandatory)][string]$AgePath,
  [Parameter(Mandatory)][string]$CiphertextPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../store-calibration-file-guard.ps1')
. (Join-Path $PSScriptRoot 'Assert-SignedIisZipEntries.ps1')

function Get-IisSha256([byte[]]$Bytes) {
  [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

$utf8 = [Text.UTF8Encoding]::new($false,$true)
$planHandle = Open-VerifiedStoreCalibrationFile $PlanPath $PlanSha256 8192
try {
  $planBytes = [byte[]]::new($planHandle.Stream.Length)
  $planHandle.Stream.ReadExactly($planBytes)
  $plan = $utf8.GetString($planBytes) | ConvertFrom-Json -AsHashtable -DateKind String
} finally { $planHandle.Dispose() }

if ($plan.scope -cne 'signed-iis-custody-seal-inputs-v1' -or $plan.Count -ne 19 -or $plan.receiverAttempt -cne '1' -or
    $plan.receiverRunId -cnotmatch '\A[1-9][0-9]{0,15}\z' -or $plan.receiverArtifactId -cnotmatch '\A[1-9][0-9]{0,15}\z' -or
    $plan.recipient -cnotmatch '\Aage1[0-9a-z]{58}\z' -or (Get-IisSha256 ($utf8.GetBytes($plan.recipient))) -cne $plan.recipientSha256 -or
    $plan.blobHostname -cnotmatch '\Attstore[a-z0-9]{13}\.blob\.core\.windows\.net\z' -or
    $plan.endpointPrivateAddress -cnotmatch '\A10\.64\.0\.[0-9]{1,3}\z' -or
    $plan.expiresAt -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}\+00:00\z') { throw 'Original IIS seal plan differs' }
foreach ($field in @('receiverReadbackSha256','manifestSha256','memberVmIdSha256','descriptorSha256','toolkitSha256','endpointReadbackSha256')) {
  if ($plan[$field] -cnotmatch '\A[a-f0-9]{64}\z') { throw 'Original IIS seal provenance digest differs' }
}
$expiry = [DateTimeOffset]::ParseExact($plan.expiresAt,'o',[Globalization.CultureInfo]::InvariantCulture)
if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original IIS seal lease expired' }
$limits = Get-CertOpsSignedIisZipEntryLimits $plan.version
if ($plan.files.Count -ne $limits.Count) { throw 'Expected exactly eight approved IIS media files' }
foreach ($name in $plan.files.Keys) {
  if (!$limits.ContainsKey($name) -or $plan.files[$name] -cnotmatch '\A[a-f0-9]{64}\z') { throw 'Unexpected approved IIS seal input' }
}

$outputDirectory = Get-Item -LiteralPath (Split-Path -Parent $CiphertextPath) -Force
if (![IO.Path]::IsPathFullyQualified($CiphertextPath) -or $outputDirectory.FullName -cne (Split-Path -Parent $CiphertextPath) -or
    !$outputDirectory.PSIsContainer -or ($outputDirectory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    (Split-Path -Leaf $CiphertextPath) -cnotmatch '\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}\.age\z' -or
    (Test-Path -LiteralPath $CiphertextPath)) { throw 'An unused path in the original private IIS output directory is required' }
$stage = Get-Item -LiteralPath $MediaRoot -Force
if (!$stage.PSIsContainer -or $stage.FullName -cne $MediaRoot -or ($stage.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  throw 'Exact private IIS media directory required'
}

$age = Open-VerifiedStoreCalibrationFile $AgePath '2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0' 32MB
$memory = [IO.MemoryStream]::new()
$temp = Join-Path $outputDirectory.FullName ('.signed-iis-ciphertext-' + [guid]::NewGuid().ToString('N'))
$child = $null
$owned = $false
try {
  $zip = [IO.Compression.ZipArchive]::new($memory,'Create',$true)
  try {
    $total = 0L
    foreach ($name in $limits.Keys) {
      if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original IIS seal lease expired' }
      $media = Open-VerifiedStoreCalibrationFile (Join-Path $MediaRoot $name) $plan.files[$name] $limits[$name]
      try {
        $total += $media.Stream.Length
        if ($total -gt 255MB) { throw 'Original IIS bundle exceeds its budget' }
        $entry = $zip.CreateEntry($name,'Fastest')
        $entry.LastWriteTime = [DateTimeOffset]::new(1980,1,1,0,0,0,[TimeSpan]::Zero)
        $entryStream = $entry.Open()
        try { $media.Stream.CopyTo($entryStream) } finally { $entryStream.Dispose() }
      } finally { $media.Dispose() }
    }
  } finally { $zip.Dispose() }
  if ($memory.Length -gt 255MB -or [DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original IIS envelope or lease exceeded its bound' }
  $memory.Position = 0

  $startup = [Diagnostics.ProcessStartInfo]::new($AgePath)
  $startup.UseShellExecute = $false
  $startup.CreateNoWindow = $true
  $startup.RedirectStandardInput = $true
  $startup.StandardInputEncoding = $utf8
  $startup.RedirectStandardOutput = $true
  $startup.RedirectStandardError = $true
  foreach ($arg in @('-r',$plan.recipient)) { $startup.ArgumentList.Add($arg) }
  $output = [IO.File]::Open($temp,'CreateNew','Write','None')
  $owned = $true
  try {
    $child = [Diagnostics.Process]::Start($startup)
    $deadline = [int][Math]::Min(180000,($expiry - [DateTimeOffset]::UtcNow).TotalMilliseconds)
    if ($deadline -le 0) { throw 'Original IIS seal lease expired' }
    $cancel = [Threading.CancellationTokenSource]::new($deadline)
    try {
      $diagnostic = $child.StandardError.BaseStream.CopyToAsync([IO.Stream]::Null, $cancel.Token)
      $ciphertext = $child.StandardOutput.BaseStream.CopyToAsync($output, $cancel.Token)
      $null = $memory.CopyToAsync($child.StandardInput.BaseStream, $cancel.Token).GetAwaiter().GetResult()
      $child.StandardInput.Close()
      $null = $child.WaitForExitAsync($cancel.Token).GetAwaiter().GetResult()
      $null = $ciphertext.GetAwaiter().GetResult()
      $null = $diagnostic.GetAwaiter().GetResult()
      if ($child.ExitCode -ne 0 -or $output.Length -lt 22 -or $output.Length -gt 256MB -or [DateTimeOffset]::UtcNow -ge $expiry) {
        throw 'Pinned AGE did not produce a bounded original IIS envelope'
      }
      $output.Flush($true)
    } finally { $cancel.Dispose() }
  } finally { $output.Dispose() }
  $file = [IO.File]::Open($temp,'Open','Read','Read')
  try {
    $header = [byte[]]::new(22)
    $file.ReadExactly($header)
    if ($utf8.GetString($header) -cne "age-encryption.org/v1`n") { throw 'Original IIS ciphertext is not an AGE envelope' }
    $file.Position = 0
    $digest = (Get-FileHash -InputStream $file -Algorithm SHA256).Hash.ToLowerInvariant()
    $size = $file.Length
  } finally { $file.Dispose() }
  if ([DateTimeOffset]::UtcNow -ge $expiry) { throw 'Original IIS seal lease expired' }
  [IO.File]::Move($temp,$CiphertextPath,$false)
  $owned = $false
} finally {
  if ($child) {
    if (!$child.HasExited) { $child.Kill($true); $null = $child.WaitForExit(5000) }
    $child.Dispose()
  }
  $memory.Dispose()
  $age.Dispose()
  if ($owned -and (Test-Path -LiteralPath $temp -PathType Leaf)) { [IO.File]::Delete($temp) }
}
[ordered]@{scope='signed-iis-local-sealed-handoff-v1';sealPlanSha256=$PlanSha256;receiverRunId=$plan.receiverRunId;
  receiverAttempt=$plan.receiverAttempt;receiverArtifactId=$plan.receiverArtifactId;receiverReadbackSha256=$plan.receiverReadbackSha256;
  manifestSha256=$plan.manifestSha256;expiresAt=$plan.expiresAt;memberVmIdSha256=$plan.memberVmIdSha256;
  descriptorSha256=$plan.descriptorSha256;recipientSha256=$plan.recipientSha256;endpointReadbackSha256=$plan.endpointReadbackSha256;
  blobHostname=$plan.blobHostname;containerResourceId=$plan.containerResourceId;endpointResourceId=$plan.endpointResourceId;
  endpointPrivateAddress=$plan.endpointPrivateAddress;sourceCount=$limits.Count;ciphertextSha256=$digest;ciphertextBytes=$size;
  blobName="store-calibration-$digest.age";transferred=$false} | ConvertTo-Json -Compress
