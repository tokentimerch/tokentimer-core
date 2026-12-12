#Requires -Version 7.5

[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$CoreRoot,
  [Parameter(Mandatory)][ValidatePattern('\A[a-f0-9]{40}\z')][string]$SourceObject,
  [Parameter(Mandatory)][string]$PowerShellArchivePath,
  [Parameter(Mandatory)][string]$OutputPath,
  [string]$GitRepository = $CoreRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$archiveSha = 'ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d'
$executableSha = '2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233'
$gitRoot = (Resolve-Path -LiteralPath $GitRepository).ProviderPath
$sourceRoot = (Resolve-Path -LiteralPath $CoreRoot).ProviderPath
if ($SourceObject -cnotmatch '\A[a-f0-9]{40}\z') { throw 'Expected a lowercase Git object SHA' }
$sourceType = & git --no-replace-objects -C $gitRoot cat-file -t $SourceObject
if ($LASTEXITCODE -or $sourceType -cnotin @('commit','tree')) { throw 'Expected an exact Git commit or tree' }

function Open-IisToolkitInput([string]$Path, [long]$MaxBytes) {
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
      $item.Length -lt 1 -or $item.Length -gt $MaxBytes) { throw 'Unexpected IIS toolkit input file' }
  [IO.File]::Open($item.FullName, 'Open', 'Read', 'Read')
}

function Get-IisToolkitSourceSha([string]$RelativePath, [int]$MaxBytes) {
  $file = Join-Path $sourceRoot $RelativePath
  $revision = $SourceObject + ':' + $RelativePath
  $wanted = & git --no-replace-objects -C $gitRoot rev-parse --verify $revision
  if ($LASTEXITCODE -or $wanted -cnotmatch '\A[a-f0-9]{40}\z') { throw 'File is absent from the exact IIS source' }
  $inputStream = Open-IisToolkitInput $file $MaxBytes
  try {
    $measured = & git --no-replace-objects -C $gitRoot hash-object --no-filters -- $file
    if ($LASTEXITCODE -or $measured -cne $wanted) { throw 'IIS toolkit file bytes differ from the exact Git source' }
    (Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash.ToLowerInvariant()
  } finally { $inputStream.Dispose() }
}

$null = Get-IisToolkitSourceSha '.github/workflows/certops-adcs-signed-iis-private-receiver.yml' 65536
$toolkit = if ($sourceType -ceq 'commit') {
  [ordered]@{scope='signed-iis-age-guest-toolkit-v1';receiverWorkflowCommit=$SourceObject}
} else {
  [ordered]@{scope='signed-iis-age-guest-toolkit-local-measurements-v1';sourceTree=$SourceObject}
}
$infra = 'infra/certops-adcs'
$toolkit.transportSha256 = Get-IisToolkitSourceSha "$infra/arm-operation.ps1" 65536
$toolkit.guestSha256 = Get-IisToolkitSourceSha "$infra/signed-iis/Run-SignedIisAgeOnOriginalMember.ps1" 65536
$toolkit.bootstrapSha256 = Get-IisToolkitSourceSha "$infra/signed-iis/Initialize-SignedIisAge.ps1" 32768
$toolkit.binderSha256 = Get-IisToolkitSourceSha "$infra/signed-iis/Bind-SignedIisAgeRecipient.ps1" 32768
$toolkit.fileGuardSha256 = Get-IisToolkitSourceSha "$infra/store-calibration-file-guard.ps1" 32768

$archiveStream = Open-IisToolkitInput $PowerShellArchivePath 109620855
try {
  if ($archiveStream.Length -ne 109620855 -or
      (Get-FileHash -InputStream $archiveStream -Algorithm SHA256).Hash.ToLowerInvariant() -cne $archiveSha) {
    throw 'Official IIS PowerShell archive differs'
  }
  $archiveStream.Position = 0
  $zip = [IO.Compression.ZipArchive]::new($archiveStream, 'Read', $true)
  try {
    $pwsh = @($zip.Entries | Where-Object FullName -IEQ 'pwsh.exe')
    if ($pwsh.Count -ne 1 -or $pwsh[0].FullName -cne 'pwsh.exe' -or $pwsh[0].Length -ne 301360) {
      throw 'Original PowerShell executable is missing or ambiguous'
    }
    $pe = $pwsh[0].Open()
    try { $peSha = (Get-FileHash -InputStream $pe -Algorithm SHA256).Hash.ToLowerInvariant() }
    finally { $pe.Dispose() }
    if ($peSha -cne $executableSha) { throw 'Original PowerShell executable differs' }
  } finally { $zip.Dispose() }
} finally { $archiveStream.Dispose() }
$toolkit.pwshArchiveSha256 = $archiveSha
$toolkit.pwshExeSha256 = $peSha

$utf8 = [Text.UTF8Encoding]::new($false,$true)
$bytes = $utf8.GetBytes(($toolkit | ConvertTo-Json -Compress))
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$output = [IO.File]::Open($destination,'CreateNew','Write','None')
try { $output.Write($bytes); $output.Flush($true) } finally { $output.Dispose() }
[pscustomobject]@{scope=$toolkit.scope;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()}
