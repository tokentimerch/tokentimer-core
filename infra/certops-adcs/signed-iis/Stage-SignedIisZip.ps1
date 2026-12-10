param(
  [Parameter(Mandatory)][string]$ZipPath,
  [Parameter(Mandatory)][string]$Stage,
  [Parameter(Mandatory)][string]$Version
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'Assert-SignedIisZipEntries.ps1')

$item = Get-Item -LiteralPath $ZipPath
if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 256MB) {
  throw 'Expected a bounded regular private IIS ZIP'
}
if (Test-Path -LiteralPath $Stage) { throw 'Expected a fresh private IIS media staging directory' }

$stream = [IO.File]::Open($item.FullName,'Open','Read','Read')
try {
  if ($stream.Length -ne $item.Length -or $stream.Length -lt 22) { throw 'Private IIS ZIP changed before intake' }
  $archive = [IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Read,$true)
  try {
    Assert-CertOpsSignedIisZipEntries -Archive $archive -Version $Version
    New-Item -ItemType Directory -Path $Stage | Out-Null
    $buffer = [byte[]]::new(65536)
    foreach ($entry in $archive.Entries) {
      $read = $entry.Open()
      try {
        $write = [IO.File]::Open((Join-Path $Stage $entry.FullName),'CreateNew','Write','None')
        try {
          $total = 0L
          while (($count = $read.Read($buffer,0,$buffer.Length)) -gt 0) {
            $total += $count
            if ($total -gt $entry.Length) { throw 'IIS media exceeded its reviewed bound' }
            $write.Write($buffer,0,$count)
          }
          if ($total -ne $entry.Length) { throw 'Incomplete signed IIS media entry' }
          $write.Flush($true)
        } finally { $write.Dispose() }
      } finally { $read.Dispose() }
    }
  } finally { $archive.Dispose() }
} finally { $stream.Dispose() }
