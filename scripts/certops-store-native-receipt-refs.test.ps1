$ErrorActionPreference = 'Stop'
$infra = Join-Path $PSScriptRoot '../infra/certops-adcs'
. (Join-Path $infra 'store-calibration-receipt-refs.ps1')

function Assert-Refused([scriptblock]$Action) {
  try { $null = & $Action } catch { return }
  throw 'Malformed native receipt reference accepted'
}

$drainageId = 'a' * 64
$drainageSha = 'b' * 64
$valid = [ordered]@{
  lossSignal = [ordered]@{receiptId=('c' * 64);contentSha256=('d' * 64)}
  runtime = [ordered]@{receiptId=('e' * 64);contentSha256=('f' * 64)}
}
$json = $valid | ConvertTo-Json -Depth 4 -Compress
foreach ($parsed in @(($json | ConvertFrom-Json), ($json | ConvertFrom-Json -AsHashtable))) {
  $projected = Read-StoreNativeReceiptRefs $parsed $drainageId $drainageSha
  if (($projected | ConvertTo-Json -Depth 4 -Compress) -cne $json) { throw 'Receipt coordinates changed' }
}

foreach ($change in @(
  { param($value) $value.Remove('lossSignal') },
  { param($value) $value.runtime['raw'] = 'private' },
  { param($value) $value.runtime.receiptId = $value.lossSignal.receiptId },
  { param($value) $value.runtime.contentSha256 = $value.lossSignal.contentSha256 },
  { param($value) $value.runtime.receiptId = $drainageId },
  { param($value) $value.runtime.contentSha256 = $drainageSha },
  { param($value) $value.runtime.contentSha256 = ('F' * 64) },
  { param($value) $value.runtime.contentSha256 += [char]10 },
  { param($value) $value.runtime.receiptId = @('e' * 64) },
  { param($value) $value.runtime.contentSha256 = $null }
)) {
  $value = $json | ConvertFrom-Json -AsHashtable
  $null = & $change $value
  Assert-Refused { Read-StoreNativeReceiptRefs $value $drainageId $drainageSha }
}

$observation = [ordered]@{
  etwStartup=[ordered]@{receiptId=('1' * 64);contentSha256=('2' * 64)}
  lossDetectedUnixMs=1796351000010L
  drainageVerifiedUnixMs=1796351000200L
}
$observationJson = $observation | ConvertTo-Json -Depth 4 -Compress
foreach ($shape in @(($observationJson | ConvertFrom-Json), ($observationJson | ConvertFrom-Json -AsHashtable))) {
  $projection = Read-StoreNativeObservationReadback $shape $valid $drainageId $drainageSha
  if (($projection | ConvertTo-Json -Depth 4 -Compress) -cne $observationJson) { throw 'Readback coordinates changed' }
}
foreach ($change in @(
  { param($value) $value.etwStartup.receiptId = $drainageId },
  { param($value) $value.etwStartup.receiptId = '0' * 63 },
  { param($value) $value.etwStartup.contentSha256 = $valid.runtime.contentSha256 },
  { param($value) $value.etwStartup.contentSha256 = 'Z' * 64 },
  { param($value) $value.drainageVerifiedUnixMs = $value.lossDetectedUnixMs - 1L },
  { param($value) $value.drainageVerifiedUnixMs = "$($value.drainageVerifiedUnixMs)" },
  { param($value) $value.drainedAt = 'private' }
)) {
  $value = $observationJson | ConvertFrom-Json -AsHashtable
  $null = & $change $value
  Assert-Refused { Read-StoreNativeObservationReadback $value $valid $drainageId $drainageSha }
}

# Exercise the production result gate and cleanup projection without a guest,
# controller, workflow or evidence transport.
$source = Get-Content -LiteralPath (Join-Path $infra 'run-store-calibration-continuation.ps1') -Raw
$begin = $source.IndexOf('    if ($terminal.state -ceq ''Succeeded'' -and $terminal.exitCode')
$end = $source.IndexOf('  if (-not $receipt.qualificationPassed) { throw', $begin)
if ($begin -lt 0 -or $end -le $begin) { throw 'Protected success gate unavailable' }
$gate = [scriptblock]::Create($source.Substring($begin, $source.LastIndexOf('  }', $end - 1) - $begin))
$projectFailure = ($source -split '\r?\n' | Where-Object { $_ -match 'qualificationPassed.+\.Remove\(''nativeReceiptRefs''\)' })
if (@($projectFailure).Count -ne 1) { throw 'Protected failure projection unavailable' }
$projectFailure = [scriptblock]::Create($projectFailure)
$terminal = @{state='Succeeded';exitCode=0}
$guestResult = @{stage='complete';evidenceReceiptId=$drainageId;evidenceSha256=$drainageSha}
$receipt = [ordered]@{qualificationPassed=$false;cleanupVerified=$true;commandLineAuditRestored=$true}
Assert-Refused { & $gate }
if ($receipt.qualificationPassed -or $receipt.Contains('nativeReceiptRefs')) { throw 'Missing references produced a success' }
$guestResult.nativeReceiptRefs = $valid
& $gate
if (!$receipt.qualificationPassed -or ($receipt.nativeReceiptRefs | ConvertTo-Json -Depth 4 -Compress) -cne $json) {
  throw 'Verified member references did not reach the protected result'
}
if ($receipt.Contains('nativeObservationReadback')) { throw 'Historical result acquired an observation block' }
$receipt = [ordered]@{qualificationPassed=$false;cleanupVerified=$true;commandLineAuditRestored=$true}
$guestResult.nativeObservationReadback = $observation
$terminal.state = 'Failed'
& $gate
if ($receipt.Contains('nativeObservationReadback')) { throw 'Failed member exposed observation readback' }
$terminal.state = 'Succeeded'
& $gate
if (!$receipt.qualificationPassed -or $receipt.nativeObservationReadback.drainageVerifiedAt -cne
    [DateTimeOffset]::FromUnixTimeMilliseconds($observation.drainageVerifiedUnixMs).ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") -or
    $receipt.nativeObservationReadback.etwStartup.receiptId -cne $observation.etwStartup.receiptId -or
    $receipt.nativeObservationReadback.etwStartup.contentSha256 -cne $observation.etwStartup.contentSha256 -or
    $receipt.nativeObservationReadback.Count -ne 2) {
  throw 'Verified observables did not reach the exact protected result'
}
$receipt.qualificationPassed = $false
& $projectFailure
if ($receipt.Contains('nativeReceiptRefs') -or $receipt.Contains('nativeObservationReadback')) {
  throw 'Failed controller closedown exposed success-only references'
}

Write-Output 'Exact native receipts and drainage verification passed. Historical and failure projections passed.'
