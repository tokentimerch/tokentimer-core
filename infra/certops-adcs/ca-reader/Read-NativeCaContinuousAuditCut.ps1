# One JSON line per stdout message. A fault exits non-zero and writes no cut.
# -RecordFixture is the protocol-test record source. It does not measure a live CA.
param(
  [Parameter(Mandatory = $true)][string]$RoleManifest,
  [Parameter(Mandatory = $true)][ValidatePattern('^[a-f0-9]{64}$')][string]$ExpectedManifestSha256,
  [string]$RecordFixture
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false, $true)

function Get-Sha256Hex([string]$Path) {
  $sha = [Security.Cryptography.SHA256]::Create()
  $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
  finally { $stream.Dispose(); $sha.Dispose() }
}

function Get-Field($Object, [string]$Name) {
  $property = $Object.PSObject.Properties[$Name]
  if ($null -eq $property) { throw "missing-$Name" }
  return $property.Value
}

function Read-FixtureFile([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'fixture-missing' }
  $info = Get-Item -LiteralPath $Path
  if ($info.Length -lt 2 -or $info.Length -gt 65536) { throw 'fixture-bounds' }
  $parsed = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path))
  $oldest = [string](Get-Field $parsed 'oldestRecordId')
  if ($oldest -notmatch '^[1-9][0-9]{0,18}$') { throw 'fixture-oldest' }
  $records = @()
  $rawRecords = Get-Field $parsed 'records'
  if ($null -ne $rawRecords) { $records = @($rawRecords) }
  if ($records.Count -gt 4096) { throw 'fixture-bounds' }
  $ids = New-Object 'System.Int64[]' $records.Count
  $events = New-Object 'System.Int32[]' $records.Count
  for ($index = 0; $index -lt $records.Count; $index++) {
    $recordId = [string](Get-Field $records[$index] 'recordId')
    if ($recordId -notmatch '^[1-9][0-9]{0,18}$') { throw 'fixture-record' }
    $ids[$index] = [int64]::Parse($recordId, [Globalization.CultureInfo]::InvariantCulture)
    $events[$index] = [int](Get-Field $records[$index] 'eventId')
  }
  return @{ Oldest = $oldest; Ids = $ids; Events = $events }
}

function Compile-Reader {
  $framework = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319'
  $csc = Join-Path $framework 'csc.exe'
  $names = @(
    'ReadOnlyServiceStatus.cs', 'NativeDatabaseIdentityLifetime.cs', 'NativeCaServiceDatabaseLifetime.cs',
    'NativeAuditLogBounds.cs', 'NativeAuditCursor.cs', 'NativeCaContinuousAuditCut.cs'
  )
  $dll = Join-Path ([IO.Path]::GetTempPath()) ('tt-ca-audit-reader-' + [guid]::NewGuid().ToString('n') + '.dll')
  $arguments = New-Object System.Collections.Generic.List[string]
  foreach ($argument in @('/nologo', '/noconfig', '/t:library', '/optimize-')) { $arguments.Add($argument) }
  $arguments.Add(('/out:' + $dll))
  $arguments.Add(('/r:' + (Join-Path $framework 'System.dll')))
  $arguments.Add(('/r:' + (Join-Path $framework 'System.Core.dll')))
  foreach ($name in $names) { $arguments.Add((Join-Path $PSScriptRoot $name)) }
  $quoted = foreach ($argument in $arguments) {
    if ($argument.Contains('"')) { throw 'invalid-compiler-path' }
    if ($argument.Contains(' ')) { '"' + $argument + '"' } else { $argument }
  }
  $start = New-Object System.Diagnostics.ProcessStartInfo
  $start.FileName = $csc
  $start.Arguments = ($quoted -join ' ')
  $start.UseShellExecute = $false
  $start.CreateNoWindow = $true
  $start.RedirectStandardOutput = $true
  $start.RedirectStandardError = $true
  $process = [Diagnostics.Process]::Start($start)
  $output = $process.StandardOutput.ReadToEndAsync()
  $errorText = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit(20000)) { $process.Kill(); throw 'csc-timeout' }
  if ($process.ExitCode -ne 0) {
    $log = Join-Path ([IO.Path]::GetTempPath()) 'tt-ca-audit-reader-csc.log'
    [IO.File]::WriteAllText($log, $output.Result + $errorText.Result)
    throw 'csc-failed'
  }
  [void][Reflection.Assembly]::LoadFrom($dll)
}

$session = $null
$code = 1
try {
  if ((Get-Sha256Hex $RoleManifest) -cne $ExpectedManifestSha256) { throw 'manifest-hash' }
  $role = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($RoleManifest))
  if ([string](Get-Field $role 'scope') -cne 'protected-native-ca-audit-cut-v1') { throw 'manifest-scope' }
  $lifetimeId = [string](Get-Field $role 'lifetimeId')
  $floor = [string](Get-Field $role 'floor')
  $creation = [string](Get-Field $role 'creationFileTime')
  $logTicks = [string](Get-Field $role 'logCreationUtcTicks')
  $fileHash = [string](Get-Field $role 'fileIdentitySha256')
  $computer = [string](Get-Field $role 'computer')
  if ($lifetimeId -notmatch '^[a-f0-9]{32}$' -or $floor -notmatch '^[1-9][0-9]{0,18}$' -or
      $creation -notmatch '^[1-9][0-9]{0,18}$' -or $logTicks -notmatch '^[1-9][0-9]{0,18}$' -or
      $fileHash -notmatch '^[a-f0-9]{64}$' -or [string]::IsNullOrWhiteSpace($computer) -or $computer.Length -gt 256) {
    throw 'manifest-binding'
  }
  $pidValue = [int64](Get-Field $role 'pid')
  if ($pidValue -lt 1 -or $pidValue -gt [int32]::MaxValue) { throw 'manifest-pid' }
  $expires = [DateTimeOffset]::Parse([string](Get-Field $role 'expiresUtc'), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
  $remainingMs = [int64]($expires.ToUniversalTime() - [DateTimeOffset]::UtcNow).TotalMilliseconds
  if ($remainingMs -lt 1000 -or $remainingMs -gt 28800000) { throw 'audit-lease' }
  $expected = @(
    'ReadOnlyServiceStatus.cs', 'NativeDatabaseIdentityLifetime.cs', 'NativeCaServiceDatabaseLifetime.cs',
    'NativeAuditCursor.cs', 'NativeAuditLogBounds.cs', 'NativeCaContinuousAuditCut.cs'
  )
  $sources = Get-Field $role 'sources'
  $present = @($sources.PSObject.Properties.Name)
  $diff = Compare-Object -ReferenceObject $expected -DifferenceObject $present
  if ($null -ne $diff) { throw 'source-inventory' }
  foreach ($name in $expected) {
    $pin = ([string](Get-Field $sources $name)).ToLowerInvariant()
    if ((Get-Sha256Hex (Join-Path $PSScriptRoot $name)) -cne $pin) { throw 'source-bytes' }
  }
  $databasePath = ''
  if ($null -ne $role.PSObject.Properties['databasePath']) { $databasePath = [string]$role.PSObject.Properties['databasePath'].Value }
  Compile-Reader
  if ([string]::IsNullOrWhiteSpace($RecordFixture)) {
    $session = [NativeCaContinuousAuditCut]::Open($databasePath, [int]$pidValue, [int64]$creation, [int]$remainingMs, $computer, [int64]$floor, [int64]$logTicks, $fileHash)
  }
  [Console]::WriteLine([NativeCaContinuousAuditCut]::ReadyLine($lifetimeId, $floor))
  [Console]::Out.Flush()
  while ($null -ne ($line = [Console]::ReadLine())) {
    if ($line.Length -lt 2 -or $line[0] -ne '{') { throw 'invalid-request' }
    $request = ConvertFrom-Json -InputObject $line
    if ([string](Get-Field $request 'scope') -cne 'native-ca-audit-cut-request-v1') { throw 'request-scope' }
    if ([string](Get-Field $request 'lifetimeId') -cne $lifetimeId) { throw 'request-lifetime' }
    $sequence = Get-Field $request 'sequence'
    if ($sequence -isnot [int] -and $sequence -isnot [long]) { throw 'request-sequence' }
    $nonce = [string](Get-Field $request 'nonce')
    $after = [string](Get-Field $request 'afterRecordId')
    if ($null -ne $session) {
      $response = $session.Cut($lifetimeId, [int]$sequence, $nonce, $after)
    } else {
      $fixture = Read-FixtureFile $RecordFixture
      $response = [NativeCaContinuousAuditCut]::FixtureCut($lifetimeId, [int]$sequence, $nonce, $after, $fixture.Oldest, $logTicks, [int]$pidValue, $creation, $fileHash, $fixture.Ids, $fixture.Events)
    }
    [Console]::WriteLine($response)
    [Console]::Out.Flush()
  }
  $code = 0
} catch { $code = 1 }
finally { if ($null -ne $session) { $session.Dispose() } }
exit $code
