$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../infra/certops-adcs/expand-acme-store-private-zip.ps1')

function Measure-Bytes([byte[]]$Value) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Value)).ToLowerInvariant()
}

function New-AcmeTestZip([string[]]$Names,[int]$FirstAttributes = 0) {
    $memory = [IO.MemoryStream]::new()
    $archive = [IO.Compression.ZipArchive]::new($memory,[IO.Compression.ZipArchiveMode]::Create,$true)
    try {
        for ($index = 0; $index -lt $Names.Count; $index++) {
            $entry = $archive.CreateEntry($Names[$index])
            if ($index -eq 0) { $entry.ExternalAttributes = $FirstAttributes }
            $bytes = [Text.Encoding]::UTF8.GetBytes('fixture-' + $Names[$index])
            $writer = $entry.Open()
            try { $writer.Write($bytes) } finally { $writer.Dispose() }
        }
    } finally { $archive.Dispose() }
    $memory.Position = 0
    return $memory
}

function Assert-AcmeZipRefused([IO.Stream]$Stream,[string]$Stage,[string]$Pattern,[DateTimeOffset]$Deadline) {
    $failure = $null
    try { Expand-CertOpsAcmeStoreZip -InputStream $Stream -Stage $Stage -Entries $entries -Limits $limits -ExpiresAt $Deadline }
    catch { $failure = $_.Exception.Message }
    finally { $Stream.Dispose() }
    if (-not $failure -or $failure -notmatch $Pattern -or (Test-Path -LiteralPath $Stage)) {
        throw ('Unexpected ACME ZIP refusal or residual stage: ' + $failure)
    }
}

$temp = [IO.Directory]::CreateTempSubdirectory('certops-acme-zip-').FullName
$stage = Join-Path $temp 'media'
$names = @('launcher-policy.json','pebble.exe')
$limits = [ordered]@{'launcher-policy.json'=1024;'pebble.exe'=1024}
$entries = [ordered]@{}
foreach ($name in $names) { $entries[$name] = Measure-Bytes ([Text.Encoding]::UTF8.GetBytes('fixture-' + $name)) }
$expiry = [DateTimeOffset]::UtcNow.AddMinutes(2)
try {
    $real = New-AcmeTestZip $names
    try { Expand-CertOpsAcmeStoreZip -InputStream $real -Stage $stage -Entries $entries -Limits $limits -ExpiresAt $expiry }
    finally { $real.Dispose() }
    foreach ($name in $names) {
        $file = Join-Path $stage $name
        if ((Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant() -cne $entries[$name]) { throw 'ACME ZIP readback differs' }
        [IO.File]::Delete($file)
    }
    [IO.Directory]::Delete($stage,$false)
    Assert-AcmeZipRefused (New-AcmeTestZip @('../outside.json','pebble.exe')) $stage 'Unreviewed' $expiry
    Assert-AcmeZipRefused (New-AcmeTestZip @('pebble.exe','pebble.exe')) $stage 'duplicated' $expiry
    Assert-AcmeZipRefused (New-AcmeTestZip @('Launcher-policy.json','pebble.exe')) $stage 'Unreviewed' $expiry
    Assert-AcmeZipRefused (New-AcmeTestZip $names (0xa000 -shl 16)) $stage 'Unreviewed' $expiry
    Assert-AcmeZipRefused (New-AcmeTestZip $names) $stage 'live lease' ([DateTimeOffset]::UtcNow.AddSeconds(-1))
    $limits['pebble.exe'] = 1
    Assert-AcmeZipRefused (New-AcmeTestZip $names) $stage 'unbounded' $expiry
    $limits['pebble.exe'] = 1024
    $entries['pebble.exe'] = 'a' * 64
    Assert-AcmeZipRefused (New-AcmeTestZip $names) $stage 'approved bytes' $expiry
    'ACME ZIP exact bytes accepted; seven invalid scopes, inventories, digests or lease states refused'
} finally {
    [IO.Directory]::Delete($temp,$false)
}
