param(
    [Parameter(Mandatory)][string]$ConfigDir,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}\.json$')][string]$JournalName
)
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')

function Read-HeldBytes($Stream) {
    if ($Stream.Length -le 0 -or $Stream.Length -gt 128KB) { throw 'Held ACME file length is outside its bound' }
    $bytes = [byte[]]::new($Stream.Length)
    $Stream.ReadExactly($bytes, 0, $bytes.Length)
    return ,$bytes
}

$config = [TokenTimer.CertOps.StoreCalibrationFile]::Open((Join-Path $ConfigDir 'config.json'))
try {
    $settings = [Text.UTF8Encoding]::new($false, $true).GetString((Read-HeldBytes $config.Stream)) | ConvertFrom-Json -AsHashtable
    $keys = Join-Path $ConfigDir 'keys'
    if ($null -ne $settings.execution -and $settings.execution.Contains('keysDir') -and $settings.execution.keysDir -cne $keys) {
        throw 'The original ACME worker must use the prepared state directory'
    }
    $journalPath = Join-Path $ConfigDir 'acme-store-enrollments' $JournalName
    try {
        $journal = [TokenTimer.CertOps.StoreCalibrationFile]::Open($journalPath)
    } catch {
        $native = $_.Exception.InnerException
        if ($native -isnot [ComponentModel.Win32Exception] -or $native.NativeErrorCode -notin 2, 3, 32) { throw }
        [Console]::WriteLine('{"status":"retry"}')
        exit 0
    }
    try {
        $encoded = [Convert]::ToBase64String((Read-HeldBytes $journal.Stream))
        [Console]::WriteLine((@{ status='held'; journalBase64=$encoded } | ConvertTo-Json -Compress))
        if ($null -ne [Console]::ReadLine()) { throw 'Journal hold accepts only end of input' }
        $journal.Stream.Position = 0
        if ([Convert]::ToBase64String((Read-HeldBytes $journal.Stream)) -cne $encoded) {
            throw 'Original ACME journal changed while held'
        }
    } finally { $journal.Dispose() }
} finally { $config.Dispose() }
