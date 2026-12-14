$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
$line = [Console]::ReadLine()
if (-not $line -or $line.Length -ge 16384) { throw 'A bounded Store program custody request is required' }
$programs = ConvertFrom-Json -AsHashtable -InputObject $line
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    $receipts = [ordered]@{}
    foreach ($role in @('collector', 'processWitness', 'scmController')) {
        $program = $programs[$role]
        $exe = Open-VerifiedStoreCalibrationFile $program.path $program.binarySha256
        $held.Add($exe)
        Confirm-StoreCalibrationAmd64Program $exe.Stream
        Confirm-StoreCalibrationPublisher $program.path $program.publisherLeafSha256
        if ($role -cne 'collector') {
            $receipt = Open-VerifiedStoreCalibrationFile $program.receiptPath $program.receiptSha256 4096
            $held.Add($receipt)
            $bytes = [byte[]]::new([int]$receipt.Stream.Length)
            $receipt.Stream.ReadExactly($bytes, 0, $bytes.Length)
            $receipts[$role] = [Convert]::ToBase64String($bytes)
        }
    }
    [Console]::WriteLine((ConvertTo-Json -Compress -InputObject @{ scope = 'store-calibration-programs-held-v1'; receipts = $receipts }))
    [Console]::Out.Flush()
    # The original caller retains stdin until the guarded native runtime has released.
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected input during Store program custody' }
} finally {
    for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
}
