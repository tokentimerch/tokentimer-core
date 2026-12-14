$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'store-calibration-file-guard.ps1')

[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
$request = [Console]::ReadLine()
if (!$request -or $request.Length -gt 16000) { throw 'Bounded native reader file request required' }
$files = $request | ConvertFrom-Json -AsHashtable -NoEnumerate
if ($files -isnot [array] -or $files.Count -lt 1 -or $files.Count -gt 8) {
    throw 'Bounded original native reader files required'
}
$held = [Collections.Generic.List[IDisposable]]::new()
try {
    foreach ($file in $files) {
        if ($file.path -isnot [string] -or $file.sha256 -isnot [string] -or
            $file.maximumBytes -lt 1 -or $file.maximumBytes -gt 67108864) {
            throw 'Invalid original native reader file'
        }
        $opened = Open-VerifiedStoreCalibrationFile $file.path $file.sha256 $file.maximumBytes
        $held.Add($opened)
        if ($null -ne $file.publisherLeafSha256) {
            Confirm-StoreCalibrationAmd64Program $opened.Stream
            Confirm-StoreCalibrationPublisher $file.path $file.publisherLeafSha256
        }
    }
    [Console]::WriteLine('{"scope":"store-native-reader-files-held-v1"}')
    [Console]::Out.Flush()
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected request while native reader files are held' }
} finally {
    for ($index = $held.Count - 1; $index -ge 0; $index--) { $held[$index].Dispose() }
}
