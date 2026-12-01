# Shared private staging checks. A verified file is held read-only while used.
function Open-VerifiedStoreCalibrationFile([string]$Path, [string]$Sha256) {
    if ($Sha256 -cnotmatch '^[0-9a-f]{64}$' -or $Path -cnotmatch '^[a-zA-Z]:\\') {
        throw 'An exact SHA-256 and local staged file are required'
    }
    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer -or $item.FullName -ine $Path) { throw 'The staged path is not a canonical file' }
    for ($current = $item; $null -ne $current; $current = $(if ($current -is [IO.FileInfo]) { $current.Directory } else { $current.Parent })) {
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point in staged media' }
    }
    $stream = [IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() -cne $Sha256) {
            throw 'Staged Store media digest differs'
        }
        return $stream
    } catch {
        $stream.Dispose()
        throw
    }
}

function Confirm-StoreCalibrationPublisher([string]$Path, [string]$ExpectedLeaf) {
    if ($ExpectedLeaf -cnotmatch '^[0-9a-f]{64}$') { throw 'Exact admitted Authenticode leaf required' }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.TimeStamperCertificate -or
        $null -eq $signature.SignerCertificate -or
        $signature.SignerCertificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256).ToLowerInvariant() -cne $ExpectedLeaf) {
        throw 'The Authenticode identity differs from the admitted Store media'
    }
}
