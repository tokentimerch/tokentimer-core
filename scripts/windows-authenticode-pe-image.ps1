# Compare the executable bytes before and after Authenticode added its table.
function Confirm-WindowsAuthenticodeImage([byte[]]$Original, [byte[]]$Signed, [string]$OriginalSha256) {
    if ($OriginalSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Original)).ToLowerInvariant() -cne $OriginalSha256) {
        throw 'The unsigned PE differs from its original reviewed digest'
    }
    if ($Original.Length -lt 64 -or $Signed.Length -le $Original.Length -or
        [BitConverter]::ToUInt16($Original, 0) -ne 0x5a4d) {
        throw 'A complete original and signed PE image is required'
    }
    $peOffset = [BitConverter]::ToUInt32($Original, 0x3c)
    $optional = $peOffset + 24L
    $certDirectory = $optional + 144L
    if ($peOffset -lt 64 -or $certDirectory + 8 -gt $Original.Length -or
        [BitConverter]::ToUInt32($Original, $peOffset) -ne 0x4550 -or
        [BitConverter]::ToUInt16($Original, $peOffset + 4) -ne 0x8664 -or
        [BitConverter]::ToUInt16($Original, $optional) -ne 0x20b -or
        [BitConverter]::ToUInt16($Original, $peOffset + 20) -lt 152 -or
        [BitConverter]::ToUInt64($Original, $certDirectory) -ne 0) {
        throw 'Expected the unsigned amd64 PE and an empty certificate directory'
    }
    $certOffset = [int64][BitConverter]::ToUInt32($Signed, $certDirectory)
    $certLength = [int64][BitConverter]::ToUInt32($Signed, $certDirectory + 4)
    if ($certOffset -lt $Original.Length -or $certOffset -gt $Original.Length + 7 -or
        $certOffset % 8 -ne 0 -or $certLength -lt 8 -or $certOffset + $certLength -ne $Signed.Length) {
        throw 'An Authenticode certificate table must follow the original PE image'
    }
    for ($i = $Original.Length; $i -lt $certOffset; $i++) {
        if ($Signed[$i] -ne 0) { throw 'Unexpected image data in Authenticode alignment' }
    }
    $projected = [byte[]]::new($Original.Length)
    [Array]::Copy($Signed, $projected, $projected.Length)
    $checksum = $optional + 64
    [Array]::Copy($Original, $checksum, $projected, $checksum, 4)
    [Array]::Copy($Original, $certDirectory, $projected, $certDirectory, 8)
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($projected)).ToLowerInvariant() -cne $OriginalSha256) {
        throw 'Signing changed the original PE image'
    }
}
