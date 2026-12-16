# Verify the Windows agent archive

Download the matching generic agent archive. Before extracting it, compare its SHA-256 with the published checksum. For a signed release, download `windows-authenticode.json` from the same GitHub Release. For a prerelease or earlier signed release, use the receipt in `agent-native-verification-attempt-N` from the successful agent packaging job for that tag. Require `status: passed` and match `archiveSha256` to the download and the recorded version and source commit to the candidate.

## Extract into a protected directory

Extract it into a new protected directory under Program Files. Set the owner to Administrators and allow only Administrators and SYSTEM to modify the tree. Use a machine-wide Node.js installation protected from unprivileged changes.

## Check a signed package

For a signed archive, place the receipt beside the `package` directory. Run this check from inside `package` before installation. It checks both executable architectures and every PowerShell script against the receipt. Use the installation support listed for the release.

```powershell
$ErrorActionPreference = 'Stop'
$receipt = Get-Content -LiteralPath ..\windows-authenticode.json -Raw | ConvertFrom-Json
if ($receipt.status -ne 'passed' -or !$receipt.files.Count) { throw 'Missing signature evidence' }
$expected = @{}
foreach ($entry in $receipt.files) { $expected.Add($entry.path, $entry) }
$root = (Get-Item -LiteralPath .).FullName
foreach ($file in (Get-ChildItem -Recurse -File -Force | Where-Object { $_.Extension -in '.exe', '.ps1' })) {
    $path = $file.FullName.Substring($root.Length + 1).Replace('\', '/')
    $entry = $expected[$path]
    $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if (!$entry -or $sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or !$sig.TimeStamperCertificate) {
        throw "Unexpected file or invalid timestamped signature: $path"
    }
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    $cert = [IO.MemoryStream]::new($sig.SignerCertificate.RawData)
    try { $publisher = (Get-FileHash -InputStream $cert -Algorithm SHA256).Hash } finally { $cert.Dispose() }
    if ($hash -ine $entry.sha256 -or $publisher -ine $entry.publisherSha256) { throw "Digest or publisher mismatch: $path" }
    $expected.Remove($path)
}
if ($expected.Count) { throw "Missing signed files: $($expected.Keys -join ', ')" }
'All Windows files match the release receipt.'
```

## Install manually

[Prepare the configuration](setup.md#prepare-configjson), then [run the installation commands](../install-windows.md#install).
