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

## Check a package with bundled Node.js

[Not published yet](setup.md#package-availability). When a release includes it, download the `windows-amd64` archive with its `.sha256`, `.cdx.json` (SBOM), `.inventory.json` and `.inventory.json.p7` files, and `windows-bundle-authenticode.json`. In an elevated PowerShell session, run this check from the download folder. It compares the downloads with the receipt, extracts the archive into a protected folder, then checks every file and every Windows signature. For an offline server, copy the files there first.

```powershell
$ErrorActionPreference = 'Stop'
$version = 'X.Y.Z'
$name = "tokentimer-agent-$version-windows-amd64"
$receipt = Get-Content -LiteralPath .\windows-bundle-authenticode.json -Raw | ConvertFrom-Json
if ($receipt.status -ne 'passed' -or $receipt.version -ne $version) { throw 'Wrong signature receipt' }
foreach ($asset in $receipt.assets.PSObject.Properties.Value) {
    if ((Get-FileHash -LiteralPath $asset.name).Hash -ine $asset.sha256) { throw "Checksum mismatch: $($asset.name)" }
}
$root = "$env:ProgramFiles\TokenTimerAgentPackage-$version"
New-Item -ItemType Directory -Path $root | Out-Null
icacls $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q
if ($LASTEXITCODE) { throw 'Could not protect the package folder' }
tar -xzf "$name.tgz" -C $root
if ($LASTEXITCODE) { throw 'Could not extract the archive' }
icacls $root /setowner '*S-1-5-32-544' /T /Q
if ($LASTEXITCODE) { throw 'Could not set the package owner' }
$inventory = Get-Content -LiteralPath ".\$name.inventory.json" -Raw | ConvertFrom-Json
$listed = $inventory.files | ForEach-Object { "$($_.path) $($_.sha256)" }
$found = Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object {
    $_.FullName.Substring($root.Length + 1).Replace('\', '/') + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash.ToLower()
}
if (Compare-Object $listed $found) { throw 'The extracted files differ from the inventory' }
foreach ($entry in @($receipt.files) + $receipt.runtime) {
    $sig = Get-AuthenticodeSignature -LiteralPath "$root\package\$($entry.path)"
    if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate) { throw "Invalid timestamped signature: $($entry.path)" }
    $cert = [IO.MemoryStream]::new($sig.SignerCertificate.RawData)
    try { $publisher = (Get-FileHash -InputStream $cert).Hash } finally { $cert.Dispose() }
    if ($publisher -ine $entry.publisherSha256) { throw "Publisher mismatch: $($entry.path)" }
}
"Verified. Install from $root\package"
```

If the check stops, do not install. Delete the extracted folder and download the files again. If it stops again, contact support.

## Install manually

[Prepare the configuration](setup.md#prepare-configjson), then [run the installation commands](../install-windows.md#install).
