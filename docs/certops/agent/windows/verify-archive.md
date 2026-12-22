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

[Not published yet](setup.md#package-availability). When a release includes it, download these four files into one folder:

- `tokentimer-agent-X.Y.Z-windows-amd64.tgz`: the package
- `tokentimer-agent-X.Y.Z-windows-amd64.cdx.json`: the SBOM
- `tokentimer-agent-X.Y.Z-windows-amd64.inventory.json`: the checksums of the package, the SBOM and every packaged file
- `tokentimer-agent-X.Y.Z-windows-amd64.inventory.json.p7`: TokenTimer's signature of the inventory

Open an elevated PowerShell session in that folder. Set `$version`, then run the whole block. It extracts the package into a new protected folder. It stops if a file was changed or comes from another publisher. Keep `$publisherId` as shown: it identifies TokenTimer and stays the same when the signing certificate is renewed.

```powershell
& {
$ErrorActionPreference = 'Stop'
$version = 'X.Y.Z'
$publisherId = '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730'
$name = Join-Path $PWD.ProviderPath "tokentimer-agent-$version-windows-amd64"
# The signature must cover the inventory, and the inventory must cover the downloads.
$bytes = [IO.File]::ReadAllBytes("$name.inventory.json")
Add-Type -AssemblyName System.Security
$cms = New-Object Security.Cryptography.Pkcs.SignedCms
$cms.Decode([IO.File]::ReadAllBytes("$name.inventory.json.p7"))
$cms.CheckSignature($true)
if ($cms.SignerInfos.Count -ne 1 -or
    [Convert]::ToBase64String($cms.ContentInfo.Content) -cne [Convert]::ToBase64String($bytes)) { throw 'The inventory differs from its signature' }
$inventory = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
if ($inventory.version -cne $version -or $inventory.architecture -cne 'amd64') { throw 'The inventory describes another package' }
if ((Get-FileHash -LiteralPath "$name.tgz").Hash -ine $inventory.archive.sha256) { throw 'The package differs from the inventory' }
if ((Get-FileHash -LiteralPath "$name.cdx.json").Hash -ine $inventory.sbom.sha256) { throw 'The SBOM differs from the inventory' }
$root = "$env:ProgramFiles\TokenTimerAgentPackage-$version"
New-Item -ItemType Directory -Path $root | Out-Null
icacls $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q
if ($LASTEXITCODE) { throw 'Could not protect the package folder' }
& "$env:SystemRoot\System32\tar.exe" -xzf "$name.tgz" -C $root
if ($LASTEXITCODE) { throw 'Could not extract the package' }
icacls $root /setowner '*S-1-5-32-544' /T /Q
if ($LASTEXITCODE) { throw 'Could not set the package owner' }
$listed = $inventory.files | ForEach-Object { "$($_.path) $($_.sha256)" }
$found = Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object {
    $_.FullName.Substring($root.Length + 1).Replace('\', '/') + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash.ToLower()
}
if (Compare-Object $listed $found) { throw 'The extracted files differ from the inventory' }
# Windows checks the publisher certificate of these files. The inventory must use the same one.
$signer = [Convert]::ToBase64String($cms.SignerInfos[0].Certificate.RawData)
$confirmed = 0
foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { $_.Extension -in '.exe', '.ps1' }) {
    $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate) { throw "Invalid timestamped signature: $($file.FullName)" }
    # The Node.js project signs its own runtime.
    if ($file.FullName -eq "$root\package\runtime\amd64\node.exe") { continue }
    $ids = $sig.SignerCertificate.Extensions | ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value }
    if ($ids -cnotcontains $publisherId -or [Convert]::ToBase64String($sig.SignerCertificate.RawData) -cne $signer) {
        throw "Unexpected publisher: $($file.FullName)"
    }
    $confirmed++
}
if (!$confirmed) { throw 'No file signed by TokenTimer was found' }
"Verified. Install from $root\package"
}
```

The check works offline: copy the four files to the server first. The server must trust `Microsoft Identity Verification Root Certificate Authority 2020`, which Windows normally adds when it is online.

If the check stops, do not install. Delete the extracted folder and download the files again. If it stops again, contact support.

## Install manually

[Prepare the configuration](setup.md#prepare-configjson), then [run the installation commands](../install-windows.md#install).
