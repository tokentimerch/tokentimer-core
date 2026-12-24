# Verify the Windows agent archive

Use the check for your package: [0.24.0 and later](#check-a-signed-package), [0.21.0 to 0.23.0](#check-versions-0210-to-0230) or [with bundled Node.js](#check-a-package-with-bundled-nodejs). Download the files from the GitHub Release. For a prerelease, take them from the `agent-release-attempt-N` artifact of its release run.

## Check a signed package

From version 0.24.0, download these five files into one folder:

- `tokentimer-agent-X.Y.Z.tgz`: the generic package
- `tokentimer-agent-X.Y.Z.tgz.sha256`: its checksum
- `windows-authenticode.json`: the signature receipt
- `tokentimer-agent-X.Y.Z.inventory.json`: the checksums of the package and every packaged file
- `tokentimer-agent-X.Y.Z.inventory.json.p7`: TokenTimer's signature of the inventory

Open an elevated PowerShell session in that folder. Set `$version`, then run the whole block. It extracts the package into a new protected folder. It stops if a file is missing, was changed or comes from another publisher. Keep `$publisherId` as shown: it identifies TokenTimer and stays the same when the signing certificate is renewed.

```powershell
& {
$ErrorActionPreference = 'Stop'
$version = 'X.Y.Z'
$publisherId = '1.3.6.1.4.1.311.97.535276256.465549240.620995232.62959730'
$name = Join-Path $PWD.ProviderPath "tokentimer-agent-$version"
$digest = (Get-FileHash -LiteralPath "$name.tgz").Hash
if ((-split (Get-Content -LiteralPath "$name.tgz.sha256" -Raw))[0] -ine $digest) { throw 'The package differs from its checksum' }
$receipt = Get-Content -LiteralPath .\windows-authenticode.json -Raw | ConvertFrom-Json
if ($receipt.status -cne 'passed' -or $receipt.version -cne $version -or $receipt.archiveSha256 -ine $digest) { throw 'The receipt describes another package' }
# The signature must cover the inventory, and the inventory must cover the package.
$bytes = [IO.File]::ReadAllBytes("$name.inventory.json")
Add-Type -AssemblyName System.Security
$cms = New-Object Security.Cryptography.Pkcs.SignedCms
$cms.Decode([IO.File]::ReadAllBytes("$name.inventory.json.p7"))
$cms.CheckSignature($true)
if ($cms.SignerInfos.Count -ne 1 -or
    [Convert]::ToBase64String($cms.ContentInfo.Content) -cne [Convert]::ToBase64String($bytes)) { throw 'The inventory differs from its signature' }
$inventory = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
if ($inventory.version -cne $version -or $inventory.architecture -cne 'generic' -or
    $inventory.archive.sha256 -ine $digest) { throw 'The inventory describes another package' }
$root = "$env:ProgramFiles\TokenTimerAgentPackage-$version"
New-Item -ItemType Directory -Path $root | Out-Null
icacls $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q
if ($LASTEXITCODE) { throw 'Could not protect the package folder' }
& "$env:SystemRoot\System32\tar.exe" -xzf "$name.tgz" -C $root
if ($LASTEXITCODE) { throw 'Could not extract the package' }
icacls $root /setowner '*S-1-5-32-544' /T /Q
if ($LASTEXITCODE) { throw 'Could not set the package owner' }
$listed = @($inventory.files | ForEach-Object { "$($_.path) $($_.sha256)" })
$found = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force | ForEach-Object {
    $_.FullName.Substring($root.Length + 1).Replace('\', '/') + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash.ToLower()
})
if (Compare-Object $listed $found) { throw 'The extracted files differ from the inventory' }
$programs = @($found | Where-Object { $_ -match '\.(exe|ps1) ' })
if (Compare-Object @($receipt.files | ForEach-Object { "package/$($_.path) $($_.sha256)" }) $programs) { throw 'The extracted files differ from the receipt' }
# Windows checks the publisher certificate of these files. The inventory must use the same one.
$signer = [Convert]::ToBase64String($cms.SignerInfos[0].Certificate.RawData)
$confirmed = 0
foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -Force | Where-Object { $_.Extension -in '.exe', '.ps1' }) {
    $sig = Get-AuthenticodeSignature -LiteralPath $file.FullName
    if ($sig.Status -ne 'Valid' -or $sig.SignatureType -ne 'Authenticode' -or !$sig.TimeStamperCertificate) { throw "Invalid timestamped signature: $($file.FullName)" }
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

To check offline or after a refusal, follow the [notes below](#offline-checks-and-refusals).

## Check versions 0.21.0 to 0.23.0

These versions have no inventory. Compare the SHA-256 of the archive with the published checksum before extraction. In `windows-authenticode.json`, require `status: passed` and match `archiveSha256`, the version and the source commit. Then [extract the archive](#extract-into-a-protected-directory), place the receipt beside the `package` directory and run this check from inside `package`. It checks every program and PowerShell script against the receipt.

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

## Extract into a protected directory

The checks for 0.24.0 and later and for bundled Node.js do this for you. For an earlier version, extract the archive into a new protected directory under Program Files. Set the owner to Administrators and allow only Administrators and SYSTEM to modify the tree.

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

## Offline checks and refusals

The checks for 0.24.0 and later and for bundled Node.js work offline: copy the downloaded files to the server first. The server must trust `Microsoft Identity Verification Root Certificate Authority 2020`, which Windows normally adds when it is online.

If the check stops, do not install. Delete the extracted folder and download the files again. If it stops again, contact support.

## Install manually

[Prepare the configuration](setup.md#prepare-configjson), then [run the installation commands](../install-windows.md#install).
