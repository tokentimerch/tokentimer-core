# Verify the Windows agent archive

From the [release](https://github.com/tokentimerch/tokentimer-core/releases) for your version, download the generic archive and its `.sha256` file. In PowerShell, enter the archive path and compare the hash with the published SHA-256 before extracting anything. Stop on a mismatch.

```powershell
$archive = Read-Host 'Path to the agent .tgz'
Get-FileHash -LiteralPath $archive -Algorithm SHA256
```

For a signed release, download `windows-authenticode.json` from the same release. For a prerelease or earlier signed release, use the receipt in `agent-native-verification-attempt-N` from the successful packaging job for that tag. Require `status: passed`. Match `archiveSha256`, the version and the source commit to your download and release.

## Extract into a protected directory

Use a new directory under Program Files. Set the owner to Administrators. Allow only Administrators and SYSTEM to modify the directory and its contents. Avoid linked paths. Extract the verified archive there. Stop if extraction fails. Open Windows PowerShell as Administrator in the extracted `package` directory.

## Check a signed package

Put the receipt beside the extracted `package` directory. From inside `package`, run this check for both executable architectures and every PowerShell script.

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

Continue with a signed package only if you see `All Windows files match the release receipt.`

## Install manually

[Prepare any custom configuration](setup.md#prepare-configjson) before running the installer. Use the same elevated window in `package`. Replace `https://tokentimer.example.com` in both commands with the HTTPS API address shown in **Deploy an agent**. Enter the workspace ID when prompted.

Run one line at a time. Stop if the preview fails or shows the wrong workspace or API address. Only after a successful preview, [create a bootstrap token](../install-windows.md#install) and paste it at the installer's hidden prompt.

```powershell
$workspaceId = Read-Host 'Workspace ID'
.\scripts\install-agent.ps1 --api-url https://tokentimer.example.com --workspace-id $workspaceId --dry-run
.\scripts\install-agent.ps1 --api-url https://tokentimer.example.com --workspace-id $workspaceId
Get-Service TokenTimerAgent
```

Expect `Running`, then [check the heartbeat and discovery](../install-windows.md#verify).
