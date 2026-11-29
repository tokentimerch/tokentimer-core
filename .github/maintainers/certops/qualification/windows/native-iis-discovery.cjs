"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash, randomUUID } = require("node:crypto");
const fs = require("node:fs");
const net = require("node:net");
const path = require("node:path");

const CANDIDATE = "0aa415ad05e26243baebe2b12023d47c2d0dddcb";
const ADDRESS = "127.0.0.1";

const fixtureFunctions = String.raw`
$ErrorActionPreference = 'Stop'
if (!(Get-PSProvider Certificate -ErrorAction SilentlyContinue)) {
  Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
}
Import-Module PKI
Import-Module WebAdministration
if (!(Get-PSDrive -Name Cert -ErrorAction SilentlyContinue)) {
  New-PSDrive -Name Cert -PSProvider Certificate -Root '\' -Scope Script | Out-Null
}
$site = $env:TT_IIS_PROBE_SITE
$directory = $env:TT_IIS_PROBE_DIRECTORY
$port = [int]$env:TT_IIS_PROBE_PORT
$dnsName = $env:TT_IIS_PROBE_DNS
$container = $env:TT_IIS_PROBE_CONTAINER
$subject = 'CN=' + $dnsName
$store = 'Cert:\LocalMachine\My'
$ipPort = "127.0.0.1:$port"
$endpointPath = "HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo\$ipPort"
$sitePath = "IIS:\Sites\$site"
$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$machine = [Security.Cryptography.CngKeyOpenOptions]::MachineKey

function Read-Endpoint {
  if (!(Test-Path -LiteralPath $endpointPath)) { return }
  $entry = Get-ItemProperty -LiteralPath $endpointPath
  [ordered]@{
    thumbprint = [BitConverter]::ToString([byte[]]$entry.SslCertHash).Replace('-', '')
    store = [string]$entry.SslCertStoreName
    appId = ([guid]::new([byte[]]$entry.AppId)).ToString()
  }
}

function Read-ExactSite {
  if (!(Test-Path -LiteralPath $sitePath)) { return }
  $item = Get-Website -Name $site
  if (![IO.Path]::GetFullPath($item.PhysicalPath).Equals($directory, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'IIS fixture physical path changed'
  }
  $bindings = @(Get-WebBinding -Name $site)
  if ($bindings.Count -ne 1 -or $bindings[0].Protocol -ne 'https' -or
      $bindings[0].bindingInformation -cne ($ipPort + ':') -or [int]$bindings[0].sslFlags -ne 0) {
    throw 'IIS fixture is not the one exact non-SNI HTTPS binding'
  }
  $bindings[0]
}

function Find-Certificate {
  $certificates = @(Get-ChildItem -LiteralPath $store | Where-Object Subject -CEQ $subject)
  if ($certificates.Count -gt 1) { throw 'IIS fixture certificate is ambiguous' }
  if ($certificates.Count -eq 1) { $certificates[0] }
}

function Read-OwnedCertificate {
  $cert = Find-Certificate
  if (!$cert) { throw 'IIS fixture certificate is absent' }
  $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
  try {
    if ($key -isnot [Security.Cryptography.RSACng] -or $key.Key.KeyName -cne $container -or
        !$key.Key.IsMachineKey -or [int]$key.Key.ExportPolicy -ne 0) {
      throw 'IIS fixture certificate is missing its owned non-exportable CNG key'
    }
    [ordered]@{thumbprint = $cert.Thumbprint; der = [Convert]::ToBase64String($cert.RawData)}
  } finally {
    if ($key) { $key.Dispose() }
    $cert.Dispose()
  }
}

function Read-OwnedSnapshot {
  $binding = Read-ExactSite
  if (!$binding) { throw 'IIS fixture site is absent' }
  $endpoint = Read-Endpoint
  $cert = Read-OwnedCertificate
  if (!$endpoint -or $endpoint.thumbprint -cne $cert.thumbprint -or $endpoint.store -ine 'My') {
    throw 'HTTP.sys fixture binding does not point at the owned certificate'
  }
  [ordered]@{iis = $binding.bindingInformation; flags = [int]$binding.sslFlags; endpoint = $endpoint; certificate = $cert}
}
`;

const preflight = String.raw`
if ((Test-Path -LiteralPath $sitePath) -or (Read-Endpoint) -or (Find-Certificate) -or
    [Security.Cryptography.CngKey]::Exists($container, $provider, $machine)) {
  throw 'IIS fixture coordinates are already occupied'
}
& netsh.exe http show sslcert "ipport=$ipPort" | Out-Null
if ($LASTEXITCODE -eq 0) { throw 'HTTP.sys fixture endpoint is occupied' }
exit 0
`;

const createFixture = String.raw`
$certificateOptions = @{
  DnsName = $dnsName
  Subject = $subject
  Container = $container
  Provider = $provider.Provider
  KeyAlgorithm = 'RSA'
  KeyLength = 2048
  KeyExportPolicy = 'NonExportable'
  CertStoreLocation = $store
  NotAfter = (Get-Date).AddHours(2)
}
$cert = New-SelfSignedCertificate @certificateOptions
try {
  New-Website -Name $site -PhysicalPath $directory -IPAddress '127.0.0.1' -Port $port -Ssl | Out-Null
  $binding = Read-ExactSite
  if (!$binding) { throw 'IIS site was not created' }
  $binding.AddSslCertificate($cert.Thumbprint, 'My') | Out-Null
} finally { $cert.Dispose() }
Read-OwnedSnapshot | ConvertTo-Json -Depth 5 -Compress
`;

const readFixture = "Read-OwnedSnapshot | ConvertTo-Json -Depth 5 -Compress";

const cleanFixture = String.raw`
$binding = Read-ExactSite
$endpoint = Read-Endpoint
$cert = Find-Certificate
try {
  if ($cert) { $verified = Read-OwnedCertificate }
  if ($endpoint) {
    if (!$binding -or !$verified -or $endpoint.thumbprint -cne $verified.thumbprint -or $endpoint.store -ine 'My') {
      throw 'Refuse removal of an unowned HTTP.sys binding'
    }
    & netsh.exe http delete sslcert "ipport=$ipPort" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Owned HTTP.sys binding removal failed' }
  }
  if (Read-Endpoint) { throw 'Owned HTTP.sys binding remains' }
  if ($binding) { Remove-Website -Name $site }
  if (Test-Path -LiteralPath $sitePath) { throw 'Owned IIS fixture site remains' }
  if ($cert) { Remove-Item -LiteralPath (Join-Path $store $cert.Thumbprint) }
  if ([Security.Cryptography.CngKey]::Exists($container, $provider, $machine)) {
    $key = [Security.Cryptography.CngKey]::Open($container, $provider, $machine)
    try { $key.Delete() } finally { $key.Dispose() }
  }
  if ((Find-Certificate) -or [Security.Cryptography.CngKey]::Exists($container, $provider, $machine)) {
    throw 'Owned IIS fixture certificate or key remains'
  }
} finally { if ($cert) { $cert.Dispose() } }
`;

async function freePort() {
  const server = net.createServer();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, ADDRESS, resolve);
  });
  const { port } = server.address();
  await new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  return port;
}

function readMetadata(item) {
  return Object.fromEntries(item.metadata.map(({ name, value }) => [name, value]));
}

function selectEvidence(item, siteName, port) {
  if (item.eventType !== "certificate.observed") return false;
  const metadata = readMetadata(item);
  return metadata.locationKind === "iis_binding" &&
    metadata.siteName === siteName && metadata.port === String(port);
}

async function main() {
  assert.equal(process.platform, "win32");
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1");
  const [, , repoPath, outputPath, serverCheckPath] = process.argv;
  assert.ok(repoPath && outputPath && serverCheckPath,
    "Usage: node probe.cjs <exact-candidate-dir> <private-output-json> <server-check-cjs>");
  const repo = path.resolve(repoPath);
  const receiptPath = path.resolve(outputPath);
  const serverCheck = path.resolve(serverCheckPath);
  assert.ok(fs.statSync(serverCheck).isFile(), "Server check must be a local file");
  const actualSha = execFileSync("git", ["-C", repo, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  assert.equal(actualSha, CANDIDATE);
  execFileSync("git", ["-C", repo, "diff", "--quiet", "HEAD", "--"], { stdio: "ignore" });
  const { runWindowsDiscoveryScan } = require(path.join(repo, "packages/agent/src/index.js"));
  assert.equal(typeof runWindowsDiscoveryScan, "function");

  const identity = randomUUID();
  const siteName = "TokenTimer-IIS-Probe-" + identity;
  const dnsName = "tokentimer-iis-" + identity + ".test";
  const port = await freePort();
  const directory = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP, "tt-iis-proof-"));
  const environment = {
    ...process.env,
    TT_IIS_PROBE_SITE: siteName,
    TT_IIS_PROBE_DIRECTORY: directory,
    TT_IIS_PROBE_PORT: String(port),
    TT_IIS_PROBE_DNS: dnsName,
    TT_IIS_PROBE_CONTAINER: "TokenTimerIISProbe-" + identity,
  };
  const powerShell = (stage, command) => {
    try {
      return execFileSync(
        "powershell.exe",
        ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
          Buffer.from(fixtureFunctions + "\n" + command, "utf16le").toString("base64")],
        { env: environment, encoding: "utf8", timeout: 30000, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] },
      ).trim();
    } catch (error) {
      const detail = String(error.stderr || error.code || error.status).trim().slice(-2600);
      throw new Error("IIS fixture " + stage + " failed: " + detail, { cause: error });
    }
  };

  let fixtureMayExist = false;
  try {
    powerShell("preflight", preflight);
    fixtureMayExist = true;
    const before = JSON.parse(powerShell("creation", createFixture));
    const fingerprintSha256 = createHash("sha256").update(Buffer.from(before.certificate.der, "base64")).digest("hex");
    const { createProtocolClient } = require(path.join(repo, "packages/agent/src/protocol"));
    const matchingItems = [];
    const client = createProtocolClient({
      serverUrl: "https://wire-fixture.invalid",
      agentId: "wire-fixture-agent",
      protocolVersion: "1.0.0",
      getCredential: () => "synthetic-fixture-credential",
      async fetchImpl(_url, request) {
        const { body } = JSON.parse(request.body);
        matchingItems.push(...body.evidenceItems.filter((item) => selectEvidence(item, siteName, port)));
        return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
      },
    });
    await runWindowsDiscoveryScan({ stores: ["My"], client });
    assert.equal(matchingItems.length, 1, "Require one production IIS discovery evidence item for the owned binding");
    const [evidenceItem] = matchingItems;
    assert.ok(typeof evidenceItem.evidenceId === "string" && evidenceItem.evidenceId.length > 0);
    const metadata = readMetadata(evidenceItem);
    assert.equal(metadata.boundAddress, ADDRESS);
    assert.equal(metadata.locationSlot, siteName + ":" + port + "@" + ADDRESS);
    assert.equal(metadata.sniHost, undefined);
    assert.equal(metadata.storeLocation, "LocalMachine");
    assert.equal(metadata.storeName.toLowerCase(), "my");
    assert.equal(metadata.keyPresent, true);
    assert.equal(metadata.thumbprint.toUpperCase(), before.certificate.thumbprint);
    assert.deepEqual(JSON.parse(metadata.subjectAltNames), [dnsName]);
    assert.equal(evidenceItem.fingerprintSha256.toLowerCase(), fingerprintSha256);
    const receipt = { schemaVersion: 1, candidateSha: actualSha, siteName, boundAddress: ADDRESS, port, fingerprintSha256, evidenceItem };
    fs.writeFileSync(receiptPath, JSON.stringify(receipt) + "\n", { flag: "wx" });
    execFileSync(process.execPath, [serverCheck, repo, receiptPath], {
      timeout: 120000,
      windowsHide: true,
      stdio: "inherit",
    });
    assert.deepEqual(JSON.parse(powerShell("readback", readFixture)), before, "Native fixture changed during observation and consent refusal");
  } finally {
    if (fixtureMayExist) powerShell("cleanup", cleanFixture);
    fs.rmdirSync(directory);
  }
  console.log("Verified exact-source native non-SNI IIS observation and owned cleanup.");
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
