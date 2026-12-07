"use strict";

const assert = require("node:assert/strict");
const { execFileSync, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const {
  measureRegularFile, parseApprovedReceipt, readOfficialReceipt, verifyMediaPreflight,
} = require("./certops-adcs-store-media-preflight");
const { OWNED } = require("./windows-signing-targets.cjs");
const { observationScript, validateObservation } = require("../tests/e2e/helpers/certops-windows-installed-paths");

const PROFILE = "acme-store";
const LAUNCHER = "tokentimer-agent-launcher.exe";
const VERSION = /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/;
const HASH = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const FILES = [
  "bin/tokentimer-agent-host-amd64.exe",
  "runtime/amd64/node.exe",
  "bin/tokentimer-agent.js",
  "src/index.js",
  "package.json",
  "src/capabilities/qualified-capabilities.json",
  "src/capabilities/qualified-capabilities.generated.js",
];
const NODE_CA_FLAGS = new Set(["--use-system-ca", "--no-use-system-ca", "--use-bundled-ca", "--use-openssl-ca"]);

function verifyPreparedAcmeStoreCommand(command, root, preparedOrigin) {
  const origin = new URL(preparedOrigin);
  assert.ok(origin.protocol === "https:" && origin.origin === preparedOrigin, "Exact prepared HTTPS controller required");
  assert.ok(path.win32.isAbsolute(root) && !/["\0\r\n]/.test(root), "Original installed path required");
  const [host, node, entry] = FILES.slice(0, 3).map(file => path.win32.join(root, file));
  const prefix = `"${host}" --prepared-server-url "${preparedOrigin}" "${node}" `;
  const suffix = `"${entry}"`;
  assert.ok(command.startsWith(prefix) && command.endsWith(suffix) && command.length >= prefix.length + suffix.length,
    "The held SCM command differs from the original ACME paths or controller");
  const options = command.slice(prefix.length, -suffix.length);
  assert.ok(options === "" || (options.endsWith(" ") && options.slice(0, -1).split(" ").every(flag => NODE_CA_FLAGS.has(flag))),
    "Unreviewed ACME service runtime argument");
}

function validatePreparedAcmeStoreObservation(value, expected, { preparedOrigin, observationRunId }) {
  const origin = new URL(preparedOrigin);
  assert.ok(origin.protocol === "https:" && origin.origin === preparedOrigin, "Exact prepared HTTPS controller required");
  assert.match(observationRunId, /^[a-f0-9]{32}$/);
  const [host, flag, configuredOrigin, node, ...args] = value.serviceArgs;
  assert.deepEqual([flag, configuredOrigin], ["--prepared-server-url", preparedOrigin],
    "Original ACME service has a different prepared controller");
  const entry = args.at(-1), nodeFlags = args.slice(0, -1);
  assert.ok(nodeFlags.every(flag => NODE_CA_FLAGS.has(flag)), "Unreviewed ACME service runtime argument");
  assert.equal(value.childArgs.length, 2 + nodeFlags.length);
  assert.deepEqual(value.childArgs.slice(1, -1), nodeFlags, "Original ACME worker runtime flags differ");
  assert.deepEqual(value.environment.filter(item => /^TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=/i.test(item)),
    [`TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=${observationRunId}`], "Original ACME observation run changed");
  return validateObservation({ ...value, serviceArgs: [host, node, entry],
    childArgs: [value.childArgs[0], value.childArgs.at(-1)] }, expected);
}

function verifyAcmeStoreMetadata(raw, { receiptSha256, sourceCommit, version, packageWorkflowCommit,
  launcherWorkflowCommit, read, now = Date.now() }) {
  assert.match(version, VERSION);
  assert.equal(typeof read, "function", "Independent signing metadata reader is required");
  return verifyMediaPreflight(raw, {
    receiptSha256, expectedSource: sourceCommit, expectedWorkflow: packageWorkflowCommit,
    expectedLauncherWorkflow: launcherWorkflowCommit, now,
    read(apiPath) {
      const response = read(apiPath);
      const workflow = /^contents\/\.github\/workflows\/windows-agent-(launcher-)?signing-pilot\.yml\?ref=/.exec(apiPath);
      if (workflow) {
        assert.ok(response?.encoding === "base64" && typeof response.content === "string");
        const text = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(response.content, "base64"));
        const check = (name, value) => assert.deepEqual(text.match(new RegExp("^  " + name + ":.*$", "gm")),
          ["  " + name + ": '" + value + "'"], "Exact ACME Store workflow pin required: " + name);
        check("PILOT_VERSION", version);
        check("PILOT_QUALIFICATION_PROFILE", PROFILE);
        if (workflow[1]) check("PILOT_LAUNCHER_MODE", "standard");
      }
      return response;
    },
  });
}

function verifyAcmeStoreStaged(raw, {
  receiptSha256, sourceCommit, version, packageWorkflowCommit, launcherWorkflowCommit,
  publisherIssuerSha256, qualificationCapabilitiesSha256, packageReceiptPath, launcherReceiptPath,
  packageStage, launcherPath, pythonPath = "python", now = Date.now(),
}) {
  assert.match(sourceCommit, COMMIT);
  assert.match(version, VERSION);
  assert.match(publisherIssuerSha256, HASH);
  assert.match(qualificationCapabilitiesSha256, HASH);
  const custody = parseApprovedReceipt(raw, receiptSha256, now);
  assert.equal(custody.sourceCommit, sourceCommit, "Exact reviewed Core source is required");
  assert.equal(custody.packageWorkflowCommit, packageWorkflowCommit, "Exact package signing workflow is required");
  assert.equal(custody.launcherWorkflowCommit, launcherWorkflowCommit, "Exact launcher signing workflow is required");
  assert.equal(custody.issuerSha256, publisherIssuerSha256, "Independently reviewed publisher issuer is required");

  const pkg = readOfficialReceipt(packageReceiptPath, custody.packageReceiptSha256, "Package");
  const launcher = readOfficialReceipt(launcherReceiptPath, custody.launcherReceiptSha256, "Launcher");
  const stem = "tokentimer-agent-" + version + "-windows-amd64-qualification-" + PROFILE;
  const archiveName = stem + ".tgz";
  assert.ok(pkg.sourceCommit === sourceCommit && pkg.workflowCommit === packageWorkflowCommit &&
    pkg.runId === custody.packageRun && pkg.runAttempt === custody.packageAttempt &&
    pkg.architecture === "amd64" && pkg.disposition === "lab-only" && pkg.launcherRequiredBeforeInstallation === true &&
    pkg.archive === archiveName && pkg.archiveSha256 === custody.packageSha256 &&
    pkg.launcherPolicySha256 === custody.policySha256 && pkg.qualificationProfile === PROFILE &&
    pkg.qualificationCapabilitiesSha256 === qualificationCapabilitiesSha256,
  "Official package receipt differs from the reviewed ACME Store archive");
  assert.ok(launcher.sourceCommit === sourceCommit && launcher.workflowCommit === launcherWorkflowCommit &&
    launcher.runId === custody.launcherRun && launcher.runAttempt === custody.launcherAttempt &&
    launcher.architecture === "amd64" && launcher.disposition === "lab-only" && launcher.launcher === LAUNCHER &&
    launcher.signedLauncherSha256 === custody.launcherSha256 && !Object.hasOwn(launcher, "launcherMode") &&
    launcher.packageWorkflowCommit === packageWorkflowCommit && launcher.packageRunId === custody.packageRun &&
    launcher.packageRunAttempt === custody.packageAttempt && launcher.packageArtifactId === custody.packageArtifactId &&
    launcher.launcherPolicySha256 === custody.policySha256,
  "Official launcher receipt must bind the exact package and standard launcher");
  for (const name of ["archive", "archiveSha256", "inventorySha256", "cmsSha256",
    "qualificationProfile", "qualificationCapabilitiesSha256"]) {
    assert.equal(launcher[name], pkg[name], "Launcher and package receipts differ: " + name);
  }

  assert.ok(path.isAbsolute(packageStage) && fs.lstatSync(packageStage).isDirectory(), "Expected an absolute protected package stage");
  assert.ok(path.isAbsolute(launcherPath) && path.basename(launcherPath) === LAUNCHER, "Expected the exact staged launcher path");
  const archive = path.join(packageStage, archiveName);
  const manifest = path.join(packageStage, stem + ".inventory.json.p7");
  const inventory = path.join(packageStage, stem + ".inventory.json");
  const sbom = path.join(packageStage, stem + ".cdx.json");
  const policyPath = path.join(packageStage, "launcher-policy.json");
  const measured = (file, limit, expected, retain = false) => {
    assert.match(expected, HASH);
    const item = measureRegularFile(file, limit, retain);
    assert.equal(item.sha256, expected, "Staged digest mismatch for " + path.basename(file));
    return item.bytes;
  };
  measured(archive, 128 << 20, custody.packageSha256);
  measured(manifest, 8 << 20, pkg.cmsSha256);
  measured(sbom, 16 << 20, pkg.sbomSha256);
  const inventoryBytes = measured(inventory, 16 << 20, pkg.inventorySha256, true);
  const policyBytes = measured(policyPath, 16 << 10, custody.policySha256, true);
  const binary = measured(launcherPath, 32 << 20, custody.launcherSha256, true);
  const policy = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(policyBytes));
  assert.equal(policy.sourceCommit, sourceCommit);
  assert.equal(policy.version, version);
  assert.equal(policy.architecture, "amd64");
  assert.equal(policy.publisherLeafSha256, custody.packagePublisherLeafSha256);
  assert.equal(policy.publisherNotAfterUtc, custody.packageOfflinePublisherNotAfterUtc);
  assert.match(policy.installerSha256, HASH);
  assert.match(policy.upstreamRuntimePublisherLeafSha256, HASH);
  assert.deepEqual(policy.firstPartyLeaves, Object.fromEntries(OWNED.map(file => [file, policy.publisherLeafSha256])));
  for (const name of ["archive", "archiveSha256", "inventorySha256", "cmsSha256",
    "qualificationProfile", "qualificationCapabilitiesSha256"]) {
    assert.equal(policy[name], pkg[name], "Policy and signed package differ: " + name);
  }

  const offset = binary.length >= 64 ? binary.readUInt32LE(0x3c) : 0;
  assert.ok(binary.subarray(0, 2).equals(Buffer.from("MZ")) && offset >= 64 && offset <= binary.length - 6 &&
    binary.readUInt32LE(offset) === 0x4550 && binary.readUInt16LE(offset + 4) === 0x8664,
  "Expected the staged Windows amd64 launcher image");
  for (const value of [sourceCommit, version, policy.architecture, policy.publisherLeafSha256,
    policy.upstreamRuntimePublisherLeafSha256, policy.installerSha256, archiveName, pkg.cmsSha256]) {
    assert.ok(binary.includes(Buffer.from(value)), "The staged launcher lacks a reviewed policy pin");
  }

  const boundInventory = execFileSync(pythonPath, ["-I", "-B", path.join(__dirname, "windows-release-artifact-binding.py"),
    "--archive", archive, "--archive-sha256", custody.packageSha256, "--sbom", sbom, "--inventory", inventory,
    "--version", version, "--architecture", "amd64", "--source-commit", sourceCommit,
    "--qualification-profile", PROFILE, "--qualification-capabilities-sha256", qualificationCapabilitiesSha256],
  { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], windowsHide: true, maxBuffer: 65536, timeout: 60000 }).trim();
  assert.equal(boundInventory, pkg.inventorySha256, "The archive binder read a different inventory");
  const entries = JSON.parse(inventoryBytes).files;
  const installer = entries.find(item => item.path === "package/scripts/install-agent.ps1");
  assert.equal(installer?.sha256, policy.installerSha256, "Inventory installer differs from the reviewed launcher policy");
  const installedFileSha256 = Object.fromEntries(FILES.map(file => {
    const entry = entries.find(item => item.path === "package/" + file);
    assert.ok(entry && entry.size > 0, "Expected installed package file: " + file);
    return [file, entry.sha256];
  }));

  return {
    scope: "acme-store-standard-staged-bytes", sourceCommit, version, archiveName, qualificationProfile: PROFILE,
    qualificationCapabilitiesSha256, custodyReceiptSha256: receiptSha256, packageSha256: custody.packageSha256,
    launcherSha256: custody.launcherSha256, policySha256: custody.policySha256, issuerSha256: custody.issuerSha256,
    publisherLeafSha256: custody.packagePublisherLeafSha256, inventorySha256: pkg.inventorySha256,
    cmsSha256: pkg.cmsSha256, sbomSha256: pkg.sbomSha256, installerSha256: policy.installerSha256, installedFileSha256,
  };
}

// Read-only host admission. The caller supplies the original staged pair and,
// after the standard launcher has installed it, the approved installation paths.
function verifyAcmeStoreWindowsReadback(raw, input, { publisherProfileEku, installed, pwshPath = "pwsh.exe" } = {}) {
  assert.ok(process.platform === "win32" && process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST === "1",
    "Signed ACME Store readback requires the authorized disposable Windows host");
  assert.match(publisherProfileEku, /^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.){2,}[0-9]+$/);
  if (installed) {
    assert.ok(path.isAbsolute(installed.root) && path.isAbsolute(installed.config), "Approved installed and state paths are required");
  }
  const proof = verifyAcmeStoreStaged(raw, input);
  const stem = proof.archiveName.slice(0, -4);
  const inventory = path.join(input.packageStage, stem + ".inventory.json");
  const cms = path.join(input.packageStage, stem + ".inventory.json.p7");
  const files = [[inventory, proof.inventorySha256, 16 << 20], [cms, proof.cmsSha256, 8 << 20],
    [input.launcherPath, proof.launcherSha256, 32 << 20]];
  const expected = installed && {
    host: path.join(installed.root, FILES[0]), node: path.join(installed.root, FILES[1]),
    entry: path.join(installed.root, FILES[2]), config: installed.config,
  };
  if (installed) {
    for (const file of FILES) files.push([path.join(installed.root, file), proof.installedFileSha256[file], 128 << 20]);
  }
  const program = `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::ReadLine() | ConvertFrom-Json -AsHashtable
. $request.guard
Import-Module -Name $request.authenticode
Import-Module -Name $request.inventoryCms
$files = [Collections.Generic.List[IDisposable]]::new()
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
function Read-AcmeProcessLifetime([Diagnostics.Process]$Process, [string]$ObservedPath) {
  $handle = $Process.SafeHandle
  if ($handle.IsInvalid -or $Process.HasExited) { throw 'Original ACME Store process is absent' }
  $creation = $Process.StartTime.ToFileTimeUtc()
  $row = Get-CimInstance Win32_Process -Filter "ProcessId=$($Process.Id)" -ErrorAction Stop
  if (!$row -or $row.ExecutablePath -ine $ObservedPath -or
      [Math]::Abs($row.CreationDate.ToFileTimeUtc() - $creation) -gt 9) {
    throw 'SCM process record differs from its retained Windows lifetime'
  }
  $owner = Invoke-CimMethod -InputObject $row -MethodName GetOwnerSid -ErrorAction Stop
  if ($owner.ReturnValue -ne 0 -or $owner.Sid -cne 'S-1-5-18' -or $Process.HasExited) {
    throw 'Original ACME Store process is not a live LocalSystem process'
  }
  @{pid=$Process.Id; image=$row.ExecutablePath; sid=$owner.Sid; createdFileTime=$creation.ToString('x16')}
}
try {
  foreach ($file in $request.files) { $files.Add((Open-VerifiedStoreCalibrationFile $file[0] $file[1] $file[2])) }
  $publisher = @{PublisherProfileEku=$request.profile; PublisherIssuerSha256=$request.issuer}
  $launcher = Confirm-ReleaseAuthenticodeSignature -Path $request.files[2][0] @publisher
  $inventory = Confirm-WindowsInventoryCms -InventoryPath $request.files[0][0] -SignaturePath $request.files[1][0] -ExpectedInventorySha256 $request.files[0][1] @publisher
  $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
  $cms.Decode([IO.File]::ReadAllBytes($request.files[1][0]))
  $cmsLeaf = $cms.SignerInfos[0].Certificate.GetCertHashString('SHA256').ToLowerInvariant()
  $service = $null
  if ($request.installed) {
    $oracle = { ${observationScript()} }
    $before = & $oracle
    $pair = $before | ConvertFrom-Json -AsHashtable
    foreach ($id in $pair.hostId, $pair.childId) { $processes.Add([Diagnostics.Process]::GetProcessById($id)) }
    $scm = Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'" -ErrorAction Stop
    if ($scm.StartName -ine 'LocalSystem' -or $scm.ServiceType -cne 'Own Process' -or $scm.ProcessId -ne $pair.hostId -or
        @($processes | Where-Object { $_.HasExited -or $_.SafeHandle.IsInvalid }).Count -or $before -cne (& $oracle)) {
      throw 'Original installed ACME Store SCM identity changed'
    }
    if (@($pair.environment | Where-Object { $_ -match '^(?:TOKENTIMER_AGENT_BOOTSTRAP_TOKEN(?:_ID)?|NODE_OPTIONS|NODE_PATH)=' }).Count) {
      throw 'Original installed ACME Store environment contains a forbidden override'
    }
    $pair.hostLifetime = Read-AcmeProcessLifetime $processes[0] $pair.hostExe
    $pair.workerLifetime = Read-AcmeProcessLifetime $processes[1] $pair.childExe
    if (@($processes | Where-Object HasExited).Count) { throw 'Original installed ACME Store process exited during readback' }
    $pair.environment = @($pair.environment | Where-Object { $_ -match '^TOKENTIMER_AGENT_(?:CONFIG_DIR|HOST_OBSERVATION_RUN)=' })
    $service = $pair
  }
  @{launcher=$launcher; inventory=$inventory; cmsLeaf=$cmsLeaf; service=$service} | ConvertTo-Json -Depth 6 -Compress
} finally {
  foreach ($process in $processes) { $process.Dispose() }
  for ($i = $files.Count - 1; $i -ge 0; $i--) { $files[$i].Dispose() }
}`;
  const result = spawnSync(pwshPath, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(program, "utf16le").toString("base64")], {
    input: JSON.stringify({ files, profile: publisherProfileEku, issuer: proof.issuerSha256, installed: Boolean(installed),
      guard: path.join(__dirname, "../infra/certops-adcs/store-calibration-file-guard.ps1"),
      authenticode: path.join(__dirname, "windows-release-authenticode.psm1"),
      inventoryCms: path.join(__dirname, "windows-inventory-cms.psm1") }) + "\n",
    encoding: "utf8", windowsHide: true, timeout: 60000, maxBuffer: 65536,
  });
  assert.equal(result.status, 0, "Native ACME Store signature or SCM readback failed");
  const observed = JSON.parse(result.stdout);
  assert.equal(observed.launcher.sha256, proof.launcherSha256);
  assert.equal(observed.launcher.publisherSha256, proof.publisherLeafSha256);
  assert.equal(observed.inventory.InventorySha256, proof.inventorySha256);
  assert.equal(observed.inventory.ProfileEku, publisherProfileEku);
  assert.equal(observed.cmsLeaf, proof.publisherLeafSha256);
  const timestamps = { launcher: observed.launcher.timestamp, inventory: observed.inventory.Timestamp };
  assert.ok(Object.values(timestamps).every(value => Number.isFinite(Date.parse(value))), "Verified signature timestamps are required");
  if (expected) {
    const service = observed.service;
    if (installed.prepared) validatePreparedAcmeStoreObservation(service, expected, installed.prepared);
    else validateObservation(service, expected);
    for (const [lifetime, id, image] of [[service.hostLifetime, service.hostId, expected.host],
      [service.workerLifetime, service.childId, expected.node]]) {
      assert.equal(lifetime.pid, id, "The retained ACME process PID differs from the SCM observation");
      assert.equal(lifetime.image.toLowerCase(), image.toLowerCase(), "The retained ACME process image differs");
      assert.equal(lifetime.sid, "S-1-5-18");
      assert.match(lifetime.createdFileTime, /^[0-7][a-f0-9]{15}$/);
      assert.ok(BigInt("0x" + lifetime.createdFileTime) > 0n, "The original Windows creation time is required");
    }
    assert.ok(BigInt("0x" + service.workerLifetime.createdFileTime) >= BigInt("0x" + service.hostLifetime.createdFileTime),
      "The original ACME worker cannot predate the service host");
  } else assert.equal(observed.service, null);
  return { ...proof, scope: installed ? "acme-store-signed-installed-readback" : "acme-store-signed-staged-readback", timestamps,
    service: expected ? { hostPid: observed.service.hostId, workerPid: observed.service.childId,
      hostCreated: observed.service.hostCreation, workerCreated: observed.service.childCreation,
      hostLifetime: observed.service.hostLifetime, workerLifetime: observed.service.workerLifetime } : null };
}

module.exports = { verifyAcmeStoreMetadata, verifyAcmeStoreStaged, verifyAcmeStoreWindowsReadback,
  validatePreparedAcmeStoreObservation, verifyPreparedAcmeStoreCommand };
