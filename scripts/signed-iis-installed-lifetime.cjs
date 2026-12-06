"use strict";

// Independent native IIS/TLS readback from the installed-package acceptance port.
// The protected caller must already hold the signed-media and live observer admissions.

const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const { once } = require("node:events");

const path = require("node:path");
const { inspectTls } = require("./rehearse-windows-boundaries");

const { measureRegularFile, verifyStagedMedia } = require("./certops-adcs-store-media-preflight");

const FILETIME = /^[0-7][a-f0-9]{15}$/;
const IMAGE = "bin/tokentimer-agent-host-amd64.exe";
const RUNTIME = "runtime/amd64/node.exe";
const ENTRY = "bin/tokentimer-agent.js";
const PROFILE = "src/capabilities/qualified-capabilities.json";
const FILES = [IMAGE, RUNTIME, ENTRY, "src/index.js", "package.json", PROFILE];
const ORACLE = "tests/e2e/helpers/certops-windows-installed-paths.js";
const GUARD = "infra/certops-adcs/store-calibration-file-guard.ps1";
const MAX_FILE_BYTES = 128 * 1024 * 1024;
const SCOPE = "windows-iis-admitted-media-readback-v1";
const INSTALL_ROOT = "C:\\Program Files\\TokenTimerAgent";
const CA_OPTIONS = new Set(["--use-system-ca", "--no-use-system-ca", "--use-bundled-ca", "--use-openssl-ca"]);

function expectedObservedIisInstallation(plan) {
  const { installedApp, configDir, original, preparedOrigin, caOptions } = plan;
  assert.equal(installedApp, path.win32.join(INSTALL_ROOT, "app"), "Exact bundled IIS application root required");
  assert.equal(configDir, path.win32.join(INSTALL_ROOT, "state"), "Exact bundled IIS state root required");
  assert.match(preparedOrigin, /^https:\/\/[^/?#@"\\\s]+$/, "Exact prepared HTTPS controller origin required");
  const controller = new URL(preparedOrigin);
  assert.equal(controller.origin, preparedOrigin, "Exact prepared HTTPS controller origin required");
  assert.ok(Array.isArray(caOptions) && caOptions.every(option => CA_OPTIONS.has(option)) &&
    new Set(caOptions).size === caOptions.length, "Exact reviewed IIS service CA arguments required");
  assert.ok(!(caOptions.includes("--use-bundled-ca") && caOptions.includes("--use-openssl-ca")),
    "Conflicting IIS service CA arguments");
  return Object.freeze({ host: path.win32.join(installedApp, IMAGE), node: path.win32.join(installedApp, RUNTIME),
    entry: path.win32.join(installedApp, ENTRY), config: configDir, original, preparedOrigin, caOptions: Object.freeze([...caOptions]) });
}

function validateObservedIisPair(pair, expected, validateObservation) {
  assert.ok(Array.isArray(pair.serviceArgs) && Array.isArray(pair.childArgs), "Original IIS argument vectors required");
  const childArgs = [expected.node, ...expected.caOptions, expected.entry];
  const serviceArgs = [expected.host, "--prepared-server-url", expected.preparedOrigin, ...childArgs];
  function assertArgv(observed, approved, pathIndexes, error) {
    assert.equal(observed.length, approved.length, error);
    for (const [index, argument] of approved.entries()) {
      const actual = observed[index];
      assert.ok(typeof actual === "string" && (pathIndexes.includes(index)
        ? path.win32.normalize(actual).toLowerCase() === actual.toLowerCase() && actual.toLowerCase() === argument.toLowerCase()
        : actual === argument), error);
    }
  }
  assertArgv(pair.serviceArgs, serviceArgs, [0, 3, serviceArgs.length - 1], "Exact observed IIS SCM argv required");
  assertArgv(pair.childArgs, childArgs, [0, childArgs.length - 1], "Exact observed IIS child argv required");
  validateObservation({ ...pair, serviceArgs: [pair.serviceArgs[0], pair.serviceArgs[3], pair.serviceArgs.at(-1)],
    childArgs: [pair.childArgs[0], pair.childArgs.at(-1)] }, expected);
}

function verifyPair(frame, expected, validateObservation) {
  const { scope, pair, hostFileTime, workerFileTime } = frame;
  assert.deepEqual(Object.keys(frame).sort(), ["hostFileTime", "pair", "scope", "workerFileTime"]);
  assert.equal(scope, SCOPE);
  validateObservedIisPair(pair, expected, validateObservation);
  for (const time of [hostFileTime, workerFileTime]) {
    assert.match(time, FILETIME);
    assert.notEqual(time, "0000000000000000");
  }
  assert.ok(BigInt("0x" + hostFileTime) <= BigInt("0x" + workerFileTime), "The worker predates its SCM host");
  return { hostPid: pair.hostId, hostFileTime, workerPid: pair.childId, workerFileTime };
}

function inspectBinding(snapshot, tls) {
  const cert = new X509Certificate(tls.certificatePem);
  assert.equal(createHash("sha256").update(cert.raw).digest("hex"), tls.expectedFingerprint);
  const thumbprint = cert.fingerprint.replaceAll(":", "");
  assert.deepEqual(snapshot, { countAtPort: 1, siteBindingCount: 1,
    selector: "*:" + tls.port + ":" + tls.servername, sslFlags: 1,
    store: "My", iisThumbprint: thumbprint, httpSysThumbprint: thumbprint },
  "The original consented IIS/SNI binding differs");
  return snapshot;
}

async function joinInstalledReadback({ evidence, expected, oracle, tls, controlTls, signal, probe = inspectTls }) {
  signal.throwIfAborted();
  if (controlTls) {
    assert.ok(controlTls.port !== tls.port && controlTls.servername !== tls.servername,
      "The IIS control must use a distinct SNI name and port");
  }
  const first = await evidence.read();
  const original = verifyPair(first, expected, oracle.validateObservation);
  assert.deepEqual(original, expected.original, "Readback does not identify the original installed service");
  const binding = inspectBinding(await evidence.readBinding(tls), tls);
  const controlBinding = controlTls && inspectBinding(await evidence.readBinding(controlTls), controlTls);
  signal.throwIfAborted();
  const observedTls = await probe({ ...tls, signal });
  signal.throwIfAborted();
  const observedControl = controlTls && await probe({ ...controlTls, signal });
  signal.throwIfAborted();
  assert.deepEqual(inspectBinding(await evidence.readBinding(tls), tls), binding);
  if (controlTls) assert.deepEqual(inspectBinding(await evidence.readBinding(controlTls), controlTls), controlBinding);
  const second = await evidence.readAfterTls();
  assert.deepEqual(verifyPair(second, expected, oracle.validateObservation), original, "Installed process lifetime changed during SNI readback");
  assert.deepEqual(second.pair, first.pair, "Installed command line or image changed during SNI readback");
  signal.throwIfAborted();
  return { scope: SCOPE, ...original, binding, tls: observedTls,
    ...(controlTls && { control: { binding: controlBinding, tls: observedControl } }), nativeQualificationPassed: false };
}

function observationProgram(oracleScript) {
  return `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
. $env:TT_IIS_READBACK_FILE_GUARD
$original = { ${oracleScript} }
$leases = [Collections.Generic.List[IDisposable]]::new()
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
function Read-OriginalPair {
    $service = Get-CimInstance Win32_Service -Filter "Name='TokenTimerAgent'" -ErrorAction Stop
    if ($service.StartName -ine 'LocalSystem' -or $service.ServiceType -cne 'Own Process' -or $service.StartMode -cne 'Manual') {
        throw 'Original own-process LocalSystem demand-start service is required'
    }
    $pair = & $original | ConvertFrom-Json -AsHashtable
    if ($pair.hostId -ne $service.ProcessId) { throw 'Original SCM identity changed' }
    if (@($pair.environment | Where-Object { $_ -match '^(?:TOKENTIMER_AGENT_BOOTSTRAP_TOKEN(?:_ID)?|NODE_OPTIONS|NODE_PATH)=' }).Count) {
        throw 'Original service configuration contains a forbidden override'
    }
    $observed = @($pair.environment | Where-Object { $_ -match '^TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=' })
    if ($observed.Count -ne 1 -or $observed[0] -cne ('TOKENTIMER_AGENT_HOST_OBSERVATION_RUN=' + $env:TT_IIS_READBACK_OBSERVATION)) {
        throw 'Signed IIS host was not bound to the original observation run'
    }
    $pair.environment = @($pair.environment | Where-Object { $_ -match '^TOKENTIMER_AGENT_CONFIG_DIR=' })
    return $pair
}
try {
    $request = [Console]::ReadLine()
    if (!$request -or $request.Length -gt 12000) { throw 'Bounded IIS file selection is required' }
    $files = $request | ConvertFrom-Json -AsHashtable -NoEnumerate
    if ($files -isnot [array] -or $files.Count -ne ${FILES.length}) { throw 'Original IIS media files are required' }
    foreach ($file in $files) { $leases.Add((Open-VerifiedStoreCalibrationFile $file.path $file.sha256 ${MAX_FILE_BYTES})) }
    $before = Read-OriginalPair
    foreach ($id in $before.hostId, $before.childId) {
        $process = [Diagnostics.Process]::GetProcessById($id)
        $processes.Add($process)
        if ($process.SafeHandle.IsInvalid -or $process.HasExited) { throw 'Original IIS service process unavailable' }
    }
    $hostTime = $processes[0].StartTime.ToUniversalTime().ToFileTimeUtc().ToString('x16')
    $workerTime = $processes[1].StartTime.ToUniversalTime().ToFileTimeUtc().ToString('x16')
    function Write-Pair($pair) {
        $same = (ConvertTo-Json -InputObject $pair -Depth 4 -Compress) -ceq (ConvertTo-Json -InputObject $before -Depth 4 -Compress)
        if (!$same -or $processes[0].HasExited -or $processes[1].HasExited) { throw 'Original IIS service lifetime changed' }
        [Console]::WriteLine((ConvertTo-Json -InputObject @{scope='${SCOPE}'; pair=$pair; hostFileTime=$hostTime; workerFileTime=$workerTime} -Depth 5 -Compress))
        [Console]::Out.Flush()
    }
    Write-Pair (Read-OriginalPair)
    if ([Console]::ReadLine() -cne 'after-tls') { throw 'Expected bounded TLS readback request' }
    Write-Pair (Read-OriginalPair)
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected original IIS readback command' }
} finally {
    foreach ($process in $processes) { $process.Dispose() }
    for ($i = $leases.Count - 1; $i -ge 0; $i--) { $leases[$i].Dispose() }
}
`;
}

function command(file, args, { cwd, env = process.env } = {}) {
  const result = spawnSync(file, args, { cwd, env, windowsHide: true, encoding: "utf8", timeout: 45000, maxBuffer: 4 * 1024 * 1024 });
  assert.ok(!result.error && result.status === 0, "Reviewed media tool failed");
  return result.stdout.trim();
}


function readNativeBinding(tls) {
  const script = String.raw`
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration
$port = $env:TT_IIS_PORT
$hostName = $env:TT_IIS_SNI
$bindings = @(Get-WebBinding -Name $env:TT_IIS_SITE)
$atPort = @(Get-WebBinding -Protocol https | Where-Object { $_.bindingInformation -match (':' + $port + ':') })
if ($bindings.Length -ne 1 -or $bindings[0].protocol -cne 'https') { throw 'Expected the original single HTTPS site binding' }
$binding = $bindings[0]
$native = (& (Join-Path $env:SystemRoot 'System32\netsh.exe') http show sslcert ("hostnameport=" + $hostName + ":" + $port)) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0) { throw 'The original HTTP.sys SNI selector is absent' }
$hashes = [regex]::Matches($native, '(?im)^\s*[^:\r\n]+:\s*([a-f0-9]{40})\s*$')
if ($hashes.Count -ne 1) { throw 'The original HTTP.sys certificate hash is ambiguous' }
@{ countAtPort = $atPort.Count; siteBindingCount = $bindings.Count; selector = [string]$binding.bindingInformation
    sslFlags = [int]$binding.sslFlags; store = [string]$binding.certificateStoreName
    iisThumbprint = ([string]$binding.certificateHash).ToUpperInvariant()
    httpSysThumbprint = $hashes[0].Groups[1].Value.ToUpperInvariant() } | ConvertTo-Json -Compress
`;
  const env = { SystemRoot: process.env.SystemRoot, WINDIR: process.env.SystemRoot,
    TT_IIS_PORT: String(tls.port), TT_IIS_SNI: tls.servername, TT_IIS_SITE: tls.site };
  const powershell = path.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  return JSON.parse(command(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand",
    Buffer.from(script, "utf16le").toString("base64")], { env }));
}

async function observeInstalledService({ plan, expected, sourceRoot, files, pwsh, leaseSignal }) {
  const oracle = require(path.join(sourceRoot, ORACLE));
  const { beforeAbort, readStoreCollectorFrames, writeFrame } = require(path.join(sourceRoot, "infra/certops-adcs/store-collector-checkpoint-relay.cjs"));
  const timeout = AbortSignal.timeout(45000);
  const custody = new AbortController();
  const signal = AbortSignal.any([timeout, custody.signal, leaseSignal]);
  const encoder = Buffer.from(observationProgram(oracle.observationScript()), "utf16le").toString("base64");
  const child = spawn(pwsh, ["-NoProfile", "-NonInteractive", "-EncodedCommand", encoder], {
    env: { SystemRoot: process.env.SystemRoot, WINDIR: process.env.SystemRoot,
      TEMP: process.env.TEMP, TMP: process.env.TMP, TT_IIS_READBACK_FILE_GUARD: path.join(sourceRoot, GUARD),
      TT_IIS_READBACK_OBSERVATION: plan.observationRunId }, signal,
    windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
  });
  const closed = once(child, "close");
  let releasing = false;
  const endCustody = () => { if (!releasing) custody.abort(new Error("Original IIS observation ended")); };
  void closed.then(endCustody, endCustody);
  child.stdin.on("error", () => {});
  child.stderr.resume();
  const frames = readStoreCollectorFrames(child.stdout)[Symbol.asyncIterator]();
  async function read() {
    const next = await beforeAbort(signal, () => frames.next());
    assert.equal(next.done, false, "Original Windows service readback was refused");
    return next.value;
  }
  try {
    const installedFiles = files.map(({ relative, sha256 }) => ({ path: path.win32.join(plan.installedApp, relative), sha256 }));
    await beforeAbort(signal, () => writeFrame(child.stdin, Buffer.from(JSON.stringify(installedFiles))));
    const evidence = { read, readBinding: readNativeBinding, async readAfterTls() {
      await beforeAbort(signal, () => writeFrame(child.stdin, Buffer.from("after-tls")));
      return read();
    } };
    const result = await joinInstalledReadback({ evidence, expected, oracle, tls: plan.tls, controlTls: plan.controlTls, signal });
    releasing = true;
    child.stdin.end();
    assert.equal((await beforeAbort(signal, () => frames.next())).done, true, "Unexpected IIS readback frame");
    assert.deepEqual(await beforeAbort(signal, () => closed), [0, null], "Readback process did not release its original handles");
    return result;
  } finally {
    child.stdin.end();
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await beforeAbort(AbortSignal.timeout(5000), () => closed).catch(() => {});
  }
}


const SHA256 = /^[a-f0-9]{64}$/;
const PWSH_SHA256 = "2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233";

function selectSignedInstalledFiles(inventory, staged, version) {
  assert.equal(inventory.schemaVersion, 1);
  assert.equal(inventory.architecture, "amd64");
  assert.equal(inventory.version, version);
  assert.equal(inventory.sourceCommit, staged.sourceCommit);
  assert.equal(inventory.archive.sha256, staged.packageSha256);
  assert.ok(Array.isArray(inventory.files) && inventory.files.length <= 12000);
  return FILES.map(relative => {
    const rows = inventory.files.filter(entry => entry.path === "package/" + relative);
    assert.equal(rows.length, 1, "Exact installed IIS file entry is unavailable");
    assert.match(rows[0].sha256, SHA256);
    assert.ok(Number.isSafeInteger(rows[0].size) && rows[0].size > 0 && rows[0].size <= MAX_FILE_BYTES);
    return { relative, sha256: rows[0].sha256 };
  });
}

function measureSignedIisInstalledMedia({ mediaStage, approved, receiptSha256, version }) {
  const stem = "tokentimer-agent-" + version + "-windows-amd64";
  const packageReceiptPath = path.join(mediaStage, "package-receipt.json");
  const staged = verifyStagedMedia(approved, { receiptSha256, standardIisVersion: version,
    packageStage: mediaStage, packageReceiptPath,
    launcherReceiptPath: path.join(mediaStage, "launcher-receipt.json"),
    launcherPath: path.join(mediaStage, "tokentimer-agent-launcher.exe"),
  });
  const inventoryName = path.join(mediaStage, stem + ".inventory.json");
  const measured = measureRegularFile(inventoryName, 16 << 20, true);
  assert.equal(measured.sha256, staged.inventorySha256, "Exact signed IIS inventory changed");
  const inventory = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(measured.bytes));
  const files = selectSignedInstalledFiles(inventory, staged, version);
  return Object.freeze({ packageSha256: staged.packageSha256, inventorySha256: staged.inventorySha256, files });
}

function stagedGuestReadback(args, now = Date.now()) {
  assert.equal(process.platform, "win32");
  assert.equal(args.length, 4);
  const [action, planPath, planSha256, mediaStage] = args;
  assert.equal(action, "--verify-live-intake");
  assert.match(mediaStage, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-[a-f0-9]{32}\\media$/);
  assert.match(planPath, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-run-[a-f0-9]{32}\\plan\.json$/);
  assert.match(planSha256, SHA256);
  const original = measureRegularFile(planPath, 8192, true);
  assert.equal(original.sha256, planSha256);
  const plan = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(original.bytes));
  assert.equal(plan.scope, "signed-iis-private-intake-plan-v1");
  assert.match(plan.acceptanceRuntimeSha256, SHA256);
  assert.match(plan.manifestSha256, SHA256);
  assert.match(plan.memberVmIdSha256, SHA256);
  assert.ok(Date.parse(plan.leaseCreatedAt) <= now && now < Date.parse(plan.expiresAt), "IIS intake lease is no longer live");
  const { observerCollectorSha256, observerCollectorPeSha256, observerCollectorExpiresAt } = plan;
  if ([observerCollectorSha256, observerCollectorPeSha256, observerCollectorExpiresAt].some(value => value !== undefined)) {
    assert.match(observerCollectorSha256, SHA256);
    assert.match(observerCollectorPeSha256, SHA256);
    assert.ok(Date.parse(observerCollectorExpiresAt) > now, "IIS observer collector admission expired");
  }
  const approved = Buffer.from(plan.custodyReceiptBase64, "base64");
  assert.ok(approved.length > 0 && approved.length <= 4096 && approved.toString("base64") === plan.custodyReceiptBase64);
  const { packageSha256, inventorySha256, files } = measureSignedIisInstalledMedia({ mediaStage, approved,
    receiptSha256: plan.custodyReceiptSha256, version: plan.version });
  return { scope: "signed-iis-live-intake-staged-readback-v1", planSha256, manifestSha256: plan.manifestSha256,
    memberVmIdSha256: plan.memberVmIdSha256, packageSha256, inventorySha256,
    installedFilesSha256: createHash("sha256").update(JSON.stringify(files)).digest("hex"),
    ...(observerCollectorSha256 === undefined ? {} : { observerCollectorSha256, observerCollectorPeSha256 }),
    qualificationPassed: false };
}

if (require.main === module) {
  try { process.stdout.write(JSON.stringify(stagedGuestReadback(process.argv.slice(2))) + "\n"); }
  catch { process.exitCode = 1; }
}

async function readSignedIisInstalledLifetime({ plan, mediaStage, approved, receiptSha256, version, pwsh, leaseSignal }) {
  assert.equal(process.platform, "win32");
  assert.match(plan.observationRunId, /^[a-f0-9]{32}$/);
  assert.ok(leaseSignal instanceof AbortSignal);
  leaseSignal.throwIfAborted();
  const sourceRoot = path.resolve(__dirname, "..");
  assert.match(mediaStage, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-[a-f0-9]{32}\\media$/);
  assert.match(pwsh, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-run-[a-f0-9]{32}\\pwsh\\pwsh\.exe$/);
  assert.equal(measureRegularFile(pwsh, 4 << 20).sha256, PWSH_SHA256);
  const expected = expectedObservedIisInstallation(plan);
  for (const endpoint of plan.controlTls === undefined ? [plan.tls] : [plan.tls, plan.controlTls]) {
    const site = /^TTADCS-([a-f0-9]{10})-rsa2048$/.exec(endpoint.site);
    assert.ok(site && endpoint.servername === "certops-adcs-" + site[1] + "-rsa2048.example.test");
    assert.ok(Number.isInteger(endpoint.port) && endpoint.port > 1024 && endpoint.port <= 65535);
    assert.match(endpoint.owner, /^[a-f0-9]{32}$/);
    assert.match(endpoint.expectedFingerprint, SHA256);
  }
  const { packageSha256, files } = measureSignedIisInstalledMedia({ mediaStage, approved, receiptSha256, version });
  const native = await observeInstalledService({ plan, expected, sourceRoot, files, pwsh, leaseSignal });
  return { ...native, packageSha256, custodyReceiptSha256: receiptSha256 };
}

module.exports = { expectedObservedIisInstallation, inspectBinding, joinInstalledReadback, observationProgram,
  selectSignedInstalledFiles, measureSignedIisInstalledMedia, readSignedIisInstalledLifetime };
