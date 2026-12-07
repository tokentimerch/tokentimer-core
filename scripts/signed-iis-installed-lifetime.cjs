"use strict";

// The protected caller supplies independently pinned intake records and owns the recovery.
// These snapshots do not attest to recovery or live collector and CA continuity.

const assert = require("node:assert/strict");
const { execFile, spawn } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const { once } = require("node:events");

const path = require("node:path");
const https = require("node:https");
const { promisify } = require("node:util");

const { measureRegularFile, verifyStagedMedia } = require("./certops-adcs-store-media-preflight");
const { verifySignedIisIntakeForCa, selectSignedInstalledFiles: selectConsumerInstalledFiles } =
  require("../infra/certops-adcs/signed-iis/prepare-signed-iis-intake.cjs");
const { beforeAbort, readStoreCollectorFrames, writeFrame } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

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
const exec = promisify(execFile);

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
  "The selected IIS/SNI binding differs");
  return snapshot;
}

async function inspectTls({ port, servername, certificatePem, trustPem = certificatePem, expectedFingerprint, owner, signal }) {
  return new Promise((resolve, reject) => {
    const request = https.get({ host: "127.0.0.1", port, servername, ca: trustPem, path: "/index.html",
      headers: { Host: `${servername}:${port}`, "Cache-Control": "no-cache" },
      agent: false, rejectUnauthorized: true, signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]) }, response => {
      let fingerprint;
      try {
        assert.equal(response.statusCode, 200, "Owned IIS application did not return HTTP 200");
        assert.equal(response.socket.authorized, true, "Owned IIS TLS identity was not verified");
        const peer = response.socket.getPeerCertificate();
        assert.ok(peer.raw, "Owned IIS TLS peer sent no certificate");
        fingerprint = createHash("sha256").update(peer.raw).digest("hex");
        assert.equal(fingerprint, expectedFingerprint, "IIS served a different TLS certificate");
      } catch (error) { response.destroy(); reject(error); return; }
      const chunks = [];
      let length = 0;
      response.on("data", chunk => {
        length += chunk.length;
        if (length > 4096) response.destroy(new Error("Unexpected IIS application response size"));
        else chunks.push(chunk);
      });
      response.on("error", reject);
      response.on("end", () => {
        try {
          const body = Buffer.concat(chunks);
          assert.ok(body.equals(Buffer.from(owner)), "IIS served unexpected application content");
          resolve({ peerFingerprintSha256: fingerprint, ownedIisContent: true,
            applicationSha256: createHash("sha256").update(body).digest("hex"), verifiedServername: servername });
        } catch (error) { reject(error); }
      });
    });
    request.on("error", reject);
  });
}

async function joinInstalledReadback({ evidence, expected, oracle, tls, controlTls, signal, probe = inspectTls }) {
  signal.throwIfAborted();
  assert.ok(controlTls && controlTls.port !== tls.port && controlTls.servername !== tls.servername &&
    controlTls.expectedFingerprint !== tls.expectedFingerprint && controlTls.owner !== tls.owner,
  "The IIS control must use a distinct SNI name and port, certificate and application content");
  const first = await evidence.read();
  const original = verifyPair(first, expected, oracle.validateObservation);
  assert.deepEqual(original, expected.original, "Readback does not identify the original installed service");
  const binding = inspectBinding(await evidence.readBinding(tls), tls);
  const controlBinding = inspectBinding(await evidence.readBinding(controlTls), controlTls);
  signal.throwIfAborted();
  const observedTls = await probe({ ...tls, signal });
  signal.throwIfAborted();
  const observedControl = await probe({ ...controlTls, signal });
  signal.throwIfAborted();
  assert.deepEqual(inspectBinding(await evidence.readBinding(tls), tls), binding);
  assert.deepEqual(inspectBinding(await evidence.readBinding(controlTls), controlTls), controlBinding);
  const second = await evidence.readAfterTls();
  assert.deepEqual(verifyPair(second, expected, oracle.validateObservation), original, "Installed process lifetime changed during SNI readback");
  assert.deepEqual(second.pair, first.pair, "Installed command line or image changed during SNI readback");
  signal.throwIfAborted();
  return { scope: SCOPE, ...original, binding, tls: observedTls,
    control: { binding: controlBinding, tls: observedControl }, nativeQualificationPassed: false };
}

const MEMBER_CHECK = `
function Assert-OriginalMember($member) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if ($identity.User.Value -cne 'S-1-5-18') { throw 'Original IIS member LocalSystem reader required' }
    } finally { $identity.Dispose() }
    $vmResponse = Invoke-WebRequest -NoProxy -TimeoutSec 5 -MaximumRedirection 0 -Headers @{Metadata='true'} -Uri 'http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01'
    $vm = $vmResponse.Content | ConvertFrom-Json -AsHashtable -DateKind String
    $vmDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
        [Text.Encoding]::ASCII.GetBytes(([guid]$vm.vmId).ToString('D')))).ToLowerInvariant()
    if ($vmDigest -cne $member.vmIdSha256 -or $vm.name -cne 'windows-agent' -or
        $vm.resourceId -ine ($member.resourceGroupId + '/providers/Microsoft.Compute/virtualMachines/windows-agent')) {
        throw 'Original IIS readback VM differs'
    }
    foreach ($expected in @{purpose='certops-adcs-qualification';candidateSha=$member.candidateSha;expiresAt=$member.expiresAt}.GetEnumerator()) {
        $tag = @($vm.tagsList | Where-Object name -CEQ $expected.Key)
        if ($tag.Count -ne 1 -or $tag[0].value -cne $expected.Value) { throw 'Original IIS readback VM tags differ' }
    }
}
`;

function observationProgram(oracleScript) {
  return `
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false, $true)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
. $env:TT_IIS_READBACK_FILE_GUARD
$original = { ${oracleScript} }
$leases = [Collections.Generic.List[IDisposable]]::new()
$processes = [Collections.Generic.List[Diagnostics.Process]]::new()
${MEMBER_CHECK}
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
    $selection = $request | ConvertFrom-Json -AsHashtable -DateKind String
    Assert-OriginalMember $selection.member
    $files = $selection.files
    if ($files -isnot [array] -or $files.Count -ne ${FILES.length + 1}) { throw 'Original IIS media and collector files are required' }
    foreach ($file in $files) { $leases.Add((Open-VerifiedStoreCalibrationFile $file.path $file.sha256 ${MAX_FILE_BYTES})) }
    Confirm-StoreCalibrationAmd64Program $leases[$leases.Count - 1].Stream
    Confirm-StoreCalibrationPublisher $files[-1].path $files[-1].publisherLeafSha256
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
    Assert-OriginalMember $selection.member
    Write-Pair (Read-OriginalPair)
    if ($null -ne [Console]::ReadLine()) { throw 'Unexpected original IIS readback command' }
} finally {
    foreach ($process in $processes) { $process.Dispose() }
    for ($i = $leases.Count - 1; $i -ge 0; $i--) { $leases[$i].Dispose() }
}
`;
}

async function readNativeBinding(tls, signal) {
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
  try {
    const { stdout, stderr } = await exec(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand",
      Buffer.from(script, "utf16le").toString("base64")], { env, signal, windowsHide: true, maxBuffer: 32768 });
    assert.equal(stderr, "", "Original IIS binding reader reported a fault");
    return JSON.parse(stdout);
  } catch {
    signal.throwIfAborted();
    throw new Error("Original IIS and HTTP.sys binding readback failed");
  }
}

async function observeInstalledService({ plan, expected, sourceRoot, files, collector, member, pwsh, leaseSignal }) {
  const oracle = require(path.join(sourceRoot, ORACLE));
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
  void closed.catch(() => {});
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
    await beforeAbort(signal, () => writeFrame(child.stdin, Buffer.from(JSON.stringify({ files: [...installedFiles, collector], member }))));
    const evidence = { read, readBinding: endpoint => readNativeBinding(endpoint, signal), async readAfterTls() {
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
  return selectConsumerInstalledFiles(inventory, staged, version);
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

function bindInstalledReadbackToIntake(memberRecords, now) {
  const admitted = verifySignedIisIntakeForCa(memberRecords, now);
  const { observerCollector } = JSON.parse(memberRecords.manifestRecord.bytes);
  const { rootCaCertificateSha256 } = JSON.parse(memberRecords.originRecord.bytes);
  const intake = JSON.parse(memberRecords.intakePlan.bytes);
  assert.match(observerCollector.publisherLeafSha256, SHA256);
  assert.match(rootCaCertificateSha256, SHA256);
  const approved = Buffer.from(intake.custodyReceiptBase64, "base64");
  assert.equal(approved.toString("base64"), intake.custodyReceiptBase64);
  assert.equal(createHash("sha256").update(approved).digest("hex"), intake.custodyReceiptSha256);
  return { admitted, observerCollector, intake, approved, rootCaCertificateSha256,
    expiresAt: Math.min(Date.parse(admitted.expiresAt), Date.parse(observerCollector.expiresAt)) };
}

function measureAdmittedIisMedia({ memberRecords, mediaStage, admitted, intake, approved }) {
  const media = measureSignedIisInstalledMedia({ mediaStage, approved, receiptSha256: intake.custodyReceiptSha256,
    version: intake.version });
  assert.equal(media.packageSha256, admitted.packageSha256);
  assert.equal(media.inventorySha256, intake.files[`tokentimer-agent-${intake.version}-windows-amd64.inventory.json`]);
  const staged = JSON.parse(Buffer.from(JSON.parse(memberRecords.memberIntake.bytes).liveStagedReadbackBase64, "base64"));
  assert.equal(createHash("sha256").update(JSON.stringify(media.files)).digest("hex"), staged.installedFilesSha256,
    "The installed IIS selection differs from the original staged readback");
  const admittedInventory = memberRecords.inventoryRecord;
  if (admittedInventory) {
    assert.ok(Buffer.isBuffer(admittedInventory.bytes) && admittedInventory.bytes.length > 0 &&
      admittedInventory.bytes.length <= 16 << 20, "Bounded admitted IIS inventory required");
    const inventorySha256 = createHash("sha256").update(admittedInventory.bytes).digest("hex");
    assert.equal(inventorySha256, media.inventorySha256, "Admitted IIS inventory differs from the package receipt");
    assert.equal(admittedInventory.sha256, media.inventorySha256, "Admitted IIS inventory differs from the package receipt");
    const inventory = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(admittedInventory.bytes));
    const consumerFiles = selectSignedInstalledFiles(inventory, {
      sourceCommit: inventory.sourceCommit, packageSha256: media.packageSha256,
    }, intake.version);
    assert.deepEqual(consumerFiles, media.files, "IIS consumer selection differs from the admitted inventory");
  }
  return media;
}

function validateReadbackEndpoints(tls, controlTls, rootCaCertificateSha256) {
  assert.ok(tls && controlTls, "Both protected IIS bindings are required");
  for (const endpoint of [tls, controlTls]) {
    const site = /^TTADCS-([a-f0-9]{10})-rsa2048$/.exec(endpoint.site);
    assert.ok(site && endpoint.servername === "certops-adcs-" + site[1] + "-rsa2048.example.test");
    assert.ok(Number.isInteger(endpoint.port) && endpoint.port > 1024 && endpoint.port <= 65535);
    assert.match(endpoint.owner, /^[a-f0-9]{32}$/);
    assert.match(endpoint.expectedFingerprint, SHA256);
    if (endpoint.trustPem !== undefined) {
      assert.equal(typeof endpoint.trustPem, "string");
      const root = new X509Certificate(endpoint.trustPem);
      assert.ok(root.ca && root.checkIssued(root) && root.verify(root.publicKey), "Original IIS CA trust anchor required");
      assert.equal(endpoint.trustPem.replaceAll("\r\n", "\n").trim(), root.toString().trim(), "Expected exactly one IIS CA trust anchor");
      assert.equal(createHash("sha256").update(root.raw).digest("hex"), rootCaCertificateSha256, "Original IIS CA certificate differs");
    } else {
      const leaf = new X509Certificate(endpoint.certificatePem);
      assert.ok(leaf.checkIssued(leaf) && leaf.verify(leaf.publicKey), "An issued IIS leaf requires the original CA trust anchor");
      assert.equal(endpoint.certificatePem.replaceAll("\r\n", "\n").trim(), leaf.toString().trim(), "Expected exactly one IIS predecessor certificate");
    }
  }
}

async function readSignedIisInstalledLifetime({ plan, mediaStage, memberRecords, pwsh, leaseSignal }) {
  assert.equal(process.platform, "win32");
  assert.match(plan.observationRunId, /^[a-f0-9]{32}$/);
  assert.equal(plan.preparedOrigin, "https://10.64.0.6", "The signed IIS collector requires the original private controller");
  assert.ok(leaseSignal instanceof AbortSignal);
  leaseSignal.throwIfAborted();
  const now = Date.now();
  const { admitted, observerCollector, intake, approved, rootCaCertificateSha256, expiresAt } =
    bindInstalledReadbackToIntake(memberRecords, now);
  const originalLease = AbortSignal.any([leaseSignal, AbortSignal.timeout(expiresAt - now)]);
  const sourceRoot = path.resolve(__dirname, "..");
  assert.match(mediaStage, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-[a-f0-9]{32}\\media$/);
  assert.match(pwsh, /^C:\\ProgramData\\TokenTimer\\CertOpsSignedIis\\\.intake-run-[a-f0-9]{32}\\pwsh\\pwsh\.exe$/);
  assert.equal(measureRegularFile(pwsh, 4 << 20).sha256, PWSH_SHA256);
  const expected = expectedObservedIisInstallation(plan);
  validateReadbackEndpoints(plan.tls, plan.controlTls, rootCaCertificateSha256);
  const { packageSha256, files } = measureAdmittedIisMedia({ memberRecords, mediaStage, admitted, intake, approved });
  const collector = { path: path.win32.join(path.win32.dirname(path.win32.dirname(pwsh)), "store-collector.exe"),
    sha256: admitted.observerCollectorPeSha256, publisherLeafSha256: observerCollector.publisherLeafSha256 };
  const member = { vmIdSha256: admitted.memberVmIdSha256, resourceGroupId: intake.resourceGroupId,
    candidateSha: intake.prepareWorkflowCommit, expiresAt: admitted.expiresAt };
  const native = await observeInstalledService({ plan, expected, sourceRoot, files, collector, member, pwsh, leaseSignal: originalLease });
  return { ...native, packageSha256, custodyReceiptSha256: intake.custodyReceiptSha256,
    intakePlanSha256: admitted.intakePlanSha256, observerCollectorPeSha256: collector.sha256 };
}

async function beginSignedIisRecoveryReadback(input) {
  const baselinePlan = structuredClone(input.plan);
  const before = await readSignedIisInstalledLifetime({ ...input, plan: baselinePlan });
  let consumed = false;
  return Object.freeze({
    before: structuredClone(before),
    async readRecovered({ original, tls, observationRunId = baselinePlan.observationRunId, leaseSignal = input.leaseSignal }) {
      assert.equal(consumed, false, "The IIS recovery readback was already requested");
      consumed = true;
      for (const field of ["site", "port", "servername", "owner"]) {
        assert.equal(tls[field], baselinePlan.tls[field], "The recovered IIS application selector differs");
      }
      assert.notEqual(tls.expectedFingerprint, baselinePlan.tls.expectedFingerprint, "The consented IIS leaf did not change");
      assert.equal(typeof tls.trustPem, "string", "The recovered IIS leaf must chain to the original CA");
      const after = await readSignedIisInstalledLifetime({ ...input, leaseSignal,
        plan: { ...baselinePlan, original, tls, observationRunId } });
      for (const field of ["packageSha256", "custodyReceiptSha256", "intakePlanSha256", "observerCollectorPeSha256"]) {
        assert.equal(after[field], before[field], "Original signed IIS media or admission changed during recovery");
      }
      assert.deepEqual(after.control, before.control, "The control IIS binding or application changed during recovery");
      assert.equal(after.tls.applicationSha256, before.tls.applicationSha256, "The consented IIS application changed during recovery");
      return { scope: "signed-iis-recovery-snapshots-v1", before, after, nativeQualificationPassed: false };
    },
  });
}

module.exports = { expectedObservedIisInstallation, inspectBinding, inspectTls, joinInstalledReadback, observationProgram,
  selectSignedInstalledFiles, measureSignedIisInstalledMedia, readSignedIisInstalledLifetime, beginSignedIisRecoveryReadback,
  bindInstalledReadbackToIntake, measureAdmittedIisMedia, validateReadbackEndpoints, MEMBER_CHECK, PWSH_SHA256 };
