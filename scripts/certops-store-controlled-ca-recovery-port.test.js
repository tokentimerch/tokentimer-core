"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { PassThrough } = require("node:stream");
const { test } = require("node:test");
const { createStoreCaProductExportCommand, openStoreCaProductExportCapture } =
  require("../infra/certops-adcs/store-controlled-ca-recovery-port.cjs");

const now = 120000;
const binding = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
  observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: 200000 };
const campaign = { manifestSha256: "f".repeat(64), caCertificateSha256: "1".repeat(64),
  caVmId: "12345678-0000-2222-4444-000000000001", subject: "certops-adcs-0123456789abcdef-store.example.test",
  notBeforeUnixMs: 100000, expiresUnixMs: binding.expiresUnixMs };
const lifetimeId = "2".repeat(32);
const envelope = { receiptBase64: Buffer.from("transport fixture only").toString("base64"),
  signatureBase64: Buffer.alloc(64).toString("base64") };
const makeChallenge = (phase, nonce) => ({ challenge: nonce.repeat(64), issuedUnixMs: now, phase });
const before = makeChallenge("before", "3");
const after = makeChallenge("after", "4");
const afterRestart = makeChallenge("after-restart", "5");

function fixture({ exportSize = 400 * 1024 - 4098, change = text => text, scenario = "recover-issued", serverScenario = scenario } = {}) {
  const signal = new AbortController().signal;
  const options = { binding, campaign, lifetimeId, signal, now: () => now, scenario };
  const bytes = Buffer.alloc(exportSize, 1);
  const calls = [];
  let maxResponse = 0;
  const handle = createStoreCaProductExportCommand({ ...options, scenario: serverScenario, async captureOriginal(challenge) {
    calls.push(challenge);
    return { bytes, envelope };
  } });
  const capture = openStoreCaProductExportCapture({ ...options, async exchange(text) {
    const result = handle(text);
    maxResponse = Math.max(maxResponse, Buffer.byteLength(result));
    return change(result);
  } });
  const request = (challenge = before, extra = {}) => JSON.stringify({ scope: "certops-adcs-store-ca-product-export-port-v1",
    lifetimeId, preparationSha256: binding.preparationSha256, manifestSha256: campaign.manifestSha256,
    ...(scenario === "approve-pending" && { scenario }),
    ...challenge, operation: "begin", index: -1, ...extra });
  return { capture, signal, bytes, calls, handle, request, maxResponse: () => maxResponse };
}

test("the product port transfers both original opaque exports without exceeding the stock frame", async () => {
  const f = fixture();
  assert.deepEqual(await f.capture(before, { signal: f.signal }), { bytes: f.bytes, envelope });
  assert.deepEqual(await f.capture(after, { signal: f.signal }), { bytes: f.bytes, envelope });
  assert.deepEqual(f.calls, [before, after]);
  assert.ok(f.maxResponse() > 32 * 1024 && f.maxResponse() < 45000);
  await assert.rejects(f.capture(after, { signal: f.signal }), /unavailable/);
});

test("pending transfers the three cuts on the same role and rejects missing authority, skipped phases and old challenges", async () => {
  const options = { scenario: "approve-pending", exportSize: 24 * 1024 + 1 };
  const original = fixture(options);
  for (const phase of [before, afterRestart, after]) {
    assert.deepEqual(await original.capture(phase, { signal: original.signal }), { bytes: original.bytes, envelope });
  }
  assert.deepEqual(original.calls, [before, afterRestart, after]);
  const other = fixture({ ...options, serverScenario: "recover-issued" });
  await assert.rejects(other.capture(before, { signal: other.signal }), /could not be transferred/);
  assert.deepEqual(other.calls, []);
  const skipped = fixture(options);
  await skipped.capture(before, { signal: skipped.signal });
  await assert.rejects(skipped.capture(after, { signal: skipped.signal }), /could not be transferred/);
  assert.deepEqual(skipped.calls, [before]);
  const replay = fixture(options);
  await replay.capture(before, { signal: replay.signal });
  await replay.capture(afterRestart, { signal: replay.signal });
  await assert.rejects(replay.capture({ ...after, challenge: before.challenge }, { signal: replay.signal }), /could not be transferred/);
  assert.deepEqual(replay.calls, [before, afterRestart]);
  const replaced = fixture({ ...options, change(text) {
    return JSON.stringify({ ...JSON.parse(text), scenario: "recover-issued" });
  } });
  await assert.rejects(replaced.capture(before, { signal: replaced.signal }), /could not be transferred/);
});

test("the CA role rejects remote request selection, foreign preparation and unavailable phase before capture", async () => {
  for (const extra of [{ requestId: 12 }, { ca: "foreign" }, { path: "foreign" }, { preparationSha256: "0".repeat(64) }]) {
    const f = fixture();
    assert.throws(() => f.handle(f.request(before, extra)), /product command refused/);
    assert.deepEqual(f.calls, []);
  }
  const f = fixture();
  await assert.rejects(f.capture(after, { signal: f.signal }), /could not be transferred/);
  assert.deepEqual(f.calls, []);
});

test("a changed block, duplicate phase and oversized export cannot reach the retained verifier", async () => {
  const changed = fixture({ change(text) {
    const frame = JSON.parse(text);
    if (frame.type === "block") {
      const bytes = Buffer.from(frame.bytes, "base64");
      bytes[0] ^= 1;
      frame.bytes = bytes.toString("base64");
    }
    return JSON.stringify(frame);
  } });
  await assert.rejects(changed.capture(before, { signal: changed.signal }), /could not be transferred/);
  const replay = fixture();
  await replay.capture(before, { signal: replay.signal });
  await assert.rejects(replay.capture({ ...after, challenge: before.challenge }, { signal: replay.signal }), /could not be transferred/);
  const oversized = fixture({ exportSize: 400 * 1024 });
  await assert.rejects(oversized.capture(before, { signal: oversized.signal }), /could not be transferred/);
});

for (const scenario of ["recover-issued", "approve-pending"]) test(`the member uses one restricted session for original CA audit and ${scenario}`, {
  skip: process.platform !== "win32",
}, async t => {
  const now = Date.now();
  const scope = { ...binding, expiresUnixMs: now + 30000 };
  const productCampaign = { ...campaign, notBeforeUnixMs: now - 10000, expiresUnixMs: scope.expiresUnixMs };
  const signal = new AbortController().signal;
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const signerSpkiSha256 = createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("hex");
  const baselineSha256 = "5".repeat(64);
  const auditBinding = { lifetimeId, pid: 12, creationFileTime: "134000000000000000", logCreationUtcTicks: "1",
    fileIdentitySha256: "6".repeat(64) };
  const exportBytes = Buffer.alloc(48 * 1024, 5);
  const trace = [];
  const exportCommand = createStoreCaProductExportCommand({ binding: scope, campaign: productCampaign, lifetimeId, signal, scenario,
    async captureOriginal({ phase }) { trace.push(phase); return { bytes: exportBytes, envelope }; } });
  const child = new EventEmitter();
  Object.assign(child, { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
  child.stdin.on("finish", () => child.emit("close", 0));
  child.stdin.on("data", data => {
    const frame = data.toString("utf8").slice(0, -1);
    const request = JSON.parse(frame);
    if (request.scope) return child.stdout.write(exportCommand(frame) + "\r\n");
    trace.push("audit");
    const bytes = Buffer.from(JSON.stringify({ scope: "native-ca-audit-cut-response-v1", nativeAdmission: false, lifetimeId,
      nonce: request.challenge, sequence: request.sequence, originalPid: auditBinding.pid,
      originalCreationFileTime: auditBinding.creationFileTime, logCreationUtcTicks: auditBinding.logCreationUtcTicks,
      fileIdentitySha256: auditBinding.fileIdentitySha256 }));
    const receipt = Buffer.from(JSON.stringify({ schema: "certops-adcs-store-source-cut-v1", ...request,
      evidenceSha256: createHash("sha256").update(bytes).digest("hex"), lostRecords: 0 }));
    const review = { receiptBase64: receipt.toString("base64"),
      signatureBase64: sign(null, receipt, privateKey).toString("base64") };
    child.stdout.write(JSON.stringify({ type: "cut", challenge: request.challenge,
      evidenceBase64: bytes.toString("base64"), review }) + "\r\n");
  });
  const spawn = t.mock.method(require("node:child_process"), "spawn", (_command, args) => {
    assert.match(args[3], /store-calibration-ca-winrm-restricted\.ps1$/);
    const expected = ["-ProductManifestSha256", productCampaign.manifestSha256];
    if (scenario === "approve-pending") expected.push("-ProductScenario", scenario);
    assert.deepEqual(args.slice(-expected.length), expected);
    setImmediate(() => child.stdout.write(JSON.stringify({ type: "ready", lifetimeId, baselineSha256, signerSpkiSha256 }) + "\r\n"));
    return child;
  });
  const readerPath = require.resolve("../infra/certops-adcs/store-calibration-ca-winrm.cjs");
  delete require.cache[readerPath];
  const { openStoreCalibrationCaWinRmReader } = require(readerPath);
  const options = { binding: scope, signal, lifetimeId, baselineSha256, publicKey: pem, auditBinding,
    caVmId: productCampaign.caVmId, caEntrySha256: "3".repeat(64), productCampaign, productScenario: scenario, transport: "kerberos-member" };
  await assert.rejects(openStoreCalibrationCaWinRmReader({ ...options, transport: "credential" }), /restricted Kerberos/);
  await assert.rejects(openStoreCalibrationCaWinRmReader({ ...options,
    caVmId: "12345678-0000-2222-4444-000000000002" }), /product VM differs/);
  await assert.rejects(openStoreCalibrationCaWinRmReader({ ...options,
    productCampaign: { ...productCampaign, expiresUnixMs: scope.expiresUnixMs + 10 } }), /product lease differs/);
  await assert.rejects(openStoreCalibrationCaWinRmReader({ ...options, productCampaign: undefined,
    productScenario: "approve-pending" }), /Original pending CA manifest required/);
  assert.equal(spawn.mock.callCount(), 0);
  const reader = await openStoreCalibrationCaWinRmReader(options);
  t.after(() => reader.release());
  const request = { source: "ca", binding: scope, lifetimeId, challenge: "4".repeat(64), sequence: 1 };
  const cut = await reader.read(request, { signal });
  assert.equal(reader.verifyEvidence(cut.bytes, request, { signal }), true);
  const phases = [["before", "7"], ["after", "8"]];
  if (scenario === "approve-pending") phases.splice(1, 0, ["after-restart", "9"]);
  for (const [phase, nonce] of phases) {
    const capture = await reader.captureOriginal({ phase, challenge: nonce.repeat(64), issuedUnixMs: Date.now() }, { signal });
    assert.deepEqual(capture, { bytes: exportBytes, envelope });
  }
  assert.equal(spawn.mock.callCount(), 1);
  assert.deepEqual(trace, ["audit", ...phases.map(([phase]) => phase)]);
});

test("fresh CA transport passes its exact role to the restricted reader without enabling exports", {
  skip: process.platform !== "win32",
}, async t => {
  const { publicKey } = generateKeyPairSync("ed25519");
  const signerSpkiSha256 = createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("hex");
  const scope = { ...binding, expiresUnixMs: Date.now() + 30000 };
  const options = { binding: scope, signal: AbortSignal.timeout(10000), lifetimeId, baselineSha256: "5".repeat(64),
    publicKey: publicKey.export({ type: "spki", format: "pem" }), auditBinding: { lifetimeId },
    caVmId: campaign.caVmId, caEntrySha256: "3".repeat(64), restartMemberMachineSid: "S-1-5-21-1-2-3-4",
    transport: "kerberos-member" };
  const spawn = t.mock.method(require("node:child_process"), "spawn", (_command, args) => {
    assert.match(args[3], /store-calibration-ca-winrm-restricted\.ps1$/);
    assert.deepEqual(args.slice(4, -1), ["-ExpectedCaVmId", options.caVmId, "-ExpectedEntrySha256", options.caEntrySha256,
      "-RestartBindingBase64"]);
    assert.deepEqual(JSON.parse(Buffer.from(args.at(-1), "base64")), { caVmId: options.caVmId, entrySha256: options.caEntrySha256,
      preparationSha256: scope.preparationSha256, memberMachineSid: options.restartMemberMachineSid, lifetimeId,
      baselineSha256: options.baselineSha256, signerSpkiSha256 });
    const child = new EventEmitter();
    Object.assign(child, { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
    child.stdin.on("finish", () => child.emit("close", 0));
    setImmediate(() => child.stdout.write(JSON.stringify({ type: "ready", lifetimeId,
      baselineSha256: options.baselineSha256, signerSpkiSha256 }) + "\r\n"));
    return child;
  });
  const readerPath = require.resolve("../infra/certops-adcs/store-calibration-ca-winrm.cjs");
  delete require.cache[readerPath];
  const { openStoreCalibrationCaWinRmReader } = require(readerPath);
  await assert.rejects(openStoreCalibrationCaWinRmReader({ ...options, productCampaign: campaign }), /audit-only/);
  assert.equal(spawn.mock.callCount(), 0);
  const reader = await openStoreCalibrationCaWinRmReader(options);
  t.after(() => reader.release());
  assert.equal(reader.lifetimeId, lifetimeId);
  assert.equal(reader.productRecovery, undefined);
  assert.equal(reader.captureOriginal, undefined);
});

test("the JEA adapter uses only the fixed product command after the product manifest is selected", {
  skip: process.platform !== "win32",
}, () => {
  const root = path.join(__dirname, "..", "infra", "certops-adcs");
  const stock = fs.readFileSync(path.join(root, "store-calibration-ca-winrm-restricted.ps1"), "utf8");
  assert.doesNotMatch(stock, /Read-StoreCaRecoveryExport|product-export-port/);
  assert.match(stock, /if \(\$ProductManifestSha256 -and \$request\.StartsWith/);
  assert.match(stock, /Invoke-StoreCaRecoveryExportFrame -OriginalSession \$session -Binding \$binding/);
  const client = fs.readFileSync(path.join(root, "store-controlled-ca-recovery-restricted-commands.ps1"), "utf8");
  assert.match(client, /\$pipeline\.Runspace = \$OriginalSession\.Runspace/);
  assert.doesNotMatch(client, /New-PSSession\b/);
  const script = String.raw`
$ErrorActionPreference = 'Stop'
. ./infra/certops-adcs/store-controlled-ca-recovery-restricted-commands.ps1
$parseErrors = $null
$null = [Management.Automation.Language.Parser]::ParseFile((Join-Path $pwd 'infra/certops-adcs/store-calibration-ca-winrm-restricted.ps1'), [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'Restricted CA transport did not parse' }
$module = [Management.Automation.Language.Parser]::ParseFile((Join-Path $pwd 'infra/certops-adcs/store-controlled-ca-recovery-endpoint.psm1'), [ref]$null, [ref]$null)
if (!$module.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Read-StoreCaRecoveryExport' }, $true).Count) { throw 'Product endpoint function missing' }
$binding = @{ caVmId='12345678-0000-2222-4444-000000000001'; entrySha256='a' * 64; preparationSha256='c' * 64;
 memberMachineSid='S-1-5-21-1-2-3-4'; lifetimeId='2' * 32; baselineSha256='b' * 64; signerSpkiSha256='d' * 64 }
$frame = [Console]::ReadLine()
$pipe = New-StoreCaRecoveryExportPipeline $binding ('f' * 64) $frame
try {
 if ($pipe.Commands.Commands.Count -ne 1 -or $pipe.Commands.Commands[0].CommandText -cne 'Read-StoreCaRecoveryExport') { throw 'Unexpected product command' }
 $names = @($pipe.Commands.Commands[0].Parameters | ForEach-Object Name)
 if (($names -join ',') -cne 'LifetimeId,Frame') { throw 'Unexpected product arguments' }
} finally { $pipe.Dispose() }
$rejected = $false
try { $null = New-StoreCaRecoveryExportPipeline $binding ('f' * 64) ($frame -replace '^\{','{"requestId":12,') }
catch { $rejected = $true }
if (!$rejected) { throw 'Arbitrary CA request selection accepted' }
$pendingFrame = [Console]::ReadLine()
$pendingPipe = New-StoreCaRecoveryExportPipeline $binding ('f' * 64) $pendingFrame -ProductScenario approve-pending
try {
 if ($pendingPipe.Commands.Commands.Count -ne 1 -or $pendingPipe.Commands.Commands[0].CommandText -cne 'Read-StoreCaRecoveryExport') { throw 'Unexpected pending command' }
 $names = @($pendingPipe.Commands.Commands[0].Parameters | ForEach-Object Name)
 if (($names -join ',') -cne 'LifetimeId,Frame') { throw 'Pending route exposed additional remote arguments' }
} finally { $pendingPipe.Dispose() }
$modulePath = Join-Path $pwd 'infra/certops-adcs/store-controlled-ca-recovery-endpoint.psm1'
$endpoint = Import-Module -Name $modulePath -PassThru -Force
$pendingRequest = ConvertFrom-Json $pendingFrame
$issuedRequest = ConvertFrom-Json $frame
$pendingRole = [pscustomobject]@{scenario='approve-pending'}
$issuedRole = [pscustomobject]@{scope='issued'}
if ((& $endpoint { param($Role,$Request) Assert-StoreCaProductRoleFrame $Role $Request } $pendingRole $pendingRequest) -cne 'approve-pending') {
 throw 'Original pending role did not admit its own phase'
}
foreach ($case in @(
 @{Role=$pendingRole; Request=$issuedRequest}, @{Role=$issuedRole; Request=$pendingRequest},
 @{Role=[pscustomobject]@{scenario='APPROVE-PENDING'}; Request=$pendingRequest}
)) {
 $rejected = $false
 try { $null = & $endpoint { param($Role,$Request) Assert-StoreCaProductRoleFrame $Role $Request } $case.Role $case.Request }
 catch { $rejected = $true }
 if (!$rejected) { throw 'Client request changed the role scenario' }
}
`;
  const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", script], {
    cwd: path.join(__dirname, ".."), input: fixture().request() + "\n" +
      fixture({ scenario: "approve-pending" }).request(afterRestart) + "\n", encoding: "utf8", windowsHide: true, timeout: 15000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});
