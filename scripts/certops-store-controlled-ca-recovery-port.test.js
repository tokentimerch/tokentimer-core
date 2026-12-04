"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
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

function fixture({ exportSize = 400 * 1024 - 4098, change = text => text } = {}) {
  const signal = new AbortController().signal;
  const options = { binding, campaign, lifetimeId, signal, now: () => now };
  const bytes = Buffer.alloc(exportSize, 1);
  const calls = [];
  let maxResponse = 0;
  const handle = createStoreCaProductExportCommand({ ...options, async captureOriginal(challenge) {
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

test("the review-only JEA adapter constructs only the fixed product command and leaves the N0 endpoint unchanged", {
  skip: process.platform !== "win32",
}, () => {
  const root = path.join(__dirname, "..", "infra", "certops-adcs");
  const stock = fs.readFileSync(path.join(root, "store-calibration-ca-winrm-restricted.ps1"), "utf8");
  assert.doesNotMatch(stock, /Read-StoreCaRecoveryExport|product-export-port/);
  const client = fs.readFileSync(path.join(root, "store-controlled-ca-recovery-restricted-commands.ps1"), "utf8");
  assert.match(client, /\$pipeline\.Runspace = \$OriginalSession\.Runspace/);
  assert.doesNotMatch(client, /New-PSSession\b/);
  const script = String.raw`
$ErrorActionPreference = 'Stop'
. ./infra/certops-adcs/store-controlled-ca-recovery-restricted-commands.ps1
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
`;
  const result = spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-Command", script], {
    cwd: path.join(__dirname, ".."), input: fixture().request() + "\n", encoding: "utf8", windowsHide: true, timeout: 15000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});
