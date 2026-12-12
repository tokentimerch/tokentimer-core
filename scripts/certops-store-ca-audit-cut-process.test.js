"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { EventEmitter } = require("node:events");
const { PassThrough } = require("node:stream");
const { test } = require("node:test");
const { openStoreCaAuditCutProcess, openStoreCalibrationCaReader } = require("../infra/certops-adcs/store-ca-audit-cut-process.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");

const binding = Object.freeze({ lifetimeId: "a".repeat(32), floor: "100", pid: 123,
  creationFileTime: "134401703132510624", fileIdentitySha256: "b".repeat(64), logCreationUtcTicks: "639015938050000000" });

// The streams exercise the stock process wire contract without opening a log
// or connecting to a Windows CA. Native admission requires its own evidence.
function fixture(reply = value => value, open = openStoreCaAuditCutProcess) {
  const child = new EventEmitter();
  Object.assign(child, { pid: 321, exitCode: null, signalCode: null,
    stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
  child.kill = () => { child.killed = true; };
  const lease = new AbortController();
  const cut = open({ child, binding, signal: lease.signal });
  const originalReplies = [];
  const requests = [];
  const send = value => {
    const bytes = Buffer.from(JSON.stringify(value));
    child.stdout.write(bytes.subarray(0, 53));
    child.stdout.write(Buffer.concat([bytes.subarray(53), Buffer.from("\r\n")]));
    return Buffer.concat([bytes, Buffer.from("\r")]);
  };
  send({ scope: "native-ca-audit-cut-ready-v1", lifetimeId: binding.lifetimeId,
    last: binding.floor, auditMask: 3, filter: 127, nativeAdmission: false });
  child.stdin.on("data", bytes => {
    const request = JSON.parse(bytes.toString());
    requests.push(request);
    const recordId = String(BigInt(request.afterRecordId) + 1n);
    const response = reply({ ...request, scope: "native-ca-audit-cut-response-v1", throughRecordId: recordId,
      oldestRecordId: "1", logCreationUtcTicks: binding.logCreationUtcTicks,
      originalPid: binding.pid, originalCreationFileTime: binding.creationFileTime,
      fileIdentitySha256: binding.fileIdentitySha256, auditMask: 3, filter: 127,
      records: [{ recordId, eventId: 4886 }], nativeAdmission: false });
    if (response) originalReplies.push(send(response));
  });
  return { child, cut, lease, originalReplies, requests };
}

test("the controlled calibration uses original live CA audit bytes and rejects request events", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const scope = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64),
    preparationSha256: "c".repeat(64), observationRunId: "d".repeat(32), captureId: "e".repeat(32),
    expiresUnixMs: Date.now() + 30000 };
  const open = ({ child, binding: auditBinding, signal }) => openStoreCalibrationCaReader({
    child, auditBinding, binding: scope, signal, publicKey: pem,
    signCut: receipt => sign(null, receipt, privateKey),
  });
  const regularAudit = value => ({ ...value, records: [{ ...value.records[0], eventId: 4624 }] });
  const { cut, lease, child, originalReplies } = fixture(regularAudit, open);
  await cut.ready;
  const request = Object.freeze({ binding: scope, host: { pid: 52, createdFileTime: "01dd7c9111f00000" },
    challenge: "a".repeat(64), sequence: 1, source: "ca", lifetimeId: binding.lifetimeId,
    previousSha256: cut.baselineSha256 });
  const options = { signal: lease.signal };
  const result = await cut.read(request, options);
  assert.deepEqual(result.bytes, originalReplies[0]);
  assert.deepEqual(readSignedReview({ ...result.review, publicKey: pem }), {
    schema: "certops-adcs-store-source-cut-v1", ...request,
    evidenceSha256: createHash("sha256").update(result.bytes).digest("hex"), lostRecords: 0,
  });
  assert.equal(cut.verifyEvidence(Buffer.from(result.bytes), request, options), true);
  const next = { ...request, sequence: 2, challenge: "b".repeat(64), previousSha256: "1".repeat(64) };
  await cut.read(next, options);
  assert.throws(() => cut.verifyEvidence(Buffer.from("changed"), next, options), /CA audit bytes changed/);
  assert.equal(child.killed, true);

  const issuing = fixture(undefined, open);
  await assert.rejects(issuing.cut.read({ ...request, previousSha256: issuing.cut.baselineSha256 },
    { signal: issuing.lease.signal }), /Observed a CA request/);
  assert.equal(issuing.cut.signal.aborted, true);
});

test("preserves original CA audit bytes and one cursor across repeated native requests", async () => {
  const { cut, lease, originalReplies, requests } = fixture();
  await cut.ready;
  const first = await cut.read({ nonce: "c".repeat(64), signal: lease.signal });
  const second = await cut.read({ nonce: "d".repeat(64), signal: lease.signal });
  assert.equal(first.throughRecordId, "101");
  assert.equal(second.throughRecordId, "102");
  assert.deepEqual(requests.map(r => [r.sequence, r.afterRecordId]), [[1, "100"], [2, "101"]]);
  assert.deepEqual([first.bytes, second.bytes], originalReplies);
  cut.close();
});

test("revokes the original CA audit lifetime for a stale challenge, altered scope or missing continuity", async () => {
  for (const override of [
    { nonce: "e".repeat(64) }, { oldestRecordId: "101" }, { logCreationUtcTicks: "1" },
    { fileIdentitySha256: "a".repeat(64) }, { records: [] }, { records: [{ recordId: "103", eventId: 4886 }] },
    { records: [{ recordId: "101", eventId: 4896 }] }, { records: [{ recordId: "101", eventId: 1102 }] },
    { nativeAdmission: true }, { generationSha256: "e".repeat(64) },
  ]) {
    const { cut, child, lease } = fixture(value => ({ ...value, ...override }));
    await assert.rejects(cut.read({ nonce: "f".repeat(64), signal: lease.signal }));
    assert.equal(cut.signal.aborted, true);
    assert.equal(child.killed, true);
  }
});

test("stops an unresponsive original CA audit process on request cancellation", async () => {
  const { cut, child } = fixture(() => undefined);
  const controller = new AbortController();
  await cut.ready;
  const reading = cut.read({ nonce: "a".repeat(64), signal: controller.signal });
  controller.abort(new Error("Store checkpoint cancelled"));
  await assert.rejects(reading, /Store checkpoint cancelled/);
  assert.equal(cut.signal.aborted, true);
  assert.equal(child.killed, true);
});

test("does not allow a replay or substitute a new CA client after the original exits", async () => {
  const nonce = "a".repeat(64);
  const first = fixture();
  await first.cut.read({ nonce, signal: first.lease.signal });
  await assert.rejects(first.cut.read({ nonce, signal: first.lease.signal }), /already used/);
  assert.equal(first.child.killed, true);

  const second = fixture();
  second.child.exitCode = 0;
  second.child.emit("exit");
  await assert.rejects(second.cut.read({ nonce, signal: second.lease.signal }), /exited/);
  assert.notEqual(second.child.killed, true);
});

test("the member preserves the signed CA bytes over the bounded WinRM pipe and rejects substitution",
  { skip: process.platform !== "win32" }, async t => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pem = publicKey.export({ type: "spki", format: "pem" });
    const scope = { archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64),
      preparationSha256: "c".repeat(64), observationRunId: "d".repeat(32), captureId: "e".repeat(32),
      expiresUnixMs: Date.now() + 30000 };
    const { lifetimeId } = binding;
    const child = new EventEmitter();
    Object.assign(child, { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
    const original = fixture(value => ({ ...value, records: [{ ...value.records[0], eventId: 4624 }] }),
      ({ child, signal }) => openStoreCalibrationCaReader({ child, auditBinding: binding, binding: scope, signal, publicKey: pem,
        signCut: receipt => sign(null, receipt, privateKey) }));
    t.after(() => original.cut.close());
    const { baselineSha256 } = original.cut;
    const signerSpkiSha256 = createHash("sha256").update(publicKey.export({ type: "spki", format: "der" })).digest("hex");
    const ready = { type: "ready", lifetimeId, baselineSha256, signerSpkiSha256 };
    const send = value => child.stdout.write(JSON.stringify(value) + "\n");
    child.stdin.on("finish", () => child.emit("close", 0));
    child.stdin.on("data", async data => {
      const request = JSON.parse(data);
      const result = await original.cut.read(request, { signal: original.lease.signal });
      assert.equal(original.cut.verifyEvidence(result.bytes, request, { signal: original.lease.signal }), true);
      const bytes = request.sequence === 1 ? result.bytes : Buffer.concat([result.bytes, Buffer.from(" ")]);
      send({ type: "cut", challenge: request.challenge, evidenceBase64: bytes.toString("base64"), review: result.review });
    });
    const spawn = t.mock.method(require("node:child_process"), "spawn", () => {
      setImmediate(() => send(ready));
      return child;
    });
    const { openStoreCalibrationCaWinRmReader } = require("../infra/certops-adcs/store-calibration-ca-winrm.cjs");
    const caVmId = "12345678-1234-1234-1234-123456789abc";
    const caEntrySha256 = "f".repeat(64);
    const options = { signal: new AbortController().signal };
    const port = await openStoreCalibrationCaWinRmReader({ binding: scope, ...options, lifetimeId, baselineSha256,
      publicKey: pem, auditBinding: binding, caVmId, caEntrySha256 });
    assert.deepEqual(spawn.mock.calls[0].arguments[1].slice(-4), ["-ExpectedCaVmId", caVmId, "-ExpectedEntrySha256", caEntrySha256]);
    const first = { binding: scope, host: { pid: 52, createdFileTime: "01dd7c9111f00000" },
      challenge: "a".repeat(64), sequence: 1, source: "ca", lifetimeId, previousSha256: baselineSha256 };
    const result = await port.read(first, options);
    assert.deepEqual(result.bytes, original.originalReplies[0]);
    assert.equal(port.verifyEvidence(result.bytes, first, options), true);
    await assert.rejects(port.read({ ...first, challenge: "b".repeat(64), sequence: 2, previousSha256: "1".repeat(64) }, options));
    assert.equal(port.signal.aborted, true);
    await port.release();
  });
