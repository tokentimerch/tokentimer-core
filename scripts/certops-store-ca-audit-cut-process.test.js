"use strict";

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { PassThrough } = require("node:stream");
const { test } = require("node:test");
const { openStoreCaAuditCutProcess } = require("../infra/certops-adcs/store-ca-audit-cut-process.cjs");

const binding = Object.freeze({ lifetimeId: "a".repeat(32), floor: "100", pid: 123,
  creationFileTime: "134401703132510624", fileIdentitySha256: "b".repeat(64), logCreationUtcTicks: "639015938050000000" });

// The streams exercise the stock process wire contract without opening a log
// or connecting to a Windows CA. Native admission requires its own evidence.
function fixture(reply = value => value) {
  const child = new EventEmitter();
  Object.assign(child, { pid: 321, exitCode: null, signalCode: null,
    stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
  child.kill = () => { child.killed = true; };
  const lease = new AbortController();
  const cut = openStoreCaAuditCutProcess({ child, binding, signal: lease.signal });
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
