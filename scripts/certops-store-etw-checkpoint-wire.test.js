"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { PassThrough, Writable } = require("node:stream");
const { test } = require("node:test");
const { openProtectedEtwCheckpointWire } = require("../infra/certops-adcs/store-etw-checkpoint-wire.cjs");

const request = Object.freeze({
  Binding: { VMID: "da17f55f-6e93-42c2-b774-c54963b670e2", RunID: "a".repeat(32),
    CaptureID: "b".repeat(32), LifetimeID: "c".repeat(32), CandidateSHA256: "d".repeat(64),
    ControllerIdentitySHA256: "e".repeat(64) },
  Sequence: 1, Nonce: "f".repeat(64),
});

function fixture() {
  const input = new PassThrough();
  const output = new PassThrough();
  const lease = new AbortController();
  const wire = openProtectedEtwCheckpointWire({ input, output, signal: lease.signal });
  return { input, output, lease, wire };
}

function respond(stream, proof, signature) {
  const reply = Buffer.from(JSON.stringify({ bytes: proof.toString("base64"), signature: signature.toString("base64") }) + "\n");
  stream.write(reply.subarray(0, 17));
  stream.write(reply.subarray(17));
}

test("the ETW IPC client passes the original request and signed-packet bytes", async () => {
  const { input, output, lease, wire } = fixture();
  const proof = Buffer.from("opaque native packet fixture ");
  const signature = createHash("sha512").update(proof).digest();
  const sent = [];
  input.on("data", bytes => {
    sent.push(JSON.parse(bytes));
    respond(output, proof, signature);
  });
  for (const cut of [request, { ...request, Sequence: 2, Nonce: "1".repeat(64) }]) {
    assert.deepEqual(await wire.readNativeCheckpoint(cut, { signal: lease.signal }), { bytes: proof, signature });
  }
  assert.deepEqual(sent, [request, { ...request, Sequence: 2, Nonce: "1".repeat(64) }]);
  wire.close();
});

test("malformed or unsolicited replies terminate the original ETW IPC client", async () => {
  const wrong = fixture();
  wrong.input.on("data", () => respond(wrong.output, Buffer.from("opaque packet fixture"), Buffer.alloc(63)));
  await assert.rejects(wrong.wire.readNativeCheckpoint(request, { signal: wrong.lease.signal }));
  assert.equal(wrong.wire.signal.aborted, true);
  const unsolicited = fixture();
  unsolicited.output.write("{}\n");
  assert.equal(unsolicited.wire.signal.aborted, true);
  assert.equal(unsolicited.input.destroyed, true);
});

test("a cancelled or overlapping cut cannot leave the native connection reusable", async () => {
  const f = fixture();
  f.input.resume();
  const attempt = new AbortController();
  const first = f.wire.readNativeCheckpoint(request, { signal: attempt.signal });
  attempt.abort(new Error("cancelled original cut"));
  await assert.rejects(first, /cancelled original cut/);
  assert.equal(f.input.destroyed && f.output.destroyed, true);

  const other = fixture();
  other.input.resume();
  const pending = other.wire.readNativeCheckpoint(request, { signal: other.lease.signal });
  const overlapping = other.wire.readNativeCheckpoint(request, { signal: other.lease.signal });
  for (const outcome of await Promise.allSettled([pending, overlapping])) assert.equal(outcome.status, "rejected");
  assert.equal(other.wire.signal.aborted, true);
});

test("a reply cannot override cancellation while the request write remains unconfirmed", async () => {
  const output = new PassThrough();
  const dispose = new AbortController();
  const input = new Writable({
    write(_frame, _encoding, _complete) {
      respond(output, Buffer.from("early native reply"), Buffer.alloc(64));
      dispose.abort(new Error("write not confirmed"));
    },
  });
  const lease = new AbortController();
  const wire = openProtectedEtwCheckpointWire({ input, output, signal: lease.signal });
  await assert.rejects(wire.readNativeCheckpoint(request, { signal: dispose.signal }), /write not confirmed/);
  assert.equal(wire.signal.aborted, true);
  assert.equal(input.destroyed && output.destroyed, true);
});
