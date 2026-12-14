"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { Duplex, PassThrough } = require("node:stream");
const { test } = require("node:test");
const { createEtwBindLossDiagnostics, openStoreEtwLoss } = require("../infra/certops-adcs/store-calibration-etw-actor.cjs");
const { beforeAbort } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

const sessionGuid = "4d34984b-9606-41bd-8f8e-71ec1d6be89a";
const lifetimeId = "1".repeat(32);
const receiptId = "6".repeat(64);
const lossFileTime = "01dd035b10000100";
const sourceName = "cng";
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function diagnosticFixture() {
  const actor = new AbortController(), caller = new AbortController(), reader = new AbortController();
  const steps = [];
  const diagnostic = createEtwBindLossDiagnostics(step => steps.push(step));
  return { actor, caller, reader, steps,
    stderr: chunk => diagnostic.stderr(Buffer.from(chunk)),
    bind: run => diagnostic.bind(run, caller.signal, actor.signal, reader.signal) };
}

function waitForAck({ signal, onBindStage }) {
  onBindStage("bind-loss-ack");
  return beforeAbort(signal, () => new Promise(() => {}));
}

test("actor abort is immediate and fragmented stderr can refine the bounded reason", async () => {
  const run = diagnosticFixture();
  const result = run.bind(waitForAck);
  run.stderr("protected ETW actor failed: original process image ");
  run.actor.abort(new Error("fixture-private-actor-text"));
  await assert.rejects(result);
  assert.deepEqual(run.steps, ["bind-loss-actor"]);
  run.stderr("differs\nfixture-private-native-detail\n");
  assert.deepEqual(run.steps, ["bind-loss-actor", "bind-loss-image"]);
});

test("EOF, caller timeout and cleanup keep distinct bind loss results", async () => {
  for (const { bind, timeout, step } of [
    { bind: async ({ onBindStage }) => { onBindStage("bind-loss-ack"); throw new Error("unexpected EOF"); },
      step: "bind-loss-ack" },
    { bind: waitForAck, timeout: true, step: "bind-loss-timeout" },
    { bind: async () => { throw new Error("invalid identity"); }, step: "bind-loss-identity" },
  ]) {
    const run = diagnosticFixture();
    const result = run.bind(bind);
    if (timeout) run.caller.abort(new DOMException("fixture-private-timeout", "TimeoutError"));
    await assert.rejects(result);
    run.stderr("protected ETW actor failed: original ETW source ended before the owned final request\n");
    assert.deepEqual(run.steps, [step]);
  }
});

test("the ended selected reader does not start a bind or admit a subsequent ACK", async () => {
  const ended = new Error("fixture-private-reader-id");
  const before = diagnosticFixture();
  before.reader.abort(ended);
  let writes = 0;
  await assert.rejects(before.bind(() => { writes++; }), error => error === ended);
  assert.equal(writes, 0);
  assert.deepEqual(before.steps, ["bind-loss-reader-ended"]);

  const during = diagnosticFixture();
  const result = during.bind(() => { during.reader.abort(ended); });
  await assert.rejects(result, error => error === ended);
  during.stderr("protected ETW actor failed: original process PID differs\n");
  assert.deepEqual(during.steps, ["bind-loss-reader-ended"]);
});

test("only complete allowlisted first Go diagnostics are projected", async () => {
  for (const [message, expected] of [
    ["protected ETW actor failed: original process trace request is incomplete or oversized\noriginal process SID differs\n", "bind-loss-sid"],
    ["protected ETW actor failed: original ETW source ended before the owned final request\n", "bind-loss-trace"],
    ["protected ETW actor failed: the original protected process is not running\n", "bind-loss-actor"],
    ["protected ETW actor failed: truncated or oversized protected ETW wire frame\n", "bind-loss-wire"],
    ["protected ETW actor failed: private path original process image differs\n", "bind-loss-actor"],
    ["untrusted prefix\noriginal process PID differs\n", "bind-loss-actor"],
    ["protected ETW actor failed: " + "x".repeat(1024) + "\noriginal process PID differs\n", "bind-loss-actor"],
    ["protected ETW actor failed: unknown\nother\nprivate\nunknown\noriginal process SID differs\n", "bind-loss-actor"],
  ]) {
    const run = diagnosticFixture();
    const result = run.bind(waitForAck);
    run.stderr(message);
    run.actor.abort();
    await assert.rejects(result);
    assert.deepEqual(run.steps, [expected]);
  }
});

function lossFixture(t, options = {}) {
  const binding = { archiveSha256: "2".repeat(64), collectorSha256: "3".repeat(64),
    preparationSha256: "4".repeat(64), observationRunId: "5".repeat(32),
    captureId: "7".repeat(32), expiresUnixMs: Date.now() + 20000 };
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const fromActor = new PassThrough();
  const toActor = new PassThrough();
  const socket = Duplex.from({ readable: fromActor, writable: toActor });
  const signal = new AbortController().signal;
  const replies = [];
  let arm, written, readCount = 0;
  t.after(() => socket.destroy());

  function reply(value) {
    options.mutateReply?.(value);
    const bytes = Buffer.from(JSON.stringify(value) + " ");
    replies.push(bytes);
    fromActor.write(bytes.subarray(0, 13));
    fromActor.write(Buffer.concat([bytes.subarray(13), Buffer.from("\n")]));
  }

  toActor.on("data", bytes => {
    const request = JSON.parse(bytes);
    if (request.kind === "bindLoss") reply({ ...request, kind: "bound" });
    else {
      assert.equal(request.kind, "arm");
      arm = request;
      reply({ ...request, kind: "armed" });
    }
  });

  const store = {
    async writeAndFlush({ bytes, contentSha256, signal: attempt }) {
      assert.equal(attempt, signal);
      assert.equal(contentSha256, sha256(bytes));
      assert.equal(written, undefined);
      written = Buffer.from(bytes);
      return { receiptId };
    },
    async readBack({ receiptId: id, nonce, maxBytes, signal: attempt }) {
      assert.equal(id, receiptId);
      assert.match(nonce, /^[a-f0-9]{64}$/);
      assert.equal(maxBytes, written.length);
      assert.equal(attempt, signal);
      readCount++;
      return { bytes: options.alterReadBack ? Buffer.from("different") : Buffer.from(written) };
    },
  };
  const nativePublicKey = publicKey.export({ type: "spki", format: "pem" });
  const loss = openStoreEtwLoss({ socket, binding, sessionGuid, lifetimeId, sourceName, nativePublicKey, store });
  const fault = { source: sourceName, lifetimeId, faultStartedFileTime: "01dd035b100000ff" };
  const final = { scope: "certops-adcs-store-native-process-trace-v1", kind: "final", binding,
    nonce: "8".repeat(64), anchor: { observationRunId: binding.observationRunId, sessionGuid, afterOrdinal: "0", computer: "fixture.invalid" },
    lossFileTime, windowSha256: "9".repeat(64), ...options.changeFinal };
  const finalBytes = Buffer.from(JSON.stringify(final));
  const finalReceipt = { receiptBase64: finalBytes.toString("base64"), signatureBase64: sign(null, finalBytes, privateKey).toString("base64") };
  return { replies, finalReceipt, written: () => written, readCount: () => readCount,
    bind: () => loss.bindLossReader({ pid: 41, brokerPid: 40, createdFileTime: "01dd035b10000000" }, { signal }),
    interrupt: () => loss.interruptOriginalReader({ fault, signal }, async () => reply({ ...arm, kind: "exited", lossFileTime })),
    retain: (receipt = finalReceipt) => loss.retain({ finalReceipt: receipt, lossFileTime, signal }) };
}

test("retains the original validated loss pipe bytes and the authenticated final receipt", async t => {
  const run = lossFixture(t);
  await run.bind();
  await run.interrupt();
  const reference = await run.retain();
  assert.deepEqual(reference, { receiptId, contentSha256: sha256(run.written()) });
  const retained = JSON.parse(run.written());
  assert.equal(retained.schema, "certops-adcs-store-original-loss-signal-v1");
  assert.deepEqual(retained.pipeRepliesBase64.map(value => Buffer.from(value, "base64")), run.replies);
  assert.deepEqual(retained.finalReceipt, run.finalReceipt);
  assert.equal(run.readCount(), 1);
  await assert.rejects(run.retain());
});

test("rejects a substituted original reader, an ACK replay or a different signed loss time", async t => {
  const wrongReader = lossFixture(t, { mutateReply(reply) { if (reply.kind === "bound") reply.pid++; } });
  await assert.rejects(wrongReader.bind());
  await assert.rejects(wrongReader.retain(), /incomplete/);
  const replay = lossFixture(t, { mutateReply(reply) { if (reply.kind === "exited") reply.nonce = "0".repeat(64); } });
  await replay.bind();
  await assert.rejects(replay.interrupt());
  await assert.rejects(replay.retain(), /incomplete/);
  const otherLoss = lossFixture(t, { changeFinal: { lossFileTime: "01dd035b10000200" } });
  await otherLoss.bind();
  await otherLoss.interrupt();
  await assert.rejects(otherLoss.retain());
  assert.ok([wrongReader, replay, otherLoss].every(run => run.written() === undefined));
});

test("a changed off-host readback does not complete retention", async t => {
  const run = lossFixture(t, { alterReadBack: true });
  await run.bind();
  await run.interrupt();
  await assert.rejects(run.retain(), /reopen changed the original loss signal/);
});

test("a forged native final receipt is refused before the custody write", async t => {
  const run = lossFixture(t);
  await run.bind();
  await run.interrupt();
  const signature = Buffer.from(run.finalReceipt.signatureBase64, "base64");
  signature[0] ^= 1;
  await assert.rejects(run.retain({ ...run.finalReceipt, signatureBase64: signature.toString("base64") }));
  assert.equal(run.written(), undefined);
});
