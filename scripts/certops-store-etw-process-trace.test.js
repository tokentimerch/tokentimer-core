"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { PassThrough } = require("node:stream");
const { test } = require("node:test");
const { openProtectedStoreProcessTrace } = require("../infra/certops-adcs/store-etw-process-trace.cjs");
const { prepareOriginalStoreDrainage } = require("../tests/e2e/helpers/certops-adcs-store-process-drainage");

const scope = "certops-adcs-store-native-process-trace-v1";
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const anchor = {
  observationRunId: "1".repeat(32), sessionGuid: "4d34984b-9606-41bd-8f8e-71ec1d6be89a",
  afterOrdinal: "0", computer: "fixture.invalid",
};
const base = 133700000000000000n;
const ft = n => (base + BigInt(n)).toString(16).padStart(16, "0");
const table = [
  { pid: 101, parentPid: 25, processSequence: "901", parentProcessSequence: "800", createdFileTime: ft(0), image: "host.exe" },
  { pid: 102, parentPid: 101, processSequence: "902", parentProcessSequence: "901", createdFileTime: ft(100), image: "worker.exe" },
  { pid: 103, parentPid: 102, processSequence: "903", parentProcessSequence: "902", createdFileTime: ft(200), image: "child.exe" },
];
function goFixture() {
  const events = table.map(fields => ({ id: 1, fields }));
  for (const { pid, processSequence, createdFileTime, image } of [...table].reverse()) {
    events.push({ id: 2, fields: { pid, processSequence, createdFileTime, image, exitCode: 0 } });
  }
  return {
    sessionGuid: anchor.sessionGuid, afterOrdinal: "0", throughOrdinal: "6", computer: anchor.computer,
    loss: { events: 0, logBuffers: 0, realtimeBuffers: 0 }, finalDrainProven: true,
    events: events.map((row, index) => ({ ...row, recordId: String(index + 1), computer: anchor.computer,
      provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}" })),
  };
}

function traceFixture(t, options = {}) {
  // Only test keys and synthetic events use this fixture transport.
  const keys = generateKeyPairSync("ed25519");
  const binding = {
    archiveSha256: "2".repeat(64), collectorSha256: "3".repeat(64), preparationSha256: "4".repeat(64),
    observationRunId: anchor.observationRunId, captureId: "5".repeat(32), expiresUnixMs: Date.now() + 20000,
  };
  const input = new PassThrough();
  const output = new PassThrough();
  const signal = new AbortController().signal;
  let requests = 0, originalFinalReceipt;
  input.on("data", chunk => {
    requests++;
    const request = JSON.parse(chunk.toString("utf8"));
    const receipt = { scope, kind: request.kind, binding, nonce: request.nonce, anchor };
    const reply = {};
    if (request.kind === "arm") {
      options.changeArm?.(receipt);
    } else {
      assert.deepEqual(request.anchor, anchor);
      if (options.endBeforeFinal) {
        output.end();
        return;
      }
      const window = goFixture();
      options.changeWindow?.(window);
      const bytes = Buffer.from(JSON.stringify(window));
      reply.windowBase64 = bytes.toString("base64");
      Object.assign(receipt, { lossFileTime: request.lossFileTime, windowSha256: sha256(bytes) });
      options.changeFinal?.(receipt);
    }
    const claimed = Buffer.from(JSON.stringify(receipt));
    reply.receiptBase64 = claimed.toString("base64");
    reply.signatureBase64 = sign(null, claimed, keys.privateKey).toString("base64");
    if (request.kind === "final") {
      originalFinalReceipt = { receiptBase64: reply.receiptBase64, signatureBase64: reply.signatureBase64 };
    }
    const frame = Buffer.from(JSON.stringify(reply) + "\n");
    output.write(frame.subarray(0, 19));
    if (request.kind === "final") output.end(frame.subarray(19));
    else output.write(frame.subarray(19));
  });
  const trace = openProtectedStoreProcessTrace({
    input, output, binding, signal,
    nativePublicKey: keys.publicKey.export({ type: "spki", format: "pem" }),
    nativeSpkiSha256: sha256(keys.publicKey.export({ type: "spki", format: "der" })),
    expectedComputer: anchor.computer, expectedSessionGuid: anchor.sessionGuid,
  });
  t.after(() => trace.close());
  return { input, output, binding, trace, requestCount: () => requests, originalFinalReceipt: () => originalFinalReceipt,
    final: onAuthenticatedReceipt => trace.readFinalCut({ binding, lossFileTime: ft(300), signal, onAuthenticatedReceipt }) };
}

test("normal output EOF after the original final window leaves the trace live for Core drainage", async t => {
  const { trace, binding, final, requestCount, output, originalFinalReceipt } = traceFixture(t);
  const ready = await trace.ready;
  assert.deepEqual(ready, anchor);
  let retained;
  const etw = await final(receipt => { retained = receipt; });
  assert.deepEqual(retained, originalFinalReceipt());
  assert.deepEqual(etw, goFixture());
  assert.equal(output.readableEnded, true);
  assert.equal(trace.signal.aborted, false);
  assert.equal(requestCount(), 2);
  const [host, worker] = table.map(({ pid, createdFileTime, image }, i) => ({ pid, createdFileTime, image, exitedFileTime: ft(500 - i * 100) }));
  const raw = prepareOriginalStoreDrainage({
    etw, trace: ready, candidateArchiveSha256: binding.archiveSha256, captureId: binding.captureId,
    serviceProcess: { pid: host.pid, created: new Date(Number(base / 10000n - 11644473600000n)).toISOString() },
    witness: {
      type: "exits", observationRunId: binding.observationRunId, candidateArchiveSha256: binding.archiveSha256,
      captureId: binding.captureId, interruptionFileTime: ft(300), handles: { host, worker },
    },
  });
  assert.equal(JSON.parse(raw).etw.throughOrdinal, "6");
  assert.equal(trace.signal.aborted, false);
});

test("a changed arm or EOF before the authenticated terminal frame invalidates the original trace", async t => {
  const bad = traceFixture(t, { changeArm: receipt => { receipt.anchor = { ...anchor, afterOrdinal: "42" }; } });
  await assert.rejects(bad.trace.ready, /approved run and session/);
  assert.equal(bad.trace.signal.aborted, true);
  assert.equal(bad.requestCount(), 1);
  const closing = traceFixture(t, { endBeforeFinal: true });
  await closing.trace.ready;
  await assert.rejects(closing.final(), /ended before an authenticated final cut/);
  assert.equal(closing.trace.signal.aborted, true);
});

test("no final proof survives altered original delivery, loss, or a rebinding to another fault", async t => {
  for (const options of [
    { changeWindow: window => { window.events.splice(3, 1); } },
    { changeWindow: window => { window.loss.realtimeBuffers = 1; } },
    { changeFinal: receipt => { receipt.lossFileTime = ft(304); } },
  ]) {
    const { trace, final } = traceFixture(t, options);
    await trace.ready;
    let retained;
    await assert.rejects(final(receipt => { retained = receipt; }));
    assert.equal(retained, undefined);
    assert.equal(trace.signal.aborted, true);
  }
});
