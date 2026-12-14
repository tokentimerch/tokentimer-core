"use strict";

const assert = require("node:assert/strict");
const { generateKeyPairSync } = require("node:crypto");
const { test } = require("node:test");
const { createAdcsStoreRestartPorts } = require("../infra/certops-adcs/store-adcs-recovery-restart.cjs");
const { NAMED_STORE_SCOPE } = require("../tests/e2e/helpers/certops-adcs-store-named-observation");

const sha = char => char.repeat(64);
const id = char => char.repeat(32);
const iso = "2026-12-06T18:00:00.000Z";
const time = ms => ((BigInt(Date.parse(iso) + ms) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");
const key = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" });

function fixture({ changeCapture, earlyHost, failDrain, failRebind, rewriteCapture } = {}) {
  const originalBinding = { archiveSha256: sha("a"), collectorSha256: sha("b"), preparationSha256: sha("c"),
    captureId: id("d"), observationRunId: id("e"), expiresUnixMs: Date.now() + 10000 };
  const restartBinding = { ...originalBinding, observationRunId: id("f") };
  const serviceProcess = { pid: 100, sid: "S-1-5-18", created: iso };
  const target = { candidateArchiveSha256: originalBinding.archiveSha256, captureId: originalBinding.captureId,
    previousObservationRunId: originalBinding.observationRunId, serviceProcess };
  const original = { binding: originalBinding, drained: { sha256: sha("0"), observationRunId: originalBinding.observationRunId,
    host: { pid: 100, createdFileTime: time(0), exitedFileTime: time(10) }, worker: { exitedFileTime: time(11) } } };
  const trace = { observationRunId: restartBinding.observationRunId,
    sessionGuid: "11111111-1111-1111-1111-111111111111", afterOrdinal: "0", computer: "member" };
  const signal = AbortSignal.timeout(4000);
  const calls = [];
  let countReads = 0;
  const capture = { started: true, async read() {
    calls.push("capture");
    countReads++;
    const replacement = changeCapture && countReads > 1;
    const requestId = rewriteCapture && countReads > 1 ? "2" : "1";
    const captureId = replacement ? id("0") : originalBinding.captureId;
    return { captureId, scope: NAMED_STORE_SCOPE, submissions: 1, keygens: 0, accepts: 0,
      namedEvidence: { captureId, candidateSha256: originalBinding.archiveSha256, calibrationSha256: sha("1"),
        events: [{ kind: "ca-submission", sequence: 1, recordId: "9", requestId }], sourceLoss: { ca: 0, key: 0, process: 0 } } };
  } };
  const originalReadback = { raw: Buffer.from("original bytes"), signature: Buffer.alloc(64) };
  const ports = createAdcsStoreRestartPorts({
    originalBinding, restartBinding, originalRetentionKey: key, expectedServiceCommand: "approved command", signal,
    createNativeOperationCapture: async () => capture,
    validateRuntime: options => options.runtime.relayOptions.binding,
    async openRestartRuntime() {
      calls.push("open");
      return { runtime: { relayOptions: { binding: restartBinding }, retention: { publicKey: key },
        processTrace: { get ready() { calls.push("arm"); return Promise.resolve(trace); } } },
      async release() { calls.push("release"); } };
    },
    async rebind({ previousRunId, nextRunId }) {
      calls.push("rebind");
      assert.equal(previousRunId, originalBinding.observationRunId);
      assert.equal(nextRunId, restartBinding.observationRunId);
      if (failRebind) throw new Error("Stopped service rebind failed");
    },
    async runObservedService(options, perform) {
      calls.push("start");
      const host = { createdFileTime: time(earlyHost ? 11 : 20), pid: 200 };
      return perform({ binding: restartBinding, originalHost: host, beforeCut: signal, async interruptAtCheckpoint(check) {
        await check({ host });
        calls.push("cut");
        if (failDrain) throw new Error("final ETW readback failed");
        return { binding: restartBinding, drained: { observationRunId: restartBinding.observationRunId, sha256: sha("2") },
          originalReadback };
      } });
    },
  });
  return { ports, calls, target, original, trace, originalReadback };
}

function drainTarget(proof) {
  return { candidateArchiveSha256: proof.candidateArchiveSha256, captureId: proof.captureId,
    pid: proof.process.pid, created: proof.process.created };
}

test("restart arms ETW before rebinding, retains capture across both lifetimes, and waits for exact native drainage", async () => {
  const { ports, calls, target, original, trace, originalReadback } = fixture();
  await assert.rejects(ports.startAndVerifyObservedService(target), /verified drainage/);
  ports.onOriginalDrained(original);
  await ports.createNativeOperationCapture({});
  const proof = await ports.startAndVerifyObservedService(target);
  assert.deepEqual(calls, ["open", "arm", "capture", "rebind", "start", "capture"]);
  assert.deepEqual(ports.readPreStartProcessTrace({ observationRunId: proof.observationRunId }), trace);
  assert.throws(() => ports.stopAndVerifyOwnedService({ ...drainTarget(proof), pid: 100 }));
  assert.throws(() => ports.assertDrained(), /not proven/);
  const drain = await ports.stopAndVerifyOwnedService(drainTarget(proof));
  assert.equal(drain.originalReadback, originalReadback);
  assert.equal(drain.evidenceSha256, sha("2"));
  assert.deepEqual(calls.slice(-4), ["capture", "cut", "capture", "release"]);
  ports.assertDrained();
});

test("restart refuses a replaced capture and a host which predates complete original drainage", async () => {
  for (const [variant, error] of [[{ changeCapture: true }, /Expected values to be strictly equal/],
    [{ earlyHost: true }, /predates original drainage/]]) {
    const { ports, target, original, calls } = fixture(variant);
    ports.onOriginalDrained(original);
    await ports.createNativeOperationCapture({});
    await assert.rejects(ports.startAndVerifyObservedService(target), error);
    assert.throws(() => ports.assertDrained());
    assert.ok(!calls.includes("release"));
    await assert.rejects(ports.startAndVerifyObservedService(target), /verified drainage/);
  }
});

test("unverified final native drainage does not release protected witnesses", async () => {
  const { ports, target, original, calls } = fixture({ failDrain: true });
  ports.onOriginalDrained(original);
  await ports.createNativeOperationCapture({});
  const proof = await ports.startAndVerifyObservedService(target);
  await assert.rejects(ports.stopAndVerifyOwnedService(drainTarget(proof)), /final ETW readback failed/);
  assert.ok(!calls.includes("release"));
  assert.throws(() => ports.assertDrained());
});

test("restart refuses to rewrite a checkpoint already returned to the recovery driver", async () => {
  const { ports, target, original, calls } = fixture({ rewriteCapture: true });
  await ports.createNativeOperationCapture({});
  assert.equal((await ports.readNativeOperationCounts()).namedEvidence.events[0].requestId, "1");
  ports.onOriginalDrained(original);
  await assert.rejects(ports.startAndVerifyObservedService(target), /rewrote a previous checkpoint/);
  assert.deepEqual(calls, ["capture", "open", "arm", "capture", "release"]);
});

test("fresh witnesses release when stopped service rebinding fails before startup", async () => {
  const { ports, target, original, calls } = fixture({ failRebind: true });
  await ports.createNativeOperationCapture({});
  ports.onOriginalDrained(original);
  await assert.rejects(ports.startAndVerifyObservedService(target), /Stopped service rebind failed/);
  assert.deepEqual(calls, ["open", "arm", "capture", "rebind", "release"]);
  assert.throws(() => ports.assertDrained());
});
