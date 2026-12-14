"use strict";

const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { createHash } = require("node:crypto");
const path = require("node:path");
const { promisify } = require("node:util");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { requireAdcsObservedRuntime, withAdcsObservedService } = require("./store-adcs-recovery-loss-cut.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { NAMED_STORE_SCOPE, validateNamedStoreEvidence } =
  require("../../tests/e2e/helpers/certops-adcs-store-named-observation");
const { bindOriginalStoreReadback } = require("../../tests/e2e/helpers/certops-adcs-store-process-drainage");

const ID = /^[a-f0-9]{32}$/;
const SHA = /^[a-f0-9]{64}$/;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const runKey = ticks => Number(BigInt("0x" + ticks) / 10000n - 11644473600000n);

function checkRestartBinding(original, next) {
  const binding = normalizeBinding(next);
  assert.notEqual(binding.observationRunId, original.observationRunId, "Restart needs a fresh observation run");
  assert.deepEqual(binding, { ...original, observationRunId: binding.observationRunId },
    "Restart changed the approved candidate, capture, or lease");
  return binding;
}

async function rebindStoppedAdcsStoreService({ previousRunId, nextRunId, expectedServiceCommand, signal }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" && process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1");
  assert.match(previousRunId, ID);
  assert.match(nextRunId, ID);
  assert.notEqual(previousRunId, nextRunId);
  assert.ok(typeof expectedServiceCommand === "string" && expectedServiceCommand.length <= 4096 && expectedServiceCommand.length > 0);
  signal.throwIfAborted();
  const powershell = path.win32.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  // Do not forward cancellation after dispatch. A missing readback prevents SCM startup.
  const { stdout, stderr } = await promisify(execFile)(powershell, ["-NoProfile", "-NonInteractive", "-File",
    path.join(__dirname, "rebind-adcs-store-recovery-service.ps1"), "-PreviousRunId", previousRunId, "-NextRunId", nextRunId,
    "-ServiceCommandBase64", Buffer.from(expectedServiceCommand, "utf8").toString("base64")],
  { windowsHide: true, timeout: 20000, maxBuffer: 4096 });
  assert.equal(stderr, "");
  assert.equal(stdout.trim(), nextRunId, "Fresh service observation binding was not independently reopened");
  signal.throwIfAborted();
}

function createAdcsStoreRestartPorts({ originalBinding, restartBinding, originalRetentionKey, expectedServiceCommand,
  createNativeOperationCapture, openRestartRuntime, signal, runObservedService = withAdcsObservedService,
  validateRuntime = requireAdcsObservedRuntime, rebind = rebindStoppedAdcsStoreService }) {
  originalBinding = normalizeBinding(originalBinding);
  const binding = checkRestartBinding(originalBinding, restartBinding);
  let capture, lastEvidence, reading, original, restarted, draining, finished;

  async function readCounts() {
    assert.equal(capture?.started, true, "Original native capture is not running");
    assert.ok(!reading, "Native capture checkpoint already in flight");
    reading = true;
    try {
      const counts = await beforeAbort(signal, () => capture.read());
      assert.equal(counts.captureId, binding.captureId);
      assert.equal(counts.scope, NAMED_STORE_SCOPE);
      const evidence = validateNamedStoreEvidence(counts, lastEvidence);
      assert.equal(evidence.candidateSha256, binding.archiveSha256);
      lastEvidence = evidence;
      return structuredClone(counts);
    } finally {
      reading = false;
    }
  }

  return Object.freeze({
    async createNativeOperationCapture(target) {
      assert.equal(capture, undefined, "Original native capture was already selected");
      capture = await beforeAbort(signal, () => createNativeOperationCapture(target));
      return capture;
    },
    readNativeOperationCounts: readCounts,
    onOriginalDrained(cut) {
      assert.equal(original, undefined, "Original drainage was already recorded");
      assert.deepEqual(cut.binding, originalBinding);
      assert.equal(cut.drained.observationRunId, originalBinding.observationRunId);
      assert.match(cut.drained.sha256, SHA);
      original = cut.drained;
    },
    async startAndVerifyObservedService(target) {
      assert.ok(original && !restarted, "Restart requires the verified drainage of the original service");
      assert.equal(target.candidateArchiveSha256, binding.archiveSha256);
      assert.equal(target.captureId, binding.captureId);
      assert.equal(target.previousObservationRunId, original.observationRunId);
      assert.equal(target.serviceProcess.sid, "S-1-5-18");
      assert.equal(target.serviceProcess.pid, original.host.pid);
      assert.equal(Date.parse(target.serviceProcess.created), runKey(original.host.createdFileTime));
      const ready = Promise.withResolvers();
      const stop = Promise.withResolvers();
      restarted = { stop };
      const settled = (async () => {
        const options = await openRestartRuntime();
        let trace, before;
        try {
          assert.deepEqual(validateRuntime(options), binding);
          assert.ok(readReviewKey(options.runtime.retention.publicKey).equals(readReviewKey(originalRetentionKey)),
            "Restart drainage custody differs from original custody");
          trace = (bindOriginalStoreReadback({ trace: await beforeAbort(signal, () => options.runtime.processTrace.ready),
            observationRunId: binding.observationRunId, publicKey: originalRetentionKey })).trace;
          await readCounts();
          before = lastEvidence;
          await rebind({ previousRunId: original.observationRunId, nextRunId: binding.observationRunId,
            expectedServiceCommand, signal });
        } catch (error) {
          try { await options.release(); }
          catch (releaseError) { throw new AggregateError([error, releaseError], "Restart setup and witness release failed"); }
          throw error;
        }
        const cut = await runObservedService(options, async service => {
          assert.deepEqual(service.binding, binding);
          const host = service.originalHost;
          assert.ok(host.createdFileTime > original.host.exitedFileTime && host.createdFileTime > original.worker.exitedFileTime,
            "Restart host predates original drainage");
          await readCounts();
          const after = lastEvidence;
          const process = Object.freeze({ pid: host.pid, sid: "S-1-5-18", created: new Date(runKey(host.createdFileTime)).toISOString() });
          const evidenceSha256 = sha(JSON.stringify({ binding, trace, host, originalDrainageSha256: original.sha256,
            before: sha(JSON.stringify(before)), after: sha(JSON.stringify(after)) }));
          const proof = Object.freeze({ candidateArchiveSha256: binding.archiveSha256, captureId: binding.captureId,
            observationRunId: binding.observationRunId, process, evidenceSha256, independentReader: true,
            captureContinued: true, runArmedBeforeStart: true });
          Object.assign(restarted, { proof, trace });
          ready.resolve(proof);
          await beforeAbort(service.beforeCut, () => stop.promise);
          return service.interruptAtCheckpoint(checkpoint => {
            assert.deepEqual(checkpoint.host, host);
            return readCounts();
          });
        });
        assert.deepEqual(cut.binding, binding);
        assert.equal(cut.drained.observationRunId, binding.observationRunId);
        const { proof } = restarted;
        await readCounts();
        await options.release();
        finished = true;
        return { candidateArchiveSha256: proof.candidateArchiveSha256, captureId: proof.captureId,
          pid: proof.process.pid, created: proof.process.created, independentReader: true, serviceStopped: true,
          activeDescendants: [], evidenceSha256: cut.drained.sha256, originalReadback: cut.originalReadback };
      })();
      restarted.settled = settled;
      void settled.catch(ready.reject);
      return ready.promise;
    },
    readPreStartProcessTrace({ observationRunId }) {
      signal.throwIfAborted();
      assert.equal(observationRunId, binding.observationRunId);
      assert.ok(restarted?.trace && !finished, "Fresh pre-start ETW anchor is unavailable");
      return restarted.trace;
    },
    stopAndVerifyOwnedService(target) {
      assert.ok(restarted?.proof && !draining, "Restart drainage requires its exact verified running process");
      const { proof } = restarted;
      assert.deepEqual(target, { candidateArchiveSha256: binding.archiveSha256, captureId: binding.captureId,
        pid: proof.process.pid, created: proof.process.created });
      draining = true;
      restarted.stop.resolve();
      return restarted.settled;
    },
    assertDrained() {
      assert.equal(finished, true, "Restart service and witness drainage was not proven");
    },
  });
}

module.exports = { checkRestartBinding, createAdcsStoreRestartPorts, rebindStoppedAdcsStoreService };
