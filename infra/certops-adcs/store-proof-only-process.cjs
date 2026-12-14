"use strict";

const assert = require("node:assert/strict");
const { execFile } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const path = require("node:path").win32;
const { armStoreCollectorCheckpointRelay, beforeAbort, checkpointHost, normalizeBinding } =
  require("./store-collector-checkpoint-relay.cjs");
const { armStoreInstalledMediaWitness } = require("./store-installed-media-witness.cjs");
const { armStoreScmController } = require("./store-scm-controller.cjs");
const { openProofOnlyStagingFence } = require("./store-proof-only-admission-fence.cjs");
const { openProofOnlyReplayRanges } = require("./store-proof-only-replay-ranges.cjs");
const { buildEnrollmentContainerName } = require("../../packages/agent/src/windows-cert-store");
const { inspectStoreOnlyCertificate } = require("../../packages/agent/src/windows-cert-store/store-only");
const { bindOriginalStoreReadback, prepareOriginalStoreDrainage } =
  require("../../tests/e2e/helpers/certops-adcs-store-process-drainage");

const staged = new WeakSet();
const ticks = value => {
  assert.match(value, /^[0-7][a-f0-9]{15}$/);
  return BigInt("0x" + value);
};

// Stage before ingress approval: the approver needs the measured process pair.
async function stageOriginalProofOnlyProcess({ runtime, installedApp, expectedServiceCommand, certificatePem, stagingFence }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original disposable Windows member required");
  assert.match(installedApp, /^[A-Za-z]:\\/);
  assert.equal(path.normalize(installedApp), installedApp);
  const systemRoot = process.env.SystemRoot;
  assert.match(systemRoot, /^[A-Za-z]:\\[^<>:"|?*\x00-\x1f/]+$/u);
  const powershell = path.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const leaf = new X509Certificate(certificatePem);
  const { selection, relayOptions, processTrace, launchWitness, launchCollector, launchScmController,
    scmSignal, collectorRuntime, interruptOriginalReader } = runtime;
  assert.match(path.basename(selection.archive), /-qualification-adcs-proof-only\.tgz$/);
  assert.equal(typeof interruptOriginalReader, "function");
  const binding = normalizeBinding(relayOptions.binding);
  const admission = openProofOnlyStagingFence({ ...stagingFence, binding });
  const { observationRunId, archiveSha256, captureId } = binding;
  const { security } = relayOptions.readers;
  const owner = AbortSignal.any([scmSignal, relayOptions.signal, AbortSignal.timeout(binding.expiresUnixMs - Date.now())]);
  const service = Object.freeze({ name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
    command: expectedServiceCommand, observationRunId, automaticRecovery: false });
  const context = { binding, service };
  const scm = armStoreScmController({ binding, expectedServiceCommand, preparedOrigin: selection.preparedOrigin,
    launchController: launchScmController, signal: owner });
  let media, relay, host, started = false;
  async function checkService(signal, original) {
    assert.deepEqual(await scm.readService({ ...context, signal }), {
      ...service, ...(original ? { ...original, state: "Running", startType: "Manual" } :
        { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null }),
    }, "Original proof-only SCM configuration or process changed");
  }
  try {
    media = armStoreInstalledMediaWitness({ launchWitness, selection, signal: owner });
    const ranges = openProofOnlyReplayRanges(relayOptions);
    relay = armStoreCollectorCheckpointRelay({ launchCollector, selection, relayOptions: ranges.relayOptions });
    const ids = [scm.processId, media.processId, relay.processId];
    assert.ok(ids.every(id => Number.isInteger(id) && id > 0) && new Set(ids).size === ids.length);
    const live = AbortSignal.any([owner, relay.signal, media.signal, processTrace.signal]);
    const [trace] = await beforeAbort(live, () => Promise.all([processTrace.ready, scm.ready, media.ready, relay.ready]));
    await checkService(live);
    let pair;
    {
      await using collector = await collectorRuntime.hold(relay.processId, live);
      await admission.check(live);
      // Once sent, do not race SCM start against compensation.
      started = true;
      await scm.enableAndStart({ ...context, signal: live });
      [host, pair] = await beforeAbort(live, () => Promise.all([relay.firstCheckpoint, media.bind()]));
      host = checkpointHost(host);
      assert.deepEqual(host, { pid: pair.hostPid, createdFileTime: pair.hostCreatedFileTime });
      await checkService(live, host);
      await collector.confirm();
      await admission.check(live);
    }
    const worker = checkpointHost({ pid: pair.workerPid, createdFileTime: pair.workerCreatedFileTime });
    async function compensate() {
      const signal = AbortSignal.any([owner, AbortSignal.timeout(30000)]);
      await scm.restoreAfterFailure({ ...context, originalHost: host, signal });
      await checkService(signal);
      await scm.release();
      relay.close();
      media.close();
      await beforeAbort(signal, () => Promise.all([relay.exited, media.exited]));
    }
    let terminal;
    const original = Object.freeze({
      binding, trace, host, worker, signal: live, workspaceId: admission.workspaceId, databaseSha256: admission.databaseSha256,
      replayRanges: Object.freeze({ arm: ranges.arm, close: ranges.close, custodyPublicKey: ranges.custodyPublicKey,
        sourcePublicKeys: ranges.sourcePublicKeys }),
      check: signal => checkService(AbortSignal.any([signal, live]), host),
      async inspect({ enrollmentId, fingerprintSha256, csrSpkiSha256 }, signal) {
        const active = AbortSignal.any([signal, live]);
        active.throwIfAborted();
        assert.equal(createHash("sha256").update(leaf.raw).digest("hex"), fingerprintSha256);
        assert.equal(createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("hex"), csrSpkiSha256);
        const containerName = buildEnrollmentContainerName(enrollmentId);
        const observed = await inspectStoreOnlyCertificate({ certificatePem: leaf.toString(), containerName, signal: active,
          execFileImpl: (_command, args, options, callback) => execFile(powershell, args, options, callback) });
        active.throwIfAborted();
        assert.equal(observed.status, "complete", "Original machine Store inspection failed");
        assert.equal(observed.fingerprintSha256, fingerprintSha256);
        return { store: "LocalMachine\\My", fingerprintSha256, csrSpkiSha256, containerName,
          machineKey: true, nonExportable: true, keyPossessionVerified: true };
      },
      // Do not stop the audit reader until Linux has committed the admission fence.
      drain(signal, drainagePublicKey) {
        assert.equal(terminal, undefined, "Original process cut is single-use");
        return terminal = (async () => {
          const cut = AbortSignal.any([owner, media.signal, processTrace.signal, signal]);
          const options = { ...context, signal: cut };
          try {
            const readback = bindOriginalStoreReadback({ trace, observationRunId, publicKey: drainagePublicKey });
            const faultStartedFileTime = await scm.readNativeFileTime(options);
            assert.ok(ticks(faultStartedFileTime) > ticks(worker.createdFileTime));
            const fault = { source: "security", lifetimeId: security.lifetimeId, faultStartedFileTime };
            const { lossFileTime, ...measured } = await beforeAbort(cut, () => interruptOriginalReader({ ...options, fault }));
            assert.deepEqual(measured, fault);
            assert.ok(ticks(lossFileTime) >= ticks(faultStartedFileTime));
            assert.ok(security.signal.aborted && relay.signal.aborted && security.signal.reason === relay.signal.reason);
            await beforeAbort(cut, () => relay.exited);
            await scm.disableAfterLoss({ ...options, originalHost: host });
            const exits = await beforeAbort(cut, () => media.readStopped(lossFileTime));
            const etw = await beforeAbort(cut, () => processTrace.readFinalCut({ binding, lossFileTime, signal: cut }));
            assert.match(processTrace.lossSignalReceipt?.receiptId, /^[a-f0-9]{64}$/);
            const serviceProcess = { pid: host.pid,
              created: new Date(Number(ticks(host.createdFileTime) / 10000n - 11644473600000n)).toISOString() };
            const witness = { type: "exits", candidateArchiveSha256: archiveSha256, captureId, observationRunId,
              interruptionFileTime: lossFileTime, handles: {
                host: { ...host, image: path.join(installedApp, "bin", "tokentimer-agent-host-amd64.exe"),
                  exitedFileTime: exits.hostExitFileTime },
                worker: { ...worker, image: path.join(installedApp, "runtime", "amd64", "node.exe"),
                  exitedFileTime: exits.workerExitFileTime },
              } };
            const proofBinding = { ...readback, candidateArchiveSha256: archiveSha256, captureId, serviceProcess };
            const bytes = prepareOriginalStoreDrainage({ witness, etw, ...proofBinding });
            await checkService(cut);
            await beforeAbort(cut, () => media.release());
            await scm.release();
            cut.throwIfAborted();
            return { bytes, evidenceSha256: createHash("sha256").update(bytes).digest("hex") };
          } catch (failure) {
            try { await compensate(); }
            catch (cleanup) { throw new AggregateError([failure, cleanup], "Proof-only service retirement is unproven"); }
            throw failure;
          }
        })();
      },
      abort() {
        // Compensation cannot generate positive evidence.
        return terminal ??= compensate();
      },
    });
    staged.add(original);
    return original;
  } catch (failure) {
    const signal = AbortSignal.any([owner, AbortSignal.timeout(30000)]);
    try {
      if (started) await scm.restoreAfterFailure({ ...context, originalHost: host, signal });
      await checkService(signal);
      await scm.release();
      relay?.close();
      media?.close();
      await beforeAbort(signal, () => Promise.all([relay?.exited, media?.exited]));
    } catch (cleanup) {
      throw new AggregateError([failure, cleanup], "Proof-only process staging cleanup is unproven");
    } finally {
      relay?.close();
      media?.close();
    }
    throw failure;
  }
}

function requireStagedProofOnlyProcess(original) {
  assert.ok(staged.has(original), "Original staged Windows process owner required");
  return original;
}

module.exports = { requireStagedProofOnlyProcess, stageOriginalProofOnlyProcess };
