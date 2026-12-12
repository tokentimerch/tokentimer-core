"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const path = require("node:path").win32;
const { armStoreCollectorCheckpointRelay, beforeAbort, checkpointHost, normalizeBinding } =
  require("./store-collector-checkpoint-relay.cjs");
const { armStoreInstalledMediaWitness } = require("./store-installed-media-witness.cjs");
const { armStoreScmController } = require("./store-scm-controller.cjs");
const { validateStoreControlledCaCampaign } = require("./store-controlled-ca-evidence.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { openRetainedStoreCaRecoveryProof, openRetainedStoreCaPendingProof } =
  require("../../tests/e2e/helpers/certops-adcs-store-controlled-ca");
const { bindOriginalStoreReadback, prepareOriginalStoreDrainage, readVerifiedOriginalStoreDrainage } =
  require("../../tests/e2e/helpers/certops-adcs-store-process-drainage");

const ID = /^[a-f0-9]{32}$/;
const SHA = /^[a-f0-9]{64}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const ticks = value => {
  assert.match(value, FILETIME);
  return BigInt("0x" + value);
};
const sha = bytes => createHash("sha256").update(bytes).digest("hex");

// One original service lifetime, owned by the protected member runner. The
// runner arms these native roles before starting SCM and keeps custody live.
async function bindAdcsRecoveryLossCut({ scenario, binding: expectedBinding, relay, readers, processTrace, media, scm,
  expectedServiceCommand, installedApp, retention, interruptOriginalReader, signal }) {
  assert.ok(scenario === "recover-issued" || scenario === "approve-pending");
  assert.match(installedApp, /^[A-Za-z]:\\/);
  assert.equal(path.normalize(installedApp), installedApp);
  assert.ok(typeof expectedServiceCommand === "string" && expectedServiceCommand.length > 0);
  assert.equal(typeof interruptOriginalReader, "function");
  const binding = normalizeBinding(expectedBinding);
  const { archiveSha256: candidateArchiveSha256, captureId, observationRunId, expiresUnixMs } = binding;
  const remaining = expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original AD CS recovery lease required");
  const { security, ca, cng } = readers;
  const signals = [signal, processTrace.signal, media.signal, relay.signal, security.signal, ca.signal, cng.signal];
  assert.ok(signals.every(value => value instanceof AbortSignal) && new Set(signals).size === signals.length,
    "Independent original recovery lifetimes required");
  assert.match(security.lifetimeId, ID);
  const custodyKey = readReviewKey(retention.publicKey);
  for (const reader of [security, ca, cng, readers.etw]) {
    assert.ok(!custodyKey.equals(readReviewKey(reader.key)), "Drainage custody must be independent of the readers");
  }
  // Only the selected Security lifetime and relay may disappear on a valid
  // controlled cut. CA, CNG, the trace and the witness must still be readable.
  const evidence = AbortSignal.any([signal, processTrace.signal, media.signal, ca.signal, cng.signal,
    AbortSignal.timeout(remaining)]);
  const live = AbortSignal.any([evidence, relay.signal, security.signal]);
  const service = Object.freeze({ name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
    command: expectedServiceCommand, observationRunId, automaticRecovery: false });
  const scope = { binding, service };
  let host;

  async function checkService(attempt, runningHost) {
    const snapshot = await beforeAbort(attempt, () => scm.readService({ ...scope, signal: attempt }));
    assert.deepEqual(snapshot, { ...service, ...(runningHost
      ? { state: "Running", startType: "Manual", ...runningHost }
      : { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null }) },
    "Original AD CS Store service configuration or lifetime changed");
  }

  async function fail(error) {
    // This is compensation only. Even verified restoration cannot return a cut.
    relay.close(error);
    const cleanup = AbortSignal.timeout(30000);
    try {
      await beforeAbort(cleanup, () => scm.restoreAfterFailure({ ...scope, originalHost: host, signal: cleanup }));
      await checkService(cleanup);
      await beforeAbort(cleanup, () => relay.exited);
    } catch (restoreError) {
      throw new AggregateError([error, restoreError], "AD CS observation cut failed and original SCM restoration is unproven");
    }
    throw error;
  }

  const [trace, originalHost, pair, relayBinding] = await beforeAbort(live, () =>
    Promise.all([processTrace.ready, relay.firstCheckpoint, media.bind(), relay.ready]));
  host = checkpointHost(originalHost);
  assert.deepEqual(relayBinding, binding, "Original collector is bound to another AD CS run");
  assert.deepEqual([pair.archiveSha256, pair.observationRunId, pair.hostPid, pair.hostCreatedFileTime],
    [candidateArchiveSha256, observationRunId, host.pid, host.createdFileTime], "Installed media identifies another service");
  const readback = bindOriginalStoreReadback({ trace, observationRunId, publicKey: retention.publicKey });
  await checkService(live, host);
  live.throwIfAborted();

  let used = false;
  return Object.freeze({
    signal: live,
    originalHost: host,
    async interruptAtCheckpoint(readHeldCheckpoint) {
      assert.equal(used, false, "Original AD CS Store cut is single-use");
      used = true;
      try {
        assert.equal(typeof readHeldCheckpoint, "function");
        await beforeAbort(live, () => readHeldCheckpoint({ scenario, binding, signal: live,
          host, worker: { pid: pair.workerPid, createdFileTime: pair.workerCreatedFileTime } }));
        await checkService(live, host);
        const faultStartedFileTime = await beforeAbort(live, () => scm.readNativeFileTime({ ...scope, signal: live }));
        assert.ok(ticks(faultStartedFileTime) > ticks(pair.workerCreatedFileTime), "Fault must follow original worker startup");
        const fault = Object.freeze({ source: "security", lifetimeId: security.lifetimeId, faultStartedFileTime });
        const cut = AbortSignal.any([evidence, AbortSignal.timeout(30000)]);
        const { lossFileTime, ...observed } = await beforeAbort(cut, () => {
          live.throwIfAborted();
          return interruptOriginalReader({ ...scope, fault, signal: cut });
        });
        assert.deepEqual(observed, fault, "Loss receipt identifies another original reader");
        assert.ok(ticks(lossFileTime) >= ticks(faultStartedFileTime), "Loss preceded the intended interruption");
        assert.ok(security.signal.aborted && relay.signal.aborted && relay.signal.reason === security.signal.reason,
          "The selected native reader did not withdraw collector authorization");
        await beforeAbort(cut, () => relay.exited);
        // This native operation settles after dispatch, even if the attempt
        // expires. Do not race compensating SCM operations against it.
        await scm.disableAfterLoss({ ...scope, originalHost: host, signal: cut });
        cut.throwIfAborted();
        const exits = await beforeAbort(cut, () => media.readStopped(lossFileTime));
        const etw = await beforeAbort(cut, () => processTrace.readFinalCut({ binding, lossFileTime, signal: cut }));
        const { lossSignalReceipt } = processTrace;
        assert.match(lossSignalReceipt?.receiptId, SHA, "The original reader loss must be retained");
        assert.match(lossSignalReceipt.contentSha256, SHA);
        const serviceProcess = { pid: host.pid, created: new Date(Number(ticks(host.createdFileTime) / 10000n -
          11644473600000n)).toISOString() };
        const proofBinding = { ...readback, candidateArchiveSha256, captureId, serviceProcess };
        const witness = { type: "exits", candidateArchiveSha256, captureId, observationRunId,
          interruptionFileTime: lossFileTime, handles: {
            host: { ...host, image: path.join(installedApp, "bin", "tokentimer-agent-host-amd64.exe"),
              exitedFileTime: exits.hostExitFileTime },
            worker: { pid: pair.workerPid, createdFileTime: pair.workerCreatedFileTime,
              image: path.join(installedApp, "runtime", "amd64", "node.exe"), exitedFileTime: exits.workerExitFileTime },
          } };
        const raw = prepareOriginalStoreDrainage({ witness, etw, ...proofBinding });
        const evidenceSha256 = sha(raw);
        const receiptId = await beforeAbort(cut, () => retention.writeAndFlush(Buffer.from(raw), { signal: cut }));
        assert.match(receiptId, SHA);
        const reopened = await beforeAbort(cut, () => retention.readBack(receiptId, { signal: cut }));
        assert.ok(Buffer.isBuffer(reopened.bytes) && reopened.bytes.equals(raw), "Original drainage bytes were not reopened");
        const drained = readVerifiedOriginalStoreDrainage({ raw: reopened.bytes, signature: reopened.signature,
          evidenceSha256, ...proofBinding });
        await checkService(cut);
        await beforeAbort(cut, () => media.release());
        cut.throwIfAborted();
        const originalReadback = { raw: reopened.bytes, signature: reopened.signature };
        return Object.freeze({ scenario, binding, drained, lossSignalReceipt, receiptId, originalReadback, qualificationPassed: false });
      } catch (error) {
        return fail(error);
      }
    },
  });
}

function requireAdcsObservedRuntime({ scenario, runtime, expectedServiceCommand, installedApp }) {
  assert.ok(scenario === "recover-issued" || scenario === "approve-pending");
  assert.ok(runtime?.relayOptions, "Protected AD CS recovery runtime required");
  assert.ok(typeof expectedServiceCommand === "string" && expectedServiceCommand.length > 0);
  assert.match(installedApp, /^[A-Za-z]:\\/);
  assert.equal(path.normalize(installedApp), installedApp);
  const { relayOptions, processTrace, interruptOriginalReader, launchCollector,
    launchWitness, launchScmController, scmSignal, collectorRuntime } = runtime;
  const { binding, readers, signal } = relayOptions;
  normalizeBinding(binding);
  signal.throwIfAborted();
  assert.ok(readers.ca?.signal instanceof AbortSignal);
  readers.ca.signal.throwIfAborted();
  assert.equal(typeof processTrace?.readFinalCut, "function");
  assert.equal(typeof interruptOriginalReader, "function");
  assert.equal(typeof collectorRuntime?.hold, "function", "Original collector image witness required");
  for (const launch of [launchCollector, launchWitness, launchScmController]) assert.equal(typeof launch, "function");
  assert.ok(scmSignal instanceof AbortSignal);
  scmSignal.throwIfAborted();
  return binding;
}

function requireAdcsRecoveryRuntime(options) {
  const { scenario, runtime, caExport, originalCaIdentity } = options;
  // Calibration deliberately revokes on any request; it is not a product CA
  // provider. The dedicated runtime must keep the CA role alive across the cut.
  assert.ok(runtime?.productCaReader && runtime.productCaReader === runtime.relayOptions?.readers?.ca,
    "Original AD CS product CA reader required");
  const binding = requireAdcsObservedRuntime(options);
  const { relayOptions: { readers }, retention } = runtime;
  validateStoreControlledCaCampaign(caExport?.campaign ?? {}, scenario);
  assert.deepEqual(caExport.binding, binding, "Original CA export is bound to another AD CS run");
  assert.equal(caExport.campaign.expiresUnixMs, binding.expiresUnixMs, "Original CA export lease differs");
  assert.equal(caExport.auditBinding?.lifetimeId, readers.ca.lifetimeId, "Original CA export and live CA role differ");
  assert.equal(caExport.baselineSha256, readers.ca.baselineSha256, "Original CA audit cursor differs");
  const product = readers.ca.productRecovery;
  assert.equal(product?.scenario, scenario, "Original restricted CA product scenario required");
  assert.equal(typeof product.captureOriginal, "function", "Original restricted CA product exchange required");
  assert.equal(caExport.captureOriginal, product.captureOriginal, "CA export must use the original restricted session");
  for (const field of ["binding", "campaign", "auditBinding", "baselineSha256", "publicKey", "signerSpkiSha256"]) {
    assert.deepEqual(caExport[field], product[field], `Original CA product ${field} changed`);
  }
  const { requestId, csrSha256, spkiSha256, certificateSha256 } = originalCaIdentity ?? {};
  assert.ok(Number.isInteger(requestId) && requestId > 0 && requestId <= 0x7fffffff, "Admitted original RequestId required");
  for (const digest of [csrSha256, spkiSha256]) assert.match(digest, SHA);
  if (scenario === "recover-issued") assert.match(certificateSha256, SHA);
  else assert.equal(certificateSha256, undefined, "The admitted pending request cannot already have a leaf");
  assert.ok(readReviewKey(readers.ca.key).equals(readReviewKey(caExport.publicKey)),
    "Original CA export signer differs from the live CA reader");
  const storeId = sha(readReviewKey(retention.publicKey).export({ type: "spki", format: "der" }));
  assert.equal(caExport.nativeRetention?.storeId, storeId, "AD CS recovery custody differs from original process custody");
  assert.notEqual(caExport.signerSpkiSha256, storeId, "CA export and custody signers must be independent");
  assert.equal(caExport.signerSpkiSha256, sha(readReviewKey(caExport.publicKey).export({ type: "spki", format: "der" })));
  return binding;
}

function assertDisposableMember() {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original disposable Windows member required");
}

async function withAdcsObservedService(options, perform) {
  assertDisposableMember();
  assert.equal(typeof perform, "function");
  const binding = requireAdcsObservedRuntime(options);
  const { scenario, runtime, expectedServiceCommand, installedApp, receiptHold } = options;
  const { selection, relayOptions, processTrace, retention, interruptOriginalReader, launchCollector,
    launchWitness, launchScmController, scmSignal, collectorRuntime } = runtime;
  const { readers, signal } = relayOptions;
  const caLifetime = AbortSignal.any([signal, readers.ca.signal, AbortSignal.timeout(binding.expiresUnixMs - Date.now())]);
  const scm = armStoreScmController({ binding, expectedServiceCommand, preparedOrigin: selection.preparedOrigin,
    launchController: launchScmController, signal: scmSignal });
  const service = { name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
    command: expectedServiceCommand, observationRunId: binding.observationRunId, automaticRecovery: false };
  let relay, media, started, cutAttempted = false, cutVerified = false, released = false;
  try {
    media = armStoreInstalledMediaWitness({ launchWitness, selection, signal, receiptHold: Boolean(receiptHold) });
    assert.equal(relayOptions.beforeStoreReceiptReply, undefined, "Unexpected Store receipt relay override");
    const boundPair = Promise.withResolvers();
    void boundPair.promise.catch(() => {});
    relay = armStoreCollectorCheckpointRelay({ launchCollector, selection, relayOptions: {
      ...relayOptions,
      ...(receiptHold && { beforeStoreReceiptReply: checkpoint => receiptHold.hold(checkpoint, media, boundPair.promise) }),
    } });
    const pids = [scm.processId, media.processId, relay.processId];
    assert.ok(pids.every(pid => Number.isInteger(pid) && pid > 0) && new Set(pids).size === 3,
      "Distinct native member roles required");
    const active = AbortSignal.any([signal, scmSignal, relay.signal, media.signal, processTrace.signal]);
    await beforeAbort(active, () => Promise.all([media.ready, relay.ready, scm.ready, processTrace.ready]));
    let cut;
    {
      await using collector = await collectorRuntime.hold(relay.processId, active);
      started = true;
      await scm.enableAndStart({ binding, service, signal: active });
      cut = await bindAdcsRecoveryLossCut({ scenario, binding, relay, readers, processTrace, media: { ...media, async bind() {
        try {
          const pair = await media.bind();
          boundPair.resolve(pair);
          return pair;
        } catch (error) {
          boundPair.reject(error);
          throw error;
        }
      } }, scm,
        expectedServiceCommand, installedApp, retention, interruptOriginalReader, signal });
      await collector.confirm();
      await collector.release();
    }
    const result = await perform(Object.freeze({ binding, originalHost: cut.originalHost, beforeCut: cut.signal, signal: caLifetime,
      async interruptAtCheckpoint(readHeldCheckpoint) {
        assert.equal(cutAttempted, false, "Original AD CS Store cut is single-use");
        assert.equal(typeof readHeldCheckpoint, "function");
        cutAttempted = true;
        const drained = await cut.interruptAtCheckpoint(readHeldCheckpoint);
        cutVerified = true;
        await scm.release();
        released = true;
        caLifetime.throwIfAborted();
        return drained;
      },
    }));
    assert.ok(cutVerified && released, "Original AD CS recovery returned before verified interruption");
    return result;
  } catch (error) {
    if (!released) {
      relay?.close(error);
      try {
        const cleanup = AbortSignal.timeout(30000);
        if (started && !cutAttempted) await scm.restoreAfterFailure({ binding, service, signal: cleanup });
        await scm.release();
        await beforeAbort(cleanup, () => relay?.exited);
        if (!started) {
          media?.close(error);
          await beforeAbort(cleanup, () => media?.exited);
        }
      } catch (cleanupError) {
        throw new AggregateError([error, cleanupError], "AD CS cut startup failed and original SCM cleanup is unproven");
      }
    }
    throw error;
  }
}

async function withAdcsRecoveryLossCut(options, perform) {
  assertDisposableMember();
  assert.equal(typeof perform, "function");
  requireAdcsRecoveryRuntime(options);
  return withAdcsObservedService(options, original => perform(Object.freeze({ ...original,
    async interruptAtCheckpoint(readHeldCheckpoint, confirmHeldCheckpoint) {
      assert.equal(typeof readHeldCheckpoint, "function");
      assert.equal(typeof confirmHeldCheckpoint, "function");
      const { scenario, caExport, originalCaIdentity } = options;
      let caProof, caBefore;
      const { originalReadback: ignored, ...cut } = await original.interruptAtCheckpoint(async checkpoint => {
        const expected = await readHeldCheckpoint(checkpoint);
        checkpoint.signal.throwIfAborted();
        assert.deepEqual(expected, originalCaIdentity, "Original CA checkpoint differs from recovery admission");
        const openProof = scenario === "approve-pending" ? openRetainedStoreCaPendingProof : openRetainedStoreCaRecoveryProof;
        caProof = openProof({ ...caExport, expected, signal: original.signal });
        caBefore = await beforeAbort(checkpoint.signal, () => caProof.capture("before"));
        await confirmHeldCheckpoint(checkpoint);
      });
      const proof = Object.freeze(cut);
      options.onOriginalDrained?.(proof);
      return Object.freeze({ cut: proof, caBefore, caProof });
    },
  })));
}

async function runAdcsRecoveryLossCut({ readHeldCheckpoint, confirmHeldCheckpoint, ...options }) {
  return withAdcsRecoveryLossCut(options, cut => cut.interruptAtCheckpoint(readHeldCheckpoint, confirmHeldCheckpoint));
}

module.exports = { bindAdcsRecoveryLossCut, runAdcsRecoveryLossCut, requireAdcsRecoveryRuntime, withAdcsRecoveryLossCut,
  requireAdcsObservedRuntime, withAdcsObservedService };
