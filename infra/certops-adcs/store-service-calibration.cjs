"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const path = require("node:path").win32;
const { armStoreCollectorCheckpointRelay, beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { armStoreInstalledMediaWitness } = require("./store-installed-media-witness.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { bindOriginalStoreReadback, prepareOriginalStoreDrainage, readVerifiedOriginalStoreDrainage } =
  require("../../tests/e2e/helpers/certops-adcs-store-process-drainage");

const SHA256 = /^[a-f0-9]{64}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const EPOCH_FILETIME_MS = 11644473600000n;

function requireService(snapshot, expected, runningHost) {
  const { state, startType, pid, createdFileTime, ...identity } = snapshot;
  assert.deepEqual(identity, expected, "SCM configuration or original Store run changed");
  if (runningHost) {
    assert.deepEqual({ state, startType, pid, createdFileTime },
      { state: "Running", startType: "Manual", ...runningHost }, "SCM is not running the original observed host");
  } else {
    assert.deepEqual({ state, startType, pid, createdFileTime },
      { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null },
      "The prepared Store service must be stopped and disabled");
  }
}

// Protected runner entry point for an installed-service calibration without
// issuance. The runner authenticates both child executables, owns the SCM
// operations for this preparation, and supplies the original live trace and
// separate off-host retention. The product qualification guards are separate.
async function calibrateInstalledStoreService({ selection, relayOptions, launchCollector, launchWitness,
  expectedServiceCommand, installedApp, control, processTrace, retention, lossSource, collectorRuntime }) {
  const binding = normalizeBinding(relayOptions.binding);
  const { archiveSha256: candidateArchiveSha256, captureId, observationRunId } = binding;
  assert.match(installedApp, /^[A-Za-z]:\\/);
  assert.equal(path.normalize(installedApp), installedApp);
  assert.ok(typeof expectedServiceCommand === "string" && expectedServiceCommand.length > 0);
  assert.ok(lossSource === "cng" || lossSource === "security", "Calibration keeps the original CA and ETW observations live");
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original Store calibration lease required");
  const lease = AbortSignal.any([relayOptions.signal, AbortSignal.timeout(remaining)]);
  // The trace signal reports unexpected coverage loss. A verified final cut
  // can subsequently close the original native trace.
  const lifetime = AbortSignal.any([lease, processTrace.signal]);
  const { signal: lossSignal, lifetimeId: lossLifetimeId } = relayOptions.readers[lossSource];
  lifetime.throwIfAborted();
  lossSignal.throwIfAborted();
  const retainedKey = readReviewKey(retention.publicKey);
  for (const pem of [relayOptions.reviewerPublicKey, ...Object.values(relayOptions.readers).map(reader => reader.key)]) {
    assert.ok(!retainedKey.equals(readReviewKey(pem)), "Drainage readback uses a separate custody authority");
  }
  const expected = Object.freeze({ name: "TokenTimerAgent", account: "LocalSystem", serviceType: "OwnProcess",
    command: expectedServiceCommand, observationRunId, automaticRecovery: false });
  const context = Object.freeze({ binding, service: expected, signal: lifetime });
  const trace = await beforeAbort(lifetime, () => processTrace.ready);
  const readback = bindOriginalStoreReadback({ trace, observationRunId, publicKey: retention.publicKey });
  requireService(await beforeAbort(lifetime, () => control.readService(context)), expected);
  assert.equal(await beforeAbort(lifetime, () => control.verifyIssuanceDisabled({ ...context, phase: "before" })), true);

  let media, relay, originalHost, startupAttempted = false;
  try {
    media = armStoreInstalledMediaWitness({ launchWitness, selection, signal: lease });
    const live = AbortSignal.any([lifetime, media.signal]);
    relay = armStoreCollectorCheckpointRelay({ launchCollector, selection, relayOptions: { ...relayOptions, signal: live } });
    assert.ok(media.processId && relay.processId && media.processId !== relay.processId,
      "The collector and installed media witness must be distinct original processes");
    void relay.firstCheckpoint.then(host => { originalHost = host; }).catch(() => {});
    await beforeAbort(relay.signal, () => Promise.all([media.ready, relay.ready]));
    await using collectorProcess = collectorRuntime && await collectorRuntime.hold(relay.processId, relay.signal);
    requireService(await beforeAbort(relay.signal, () => control.readService({ ...context, signal: relay.signal })), expected);
    relay.signal.throwIfAborted();
    startupAttempted = true;
    // The native SCM adapter rechecks the exact disabled service under the
    // same control operation and settles the start before it returns.
    await control.enableAndStart({ ...context, signal: relay.signal });
    relay.signal.throwIfAborted();
    const pair = await beforeAbort(relay.signal, () => media.bind());
    originalHost = await beforeAbort(relay.signal, () => relay.firstCheckpoint);
    assert.deepEqual(originalHost, { pid: pair.hostPid, createdFileTime: pair.hostCreatedFileTime },
      "The SCM host differs from the collector's first verified client");
    requireService(await beforeAbort(relay.signal, () => control.readService({ ...context, signal: relay.signal })),
      expected, originalHost);
    const runtimeTranscript = collectorProcess && await beforeAbort(relay.signal, () => relay.firstTranscript);
    await collectorProcess?.confirm();
    await collectorProcess?.release();

    const faultStartedFileTime = await beforeAbort(relay.signal, () => control.readNativeFileTime({ ...context, signal: relay.signal }));
    assert.match(faultStartedFileTime, FILETIME);
    assert.ok(BigInt("0x" + faultStartedFileTime) > BigInt("0x" + pair.workerCreatedFileTime));
    relay.signal.throwIfAborted();
    const fault = Object.freeze({ source: lossSource, lifetimeId: lossLifetimeId, faultStartedFileTime });
    const interrupted = await beforeAbort(lifetime, () => {
      relay.signal.throwIfAborted();
      return control.interruptOriginalReader({ ...context, fault });
    });
    const { lossFileTime, ...interruption } = interrupted;
    assert.deepEqual(interruption, fault, "The original protected interruption receipt differs");
    assert.match(lossFileTime, FILETIME);
    assert.ok(BigInt("0x" + lossFileTime) >= BigInt("0x" + faultStartedFileTime),
      "Native reader loss preceded the intended interruption");
    assert.ok(lossSignal.aborted && relay.signal.aborted && relay.signal.reason === lossSignal.reason,
      "The selected original reader must withdraw the live observation");
    await beforeAbort(lifetime, () => relay.exited);

    // Disable restart after revocation. The normal path never sends an SCM
    // stop, since that would confound proof of shutdown driven by source loss.
    await control.disableAfterLoss({ ...context, originalHost });
    const exits = await media.readStopped(lossFileTime);
    const etw = await beforeAbort(lifetime, () => processTrace.readFinalCut({ ...context, lossFileTime }));
    const serviceProcess = { pid: originalHost.pid,
      created: new Date(Number(BigInt("0x" + originalHost.createdFileTime) / 10000n - EPOCH_FILETIME_MS)).toISOString() };
    const witness = { type: "exits", candidateArchiveSha256, captureId, observationRunId, interruptionFileTime: lossFileTime, handles: {
      host: { ...originalHost, exitedFileTime: exits.hostExitFileTime, image: path.join(installedApp, "bin", "tokentimer-agent-host-amd64.exe") },
      worker: { pid: pair.workerPid, createdFileTime: pair.workerCreatedFileTime,
        exitedFileTime: exits.workerExitFileTime, image: path.join(installedApp, "runtime", "amd64", "node.exe") },
    } };
    const proofBinding = { ...readback, candidateArchiveSha256, captureId, serviceProcess };
    const raw = prepareOriginalStoreDrainage({ witness, etw, ...proofBinding });
    const evidenceSha256 = createHash("sha256").update(raw).digest("hex");
    const receiptId = await beforeAbort(lifetime, () => retention.writeAndFlush(Buffer.from(raw), { signal: lifetime }));
    assert.match(receiptId, SHA256);
    const retained = await beforeAbort(lifetime, () => retention.readBack(receiptId, { signal: lifetime }));
    assert.ok(Buffer.isBuffer(retained.bytes) && retained.bytes.equals(raw), "Original drainage bytes were not reopened");
    const reopened = readVerifiedOriginalStoreDrainage({
      raw: retained.bytes, signature: retained.signature, evidenceSha256, ...proofBinding,
    });
    assert.deepEqual({ pid: reopened.host.pid, createdFileTime: reopened.host.createdFileTime }, originalHost,
      "Signed drainage identifies another SCM host lifetime");
    assert.deepEqual({ pid: reopened.worker.pid, createdFileTime: reopened.worker.createdFileTime },
      { pid: pair.workerPid, createdFileTime: pair.workerCreatedFileTime },
      "Signed drainage identifies another agent worker lifetime");
    lifetime.throwIfAborted();
    const drainageVerifiedAt = Date.now();
    let nativeReceiptRefs;
    if (collectorRuntime) {
      const lossSignal = processTrace.lossSignalReceipt;
      assert.ok(lossSignal && runtimeTranscript, "Original loss and runtime evidence required");
      const runtime = await collectorRuntime.retain(runtimeTranscript, lifetime);
      assert.ok(runtime, "Original collector runtime receipt required");
      nativeReceiptRefs = Object.freeze({ lossSignal, runtime });
    }
    let nativeObservationReadback;
    const etwReader = relayOptions.readers.etw;
    if (nativeReceiptRefs && Object.hasOwn(etwReader, "startupReceipt")) {
      const etwStartup = etwReader.startupReceipt;
      assert.ok(etwStartup, "Independently reopened original ETW startup is required");
      const lossDetectedUnixMs = Number(BigInt("0x" + lossFileTime) / 10000n - EPOCH_FILETIME_MS);
      assert.ok(lossDetectedUnixMs < drainageVerifiedAt && drainageVerifiedAt < binding.expiresUnixMs,
        "Drainage verification must follow the original loss within its lease");
      nativeObservationReadback = Object.freeze({ etwStartup, lossDetectedUnixMs,
        drainageVerifiedUnixMs: drainageVerifiedAt });
    }
    requireService(await beforeAbort(lifetime, () => control.readService(context)), expected);
    assert.equal(await beforeAbort(lifetime, () => control.verifyIssuanceDisabled({ ...context, phase: "after" })), true);
    await media.release();
    return Object.freeze({ scope: "store-service-loss-drainage", binding, sourceLost: lossSource, originalHost, receiptId, evidenceSha256,
      ...(nativeReceiptRefs && { nativeReceiptRefs }), ...(nativeObservationReadback && { nativeObservationReadback }) });
  } catch (failure) {
    relay?.close(failure);
    const cleanup = AbortSignal.timeout(30000);
    try {
      if (startupAttempted) {
        // A fallback stop belongs only to failed calibration. The protected
        // control must refuse a changed configuration or a different owner.
        const restore = { ...context, originalHost, signal: cleanup };
        await control.restoreAfterFailure(restore);
        requireService(await beforeAbort(cleanup, () => control.readService(restore)), expected);
      }
      media?.close(failure);
      await beforeAbort(cleanup, () => Promise.all([relay?.exited, media?.exited]));
    } catch (cleanupFailure) {
      throw new AggregateError([failure, cleanupFailure], "Calibration failed and original service cleanup is unproven");
    }
    throw failure;
  }
}

module.exports = { calibrateInstalledStoreService };
