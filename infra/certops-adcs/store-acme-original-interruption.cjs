"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");
const path = require("node:path");
const { verifyPreparedAcmeStoreCommand } = require("../../scripts/certops-acme-store-media-intake.cjs");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { verifyAcmeRetentionAdmission } = require("./store-acme-retention-admission.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { bindOriginalStoreReadback, prepareOriginalStoreDrainage } =
  require("../../tests/e2e/helpers/certops-adcs-store-process-drainage");
const { readAdmittedLifetimes, verifyAcmeOriginalCutDrainage, verifyAcmeFaultBoundary } =
  require("../../tests/e2e/helpers/certops-acme-store-capture-join");
const { PHASES } = require("../../tests/e2e/helpers/certops-acme-store-native-qualification");

const HASH = /^[a-f0-9]{64}$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const ID = /^[a-f0-9]{32}$/;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = pem => sha(readReviewKey(pem).export({ type: "spki", format: "der" }));
const filetime = value => {
  assert.match(value, FILETIME);
  return BigInt("0x" + value);
};

function verifyAcmeInterruptionAdmission({ review, reviewerPublicKey, reviewerSpkiSha256, acmeBinding,
  processBinding, etwPublicKey, drainagePublicKey, sourceLifetimeId, phase, now = Date.now() }) {
  assert.match(reviewerSpkiSha256, HASH);
  assert.equal(spki(reviewerPublicKey), reviewerSpkiSha256);
  const etwSpkiSha256 = spki(etwPublicKey);
  const drainageSpkiSha256 = spki(drainagePublicKey);
  assert.equal(new Set([reviewerSpkiSha256, etwSpkiSha256, drainageSpkiSha256]).size, 3,
    "The ACME reviewer, ETW signer and drainage custodian must be independent");
  for (const field of ["archiveSha256", "preparationSha256", "expiresUnixMs"]) {
    assert.equal(processBinding[field], acmeBinding[field], "ACME interruption is outside the original preparation");
  }
  assert.ok(acmeBinding.createdUnixMs <= now && now < acmeBinding.expiresUnixMs);
  assert.ok(PHASES.includes(phase));
  assert.match(sourceLifetimeId, ID);
  assert.deepEqual(readSignedReview({ ...review, publicKey: reviewerPublicKey }), {
    scope: "certops-acme-store-original-interruption-v1",
    acmeBinding, processBinding, phase, source: "security", sourceLifetimeId, etwSpkiSha256, drainageSpkiSha256,
  }, "The exact ACME interruption and custody roles must be separately admitted");
  return { etwSpkiSha256, drainageSpkiSha256 };
}

// The original reader loss drives shutdown. The lease/ETW signal remains live
// after that loss so the original process handles and cut can still be read.
function createAcmeOriginalInterruption({ retentionAdmission, processBinding, review, reviewerPublicKey,
  reviewerSpkiSha256, etwPublicKey, phase, scm, service, media, etwActor, securityReader, retention, signal }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST === "1", "Original disposable Windows member required");
  signal.throwIfAborted();
  const { binding: acmeBinding, signerPublicKey: drainagePublicKey } = verifyAcmeRetentionAdmission({ ...retentionAdmission, now: Date.now() });
  processBinding = normalizeBinding(processBinding);
  const { processTrace } = etwActor;
  const sourceLifetimeId = securityReader.lifetimeId;
  const pins = verifyAcmeInterruptionAdmission({ review, reviewerPublicKey, reviewerSpkiSha256,
    acmeBinding, processBinding, etwPublicKey, drainagePublicKey, sourceLifetimeId, phase });
  assert.ok(readReviewKey(drainagePublicKey).equals(retention.native.publicKey),
    "Original ACME drainage custody must use the admitted controller key");
  assert.ok(securityReader.signal instanceof AbortSignal && securityReader.signal !== signal &&
    securityReader.signal !== processTrace.signal && securityReader.signal !== media.signal &&
    securityReader.signal !== retention.signal,
  "Original Security loss must be separate from the lease and original process witnesses");
  const remaining = acmeBinding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0, "Original ACME interruption lease expired");
  const lease = AbortSignal.any([signal, processTrace.signal, media.signal, retention.signal,
    AbortSignal.timeout(remaining)]);
  const live = AbortSignal.any([lease, securityReader.signal]);
  const expectedService = Object.freeze({ ...service });
  let running = false, armed = false, attempted = false, pair, anchor;

  async function checkService(attempt, originalHost) {
    const { state, startType, pid, createdFileTime, ...identity } = await beforeAbort(attempt,
      () => scm.readService({ binding: processBinding, service: expectedService, signal: attempt }));
    assert.deepEqual(identity, expectedService, "Original ACME SCM configuration changed");
    assert.deepEqual({ state, startType, pid, createdFileTime }, originalHost ?
      { state: "Running", startType: "Manual", ...originalHost } :
      { state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null },
    "Original ACME service lifecycle differs");
  }

  const cut = {
    async arm() {
      live.throwIfAborted();
      assert.equal(armed, false, "Each qualification phase needs its own original process witnesses");
      [anchor] = await beforeAbort(live, () => Promise.all([processTrace.ready, media.ready, securityReader.ready]));
      await etwActor.bindLossReader(securityReader.identity, {
        signal: AbortSignal.any([live, AbortSignal.timeout(8000)]), readerSignal: securityReader.signal,
      });
      await checkService(live);
      live.throwIfAborted();
      armed = true;
    },
    async bindOriginal(installed) {
      live.throwIfAborted();
      assert.ok(armed && anchor && !pair);
      installed = structuredClone(installed);
      const { host, worker } = readAdmittedLifetimes(installed, acmeBinding);
      const measured = await beforeAbort(live, () => media.bind());
      assert.deepEqual([measured.archiveSha256, measured.observationRunId, measured.hostPid, measured.hostCreatedFileTime,
        measured.workerPid, measured.workerCreatedFileTime], [acmeBinding.archiveSha256, processBinding.observationRunId,
        host.pid, host.createdFileTime, worker.pid, worker.createdFileTime],
      "The original witness handles differ from the admitted installed pair");
      pair = Object.freeze({ installed, host: Object.freeze({ ...host }),
        worker: Object.freeze({ ...worker }) });
      await checkService(live, { pid: host.pid, createdFileTime: host.createdFileTime });
    },
    async interrupt({ dnsName, order, transport, expectedJobId, expectedRequestSha256, originalClaim, readHeldCheckpoint }) {
      live.throwIfAborted();
      assert.ok(pair && !attempted);
      attempted = true;
      const context = { binding: processBinding, service: expectedService, signal: lease };
      const { host, worker, installed } = pair;
      const originalHost = { pid: host.pid, createdFileTime: host.createdFileTime };
      // Validate the refusal and held checkpoint before touching the reader.
      const { journal, store } = await beforeAbort(live, () => readHeldCheckpoint(live));
      const pending = structuredClone({ acmeBinding, phase, dnsName, order, transport, expectedJobId,
        expectedRequestSha256, originalClaim, journal, store });
      const faultStartedFileTime = await beforeAbort(live, () => scm.readNativeFileTime({ ...context, signal: live }));
      assert.ok(filetime(faultStartedFileTime) > filetime(worker.createdFileTime));
      const faultBinding = { memberVmId: acmeBinding.memberVmId, archiveSha256: acmeBinding.archiveSha256,
        expiresUnixMs: acmeBinding.expiresUnixMs };
      verifyAcmeFaultBoundary({ ...pending, drained: { ...faultBinding, interruptionFileTime: faultStartedFileTime } });
      live.throwIfAborted();
      const fault = { source: "security", lifetimeId: sourceLifetimeId, faultStartedFileTime };
      const { lossFileTime, ...interrupted } = await beforeAbort(lease, () =>
        etwActor.interruptOriginalReader({ fault, signal: lease }, () => {
          live.throwIfAborted();
          return securityReader.interrupt();
        }));
      lease.throwIfAborted();
      assert.deepEqual(interrupted, fault);
      assert.ok(filetime(lossFileTime) >= filetime(faultStartedFileTime) && securityReader.signal.aborted,
        "The interrupted original Security reader must withdraw live observation");
      await beforeAbort(lease, () => scm.disableAfterLoss({ ...context, originalHost }));
      const exits = await beforeAbort(lease, () => media.readStopped(lossFileTime));
      let etwFinal;
      const etw = await beforeAbort(lease, () => processTrace.readFinalCut({ ...context, lossFileTime,
        onAuthenticatedReceipt(signedReceipt, windowBytes, expectedNonce) {
          assert.equal(etwFinal, undefined);
          etwFinal = { signedReceipt, windowBytes, expectedNonce };
        } }));
      assert.ok(processTrace.lossSignalReceipt, "Original interruption and signed ETW receipt must be retained");
      const serviceProcess = { pid: host.pid, created: new Date(Number(filetime(host.createdFileTime) / 10000n -
        11644473600000n)).toISOString() };
      const raw = prepareOriginalStoreDrainage({ ...bindOriginalStoreReadback({
        trace: anchor, observationRunId: processBinding.observationRunId, publicKey: drainagePublicKey,
      }), witness: { type: "exits", candidateArchiveSha256: acmeBinding.archiveSha256, captureId: processBinding.captureId,
        observationRunId: processBinding.observationRunId, interruptionFileTime: lossFileTime,
        handles: {
          host: { ...originalHost, image: host.image, exitedFileTime: exits.hostExitFileTime },
          worker: { pid: worker.pid, createdFileTime: worker.createdFileTime, image: worker.image,
            exitedFileTime: exits.workerExitFileTime },
        } }, etw, candidateArchiveSha256: acmeBinding.archiveSha256, captureId: processBinding.captureId, serviceProcess });
      const contentSha256 = sha(raw);
      const flushed = await beforeAbort(lease, () => retention.native.writeAndFlush({
        bytes: Buffer.from(raw), contentSha256, signal: lease,
      }));
      const { receiptId } = flushed;
      assert.match(receiptId, HASH);
      assert.deepEqual(flushed, { receiptId, contentSha256, storeId: pins.drainageSpkiSha256, flushCompleted: true });
      const nonce = randomBytes(32).toString("hex");
      const reopened = await beforeAbort(lease, () => retention.native.readBack({
        receiptId, nonce, maxBytes: raw.length, signal: lease,
      }));
      assert.ok(Buffer.isBuffer(reopened.bytes) && reopened.bytes.equals(raw), "Original drainage bytes were not reopened");
      const drained = verifyAcmeOriginalCutDrainage({ ...pins, acmeBinding, processBinding, installed,
        etwAnchor: anchor, etwFinal, etwPublicKey, drainagePublicKey, signal: lease,
        drainage: { raw: reopened.bytes, signature: reopened.signature, evidenceSha256: contentSha256, receiptId, nonce } });
      verifyAcmeFaultBoundary({ ...pending, drained });
      await checkService(lease);
      await media.release();
      signal.throwIfAborted();
      return Object.freeze({ ...drained, receiptId, lossSignalReceipt: processTrace.lossSignalReceipt });
    },
  };
  return Object.freeze({
    async run({ startOriginalService, readRefusal }) {
      assert.equal(typeof startOriginalService, "function");
      assert.equal(typeof readRefusal, "function");
      assert.equal(running, false, "Each ACME interruption is single-use");
      running = true;
      await cut.arm();
      live.throwIfAborted();
      try {
        await cut.bindOriginal(await startOriginalService(live));
        return await cut.interrupt(await beforeAbort(live, () => readRefusal(live)));
      } catch (failure) {
        // A fallback SCM stop is cleanup only, never evidence of a native drain.
        const cleanup = AbortSignal.timeout(30000);
        const originalHost = pair && { pid: pair.host.pid, createdFileTime: pair.host.createdFileTime };
        try {
          await beforeAbort(cleanup, () => scm.restoreAfterFailure({
            binding: processBinding, service: expectedService, signal: cleanup, originalHost,
          }));
          await checkService(cleanup);
        } catch (restoreFailure) {
          throw new AggregateError([failure, restoreFailure], "ACME interruption failed and original service cleanup is unproven");
        }
        throw failure;
      }
    },
  });
}

// One phase per admission. The member runner owns the action, isolation and
// cleanup. The stage and the original transports provide the readbacks.
async function runStagedAcmeInterruptionPilot({ openOriginalPhase, ...staging }) {
  const { withAcmeStagedMemberPebble } = require("./store-acme-staged-pebble.cjs");
  const { bindAcmeStorePhaseObservation } = require("../../tests/e2e/helpers/certops-acme-store-transports");
  assert.equal(typeof openOriginalPhase, "function");
  return withAcmeStagedMemberPebble(staging, async (pebble, signal, startup, retention, readInstalled) => {
    await using phase = await openOriginalPhase({ pebble, startup, signal });
    assert.equal(typeof phase?.[Symbol.asyncDispose], "function", "Original ACME phase needs owned failure cleanup");
    const { scm } = phase.roles;
    const service = Object.freeze({ ...phase.roles.service });
    const binding = normalizeBinding(phase.roles.processBinding);
    const { preparedOrigin, root, config } = phase.installed;
    verifyPreparedAcmeStoreCommand(service.command, root, preparedOrigin);
    assert.ok(path.isAbsolute(config), "Original state path required");
    assert.notEqual(phase.isolation?.signal, signal, "Original CA isolation needs a separate loss signal");
    assert.equal(typeof scm.enableAndStart, "function", "Original SCM start actor required");
    assert.equal(typeof phase.readRefusal, "function", "Original ACME action and held checkpoint provider required");
    const observer = bindAcmeStorePhaseObservation({ transports: phase.transports, phase: phase.roles.phase,
      fixture: pebble, isolation: phase.isolation, preparedOrigin });
    const active = AbortSignal.any([signal, observer.signal]);
    const interruption = createAcmeOriginalInterruption({ ...phase.roles, processBinding: binding, service,
      retentionAdmission: staging.admission, retention, signal: active });
    await beforeAbort(active, () => observer.start(active));
    const drainage = await interruption.run({
      async startOriginalService(attempt) {
        await scm.enableAndStart({ binding, service, signal: attempt });
        attempt.throwIfAborted();
        return readInstalled({ root, config, prepared: { preparedOrigin, observationRunId: binding.observationRunId } });
      },
      async readRefusal(attempt) {
        const { expectedJobId, expectedRequestSha256, readHeldCheckpoint } = await phase.readRefusal(attempt);
        return { expectedJobId, expectedRequestSha256, readHeldCheckpoint, ...await observer.readRefusal(attempt) };
      },
    });
    await beforeAbort(active, () => observer.checkAfterCut(active));
    active.throwIfAborted();
    return { scope: "acme-store-original-interruption-pilot", drainage, qualificationPassed: false };
  });
}

module.exports = { createAcmeOriginalInterruption, runStagedAcmeInterruptionPilot, verifyAcmeInterruptionAdmission };
