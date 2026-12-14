"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");
const { openProofOnlyAdmissionFence, proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");
const { runProtectedAdcsStoreProofOnly } = require("../../tests/e2e/helpers/certops-adcs-proof-only-ingress");
const { verifyProofOnlyQuiescence } = require("../../tests/e2e/helpers/certops-adcs-proof-only-nginx-controller");

const SHA256 = /^[a-f0-9]{64}$/;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function bindProofOnlyController({ ingress, campaign, controlledCa, fixture, readOnlyPool,
  nativeRetention, originalDrainage, drainOriginal }) {
  assert.equal(ingress?.enabled, true, "Protected proof-only controller must be explicitly enabled");
  assert.equal(ingress.controllerConfig, undefined, "The original nginx controller is required");
  assert.equal(ingress.quiesceOriginal, undefined, "Use the original process drainage role");
  assert.equal(typeof drainOriginal, "function", "Original Windows fence and drainage witness required");
  assert.ok(ingress.signal instanceof AbortSignal);
  ingress.signal.throwIfAborted();
  assert.equal(ingress.replay?.workspaceId, fixture.workspaceId);
  assert.deepEqual(ingress.prepared, campaign.prepared, "Original controller preparation changed");
  const nativeKey = readReviewKey(ingress.nativePublicKey);
  const approverKey = readReviewKey(ingress.approvalPublicKey);
  assert.ok(nativeKey.equals(readReviewKey(campaign.nativePublicKey)), "Original native review authority changed");
  assert.ok(!nativeKey.equals(approverKey), "Proof-only ingress and native review authorities must be independent");
  const custodyKey = nativeRetention?.publicKey;
  assert.ok(custodyKey?.type === "public" && custodyKey.asymmetricKeyType === "ed25519",
    "Original proof-only observation custody key required");
  assert.ok(!custodyKey.equals(nativeKey) && !custodyKey.equals(approverKey), "Proof-only observation custody must be independent");
  assert.match(campaign.installedMediaReceiptSha256, SHA256);
  assert.match(controlledCa?.approvedManifestSha256, SHA256);
  const claimFence = Object.freeze({
    databaseSha256: ingress.claimFence?.databaseSha256,
    actorUserId: ingress.claimFence?.actorUserId,
    installedMediaReceiptSha256: campaign.installedMediaReceiptSha256,
    controlledCaManifestSha256: controlledCa.approvedManifestSha256,
    observationCustodySpkiSha256: sha256(custodyKey.export({ format: "der", type: "spki" })),
  });
  assert.deepEqual(ingress.claimFence, claimFence, "Protected ingress approval must bind the original fence and custody");
  assert.ok(readOnlyPool !== fixture.pool, "Independent proof-only database reader required");
  const fence = openProofOnlyAdmissionFence({ binding: claimFence, workspaceId: fixture.workspaceId,
    readOnlyPool, request: fixture.request.bind(fixture) });
  let evidence;
  return {
    verifyAdmissionOpen: fence.verifyOpen,
    readCleanupEvidence: () => evidence,
    ingress: {
      ...ingress, claimFence, verifyClaimFence: fence.verifyClosed,
      async quiesceOriginal(challenge, signal) {
        const fenceReceipt = await fence.close(challenge, signal);
        const claimFenceSha256 = proofOnlyFenceSha256(fenceReceipt);
        // The original Windows role must stop admission and attest its real native drain.
        const envelope = await drainOriginal({ ...challenge, fenceReceipt, claimFenceSha256 }, signal);
        signal.throwIfAborted();
        const quiesced = verifyProofOnlyQuiescence(envelope, {
          ...challenge, preparation: challenge.prepared, nativePublicKey: ingress.nativePublicKey,
        });
        assert.equal(quiesced.claimFenceSha256, claimFenceSha256, "Native quiescence does not bind the committed admission fence");
        assert.match(quiesced.processDrainageReceiptId, SHA256, "Original process drainage receipt required");
        evidence = Object.freeze({
          claimFenceSha256, processDrainageSha256: quiesced.processDrainageSha256,
          processDrainageReceiptId: quiesced.processDrainageReceiptId,
        });
        return envelope;
      },
    },
    originalDrainage,
  };
}

// Called in process by the admitted disposable controller role. No private
// signer keys or credentials are accepted on a command line.
async function runStoreProofOnlyController({ ingress, campaign, controlledCa, fixture, readOnlyPool,
  nativeRetention, withOriginalObserver, originalDrainage, drainOriginal, owned, missingIdentity }) {
  assert.ok(process.platform === "linux" && process.geteuid() === 0 &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original protected disposable Linux controller required");
  const { ingress: configured, verifyAdmissionOpen, readCleanupEvidence } = bindProofOnlyController({
    ingress, campaign, controlledCa, fixture, readOnlyPool, nativeRetention, originalDrainage, drainOriginal,
  });
  const deadline = storeOperationDeadline(Date.parse(configured.prepared.expiresAt));
  const signals = [configured.signal, AbortSignal.timeout(Math.max(1, deadline - Date.now()))];
  if (controlledCa.signal !== undefined) signals.push(controlledCa.signal);
  const signal = AbortSignal.any(signals);
  const result = await runProtectedAdcsStoreProofOnly({
    ingress: { ...configured, signal }, verifyAdmissionOpen, campaign, controlledCa: { ...controlledCa, signal },
    fixture, readOnlyPool, nativeRetention, withOriginalObserver, originalDrainage, owned, missingIdentity,
  });
  const cleanup = readCleanupEvidence();
  assert.ok(cleanup, "No verified proof-only ingress cleanup evidence");
  return { ...result, cleanup };
}

module.exports = { bindProofOnlyController, runStoreProofOnlyController };
