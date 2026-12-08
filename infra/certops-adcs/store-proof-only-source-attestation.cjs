"use strict";

const assert = require("node:assert/strict");
const { verify } = require("node:crypto");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");

const SOURCES = new Set(["ca", "cng", "etw", "security"]);
const HOST_OPERATIONS = Object.freeze(["health", "claim", "native", "cng-create", "ca-submit",
  "ca-retrieve", "store-accept", "store-cleanup", "store-receipt"]);
const FORBIDDEN_EFFECTS = Object.freeze({
  caRetrievals: Object.freeze(["ca-retrieve"]),
  keyCreations: Object.freeze(["cng-create"]),
  certificateAccepts: Object.freeze(["store-accept"]),
  storeMutations: Object.freeze(["store-cleanup", "store-receipt"]),
  bindingMutations: Object.freeze([]),
});
const BINDING_SCHEMA = "certops-adcs-proof-only-operation-binding-v1";
const SHA = /^[a-f0-9]{64}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function isoMillis(value) {
  assert.match(value, ISO);
  const millis = Date.parse(value);
  assert.ok(Number.isFinite(millis) && new Date(millis).toISOString() === value);
  return millis;
}

// Each native source signs only cuts it actually produced and verified.
// Coordinator inputs supply the replay window and checkpoint selectors, never
// observed operations or forbidden-effect dispositions.
function createProofOnlySourceRecorder({ source, signCut, sourceKey }) {
  assert.ok(SOURCES.has(source), "Unsupported proof-only native source");
  assert.equal(typeof signCut, "function");
  const key = typeof sourceKey === "string" ? readReviewKey(sourceKey) : sourceKey;
  assert.ok(key?.type === "public" && key.asymmetricKeyType === "ed25519", "Approved Ed25519 source public key required");
  const cuts = new Map();

  function recordCut({ sequence, challenge, evidenceSha256, observedAt, observedOperation, observedEffects }) {
    assert.ok(Number.isSafeInteger(sequence) && sequence > 0);
    assert.equal(cuts.has(sequence), false, "Duplicate native source cut sequence");
    assert.match(challenge, SHA);
    assert.match(evidenceSha256, SHA);
    assert.equal(typeof observedAt, "string", "Proof-only observation timestamp is required");
    isoMillis(observedAt);
    let operation = "unknown";
    if (observedOperation !== undefined && observedOperation !== null) {
      assert.ok(typeof observedOperation === "string" && HOST_OPERATIONS.includes(observedOperation),
        "Unsupported proof-only Windows host operation");
      operation = observedOperation;
    }
    const effects = {};
    if (observedEffects !== undefined) {
      assert.ok(observedEffects && typeof observedEffects === "object" && !Array.isArray(observedEffects),
        "Proof-only effect observations must be a record");
      for (const [name, count] of Object.entries(observedEffects)) {
        assert.ok(Object.hasOwn(FORBIDDEN_EFFECTS, name), "Unknown proof-only effect observation");
        if (count === undefined || count === null) continue;
        assert.ok(Number.isSafeInteger(count) && count >= 0);
        effects[name] = count;
      }
    }
    if (operation !== "unknown") {
      for (const [name, names] of Object.entries(FORBIDDEN_EFFECTS)) {
        if (names.includes(operation) && Object.hasOwn(effects, name)) {
          assert.ok(effects[name] >= 1, "Proof-only forbidden effect contradicts the observed operation");
        }
      }
    }
    cuts.set(sequence, Object.freeze({
      sequence, challenge, evidenceSha256, observedAt, observedOperation: operation,
      observedEffects: Object.freeze(effects),
    }));
  }

  async function attestOperationWindow(request, { signal } = {}) {
    assert.deepEqual(Object.keys(request ?? {}).sort(),
      ["armedAt", "checkpoints", "completedAt", "observationSha256", "replaySha256", "source"]);
    assert.equal(request.source, source);
    const armedMillis = isoMillis(request.armedAt);
    const completedMillis = isoMillis(request.completedAt);
    assert.ok(armedMillis < completedMillis, "Proof-only operation binding is not authenticated to the replay window");
    assert.match(request.observationSha256, SHA);
    assert.match(request.replaySha256, SHA);
    const { checkpoints } = request;
    assert.ok(Array.isArray(checkpoints) && checkpoints.length >= 2);
    const recordedCuts = [];
    const operations = [];
    let previousObservedMillis;
    for (const [index, checkpoint] of checkpoints.entries()) {
      assert.deepEqual(Object.keys(checkpoint ?? {}).sort(), ["challenge", "retainedSha256", "sequence"]);
      assert.match(checkpoint.retainedSha256, SHA);
      const recorded = cuts.get(checkpoint.sequence);
      assert.ok(recorded, "Requested proof-only checkpoint was not produced by this native source");
      assert.equal(recorded.challenge, checkpoint.challenge, "Requested proof-only checkpoint challenge differs");
      if (index > 0) {
        assert.equal(recorded.sequence, recordedCuts[index - 1].sequence + 1, "Proof-only checkpoint sequence has a gap");
      }
      const observedAt = recorded.observedAt;
      const observedMillis = isoMillis(observedAt);
      if (index === 0) {
        assert.ok(observedMillis <= armedMillis, "Opening proof-only cut did not bracket the replay start");
      } else if (index === checkpoints.length - 1) {
        assert.ok(observedMillis >= completedMillis, "Closing proof-only cut did not bracket the replay end");
      } else {
        assert.ok(observedMillis >= armedMillis && observedMillis <= completedMillis,
          "Proof-only operation is outside the replay window");
      }
      if (previousObservedMillis !== undefined) {
        assert.ok(observedMillis >= previousObservedMillis, "Proof-only operation timestamp regressed");
      }
      previousObservedMillis = observedMillis;
      recordedCuts.push(recorded);
      operations.push({
        sequence: recorded.sequence,
        challenge: recorded.challenge,
        retainedSha256: checkpoint.retainedSha256,
        operation: recorded.observedOperation,
        observedAt,
      });
    }
    const effects = Object.fromEntries(Object.entries(FORBIDDEN_EFFECTS).map(([name, names]) => {
      const opCount = names.length ? operations.filter(item => names.includes(item.operation)).length : 0;
      const observedCounts = recordedCuts.map(cut => cut.observedEffects[name]);
      const allObserved = observedCounts.every(count => Number.isSafeInteger(count) && count >= 0);
      const directPositive = observedCounts.reduce(
        (sum, count) => sum + (Number.isSafeInteger(count) && count > 0 ? count : 0),
        0
      );
      if (opCount > 0 || directPositive > 0) {
        return [name, { disposition: "observed", count: Math.max(opCount, directPositive) }];
      }
      if (allObserved) {
        return [name, { disposition: "absent", count: 0 }];
      }
      return [name, { disposition: "unknown", count: null }];
    }));
    const receipt = Buffer.from(JSON.stringify({
      schema: BINDING_SCHEMA,
      source,
      armedAt: request.armedAt,
      completedAt: request.completedAt,
      observationSha256: request.observationSha256,
      replaySha256: request.replaySha256,
      operations,
      effects,
    }));
    const signature = signal
      ? await beforeAbort(signal, () => signCut(Buffer.from(receipt), { signal }))
      : await signCut(Buffer.from(receipt));
    assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, receipt, key, signature),
      "Proof-only operation binding signer differs from the approved native source");
    return { receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") };
  }

  return Object.freeze({ recordCut, attestOperationWindow });
}

module.exports = { createProofOnlySourceRecorder };
