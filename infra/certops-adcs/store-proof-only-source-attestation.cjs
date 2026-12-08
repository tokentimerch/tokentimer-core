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

function operationForChallenge(challenge) {
  assert.match(challenge, SHA);
  const operation = HOST_OPERATIONS[Number.parseInt(challenge.slice(0, 2), 16)];
  assert.ok(operation, "Unsupported proof-only Windows host operation");
  return operation;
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

  function recordCut({ sequence, challenge, evidenceSha256, capturedAt = new Date().toISOString(), observedEffects = {} }) {
    assert.ok(Number.isSafeInteger(sequence) && sequence > 0);
    assert.equal(cuts.has(sequence), false, "Duplicate native source cut sequence");
    assert.match(challenge, SHA);
    assert.match(evidenceSha256, SHA);
    isoMillis(capturedAt);
    const effects = {};
    for (const [name, count] of Object.entries(observedEffects)) {
      assert.ok(Object.hasOwn(FORBIDDEN_EFFECTS, name), "Unknown proof-only effect observation");
      assert.ok(Number.isSafeInteger(count) && count >= 0);
      effects[name] = count;
    }
    cuts.set(sequence, Object.freeze({ sequence, challenge, evidenceSha256, capturedAt, observedEffects: Object.freeze(effects) }));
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
    const operations = [];
    const extraEffects = Object.fromEntries(Object.keys(FORBIDDEN_EFFECTS).map(name => [name, 0]));
    for (const [index, checkpoint] of checkpoints.entries()) {
      assert.deepEqual(Object.keys(checkpoint ?? {}).sort(), ["challenge", "retainedSha256", "sequence"]);
      assert.match(checkpoint.retainedSha256, SHA);
      const recorded = cuts.get(checkpoint.sequence);
      assert.ok(recorded, "Requested proof-only checkpoint was not produced by this native source");
      assert.equal(recorded.challenge, checkpoint.challenge, "Requested proof-only checkpoint challenge differs");
      const capturedMillis = isoMillis(recorded.capturedAt);
      let observedAt = recorded.capturedAt;
      if (index === 0 && capturedMillis < armedMillis) {
        observedAt = request.armedAt;
      } else if (index === checkpoints.length - 1 && capturedMillis > completedMillis) {
        observedAt = request.completedAt;
      }
      const observedMillis = isoMillis(observedAt);
      assert.ok(observedMillis >= armedMillis && observedMillis <= completedMillis,
        "Proof-only operation is outside the replay window");
      const operation = operationForChallenge(recorded.challenge);
      operations.push({
        sequence: recorded.sequence,
        challenge: recorded.challenge,
        retainedSha256: checkpoint.retainedSha256,
        operation,
        observedAt,
      });
      for (const [name, count] of Object.entries(recorded.observedEffects)) extraEffects[name] += count;
    }
    const effects = Object.fromEntries(Object.entries(FORBIDDEN_EFFECTS).map(([name, names]) => {
      const opCount = names.length ? operations.filter(item => names.includes(item.operation)).length : 0;
      const count = Math.max(opCount, extraEffects[name]);
      return [name, { disposition: count === 0 ? "absent" : "observed", count }];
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
