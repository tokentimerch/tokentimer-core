"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { collectorReviewKeySha256 } = require("./store-collector-review.cjs");
const { readSignedReview, verifyNativeObservations } = require("./store-native-proof-review.cjs");

const CALIBRATION_SCHEMA = "certops-adcs-store-collector-calibration-v1";
const TRIAL_SCHEMA = "certops-adcs-native-store-collector-review-v2";
const DIGEST = /^[a-f0-9]{64}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function readReceipt(envelope, publicKey) {
  assert.deepEqual(Object.keys(envelope).sort(), ["receiptBase64", "signatureBase64"]);
  return readSignedReview({ ...envelope, publicKey });
}

function receiptSha256({ receiptBase64 }) {
  return createHash("sha256").update(Buffer.from(receiptBase64, "base64")).digest("hex");
}

function timestamp(value) {
  assert.match(value, UTC);
  assert.equal(new Date(value).toISOString(), value);
  return Date.parse(value);
}

// The independent reviewer signs only after inspecting the retained originals
// off-host. A collector's own output never certifies its runtime or containment.
function verifyCollectorCalibration({ envelope, submission, collector, collectorPublicKey, nativePublicKey,
  workflowCommit, expiresAt, now = Date.now() }) {
  assert.notEqual(collectorReviewKeySha256(nativePublicKey), collectorReviewKeySha256(collectorPublicKey),
    "Calibration requires an independent reviewer");
  const review = readReceipt(envelope, nativePublicKey);
  assert.deepEqual(Object.keys(review).sort(), ["binding", "observation", "reviewedAt", "schema"]);
  assert.equal(review.schema, CALIBRATION_SCHEMA);
  assert.deepEqual(review.binding, {
    collectorSubmissionSha256: receiptSha256(submission),
    runningCollectorSha256: collector.binarySha256,
    principalSid: "S-1-5-18",
    workflowCommit,
  });
  const { observation } = review;
  assert.deepEqual(Object.keys(observation).sort(), ["armedAt", "continuousUntilLoss", "drainedAt",
    "lossDetectedAt", "originalProcessesDrained", "readBackAt", "records"]);
  assert.equal(observation.continuousUntilLoss, true);
  assert.equal(observation.originalProcessesDrained, true);
  const { records } = observation;
  assert.deepEqual(Object.keys(records).sort(), ["ca", "etw", "lossSignal", "processDrainage", "runtime", "security"]);
  for (const digest of Object.values(records)) assert.match(digest, DIGEST);
  assert.equal(new Set(Object.values(records)).size, 6, "Independent calibration records must be distinct");

  const armed = timestamp(observation.armedAt);
  const loss = timestamp(observation.lossDetectedAt);
  const drained = timestamp(observation.drainedAt);
  const readBack = timestamp(observation.readBackAt);
  const reviewed = timestamp(review.reviewedAt);
  assert.ok(collector.observed <= armed && armed < loss && loss < drained && drained <= readBack &&
    readBack <= reviewed && reviewed <= now && now < Date.parse(expiresAt),
    "Calibration and independent readback must follow the collector submission within the original lease");
  return { sha256: receiptSha256(envelope), reviewed, expiresAt };
}

function verifyCollectorTrialReview({ envelope, calibration, prepared, collectorSha256, nativePublicKey, now = Date.now() }) {
  assert.equal(Date.parse(prepared.expiresAt), Date.parse(calibration.expiresAt), "Trial preparation differs from the calibration lease");
  assert.ok(now < Date.parse(calibration.expiresAt), "Trial review requires the original protected lease");
  const review = readReceipt(envelope, nativePublicKey);
  assert.deepEqual(Object.keys(review).sort(), ["calibrationSha256", "installation", "noIis", "postAcceptance",
    "recoveryCompletion", "replay", "replayCheckpoint", "reviewedAt", "schema"]);
  assert.equal(review.schema, TRIAL_SCHEMA);
  assert.equal(review.calibrationSha256, calibration.sha256);
  const reviewed = timestamp(review.reviewedAt);
  assert.ok(reviewed <= now);
  verifyNativeObservations(review, calibration.reviewed, reviewed);
  const { verifyStoreRecoveryCompletion } = require("./store-recovery-completion.cjs");
  const recoveryCompleted = verifyStoreRecoveryCompletion({ readback: review.recoveryCompletion, prepared,
    collectorSha256, nativePublicKey, postAcceptance: review.postAcceptance, reviewed });
  assert.ok(recoveryCompleted < timestamp(review.replay.committed.observedAt),
    "Post-acceptance recovery must finish before post-commit replay");
  const checkpoint = review.replayCheckpoint;
  assert.deepEqual(Object.keys(checkpoint).sort(), ["acknowledgementFailedAt", "attemptIdentitySha256", "receiptSha256"]);
  assert.match(checkpoint.receiptSha256, DIGEST);
  const { committed, resent, sources } = review.replay;
  assert.equal(checkpoint.attemptIdentitySha256, committed.attemptIdentitySha256);
  assert.ok(!Object.values(sources).includes(checkpoint.receiptSha256), "The checkpoint needs its own readback record");
  const failed = timestamp(checkpoint.acknowledgementFailedAt);
  assert.ok(Date.parse(committed.observedAt) <= failed && failed < Date.parse(resent.observedAt),
    "The acknowledgement must fail after the original commit and before the signed agent resends");
}

module.exports = { verifyCollectorCalibration, verifyCollectorTrialReview };
