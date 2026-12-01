"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, verify } = require("node:crypto");

const EXACT_SOURCE = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const SHA256 = /^[a-f0-9]{64}$/;
const TIMES = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

function fromBase64(value, maxBytes) {
  assert.ok(typeof value === "string" && value.length > 0 && value.length <= Math.ceil(maxBytes / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.equal(bytes.toString("base64"), value, "Expected canonical base64");
  assert.ok(bytes.length <= maxBytes);
  return bytes;
}

function checkKeys(value, keys) {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}

function checkSources(sources) {
  const expected = ["ca", "controller", "member"];
  checkKeys(sources, expected);
  for (const digest of Object.values(sources)) assert.match(digest, SHA256);
  assert.equal(new Set(Object.values(sources)).size, expected.length, "Independent sources require distinct records");
}

function checkTime(value, created, now) {
  assert.match(value, TIMES);
  assert.equal(new Date(value).toISOString(), value);
  const observed = Date.parse(value);
  assert.ok(created <= observed && observed <= now);
}

function checkSameSnapshots(before, after, fields) {
  for (const [field, validate] of Object.entries(fields)) {
    validate(before[field]);
    assert.equal(after[field], before[field], "Observation changed " + field);
  }
}

const digest = value => assert.match(value, SHA256);
const once = value => assert.equal(value, 1);
const nonemptyCount = value => assert.ok(Number.isSafeInteger(value) && value > 0);

const recoveryFields = {
  requestIdentitySha256: digest, csrSha256: digest, certificateSha256: digest,
  namedKeyIdentitySha256: digest, commonCsrLeafKeySpkiSha256: digest, caRequests: once, namedKeys: once, nativeAccepts: once,
};
const replayFields = {
  attemptIdentitySha256: digest, evidenceBatchSha256: digest, resultSha256: digest,
  evidenceRows: nonemptyCount, caRequests: once, namedKeys: once, promotions: once,
};

function readReviewKey(publicKey) {
  assert.match(publicKey, /^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/);
  const key = createPublicKey(publicKey);
  assert.equal(key.asymmetricKeyType, "ed25519");
  return key;
}

function readSignedReview({ receiptBase64, signatureBase64, publicKey }) {
  const receipt = fromBase64(receiptBase64, 8192);
  const signature = fromBase64(signatureBase64, 64);
  assert.equal(signature.length, 64);
  const key = readReviewKey(publicKey);
  assert.ok(verify(null, receipt, key, signature), "Untrusted Store review receipt");
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(receipt));
}

function verifyNativeReview({ prepared, now = Date.now(), ...signedReview }) {
  const review = readSignedReview(signedReview);
  checkKeys(review, ["schema", "preparation", "installation", "noIis", "postAcceptance", "replay"]);
  assert.equal(review.schema, "certops-adcs-native-store-review-v1");
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.equal(prepared.mediaSource, EXACT_SOURCE);
  assert.equal(prepared.controller?.sourceCommit, EXACT_SOURCE);
  assert.deepEqual(review.preparation, {
    runId: prepared.prepareRunId,
    attempt: prepared.prepareAttempt,
    workflowCommit: prepared.prepareWorkflowSha,
    sourceCommit: EXACT_SOURCE,
    memberVmIdSha256: createHash("sha256").update(prepared.memberVmId).digest("hex"),
    registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest,
    mediaReceiptSha256: prepared.custodyDigest,
  });
  const expires = Date.parse(prepared.expiresAt);
  const created = expires - 4 * 60 * 60 * 1000;
  assert.ok(created <= now && now < expires, "Review requires the original protected lease");
  verifyNativeObservations(review, created, now);
}

function verifyNativeObservations(review, created, now) {
  assert.equal(review.noIis, true);

  const { installation } = review;
  checkKeys(installation, ["custodyBytesMatched", "installedInventorySha256", "installReadbackSha256"]);
  assert.equal(installation.custodyBytesMatched, true);
  digest(installation.installedInventorySha256);
  digest(installation.installReadbackSha256);

  const { postAcceptance, replay } = review;
  const recoveryFacts = ["localSystem", "observedBeforeInitialFinalization", "continuousObservation",
    "originalProcessesDrained", "namedMachineKeyRetained", "nonExportable", "personalMachineStore"];
  checkKeys(postAcceptance, ["sources", "installedInventorySha256", "observedAt",
    "accepted", "recovered", "registrations", "promotions", ...recoveryFacts]);
  checkSources(postAcceptance.sources);
  assert.equal(postAcceptance.installedInventorySha256, installation.installedInventorySha256);
  for (const field of recoveryFacts) assert.equal(postAcceptance[field], true);
  checkTime(postAcceptance.observedAt, created, now);
  for (const snapshot of [postAcceptance.accepted, postAcceptance.recovered]) {
    checkKeys(snapshot, Object.keys(recoveryFields));
  }
  checkSameSnapshots(postAcceptance.accepted, postAcceptance.recovered, recoveryFields);
  once(postAcceptance.registrations);
  once(postAcceptance.promotions);

  checkKeys(replay, ["sources", "installedInventorySha256", "originalSignedAgentResent",
    "resultDuplicate", "evidenceDuplicate", "committed", "resent"]);
  checkSources(replay.sources);
  assert.equal(replay.installedInventorySha256, installation.installedInventorySha256);
  assert.equal(replay.originalSignedAgentResent, true);
  assert.equal(replay.resultDuplicate, true);
  assert.equal(replay.evidenceDuplicate, true);
  const { committed, resent } = replay;
  for (const snapshot of [committed, resent]) {
    checkKeys(snapshot, ["observedAt", ...Object.keys(replayFields)]);
    checkTime(snapshot.observedAt, created, now);
  }
  assert.ok(committed.observedAt < resent.observedAt, "Commit must precede the observed resend");
  checkSameSnapshots(committed, resent, replayFields);
}

module.exports = { readReviewKey, readSignedReview, verifyNativeReview, verifyNativeObservations };
