"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { verifyNativeReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const digest = value => value.repeat(64);
const source = "64cbed03a2b6186f40f5da4373e1b6e1920b8076";
const now = Date.parse("2026-11-29T07:03:30.000Z");
const prepared = {
  scope: "store-preparation-inputs-only",
  mediaSource: source,
  controller: { sourceCommit: source },
  prepareRunId: "42",
  prepareAttempt: "1",
  prepareWorkflowSha: "a".repeat(40),
  memberVmId: "11111111-1111-1111-1111-111111111111",
  registrationDigest: digest("a"),
  preparationDigest: digest("b"),
  custodyDigest: digest("c"),
  expiresAt: "2026-11-29T08:03:30.000Z",
};

function summary() {
  const sources = { ca: digest("d"), controller: digest("e"), member: digest("f") };
  const installedInventorySha256 = digest("0");
  const accepted = {
    requestIdentitySha256: digest("1"), csrSha256: digest("2"), certificateSha256: digest("3"),
    namedKeyIdentitySha256: digest("4"), commonCsrLeafKeySpkiSha256: digest("5"),
    caRequests: 1, namedKeys: 1, nativeAccepts: 1,
  };
  const committed = {
    observedAt: "2026-11-29T06:00:00.000Z",
    attemptIdentitySha256: digest("3"), evidenceBatchSha256: digest("4"), resultSha256: digest("5"),
    evidenceRows: 2, caRequests: 1, namedKeys: 1, promotions: 1,
  };
  return {
    schema: "certops-adcs-native-store-review-v1",
    preparation: {
      runId: "42", attempt: "1", workflowCommit: "a".repeat(40), sourceCommit: source,
      memberVmIdSha256: createHash("sha256").update(prepared.memberVmId).digest("hex"),
      registrationSha256: digest("a"), preparationSha256: digest("b"), mediaReceiptSha256: digest("c"),
    },
    installation: { custodyBytesMatched: true, installedInventorySha256, installReadbackSha256: digest("6") },
    noIis: true,
    postAcceptance: {
      sources, installedInventorySha256, observedBeforeInitialFinalization: true, continuousObservation: true,
      localSystem: true, originalProcessesDrained: true, namedMachineKeyRetained: true,
      nonExportable: true, personalMachineStore: true,
      observedAt: "2026-11-29T05:30:00.000Z",
      accepted, recovered: { ...accepted }, registrations: 1, promotions: 1,
    },
    replay: {
      sources: { ...sources }, installedInventorySha256,
      originalSignedAgentResent: true, resultDuplicate: true, evidenceDuplicate: true,
      committed, resent: { ...committed, observedAt: "2026-11-29T06:00:01.000Z" },
    },
  };
}

function signed(receipt = summary()) {
  const bytes = Buffer.from(JSON.stringify(receipt));
  return {
    receiptBase64: bytes.toString("base64"),
    signatureBase64: sign(null, bytes, privateKey).toString("base64"),
    publicKey: publicKey.export({ format: "pem", type: "spki" }), prepared, now,
  };
}

test("accepts both observations in a custodian-signed summary bound to the exact prepared candidate", () => {
  assert.doesNotThrow(() => verifyNativeReview(signed()));
});

test("rejects a missing key or signature, a different signer and changes to the signed bytes", () => {
  const otherKey = generateKeyPairSync("ed25519").publicKey.export({ format: "pem", type: "spki" });
  const changed = summary();
  changed.replay.resent.evidenceRows++;
  for (const overrides of [
    { publicKey: undefined }, { signatureBase64: undefined }, { publicKey: otherKey },
    { receiptBase64: signed(changed).receiptBase64 }, { receiptBase64: signed().receiptBase64 + "\n" },
  ]) assert.throws(() => verifyNativeReview({ ...signed(), ...overrides }));
});

test("rejects a different attempt, prepared source, custody digest or expired protected lease", () => {
  for (const overrides of [
    { prepareAttempt: "2" }, { controller: { sourceCommit: "a".repeat(40) } },
    { mediaSource: "a".repeat(40) }, { custodyDigest: digest("0") },
    { memberVmId: "22222222-2222-2222-2222-222222222222" }, { expiresAt: "2026-11-29T07:00:00.000Z" },
  ]) assert.throws(() => verifyNativeReview({ ...signed(), prepared: { ...prepared, ...overrides } }));
});

test("rejects gaps in recovery evidence and unrelated results", () => {
  for (const mutate of [
    receipt => { receipt.postAcceptance.continuousObservation = false; },
    receipt => { receipt.postAcceptance.observedBeforeInitialFinalization = false; },
    receipt => { receipt.postAcceptance.originalProcessesDrained = false; },
    receipt => { receipt.postAcceptance.recovered.requestIdentitySha256 = digest("0"); },
    receipt => { receipt.postAcceptance.recovered.nativeAccepts = 2; },
    receipt => { receipt.postAcceptance.accepted.rawRequestId = 42; },
    receipt => { receipt.postAcceptance.sources.ca = receipt.postAcceptance.sources.member; },
    receipt => { receipt.installation.custodyBytesMatched = false; },
    receipt => { receipt.replay.installedInventorySha256 = digest("9"); },
    receipt => { receipt.replay = undefined; },
  ]) {
    const receipt = summary();
    mutate(receipt);
    assert.throws(() => verifyNativeReview(signed(receipt)));
  }
});

test("rejects pending delivery, changed attempts or evidence, and non-duplicate controller outcomes", () => {
  for (const mutate of [
    replay => { replay.committed.observedAt = replay.resent.observedAt; },
    replay => { replay.resent.observedAt = "2026-11-29T03:00:00.000Z"; },
    replay => { replay.resent.evidenceBatchSha256 = digest("0"); },
    replay => { replay.resent.resultSha256 = digest("0"); },
    replay => { replay.resent.attemptIdentitySha256 = digest("0"); },
    replay => { replay.resent.evidenceRows++; },
    replay => { replay.committed.evidenceRows = replay.resent.evidenceRows = 0; },
    replay => { replay.resultDuplicate = false; },
    replay => { replay.evidenceDuplicate = false; },
    replay => { replay.resent.namedKeys++; },
  ]) {
    const receipt = summary();
    mutate(receipt.replay);
    assert.throws(() => verifyNativeReview(signed(receipt)));
  }
});
