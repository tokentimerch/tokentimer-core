"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { verifyNativeReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");
const { verifyCollectorCalibration, verifyCollectorTrialReview } =
  require("../infra/certops-adcs/store-collector-native-review.cjs");
const { retainStoreRecoveryCompletion } = require("../infra/certops-adcs/store-recovery-completion.cjs");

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

function calibrationFixture() {
  const collectorPublicKey = generateKeyPairSync("ed25519").publicKey.export({ format: "pem", type: "spki" });
  const nativePublicKey = publicKey.export({ format: "pem", type: "spki" });
  const submission = signed();
  const collector = { binarySha256: digest("f"), observed: Date.parse("2026-11-29T05:00:00.000Z") };
  const workflowCommit = "d".repeat(40);
  const review = {
    schema: "certops-adcs-store-collector-calibration-v1",
    binding: {
      collectorSubmissionSha256: createHash("sha256").update(Buffer.from(submission.receiptBase64, "base64")).digest("hex"),
      runningCollectorSha256: collector.binarySha256,
      principalSid: "S-1-5-18",
      workflowCommit,
    },
    observation: {
      armedAt: "2026-11-29T05:03:00.000Z", lossDetectedAt: "2026-11-29T05:04:00.000Z",
      drainedAt: "2026-11-29T05:04:01.000Z", readBackAt: "2026-11-29T05:05:00.000Z",
      continuousUntilLoss: true, originalProcessesDrained: true,
      records: { ca: digest("a"), security: digest("b"), etw: digest("c"), runtime: digest("d"),
        lossSignal: digest("e"), processDrainage: digest("f") },
    },
    reviewedAt: "2026-11-29T05:07:00.000Z",
  };
  return { review, input: { submission, collector, collectorPublicKey, nativePublicKey, workflowCommit,
    expiresAt: prepared.expiresAt, now } };
}

function envelope(review) {
  const { receiptBase64, signatureBase64 } = signed(review);
  return { receiptBase64, signatureBase64 };
}

test("collector calibration requires an independent signed readback of the exact collector after submission", () => {
  const { review, input } = calibrationFixture();
  const signedCalibration = envelope(review);
  const verified = verifyCollectorCalibration({ ...input, envelope: signedCalibration });
  assert.equal(verified.reviewed, Date.parse(review.reviewedAt));
  for (const overrides of [
    { collectorPublicKey: input.nativePublicKey }, { nativePublicKey: input.collectorPublicKey },
    { submission: signed(summary().postAcceptance) }, { workflowCommit: "a".repeat(40) },
    { expiresAt: new Date(now).toISOString() }, { collector: { ...input.collector, binarySha256: digest("0") } },
  ]) assert.throws(() => verifyCollectorCalibration({ ...input, envelope: signedCalibration, ...overrides }));
  for (const mutate of [
    value => { value.binding.principalSid = "S-1-5-19"; },
    value => { value.observation.originalProcessesDrained = false; },
    value => { value.observation.continuousUntilLoss = false; },
    value => { value.observation.armedAt = "2026-11-29T04:59:00.000Z"; },
    value => { value.observation.drainedAt = value.observation.lossDetectedAt; },
    value => { value.observation.records.security = value.observation.records.ca; },
    value => { delete value.observation.records.etw; },
  ]) {
    const changed = structuredClone(review);
    mutate(changed);
    assert.throws(() => verifyCollectorCalibration({ ...input, envelope: envelope(changed) }));
  }
});

function recoveryCompletionFixture(postAcceptance, collectorSha256) {
  const signer = generateKeyPairSync("ed25519");
  const sha = value => createHash("sha256").update(value).digest("hex");
  const storeId = sha(signer.publicKey.export({ format: "der", type: "spki" }));
  const clock = value => Date.parse("2026-11-29T" + value + ":00.000Z");
  const filetime = value => (BigInt(clock(value)) * 10000n + 116444736000000000n).toString(16).padStart(16, "0");
  const binding = { archiveSha256: digest("e"), collectorSha256, preparationSha256: prepared.preparationDigest,
    observationRunId: "1".repeat(32), captureId: "7".repeat(32), expiresUnixMs: Date.parse(prepared.expiresAt) };
  const original = { observationRunId: binding.observationRunId, sha256: digest("6"),
    host: { pid: 1, createdFileTime: filetime("05:26"), exitedFileTime: filetime("05:31") },
    worker: { pid: 2, createdFileTime: filetime("05:27"), exitedFileTime: filetime("05:31") } };
  const recovery = { observationRunId: "3".repeat(32), sha256: digest("8"),
    host: { pid: 3, createdFileTime: filetime("05:35"), exitedFileTime: filetime("05:58") },
    worker: { pid: 4, createdFileTime: filetime("05:36"), exitedFileTime: filetime("05:58") } };
  const enrollmentId = "11111111-1111-1111-1111-111111111111";
  const jobId = "22222222-2222-2222-2222-222222222222";
  const recoveryJobId = "33333333-3333-3333-3333-333333333333";
  const { certificateSha256, csrSha256, commonCsrLeafKeySpkiSha256: spkiSha256 } = postAcceptance.accepted;
  const dnsName = "certops-adcs-0123456789abcdef-store.example.test";
  const ca = { requestId: 42, subjectRequestCount: 1, fingerprintSha256: certificateSha256, serialNumber: "b7" };
  const containerName = "tokentimer-enr-" + enrollmentId;
  const result = { dnsName, caAtFault: ca, caAfter: { ...ca },
    fault: { enrollmentId, jobId, nativeIdentity: "LocalSystem", observedPostAccept: true, nativeProcessDrained: true,
      store: "LocalMachine\\My", iisBindingTouched: false, hasPrivateKey: true, nonExportable: true, machineKey: true,
      containerName, fingerprintSha256: certificateSha256, csrSpkiSha256: spkiSha256, leafSpkiSha256: spkiSha256,
      keySpkiSha256: spkiSha256, requestId: null },
    recovered: { containerName, fingerprintSha256: certificateSha256, csrSpkiSha256: spkiSha256,
      newSubmissions: 0, newKeys: 0, repeatedAccepts: 0 },
    inventory: { provisioningRegistrations: 1, promotions: 1, fingerprintSha256: certificateSha256, serviceVerified: false } };
  const member = { candidateSha256: binding.archiveSha256, fingerprintSha256: certificateSha256 };
  function phase(phase, fields, label) {
    const bytes = Buffer.from(JSON.stringify({ schema: 1, phase, ...member, ...fields }));
    return { bytes, receiptId: digest(label), sha256: sha(bytes) };
  }
  // Use the field order returned by the real phase recorder.
  const inventoryReadback = phase("inventory", { enrollmentId, jobId, promotions: 1 }, "1");
  const terminalReadback = phase("observations-drained", {
    dnsName, captureId: binding.captureId, initialObservationRunId: original.observationRunId,
    observationRunId: recovery.observationRunId, serviceDrainageSha256: recovery.sha256, requestId: "42",
    submissions: 1, keygens: 1, accepts: 1,
  }, "2");
  const verifiedCa = { requestId: 42, afterObservedUnixMs: clock("05:57"),
    before: { receiptId: digest("3"), contentSha256: digest("a") },
    after: { receiptId: digest("4"), contentSha256: digest("b") } };
  postAcceptance.sources = { ca: verifiedCa.after.contentSha256, controller: inventoryReadback.sha256, member: terminalReadback.sha256 };
  const caManifestSha256 = digest("9");
  const requestIdentitySha256 = sha(JSON.stringify({ caManifestSha256, requestId: 42 }));
  postAcceptance.accepted.requestIdentitySha256 = requestIdentitySha256;
  postAcceptance.recovered.requestIdentitySha256 = requestIdentitySha256;
  let written;
  const calls = [];
  function signStorage(bytes, nonce, receiptId) {
    return sign(null, Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256: sha(bytes) })), signer.privateKey);
  }
  const retention = {
    async writeAndFlush({ bytes, contentSha256 }) {
      calls.push("write");
      assert.equal(sha(bytes), contentSha256);
      written = Buffer.from(bytes);
      return { receiptId: digest("5"), contentSha256, storeId, flushCompleted: true };
    },
    async readBack({ receiptId, nonce, maxBytes }) {
      calls.push("read");
      assert.ok(written.length <= maxBytes);
      return { bytes: written, signature: signStorage(written, nonce, receiptId) };
    },
  };
  const args = { binding, verifiedCa, caIdentity: { requestId: 42, csrSha256, spkiSha256, certificateSha256 },
    caManifestSha256, result, recoveryJobId, inventoryReadback, terminalReadback, original, recovery,
    nativeRetention: { storeId, publicKey: signer.publicKey, signal: new AbortController().signal, retention },
    now: () => clock("05:59") };
  function changeReadback(readback, mutate) {
    const value = JSON.parse(Buffer.from(readback.bytesBase64, "base64"));
    mutate(value);
    const bytes = Buffer.from(JSON.stringify(value));
    return { ...readback, bytesBase64: bytes.toString("base64"),
      signatureBase64: signStorage(bytes, readback.nonce, readback.receiptId).toString("base64") };
  }
  return { args, calls, changeReadback };
}

test("recovery completion cannot be retained without the verified CA, inventory and drain identities", async () => {
  const f = recoveryCompletionFixture(summary().postAcceptance, digest("f"));
  for (const overrides of [
    { verifiedCa: { ...f.args.verifiedCa, requestId: 43 } },
    { verifiedCa: { ...f.args.verifiedCa, afterObservedUnixMs: f.args.now() + 1000 } },
    { inventoryReadback: { ...f.args.inventoryReadback, bytes: Buffer.from("{}") } },
    { recovery: { ...f.args.recovery, sha256: digest("0") } },
    { original: { ...f.args.original, observationRunId: "9".repeat(32) } },
    { now: () => Date.parse("2026-11-29T05:57:30.000Z") },
  ]) {
    await assert.rejects(retainStoreRecoveryCompletion({ ...f.args, ...overrides }));
    assert.deepEqual(f.calls, []);
  }
  await retainStoreRecoveryCompletion(f.args);
  assert.deepEqual(f.calls, ["write", "read"]);
});

test("collector trial review orders replay using the exact authenticated recovery completion readback", async () => {
  const { review, input } = calibrationFixture();
  const calibration = verifyCollectorCalibration({ ...input, envelope: envelope(review) });
  const { installation, noIis, postAcceptance, replay } = summary();
  const f = recoveryCompletionFixture(postAcceptance, input.collector.binarySha256);
  const trials = {
    schema: "certops-adcs-native-store-collector-review-v2", calibrationSha256: calibration.sha256,
    reviewedAt: "2026-11-29T06:05:00.000Z", installation, noIis, postAcceptance, replay,
    recoveryCompletion: await retainStoreRecoveryCompletion(f.args),
    replayCheckpoint: { receiptSha256: digest("7"), attemptIdentitySha256: replay.committed.attemptIdentitySha256,
      acknowledgementFailedAt: "2026-11-29T06:00:00.500Z" },
  };
  const verify = review => verifyCollectorTrialReview({ envelope: envelope(review), calibration, prepared,
    collectorSha256: input.collector.binarySha256,
    nativePublicKey: input.nativePublicKey, now });
  assert.doesNotThrow(() => verify(trials));
  for (const mutate of [
    value => { delete value.postAcceptance; }, value => { delete value.replay; },
    value => { delete value.recoveryCompletion; },
    value => { value.schema = "certops-adcs-native-store-collector-review-v1"; },
    value => { value.calibrationSha256 = digest("0"); },
    value => { value.postAcceptance.observedAt = "2026-11-29T05:05:00.000Z"; },
    value => { value.postAcceptance.observedAt = "2026-11-29T06:02:00.000Z"; },
    value => { value.postAcceptance.recovered.namedKeyIdentitySha256 = digest("0"); },
    value => { value.replay.resultDuplicate = false; },
    value => { value.replay.resent.evidenceBatchSha256 = digest("0"); },
    value => { value.replayCheckpoint.attemptIdentitySha256 = digest("0"); },
    value => { value.replayCheckpoint.acknowledgementFailedAt = "2026-11-29T05:59:59.999Z"; },
    value => { value.replayCheckpoint.acknowledgementFailedAt = value.replay.resent.observedAt; },
    value => { value.recoveryCompletion.nonce = digest("0"); },
    value => { value.recoveryCompletion.bytesBase64 += "\n"; },
  ]) {
    const changed = structuredClone(trials);
    mutate(changed);
    assert.throws(() => verify(changed));
  }
  for (const mutate of [
    value => { value.completedAt = "2026-11-29T06:00:00.000Z"; },
    value => { value.completedAt = "2026-11-29T06:00:00.200Z"; },
    value => { value.binding.preparationSha256 = digest("0"); },
    value => { value.binding.expiresUnixMs += 1000; },
    value => { value.binding.collectorSha256 = digest("0"); },
    value => { value.original.observationRunId = value.recovery.observationRunId; },
    value => { value.recovery.host.createdFileTime = value.original.host.createdFileTime; },
    value => { value.target.requestId = 43; },
    value => { value.sources.inventory = value.sources.caAfter; },
  ]) {
    const changed = { ...trials, recoveryCompletion: f.changeReadback(trials.recoveryCompletion, mutate) };
    assert.throws(() => verify(changed));
  }
});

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
