"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const {
  verifyCollectorSubmission, verifyCollectorArtifact, verifyCollectorArchive,
} = require("../infra/certops-adcs/store-collector-review.cjs");

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pem = key => key.export({ format: "pem", type: "spki" });
const source = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const json = value => Buffer.from(JSON.stringify(value));
const now = Date.parse("2026-11-30T16:50:00Z");
const prepared = {
  scope: "store-preparation-inputs-only", mediaSource: source, prepareRunId: "20", prepareAttempt: "1",
  prepareWorkflowSha: "a".repeat(40), expiresAt: "2026-11-30T20:00:00Z",
  memberVmId: "11111111-1111-1111-1111-111111111111",
  registrationDigest: "b".repeat(64), preparationDigest: "c".repeat(64), custodyDigest: "d".repeat(64),
  controller: { sourceCommit: source, apiImageId: `sha256:${"e".repeat(64)}`, apiContainerId: "f".repeat(64) },
};
const exe = Buffer.from("MZ software fixture, never executed");
const readback = {
  sha256: hash(exe), publisher: "Software fixture", publisherSha256: "1".repeat(64),
  timestamp: "2026-11-30T16:15:00.0000000Z", timestampSignerSha256: "2".repeat(64),
};

function submission() {
  return {
    schema: "certops-adcs-store-collector-submission-v1", observedAt: "2026-11-30T16:30:00.000Z",
    preparation: {
      sourceCommit: source, workflowCommit: prepared.prepareWorkflowSha, runId: prepared.prepareRunId,
      attempt: prepared.prepareAttempt, expiresAt: prepared.expiresAt, memberVmIdSha256: hash(prepared.memberVmId),
      registrationSha256: prepared.registrationDigest, preparationSha256: prepared.preparationDigest,
      mediaReceiptSha256: prepared.custodyDigest, apiImageId: prepared.controller.apiImageId,
      apiContainerId: prepared.controller.apiContainerId,
    },
    collector: {
      sourceCommit: "3".repeat(40), signingWorkflowCommit: "4".repeat(40),
      runId: "30", runAttempt: "2", artifactId: "40", artifactZipSha256: "5".repeat(64),
      binarySha256: hash(exe), authenticodeReadbackSha256: hash(json(readback)),
      publisherLeafSha256: readback.publisherSha256, principalSid: "S-1-5-18", procedureSha256: "6".repeat(64),
    },
  };
}

function signed(review = submission()) {
  const bytes = json(review);
  return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64"),
    publicKey: pem(publicKey), prepared, now };
}

test("read-only review binds a separately signed collector submission to the measured source, container and lease", () => {
  const review = submission();
  assert.deepEqual(verifyCollectorSubmission(signed(review)), { ...review.collector, observed: Date.parse(review.observedAt) });
});

test("collector review rejects a substituted key, altered signed bytes, dead lease and different preparation", () => {
  for (const overrides of [
    { publicKey: undefined }, { publicKey: pem(generateKeyPairSync("ed25519").publicKey) },
    { receiptBase64: signed().receiptBase64 + "\n" }, { now: Date.parse(prepared.expiresAt) },
    { prepared: { ...prepared, prepareAttempt: "2" } },
    { prepared: { ...prepared, custodyDigest: "0".repeat(64) } },
    { prepared: { ...prepared, controller: { ...prepared.controller, apiContainerId: "0".repeat(64) } } },
  ]) assert.throws(() => verifyCollectorSubmission({ ...signed(), ...overrides }));
  const changed = submission();
  changed.collector.procedureSha256 = "0".repeat(64);
  assert.throws(() => verifyCollectorSubmission({ ...signed(), receiptBase64: signed(changed).receiptBase64 }));
});

test("even a signed collector receipt cannot authorise a guest action or an unrelated principal", () => {
  for (const mutate of [
    value => { value.runNative = true; },
    value => { value.collector.command = "fixture"; },
    value => { value.collector.principalSid = "S-1-5-19"; },
    value => { value.collector.sourceCommit = source; },
    value => { delete value.collector.authenticodeReadbackSha256; },
    value => { value.observedAt = "2026-11-30T15:59:59.000Z"; },
    value => { value.observedAt = "2026-11-30T16:59:59.000Z"; },
  ]) {
    const review = submission();
    mutate(review);
    assert.throws(() => verifyCollectorSubmission(signed(review)));
  }
});

test("archived bytes must come from the exact successful signing run attempt", () => {
  const collector = verifyCollectorSubmission(signed());
  const repo = { id: 10 };
  const run = {
    id: 30, run_attempt: 2, head_sha: collector.signingWorkflowCommit, head_branch: "main",
    repository: repo, head_repository: repo, status: "completed", conclusion: "success",
    run_started_at: "2026-11-30T16:05:00Z", updated_at: "2026-11-30T16:20:00Z",
  };
  const artifact = {
    id: 40, digest: `sha256:${collector.artifactZipSha256}`, expired: false, expires_at: prepared.expiresAt,
    created_at: "2026-11-30T16:17:00Z",
    workflow_run: { id: run.id, repository_id: repo.id, head_repository_id: repo.id, head_sha: run.head_sha },
  };
  assert.doesNotThrow(() => verifyCollectorArtifact(artifact, run, collector, "10", now));
  for (const changed of [
    { created_at: "2026-11-30T16:04:59Z" }, { expired: true }, { id: 41 }, { digest: "fixture" },
    { workflow_run: { ...artifact.workflow_run, head_repository_id: 11 } },
  ]) assert.throws(() => verifyCollectorArtifact({ ...artifact, ...changed }, run, collector, "10", now));
  assert.throws(() => verifyCollectorArtifact(artifact, { ...run, run_attempt: 1 }, collector, "10", now));
  assert.throws(() => verifyCollectorArtifact(artifact, { ...run, conclusion: "failure" }, collector, "10", now));
});

test("collector archive refuses additional payloads, changed bytes and readback for another signature", () => {
  const collector = verifyCollectorSubmission(signed());
  const files = new Map([["store-collector.exe", exe], ["authenticode.json", json(readback)]]);
  assert.doesNotThrow(() => verifyCollectorArchive(files, collector));
  for (const entry of [["second.exe", exe], ["store-collector.exe", Buffer.from("MZ changed")],
    ["authenticode.json", json({ ...readback, publisherSha256: "0".repeat(64) })]]) {
    assert.throws(() => verifyCollectorArchive(new Map([...files, entry]), collector));
  }
  const otherLeaf = json({ ...readback, publisherSha256: "0".repeat(64) });
  assert.throws(() => verifyCollectorArchive(new Map([...files, ["authenticode.json", otherLeaf]]),
    { ...collector, authenticodeReadbackSha256: hash(otherLeaf) }));
});
