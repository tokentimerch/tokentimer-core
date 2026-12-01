"use strict";

const assert = require("node:assert/strict");
const { createHash, createPrivateKey, sign } = require("node:crypto");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const artifactZip = require("../../scripts/certops-artifact-zip.cjs");

const SOURCE = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const LEASE_MS = 4 * 60 * 60 * 1000;
const SCHEMA = "certops-adcs-store-collector-submission-v1";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// Review of the submission is read-only. The protected key authenticates the
// independent Windows Authenticode readback and reviewed procedure. Live role
// identity, continuous capture and process exit must be proven in the lab.
function preparationBinding(prepared) {
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.equal(prepared.mediaSource, SOURCE);
  assert.equal(prepared.controller.sourceCommit, SOURCE);
  return {
    sourceCommit: SOURCE,
    workflowCommit: prepared.prepareWorkflowSha,
    runId: prepared.prepareRunId,
    attempt: prepared.prepareAttempt,
    expiresAt: prepared.expiresAt,
    memberVmIdSha256: hash(prepared.memberVmId),
    registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest,
    mediaReceiptSha256: prepared.custodyDigest,
    apiImageId: prepared.controller.apiImageId,
    apiContainerId: prepared.controller.apiContainerId,
  };
}

function checkPublicSubmission(review) {
  assert.deepEqual(Object.keys(review).sort(), ["collector", "observedAt", "preparation", "schema"]);
  assert.equal(review.schema, SCHEMA);
  const { preparation, collector } = review;
  assert.deepEqual(Object.keys(preparation).sort(), [
    "apiContainerId", "apiImageId", "attempt", "expiresAt", "mediaReceiptSha256", "memberVmIdSha256",
    "preparationSha256", "registrationSha256", "runId", "sourceCommit", "workflowCommit",
  ]);
  assert.equal(preparation.sourceCommit, SOURCE);
  assert.match(preparation.workflowCommit, SHA);
  assert.match(preparation.runId, ID);
  assert.match(preparation.attempt, ID);
  assert.match(preparation.apiImageId, /^sha256:[a-f0-9]{64}$/);
  for (const field of ["memberVmIdSha256", "registrationSha256", "preparationSha256", "mediaReceiptSha256",
    "apiContainerId"]) assert.match(preparation[field], DIGEST);
  assert.match(preparation.expiresAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|\+00:00)$/);
  const observed = Date.parse(review.observedAt);
  assert.equal(new Date(observed).toISOString(), review.observedAt);

  assert.deepEqual(Object.keys(collector).sort(), [
    "artifactId", "artifactZipSha256", "authenticodeReadbackSha256", "binarySha256",
    "principalSid", "procedureSha256", "publisherLeafSha256", "runAttempt", "runId",
    "signingWorkflowCommit", "sourceCommit",
  ]);
  assert.equal(collector.principalSid, "S-1-5-18");
  for (const value of [collector.sourceCommit, collector.signingWorkflowCommit]) assert.match(value, SHA);
  assert.notEqual(collector.sourceCommit, SOURCE, "Collector source must be reviewed separately");
  assert.equal(collector.sourceCommit, collector.signingWorkflowCommit, "The signing workflow must build that exact reviewed source");
  for (const value of [collector.runId, collector.runAttempt, collector.artifactId]) assert.match(value, ID);
  for (const field of ["artifactZipSha256", "binarySha256", "publisherLeafSha256",
    "authenticodeReadbackSha256", "procedureSha256"]) assert.match(collector[field], DIGEST);
  return { ...collector, observed };
}

function checkSubmission(review, prepared, now) {
  const collector = checkPublicSubmission(review);
  assert.deepEqual(review.preparation, preparationBinding(prepared));
  const expires = Date.parse(prepared.expiresAt);
  assert.ok(expires - LEASE_MS <= collector.observed && collector.observed <= now && now < expires,
    "Collector readback must belong to the active protected lease");
  return collector;
}

function verifyCollectorSubmission({ prepared, now = Date.now(), ...signedReview }) {
  return checkSubmission(readSignedReview(signedReview), prepared, now);
}

function verifyCollectorArtifact(artifact, run, collector, repoId, now = Date.now()) {
  assert.equal(String(artifact.id), collector.artifactId);
  assert.equal(artifact.name, `certops-store-collector-signed-attempt-${collector.runAttempt}`);
  assert.equal(artifact.digest, `sha256:${collector.artifactZipSha256}`);
  assert.equal(artifact.expired, false);
  assert.ok(now < Date.parse(artifact.expires_at));
  assert.equal(String(artifact.workflow_run.id), collector.runId);
  assert.equal(String(artifact.workflow_run.repository_id), repoId);
  assert.equal(String(artifact.workflow_run.head_repository_id), repoId);
  assert.equal(artifact.workflow_run.head_sha, collector.signingWorkflowCommit);
  assert.equal(String(run.id), collector.runId);
  assert.equal(String(run.run_attempt), collector.runAttempt);
  assert.equal(run.head_sha, collector.signingWorkflowCommit);
  assert.equal(run.head_sha, collector.sourceCommit);
  assert.equal(run.head_branch, "main");
  assert.equal(run.event, "workflow_dispatch");
  assert.equal(run.path, ".github/workflows/windows-store-collector-signing.yml");
  assert.equal(String(run.repository.id), repoId);
  assert.equal(String(run.head_repository.id), repoId);
  assert.equal(run.status, "completed");
  assert.equal(run.conclusion, "success");
  const uploaded = Date.parse(artifact.created_at);
  assert.ok(Date.parse(run.run_started_at) <= uploaded && uploaded <= Date.parse(run.updated_at) &&
    uploaded <= collector.observed,
    "Collector artifact must have been uploaded in the exact signing attempt");
}

function verifyCollectorArchive(files, collector) {
  assert.deepEqual([...files.keys()].sort(), ["authenticode.json", "store-collector.exe"]);
  const exe = files.get("store-collector.exe");
  assert.equal(exe.subarray(0, 2).toString("ascii"), "MZ");
  assert.equal(hash(exe), collector.binarySha256);
  const bytes = files.get("authenticode.json");
  assert.ok(bytes.length > 0 && bytes.length <= 8192);
  assert.equal(hash(bytes), collector.authenticodeReadbackSha256);
  const readback = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.deepEqual(Object.keys(readback).sort(), [
    "publisher", "publisherSha256", "sha256", "timestamp", "timestampSignerSha256",
  ]);
  assert.equal(readback.sha256, collector.binarySha256);
  assert.equal(readback.publisherSha256, collector.publisherLeafSha256);
  assert.ok(typeof readback.publisher === "string" && readback.publisher.trim().length > 0);
  assert.match(readback.timestamp, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$/);
  assert.ok(Date.parse(readback.timestamp) <= collector.observed);
  assert.match(readback.timestampSignerSha256, DIGEST);
}

function prepareCollectorSubmission({ prepared, build, archive, procedure, now = Date.now() }) {
  assert.deepEqual(Object.keys(build).sort(), [
    "artifactId", "artifactZipSha256", "publisherLeafSha256", "runAttempt", "runId", "signingWorkflowCommit", "sourceCommit",
  ]);
  assert.equal(hash(archive), build.artifactZipSha256, "Collector archive differs from the reviewed artifact");
  assert.ok(procedure.length > 0, "Reviewed LocalSystem procedure is required");
  const files = artifactZip.read(archive);
  assert.deepEqual([...files.keys()].sort(), ["authenticode.json", "store-collector.exe"]);
  const review = {
    schema: SCHEMA,
    observedAt: new Date(now).toISOString(),
    preparation: preparationBinding(prepared),
    collector: {
      ...build,
      principalSid: "S-1-5-18",
      procedureSha256: hash(procedure),
      binarySha256: hash(files.get("store-collector.exe")),
      authenticodeReadbackSha256: hash(files.get("authenticode.json")),
    },
  };
  verifyCollectorArchive(files, checkSubmission(review, prepared, now));
  return Buffer.from(JSON.stringify(review) + "\n", "utf8");
}

function collectorReviewKeySha256(publicKey) {
  return hash(readReviewKey(publicKey).export({ format: "der", type: "spki" }));
}

function packageCollectorReview({ receipt, signature, publicKey, expectedKeySha256 }) {
  assert.match(expectedKeySha256, DIGEST);
  assert.equal(collectorReviewKeySha256(publicKey), expectedKeySha256, "Collector custodian key fingerprint differs");
  const input = { receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") };
  checkPublicSubmission(readSignedReview({ ...input, publicKey }));
  return input;
}

function signApprovedCollectorReview({ receipt, expectedReceiptSha256, privateKeyDer, publicKey,
  expectedKeySha256, now = Date.now() }) {
  assert.ok(Buffer.isBuffer(receipt) && receipt.length > 0 && receipt.length <= 8192);
  assert.match(expectedReceiptSha256, DIGEST);
  assert.equal(hash(receipt), expectedReceiptSha256, "Collector receipt bytes differ from the approved submission");
  assert.match(expectedKeySha256, DIGEST);
  assert.equal(collectorReviewKeySha256(publicKey), expectedKeySha256, "Collector custodian key fingerprint differs");
  const review = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(receipt));
  const { observed } = checkPublicSubmission(review);
  const expires = Date.parse(review.preparation.expiresAt);
  assert.ok(expires - LEASE_MS <= observed && observed <= now && now < expires,
    "Collector submission requires the original live lease");
  const key = createPrivateKey({ key: privateKeyDer, format: "der", type: "pkcs8" });
  assert.equal(key.asymmetricKeyType, "ed25519");
  return packageCollectorReview({ receipt, signature: sign(null, receipt, key), publicKey, expectedKeySha256 });
}

module.exports = { verifyCollectorSubmission, verifyCollectorArtifact, verifyCollectorArchive,
  prepareCollectorSubmission, collectorReviewKeySha256, packageCollectorReview, signApprovedCollectorReview };
