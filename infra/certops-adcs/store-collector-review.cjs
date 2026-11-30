"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readSignedReview } = require("./store-native-proof-review.cjs");

const SOURCE = "12f570fdc8fc617c821a422ae0e189f916ba46c2";
const SHA = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const LEASE_MS = 4 * 60 * 60 * 1000;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// Review of the submission is read-only. The protected key authenticates the
// independent Windows Authenticode readback and reviewed procedure. Live role
// identity, continuous capture and process exit must be proven in the lab.
function verifyCollectorSubmission({ prepared, now = Date.now(), ...signedReview }) {
  const review = readSignedReview(signedReview);
  assert.deepEqual(Object.keys(review).sort(), ["collector", "observedAt", "preparation", "schema"]);
  assert.equal(review.schema, "certops-adcs-store-collector-submission-v1");
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.equal(prepared.mediaSource, SOURCE);
  assert.equal(prepared.controller.sourceCommit, SOURCE);
  assert.deepEqual(review.preparation, {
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
  });
  const expires = Date.parse(prepared.expiresAt);
  const observed = Date.parse(review.observedAt);
  assert.ok(expires - LEASE_MS <= observed && observed <= now && now < expires,
    "Collector readback must belong to the active protected lease");
  assert.equal(new Date(observed).toISOString(), review.observedAt);

  const { collector } = review;
  assert.deepEqual(Object.keys(collector).sort(), [
    "artifactId", "artifactZipSha256", "authenticodeReadbackSha256", "binarySha256",
    "principalSid", "procedureSha256", "publisherLeafSha256", "runAttempt", "runId",
    "signingWorkflowCommit", "sourceCommit",
  ]);
  assert.equal(collector.principalSid, "S-1-5-18");
  for (const value of [collector.sourceCommit, collector.signingWorkflowCommit]) assert.match(value, SHA);
  assert.notEqual(collector.sourceCommit, SOURCE, "Collector source must be reviewed separately");
  for (const value of [collector.runId, collector.runAttempt, collector.artifactId]) assert.match(value, ID);
  for (const field of ["artifactZipSha256", "binarySha256", "publisherLeafSha256",
    "authenticodeReadbackSha256", "procedureSha256"]) assert.match(collector[field], DIGEST);
  return { ...collector, observed };
}

function verifyCollectorArtifact(artifact, run, collector, repoId, now = Date.now()) {
  assert.equal(String(artifact.id), collector.artifactId);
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
  assert.equal(run.head_branch, "main");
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

module.exports = { verifyCollectorSubmission, verifyCollectorArtifact, verifyCollectorArchive };
