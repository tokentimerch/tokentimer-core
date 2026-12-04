"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { read: readZip } = require("../../../scripts/certops-artifact-zip.cjs");
const { verifyCollectorArchive } = require("../store-collector-review.cjs");

const REPO = "tokentimerch/tokentimer-core";
const WORKFLOW = ".github/workflows/windows-store-collector-signing.yml";
const LIMIT = 8 * 1024 * 1024;
const PIN = Object.freeze({
  runId: "47338624733",
  runAttempt: "1",
  artifactId: "15844306767",
  artifactZipSha256: "f9bacc2200746f1ce069375fc4602d9182f75e145523e93cfd71a07f49c371f8",
  signingWorkflowCommit: "908bb4fbed38243729cc7150f82fb7ccf4e991fc",
  binarySha256: "be68dffb32c5a096f6807d892caa8eb6f31fbd2fba40d6b49dc7dbd829f62c1c",
  unsignedPeSha256: "eaf91bf7b03d62f56a9a817584ca26330af6b507e17454892c5eb55cedf75136",
  authenticodeReadbackSha256: "0a8cd3f664fb37449429d2c239e67f506185f7da17af8c529d2a54ded63e5228",
  publisherLeafSha256: "108dfe580a6ed95aa48f9d3e41cf3a1ff9cca596084cb81dfb4882a810e4f024",
  publisherIssuerSha256: "bc309555fa42c563b8eebfb7117695c6bae89e4ba19c03cb721979a563a60929",
  buildSha256: "d5bad8503df59e7f267cf23b4b6358014cb3e293ea1d389f9f889dc0c7007315",
  windowsProofSha256: "8405e615292f696db00a7bb1094baec7e027e878d9a2569b53df463a92673145",
  mediaSource: "da11f446a1df11e8ce7903f5041f056120bce6b7",
  archiveSha256: "5d52206372b09e083c393471e481ec9d2c5c9fb1d4a81d2ae9573d68fdb4c964",
});
const hash = value => createHash("sha256").update(value).digest("hex");
const parse = raw => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));

function verifySignedIisObserverCollector({ zip, windowsProof }, { media, read, repoId, now }) {
  assert.ok(media.sourceCommit === PIN.mediaSource && media.package.sha256 === PIN.archiveSha256 &&
    media.publisherLeafSha256 === PIN.publisherLeafSha256 && media.issuerSha256 === PIN.publisherIssuerSha256,
  "IIS observer collector is pinned to different product media");
  assert.ok(Buffer.isBuffer(windowsProof) && windowsProof.length > 0 && windowsProof.length <= 4096 &&
    hash(windowsProof) === PIN.windowsProofSha256, "Exact independent Windows collector verification required");
  const proof = parse(windowsProof);
  const observed = Date.parse(proof.checkedUtc);
  assert.ok(proof.scope === "independent-exact-iis-collector-authenticode-v1" &&
    proof.run === PIN.runId + "/" + PIN.runAttempt && String(proof.signedArtifact) === PIN.artifactId &&
    proof.workflow === PIN.signingWorkflowCommit && proof.signedPeSha256 === PIN.binarySha256 &&
    proof.unsignedPeSha256 === PIN.unsignedPeSha256 && proof.publisherLeafSha256 === PIN.publisherLeafSha256 &&
    proof.publisherIssuerSha256 === PIN.publisherIssuerSha256 && proof.authenticode === "Valid" &&
    proof.normalizedPeMatches === true && Date.parse(proof.timestamp) <= observed && observed <= now,
  "Independent Windows collector verification differs");

  const { runId, runAttempt, artifactId, signingWorkflowCommit } = PIN;
  const verified = read("commits/" + signingWorkflowCommit);
  assert.ok(verified?.sha === signingWorkflowCommit && verified.commit?.verification?.verified === true,
    "IIS observer signing workflow is unverified");
  const run = read("actions/runs/" + runId + "/attempts/" + runAttempt);
  assert.ok(String(run?.id) === runId && String(run.run_attempt) === runAttempt && run.head_sha === signingWorkflowCommit &&
    run.head_branch === "main" && run.event === "workflow_dispatch" && run.status === "completed" && run.conclusion === "success" &&
    [WORKFLOW, WORKFLOW + "@refs/heads/main"].includes(run.path) &&
    [run.repository, run.head_repository].every(repository => String(repository?.id) === repoId && repository.full_name === REPO),
  "Expected the exact successful protected IIS collector signing attempt");
  const artifact = read("actions/artifacts/" + artifactId);
  assert.ok(String(artifact?.id) === artifactId && artifact.name === "certops-store-iisCollector-signed-attempt-1" &&
    artifact.digest === "sha256:" + PIN.artifactZipSha256 && artifact.expired === false && Date.parse(artifact.expires_at) > now &&
    String(artifact.workflow_run?.id) === runId && artifact.workflow_run.head_sha === signingWorkflowCommit &&
    [artifact.workflow_run.repository_id, artifact.workflow_run.head_repository_id].every(id => String(id) === repoId),
  "Official IIS collector artifact differs or expired");
  const uploaded = Date.parse(artifact.created_at);
  assert.ok(Date.parse(run.run_started_at) <= uploaded && uploaded <= Date.parse(run.updated_at) && uploaded <= observed,
    "IIS collector belongs outside the reviewed signing attempt");
  assert.ok(Buffer.isBuffer(zip) && zip.length > 0 && zip.length <= LIMIT &&
    zip.length === artifact.size_in_bytes && hash(zip) === PIN.artifactZipSha256,
  "IIS collector ZIP differs from the official artifact");
  const entries = readZip(zip);
  assert.deepEqual([...entries.keys()].sort(), ["authenticode.json", "iis-collector-build.json", "store-collector.exe"]);
  const buildBytes = entries.get("iis-collector-build.json");
  assert.equal(hash(buildBytes), PIN.buildSha256);
  assert.deepEqual(parse(buildBytes), {
    scope: "windows-signed-iis-collector-build-v1", sourceCommit: signingWorkflowCommit, workflowCommit: signingWorkflowCommit,
    runId, runAttempt, productSourceCommit: PIN.mediaSource, productArchiveSha256: PIN.archiveSha256,
    unsignedPeSha256: PIN.unsignedPeSha256, signedPeSha256: PIN.binarySha256, publisherLeafSha256: PIN.publisherLeafSha256,
  });
  entries.delete("iis-collector-build.json");
  verifyCollectorArchive(entries, { ...PIN, observed });
  const auth = parse(entries.get("authenticode.json"));
  assert.equal(Date.parse(auth.timestamp), Date.parse(proof.timestamp));
  assert.equal(auth.timestampSignerSha256, proof.timestampSignerSha256);

  return Object.freeze({
    scope: "signed-iis-observer-collector-media-v1", runId, runAttempt, artifactId, signingWorkflowCommit,
    artifactZipSha256: PIN.artifactZipSha256, binarySha256: PIN.binarySha256, buildSha256: PIN.buildSha256,
    windowsProofSha256: PIN.windowsProofSha256, publisherLeafSha256: PIN.publisherLeafSha256,
    mediaSourceCommit: PIN.mediaSource, archiveSha256: PIN.archiveSha256, expiresAt: artifact.expires_at,
    nativeAdmission: false,
  });
}

module.exports = { verifySignedIisObserverCollector, IIS_OBSERVER_ARTIFACT_ID: PIN.artifactId, IIS_OBSERVER_ARCHIVE_LIMIT: LIMIT };
