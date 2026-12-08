"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { read: readZip } = require("../../../scripts/certops-artifact-zip.cjs");
const { verifyCollectorArchive } = require("../store-collector-review.cjs");
const { verifyCollectorBuild, verifyCollectorCommits } = require("./verify-signed-iis-collector-build.cjs");

const REPO = "tokentimerch/tokentimer-core";
const WORKFLOW = ".github/workflows/windows-store-collector-signing.yml";
const LIMIT = 8 * 1024 * 1024;
const PIN = Object.freeze({
  runId: "47940251620",
  runAttempt: "1",
  artifactId: "16115006138",
  artifactZipSha256: "2ca988b74960b91d964fdf01533d691e996642c604285278278e398e1ab39b1b",
  signingWorkflowCommit: "95971b2850afdb86cf24a7d873bc14e38ff78b4b",
  binarySha256: "b85509a33a81a212b94020dc825f9f861b56080be1244e76630f4836a60e518c",
  unsignedPeSha256: "110fa59daee4878fb16c98b67d8f6a27421f267108b02ede19e3d5219679e690",
  authenticodeReadbackSha256: "c435d489d2c7a666633d758d33fe3eee6a96282d4999d63b6b597b13f8649ef6",
  publisherLeafSha256: "a60bb92e31d59d5296fadc30a1c2b505f81f375be94b441687b8cf7e4d37ca50",
  publisherIssuerSha256: "bff5c1a54b421e0cc12372f221fa56e6f1b0305a9c071a2af1bf45893d2a4623",
  buildSha256: "d77098db75e890ce2a7523f40c02b59ddb54e575f93fdb56bb4d6cd7003ccc95",
  windowsProofSha256: "84e8f6be23a392c6f06e7bff6e29673ac3b0d3480a5873d86af86e39fad507d4",
  mediaSource: "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21",
  archiveSha256: "18a68d35793b7f689c3304597a51c166998af5c127b42240804297a4e130ad9b",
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
  const buildPin = { ...PIN, collectorSourceCommit: signingWorkflowCommit };
  verifyCollectorCommits(read, buildPin);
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
  verifyCollectorBuild(buildBytes, buildPin);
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
