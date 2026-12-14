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
  runId: "48190131108",
  runAttempt: "1",
  artifactId: "16230692567",
  artifactZipSha256: "7c387e45be3a18746fa4f34b0ed81b4832184bca47d83a08484c1040f249f842",
  signingWorkflowCommit: "fcd1c59ca404ccf3d62b13cc2912b5d9cb0ac248",
  binarySha256: "25669b5b03c3b04cef2ba5cf59fa30085c5ebf047d0e180edf328674d138b328",
  unsignedPeSha256: "eea1760cd3ec18663084e26a342328b398248d55cc4d32611900fdc6878421f4",
  authenticodeReadbackSha256: "7ad1921622ee69be08d24e55abb597497447be132c3998cbcb75fe5d31888256",
  // Collector and product package can be signed by distinct short-lived Trusted
  // Signing leaves; each identity stays pinned to its own verified proof.
  publisherLeafSha256: "aafb6fac969cb0dd4d6dbe0c3659726a1aade6a0f03b8de55034f82acdb8d0be",
  publisherIssuerSha256: "bc309555fa42c563b8eebfb7117695c6bae89e4ba19c03cb721979a563a60929",
  productPublisherLeafSha256: "aafb6fac969cb0dd4d6dbe0c3659726a1aade6a0f03b8de55034f82acdb8d0be",
  productPublisherIssuerSha256: "bc309555fa42c563b8eebfb7117695c6bae89e4ba19c03cb721979a563a60929",
  buildSha256: "e465ec61b9425f20ca2ede276770ad18eed45268feaa73bdbafc707cd5723bc9",
  windowsProofSha256: "a6e723209919ca22b3a17f79a9d761fd475d8d92901e9cb68682bb345e7b42e7",
  mediaSource: "fa5bb7c94632d85caafa0fbdfd310c4de13b0e21",
  archiveSha256: "9ac7761bac5b03cae029d7a96abb0df84a601d0f7078084b5d85c222c6a9dfc3",
});
const hash = value => createHash("sha256").update(value).digest("hex");
const parse = raw => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));

function verifySignedIisObserverCollector({ zip, windowsProof }, { media, read, repoId, now }) {
  assert.ok(media.sourceCommit === PIN.mediaSource && media.package.sha256 === PIN.archiveSha256 &&
    media.publisherLeafSha256 === PIN.productPublisherLeafSha256 && media.issuerSha256 === PIN.productPublisherIssuerSha256,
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
    publisherIssuerSha256: PIN.publisherIssuerSha256,
    productPublisherLeafSha256: PIN.productPublisherLeafSha256,
    productPublisherIssuerSha256: PIN.productPublisherIssuerSha256,
    mediaSourceCommit: PIN.mediaSource, archiveSha256: PIN.archiveSha256, expiresAt: artifact.expires_at,
    nativeAdmission: false,
  });
}

module.exports = { verifySignedIisObserverCollector, IIS_OBSERVER_ARTIFACT_ID: PIN.artifactId, IIS_OBSERVER_ARCHIVE_LIMIT: LIMIT };
