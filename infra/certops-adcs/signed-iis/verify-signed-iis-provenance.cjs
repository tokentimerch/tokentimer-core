"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const artifactZip = require("../../../scripts/certops-artifact-zip.cjs");
const { verifyMediaPreflight } = require("../../../scripts/certops-adcs-store-media-preflight.js");
const { verifySignedIisObserverCollector } = require("./verify-signed-iis-observer-collector.cjs");

const WORKFLOW = ".github/workflows/certops-enterprise-adcs-qualification.yml";
const FILE = "signed-iis-preparation.json";
const COMMIT = /^[a-f0-9]{40}$/;
const DIGEST = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const UTC = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.\d{7}\+00:00$/;
const HOUR_MS = 60 * 60 * 1000;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function verifyPreparationArtifact(artifact, id, { prepareSha, runId, attempt, repoId }, now) {
  assert.equal(String(artifact.id), id);
  assert.equal(artifact.name, "disposable-signed-iis-preparation-" + runId + "-" + attempt);
  assert.equal(artifact.expired, false);
  assert.match(artifact.expires_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)$/);
  assert.ok(Date.parse(artifact.expires_at) > now);
  const { workflow_run: run } = artifact;
  assert.equal(String(run.id), runId);
  assert.equal(String(run.repository_id), repoId);
  assert.equal(String(run.head_repository_id), repoId);
  assert.equal(run.head_branch, "main");
  assert.equal(run.head_sha, prepareSha);
  assert.match(artifact.digest, /^sha256:[a-f0-9]{64}$/);
  assert.ok(Number.isSafeInteger(artifact.size_in_bytes) && artifact.size_in_bytes > 0 && artifact.size_in_bytes <= 64 * 1024);
}

function utc(value) {
  const iso = UTC.exec(value);
  assert.ok(iso, "Expected the original ISO UTC lease or observation time");
  const ms = Date.parse(value);
  assert.ok(Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 19) === iso[1], "Invalid IIS UTC time");
  return ms;
}

function originalJson(bytes, max, sha256) {
  assert.match(sha256, DIGEST);
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= max && hash(bytes) === sha256,
    "Original IIS receipt digest or byte bound differs");
  const receipt = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(bytes.equals(Buffer.from(JSON.stringify(receipt))), "Expected exact IIS receipt JSON");
  return receipt;
}

function guestReceipt(value, sha256) {
  assert.ok(typeof value === "string" && value.length <= 2048);
  const bytes = Buffer.from(value, "base64");
  assert.equal(bytes.toString("base64"), value, "Expected canonical guest receipt encoding");
  return originalJson(bytes, 1536, sha256);
}

function readSignedIisCleanupProof(preparation) {
  const value = preparation.cleanupProofBase64;
  assert.ok(typeof value === "string" && value.length <= 5464, "Expected original IIS cleanup proof bytes");
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.toString("base64") === value, "Expected canonical IIS cleanup proof encoding");
  const proof = originalJson(bytes, 4096, preparation.cleanupProofSha256);
  assert.ok(proof && typeof proof === "object" && !Array.isArray(proof) && Object.keys(proof).length === 8 &&
    proof.resourceGroup === preparation.resourceGroup && proof.candidateSha === preparation.candidateSha &&
    proof.runId === preparation.runId && proof.attempt === preparation.attempt &&
    [proof.subscriptionSha256, proof.cleanupClientSha256].every(pin => typeof pin === "string" && pin.length === 64 && DIGEST.test(pin)) &&
    [proof.janitorWorkflowId, proof.janitorRunId].every(id => typeof id === "string" && id.trim() === id && ID.test(id)),
  "Original IIS cleanup proof differs from the preparation");
  return proof;
}

function verifyOrigin(archiveBytes, expected, read, now) {
  const { prepareSha, runId, attempt, repoId, handoff, resourceGroupSha256, cleanupProofSha256,
    caVmIdSha256, memberVmIdSha256, location, createdAt, expiresAt } = expected;
  assert.match(prepareSha, COMMIT);
  assert.match(location, /^[a-z0-9]+$/);
  for (const id of [runId, attempt, repoId]) assert.match(id, ID);
  for (const digest of [resourceGroupSha256, cleanupProofSha256, caVmIdSha256, memberVmIdSha256]) assert.match(digest, DIGEST);
  assert.notEqual(caVmIdSha256, memberVmIdSha256, "IIS origin requires separate CA and member identities");
  const start = utc(createdAt), expiry = utc(expiresAt);
  assert.ok([4 * HOUR_MS, 8 * HOUR_MS].includes(expiry - start) && start <= now && now < expiry,
    "Original IIS lease is not live");

  const coordinates = /^([a-f0-9]{64}):([1-9][0-9]{0,15}):([a-f0-9]{64})$/.exec(handoff);
  assert.ok(coordinates, "Exact protected IIS preparation handoff required");
  const [, receiptSha256, artifactId, archiveSha256] = coordinates;
  const commit = read("commits/" + prepareSha);
  assert.equal(commit.sha, prepareSha);
  assert.equal(commit.commit.verification.verified, true);
  const run = read("actions/runs/" + runId + "/attempts/" + attempt);
  assert.ok(run && [WORKFLOW, WORKFLOW + "@refs/heads/main"].includes(run.path) && run.event === "workflow_dispatch" &&
    String(run.id) === runId && String(run.run_attempt) === attempt && run.head_branch === "main" && run.head_sha === prepareSha &&
    String(run.repository?.id) === repoId && String(run.head_repository?.id) === repoId &&
    run.status === "completed" && run.conclusion === "success", "Expected the exact successful protected IIS preparation");
  const artifact = read("actions/artifacts/" + artifactId);
  verifyPreparationArtifact(artifact, artifactId, { prepareSha, runId, attempt, repoId }, now);
  assert.ok(Buffer.isBuffer(archiveBytes) && archiveBytes.length === artifact.size_in_bytes &&
    artifact.digest === "sha256:" + archiveSha256 && hash(archiveBytes) === archiveSha256,
  "IIS preparation archive differs from the protected handoff");
  const entries = artifactZip.read(archiveBytes);
  assert.deepEqual([...entries.keys()], [FILE]);
  const outer = originalJson(entries.get(FILE), 16384, receiptSha256);
  const { cleanupProofBase64, caReceiptBase64, caReceiptSha256, memberReceiptBase64, memberReceiptSha256 } = outer;
  assert.deepEqual(outer, { scope: "signed-iis-preparation", resourceGroup: "tt-certops-" + runId + "-" + attempt,
    location, candidateSha: prepareSha, runId, attempt, createdAt, expiresAt, cleanupProofSha256,
    cleanupProofBase64, caReceiptBase64, caReceiptSha256, memberReceiptBase64, memberReceiptSha256 });
  readSignedIisCleanupProof(outer);

  const shared = { prepareRunId: runId, prepareAttempt: attempt, candidateSha: prepareSha,
    resourceGroupSha256, leaseCreatedAt: createdAt, leaseExpiresAt: expiresAt };
  const ca = guestReceipt(caReceiptBase64, caReceiptSha256);
  const { rootCaCertificateSha256 } = ca;
  assert.match(rootCaCertificateSha256, DIGEST);
  const { memberMachineSidSha256 } = ca;
  const hasMemberAccountBinding = Object.hasOwn(ca, "memberMachineSidSha256");
  if (hasMemberAccountBinding) assert.match(memberMachineSidSha256, DIGEST);
  const memberAccountBinding = hasMemberAccountBinding ? { memberMachineSidSha256 } : {};
  assert.deepEqual(ca, { scope: "signed-iis-ca-origin-readback", ...shared, ...memberAccountBinding,
    caVmIdSha256, certSvcState: "Running", rootCaCertificateSha256, observedAt: ca.observedAt });
  const member = guestReceipt(memberReceiptBase64, memberReceiptSha256);
  assert.match(member.windowsBuild, /^\d{5}$/);
  assert.deepEqual(member, { scope: "signed-iis-member-origin-readback", ...shared, ...memberAccountBinding, memberVmIdSha256,
    observedRootCaCertificateSha256: rootCaCertificateSha256, localSystem: true, ownedDomain: true,
    webServerInstalled: true, agentServiceAbsent: true, windowsBuild: member.windowsBuild, observedAt: member.observedAt });
  assert.ok([utc(ca.observedAt), utc(member.observedAt)].every(observed => start <= observed && observed <= now),
    "IIS origin observations are outside the lease");
  return { receiptSha256, artifactId, memberVmIdSha256, caVmIdSha256, rootCaCertificateSha256, expiresAt, ...memberAccountBinding };
}

// Expected values come from independently reviewed inputs. The preparation
// handoff and media custody receipt each authenticate their own provenance.
function verifySignedIisProvenance({ originArchive, custodyReceipt, expectedOrigin, expectedMedia, observerCollector, read, now = Date.now() }) {
  assert.ok(Number.isSafeInteger(now));
  assert.match(expectedMedia.standardIisVersion, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  assert.match(expectedMedia.expectedLauncherWorkflow, COMMIT);
  const origin = verifyOrigin(originArchive, expectedOrigin, read, now);
  const media = verifyMediaPreflight(custodyReceipt, { ...expectedMedia, now, read });
  const collector = observerCollector === undefined ? undefined :
    verifySignedIisObserverCollector(observerCollector, { media, read, repoId: expectedOrigin.repoId, now });
  return { scope: "signed-iis-provenance", prepareWorkflowCommit: expectedOrigin.prepareSha,
    mediaSourceCommit: media.sourceCommit, origin, media, mediaTransferApproved: false,
    ...(collector === undefined ? {} : { observerCollector: collector }) };
}

module.exports = { verifySignedIisProvenance, readSignedIisCleanupProof };
