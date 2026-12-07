"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { verifySignedIisProvenance } = require("./verify-signed-iis-provenance.cjs");

const wire = value => Buffer.from(JSON.stringify(value));
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const blob = n => String(n).repeat(64);
const commit = n => String(n).repeat(40);
const approvedNow = Date.parse("2026-12-04T01:00:00Z");
const preparePath = ".github/workflows/certops-enterprise-adcs-qualification.yml";
const github = "tokentimerch/tokentimer-core";

function zip(document) {
  const source = [
    "import io,sys,zipfile",
    "out=io.BytesIO()",
    "with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as a:",
    "  a.writestr('signed-iis-preparation.json',sys.stdin.buffer.read())",
    "sys.stdout.buffer.write(out.getvalue())",
  ].join("\n");
  const result = spawnSync(process.platform === "win32" ? "python" : "python3", ["-c", source],
    { input: document, timeout: 10000, windowsHide: true });
  assert.ifError(result.error);
  assert.equal(result.status, 0);
  return result.stdout;
}

function fixture(changeMember = () => {}, caBinding = {}) {
  const origin = { prepareSha: commit(1), runId: "100", attempt: "1", repoId: "99", location: "swedencentral",
    resourceGroupSha256: blob(1), caVmIdSha256: blob(3), memberVmIdSha256: blob(4),
    createdAt: "2026-12-04T00:00:00.0000000+00:00", expiresAt: "2026-12-04T04:00:00.0000000+00:00" };
  const common = { prepareRunId: origin.runId, prepareAttempt: origin.attempt, candidateSha: origin.prepareSha,
    resourceGroupSha256: origin.resourceGroupSha256, leaseCreatedAt: origin.createdAt, leaseExpiresAt: origin.expiresAt };
  const rootCa = blob(5);
  const ca = wire({ scope: "signed-iis-ca-origin-readback", ...common, ...caBinding, caVmIdSha256: origin.caVmIdSha256,
    certSvcState: "Running", rootCaCertificateSha256: rootCa, observedAt: "2026-12-04T00:11:00.0000000+00:00" });
  const member = { scope: "signed-iis-member-origin-readback", ...common, memberVmIdSha256: origin.memberVmIdSha256,
    observedRootCaCertificateSha256: rootCa, localSystem: true, ownedDomain: true, webServerInstalled: true,
    agentServiceAbsent: true, windowsBuild: "20348", observedAt: "2026-12-04T00:12:00.0000000+00:00" };
  changeMember(member);
  const memberBytes = wire(member);
  const cleanup = wire({ resourceGroup: "tt-certops-100-1", candidateSha: origin.prepareSha, runId: origin.runId,
    attempt: origin.attempt, subscriptionSha256: blob(2), cleanupClientSha256: blob(3), janitorWorkflowId: "98", janitorRunId: "99" });
  origin.cleanupProofSha256 = hash(cleanup);
  const outer = wire({ scope: "signed-iis-preparation", resourceGroup: "tt-certops-100-1", location: origin.location,
    candidateSha: origin.prepareSha, runId: origin.runId, attempt: origin.attempt, createdAt: origin.createdAt,
    expiresAt: origin.expiresAt, cleanupProofSha256: origin.cleanupProofSha256, cleanupProofBase64: cleanup.toString("base64"),
    caReceiptBase64: ca.toString("base64"),
    caReceiptSha256: hash(ca), memberReceiptBase64: memberBytes.toString("base64"), memberReceiptSha256: hash(memberBytes) });
  const originArchive = zip(outer);
  origin.handoff = hash(outer) + ":101:" + hash(originArchive);

  const media = { sourceCommit: commit(2), packageWorkflowCommit: commit(3), launcherWorkflowCommit: commit(4),
    channel: "windows-amd64-fresh-install-lab-only", policySha256: blob(5), issuerSha256: blob(6),
    packagePublisherLeafSha256: blob(7), launcherPublisherLeafSha256: blob(7),
    packageOfflinePublisherNotAfterUtc: "2026-12-05T00:00:00Z" };
  const expectedMedia = { expectedSource: media.sourceCommit, expectedWorkflow: media.packageWorkflowCommit,
    expectedLauncherWorkflow: media.launcherWorkflowCommit, standardIisVersion: "0.21.0-rc.2" };

  const repository = { id: 99, full_name: github };
  const run = (id, sha, path) => ({ id: Number(id), path, event: "workflow_dispatch", head_branch: "main", head_sha: sha,
    run_attempt: 1, repository, head_repository: repository, status: "completed", conclusion: "success" });
  const preparedArtifact = { id: 101, name: "disposable-signed-iis-preparation-100-1", expired: false,
    expires_at: "2026-12-05T00:00:00Z", size_in_bytes: originArchive.length, digest: "sha256:" + hash(originArchive),
    workflow_run: { id: 100, repository_id: 99, head_repository_id: 99, head_branch: "main", head_sha: origin.prepareSha } };
  const metadata = new Map([
    ["actions/runs/100/attempts/1", run("100", origin.prepareSha, preparePath)],
    ["actions/artifacts/101", preparedArtifact],
  ]);
  for (const sha of [origin.prepareSha, media.sourceCommit, media.packageWorkflowCommit, media.launcherWorkflowCommit]) {
    metadata.set("commits/" + sha, { sha, commit: { verification: { verified: true } } });
  }
  for (const [type, runId, artifactId, workflow, path, name] of [
    ["package", "200", "201", media.packageWorkflowCommit, ".github/workflows/windows-agent-signing-pilot.yml",
      "windows-amd64-pilot-sealed-1"],
    ["launcher", "300", "301", media.launcherWorkflowCommit, ".github/workflows/windows-agent-launcher-signing-pilot.yml",
      "windows-amd64-launcher-sealed-1"],
  ]) {
    Object.assign(media, { [type + "Run"]: runId, [type + "Attempt"]: "1", [type + "ArtifactId"]: artifactId,
      [type + "ArtifactDigest"]: "sha256:" + blob(8), [type + "Sha256"]: blob(9), [type + "ReceiptSha256"]: blob(0) });
    const controls = "env:\n  PILOT_SOURCE: '" + media.sourceCommit + "'\n  PILOT_VERSION: '" +
      expectedMedia.standardIisVersion + "'\n  PILOT_QUALIFICATION_PROFILE: 'adcs-iis'\n" +
      (type === "launcher" ? "  PILOT_LAUNCHER_MODE: 'standard'\n" : "");
    metadata.set("contents/" + path + "?ref=" + workflow,
      { encoding: "base64", content: Buffer.from(controls).toString("base64") });
    metadata.set("actions/runs/" + runId + "/attempts/1", run(runId, workflow, path));
    metadata.set("actions/artifacts/" + artifactId, { id: Number(artifactId), name, expired: false,
      expires_at: "2026-12-05T00:00:00Z", digest: media[type + "ArtifactDigest"], workflow_run: { id: Number(runId) } });
  }
  const custodyReceipt = wire(media);
  expectedMedia.receiptSha256 = hash(custodyReceipt);
  return { metadata, input: { originArchive, custodyReceipt, expectedOrigin: origin, expectedMedia,
    now: approvedNow, read: route => {
      assert.ok(metadata.has(route), "Unexpected offline metadata lookup: " + route);
      return metadata.get(route);
    } } };
}

test("requires the same member SID digest in both protected origin receipts when present", () => {
  const memberMachineSidSha256 = "d".repeat(64);
  const change = member => { member.memberMachineSidSha256 = memberMachineSidSha256; };
  const both = fixture(change, { memberMachineSidSha256 });
  assert.equal(verifySignedIisProvenance(both.input).origin.memberMachineSidSha256, memberMachineSidSha256);
  const { buildSignedIisTransferManifest } = require("./verify-signed-iis-transfer-approval.cjs");
  const { document } = buildSignedIisTransferManifest({ provenance: both.input, workflowCommit: "5".repeat(40) });
  assert.equal(document.preparation.memberMachineSidSha256, memberMachineSidSha256);
  assert.equal(verifySignedIisProvenance(fixture().input).origin.memberMachineSidSha256, undefined);
  for (const swapped of [fixture(change), fixture(undefined, { memberMachineSidSha256 }),
    fixture(change, { memberMachineSidSha256: "e".repeat(64) }), fixture(change, { memberMachineSidSha256: "S-1-5-21-1-2-3-4" })]) {
    assert.throws(() => verifySignedIisProvenance(swapped.input));
  }
});

test("valid exact origin and IIS media provenance leave both SHA values distinct", () => {
  const { input } = fixture();
  const proof = verifySignedIisProvenance(input);
  assert.equal(proof.prepareWorkflowCommit, commit(1));
  assert.equal(proof.mediaSourceCommit, commit(2));
  assert.equal(proof.media.packageWorkflowCommit, commit(3));
  assert.equal(proof.media.launcherWorkflowCommit, commit(4));
  assert.equal(proof.origin.memberVmIdSha256, input.expectedOrigin.memberVmIdSha256);
  assert.equal(proof.mediaTransferApproved, false);
});

test("refuses the wrong workflow and a repinned receipt with a substituted member, lease or IIS profile", () => {
  const wrong = fixture();
  wrong.metadata.get("actions/runs/100/attempts/1").path = ".github/workflows/certops-adcs-store-noiis-prepare.yml";
  assert.throws(() => verifySignedIisProvenance(wrong.input), /exact successful protected IIS preparation/);
  for (const change of [
    member => { member.memberVmIdSha256 = blob(6); },
    member => { member.leaseExpiresAt = "2026-12-04T08:00:00.0000000+00:00"; },
    member => { member.webServerInstalled = false; },
    member => { member.observedRootCaCertificateSha256 = blob(6); },
  ]) assert.throws(() => verifySignedIisProvenance(fixture(change).input));
  const { input } = fixture();
  assert.throws(() => verifySignedIisProvenance({ ...input, now: Date.parse(input.expectedOrigin.expiresAt) }),
    /lease is not live/);
});

test("refuses a substituted product source, signing workflow, package profile or launcher mode", () => {
  const { input, metadata } = fixture();
  assert.throws(() => verifySignedIisProvenance({ ...input,
    expectedMedia: { ...input.expectedMedia, expectedSource: input.expectedOrigin.prepareSha } }), /Signed media source differs/);
  assert.throws(() => verifySignedIisProvenance({ ...input,
    expectedMedia: { ...input.expectedMedia, expectedLauncherWorkflow: commit(3) } }), /launcher signing workflow differs/);
  for (const [route, original, replacement, rejected] of [
    ["contents/.github/workflows/windows-agent-signing-pilot.yml?ref=" + commit(3),
      "'adcs-iis'", "'adcs-proof-only'", /PILOT_QUALIFICATION_PROFILE/],
    ["contents/.github/workflows/windows-agent-launcher-signing-pilot.yml?ref=" + commit(4),
      "'standard'", "'store-calibration-publication'", /PILOT_LAUNCHER_MODE/],
  ]) {
    const doc = metadata.get(route);
    const saved = doc.content;
    doc.content = Buffer.from(Buffer.from(saved, "base64").toString("utf8").replace(original, replacement)).toString("base64");
    assert.throws(() => verifySignedIisProvenance(input), rejected);
    doc.content = saved;
  }
});

test("refuses an expired origin or media artifact and changed origin bytes", () => {
  for (const id of ["101", "201", "301"]) {
    const { input, metadata } = fixture();
    metadata.get("actions/artifacts/" + id).expires_at = "2026-12-04T00:59:59Z";
    assert.throws(() => verifySignedIisProvenance(input));
  }
  const { input } = fixture();
  const altered = Buffer.from(input.originArchive);
  altered[24] ^= 1;
  assert.throws(() => verifySignedIisProvenance({ ...input, originArchive: altered }),
    /preparation archive differs from the protected handoff/);
});
