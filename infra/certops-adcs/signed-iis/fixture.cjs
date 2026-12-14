"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");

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

function fixture(changeMember = () => {}, { originPins, mediaPins, cleanupPins, now = approvedNow } = {}) {
  const origin = { prepareSha: commit(1), runId: "100", attempt: "1", repoId: "99", location: "swedencentral",
    resourceGroupSha256: blob(1), caVmIdSha256: blob(3), memberVmIdSha256: blob(4),
    createdAt: "2026-12-04T00:00:00.0000000+00:00", expiresAt: "2026-12-04T04:00:00.0000000+00:00", ...originPins };
  const common = { prepareRunId: origin.runId, prepareAttempt: origin.attempt, candidateSha: origin.prepareSha,
    resourceGroupSha256: origin.resourceGroupSha256, leaseCreatedAt: origin.createdAt, leaseExpiresAt: origin.expiresAt };
  const observedAt = minutes => new Date(Date.parse(origin.createdAt) + minutes * 60000).toISOString().replace(/Z$/, "0000+00:00");
  const artifactExpiresAt = new Date(Date.parse(origin.expiresAt) + 86400000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const rootCa = blob(5);
  const ca = wire({ scope: "signed-iis-ca-origin-readback", ...common, caVmIdSha256: origin.caVmIdSha256,
    certSvcState: "Running", rootCaCertificateSha256: rootCa, observedAt: observedAt(11) });
  const member = { scope: "signed-iis-member-origin-readback", ...common, memberVmIdSha256: origin.memberVmIdSha256,
    observedRootCaCertificateSha256: rootCa, localSystem: true, ownedDomain: true, webServerInstalled: true,
    agentServiceAbsent: true, windowsBuild: "20348", observedAt: observedAt(12) };
  changeMember(member);
  const memberBytes = wire(member);
  const cleanup = wire({ resourceGroup: "tt-certops-100-1", candidateSha: origin.prepareSha, runId: origin.runId,
    attempt: origin.attempt, subscriptionSha256: blob(2), cleanupClientSha256: blob(3), janitorWorkflowId: "98", janitorRunId: "99",
    ...cleanupPins });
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
    packageOfflinePublisherNotAfterUtc: artifactExpiresAt };
  const expectedMedia = { expectedSource: media.sourceCommit, expectedWorkflow: media.packageWorkflowCommit,
    expectedLauncherWorkflow: media.launcherWorkflowCommit, standardIisVersion: "0.21.0-rc.2" };

  const repository = { id: 99, full_name: github };
  const run = (id, sha, path) => ({ id: Number(id), path, event: "workflow_dispatch", head_branch: "main", head_sha: sha,
    run_attempt: 1, repository, head_repository: repository, status: "completed", conclusion: "success" });
  const preparedArtifact = { id: 101, name: "disposable-signed-iis-preparation-100-1", expired: false,
    expires_at: artifactExpiresAt, size_in_bytes: originArchive.length, digest: "sha256:" + hash(originArchive),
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
      expires_at: artifactExpiresAt, digest: media[type + "ArtifactDigest"], workflow_run: { id: Number(runId) } });
  }
  const custodyReceipt = wire({ ...media, ...mediaPins });
  expectedMedia.receiptSha256 = hash(custodyReceipt);
  return { metadata, input: { originArchive, custodyReceipt, expectedOrigin: origin, expectedMedia,
    now, read: route => {
      assert.ok(metadata.has(route), "Unexpected offline metadata lookup: " + route);
      return metadata.get(route);
    } } };
}

module.exports = { fixture };
