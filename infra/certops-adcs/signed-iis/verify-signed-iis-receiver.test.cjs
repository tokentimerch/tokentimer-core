"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { fixture } = require("./fixture.cjs");
const { WORKFLOW, TITLE_PREFIX, buildSignedIisTransferManifest } =
  require("./verify-signed-iis-transfer-approval.cjs");
const { verifySignedIisReceiverAdmission, verifySignedIisReceiverReadback } = require("./verify-signed-iis-receiver.cjs");

const encode = data => Buffer.from(JSON.stringify(data));
const hash = data => createHash("sha256").update(data).digest("hex");
const version = "0.21.0-rc.2";
const stem = "tokentimer-agent-" + version + "-windows-amd64";
const archiveName = stem + ".tgz";
const launcherName = "tokentimer-agent-launcher.exe";
const policyName = "launcher-policy.json";
const subscriptionId = "01234567-89ab-cdef-0123-456789abcdef";
const groupId = "/subscriptions/" + subscriptionId + "/resourceGroups/tt-certops-100-1";
const caId = "11111111-1111-1111-1111-111111111111";
const memberId = "22222222-2222-2222-2222-222222222222";
const workflowCommit = "5".repeat(40);

function syntheticMedia() {
  const payloads = new Map([archiveName, stem + ".inventory.json", stem + ".inventory.json.p7",
    stem + ".cdx.json", policyName, launcherName].map(name => [name, Buffer.from("synthetic bytes for " + name)]));
  const digest = name => hash(payloads.get(name));
  const policySha256 = digest(policyName);
  const archiveSha256 = digest(archiveName);
  const launcherSha256 = digest(launcherName);
  const common = { sourceCommit: "2".repeat(40), architecture: "amd64", disposition: "lab-only",
    launcherPolicySha256: policySha256, encryptedHandoffSha256: "b".repeat(64) };
  payloads.set("package-receipt.json", encode({ ...common, workflowCommit: "3".repeat(40), runId: "200", runAttempt: "1",
    launcherRequiredBeforeInstallation: true, archive: archiveName, archiveSha256, inventorySha256: digest(stem + ".inventory.json"),
    cmsSha256: digest(stem + ".inventory.json.p7"), sbomSha256: digest(stem + ".cdx.json") }));
  payloads.set("launcher-receipt.json", encode({ ...common, workflowCommit: "4".repeat(40), runId: "300", runAttempt: "1",
    launcher: launcherName, signedLauncherSha256: launcherSha256, packageWorkflowCommit: "3".repeat(40),
    packageRunId: "200", packageRunAttempt: "1", packageArtifactId: "201" }));
  return { payloads, mediaPins: { packageSha256: archiveSha256, launcherSha256, policySha256,
    packageReceiptSha256: digest("package-receipt.json"), launcherReceiptSha256: digest("launcher-receipt.json") } };
}

function setup() {
  const { payloads, mediaPins } = syntheticMedia();
  const { input: provenance } = fixture(undefined, { mediaPins, originPins: {
    resourceGroupSha256: hash(groupId), caVmIdSha256: hash(caId), memberVmIdSha256: hash(memberId),
  } });
  const { bytes: manifest, sha256: digest } = buildSignedIisTransferManifest({ provenance, workflowCommit });
  const binding = { manifest, digest, runId: "400", attempt: "1", workflowCommit, provenance };
  const repo = { id: 99, full_name: "tokentimerch/tokentimer-core" };
  const run = { id: 400, run_attempt: 1, path: WORKFLOW + "@refs/heads/main", event: "workflow_dispatch",
    head_branch: "main", head_sha: workflowCommit, repository: repo, head_repository: repo, status: "in_progress",
    conclusion: null, display_title: TITLE_PREFIX + digest };
  const metadata = new Map([
    ["/actions/runs/400", run],
    ["/actions/runs/400/approvals", [{ environments: [{ name: "certops-adcs-lab" }], state: "approved", user: { login: "tokentimerch" } }]],
    ["/commits/" + workflowCommit, { sha: workflowCommit, commit: { verification: { verified: true } } }],
  ]);
  const { prepareSha, expiresAt, createdAt, location } = provenance.expectedOrigin;
  const tags = { purpose: "certops-adcs-qualification", candidateSha: prepareSha, expiresAt };
  const vm = (name, vmId) => ({ id: groupId + "/providers/Microsoft.Compute/virtualMachines/" + name,
    provisioningState: "Succeeded", vmId, tags: { ...tags } });
  const armOrigin = {
    group: { id: groupId, name: "tt-certops-100-1", location, properties: { provisioningState: "Succeeded" },
      tags: { ...tags, createdAt } },
    ca: vm("domain-ca", caId), member: vm("windows-agent", memberId),
  };
  return { request: { binding, subscriptionId, armOrigin }, payloads, mediaPins, read: route => metadata.get(route),
    clock: () => provenance.now };
}

function createArchive(zipPath, payloads) {
  const result = spawnSync(process.platform === "win32" ? "python" : "python3", ["-c", [
    "import base64,json,sys,zipfile",
    "with zipfile.ZipFile(sys.argv[1], 'x', zipfile.ZIP_DEFLATED) as z:",
    "  for name,data in json.load(sys.stdin): z.writestr(name,base64.b64decode(data))",
  ].join("\n"), zipPath], { input: encode([...payloads].map(([name, value]) => [name, value.toString("base64")])),
    timeout: 10000, windowsHide: true });
  assert.ifError(result.error);
  assert.equal(result.status, 0);
}

async function withZip(payloads, run) {
  const root = fs.mkdtempSync(path.join(__dirname, "fixture-iis-"));
  assert.equal(path.dirname(root), __dirname);
  try {
    const zipPath = path.join(root, "synthetic.zip");
    createArchive(zipPath, payloads);
    const privateStageParent = path.join(root, "private");
    fs.mkdirSync(privateStageParent, { mode: 0o700 });
    try {
      return await run({ zipPath, privateStageParent });
    } finally {
      assert.deepEqual(fs.readdirSync(privateStageParent), [], "Plaintext staging must be removed");
    }
  } finally {
    fs.rmSync(root, { recursive: true });
  }
}

test("verifies protected provenance, original ARM scope, and both measured media digests", async () => {
  const { request, read, clock, payloads, mediaPins } = setup();
  const verified = await withZip(payloads, paths => verifySignedIisReceiverReadback({ ...request, ...paths }, read, clock));
  assert.equal(verified.scope, "signed-iis-receiver-media-readback-v1");
  assert.equal(verified.approval.manifestSha256, request.binding.digest);
  assert.equal(verified.approval.originReceiptSha256, request.binding.provenance.expectedOrigin.handoff.split(":")[0]);
  assert.equal(verified.archiveSha256, mediaPins.packageSha256);
  assert.equal(verified.launcherSha256, mediaPins.launcherSha256);
  assert.equal(verified.policySha256, mediaPins.policySha256);
});

test("rejects the other subscription, group, CA, member or expired lease before opening any media", async () => {
  const { request, read, clock } = setup();
  await assert.rejects(verifySignedIisReceiverAdmission({ ...request, subscriptionId: caId }, read, clock), /protected subscription/);
  for (const substitute of [
    value => { value.group.tags.expiresAt = "2026-12-04T09:00:00.0000000+00:00"; },
    value => { value.ca.vmId = memberId; },
    value => { value.member.id = value.ca.id; },
    value => { value.member.vmId = caId; },
    value => { value.member.provisioningState = "Updating"; },
  ]) {
    const armOrigin = structuredClone(request.armOrigin);
    substitute(armOrigin);
    await assert.rejects(verifySignedIisReceiverReadback({ ...request, armOrigin }, read, clock), /original IIS/);
  }
  const expired = () => Date.parse(request.binding.provenance.expectedOrigin.expiresAt);
  await assert.rejects(verifySignedIisReceiverAdmission(request, read, expired), /IIS preparation.*provenance rejected/);
});

test("rejects the manifest or missing protected approval before opening any media", async () => {
  const { request, read, clock } = setup();
  const wrongManifest = { ...request.binding, digest: "f".repeat(64) };
  await assert.rejects(verifySignedIisReceiverReadback({ ...request, binding: wrongManifest }, read, clock),
    /manifest differs from verified provenance/);
  const unapproved = route => route.endsWith("/approvals") ? [] : read(route);
  await assert.rejects(verifySignedIisReceiverReadback(request, unapproved, clock), /explicit certops-adcs-lab IIS approval/);
});

test("rejects substitution of the archive, launcher, inventory, or package receipt", async () => {
  const { request, read, clock, payloads } = setup();
  for (const file of [archiveName, launcherName, stem + ".inventory.json", "package-receipt.json"]) {
    const changed = new Map(payloads);
    changed.set(file, Buffer.from("replacement"));
    await withZip(changed, paths => assert.rejects(verifySignedIisReceiverReadback({ ...request, ...paths }, read, clock),
      /digest mismatch/));
  }
});

test("rejects a ninth entry, a path alias, and a duplicate entry", async () => {
  const { request, read, clock, payloads } = setup();
  const entries = [...payloads];
  for (const changed of [
    [...entries, ["collector.exe", Buffer.from("extra")]],
    entries.map(([name, bytes]) => [name === policyName ? "../" + name : name, bytes]),
    entries.map(([name, bytes]) => [name === policyName ? launcherName : name, bytes]),
  ]) {
    await withZip(changed, paths => assert.rejects(verifySignedIisReceiverReadback({ ...request, ...paths }, read, clock),
      /ZIP intake refused/));
  }
});
