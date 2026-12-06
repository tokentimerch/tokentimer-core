"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { fixture } = require("./fixture.cjs");
const { WORKFLOW, buildSignedIisTransferManifest } = require("./verify-signed-iis-transfer-approval.cjs");
const { openSignedIisReceiver, prepareSignedIisReceiverDispatch } = require("./open-signed-iis-receiver.cjs");

const repo = "tokentimerch/tokentimer-core";
const subscription = "01234567-89ab-cdef-0123-456789abcdef";
const workflowCommit = "5".repeat(40);
const caId = "11111111-1111-1111-1111-111111111111";
const memberId = "22222222-2222-2222-2222-222222222222";
const groupId = "/subscriptions/" + subscription + "/resourceGroups/tt-certops-100-1";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const base64 = value => Buffer.from(JSON.stringify(value)).toString("base64");

function ready() {
  const { input, metadata } = fixture(undefined, { originPins: {
    resourceGroupSha256: hash(groupId), caVmIdSha256: hash(caId), memberVmIdSha256: hash(memberId),
  } });
  const { bytes, sha256 } = buildSignedIisTransferManifest({ provenance: input, workflowCommit });
  const { repoId, ...origin } = input.expectedOrigin;
  const repository = { id: Number(repoId), full_name: repo };
  const request = { manifestBase64: bytes.toString("base64"), custodyReceiptBase64: input.custodyReceipt.toString("base64"),
    origin, media: input.expectedMedia };
  const env = {
    GITHUB_REPOSITORY: repo, GITHUB_REPOSITORY_ID: repoId, GITHUB_RUN_ID: "400", GITHUB_RUN_ATTEMPT: "1",
    GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_REF: "refs/heads/main",
    GITHUB_WORKFLOW_REF: repo + "/" + WORKFLOW + "@refs/heads/main",
    GITHUB_SHA: workflowCommit, GITHUB_WORKFLOW_SHA: workflowCommit, IIS_REVIEWED_WORKFLOW_SHA: workflowCommit,
    IIS_MANIFEST_SHA256: sha256, IIS_REQUEST_BASE64: base64(request), AZURE_SUBSCRIPTION_ID: subscription,
  };
  metadata.set("commits/" + workflowCommit, { sha: workflowCommit, commit: { verification: { verified: true } } });
  metadata.set("actions/runs/400", { id: 400, run_attempt: 1, path: WORKFLOW, repository, head_repository: repository,
    head_branch: "main", head_sha: workflowCommit, event: "workflow_dispatch", status: "in_progress", conclusion: null,
    display_title: "Signed IIS receiver / " + sha256 });
  metadata.set("actions/runs/400/approvals", [{ state: "approved", user: { login: "tokentimerch" },
    environments: [{ name: "certops-adcs-lab" }] }]);
  const tags = { purpose: "certops-adcs-qualification", candidateSha: origin.prepareSha, expiresAt: origin.expiresAt };
  const vm = (name, vmId) => ({ vmId, id: groupId + "/providers/Microsoft.Compute/virtualMachines/" + name,
    provisioningState: "Succeeded", tags });
  const target = { group: { id: groupId, name: "tt-certops-100-1", properties: { provisioningState: "Succeeded" },
    location: origin.location, tags: { ...tags, createdAt: origin.createdAt } },
  ca: vm("domain-ca", caId), member: vm("windows-agent", memberId) };
  let arm = 0;
  let newDownload = 0;
  const adapters = {
    read: route => metadata.get(route),
    download: (id, artifact) => {
      newDownload++;
      assert.equal(id, "101");
      assert.equal(artifact.digest, "sha256:" + hash(input.originArchive));
      return input.originArchive;
    },
    readArm: (actualSubscription, actualOrigin) => {
      arm++;
      assert.equal(actualSubscription, subscription);
      assert.equal(actualOrigin.memberVmIdSha256, hash(memberId));
      return target;
    },
  };
  return { env, request, adapters, metadata, target, clock: () => input.now, arm: () => arm, download: () => newDownload };
}

test("protected gateway returns bounded origin only after GitHub approval and original CA/member validation", async () => {
  const caseIis = ready();
  const result = await openSignedIisReceiver(caseIis.env, caseIis.adapters, caseIis.clock);
  assert.equal(caseIis.arm(), 1);
  assert.equal(result.scope, "signed-iis-receiver-bootstrap-readback-v1");
  assert.equal(result.memberVmIdSha256, hash(memberId));
  assert.equal(result.caVmIdSha256, hash(caId));
  assert.equal(result.rootCaCertificateSha256, "5".repeat(64));
  assert.equal(result.manifestSha256, caseIis.env.IIS_MANIFEST_SHA256);
  assert.equal(result.resourceGroupSha256, hash(groupId));
  assert.ok(!JSON.stringify(result).includes(memberId));
});

test("request schema, manifest digest, and exact target workflow fail before download", async () => {
  const caseIis = ready();
  for (const edit of [
    env => { env.IIS_MANIFEST_SHA256 = "c".repeat(64); },
    env => { env.GITHUB_WORKFLOW_REF = repo + "/.github/workflows/certops-adcs-store-private-receiver.yml@refs/heads/main"; },
    env => { env.IIS_REQUEST_BASE64 = base64({ ...caseIis.request, unknown: "unreviewed" }); },
    env => { env.IIS_REQUEST_BASE64 = base64({ ...caseIis.request, observerCollectorProofBase64: "not base64" }); },
  ]) {
    const env = { ...caseIis.env };
    edit(env);
    await assert.rejects(openSignedIisReceiver(env, caseIis.adapters, caseIis.clock));
  }
  assert.equal(caseIis.download(), 0);
  assert.equal(caseIis.arm(), 0);
});

test("native IIS dispatch preparation cannot reuse an ordinary receiver bootstrap", () => {
  const { input } = fixture();
  assert.throws(() => prepareSignedIisReceiverDispatch({
    provenance: input, reviewedWorkflowSha: workflowCommit, now: input.now,
  }), /original collector and domain member identity/);
});

test("missing approval forbids ARM access and an altered original member forbids the readback", async () => {
  const caseIis = ready();
  const approval = caseIis.metadata.get("actions/runs/400/approvals");
  caseIis.metadata.set("actions/runs/400/approvals", []);
  await assert.rejects(openSignedIisReceiver(caseIis.env, caseIis.adapters, caseIis.clock), /explicit certops-adcs-lab IIS approval/);
  assert.equal(caseIis.arm(), 0);
  caseIis.metadata.set("actions/runs/400/approvals", approval);
  caseIis.target.member.vmId = caId;
  await assert.rejects(openSignedIisReceiver(caseIis.env, caseIis.adapters, caseIis.clock), /original IIS CA or member changed/);
  assert.equal(caseIis.arm(), 1);
});
