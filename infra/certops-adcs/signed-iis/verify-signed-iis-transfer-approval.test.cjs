"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { fixture } = require("./fixture.cjs");
const { buildSignedIisTransferManifest, verifySignedIisTransferApproval } = require("./verify-signed-iis-transfer-approval.cjs");

const workflow = ".github/workflows/certops-adcs-signed-iis-private-receiver.yml";
const workflowCommit = "5".repeat(40);
const alternateCommit = "6".repeat(40);
const privateText = "fixture-private-text";
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const encode = document => Buffer.from(JSON.stringify(document));

function setup() {
  const { input: provenance, metadata } = fixture();
  const { bytes: manifest, sha256: digest } = buildSignedIisTransferManifest({ provenance, workflowCommit });
  const binding = { manifest, digest, runId: "400", attempt: "1", workflowCommit, provenance };
  const repository = { id: 99, full_name: "tokentimerch/tokentimer-core" };
  const run = { id: 400, run_attempt: 1, path: workflow + "@refs/heads/main", event: "workflow_dispatch",
    head_branch: "main", head_sha: workflowCommit, repository, head_repository: repository, status: "in_progress",
    conclusion: null, display_title: "Signed IIS receiver / " + digest };
  const approval = { environments: [{ name: "certops-adcs-lab" }], state: "approved", user: { login: "tokentimerch" } };
  const receiverMetadata = new Map([
    ["/actions/runs/400", run],
    ["/actions/runs/400/approvals", [approval]],
    ["/commits/" + workflowCommit, { sha: workflowCommit, commit: { verification: { verified: true } } }],
  ]);
  return { binding, metadata, run, approval, receiverMetadata, read: async route => receiverMetadata.get(route) };
}

function denied(message) {
  return error => error instanceof Error && message.test(error.message) && !/fixture-private-text/.test(error.stack);
}

test("binds a first-attempt explicit review to exact manifest bytes, separate commits and separate receipts", async () => {
  const { binding, read, run } = setup();
  const approved = await verifySignedIisTransferApproval(binding, read);
  assert.deepEqual(approved, {
    scope: "signed-iis-transfer-approval", runId: "400", attempt: "1", reviewer: "tokentimerch",
    manifestSha256: hash(binding.manifest), workflowCommit, prepareWorkflowCommit: "1".repeat(40),
    mediaSourceCommit: "2".repeat(40), originReceiptSha256: binding.provenance.expectedOrigin.handoff.split(":")[0],
    custodyReceiptSha256: hash(binding.provenance.custodyReceipt),
  });
  assert.notEqual(approved.originReceiptSha256, approved.custodyReceiptSha256);
  run.path = workflow;
  assert.deepEqual(await verifySignedIisTransferApproval(binding, read), approved);
});

test("rejects repinned JSON changes to member, lease, source, receipts and policy before any receiver read", async () => {
  const { binding } = setup();
  for (const edit of [
    document => { document.preparation.memberVmIdSha256 = "6".repeat(64); },
    document => { document.preparation.expiresAt = "2026-12-04T08:00:00.0000000+00:00"; },
    document => { document.media.sourceCommit = workflowCommit; },
    document => { document.workflowCommit = alternateCommit; },
    document => { document.preparation.receiptSha256 = document.media.custodyReceiptSha256; },
    document => { document.media.policySha256 = "6".repeat(64); },
    document => { document.media.unapproved = privateText; },
  ]) {
    const document = JSON.parse(binding.manifest);
    edit(document);
    const manifest = encode(document);
    await assert.rejects(verifySignedIisTransferApproval({ ...binding, manifest, digest: hash(manifest) }, () => {
      assert.fail("Unexpected receiver lookup");
    }), denied(/manifest differs from verified provenance/));
  }
  const duplicated = Buffer.from(binding.manifest.toString().replace('"schema":', '"schema":"bad","schema":'));
  await assert.rejects(verifySignedIisTransferApproval({ ...binding, manifest: duplicated, digest: hash(duplicated) }),
    denied(/manifest differs from verified provenance/));
});

test("rejects the wrong title, no-IIS workflow, refs, repository, attempt, commit and receiver state", async () => {
  const { binding, read, run, receiverMetadata } = setup();
  for (const change of [
    { id: 401 }, { run_attempt: 2 }, { path: workflow + "@refs/heads/other" },
    { path: ".github/workflows/certops-adcs-store-private-receiver.yml" }, { head_branch: "other" },
    { head_sha: alternateCommit }, { event: "push" }, { repository: { id: 100, full_name: run.repository.full_name } },
    { head_repository: { id: 99, full_name: "other/tokentimer-core" } }, { status: "queued" },
    { status: "completed", conclusion: "success" }, { conclusion: "failure" },
  ]) {
    receiverMetadata.set("/actions/runs/400", { ...run, ...change });
    await assert.rejects(verifySignedIisTransferApproval(binding, read), denied(/exact in-progress protected IIS receiver/));
  }
  receiverMetadata.set("/actions/runs/400", { ...run, display_title: "Signed IIS receiver / " + privateText });
  await assert.rejects(verifySignedIisTransferApproval(binding, read), denied(/title does not approve the exact manifest/));
  receiverMetadata.set("/actions/runs/400", run);
  receiverMetadata.get("/commits/" + workflowCommit).commit.verification.verified = false;
  await assert.rejects(verifySignedIisTransferApproval(binding, read), denied(/workflow commit is unverified/));
  await assert.rejects(verifySignedIisTransferApproval({ ...binding, attempt: "2" }, read), denied(/first IIS receiver attempt/));
});

test("requires exactly one explicit approval for the existing environment and account", async () => {
  const { binding, approval, read, receiverMetadata } = setup();
  for (const history of [
    [], [approval, approval], [{ ...approval, state: "rejected" }], [{ ...approval, user: { login: privateText } }],
    [{ ...approval, environments: [{ name: "unprotected" }] }], [approval, {}],
  ]) {
    receiverMetadata.set("/actions/runs/400/approvals", history);
    await assert.rejects(verifySignedIisTransferApproval(binding, read), denied(/approval/));
  }
});

test("preflight refuses custody source and expired artifacts and hides adapter errors", async () => {
  const { binding, metadata, read } = setup();
  const untrusted = { ...binding.provenance, expectedMedia: { ...binding.provenance.expectedMedia, expectedSource: privateText } };
  await assert.rejects(verifySignedIisTransferApproval({ ...binding, provenance: untrusted }, read), denied(/provenance rejected/));
  await assert.rejects(verifySignedIisTransferApproval(binding, () => { throw new Error(privateText); }),
    denied(/receiver metadata could not be read/));
  metadata.get("actions/artifacts/301").expired = true;
  await assert.rejects(verifySignedIisTransferApproval(binding, read), denied(/provenance rejected/));
});
