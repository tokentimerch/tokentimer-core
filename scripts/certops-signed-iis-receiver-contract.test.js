"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { createRequire } = require("node:module");
const yaml = createRequire(require.resolve("mocha/package.json"))("js-yaml");
const artifactZip = require("./certops-artifact-zip.cjs");
const { validateWorkflow } = require("./certops-workflow-security");
const { fixture } = require("../infra/certops-adcs/signed-iis/fixture.cjs");
const { WORKFLOW, buildSignedIisTransferManifest } = require("../infra/certops-adcs/signed-iis/verify-signed-iis-transfer-approval.cjs");
const { openSignedIisReceiver } = require("../infra/certops-adcs/signed-iis/open-signed-iis-receiver.cjs");
const { verifySignedIisBlobRegistration } = require("../infra/certops-adcs/signed-iis/signed-iis-private-binding.cjs");

const root = path.join(__dirname, "..");
const sourceWorkflow = ".github/workflows/certops-enterprise-adcs-qualification.yml";
const repo = "tokentimerch/tokentimer-core";
const workflowCommit = "5".repeat(40);
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const b64 = value => Buffer.from(JSON.stringify(value)).toString("base64");
const workflow = file => yaml.load(fs.readFileSync(path.join(root, file), "utf8"));

test("IIS producer requires the separate cleanup proof before lab work and original artifact before retention", () => {
  const producer = workflow(sourceWorkflow);
  const name = path.basename(sourceWorkflow);
  assert.deepEqual(validateWorkflow(producer, name), []);
  for (const mutate of [
    value => { value.jobs["iis-janitor"].environment = "certops-adcs-lab"; },
    value => { value.jobs["iis-janitor"].steps[2].run = "./infra/certops-adcs/remove-expired-labs.ps1"; },
    value => { value.jobs.lab.needs = ["plan"]; },
    value => { value.jobs.lab.env.IIS_JANITOR_PROOF_SHA256 = "foreign proof"; },
    value => { value.jobs.lab.steps.find(step => step.id === "iis-preparation").with.path = "qualification-results/other.json"; },
    value => { value.jobs.lab.steps.find(step => step.id === "iis-handoff").env.IIS_ORIGIN_ARTIFACT_DIGEST = "foreign ZIP"; },
    value => { value.jobs.lab.steps.find(step => step.name === "Destroy owned temporary resources").env.IIS_EXPECTED_HANDOFF = ""; },
  ]) {
    const changed = structuredClone(producer);
    mutate(changed);
    assert.ok(validateWorkflow(changed, name).length > 0);
  }
});

test("IIS receiver accepts only the exact protected job and a single success receipt", () => {
  const receiver = workflow(WORKFLOW);
  assert.deepEqual(validateWorkflow(receiver, path.basename(WORKFLOW)), []);
  for (const mutate of [
    value => { value.on.push = {}; },
    value => { value["run-name"] = "Signed IIS receiver"; },
    value => { value.jobs.receiver.if = "github.ref == 'refs/heads/main'"; },
    value => { value.jobs.receiver.environment = "certops-adcs-cleanup"; },
    value => { value.jobs.receiver.permissions.actions = "write"; },
    value => { value.jobs.receiver.container = "other-runtime"; },
    value => { value.jobs.receiver.steps[0].with.ref = "main"; },
    value => { value.jobs.receiver.steps[2].run = "node other-receiver.cjs"; },
    value => { value.jobs.receiver.steps[3].if = "always()"; },
    value => { value.jobs.receiver.steps[3].with.path = "qualification-results/another.json"; },
  ]) {
    const changed = structuredClone(receiver);
    mutate(changed);
    assert.ok(validateWorkflow(changed, path.basename(WORKFLOW)).length > 0);
  }
  assert.ok(validateWorkflow(receiver, "certops-unrelated.yml").length > 0);
});

test("receiver accepts the real preparation writer's ZIP and binds its origin before ARM", async t => {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "tt-iis-receiver-contract-"));
  assert.equal(path.dirname(scratch), path.resolve(os.tmpdir()));
  t.after(() => {
    assert.equal(path.dirname(fs.realpathSync(scratch)), fs.realpathSync(os.tmpdir()));
    fs.rmSync(scratch, { recursive: true });
  });
  const produced = JSON.parse(execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-File",
    path.join(__dirname, "fixtures/signed-iis-produced-readback.ps1"), "-FixtureDirectory", scratch],
  { encoding: "utf8", timeout: 15000, stdio: ["ignore", "pipe", "pipe"], windowsHide: true }));
  assert.equal(produced.workflowRef, repo + "/" + sourceWorkflow + "@refs/heads/main");
  const archive = fs.readFileSync(path.join(scratch, "preparation.zip"));
  const entries = artifactZip.read(archive);
  assert.deepEqual([...entries.keys()], ["signed-iis-preparation.json"]);
  const original = JSON.parse(entries.get("signed-iis-preparation.json"));
  assert.equal(original.cleanupProofBase64, produced.janitorProofBase64);
  assert.equal(original.cleanupProofSha256, hash(Buffer.from(produced.janitorProofBase64, "base64")));
  const { input: product, metadata } = fixture();
  const { repoId } = product.expectedOrigin;
  const { prepareSha, runId, attempt, arm, handoff } = produced;
  const [receiptSha, artifactId, zipSha] = handoff.split(":");
  assert.equal(receiptSha, hash(entries.get("signed-iis-preparation.json")));
  assert.equal(zipSha, hash(archive));

  const prepared = { prepareSha, runId, attempt, handoff, resourceGroupSha256: hash(arm.group.id),
    cleanupProofSha256: original.cleanupProofSha256, caVmIdSha256: hash(arm.ca.vmId), memberVmIdSha256: hash(arm.member.vmId),
    location: arm.group.location, createdAt: arm.group.tags.createdAt, expiresAt: arm.group.tags.expiresAt };
  const repository = { id: Number(repoId), full_name: repo };
  const prepRunRoute = "actions/runs/" + runId + "/attempts/" + attempt;
  const prepRun = { id: Number(runId), run_attempt: Number(attempt), path: sourceWorkflow, head_branch: "main", head_sha: prepareSha,
    event: "workflow_dispatch", repository, head_repository: repository, status: "completed", conclusion: "success" };
  metadata.set(prepRunRoute, prepRun);
  metadata.set("actions/artifacts/" + artifactId, { id: Number(artifactId), name: "disposable-signed-iis-preparation-" + runId + "-" + attempt,
    expired: false, expires_at: new Date(Date.now() + 3600000).toISOString(), size_in_bytes: archive.length, digest: "sha256:" + zipSha,
    workflow_run: { id: Number(runId), repository_id: Number(repoId), head_repository_id: Number(repoId), head_branch: "main", head_sha: prepareSha } });
  for (const sha of [prepareSha, workflowCommit]) {
    metadata.set("commits/" + sha, { sha, commit: { verification: { verified: true } } });
  }
  for (const id of ["201", "301"]) {
    metadata.get("actions/artifacts/" + id).expires_at = new Date(Date.now() + 3600000).toISOString();
  }
  const custody = JSON.parse(product.custodyReceipt);
  custody.packageOfflinePublisherNotAfterUtc = new Date(Date.now() + 3600000).toISOString();
  const custodyReceipt = Buffer.from(JSON.stringify(custody));
  const expectedMedia = { ...product.expectedMedia, receiptSha256: hash(custodyReceipt) };
  const read = route => metadata.get(route);
  const verified = buildSignedIisTransferManifest({ workflowCommit,
    provenance: { expectedOrigin: { ...prepared, repoId }, expectedMedia, custodyReceipt, originArchive: archive, read } });
  assert.equal(verified.document.preparation.receiptSha256, receiptSha);
  assert.equal(verified.document.preparation.memberMachineSidSha256, produced.memberMachineSidSha256);
  assert.equal(verified.document.media.sourceCommit, product.expectedMedia.expectedSource);
  assert.notEqual(verified.document.preparation.workflowCommit, verified.document.media.sourceCommit);
  assert.notEqual(verified.document.preparation.receiptSha256, verified.document.media.custodyReceiptSha256);

  const receiver = { ...prepRun, id: 777, run_attempt: 1, path: WORKFLOW, head_sha: workflowCommit,
    status: "in_progress", conclusion: null, display_title: "Signed IIS receiver / " + verified.sha256 };
  metadata.set("actions/runs/777", receiver);
  metadata.set("actions/runs/777/approvals", [{ state: "approved", user: { login: "tokentimerch" },
    environments: [{ name: "certops-adcs-lab" }] }]);
  const env = { GITHUB_REPOSITORY: repo, GITHUB_REPOSITORY_ID: repoId, GITHUB_RUN_ID: "777", GITHUB_RUN_ATTEMPT: "1",
    GITHUB_EVENT_NAME: "workflow_dispatch", GITHUB_REF: "refs/heads/main", GITHUB_WORKFLOW_REF: repo + "/" + WORKFLOW + "@refs/heads/main",
    GITHUB_SHA: workflowCommit, GITHUB_WORKFLOW_SHA: workflowCommit, IIS_REVIEWED_WORKFLOW_SHA: workflowCommit,
    IIS_MANIFEST_SHA256: verified.sha256, AZURE_SUBSCRIPTION_ID: produced.subscriptionId,
    IIS_REQUEST_BASE64: b64({ origin: prepared, media: expectedMedia, manifestBase64: verified.bytes.toString("base64"),
      custodyReceiptBase64: custodyReceipt.toString("base64") }) };
  let armReads = 0;
  const adapters = { read, download: id => { assert.equal(id, artifactId); return archive; },
    readArm: () => { armReads++; return arm; } };
  const bound = await openSignedIisReceiver(env, adapters);
  assert.equal(bound.scope, "signed-iis-receiver-bootstrap-readback-v1");
  assert.equal(bound.prepareRunId, runId);
  assert.equal(bound.memberVmIdSha256, prepared.memberVmIdSha256);
  assert.equal(bound.rootCaCertificateSha256, "b".repeat(64));
  assert.equal(armReads, 1);
  assert.ok(!Object.hasOwn(bound, "cleanupProofBase64"));
  const receiverBytes = Buffer.from(JSON.stringify(bound));
  const registered = verifySignedIisBlobRegistration({
    receiverBytes, receiverSha256: hash(receiverBytes), preparationBytes: entries.get("signed-iis-preparation.json"),
    subscriptionId: produced.subscriptionId, provisionClientId: produced.provisionClientId,
    janitorWorkflow: { id: 99, path: ".github/workflows/certops-adcs-lab-janitor.yml", state: "active" },
    janitorRun: { id: 100, workflow_id: 99, repository, status: "completed", conclusion: "success", event: "schedule", head_branch: "main" },
  });
  assert.equal(registered.cleanupProofSha256, original.cleanupProofSha256);
  assert.equal(registered.bicep.candidateSha, prepared.prepareSha);
  assert.equal(registered.bicep.expiry, original.expiresAt);
  prepRun.path = ".github/workflows/certops-adcs-store-noiis-prepare.yml";
  await assert.rejects(openSignedIisReceiver(env, adapters), /provenance rejected/);
  assert.equal(armReads, 1);
  prepRun.path = sourceWorkflow;
  receiver.display_title = "Signed IIS receiver / " + "d".repeat(64);
  await assert.rejects(openSignedIisReceiver(env, adapters), /title does not approve/);
  assert.equal(armReads, 1);
});
