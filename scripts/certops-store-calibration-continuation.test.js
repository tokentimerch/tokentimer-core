"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const { test } = require("node:test");
const { verifyCompletedReceiverReceipt } = require("../infra/certops-adcs/store-noiis-qualification-inputs.cjs");
const { validateWorkflow } = require("./certops-workflow-security.js");

const digest = value => createHash("sha256").update(value).digest("hex");
const now = Date.now();
const prepared = {
  prepareRunId: "42", prepareAttempt: "1", registrationDigest: "1".repeat(64), preparationDigest: "2".repeat(64),
  custodyDigest: "3".repeat(64), resourceGroup: "tt-certops-42-1", memberVmId: "7d7ff23a-03a6-4e62-9e6e-fb6af7d88f6d",
  expiresAt: new Date(now + 10000).toISOString(),
};
const commit = "a".repeat(40);
const approval = { runId: "43", attempt: "1", reviewer: "tokentimerch", manifestSha256: "4".repeat(64) };
const receiver = {
  workflowCommit: commit, scope: "store-private-media-receiver-infrastructure", calibrationApproval: approval,
  prepareRunId: prepared.prepareRunId, prepareAttempt: prepared.prepareAttempt, registrationSha256: prepared.registrationDigest,
  preparationSha256: prepared.preparationDigest, mediaReceiptSha256: prepared.custodyDigest, resourceGroup: prepared.resourceGroup,
  memberVmId: prepared.memberVmId, expiresAt: prepared.expiresAt, receiverReaderGranted: false, mediaTransferred: false,
  qualificationPassed: false, blobHostname: "ttstoreabcdefghijklm.blob.core.windows.net", endpointPrivateAddress: "10.64.0.7",
  memberPrincipalSha256: "5".repeat(64),
};

function verify(receipt, expectedDigest, at = now) {
  const raw = Buffer.from(JSON.stringify(receipt));
  return verifyCompletedReceiverReceipt(raw, expectedDigest ?? digest(raw), prepared, approval, commit, at);
}

test("binds the completed receiver bytes to the live original preparation and explicit approval", () => {
  assert.deepEqual(verify(receiver), receiver);
  assert.throws(() => verify(receiver, "f".repeat(64)), /receipt bytes changed/);
  assert.throws(() => verify(receiver, undefined, now + 10001), /lease expired/);
  assert.throws(() => verify({ ...receiver, calibrationApproval: { ...approval, runId: "44" } }), /approval differs/);
  for (const changed of [{ prepareAttempt: "2" }, { resourceGroup: "tt-certops-43-1" }, { memberVmId: "other" },
    { mediaReceiptSha256: "6".repeat(64) }, { endpointPrivateAddress: "10.64.0.5" }, { qualificationPassed: true }]) {
    assert.throws(() => verify({ ...receiver, ...changed }));
  }
});

test("continuation only admits a separate protected dispatch with its sanitized output", () => {
  const yaml = createRequire(require.resolve("../node_modules/mocha/package.json"))("js-yaml");
  const name = "certops-adcs-store-calibration.yml";
  const workflow = yaml.load(fs.readFileSync(path.join(__dirname, "../.github/workflows", name), "utf8"));
  assert.deepEqual(validateWorkflow(workflow, name), []);
  for (const change of [candidate => { candidate.on.workflow_run = {}; }, candidate => { delete candidate.jobs.calibration.environment; },
    candidate => { candidate.jobs.calibration.steps[2].run = "echo unreviewed"; },
    candidate => { candidate.jobs.calibration.steps[3].with.path = "**"; }]) {
    const candidate = structuredClone(workflow);
    change(candidate);
    assert.ok(validateWorkflow(candidate, name).length > 0);
  }
});
