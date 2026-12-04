"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { verifySignedIisIntakeForCa } = require("./prepare-signed-iis-intake.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const record = value => {
  const bytes = Buffer.from(JSON.stringify(value));
  return { bytes, sha256: hash(bytes) };
};
const now = Date.parse("2026-12-04T01:00:00Z");

function fixture({ editPlan, editReceipt, editStaged } = {}) {
  const leaseCreatedAt = "2026-12-04T00:00:00.0000000+00:00";
  const expiresAt = "2026-12-04T04:00:00.0000000+00:00";
  const resourceGroupId = "/subscriptions/10000000-0000-4000-8000-000000000001/resourceGroups/tt-certops-420-1";
  const workflowCommit = "a".repeat(40);
  const media = { sourceCommit: "b".repeat(40), standardIisVersion: "0.21.0-rc.2", custodyReceiptSha256: hash("custody"),
    archiveSha256: hash("archive"), launcherSha256: hash("launcher"), policySha256: hash("policy") };
  const preparation = { workflowCommit: "c".repeat(40), receiptSha256: hash("preparation"),
    memberVmIdSha256: hash("member UUID"), memberMachineSidSha256: hash("machine SID"), expiresAt };
  const observerCollector = { scope: "signed-iis-observer-collector-media-v1", mediaSourceCommit: media.sourceCommit,
    archiveSha256: media.archiveSha256, binarySha256: hash("collector"), nativeAdmission: false,
    expiresAt: "2026-12-04T03:00:00Z" };
  const manifestRecord = record({ schema: "certops-adcs-signed-iis-transfer-v1", workflowCommit, media, preparation, observerCollector });
  const originRecord = record({ scope: "signed-iis-receiver-bootstrap-readback-v1", reviewer: "tokentimerch", runId: "431", attempt: "1",
    prepareRunId: "420", prepareAttempt: "1", prepareWorkflowCommit: preparation.workflowCommit, workflowCommit,
    originReceiptSha256: preparation.receiptSha256, manifestSha256: manifestRecord.sha256, expiresAt,
    memberVmIdSha256: preparation.memberVmIdSha256, caVmIdSha256: hash("CA UUID"), resourceGroupSha256: hash(resourceGroupId),
    custodyReceiptSha256: media.custodyReceiptSha256, mediaSourceCommit: media.sourceCommit });
  const stem = "tokentimer-agent-" + media.standardIisVersion + "-windows-amd64";
  const plan = { scope: "signed-iis-private-intake-plan-v1", resourceGroupId, resourceGroupSha256: hash(resourceGroupId),
    receiverRunId: "431", receiverAttempt: "1", receiverWorkflowCommit: workflowCommit, prepareWorkflowCommit: preparation.workflowCommit,
    receiverReadbackSha256: originRecord.sha256, manifestSha256: manifestRecord.sha256, leaseCreatedAt, expiresAt,
    memberVmIdSha256: preparation.memberVmIdSha256, memberMachineSidSha256: preparation.memberMachineSidSha256,
    custodyReceiptSha256: media.custodyReceiptSha256, version: media.standardIisVersion,
    acceptanceRuntimeSha256: hash("member runtime"), ciphertextSha256: hash("ciphertext"),
    observerCollectorSha256: record(observerCollector).sha256, observerCollectorPeSha256: observerCollector.binarySha256,
    observerCollectorExpiresAt: observerCollector.expiresAt,
    files: { [stem + ".tgz"]: media.archiveSha256, [stem + ".inventory.json"]: hash("inventory"),
      [stem + ".inventory.json.p7"]: hash("signed inventory"), [stem + ".cdx.json"]: hash("sbom"),
      "tokentimer-agent-launcher.exe": media.launcherSha256, "launcher-policy.json": media.policySha256,
      "package-receipt.json": hash("package receipt"), "launcher-receipt.json": hash("launcher receipt") }, ...editPlan };
  const intakePlan = record(plan);
  const staged = record({ scope: "signed-iis-live-intake-staged-readback-v1", planSha256: intakePlan.sha256,
    manifestSha256: manifestRecord.sha256, memberVmIdSha256: plan.memberVmIdSha256, packageSha256: media.archiveSha256,
    inventorySha256: plan.files[stem + ".inventory.json"], installedFilesSha256: hash("expected signed installation"),
    observerCollectorSha256: plan.observerCollectorSha256, observerCollectorPeSha256: plan.observerCollectorPeSha256,
    qualificationPassed: false, ...editStaged });
  const memberIntake = record({ scope: "signed-iis-member-intake-readback-v1", planSha256: intakePlan.sha256,
    manifestSha256: manifestRecord.sha256, receiverRunId: plan.receiverRunId, ciphertextSha256: plan.ciphertextSha256,
    status: "passed", qualificationPassed: false, serviceAbsentBefore: true, serviceAbsentAfter: true, mediaVerified: true,
    cleanupVerified: true, acceptanceRuntimeSha256: plan.acceptanceRuntimeSha256,
    liveStagedReadbackBase64: staged.bytes.toString("base64"), liveStagedReadbackSha256: staged.sha256,
    memberMachineSidSha256: plan.memberMachineSidSha256, ...editReceipt });
  return { manifestRecord, originRecord, intakePlan, memberIntake };
}

test("CA admission can read the exact scoped IIS member intake and its nested media readback", () => {
  const records = fixture();
  const joined = verifySignedIisIntakeForCa(records, now);
  assert.equal(joined.memberIntakeSha256, records.memberIntake.sha256);
  assert.equal(joined.manifestSha256, records.manifestRecord.sha256);
  assert.equal(joined.packageSha256, hash("archive"));
  assert.equal(joined.observerCollectorPeSha256, hash("collector"));
  assert.equal(joined.caVmIdSha256, hash("CA UUID"));
  assert.equal(joined.memberMachineSidSha256, hash("machine SID"));
  assert.equal(joined.qualificationPassed, false);
});

test("CA admission refuses missing, substituted, stale and incomplete original IIS readbacks", () => {
  for (const edit of [
    { editPlan: { memberMachineSidSha256: hash("foreign member SID") } },
    { editPlan: { receiverWorkflowCommit: "d".repeat(40) } },
    { editPlan: { files: { "launcher-policy.json": hash("policy only") } } },
    { editReceipt: { cleanupVerified: false } },
    { editReceipt: { serviceAbsentAfter: false } },
    { editReceipt: { liveStagedReadbackBase64: undefined } },
    { editReceipt: { liveStagedReadbackSha256: hash("foreign bytes") } },
    { editStaged: { packageSha256: hash("foreign signed package") } },
    { editStaged: { observerCollectorPeSha256: hash("foreign collector") } },
    { editStaged: { qualificationPassed: true } },
  ]) assert.throws(() => verifySignedIisIntakeForCa(fixture(edit), now));
  const records = fixture();
  assert.throws(() => verifySignedIisIntakeForCa({ ...records, memberIntake: { ...records.memberIntake, sha256: hash("other") } }, now),
    /Exact approved IIS intake record/);
  assert.throws(() => verifySignedIisIntakeForCa(records, Date.parse("2026-12-04T03:15:00Z")), /original live IIS collector/);
  assert.throws(() => verifySignedIisIntakeForCa(records, Date.parse("2026-12-04T04:00:00Z")), /member lease is inactive/);
});
