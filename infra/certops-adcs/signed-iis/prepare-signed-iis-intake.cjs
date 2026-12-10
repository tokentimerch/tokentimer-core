"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { requireApprovedDestination } = require("./run-signed-iis-private-send.cjs");
const { prepareSignedIisPrivateMemberHandoff, verifySignedIisWriterAbsence } = require("./verify-signed-iis-member-handoff.cjs");

const SHA = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const LEASE_UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}\+00:00$/;
const HASH_LIMIT = 8192;
const INVENTORY_LIMIT = 16 * 1024 * 1024;
const INSTALLED_FILES = Object.freeze(["bin/tokentimer-agent-host-amd64.exe", "runtime/amd64/node.exe",
  "bin/tokentimer-agent.js", "src/index.js", "package.json", "src/capabilities/qualified-capabilities.json"]);
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const matchId = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();

function readRecord(record, scope, field = "scope") {
  assert.match(record.sha256, SHA);
  const bytes = record.bytes;
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= HASH_LIMIT && sha(bytes) === record.sha256,
    "Exact approved IIS intake record required");
  const document = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(document?.[field] === scope && wire(document).equals(bytes), "Unexpected IIS intake record");
  return document;
}

function verifySignedIisMediaFiles(files, version) {
  assert.match(version, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  const stem = "tokentimer-agent-" + version + "-windows-amd64";
  assert.deepEqual(Object.keys(files).sort(), [stem + ".tgz", stem + ".inventory.json", stem + ".inventory.json.p7",
    stem + ".cdx.json", "launcher-policy.json", "tokentimer-agent-launcher.exe", "package-receipt.json", "launcher-receipt.json"].sort());
  for (const pin of Object.values(files)) assert.match(pin, SHA);
  return stem;
}

function selectSignedInstalledFiles(inventory, staged, version) {
  assert.equal(inventory.schemaVersion, 1);
  assert.equal(inventory.architecture, "amd64");
  assert.equal(inventory.version, version);
  assert.equal(inventory.sourceCommit, staged.sourceCommit);
  assert.equal(inventory.archive.sha256, staged.packageSha256);
  assert.ok(Array.isArray(inventory.files) && inventory.files.length <= 12000);
  return INSTALLED_FILES.map(relative => {
    const rows = inventory.files.filter(entry => entry.path === "package/" + relative);
    assert.equal(rows.length, 1, "Exact installed IIS file entry is unavailable");
    assert.match(rows[0].sha256, SHA);
    assert.ok(Number.isSafeInteger(rows[0].size) && rows[0].size > 0 && rows[0].size <= 128 * 1024 * 1024);
    return { relative, sha256: rows[0].sha256 };
  });
}

function joinSignedIisIntake({ originRecord, subscriptionId, descriptorSha256, recipientSha256, custodyReceiptSha256,
  media, sealPlan, sealed, sendPlan, putReceipt, writerReceipt, readerPlan, readerReceipt, intakeToolkit, acceptanceRuntimeSha256,
  custodyReceipt, observerCollector, memberMachineSidSha256 }, now) {
  const origin = readRecord(originRecord, "signed-iis-receiver-bootstrap-readback-v1");
  const approvedSeal = readRecord(sealPlan, "signed-iis-custody-seal-inputs-v1");
  const envelope = readRecord(sealed, "signed-iis-local-sealed-handoff-v1");
  const sender = readRecord(sendPlan, "signed-iis-private-send-plan-v1");
  const put = readRecord(putReceipt, "signed-iis-ciphertext-create-only-v1");
  const absent = readRecord(writerReceipt, "store-calibration-writer-absence-independent-v1");
  const reader = readRecord(readerPlan, "signed-iis-member-reader-plan-v1");
  const grant = readRecord(readerReceipt, "signed-iis-member-reader-verified-v1");
  const kit = readRecord(intakeToolkit, "signed-iis-private-intake-toolkit-v1");
  if (acceptanceRuntimeSha256 !== undefined) assert.match(acceptanceRuntimeSha256, SHA);
  if (memberMachineSidSha256 !== undefined) assert.match(memberMachineSidSha256, SHA);
  const kitDigests = ["guestSha256", "transportSha256", "payloadSha256", "stageSha256", "zipGuardSha256", "fileGuardSha256"];
  const stagedReadbackDigests = ["installedLifetimeSha256", "rehearsalSha256", "mediaPreflightSha256", "controllerPinsSha256"];
  const hasStagedReadback = stagedReadbackDigests.some(field => Object.hasOwn(kit, field));
  if (hasStagedReadback) kitDigests.push(...stagedReadbackDigests);
  assert.deepEqual(Object.keys(kit).sort(), ["scope", "receiverWorkflowCommit", "pwshArchiveSha256", "pwshExeSha256", ...kitDigests].sort());
  for (const field of kitDigests) assert.match(kit[field], SHA);
  const group = "/subscriptions/" + subscriptionId + "/resourceGroups/tt-certops-" + origin.prepareRunId + "-" + origin.prepareAttempt;
  assert.ok(origin.resourceGroupSha256 === sha(group) && media.custodyReceiptSha256 === custodyReceiptSha256 &&
    origin.custodyReceiptSha256 === custodyReceiptSha256 && origin.mediaSourceCommit === media.sourceCommit,
  "The IIS intake origin, media and subscription differ");
  assert.ok(Number.isSafeInteger(now) && Date.parse(origin.expiresAt) - now > 4 * 60000, "The original IIS intake lease is too short");
  assert.ok(kit.receiverWorkflowCommit === origin.workflowCommit && kit.pwshArchiveSha256 ===
    "ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d" && kit.pwshExeSha256 ===
    "2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233",
  "The approved IIS member toolkit or PowerShell runtime differs");

  const sameReceiver = value => value.receiverRunId === origin.runId && value.manifestSha256 === origin.manifestSha256 &&
    value.expiresAt === origin.expiresAt && value.receiverReadbackSha256 === originRecord.sha256;
  for (const value of [approvedSeal, envelope, sender, reader]) assert.ok(sameReceiver(value), "IIS intake receiver lineage differs");
  for (const value of [approvedSeal, envelope, reader]) {
    assert.equal(value.memberVmIdSha256, origin.memberVmIdSha256);
    assert.equal(value.endpointPrivateAddress, approvedSeal.endpointPrivateAddress);
    assert.ok(matchId(value.endpointResourceId, approvedSeal.endpointResourceId) &&
      matchId(value.containerResourceId, approvedSeal.containerResourceId), "IIS intake receiver endpoint differs");
  }
  for (const value of [approvedSeal, envelope]) {
    assert.equal(value.receiverAttempt, origin.attempt);
    assert.equal(value.descriptorSha256, descriptorSha256);
    assert.equal(value.recipientSha256, recipientSha256);
    assert.equal(value.endpointReadbackSha256, reader.memberEndpointSha256);
    assert.equal(value.blobHostname, sender.blobHostname);
  }
  requireApprovedDestination(sender);
  const privateIp = /^10\.64\.0\.([1-9][0-9]{0,2})$/.exec(reader.endpointPrivateAddress);
  assert.ok(privateIp && Number(privateIp[1]) >= 7 && Number(privateIp[1]) <= 254, "The IIS intake endpoint is outside its original subnet");
  assert.ok(sender.receiverAttempt === origin.attempt && matchId(sender.resourceGroupId, group) &&
    sender.subscriptionId === subscriptionId && matchId(sender.writer.containerResourceId, approvedSeal.containerResourceId) &&
    reader.subscriptionId === subscriptionId && matchId(reader.resourceGroupId, group) &&
    sender.sealReceiptSha256 === sealed.sha256 && envelope.sealPlanSha256 === sealPlan.sha256 &&
    sender.memberEndpointSha256 === reader.memberEndpointSha256 && envelope.sourceCount === 8 && envelope.transferred === false &&
    sender.blobName === envelope.blobName && sender.ciphertextSha256 === envelope.ciphertextSha256 &&
    sender.ciphertextBytes === envelope.ciphertextBytes, "The IIS intake envelope differs from the approved one-object send");
  assert.ok(put.httpStatus === 201 && put.sendPlanSha256 === sendPlan.sha256 && put.receiverRunId === origin.runId &&
    put.manifestSha256 === origin.manifestSha256 && put.blobName === sender.blobName &&
    put.handoffCiphertextSha256 === sender.ciphertextSha256 && put.ciphertextBytes === sender.ciphertextBytes,
  "A create-only receipt for the exact IIS envelope is required");
  verifySignedIisWriterAbsence({ writer: sender.writer, readback: absent, containerResourceId: sender.writer.containerResourceId,
    sendPlanSha256: sendPlan.sha256, leaseCreatedAt: sender.leaseCreatedAt, expiresAt: sender.expiresAt }, now);
  assert.ok(grant.planSha256 === readerPlan.sha256 && grant.assignmentId === reader.assignmentId && matchId(grant.roleId, reader.roleId) &&
    grant.receiverRunId === origin.runId && grant.expiresAt === origin.expiresAt && grant.memberVmIdSha256 === origin.memberVmIdSha256 &&
    grant.directRoleCount === 1 && grant.inheritedRoleCount === 0 && Date.parse(reader.createdAt) <= Date.parse(grant.verifiedUtc) &&
    Date.parse(grant.verifiedUtc) <= Date.parse(absent.utc), "Original IIS member Reader grant was not verified before the Writer closure");
  assert.match(grant.memberPrincipalSha256, SHA);
  assert.equal(approvedSeal.version, media.standardIisVersion);
  const stem = verifySignedIisMediaFiles(approvedSeal.files, approvedSeal.version);
  assert.ok(approvedSeal.files[stem + ".tgz"] === media.archiveSha256 && approvedSeal.files["tokentimer-agent-launcher.exe"] === media.launcherSha256 &&
    approvedSeal.files["launcher-policy.json"] === media.policySha256, "The eight admitted IIS media files differ");
  const withStagedReadback = hasStagedReadback && acceptanceRuntimeSha256 !== undefined;
  if (withStagedReadback) {
    assert.ok(Buffer.isBuffer(custodyReceipt) && custodyReceipt.length > 0 && custodyReceipt.length <= 4096 &&
      sha(custodyReceipt) === custodyReceiptSha256, "Original IIS acceptance requires the exact approved custody receipt");
  }

  if (observerCollector !== undefined) {
    assert.ok(withStagedReadback && observerCollector.scope === "signed-iis-observer-collector-media-v1" &&
      observerCollector.mediaSourceCommit === media.sourceCommit && observerCollector.archiveSha256 === media.archiveSha256 &&
      SHA.test(observerCollector.binarySha256) && observerCollector.nativeAdmission === false &&
      Date.parse(observerCollector.expiresAt) > now, "IIS intake observer requires the admitted collector and live staged readback");
  }

  const bytes = wire({
    scope: "signed-iis-private-intake-plan-v1", subscriptionId, resourceGroupId: group, resourceGroupSha256: origin.resourceGroupSha256,
    receiverRunId: origin.runId, receiverAttempt: origin.attempt, receiverWorkflowCommit: origin.workflowCommit,
    prepareWorkflowCommit: origin.prepareWorkflowCommit,
    receiverReadbackSha256: originRecord.sha256, manifestSha256: origin.manifestSha256, leaseCreatedAt: reader.createdAt, expiresAt: origin.expiresAt,
    memberVmIdSha256: origin.memberVmIdSha256, memberPrincipalSha256: grant.memberPrincipalSha256, readerReceiptSha256: readerReceipt.sha256,
    descriptorSha256, recipientSha256, custodyReceiptSha256, intakeToolkitSha256: intakeToolkit.sha256, version: approvedSeal.version,
    putReceiptSha256: putReceipt.sha256, writerReceiptSha256: writerReceipt.sha256, blobHostname: sender.blobHostname,
    endpointPrivateAddress: reader.endpointPrivateAddress, blobName: sender.blobName, ciphertextBytes: sender.ciphertextBytes,
    ciphertextSha256: sender.ciphertextSha256, files: approvedSeal.files,
    ...(acceptanceRuntimeSha256 === undefined ? {} : { acceptanceRuntimeSha256 }),
    ...(memberMachineSidSha256 === undefined ? {} : { memberMachineSidSha256 }),
    ...(withStagedReadback ? { custodyReceiptBase64: custodyReceipt.toString("base64") } : {}),
    ...(observerCollector === undefined ? {} : { observerCollectorSha256: sha(wire(observerCollector)),
      observerCollectorPeSha256: observerCollector.binarySha256, observerCollectorExpiresAt: observerCollector.expiresAt }),
  });
  assert.ok(bytes.length <= HASH_LIMIT, "The original IIS intake plan exceeds its bound");
  return { bytes, sha256: sha(bytes) };
}

async function prepareSignedIisMemberIntake({ handoff, ...inputs }, readers, clock = Date.now) {
  const { origin, descriptorSha256, recipientSha256 } = await prepareSignedIisPrivateMemberHandoff(handoff, readers, clock);
  const manifest = Buffer.from(handoff.receiver.binding.manifest);
  assert.equal(sha(manifest), readRecord(origin, "signed-iis-receiver-bootstrap-readback-v1").manifestSha256,
    "The original IIS intake manifest changed after receiver verification");
  const { media, observerCollector, preparation } = JSON.parse(manifest);
  const { memberMachineSidSha256 } = preparation;
  const { custodyReceipt } = handoff.receiver.binding.provenance;
  const custodyReceiptSha256 = sha(custodyReceipt);
  return joinSignedIisIntake({ ...inputs, originRecord: origin, subscriptionId: handoff.subscriptionId,
    descriptorSha256, recipientSha256, custodyReceiptSha256, custodyReceipt, media, observerCollector, memberMachineSidSha256 }, clock());
}

// The protected worker obtains the record digests from the reviewed receiver,
// its intake plan and the managed Run Command result. This check supplies only
// the member side of CA admission. It does not open the endpoint.
function verifySignedIisIntakeForCa({ manifestRecord, originRecord, intakePlan, memberIntake, inventoryRecord }, now = Date.now()) {
  const manifest = readRecord(manifestRecord, "certops-adcs-signed-iis-transfer-v1", "schema");
  const origin = readRecord(originRecord, "signed-iis-receiver-bootstrap-readback-v1");
  const plan = readRecord(intakePlan, "signed-iis-private-intake-plan-v1");
  const receipt = readRecord(memberIntake, "signed-iis-member-intake-readback-v1");
  const { preparation, media, observerCollector } = manifest;
  assert.ok(origin.reviewer === "tokentimerch" && ID.test(origin.runId) && origin.attempt === "1" &&
    ID.test(origin.prepareRunId) && ID.test(origin.prepareAttempt) &&
    origin.manifestSha256 === manifestRecord.sha256 && origin.workflowCommit === manifest.workflowCommit &&
    origin.prepareWorkflowCommit === preparation.workflowCommit && origin.originReceiptSha256 === preparation.receiptSha256 &&
    origin.memberVmIdSha256 === preparation.memberVmIdSha256 && origin.expiresAt === preparation.expiresAt &&
    origin.custodyReceiptSha256 === media.custodyReceiptSha256 && origin.mediaSourceCommit === media.sourceCommit,
  "The original signed IIS preparation and receiver must match their approved manifest");
  for (const pin of [origin.memberVmIdSha256, origin.caVmIdSha256, origin.rootCaCertificateSha256,
    origin.resourceGroupSha256, preparation.memberMachineSidSha256,
    plan.acceptanceRuntimeSha256, plan.ciphertextSha256, media.archiveSha256, media.launcherSha256, media.policySha256]) assert.match(pin, SHA);
  assert.ok(plan.manifestSha256 === manifestRecord.sha256 && plan.receiverReadbackSha256 === originRecord.sha256 &&
    plan.receiverRunId === origin.runId && plan.receiverAttempt === origin.attempt && plan.receiverWorkflowCommit === origin.workflowCommit &&
    plan.prepareWorkflowCommit === origin.prepareWorkflowCommit && plan.expiresAt === origin.expiresAt &&
    plan.resourceGroupSha256 === origin.resourceGroupSha256 && sha(plan.resourceGroupId) === origin.resourceGroupSha256 &&
    plan.memberVmIdSha256 === origin.memberVmIdSha256 && plan.memberMachineSidSha256 === preparation.memberMachineSidSha256 &&
    plan.custodyReceiptSha256 === media.custodyReceiptSha256 && plan.version === media.standardIisVersion,
  "The IIS intake does not belong to the original member and receiver");
  const created = Date.parse(plan.leaseCreatedAt);
  const expiry = Date.parse(plan.expiresAt);
  assert.ok(LEASE_UTC.test(plan.leaseCreatedAt) && LEASE_UTC.test(plan.expiresAt) &&
    Number.isSafeInteger(now) && created <= now && now < expiry && [4, 8].includes((expiry - created) / 3600000),
  "The original IIS member lease is inactive");
  assert.ok(observerCollector?.scope === "signed-iis-observer-collector-media-v1" && observerCollector.nativeAdmission === false &&
    SHA.test(observerCollector.binarySha256) && observerCollector.archiveSha256 === media.archiveSha256 &&
    observerCollector.mediaSourceCommit === media.sourceCommit && plan.observerCollectorSha256 === sha(wire(observerCollector)) &&
    plan.observerCollectorPeSha256 === observerCollector.binarySha256 && plan.observerCollectorExpiresAt === observerCollector.expiresAt &&
    now < Date.parse(observerCollector.expiresAt), "The member readback must reference the original live IIS collector");
  assert.ok(receipt.status === "passed" && receipt.qualificationPassed === false && receipt.mediaVerified === true &&
    receipt.cleanupVerified === true && receipt.serviceAbsentBefore === true && receipt.serviceAbsentAfter === true &&
    receipt.planSha256 === intakePlan.sha256 && receipt.manifestSha256 === manifestRecord.sha256 &&
    receipt.receiverRunId === origin.runId && receipt.ciphertextSha256 === plan.ciphertextSha256 &&
    receipt.memberMachineSidSha256 === preparation.memberMachineSidSha256 &&
    receipt.acceptanceRuntimeSha256 === plan.acceptanceRuntimeSha256 && !Object.hasOwn(receipt, "failurePhase"),
  "Original completed IIS intake and cleanup readback required");

  assert.match(receipt.liveStagedReadbackBase64, /^[A-Za-z0-9+/=]{4,1800}$/);
  const stagedBytes = Buffer.from(receipt.liveStagedReadbackBase64, "base64");
  assert.equal(stagedBytes.toString("base64"), receipt.liveStagedReadbackBase64);
  const staged = readRecord({ bytes: stagedBytes, sha256: receipt.liveStagedReadbackSha256 },
    "signed-iis-live-intake-staged-readback-v1");
  const stem = verifySignedIisMediaFiles(plan.files, plan.version);
  assert.ok(Buffer.isBuffer(inventoryRecord?.bytes) && inventoryRecord.bytes.length > 0 &&
    inventoryRecord.bytes.length <= INVENTORY_LIMIT && sha(inventoryRecord.bytes) === plan.files[stem + ".inventory.json"] &&
    inventoryRecord.sha256 === plan.files[stem + ".inventory.json"], "Exact admitted IIS inventory required");
  const inventory = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(inventoryRecord.bytes));
  const files = selectSignedInstalledFiles(inventory, { sourceCommit: media.sourceCommit, packageSha256: media.archiveSha256 }, plan.version);
  assert.equal(staged.installedFilesSha256, sha(wire(files)), "Installed IIS selection differs from the admitted inventory");
  assert.match(staged.inventorySha256, SHA);
  assert.ok(plan.files?.[stem + ".tgz"] === media.archiveSha256 && plan.files["tokentimer-agent-launcher.exe"] === media.launcherSha256 &&
    plan.files["launcher-policy.json"] === media.policySha256, "The original signed IIS media differs");
  assert.deepEqual(staged, { scope: "signed-iis-live-intake-staged-readback-v1", planSha256: intakePlan.sha256,
    manifestSha256: manifestRecord.sha256, memberVmIdSha256: preparation.memberVmIdSha256, packageSha256: media.archiveSha256,
    inventorySha256: plan.files[stem + ".inventory.json"], installedFilesSha256: staged.installedFilesSha256,
    observerCollectorSha256: plan.observerCollectorSha256, observerCollectorPeSha256: plan.observerCollectorPeSha256,
    qualificationPassed: false }, "The staged IIS readback does not match the original signed media and collector");
  return Object.freeze({ manifestSha256: manifestRecord.sha256, receiverReadbackSha256: originRecord.sha256,
    intakePlanSha256: intakePlan.sha256, memberIntakeSha256: memberIntake.sha256, liveStagedReadbackSha256: receipt.liveStagedReadbackSha256,
    memberVmIdSha256: origin.memberVmIdSha256, memberMachineSidSha256: preparation.memberMachineSidSha256,
    caVmIdSha256: origin.caVmIdSha256, prepareRunId: origin.prepareRunId, prepareAttempt: origin.prepareAttempt,
    packageSha256: staged.packageSha256, observerCollectorPeSha256: staged.observerCollectorPeSha256,
    expiresAt: origin.expiresAt, qualificationPassed: false });
}

module.exports = { joinSignedIisIntake, prepareSignedIisMemberIntake, verifySignedIisIntakeForCa, selectSignedInstalledFiles };
