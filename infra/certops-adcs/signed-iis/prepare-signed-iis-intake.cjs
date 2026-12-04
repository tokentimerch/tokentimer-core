"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { requireApprovedDestination } = require("./run-signed-iis-private-send.cjs");
const { prepareSignedIisPrivateMemberHandoff, verifySignedIisWriterAbsence } = require("./verify-signed-iis-member-handoff.cjs");

const SHA = /^[a-f0-9]{64}$/;
const HASH_LIMIT = 8192;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const matchId = (a, b) => typeof a === "string" && typeof b === "string" && a.toLowerCase() === b.toLowerCase();

function readRecord(record, scope) {
  assert.match(record.sha256, SHA);
  const bytes = record.bytes;
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= HASH_LIMIT && sha(bytes) === record.sha256,
    "Exact approved IIS intake record required");
  const document = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(document.scope === scope && wire(document).equals(bytes), "Unexpected IIS intake record");
  return document;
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
  assert.match(approvedSeal.version, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  assert.equal(approvedSeal.version, media.standardIisVersion);
  const stem = "tokentimer-agent-" + approvedSeal.version + "-windows-amd64";
  assert.deepEqual(Object.keys(approvedSeal.files).sort(), [stem + ".tgz", stem + ".inventory.json", stem + ".inventory.json.p7",
    stem + ".cdx.json", "launcher-policy.json", "tokentimer-agent-launcher.exe", "package-receipt.json", "launcher-receipt.json"].sort());
  for (const hash of Object.values(approvedSeal.files)) assert.match(hash, SHA);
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
module.exports = { joinSignedIisIntake, prepareSignedIisMemberIntake };
