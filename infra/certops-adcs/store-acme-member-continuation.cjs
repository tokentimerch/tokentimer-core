"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { read: readZip } = require("../../scripts/certops-artifact-zip.cjs");
const { verifyAcmeStoreMetadata } = require("../../scripts/certops-acme-store-media-intake.cjs");
const { readAcmeStoreMemberHandoff } = require("../../scripts/certops-acme-store-member-intake.cjs");
const { readAcmeStoreReceiverRequest } = require("./store-acme-receiver-request.cjs");
const { projectAcmeStoreBootstrap, verifyAcmeStoreBootstrapProjection } = require("./store-acme-member-bootstrap.cjs");
const { verifyAcmeStoreBootstrapPrivateReadback } = require("./store-acme-receiver-private-readback.cjs");
const { assertVerifiedCommit, verifyArtifact, verifyCompletedReceiverReceipt } = require("./store-noiis-qualification-inputs.cjs");
const { verifyCompletedAcmeReceiverApproval } = require("./store-calibration-admission.cjs");

const REPO_ID = "1198826052";
const HASH = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const RECEIVER_FILE = "store-private-media-receiver.json";
const PROJECTION_FILE = "store-acme-member-bootstrap-public.json";
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const decode = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function exact(record, keys) {
  assert.ok(record && typeof record === "object" && !Array.isArray(record));
  assert.deepEqual(Object.keys(record).sort(), [...keys].sort(), "Unexpected ACME continuation record fields");
}

function pinned(raw, digest, maximum = 16384) {
  assert.match(digest, HASH);
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= maximum, "An original bounded protected record is required");
  assert.equal(sha256(raw), digest, "Protected ACME record digest changed");
  return decode(raw);
}

function readAcmePublicRecord(bytes, limit, name) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= limit, "Bounded public ACME " + name + " required");
  const record = decode(bytes);
  assert.ok(record && typeof record === "object" && !Array.isArray(record), "Public ACME " + name + " record required");
  const json = JSON.stringify(record);
  assert.ok(bytes.equals(Buffer.from(json)) || bytes.equals(Buffer.from(json + "\n")) ||
    bytes.equals(Buffer.from(json + "\r\n")), "Exact public ACME " + name + " encoding required");
  return record;
}

function verifyAcmeStoreTransfer({ sealed, sendPlan, put, absent }, binding) {
  const seal = pinned(sealed.bytes, sealed.sha256);
  const plan = pinned(sendPlan.bytes, sendPlan.sha256);
  const upload = pinned(put.bytes, put.sha256);
  const writer = pinned(absent.bytes, absent.sha256);
  const { approval, receiverArtifactId, receiverReceiptSha256, receiver, member, manifestSha256, subscriptionId, now } = binding;
  assert.equal(seal.scope, "store-calibration-local-sealed-handoff-v1");
  assert.equal(seal.receiverRun, approval.runId + "/" + approval.attempt);
  assert.equal(seal.receiverArtifactId, receiverArtifactId);
  assert.equal(seal.receiverReceiptSha256, receiverReceiptSha256);
  assert.equal(seal.memberVmId, receiver.memberVmId);
  assert.equal(seal.manifestSha256, manifestSha256);
  assert.equal(seal.recipientSha256, member.recipient.recipientSha256);
  assert.equal(seal.recipientReceiptSha256, member.recipient.recipientRecordSha256);
  assert.equal(seal.leaseExpiresUtc, receiver.expiresAt);
  assert.equal(seal.transferred, false, "Expected the original pre-upload sealing record");
  assert.match(seal.ciphertextSha256, HASH);
  assert.ok(Number.isSafeInteger(seal.ciphertextBytes) && seal.ciphertextBytes > 0 && seal.ciphertextBytes <= 256 * 1024 * 1024);
  assert.equal(seal.blobName, "store-calibration-" + seal.ciphertextSha256 + ".age");
  assert.equal(plan.scope, "store-private-p2s-approved-send-inputs-v1");
  for (const [key, value] of Object.entries({ subscriptionId, group: receiver.resourceGroup,
    run: receiver.prepareRunId, attempt: receiver.prepareAttempt, memberVmId: receiver.memberVmId,
    expiresAt: receiver.expiresAt, registrationSha256: receiver.registrationSha256,
    preparationSha256: receiver.preparationSha256, custodyDigest: receiver.mediaReceiptSha256 })) {
    assert.equal(plan.lease[key], value, "Original ACME send lease differs for " + key);
  }
  assert.equal(plan.ciphertextSha256, seal.ciphertextSha256);
  assert.equal(plan.ciphertextBytes, seal.ciphertextBytes);
  assert.equal(plan.blobName, seal.blobName);
  const storage = receiver.blobHostname.split(".")[0];
  const containerId = "/subscriptions/" + subscriptionId + "/resourceGroups/" + receiver.resourceGroup +
    "/providers/Microsoft.Storage/storageAccounts/" + storage + "/blobServices/default/containers/store-media";
  assert.equal(plan.writer.containerId.toLowerCase(), containerId.toLowerCase(), "Original ACME writer container changed");
  const rolePrefix = containerId + "/providers/Microsoft.Authorization/roleAssignments/";
  assert.ok(typeof plan.writer.roleId === "string" && plan.writer.roleId.toLowerCase().startsWith(rolePrefix.toLowerCase()) &&
    UUID.test(plan.writer.roleId.slice(rolePrefix.length).toLowerCase()), "Original ACME writer role assignment scope differs");
  for (const [key, value] of Object.entries({ scope: "store-calibration-ciphertext-create-only-v1",
    receiverRunId: approval.runId, manifestSha256, blobName: seal.blobName,
    handoffCiphertextSha256: seal.ciphertextSha256, ciphertextBytes: seal.ciphertextBytes, httpStatus: 201 })) {
    assert.equal(upload[key], value, "Original ACME private upload differs for " + key);
  }
  assert.match(upload.planSha256, HASH);
  assert.equal(upload.planSha256, plan.handoffSha256, "The PUT did not use the exact protected handoff plan");
  assert.equal(writer.scope, "store-calibration-writer-absence-independent-v1");
  assert.equal(writer.sendPlanSha256, sendPlan.sha256, "The independent writer readback refers to a different send plan");
  assert.ok(typeof writer.roleId === "string" && writer.roleId.toLowerCase() === plan.writer.roleId.toLowerCase(),
    "The independent writer readback refers to a different scoped role assignment");
  assert.equal(writer.absent, true, "The original temporary writer must be absent");
  assert.equal(writer.armCode, "RoleAssignmentNotFound");
  const checked = Date.parse(writer.utc);
  assert.ok(Date.parse(plan.lease.createdAt) <= checked && checked <= now && checked < Date.parse(receiver.expiresAt),
    "Writer absence readback is outside the original lease");
  return { ciphertextSha256: seal.ciphertextSha256, blobName: seal.blobName };
}

// read/download are the protected Core GitHub readers. readMedia is the existing
// ACME signed-media metadata reader. Private custody is provided independently
// by the trusted caller. A GitHub artifact never carries the private bootstrap.
async function prepareAcmeStoreMemberContinuation({ requestBytes, requestSha256, receiverRunId, receiverArtifactId,
  receiverReceiptSha256, workflowCommit, prepared, registration, subscriptionId, custodyBytes, transfer,
  signal, clock = Date.now }, { read, download, readMedia, privateRetention }) {
  signal.throwIfAborted();
  assert.ok(privateRetention?.originalFlush && privateRetention.native,
    "Original private ACME retention proof required");
  for (const reader of [read, download, readMedia]) assert.equal(typeof reader, "function", "Protected readback required");
  for (const id of [receiverRunId, receiverArtifactId, prepared.prepareRunId]) assert.match(id, ID);
  assert.notEqual(receiverRunId, prepared.prepareRunId);
  assert.match(workflowCommit, COMMIT);
  assert.match(subscriptionId, UUID);
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.equal(registration.subscriptionSha256, sha256(subscriptionId), "Original ACME subscription changed");
  assert.equal(registration.resourceGroup, prepared.resourceGroup);
  assert.equal(registration.expiresAt, prepared.expiresAt);
  assert.equal(registration.runId, prepared.prepareRunId);
  assert.equal(registration.runAttempt, prepared.prepareAttempt);
  assert.equal(registration.mediaSourceCommit, prepared.mediaSource);
  assert.equal(registration.mediaReceiptSha256, prepared.custodyDigest);
  assert.equal(prepared.resourceGroup, "tt-certops-" + prepared.prepareRunId + "-1");
  const request = readAcmeStoreReceiverRequest(requestBytes, requestSha256, prepared, clock());
  const approval = await verifyCompletedAcmeReceiverApproval({ request: requestBytes, digest: requestSha256,
    runId: receiverRunId, workflowCommit, signal }, read);
  const [artifact, commit, result] = await Promise.all([
    read("/actions/artifacts/" + receiverArtifactId, signal),
    read("/commits/" + workflowCommit, signal),
    read("/actions/runs/" + receiverRunId + "/attempts/1/jobs?per_page=100", signal),
  ]);
  signal.throwIfAborted();
  assertVerifiedCommit(commit, workflowCommit);
  assert.ok(Array.isArray(result.jobs) && result.total_count === result.jobs.length);
  const jobs = result.jobs.filter(job => job.name === "receiver");
  assert.equal(jobs.length, 1, "Exactly one protected ACME receiver job is required");
  const [job] = jobs;
  assert.equal(String(job.run_id), receiverRunId);
  assert.equal(String(job.run_attempt), "1");
  assert.equal(job.head_sha, workflowCommit);
  assert.equal(job.status, "completed");
  assert.equal(job.conclusion, "success", "The original ACME receiver job did not succeed");
  verifyArtifact(artifact, receiverArtifactId, "disposable-store-private-receiver-" + receiverRunId + "-1",
    { repoId: REPO_ID, runId: receiverRunId, prepareSha: workflowCommit }, clock());
  const raw = await download(receiverArtifactId, artifact, signal);
  signal.throwIfAborted();
  assert.equal(raw.length, artifact.size_in_bytes);
  assert.equal("sha256:" + sha256(raw), artifact.digest, "Protected receiver ZIP bytes changed");
  const files = readZip(raw);
  assert.deepEqual([...files.keys()].sort(), [PROJECTION_FILE, RECEIVER_FILE].sort(),
    "ACME receiver ZIP requires the public projection and infrastructure receipt only");
  const projection = readAcmePublicRecord(files.get(PROJECTION_FILE), 1024, "projection");
  const receiverBytes = files.get(RECEIVER_FILE);
  readAcmePublicRecord(receiverBytes, 4096, "infrastructure receipt");
  const receiver = verifyCompletedReceiverReceipt(receiverBytes, receiverReceiptSha256, prepared, approval,
    workflowCommit, clock(), "acme-store");
  exact(receiver, ["scope", "workflowCommit", "prepareRunId", "prepareAttempt", "registrationSha256", "preparationSha256",
    "mediaReceiptSha256", "resourceGroup", "memberVmId", "expiresAt", "blobHostname", "endpointPrivateAddress",
    "memberPrincipalSha256", "receiverReaderGranted", "mediaTransferred", "qualificationPassed", "acmeApproval"]);
  const knownPublicRun = Object.hasOwn(projection, "receiverRunId") ? { runId: approval.runId, attempt: approval.attempt } : undefined;
  const { retentionBinding, originalFlush, native, approvedSignerSha256 } = privateRetention;
  const member = await verifyAcmeStoreBootstrapPrivateReadback({ projection, reviewed: { approval, receiver, request, subscriptionId },
    knownPublicRun, retentionBinding, originalFlush, native, approvedSignerSha256, signal, clock });
  const { manifestBytes, manifestSha256, expectedReceiver } = member.manifest;
  const signedMedia = verifyAcmeStoreMetadata(custodyBytes, { ...request.custody, read: readMedia, now: clock() });
  assert.equal(signedMedia.issuerSha256, request.custody.publisherIssuerSha256);
  const delivery = verifyAcmeStoreTransfer(transfer,
    { approval, receiverArtifactId, receiverReceiptSha256, receiver, member, manifestSha256, subscriptionId, now: clock() });
  const memberResourceId = "/subscriptions/" + subscriptionId + "/resourceGroups/" + prepared.resourceGroup +
    "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  const handoff = Buffer.from(JSON.stringify({ schema: "certops-acme-store-member-handoff-v1", memberResourceId,
    receiver: expectedReceiver, manifestBase64: manifestBytes.toString("base64"), approvedManifestSha256: manifestSha256,
    approvedToolsReceiptSha256: request.approvedToolsReceiptSha256, custodyReceiptBase64: custodyBytes.toString("base64"),
    custody: request.custody, publisherProfileEku: request.publisherProfileEku,
    recipientRecordSha256: member.recipient.recipientRecordSha256, ciphertextSha256: delivery.ciphertextSha256 }));
  const handoffSha256 = sha256(handoff);
  readAcmeStoreMemberHandoff(handoff, handoffSha256, clock());
  signal.throwIfAborted();
  return { handoff, handoffSha256, memberResourceId, runDirectory: member.runDirectory,
    runtime: member.runtime, publicRecipient: member.recipient.publicRecipient, blobHostname: receiver.blobHostname, endpointPrivateAddress: receiver.endpointPrivateAddress,
    blobName: delivery.blobName, qualificationPassed: false };
}
module.exports = { prepareAcmeStoreMemberContinuation, projectAcmeStoreBootstrap, verifyAcmeStoreBootstrapProjection };
