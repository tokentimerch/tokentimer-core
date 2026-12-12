"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");
const { readAcmeStoreReceiverRequest } = require("./store-acme-receiver-request.cjs");
const { readReviewKey } = require("./store-native-proof-review.cjs");

const SHA = /^[a-f0-9]{64}$/;
const VM_ID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const MAX_LEASE = 8 * 60 * 60 * 1000;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

function normalizeAcmeRetentionBinding(binding) {
  assert.ok(binding && typeof binding === "object");
  const { scope, archiveSha256, preparationSha256, requestSha256, workflowCommit, receiverRunId, receiverAttempt,
    subscriptionId, resourceGroup, memberVmId, controllerVmId, createdUnixMs, expiresUnixMs } = binding;
  assert.equal(scope, "certops-acme-retention-binding-v1");
  for (const pin of [archiveSha256, preparationSha256, requestSha256]) assert.match(pin, SHA);
  assert.match(workflowCommit, /^[a-f0-9]{40}$/);
  assert.match(receiverRunId, /^[1-9][0-9]{0,15}$/);
  assert.equal(receiverAttempt, "1");
  assert.match(resourceGroup, /^tt-certops-[1-9][0-9]{0,15}-1$/);
  for (const id of [subscriptionId, memberVmId, controllerVmId]) assert.match(id, VM_ID);
  assert.notEqual(memberVmId, controllerVmId);
  assert.ok(Number.isSafeInteger(createdUnixMs) && Number.isSafeInteger(expiresUnixMs) &&
    expiresUnixMs > createdUnixMs && expiresUnixMs - createdUnixMs <= MAX_LEASE, "Original bounded ACME lease required");
  const original = { scope, archiveSha256, preparationSha256, requestSha256, workflowCommit, receiverRunId, receiverAttempt,
    subscriptionId, resourceGroup, memberVmId, controllerVmId, createdUnixMs, expiresUnixMs };
  assert.ok(isDeepStrictEqual(binding, original), "Original ACME retention binding fields differ");
  return Object.freeze(original);
}

function buildAcmeRetentionBinding({ preflight, subscriptionId, observedMemberVmId, originalControllerVmId, observedControllerVmId }) {
  const { approval, registration, prepared, request, workflowCommit } = preflight;
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.equal(approval.reviewer, "tokentimerch");
  assert.equal(registration.subscriptionSha256, hash(subscriptionId), "Original ACME subscription readback differs");
  assert.equal(registration.resourceGroup, prepared.resourceGroup);
  assert.equal(registration.runId, prepared.prepareRunId);
  assert.equal(registration.runAttempt, prepared.prepareAttempt);
  assert.equal(registration.expiresAt, prepared.expiresAt);
  assert.equal(registration.mediaReceiptSha256, prepared.custodyDigest);
  assert.equal(request.custody.receiptSha256, prepared.custodyDigest);
  assert.equal(request.member.expiresAt, prepared.expiresAt);
  assert.equal(request.member.preparationSha256, prepared.preparationDigest);
  assert.equal(request.member.memberVmId, prepared.memberVmId);
  assert.equal(observedMemberVmId, prepared.memberVmId, "Original ACME member VM readback differs");
  assert.ok(typeof originalControllerVmId === "string" && VM_ID.test(originalControllerVmId),
    "Original ACME controller VM attestation required");
  assert.equal(observedControllerVmId, originalControllerVmId, "Original ACME controller VM readback differs");
  const archiveName = `tokentimer-agent-${request.custody.version}-windows-amd64-qualification-acme-store.tgz`;
  return normalizeAcmeRetentionBinding({
    scope: "certops-acme-retention-binding-v1", archiveSha256: request.entries[archiveName],
    preparationSha256: prepared.preparationDigest, requestSha256: approval.manifestSha256, workflowCommit,
    receiverRunId: approval.runId, receiverAttempt: approval.attempt,
    subscriptionId, resourceGroup: prepared.resourceGroup, memberVmId: observedMemberVmId, controllerVmId: observedControllerVmId,
    createdUnixMs: Date.parse(registration.createdAt), expiresUnixMs: Date.parse(registration.expiresAt),
  });
}

function checkArmPeer(peer, fields, binding, machine, nonce, now) {
  assert.ok(peer && isDeepStrictEqual(Object.keys(peer).sort(), [
    "scope", "resourceId", "vmId", "nonce", "observedUnixMs", "requestSha256", ...fields,
  ].sort()), "Original ACME ARM custody peer readback required");
  assert.equal(peer.scope, "certops-acme-retention-peer-readback-v1");
  const id = "/subscriptions/" + binding.subscriptionId + "/resourceGroups/" + binding.resourceGroup +
    "/providers/Microsoft.Compute/virtualMachines/" + machine;
  assert.ok(typeof peer.resourceId === "string" && peer.resourceId.toLowerCase() === id.toLowerCase(),
    "Original ACME ARM custody peer resource differs");
  assert.equal(peer.requestSha256, binding.requestSha256, "Original ACME ARM custody peer request differs");
  assert.equal(peer.nonce, nonce, "Original ACME ARM custody peer challenge differs");
  assert.ok(Number.isSafeInteger(peer.observedUnixMs) && binding.createdUnixMs <= peer.observedUnixMs &&
    peer.observedUnixMs <= now && now < binding.expiresUnixMs, "ACME ARM custody peer readback is outside its live lease");
}

// These inputs come only from the protected receiver's GitHub approval and the
// two independently authenticated ARM reads. The approved request opts in to
// fresh per-lease keys, whose private parts remain in the original roles.
function verifyAcmeRetentionAdmission({ preflight, subscriptionId, controller, member, nonce, expectedOrigin,
  now = Date.now() } = {}) {
  assert.ok(preflight?.approval && typeof preflight.requestBase64 === "string",
    "Explicit protected ACME retention-only approval required");
  assert.ok(preflight.requestBase64.length <= 43692, "Bounded ACME approval bytes required");
  assert.match(nonce, SHA);
  const bytes = Buffer.from(preflight.requestBase64, "base64");
  assert.equal(bytes.toString("base64"), preflight.requestBase64, "Original ACME approval bytes differ");
  const request = readAcmeStoreReceiverRequest(bytes, preflight.approval.manifestSha256, preflight.prepared, now);
  assert.ok(request.retention, "The approved ACME request does not authorize retention-only custody");
  const binding = buildAcmeRetentionBinding({ preflight: { ...preflight, request }, subscriptionId,
    observedMemberVmId: member?.vmId, originalControllerVmId: request.retention.controllerVmId,
    observedControllerVmId: controller?.vmId });
  checkArmPeer(member, ["relayLeafSha256"], binding, "windows-agent", nonce, now);
  checkArmPeer(controller, ["origin", "serverLeafSha256", "signerSpkiSha256", "signerPublicKey"], binding, "control-plane", nonce, now);
  const { relayLeafSha256 } = member;
  const { origin, serverLeafSha256, signerSpkiSha256, signerPublicKey } = controller;
  assert.equal(origin, expectedOrigin, "Original ACME retention controller origin differs");
  const endpoint = new URL(origin);
  assert.ok(endpoint.origin === origin && endpoint.protocol === "https:" && endpoint.port === "3444" &&
    /^10\.64\.0\.(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(endpoint.hostname),
  "Original private ACME controller origin required");
  for (const pin of [relayLeafSha256, serverLeafSha256, signerSpkiSha256]) assert.match(pin, SHA);
  assert.equal(hash(readReviewKey(signerPublicKey).export({ type: "spki", format: "der" })), signerSpkiSha256,
    "Original controller custody signing key differs from its ARM pin");
  assert.notEqual(relayLeafSha256, serverLeafSha256, "ACME mutual TLS roles must differ");
  return Object.freeze({ binding, origin, relayLeafSha256, serverLeafSha256, signerSpkiSha256, signerPublicKey });
}

module.exports = { buildAcmeRetentionBinding, normalizeAcmeRetentionBinding, verifyAcmeRetentionAdmission };
