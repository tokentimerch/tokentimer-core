"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { planSignedIisBlobReceiver } = require("./plan-signed-iis-blob-receiver.cjs");
const { planSignedIisPrivateSend } = require("./plan-signed-iis-private-send.cjs");
const { planSignedIisMemberReader } = require("./plan-signed-iis-member-reader.cjs");
const { buildSignedIisPrivateCallerInput } = require("./run-signed-iis-private-send.cjs");
const { prepareSignedIisPrivateMemberHandoff } = require("./verify-signed-iis-member-handoff.cjs");
const { readSignedIisCleanupProof } = require("./verify-signed-iis-provenance.cjs");

const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const record = value => {
  const bytes = Buffer.from(JSON.stringify(value));
  return { bytes, sha256: sha256(bytes) };
};

// The protected receiver approval authorizes its own completed job. The
// deployment and sender arguments below require their own live authorization.
// This entry consumes authenticated readbacks and has no mutation ports.
async function prepareSignedIisTransferPlan({ handoff, reviewedToolkitSha256, preparationBytes, provisionClientId, resources, reader, sender },
  readers, clock = Date.now) {
  assert.match(reviewedToolkitSha256, /^[a-f0-9]{64}$/);
  assert.equal(handoff.toolkit.sha256, reviewedToolkitSha256, "The IIS toolkit differs from the independent review");
  const member = await prepareSignedIisPrivateMemberHandoff(handoff, readers, clock);
  const receiver = JSON.parse(member.origin.bytes);
  assert.ok(Buffer.isBuffer(preparationBytes) && preparationBytes.length > 0 && preparationBytes.length <= 16384 &&
    sha256(preparationBytes) === receiver.originReceiptSha256, "The IIS deployment preparation differs from the completed receiver");
  const preparation = JSON.parse(preparationBytes);
  const cleanup = readSignedIisCleanupProof(preparation);
  const [janitorWorkflow, janitorRun] = await Promise.all([
    readers.read("/actions/workflows/" + cleanup.janitorWorkflowId),
    readers.read("/actions/runs/" + cleanup.janitorRunId),
  ]);
  const registration = { receiverBytes: member.origin.bytes, receiverSha256: member.origin.sha256, preparationBytes,
    subscriptionId: handoff.subscriptionId, provisionClientId, janitorWorkflow, janitorRun };
  const preview = planSignedIisBlobReceiver(registration, resources, clock());
  const deployment = record({
    scope: preview.scope, receiverRunId: receiver.runId, receiverAttempt: receiver.attempt,
    receiverWorkflowCommit: receiver.workflowCommit, receiverArtifactId: handoff.receiver.artifactId,
    receiverReadbackSha256: preview.receiverReadbackSha256, manifestSha256: receiver.manifestSha256,
    toolkitSha256: reviewedToolkitSha256, memberDescriptorSha256: member.descriptorSha256,
    cleanupProofSha256: preparation.cleanupProofSha256,
    subscriptionId: registration.subscriptionId, resourceGroupId: preview.resourceGroupId, provisionClientSha256: sha256(provisionClientId),
    deploymentName: preview.deploymentName, mode: preview.mode, templateSha256: preview.templateSha256, parameters: preview.parameters,
  });
  const result = { scope: "signed-iis-private-transfer-review-inputs-v1", authority: "plan-only", deployment,
    templatePath: preview.template };
  const { fileGuardSha256 } = JSON.parse(handoff.toolkit.bytes);
  if (reader !== undefined) {
    const { deployment, storage, container, endpoint, adapter } = reader.arm;
    result.memberReader = planSignedIisMemberReader({ registration, resources, deployment, storage, container, endpoint, adapter },
      reader.assignmentId, fileGuardSha256, clock());
  }
  if (sender === undefined) return result;

  const { arm: { deployment: armDeployment, storage, container, endpoint, adapter }, sealed, ciphertext,
    reviewedSender, senderArm, probe, principalId, assignmentId, claimDirectory } = sender;
  const send = planSignedIisPrivateSend({
    registered: { registration, resources, deployment: armDeployment, storage, container, endpoint, adapter },
    sealed, ciphertext, reviewedSender, senderArm, probe, principalId, assignmentId, claimDirectory,
  }, clock());
  const seal = JSON.parse(sealed.bytes);
  assert.ok(seal.receiverArtifactId === handoff.receiver.artifactId && seal.descriptorSha256 === member.descriptorSha256 &&
    seal.recipientSha256 === member.recipientSha256, "The IIS ciphertext is not bound to this receiver artifact and verified member");
  if (sender.caller === undefined) return { ...result, send };
  const { route, memberReaderAssignmentId } = sender.caller;
  const caller = buildSignedIisPrivateCallerInput({ approvedPlan: send, registration, sealed, reviewedSender, probe,
    route, fileGuardSha256, memberReaderAssignmentId });
  return { ...result, send, caller };
}

module.exports = { prepareSignedIisTransferPlan };
