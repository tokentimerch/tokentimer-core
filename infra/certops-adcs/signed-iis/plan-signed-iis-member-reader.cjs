"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readSignedIisPrivateBlobEndpoint } = require("./plan-signed-iis-private-send.cjs");

const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

function planSignedIisMemberReader(registered, assignmentId, fileGuardSha256, now = Date.now()) {
  assert.match(assignmentId, GUID);
  assert.match(fileGuardSha256, /^[a-f0-9]{64}$/);
  const endpoint = readSignedIisPrivateBlobEndpoint(registered, now);
  const { receiverBytes, receiverSha256, preparationBytes, subscriptionId } = registered.registration;
  const receiver = JSON.parse(receiverBytes);
  const preparation = JSON.parse(preparationBytes);
  assert.ok(Date.parse(receiver.expiresAt) - now > 29 * 60000, "The original IIS Reader requires at least 29 minutes");
  const { containerResourceId, endpointResourceId, endpointPrivateAddress } = JSON.parse(endpoint.bytes);
  const resourceGroupId = registered.resources.resourceGroup.id;
  const plan = {
    scope: "signed-iis-member-reader-plan-v1", subscriptionId, resourceGroupId,
    receiverRunId: receiver.runId, receiverReadbackSha256: receiverSha256, manifestSha256: receiver.manifestSha256,
    memberVmIdSha256: receiver.memberVmIdSha256, memberEndpointSha256: endpoint.sha256,
    workflowCommit: receiver.prepareWorkflowCommit, location: preparation.location, createdAt: preparation.createdAt, expiresAt: receiver.expiresAt,
    containerResourceId, endpointResourceId, endpointPrivateAddress, assignmentId, fileGuardSha256,
    roleId: containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/" + assignmentId,
  };
  const bytes = Buffer.from(JSON.stringify(plan));
  return { bytes, sha256: createHash("sha256").update(bytes).digest("hex") };
}

module.exports = { planSignedIisMemberReader };
