"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { isIPv4 } = require("node:net");
const path = require("node:path");
const { planSignedIisBlobReceiver } = require("./plan-signed-iis-blob-receiver.cjs");
const { verifySignedIisBlobRegistration } = require("./signed-iis-private-binding.cjs");

const SHA = /^[a-f0-9]{64}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const HOST = /^(ttstore[a-z0-9]{13})\.blob\.core\.windows\.net$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const sameId = (left, right) => typeof left === "string" && typeof right === "string" && left.toLowerCase() === right.toLowerCase();
const memberSubnet = "/providers/Microsoft.Network/virtualNetworks/qualification-private/subnets/qualification";

function record(value) {
  const bytes = Buffer.from(JSON.stringify(value));
  return { bytes, sha256: hash(bytes) };
}

function readRecord({ bytes, sha256 }, scope) {
  assert.match(sha256, SHA);
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 8192 && hash(bytes) === sha256,
    "An exact reviewed IIS transport record is required");
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(value?.scope === scope && record(value).bytes.equals(bytes), "Unexpected IIS transport record or encoding");
  return value;
}

function readPrivateLink({ endpoint, adapter }, { group, endpointId, subnetId, storageId, location, ownsLease }) {
  const links = endpoint?.privateLinkServiceConnections;
  const interfaces = endpoint?.networkInterfaces;
  assert.ok(sameId(endpoint?.id, endpointId) && endpoint.location === location && endpoint.provisioningState === "Succeeded" &&
    sameId(endpoint.subnet?.id, subnetId) && ownsLease(endpoint.tags) && Array.isArray(links) && links.length === 1 &&
    (!endpoint.manualPrivateLinkServiceConnections || endpoint.manualPrivateLinkServiceConnections.length === 0) &&
    Array.isArray(interfaces) && interfaces.length === 1, "The exact IIS private endpoint or lease differs");
  const [link] = links;
  assert.ok(sameId(link.privateLinkServiceId, storageId) && link.privateLinkServiceConnectionState?.status === "Approved" &&
    Array.isArray(link.groupIds) && link.groupIds.length === 1 && link.groupIds[0] === "blob", "The IIS private link is outside the approved Blob account");
  const prefix = group + "/providers/Microsoft.Network/networkInterfaces/";
  const nicId = interfaces[0].id;
  const addresses = adapter?.ipConfigurations;
  assert.ok(typeof nicId === "string" && nicId.toLowerCase().startsWith(prefix.toLowerCase()) &&
    /^[a-z0-9][a-z0-9_.-]{0,79}$/i.test(nicId.slice(prefix.length)) && sameId(adapter?.id, nicId) &&
    Array.isArray(addresses) && addresses.length === 1 && sameId(addresses[0].subnet?.id, subnetId) &&
    addresses[0].publicIPAddress == null && isIPv4(addresses[0].privateIPAddress), "The IIS Blob endpoint NIC is outside its private subnet");
  return addresses[0].privateIPAddress;
}

// Use the full deployment show and stock account, container, endpoint and NIC
// readbacks for the same run. The function has no Azure client.
function readSignedIisPrivateBlobEndpoint({ registration, resources, deployment, storage, container, endpoint, adapter }, now) {
  const preview = planSignedIisBlobReceiver(registration, resources, now);
  const receiver = JSON.parse(registration.receiverBytes);
  const group = preview.resourceGroupId;
  const location = resources.resourceGroup.location;
  const ownsLease = tags => tags?.purpose === "certops-adcs-qualification" && tags.candidateSha === receiver.prepareWorkflowCommit &&
    tags.expiresAt === receiver.expiresAt;
  const properties = deployment?.properties;
  assert.ok(sameId(deployment?.id, group + "/providers/Microsoft.Resources/deployments/" + preview.deploymentName) &&
    properties?.provisioningState === "Succeeded" && properties.mode === preview.mode &&
    Object.keys(preview.parameters).every(key => properties.parameters?.[key]?.value === preview.parameters[key]),
  "The exact IIS Blob deployment or reviewed parameters differ");
  const outputs = properties.outputs;
  const blobHostname = outputs?.blobHostname?.value;
  const match = typeof blobHostname === "string" && HOST.exec(blobHostname);
  assert.ok(match, "Unexpected IIS Blob hostname");
  const storageId = group + "/providers/Microsoft.Storage/storageAccounts/" + match[1];
  const containerResourceId = storageId + "/blobServices/default/containers/store-media";
  const endpointResourceId = group + "/providers/Microsoft.Network/privateEndpoints/store-media-ingress";
  assert.ok(sameId(outputs?.containerResourceId?.value, containerResourceId) && sameId(outputs?.endpointResourceId?.value, endpointResourceId) &&
    sameId(container?.id, containerResourceId) && (container.properties?.publicAccess == null || container.properties.publicAccess === "None"),
  "The IIS deployment does not name its original private store-media container");
  assert.ok(sameId(storage?.id, storageId) && storage.location === location && storage.provisioningState === "Succeeded" &&
    ownsLease(storage.tags) && storage.publicNetworkAccess === "Disabled" && storage.allowBlobPublicAccess === false &&
    storage.allowSharedKeyAccess === false && storage.minimumTlsVersion === "TLS1_2" &&
    storage.primaryEndpoints?.blob === "https://" + blobHostname + "/", "The original IIS Blob account is not private and Entra-only");
  const endpointPrivateAddress = readPrivateLink({ endpoint, adapter }, { group, endpointId: endpointResourceId,
    subnetId: group + memberSubnet, storageId, location, ownsLease });
  const address = /^10\.64\.0\.([0-9]{1,3})$/.exec(endpointPrivateAddress);
  assert.ok(address && Number(address[1]) >= 7 && Number(address[1]) <= 254, "The IIS member endpoint overlaps the lab or a reserved address");
  return record({ scope: "signed-iis-private-blob-endpoint-v1", receiverReadbackSha256: preview.receiverReadbackSha256,
    manifestSha256: receiver.manifestSha256, expiresAt: receiver.expiresAt, blobHostname, containerResourceId,
    endpointResourceId, endpointPrivateAddress });
}

function planSignedIisPrivateSend({ registered, sealed, ciphertext, reviewedSender, senderArm, probe, principalId, assignmentId,
  claimDirectory }, now) {
  assert.ok(typeof claimDirectory === "string" && path.isAbsolute(claimDirectory) && path.normalize(claimDirectory) === claimDirectory,
    "The absolute original IIS send claim directory is required");
  const endpointProof = readSignedIisPrivateBlobEndpoint(registered, now);
  const member = readRecord(endpointProof, "signed-iis-private-blob-endpoint-v1");
  const receiver = JSON.parse(registered.registration.receiverBytes);
  const preparation = JSON.parse(registered.registration.preparationBytes);
  const { resourceGroupId: group } = verifySignedIisBlobRegistration(registered.registration, now);
  const subscription = registered.registration.subscriptionId;
  const seal = readRecord(sealed, "signed-iis-local-sealed-handoff-v1");
  assert.ok(seal.transferred === false && seal.sourceCount === 8 && seal.receiverRunId === receiver.runId &&
    seal.receiverAttempt === receiver.attempt && seal.memberVmIdSha256 === receiver.memberVmIdSha256 &&
    seal.receiverReadbackSha256 === member.receiverReadbackSha256 && seal.manifestSha256 === member.manifestSha256 &&
    seal.expiresAt === member.expiresAt && seal.endpointReadbackSha256 === endpointProof.sha256 &&
    seal.blobHostname === member.blobHostname && sameId(seal.containerResourceId, member.containerResourceId) &&
    sameId(seal.endpointResourceId, member.endpointResourceId) && seal.endpointPrivateAddress === member.endpointPrivateAddress,
  "The sealed IIS receipt belongs to another receiver, endpoint or lease");
  assert.match(seal.ciphertextSha256, SHA);
  assert.match(seal.receiverArtifactId, ID);
  assert.match(seal.descriptorSha256, SHA);
  assert.match(seal.recipientSha256, SHA);
  assert.ok(Number.isSafeInteger(seal.ciphertextBytes) && seal.ciphertextBytes > 0 && seal.ciphertextBytes <= (256 << 20) &&
    seal.blobName === "store-calibration-" + seal.ciphertextSha256 + ".age" && ciphertext?.sha256 === seal.ciphertextSha256 &&
    ciphertext.bytes === seal.ciphertextBytes && ciphertext.canonical === true, "The sealed IIS ciphertext differs from its canonical remeasurement");
  assert.match(principalId, GUID);
  assert.match(assignmentId, GUID);
  const sender = readRecord(reviewedSender, "signed-iis-private-sender-review-v1");
  const resource = /^\/providers\/Microsoft\.Network\/privateEndpoints\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/i;
  const subnet = /^\/providers\/Microsoft\.Network\/virtualNetworks\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\/subnets\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/i;
  assert.ok(sender.receiverReadbackSha256 === member.receiverReadbackSha256 && sender.manifestSha256 === member.manifestSha256 &&
    sender.expiresAt === member.expiresAt && sameId(sender.containerResourceId, member.containerResourceId) &&
    sender.principalSha256 === hash(principalId) && typeof sender.endpointResourceId === "string" &&
    typeof sender.subnetResourceId === "string" && sender.endpointResourceId.toLowerCase().startsWith(group.toLowerCase() + "/") &&
    sender.subnetResourceId.toLowerCase().startsWith(group.toLowerCase() + "/") && resource.test(sender.endpointResourceId.slice(group.length)) &&
    subnet.test(sender.subnetResourceId.slice(group.length)) && !sameId(sender.endpointResourceId, member.endpointResourceId) &&
    !sameId(sender.subnetResourceId, group + memberSubnet), "The IIS sender is outside its separately reviewed route or identity");
  const storageId = member.containerResourceId.slice(0, -"/blobServices/default/containers/store-media".length);
  const writerIp = readPrivateLink(senderArm, { group, endpointId: sender.endpointResourceId, subnetId: sender.subnetResourceId,
    storageId, location: registered.resources.resourceGroup.location, ownsLease: tags => tags?.purpose === "certops-adcs-qualification" &&
      tags.candidateSha === receiver.prepareWorkflowCommit && tags.expiresAt === receiver.expiresAt });
  const octets = writerIp.split(".").map(Number);
  assert.ok(writerIp !== member.endpointPrivateAddress && (octets[0] === 10 ||
    (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) || (octets[0] === 192 && octets[1] === 168)),
  "Expected a separate private IIS sender address");
  const head = readRecord(probe, "signed-iis-private-sender-probe-v1");
  assert.ok(head.senderReviewSha256 === reviewedSender.sha256 && head.blobHostname === member.blobHostname &&
    head.endpointResourceId === sender.endpointResourceId && head.privateAddress === writerIp && head.route === writerIp + "/32" &&
    head.status === 401 && head.tlsVerified === true && head.credentialsUsed === false &&
    Date.parse(preparation.createdAt) <= Date.parse(head.observedAt) && Date.parse(head.observedAt) <= now,
  "The IIS sender private DNS, TLS or single-host route readback differs");
  const writerProperties = { principalId, principalType: "User", conditionVersion: "2.0",
    roleDefinitionId: "/subscriptions/" + subscription + "/providers/Microsoft.Authorization/roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe",
    condition: "(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write'} AND " +
      "@Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs:path] StringEquals '" + seal.blobName + "')",
    description: "One-object signed IIS Writer for " + preparation.resourceGroup };
  return record({ scope: "signed-iis-private-send-plan-v1", receiverRunId: receiver.runId, receiverAttempt: receiver.attempt,
    receiverReadbackSha256: member.receiverReadbackSha256, manifestSha256: member.manifestSha256,
    leaseCreatedAt: preparation.createdAt, expiresAt: member.expiresAt, subscriptionId: subscription, resourceGroupId: group,
    claimDirectory,
    memberEndpointSha256: endpointProof.sha256, senderReviewSha256: reviewedSender.sha256, senderProbeSha256: probe.sha256,
    sealReceiptSha256: sealed.sha256, ciphertextSha256: seal.ciphertextSha256, ciphertextBytes: seal.ciphertextBytes,
    blobHostname: member.blobHostname, blobName: seal.blobName, senderEndpointResourceId: sender.endpointResourceId,
    senderSubnetResourceId: sender.subnetResourceId, senderPrivateAddress: writerIp, senderRoute: head.route,
    writer: { containerResourceId: member.containerResourceId,
      roleId: member.containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/" + assignmentId,
      properties: writerProperties } });
}

module.exports = { readSignedIisPrivateBlobEndpoint, planSignedIisPrivateSend };
