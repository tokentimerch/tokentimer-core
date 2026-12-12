"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const path = require("node:path");
const { measureRegularFile, verifyStagedMedia } = require("../../../scripts/certops-adcs-store-media-preflight.js");
const { prepareSignedIisPrivateMemberHandoff } = require("./verify-signed-iis-member-handoff.cjs");

const SHA = /^[a-f0-9]{64}$/;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

function readAdmittedEndpoint({ bytes, sha256 }, receiver, subscriptionId) {
  assert.match(sha256, SHA);
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 4096 && sha(bytes) === sha256,
    "Exact reviewed private IIS receiver endpoint required");
  const endpoint = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.deepEqual(Object.keys(endpoint).sort(), ["scope", "receiverReadbackSha256", "manifestSha256", "expiresAt",
    "blobHostname", "containerResourceId", "endpointResourceId", "endpointPrivateAddress"].sort());
  assert.ok(wire(endpoint).equals(bytes) && endpoint.scope === "signed-iis-private-blob-endpoint-v1" &&
    endpoint.receiverReadbackSha256 === receiver.sha256 && endpoint.manifestSha256 === receiver.origin.manifestSha256 &&
    endpoint.expiresAt === receiver.origin.expiresAt, "The IIS endpoint readback belongs to another receiver or lease");
  const match = /^(ttstore[a-z0-9]{13})\.blob\.core\.windows\.net$/.exec(endpoint.blobHostname);
  const group = "/subscriptions/" + subscriptionId + "/resourceGroups/tt-certops-" +
    receiver.origin.prepareRunId + "-" + receiver.origin.prepareAttempt;
  const container = match && group + "/providers/Microsoft.Storage/storageAccounts/" + match[1] +
    "/blobServices/default/containers/store-media";
  const privateEndpoint = group + "/providers/Microsoft.Network/privateEndpoints/store-media-ingress";
  const address = /^10\.64\.0\.([1-9][0-9]{0,2})$/.exec(endpoint.endpointPrivateAddress);
  assert.ok(container && endpoint.containerResourceId.toLowerCase() === container.toLowerCase() &&
    endpoint.endpointResourceId.toLowerCase() === privateEndpoint.toLowerCase() && address &&
    Number(address[1]) >= 4 && Number(address[1]) <= 254, "The IIS private endpoint is outside its original receiver scope");
  return endpoint;
}

// All source and endpoint readbacks are provided by the already protected
// callers. This function opens no network path and writes no custody bytes.
async function prepareCustodySeal({ member, approvedEndpoint, privateMediaStage }, readers, clock, retainInventory) {
  const reviewed = await prepareSignedIisPrivateMemberHandoff(member, readers, clock);
  const origin = JSON.parse(reviewed.origin.bytes);
  const endpoint = readAdmittedEndpoint(approvedEndpoint, { origin, sha256: reviewed.origin.sha256 }, member.subscriptionId);
  const manifest = Buffer.from(member.receiver.binding.manifest);
  assert.equal(sha(manifest), origin.manifestSha256, "The original IIS manifest changed during handoff verification");
  const { media } = JSON.parse(manifest);
  const custody = Buffer.from(member.receiver.binding.provenance.custodyReceipt);
  assert.equal(sha(custody), media.custodyReceiptSha256, "The original IIS custody receipt changed during handoff verification");
  const packageReceipt = "package-receipt.json";
  const launcherReceipt = "launcher-receipt.json";
  const launcher = "tokentimer-agent-launcher.exe";
  const policy = "launcher-policy.json";
  assert.ok(path.isAbsolute(privateMediaStage), "Absolute private IIS media stage required");
  const measured = verifyStagedMedia(custody, { receiptSha256: media.custodyReceiptSha256,
    packageReceiptPath: path.join(privateMediaStage, packageReceipt), launcherReceiptPath: path.join(privateMediaStage, launcherReceipt),
    packageStage: privateMediaStage, launcherPath: path.join(privateMediaStage, launcher),
    standardIisVersion: media.standardIisVersion, now: clock() });
  assert.ok(measured.sourceCommit === media.sourceCommit && measured.packageSha256 === media.archiveSha256 &&
    measured.launcherSha256 === media.launcherSha256 && measured.policySha256 === media.policySha256,
  "The staged IIS media differs from the receiver's original approval");
  let inventoryRecord;
  if (retainInventory) {
    inventoryRecord = measureRegularFile(path.join(privateMediaStage, measured.archiveStem + ".inventory.json"), 16 << 20, true);
    assert.equal(inventoryRecord.sha256, measured.inventorySha256, "The admitted IIS inventory changed after measurement");
  }
  const pins = JSON.parse(custody);
  const files = { [measured.archiveStem + ".tgz"]: measured.packageSha256,
    [measured.archiveStem + ".inventory.json"]: measured.inventorySha256,
    [measured.archiveStem + ".inventory.json.p7"]: measured.cmsSha256,
    [measured.archiveStem + ".cdx.json"]: measured.sbomSha256,
    [policy]: measured.policySha256, [launcher]: measured.launcherSha256,
    [packageReceipt]: pins.packageReceiptSha256, [launcherReceipt]: pins.launcherReceiptSha256 };
  const { descriptorBase64 } = JSON.parse(member.possession.bytes);
  const descriptor = Buffer.from(descriptorBase64, "base64");
  assert.equal(sha(descriptor), reviewed.descriptorSha256, "Original IIS possession descriptor changed");
  const { recipient } = JSON.parse(descriptor);
  assert.ok(sha(recipient) === reviewed.recipientSha256 && clock() < Date.parse(origin.expiresAt),
    "The IIS recipient or original lease changed during sealing preparation");
  const plan = { scope: "signed-iis-custody-seal-inputs-v1", receiverRunId: origin.runId, receiverAttempt: origin.attempt,
    receiverArtifactId: member.receiver.artifactId, receiverReadbackSha256: reviewed.origin.sha256,
    manifestSha256: origin.manifestSha256, expiresAt: origin.expiresAt, memberVmIdSha256: origin.memberVmIdSha256,
    version: media.standardIisVersion, descriptorSha256: reviewed.descriptorSha256, toolkitSha256: member.toolkit.sha256,
    recipient, recipientSha256: reviewed.recipientSha256, endpointReadbackSha256: approvedEndpoint.sha256,
    blobHostname: endpoint.blobHostname, containerResourceId: endpoint.containerResourceId,
    endpointResourceId: endpoint.endpointResourceId, endpointPrivateAddress: endpoint.endpointPrivateAddress, files };
  const bytes = wire(plan);
  const result = { bytes, sha256: sha(bytes) };
  return retainInventory ? { ...result, inventoryRecord: { bytes: inventoryRecord.bytes, sha256: inventoryRecord.sha256 } } : result;
}

function prepareSignedIisCustodySeal(inputs, readers, clock = Date.now) {
  return prepareCustodySeal(inputs, readers, clock, false);
}

function prepareSignedIisCustodySealWithInventory(inputs, readers, clock = Date.now) {
  return prepareCustodySeal(inputs, readers, clock, true);
}

module.exports = { prepareSignedIisCustodySeal, prepareSignedIisCustodySealWithInventory };
