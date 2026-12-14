"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { verifySignedIisBlobRegistration } = require("./signed-iis-private-binding.cjs");

const TEMPLATE_SHA256 = "cb5358f5c047c6df79a5fef688d58112b795c3b9ec982984659788b59a63bc53";
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const hash = value => createHash("sha256").update(value).digest("hex");
const matchesId = (actual, expected) => typeof actual === "string" && actual.toLowerCase() === expected.toLowerCase();
const emptyRules = value => value == null || (Array.isArray(value) && value.length === 0);
const template = path.join(__dirname, "../store-private-media-receiver.bicep");

// The protected caller supplies fresh ARM readback of these original resources.
// The returned entry is suitable for the separate stock group-deployment preview.
function planSignedIisBlobReceiver(registration, { resourceGroup, member, nic, network }, now = Date.now(), read = fs.readFileSync) {
  const inputs = verifySignedIisBlobRegistration(registration, now);
  const group = inputs.resourceGroupId;
  const ownsLease = tags => tags?.purpose === "certops-adcs-qualification" && tags.candidateSha === inputs.bicep.candidateSha &&
    tags.expiresAt === inputs.bicep.expiry;
  assert.ok(matchesId(resourceGroup?.id, group) && resourceGroup.properties?.provisioningState === "Succeeded" &&
    ownsLease(resourceGroup.tags), "Original IIS Blob resource group differs");
  const memberId = group + "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  const nicId = group + "/providers/Microsoft.Network/networkInterfaces/windows-agent-nic";
  const networkId = group + "/providers/Microsoft.Network/virtualNetworks/qualification-private";
  const vmId = typeof member?.vmId === "string" ? member.vmId.toLowerCase() : "";
  const interfaces = member?.networkProfile?.networkInterfaces;
  assert.ok(matchesId(member?.id, memberId) && member.provisioningState === "Succeeded" && ownsLease(member.tags) &&
    GUID.test(vmId) && hash(vmId) === inputs.memberVmIdSha256 &&
    Array.isArray(interfaces) && interfaces.length === 1 && matchesId(interfaces[0].id, nicId),
  "Original IIS receiver member or interface differs");
  assert.ok(matchesId(network?.id, networkId) && Array.isArray(network.virtualNetworkPeerings) &&
    network.virtualNetworkPeerings.length === 0, "Original IIS receiver network is not isolated");
  const addresses = nic?.ipConfigurations;
  assert.ok(matchesId(nic?.id, nicId) && matchesId(nic?.virtualMachine?.id, memberId) &&
    Array.isArray(addresses) && addresses.length === 1, "Original IIS receiver interface differs");
  const [address] = addresses;
  assert.ok(matchesId(address.subnet?.id, networkId + "/subnets/qualification") && address.privateIPAddress === "10.64.0.5" &&
    address.privateIPAllocationMethod === "Static" && address.publicIPAddress == null &&
    emptyRules(address.loadBalancerInboundNatRules) && emptyRules(address.loadBalancerBackendAddressPools),
  "Original IIS receiver member is outside the private Blob subnet");
  assert.ok(hash(read(template)) === TEMPLATE_SHA256, "Reviewed private Blob template differs");
  return { scope: "signed-iis-private-blob-deployment-preview-inputs-v1", receiverReadbackSha256: inputs.receiverReadbackSha256,
    resourceGroupId: group, deploymentName: "store-private-media-receiver", mode: "Incremental",
    template, templateSha256: TEMPLATE_SHA256, parameters: inputs.bicep };
}

module.exports = { planSignedIisBlobReceiver };
