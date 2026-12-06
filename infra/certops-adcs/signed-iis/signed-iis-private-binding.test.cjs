"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { verifySignedIisBlobRegistration, prepareSignedIisRecipientBinding, verifySignedIisRecipientReadback } =
  require("./signed-iis-private-binding.cjs");
const { planSignedIisBlobReceiver } = require("./plan-signed-iis-blob-receiver.cjs");
const { planSignedIisMemberReader } = require("./plan-signed-iis-member-reader.cjs");
const { joinSignedIisIntake } = require("./prepare-signed-iis-intake.cjs");
const { readSignedIisPrivateBlobEndpoint, planSignedIisPrivateSend } = require("./plan-signed-iis-private-send.cjs");
const { executeSignedIisPrivateSend } = require("./execute-signed-iis-private-send.cjs");

const hash = value => createHash("sha256").update(value).digest("hex");
const bytes = value => Buffer.from(JSON.stringify(value));
const clock = Date.parse("2026-12-04T01:00:00Z");
const subscriptionId = "10000000-0000-4000-8000-000000000001";
const provisionClientId = "10000000-0000-4000-8000-000000000002";
const cleanupClient = "10000000-0000-4000-8000-000000000003";
const group = "tt-certops-420-1";
const resourceGroupId = "/subscriptions/" + subscriptionId + "/resourceGroups/" + group;
const originSha = "a".repeat(40);
const recipient = "age1" + "q".repeat(58);

function approved({ janitor = {}, preparation = {}, readback = {}, age = {} } = {}) {
  const janitorProofBytes = bytes({ resourceGroup: group, candidateSha: originSha, runId: "420", attempt: "1",
    subscriptionSha256: hash(subscriptionId), cleanupClientSha256: hash(cleanupClient), janitorWorkflowId: "99",
    janitorRunId: "100", ...janitor });
  const preparationBytes = bytes({ scope: "signed-iis-preparation", resourceGroup: group, location: "swedencentral",
    candidateSha: originSha, runId: "420", attempt: "1", createdAt: "2026-12-04T00:00:00.0000000+00:00",
    expiresAt: "2026-12-04T04:00:00.0000000+00:00", cleanupProofSha256: hash(janitorProofBytes),
    cleanupProofBase64: janitorProofBytes.toString("base64"),
    caReceiptBase64: "Y2E=", caReceiptSha256: hash("ca"), memberReceiptBase64: "bWVtYmVy", memberReceiptSha256: hash("member"),
    ...preparation });
  const receiver = { scope: "signed-iis-receiver-bootstrap-readback-v1", runId: "777", attempt: "1", reviewer: "tokentimerch",
    manifestSha256: hash("manifest"), workflowCommit: "c".repeat(40), prepareWorkflowCommit: originSha, mediaSourceCommit: "e".repeat(40),
    originReceiptSha256: hash(preparationBytes), custodyReceiptSha256: hash("custody"), prepareRunId: "420", prepareAttempt: "1",
    expiresAt: "2026-12-04T04:00:00.0000000+00:00", resourceGroupSha256: hash(resourceGroupId),
    memberVmIdSha256: hash("member-id"), caVmIdSha256: hash("ca-id"), rootCaCertificateSha256: hash("root"),
    ...readback };
  const receiverBytes = bytes(receiver);
  const receiverSha256 = hash(receiverBytes);
  const bootstrapBytes = bytes({ scope: "signed-iis-age-bootstrap-public-v1", preparationSha256: receiver.originReceiptSha256,
    receiverRunId: receiver.runId, receiverAttempt: receiver.attempt, manifestSha256: receiver.manifestSha256,
    memberVmIdSha256: receiver.memberVmIdSha256, receiverReadbackSha256: receiverSha256,
    ageArchiveSha256: "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7",
    ageSha256: "2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0",
    ageKeygenSha256: "1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c",
    recipient, recipientSha256: hash(recipient), ...age });
  const janitorWorkflow = { id: 99, state: "active", path: ".github/workflows/certops-adcs-lab-janitor.yml" };
  const janitorRun = { id: 100, workflow_id: 99, repository: { full_name: "tokentimerch/tokentimer-core" },
    event: "schedule", head_branch: "main", status: "completed", conclusion: "success" };
  return { receiverBytes, receiverSha256, preparationBytes, subscriptionId, provisionClientId, janitorWorkflow,
    janitorRun, bootstrapBytes, bootstrapSha256: hash(bootstrapBytes), fileGuardSha256: hash("guard") };
}

test("original IIS registration supplies only stable stock Bicep inputs for its own group and lease", () => {
  const input = approved();
  const result = verifySignedIisBlobRegistration(input, clock);
  assert.equal(result.scope, "signed-iis-private-blob-registration-inputs-v1");
  assert.equal(result.resourceGroupId, resourceGroupId);
  assert.deepEqual(result.bicep, { registrationNonce: hash("signed-iis-private-blob-v1\n" + hash(input.preparationBytes)),
    candidateSha: originSha, expiry: "2026-12-04T04:00:00.0000000+00:00" });
  assert.deepEqual(verifySignedIisBlobRegistration(input, clock + 1000), result);
});

test("Blob entry accepts only the original unpeered member subnet and exact stock Bicep bytes", () => {
  const vmId = "10000000-0000-4000-8000-000000000006";
  const registration = approved({ readback: { memberVmIdSha256: hash(vmId) } });
  const memberId = resourceGroupId + "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  const nicId = resourceGroupId + "/providers/Microsoft.Network/networkInterfaces/windows-agent-nic";
  const networkId = resourceGroupId + "/providers/Microsoft.Network/virtualNetworks/qualification-private";
  const tags = { purpose: "certops-adcs-qualification", candidateSha: originSha, expiresAt: "2026-12-04T04:00:00.0000000+00:00" };
  const current = { resourceGroup: { id: resourceGroupId, tags: { ...tags }, properties: { provisioningState: "Succeeded" } },
    member: { id: memberId, vmId, tags, provisioningState: "Succeeded", networkProfile: { networkInterfaces: [{ id: nicId }] } },
    nic: { id: nicId, virtualMachine: { id: memberId }, ipConfigurations: [{
      subnet: { id: networkId + "/subnets/qualification" }, privateIPAddress: "10.64.0.5", privateIPAllocationMethod: "Static",
    }] }, network: { id: networkId, virtualNetworkPeerings: [] } };
  const plan = planSignedIisBlobReceiver(registration, current, clock);
  assert.equal(plan.resourceGroupId, resourceGroupId);
  assert.equal(plan.deploymentName, "store-private-media-receiver");
  assert.equal(plan.mode, "Incremental");
  assert.deepEqual(plan.parameters, verifySignedIisBlobRegistration(registration, clock).bicep);
  for (const change of [
    value => { value.resourceGroup.tags.candidateSha = "d".repeat(40); },
    value => { value.member.provisioningState = "Updating"; },
    value => { value.member.vmId = subscriptionId; },
    value => { value.member.networkProfile.networkInterfaces.push({ id: nicId }); },
    value => { value.network.virtualNetworkPeerings.push({ id: "other" }); },
    value => { value.nic.ipConfigurations[0].subnet.id = networkId + "/subnets/other"; },
    value => { value.nic.ipConfigurations[0].publicIPAddress = { id: "other" }; },
    value => { value.nic.ipConfigurations[0].loadBalancerInboundNatRules = [{ id: "other" }]; },
    value => { value.nic.ipConfigurations[0].loadBalancerBackendAddressPools = { id: "other" }; },
  ]) {
    const wrong = structuredClone(current);
    change(wrong);
    assert.throws(() => planSignedIisBlobReceiver(registration, wrong, clock));
  }
  assert.throws(() => planSignedIisBlobReceiver(registration, current, clock, () => Buffer.from("changed")), /template differs/);
});

test("registration refuses original-proof nonavailability, substituted no-IIS scopes, owner and janitor", () => {
  const input = approved();
  for (const bad of [
    approved({ preparation: { cleanupProofBase64: undefined } }),
    approved({ preparation: { cleanupProofBase64: Buffer.from("substituted bytes").toString("base64") } }),
    approved({ preparation: { scope: "store-preparation-inputs-only" } }),
    approved({ readback: { scope: "store-private-media-receiver-infrastructure" } }),
    approved({ janitor: { subscriptionSha256: hash("other subscription") } }),
    approved({ janitor: { cleanupClientSha256: hash(provisionClientId) } }),
    { ...input, janitorWorkflow: { ...input.janitorWorkflow, state: "disabled_manually" } },
    { ...input, janitorRun: { ...input.janitorRun, event: "workflow_dispatch" } },
  ]) assert.throws(() => verifySignedIisBlobRegistration(bad, clock));
  assert.throws(() => verifySignedIisBlobRegistration(input, clock + 3 * 3600000));
});

test("binding accepts only the original approved IIS bootstrap and pinned AGE recipient", () => {
  const input = approved();
  const binding = prepareSignedIisRecipientBinding(input, clock);
  const parsed = JSON.parse(binding.bytes);
  assert.equal(parsed.scope, "signed-iis-member-recipient-binding-v1");
  assert.equal(parsed.receiverReadbackSha256, input.receiverSha256);
  assert.equal(parsed.bootstrapReceiptSha256, input.bootstrapSha256);
  assert.equal(parsed.recipientSha256, hash(recipient));
  for (const change of [
    { scope: "store-calibration-age-bootstrap-public-v1" },
    { receiverRunId: "778" }, { receiverAttempt: "2" }, { receiverReadbackSha256: hash("other") },
    { memberVmIdSha256: hash("other") }, { manifestSha256: hash("other") }, { ageKeygenSha256: hash("other") },
    { recipient: "age1" + "z".repeat(58) },
  ]) assert.throws(() => prepareSignedIisRecipientBinding(approved({ age: change }), clock));
});

test("possession readback validates the exact IIS descriptor, recipient and original binding", () => {
  const binding = prepareSignedIisRecipientBinding(approved(), clock);
  const value = JSON.parse(binding.bytes);
  const descriptor = { scope: "signed-iis-member-recipient-v1", bindingSha256: binding.sha256,
    receiverRunId: value.receiverRunId, receiverAttempt: value.receiverAttempt, manifestSha256: value.manifestSha256,
    memberVmIdSha256: value.memberVmIdSha256, recipient, recipientSha256: value.recipientSha256,
    ageSha256: value.ageSha256, identitySha256: hash("synthetic identity measurement") };
  const input = (document, scope = "signed-iis-member-recipient-readback-v1") => {
    const readbackBytes = bytes({ scope, descriptorSha256: hash(bytes(document)), descriptorBase64: bytes(document).toString("base64") });
    return { bindingBytes: binding.bytes, bindingSha256: binding.sha256, readbackBytes, readbackSha256: hash(readbackBytes) };
  };
  assert.equal(verifySignedIisRecipientReadback(input(descriptor), clock).descriptorSha256, hash(bytes(descriptor)));
  for (const change of [
    { scope: "store-calibration-member-recipient-v1" }, { bindingSha256: hash("other") }, { receiverRunId: "778" },
    { memberVmIdSha256: hash("other") }, { manifestSha256: hash("other") },
    { recipient: "age1" + "z".repeat(58), recipientSha256: hash("age1" + "z".repeat(58)) },
  ]) assert.throws(() => verifySignedIisRecipientReadback(input({ ...descriptor, ...change }), clock));
  assert.throws(() => verifySignedIisRecipientReadback(input(descriptor, "store-calibration-original-recipient-readback-v1"), clock));
});

const atomic = value => { const raw = bytes(value); return { bytes: raw, sha256: hash(raw) }; };

function transportReadbacks() {
  const vmId = "10000000-0000-4000-8000-000000000006";
  const registration = approved({ readback: { memberVmIdSha256: hash(vmId) } });
  const receiver = JSON.parse(registration.receiverBytes);
  const origin = JSON.parse(registration.preparationBytes);
  const group = resourceGroupId;
  const location = origin.location;
  const tags = { purpose: "certops-adcs-qualification", candidateSha: originSha, expiresAt: origin.expiresAt };
  const member = group + "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  const nicId = group + "/providers/Microsoft.Network/networkInterfaces/windows-agent-nic";
  const network = group + "/providers/Microsoft.Network/virtualNetworks/qualification-private";
  const qualifiedSubnet = network + "/subnets/qualification";
  const blobHostname = "ttstore0123456789abc.blob.core.windows.net";
  const storageId = group + "/providers/Microsoft.Storage/storageAccounts/" + blobHostname.split(".")[0];
  const containerResourceId = storageId + "/blobServices/default/containers/store-media";
  const endpointResourceId = group + "/providers/Microsoft.Network/privateEndpoints/store-media-ingress";
  const senderEndpointId = group + "/providers/Microsoft.Network/privateEndpoints/iis-sender-blob";
  const senderSubnetId = group + "/providers/Microsoft.Network/virtualNetworks/iis-sender/subnets/blob-intake";
  const link = (endpointId, subnetId, nicName, address) => {
    const id = group + "/providers/Microsoft.Network/networkInterfaces/" + nicName;
    return { endpoint: { id: endpointId, location, tags: { ...tags }, provisioningState: "Succeeded", subnet: { id: subnetId },
      privateLinkServiceConnections: [{ privateLinkServiceId: storageId, groupIds: ["blob"],
        privateLinkServiceConnectionState: { status: "Approved" } }], networkInterfaces: [{ id }] },
      adapter: { id, ipConfigurations: [{ privateIPAddress: address, subnet: { id: subnetId } }] } };
  };
  const p = verifySignedIisBlobRegistration(registration, clock).bicep;
  const registered = { registration, resources: {
    resourceGroup: { id: group, location, tags, properties: { provisioningState: "Succeeded" } },
    member: { id: member, vmId, tags, provisioningState: "Succeeded", networkProfile: { networkInterfaces: [{ id: nicId }] } },
    nic: { id: nicId, virtualMachine: { id: member }, ipConfigurations: [{
      subnet: { id: qualifiedSubnet }, privateIPAddress: "10.64.0.5", privateIPAllocationMethod: "Static" }] },
    network: { id: network, virtualNetworkPeerings: [] },
  }, deployment: { id: group + "/providers/Microsoft.Resources/deployments/store-private-media-receiver", properties: {
    provisioningState: "Succeeded", mode: "Incremental", parameters: Object.fromEntries(Object.entries(p).map(([key, value]) => [key, { value }])),
    outputs: { blobHostname: { value: blobHostname }, containerResourceId: { value: containerResourceId },
      endpointResourceId: { value: endpointResourceId } },
  } }, storage: { id: storageId, location, tags, provisioningState: "Succeeded", publicNetworkAccess: "Disabled", allowBlobPublicAccess: false,
    allowSharedKeyAccess: false, minimumTlsVersion: "TLS1_2", primaryEndpoints: { blob: "https://" + blobHostname + "/" } },
  container: { id: containerResourceId, properties: { publicAccess: "None" } },
  ...link(endpointResourceId, qualifiedSubnet, "member-blob", "10.64.0.17") };
  const memberEndpoint = readSignedIisPrivateBlobEndpoint(registered, clock);
  const memberProof = JSON.parse(memberEndpoint.bytes);
  const principalId = "10000000-0000-4000-8000-000000000016";
  const assignmentId = "10000000-0000-4000-8000-000000000017";
  const sender = { scope: "signed-iis-private-sender-review-v1", receiverReadbackSha256: registration.receiverSha256,
    manifestSha256: receiver.manifestSha256, expiresAt: origin.expiresAt, containerResourceId,
    endpointResourceId: senderEndpointId, subnetResourceId: senderSubnetId, principalSha256: hash(principalId) };
  const reviewedSender = atomic(sender);
  const probe = atomic({ scope: "signed-iis-private-sender-probe-v1", senderReviewSha256: reviewedSender.sha256, blobHostname,
    endpointResourceId: senderEndpointId, privateAddress: "10.74.16.39", route: "10.74.16.39/32", status: 401, tlsVerified: true,
    credentialsUsed: false, observedAt: "2026-12-04T00:55:53.000Z" });
  const ciphertext = { sha256: hash("the fixture ciphertext"), bytes: 15121, canonical: true };
  const sealed = atomic({ ...memberProof, scope: "signed-iis-local-sealed-handoff-v1", receiverRunId: receiver.runId,
    receiverAttempt: receiver.attempt, receiverArtifactId: "778", memberVmIdSha256: receiver.memberVmIdSha256,
    descriptorSha256: hash("the private descriptor"), recipientSha256: hash(recipient), transferred: false,
    endpointReadbackSha256: memberEndpoint.sha256, sourceCount: 8, ciphertextBytes: ciphertext.bytes, ciphertextSha256: ciphertext.sha256,
    blobName: "store-calibration-" + ciphertext.sha256 + ".age" });
  return { registered, sealed, ciphertext, reviewedSender, senderArm: link(senderEndpointId, senderSubnetId, "sender-blob", "10.74.16.39"),
    probe, principalId, assignmentId, memberEndpoint, claimDirectory: path.join(__dirname, "fixture-sender-claim") };
}

test("IIS Reader planning is tied to the original private endpoint, member and live lease", () => {
  const { registered, assignmentId, memberEndpoint } = transportReadbacks();
  const reader = planSignedIisMemberReader(registered, assignmentId, hash("stock guard"), clock);
  const plan = JSON.parse(reader.bytes);
  assert.equal(plan.scope, "signed-iis-member-reader-plan-v1");
  assert.equal(plan.memberEndpointSha256, memberEndpoint.sha256);
  assert.equal(plan.fileGuardSha256, hash("stock guard"));
  assert.equal(plan.memberVmIdSha256, JSON.parse(registered.registration.receiverBytes).memberVmIdSha256);
  assert.equal(plan.roleId, plan.containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/" + assignmentId);
  assert.throws(() => planSignedIisMemberReader(registered, assignmentId, hash("stock guard"), Date.parse("2026-12-04T03:32:00Z")), /29 minutes/);
  assert.throws(() => planSignedIisMemberReader({ ...registered, storage: { ...registered.storage, publicNetworkAccess: "Enabled" } },
    assignmentId, hash("stock guard"), clock), /not private/);
});

test("IIS intake joins one exact completed PUT, closed Writer, bound Reader and eight signed files", () => {
  const transport = transportReadbacks();
  const { registered, memberEndpoint, assignmentId } = transport;
  const origin = JSON.parse(registered.registration.receiverBytes);
  const originRecord = { bytes: registered.registration.receiverBytes, sha256: registered.registration.receiverSha256 };
  const sealed = JSON.parse(transport.sealed.bytes);
  const readerPlan = planSignedIisMemberReader(registered, assignmentId, hash("stock guard"), clock);
  const reader = JSON.parse(readerPlan.bytes);
  const readerReceipt = atomic({ scope: "signed-iis-member-reader-verified-v1", planSha256: readerPlan.sha256,
    assignmentId, roleId: reader.roleId, receiverRunId: origin.runId, expiresAt: origin.expiresAt,
    memberVmIdSha256: origin.memberVmIdSha256, memberPrincipalSha256: hash("the original principal"), directRoleCount: 1,
    inheritedRoleCount: 0, verifiedUtc: "2026-12-04T00:52:00.000Z" });
  const version = "0.21.0-rc.2";
  const stem = "tokentimer-agent-" + version + "-windows-amd64";
  const names = [stem + ".tgz", stem + ".inventory.json", stem + ".inventory.json.p7",
    stem + ".cdx.json", "launcher-policy.json", "tokentimer-agent-launcher.exe", "package-receipt.json", "launcher-receipt.json"];
  const files = Object.fromEntries(names.map(name => [name, hash(name)]));
  const sealBody = { ...JSON.parse(memberEndpoint.bytes), scope: "signed-iis-custody-seal-inputs-v1",
    receiverRunId: origin.runId, receiverAttempt: origin.attempt, memberVmIdSha256: origin.memberVmIdSha256, version,
    descriptorSha256: sealed.descriptorSha256, recipientSha256: sealed.recipientSha256, endpointReadbackSha256: memberEndpoint.sha256, files };
  const sealPlan = atomic(sealBody);
  transport.sealed = atomic({ ...sealed, sealPlanSha256: sealPlan.sha256 });
  const sendPlan = planSignedIisPrivateSend(transport, clock);
  const sender = JSON.parse(sendPlan.bytes);
  const put = { scope: "signed-iis-ciphertext-create-only-v1", httpStatus: 201, sendPlanSha256: sendPlan.sha256,
    receiverRunId: origin.runId, manifestSha256: origin.manifestSha256, blobName: sender.blobName,
    handoffCiphertextSha256: sender.ciphertextSha256, ciphertextBytes: sender.ciphertextBytes };
  const absence = { scope: "store-calibration-writer-absence-independent-v1", absent: true, roleId: sender.writer.roleId,
    sendPlanSha256: sendPlan.sha256, utc: "2026-12-04T00:59:00.000Z", armCode: "RoleAssignmentNotFound" };
  const toolkit = atomic({ scope: "signed-iis-private-intake-toolkit-v1", receiverWorkflowCommit: origin.workflowCommit,
    guestSha256: hash("guest"), transportSha256: hash("transport"),
    payloadSha256: hash("payload"), stageSha256: hash("stage"), zipGuardSha256: hash("zip"), fileGuardSha256: hash("guard"),
    pwshArchiveSha256: "ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d",
    pwshExeSha256: "2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233" });
  const input = { originRecord, subscriptionId, descriptorSha256: sealed.descriptorSha256, recipientSha256: sealed.recipientSha256,
    custodyReceiptSha256: origin.custodyReceiptSha256, media: { sourceCommit: origin.mediaSourceCommit,
      custodyReceiptSha256: origin.custodyReceiptSha256, standardIisVersion: version, archiveSha256: files[stem + ".tgz"],
      launcherSha256: files["tokentimer-agent-launcher.exe"], policySha256: files["launcher-policy.json"] },
    sealPlan, sealed: transport.sealed, sendPlan, putReceipt: atomic(put), writerReceipt: atomic(absence), readerPlan, readerReceipt,
    intakeToolkit: toolkit };
  const plan = JSON.parse(joinSignedIisIntake(input, clock).bytes);
  assert.equal(plan.scope, "signed-iis-private-intake-plan-v1");
  assert.equal(plan.endpointPrivateAddress, "10.64.0.17");
  assert.equal(plan.blobName, sender.blobName);
  assert.deepEqual(plan.files, files);
  assert.equal(Object.hasOwn(plan, "acceptanceRuntimeSha256"), false);
  const acceptanceRuntimeSha256 = hash("original member acceptance runtime");
  const withRuntime = JSON.parse(joinSignedIisIntake({ ...input, acceptanceRuntimeSha256 }, clock).bytes);
  assert.deepEqual(withRuntime, { ...plan, acceptanceRuntimeSha256 });
  const intakeToolkit = atomic({ ...JSON.parse(toolkit.bytes), installedLifetimeSha256: hash("lifetime"),
    rehearsalSha256: hash("rehearsal"), mediaPreflightSha256: hash("preflight"), controllerPinsSha256: hash("pins") });
  const custodyReceipt = Buffer.from("custody");
  const live = JSON.parse(joinSignedIisIntake({ ...input, acceptanceRuntimeSha256, intakeToolkit, custodyReceipt }, clock).bytes);
  assert.deepEqual(live, { ...plan, intakeToolkitSha256: intakeToolkit.sha256, acceptanceRuntimeSha256,
    custodyReceiptBase64: custodyReceipt.toString("base64") });
  const memberMachineSidSha256 = hash("original member machine account fixture");
  assert.deepEqual(JSON.parse(joinSignedIisIntake({ ...input, acceptanceRuntimeSha256, intakeToolkit, custodyReceipt,
    memberMachineSidSha256 }, clock).bytes), { ...live, memberMachineSidSha256 });
  assert.throws(() => joinSignedIisIntake({ ...input, memberMachineSidSha256: "S-1-5-21-1-2-3-1006" }, clock),
    /regular expression/);
  const observerCollector = { scope: "signed-iis-observer-collector-media-v1", mediaSourceCommit: input.media.sourceCommit,
    archiveSha256: input.media.archiveSha256, binarySha256: hash("collector PE"), nativeAdmission: false, expiresAt: origin.expiresAt };
  const observedInput = { ...input, acceptanceRuntimeSha256, intakeToolkit, custodyReceipt, observerCollector };
  const observedPlan = JSON.parse(joinSignedIisIntake(observedInput, clock).bytes);
  assert.deepEqual(observedPlan, { ...live, observerCollectorSha256: hash(bytes(observerCollector)),
    observerCollectorPeSha256: observerCollector.binarySha256, observerCollectorExpiresAt: observerCollector.expiresAt });
  for (const edited of [{ nativeAdmission: true }, { archiveSha256: hash("other") }, { expiresAt: new Date(clock).toISOString() }]) {
    assert.throws(() => joinSignedIisIntake({ ...observedInput, observerCollector: { ...observerCollector, ...edited } }, clock),
      /IIS intake observer requires/);
  }
  assert.throws(() => joinSignedIisIntake({ ...input, observerCollector }, clock), /IIS intake observer requires/);
  assert.throws(() => joinSignedIisIntake({ ...input, acceptanceRuntimeSha256, intakeToolkit }, clock), /exact approved custody/);
  assert.throws(() => joinSignedIisIntake({ ...input, acceptanceRuntimeSha256, intakeToolkit,
    custodyReceipt: Buffer.from("wrong") }, clock), /exact approved custody/);
  assert.throws(() => joinSignedIisIntake({ ...input, acceptanceRuntimeSha256: "latest" }, clock), /regular expression/);
  assert.throws(() => joinSignedIisIntake({ ...input, putReceipt: atomic({ ...put, httpStatus: 202 }) }, clock), /create-only receipt/);
  assert.throws(() => joinSignedIisIntake({ ...input, writerReceipt: atomic({ ...absence, armCode: "ResourceNotFound" }) }, clock), /independent absence/);
  assert.throws(() => joinSignedIisIntake({ ...input, readerReceipt: atomic({ ...JSON.parse(readerReceipt.bytes), inheritedRoleCount: 1 }) },
    clock), /Reader grant/);
  assert.throws(() => joinSignedIisIntake({ ...input, descriptorSha256: hash("wrong recipient") }, clock));
  assert.throws(() => joinSignedIisIntake(input, Date.parse("2026-12-04T03:57:00Z")), /lease is too short/);
});

test("IIS endpoint readback reconstructs the exact private member receipt from stock ARM results", () => {
  const { registered, memberEndpoint } = transportReadbacks();
  assert.equal(memberEndpoint.sha256, hash(memberEndpoint.bytes));
  assert.equal(JSON.parse(memberEndpoint.bytes).endpointPrivateAddress, "10.64.0.17");
  for (const modify of [
    value => { value.endpoint.id += "-other"; },
    value => { value.deployment.properties.parameters.expiry.value = "2026-12-04T03:00:00.0000000+00:00"; },
    value => { value.container.id = value.container.id.replace("store-media", "foreign"); },
    value => { value.storage.allowSharedKeyAccess = true; },
    value => { value.endpoint.privateLinkServiceConnections[0].privateLinkServiceId += "-foreign"; },
    value => { value.adapter.ipConfigurations[0].privateIPAddress = "10.64.0.5"; },
  ]) {
    const wrong = structuredClone(registered);
    // Preserve Buffers so each refusal exercises the mutated authority field.
    wrong.registration = registered.registration;
    modify(wrong);
    assert.throws(() => readSignedIisPrivateBlobEndpoint(wrong, clock));
  }
});

test("IIS send plan uses the independently observed sender /32 and binds one Writer to the exact Blob", () => {
  const input = transportReadbacks();
  const result = planSignedIisPrivateSend(input, clock);
  const plan = JSON.parse(result.bytes);
  const seal = JSON.parse(input.sealed.bytes);
  assert.equal(result.sha256, hash(result.bytes));
  assert.equal(plan.scope, "signed-iis-private-send-plan-v1");
  assert.equal(plan.senderPrivateAddress, "10.74.16.39");
  assert.equal(plan.senderRoute, "10.74.16.39/32");
  assert.equal(plan.expiresAt, seal.expiresAt);
  assert.equal(plan.writer.roleId, seal.containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/" + input.assignmentId);
  assert.match(plan.writer.properties.condition, new RegExp("StringEquals '" + seal.blobName.replace(".", "\\.") + "'"));
  for (const modify of [
    value => { value.senderArm.endpoint.id = seal.endpointResourceId; },
    value => { value.senderArm.endpoint.tags.expiresAt += "changed"; },
    value => { value.sealed = atomic({ ...seal, containerResourceId: seal.containerResourceId.replace("store-media", "foreign") }); },
    value => { value.probe = atomic({ ...JSON.parse(value.probe.bytes), route: "10.74.16.0/24" }); },
    value => { value.ciphertext.canonical = false; },
  ]) {
    const wrong = transportReadbacks();
    modify(wrong);
    assert.throws(() => planSignedIisPrivateSend(wrong, clock));
  }
});

function simulatedSend(parent, options = {}) {
  const input = { ...transportReadbacks(), claimDirectory: parent };
  const approvedPlan = planSignedIisPrivateSend(input, clock);
  const plan = JSON.parse(approvedPlan.bytes);
  const calls = [];
  let writer;
  let putRequest;
  let now = clock;
  const transport = {
    readInputs: async () => { calls.push("read-inputs"); return options.overrideReadback ?? input; },
    readLiveRoute: async () => { calls.push("read-route"); return { privateRouteVerified: true, expiresAt: plan.expiresAt,
      endpointResourceId: plan.senderEndpointResourceId, subnetResourceId: plan.senderSubnetResourceId,
      blobHostname: plan.blobHostname, privateAddress: plan.senderPrivateAddress, route: plan.senderRoute }; },
    holdCiphertext: async (sha256, byteCount) => { calls.push("hold"); return { sha256, bytes: byteCount, canonical: true,
      release: async () => { calls.push("release"); } }; },
    readWriter: async roleId => { calls.push("read-writer"); assert.equal(roleId, plan.writer.roleId);
      return writer ?? { status: 404, roleId, code: "RoleAssignmentNotFound" }; },
    createWriter: async body => { calls.push("create"); assert.deepEqual(body, plan.writer);
      writer = { status: 200, roleId: body.roleId, scope: body.containerResourceId,
        properties: { ...body.properties, ...options.mutateWriter } }; },
    waitForPropagation: async ms => { calls.push("wait"); assert.equal(ms, 600000); now += options.skipWait ? 0 : ms; },
    putOne: async (request, held) => { calls.push("put"); putRequest = request;
      assert.equal(held.bytes, plan.ciphertextBytes);
      return { httpStatus: 201, sendPlanSha256: request.sendPlanSha256, blobName: request.blobName,
        handoffCiphertextSha256: request.ciphertextSha256, ciphertextBytes: request.ciphertextBytes, ...options.mutatePut }; },
    revokeWriter: async roleId => { calls.push("revoke"); assert.equal(roleId, plan.writer.roleId);
      if (!options.keepWriter) writer = undefined; },
    readIndependentWriterAbsence: async (roleId, sendPlanSha256) => { calls.push("independent");
      return { scope: "store-calibration-writer-absence-independent-v1", roleId, sendPlanSha256,
        absent: !writer, armCode: writer ? "RoleAssignmentPresent" : "RoleAssignmentNotFound", utc: new Date(now).toISOString() }; },
  };
  const run = () => executeSignedIisPrivateSend({ approvedPlan, claimDirectory: parent }, transport, () => now);
  return { run, transport, calls, plan, approvedPlan, putRequest: () => putRequest };
}

async function withClaimDirectory(testCase) {
  const root = fs.mkdtempSync(path.join(__dirname, "iis-send-fixture-"));
  assert.equal(path.dirname(root), __dirname);
  try { await testCase(root); }
  finally { fs.rmSync(root, { recursive: true }); }
}

test("IIS adapter durably claims a single conditional PUT and requires independent Writer absence", async () => {
  await withClaimDirectory(async root => {
    const runner = simulatedSend(root);
    const result = await runner.run();
    assert.equal(result.writerAbsent, true);
    assert.equal(runner.putRequest().ifNoneMatch, "*");
    assert.equal(runner.putRequest().attempts, 1);
    assert.equal(runner.putRequest().redirect, "error");
    for (const name of ["send-attempt.claim.json", "blob-put-receipt.json", "writer-absence-receipt.json"]) {
      assert.equal(JSON.parse(fs.readFileSync(path.join(root, name))).sendPlanSha256, runner.approvedPlan.sha256);
    }
    await assert.rejects(runner.run(), /already claimed/);
    assert.equal(runner.calls.filter(call => call === "put").length, 1);
    assert.equal(runner.calls.filter(call => call === "revoke").length, 1);
    assert.deepEqual(runner.calls.slice(-4), ["read-writer", "revoke", "independent", "release"]);
  });
});

test("IIS adapter rejects substituted sender coordinates, another claim directory and a foreign Writer", async () => {
  await withClaimDirectory(async root => {
    const options = { overrideReadback: { ...transportReadbacks(), claimDirectory: root } };
    options.overrideReadback.senderArm.endpoint.tags.expiresAt = "2026-12-04T03:00:00.0000000+00:00";
    const substituted = simulatedSend(root, options);
    await assert.rejects(substituted.run(), /private endpoint or lease differs/);
    assert.deepEqual(substituted.calls, ["read-inputs"]);
    const otherFolder = fs.mkdtempSync(path.join(root, "wrong-scope-"));
    const runner = simulatedSend(root, { mutateWriter: { condition: "a different condition" } });
    await assert.rejects(executeSignedIisPrivateSend({ approvedPlan: runner.approvedPlan, claimDirectory: otherFolder }, runner.transport,
      () => clock), /claim directory differs/);
    await assert.rejects(runner.run(), /exact approved one-object condition/);
    assert.ok(!runner.calls.includes("put") && !runner.calls.includes("revoke"));
    assert.ok(fs.existsSync(path.join(root, "send-attempt.claim.json")));
  });
});

test("IIS adapter retains an exact PUT receipt and refuses completion if the Writer stays present", async () => {
  await withClaimDirectory(async root => {
    const runner = simulatedSend(root, { keepWriter: true });
    await assert.rejects(runner.run(), /independent absence/);
    assert.ok(fs.existsSync(path.join(root, "blob-put-receipt.json")));
    assert.ok(!fs.existsSync(path.join(root, "writer-absence-receipt.json")));
    await assert.rejects(runner.run(), /already claimed/);
    assert.equal(runner.calls.filter(call => call === "put").length, 1);
  });
});

test("IIS adapter revokes after an uncertain or mismatched PUT and never retries the data request", async () => {
  await withClaimDirectory(async root => {
    const runner = simulatedSend(root, { mutatePut: { httpStatus: 412 } });
    await assert.rejects(runner.run(), /create-only IIS PUT/);
    assert.ok(!fs.existsSync(path.join(root, "blob-put-receipt.json")));
    assert.ok(fs.existsSync(path.join(root, "writer-absence-receipt.json")));
    await assert.rejects(runner.run(), /already claimed/);
    assert.equal(runner.calls.filter(call => call === "put").length, 1);
  });
});

test("IIS adapter rejects an abbreviated Writer propagation wait and closes the exact role", async () => {
  await withClaimDirectory(async root => {
    const runner = simulatedSend(root, { skipWait: true });
    await assert.rejects(runner.run(), /propagation window did not elapse/);
    assert.ok(!runner.calls.includes("put"));
    assert.ok(fs.existsSync(path.join(root, "writer-absence-receipt.json")));
  });
});

test("IIS concurrent attempts share the same durable claim and make one PUT", async () => {
  await withClaimDirectory(async root => {
    const runner = simulatedSend(root);
    const outcomes = await Promise.allSettled([runner.run(), runner.run()]);
    assert.equal(outcomes.filter(result => result.status === "fulfilled").length, 1);
    assert.equal(runner.calls.filter(call => call === "put").length, 1);
    assert.ok(fs.existsSync(path.join(root, "writer-absence-receipt.json")));
  });
});
