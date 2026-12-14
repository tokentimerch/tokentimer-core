"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const { createRequire } = require("node:module");
const path = require("node:path");
const test = require("node:test");
const { compileFunction } = require("node:vm");
const { fixture } = require("./fixture.cjs");
const { buildSignedIisTransferManifest, WORKFLOW } = require("./verify-signed-iis-transfer-approval.cjs");
const { prepareSignedIisRecipientBinding } = require("./signed-iis-private-binding.cjs");
const { readCompletedSignedIisReceiver, prepareSignedIisPrivateMemberHandoff, verifySignedIisWriterAbsence } =
  require("./verify-signed-iis-member-handoff.cjs");
const { prepareSignedIisCustodySeal, prepareSignedIisCustodySealWithInventory } = require("./prepare-signed-iis-custody-seal.cjs");
const { prepareSignedIisTransferPlan } = require("./prepare-signed-iis-transfer-plan.cjs");
const { readSignedIisPrivateBlobEndpoint } = require("./plan-signed-iis-private-send.cjs");
const { read: readZip } = require("../../../scripts/certops-artifact-zip.cjs");

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = object => Buffer.from(JSON.stringify(object));
const record = object => { const bytes = wire(object); return { bytes, sha256: hash(bytes) }; };
const subscriptionId = "10000000-0000-4000-8000-000000000001";
const group = "/subscriptions/" + subscriptionId + "/resourceGroups/tt-certops-100-1";
const workflowCommit = "5".repeat(40);
const receiverId = "400";
const recipient = "age1" + "q".repeat(58);
const at = Date.parse("2026-12-04T01:00:00Z");
const clock = () => at;
const name = "signed-iis-receiver-origin.json";

function zip(documents) {
  const source = ["import io,json,sys,zipfile", "out=io.BytesIO()",
    "with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as a:",
    "  for name, content in json.load(sys.stdin).items(): a.writestr(name, content)",
    "sys.stdout.buffer.write(out.getvalue())"].join("\n");
  const result = spawnSync(process.platform === "win32" ? "python" : "python3", ["-c", source],
    { input: wire(documents), timeout: 10000, windowsHide: true });
  assert.ifError(result.error);
  assert.equal(result.status, 0);
  return result.stdout;
}

function prepare({ recipient: originalRecipient = recipient, lease, mediaPins, cleanupPins, now = at } = {}) {
  const { input: provenance } = fixture(undefined, { originPins: { resourceGroupSha256: hash(group), ...lease }, mediaPins, cleanupPins, now });
  const { bytes: manifest, sha256: digest, document } = buildSignedIisTransferManifest({ provenance, workflowCommit });
  const binding = { manifest, digest, runId: receiverId, attempt: "1", workflowCommit, provenance };
  const repository = { id: 99, full_name: "tokentimerch/tokentimer-core" };
  const source = { scope: "signed-iis-receiver-bootstrap-readback-v1", runId: receiverId, attempt: "1",
    reviewer: "tokentimerch", manifestSha256: digest, workflowCommit, prepareWorkflowCommit: document.preparation.workflowCommit,
    mediaSourceCommit: document.media.sourceCommit, originReceiptSha256: document.preparation.receiptSha256,
    custodyReceiptSha256: document.media.custodyReceiptSha256, prepareRunId: "100", prepareAttempt: "1",
    expiresAt: document.preparation.expiresAt, resourceGroupSha256: hash(group), memberVmIdSha256: document.preparation.memberVmIdSha256,
    caVmIdSha256: provenance.expectedOrigin.caVmIdSha256, rootCaCertificateSha256: "5".repeat(64) };
  const origin = record(source);
  let archive = zip({ [name]: origin.bytes.toString() });
  const run = { id: 400, run_attempt: 1, path: WORKFLOW, event: "workflow_dispatch", head_branch: "main", head_sha: workflowCommit,
    repository, head_repository: repository, status: "completed", conclusion: "success", display_title: "Signed IIS receiver / " + digest };
  const artifact = { id: 401, name: "disposable-signed-iis-receiver-origin-400-1", expired: false,
    expires_at: new Date(Date.parse(source.expiresAt) + 3600000).toISOString(), size_in_bytes: archive.length, digest: "sha256:" + hash(archive),
    workflow_run: { id: 400, repository_id: 99, head_repository_id: 99, head_branch: "main", head_sha: workflowCommit } };
  const job = { name: "receiver", run_id: 400, run_attempt: 1, head_sha: workflowCommit, status: "completed", conclusion: "success" };
  const routes = new Map([
    ["/actions/runs/400", run],
    ["/actions/runs/400/approvals", [{ environments: [{ name: "certops-adcs-lab" }], user: { login: "tokentimerch" }, state: "approved" }]],
    ["/commits/" + workflowCommit, { sha: workflowCommit, commit: { verification: { verified: true } } }],
    ["/actions/artifacts/401", artifact],
    ["/actions/runs/400/attempts/1/jobs?per_page=100", { total_count: 1, jobs: [job] }],
    ["/actions/workflows/98", { id: 98, path: ".github/workflows/certops-adcs-lab-janitor.yml", state: "active" }],
    ["/actions/runs/99", { id: 99, workflow_id: 98, event: "schedule", head_branch: "main", repository,
      status: "completed", conclusion: "success" }],
  ]);
  const readers = { read: route => routes.get(route), download: () => archive };
  const toolkit = record({ scope: "signed-iis-age-guest-toolkit-v1", receiverWorkflowCommit: workflowCommit,
    transportSha256: "a".repeat(64), guestSha256: "b".repeat(64), bootstrapSha256: "c".repeat(64),
    binderSha256: "d".repeat(64), fileGuardSha256: "e".repeat(64),
    pwshArchiveSha256: "ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d",
    pwshExeSha256: "2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233" });
  const bootstrap = record({ scope: "signed-iis-age-bootstrap-public-v1", preparationSha256: source.originReceiptSha256,
    receiverRunId: receiverId, receiverAttempt: "1", manifestSha256: digest, memberVmIdSha256: source.memberVmIdSha256,
    receiverReadbackSha256: origin.sha256, ageArchiveSha256: "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7",
    ageSha256: "2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0",
    ageKeygenSha256: "1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c",
    recipient: originalRecipient, recipientSha256: hash(originalRecipient) });
  const ageBinding = prepareSignedIisRecipientBinding({ receiverBytes: origin.bytes, receiverSha256: origin.sha256,
    bootstrapBytes: bootstrap.bytes, bootstrapSha256: bootstrap.sha256, subscriptionId, fileGuardSha256: "e".repeat(64) }, now);
  const descriptor = record({ scope: "signed-iis-member-recipient-v1", bindingSha256: ageBinding.sha256,
    memberVmIdSha256: source.memberVmIdSha256, receiverRunId: receiverId, receiverAttempt: "1", manifestSha256: digest,
    ageSha256: JSON.parse(bootstrap.bytes).ageSha256, identitySha256: hash("synthetic identity"),
    recipient: originalRecipient, recipientSha256: hash(originalRecipient) });
  const possession = record({ scope: "signed-iis-member-recipient-readback-v1", descriptorSha256: descriptor.sha256,
    descriptorBase64: descriptor.bytes.toString("base64") });
  const request = { receiver: { binding, artifactId: "401", receiverReadbackSha256: origin.sha256 }, toolkit, subscriptionId,
    bootstrap: { ...bootstrap, toolkitSha256: toolkit.sha256 }, possession: { ...possession, toolkitSha256: toolkit.sha256 } };
  return { request, readers, run, artifact, job, descriptor, routes, replaceArchive(documents) {
    archive = zip(documents);
    artifact.size_in_bytes = archive.length;
    artifact.digest = "sha256:" + hash(archive);
  } };
}

function transferInputs(f) {
  const handoff = f.request;
  const preparationBytes = readZip(handoff.receiver.binding.provenance.originArchive).get("signed-iis-preparation.json");
  const preparation = JSON.parse(preparationBytes);
  const tags = { purpose: "certops-adcs-qualification", candidateSha: preparation.candidateSha, expiresAt: preparation.expiresAt };
  const memberId = group + "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  const nicId = group + "/providers/Microsoft.Network/networkInterfaces/windows-agent-nic";
  const networkId = group + "/providers/Microsoft.Network/virtualNetworks/qualification-private";
  const resources = {
    resourceGroup: { id: group, location: preparation.location, tags, properties: { provisioningState: "Succeeded" } },
    member: { id: memberId, vmId: subscriptionId, tags, provisioningState: "Succeeded", networkProfile: { networkInterfaces: [{ id: nicId }] } },
    nic: { id: nicId, virtualMachine: { id: memberId }, ipConfigurations: [{
      subnet: { id: networkId + "/subnets/qualification" }, privateIPAddress: "10.64.0.5", privateIPAllocationMethod: "Static",
    }] },
    network: { id: networkId, virtualNetworkPeerings: [] },
  };
  return { handoff, reviewedToolkitSha256: handoff.toolkit.sha256, preparationBytes,
    provisionClientId: "10000000-0000-4000-8000-000000000002", resources };
}

test("IIS transfer entry produces only the stock Bicep review inputs for the approved completed receiver", async () => {
  const f = prepare({ lease: { memberVmIdSha256: hash(subscriptionId) }, cleanupPins: { subscriptionSha256: hash(subscriptionId) } });
  const input = transferInputs(f);
  const result = await prepareSignedIisTransferPlan(input, f.readers, clock);
  const deployment = JSON.parse(result.deployment.bytes);
  assert.equal(result.authority, "plan-only");
  assert.equal(result.send, undefined);
  assert.equal(result.deployment.sha256, hash(result.deployment.bytes));
  assert.equal(deployment.resourceGroupId, group);
  assert.equal(deployment.receiverArtifactId, f.request.receiver.artifactId);
  assert.equal(deployment.manifestSha256, f.request.receiver.binding.digest);
  assert.equal(deployment.toolkitSha256, f.request.toolkit.sha256);
  assert.equal(deployment.deploymentName, "store-private-media-receiver");
  assert.deepEqual(Object.keys(deployment.parameters).sort(), ["candidateSha", "expiry", "registrationNonce"]);
  for (const [change, expected] of [
    [{ reviewedToolkitSha256: hash("other kit") }, /toolkit differs/],
    [{ preparationBytes: Buffer.from("{}") }, /preparation differs/],
  ]) {
    await assert.rejects(prepareSignedIisTransferPlan({ ...input, ...change }, f.readers, clock), expected);
  }
  f.routes.get("/actions/workflows/98").state = "disabled_manually";
  await assert.rejects(prepareSignedIisTransferPlan(input, f.readers, clock), /janitor workflow or run differs/);
  f.routes.set("/actions/runs/400/approvals", []);
  await assert.rejects(prepareSignedIisTransferPlan(input, f.readers, clock), /explicit certops-adcs-lab IIS approval/);
});

test("IIS transfer entry derives the sender /32 and refuses ciphertext for another recipient descriptor", async () => {
  const f = prepare({ lease: { memberVmIdSha256: hash(subscriptionId) }, cleanupPins: { subscriptionSha256: hash(subscriptionId) } });
  const input = transferInputs(f);
  const { deployment } = await prepareSignedIisTransferPlan(input, f.readers, clock);
  const plan = JSON.parse(deployment.bytes);
  const origin = await readCompletedSignedIisReceiver(input.handoff.receiver, f.readers, clock);
  const receiver = JSON.parse(origin.bytes);
  const registration = { receiverBytes: origin.bytes, receiverSha256: origin.sha256, preparationBytes: input.preparationBytes,
    subscriptionId, provisionClientId: input.provisionClientId, janitorWorkflow: f.routes.get("/actions/workflows/98"),
    janitorRun: f.routes.get("/actions/runs/99") };
  const blobHostname = "ttstore0123456789abc.blob.core.windows.net";
  const storageId = group + "/providers/Microsoft.Storage/storageAccounts/ttstore0123456789abc";
  const containerResourceId = storageId + "/blobServices/default/containers/store-media";
  const endpointBase = group + "/providers/Microsoft.Network/privateEndpoints/";
  const endpointResourceId = endpointBase + "store-media-ingress";
  const senderEndpointResourceId = endpointBase + "sender-blob";
  const senderSubnet = group + "/providers/Microsoft.Network/virtualNetworks/sender/subnets/blob-intake";
  const { tags, location } = input.resources.resourceGroup;
  const link = (id, subnetId, name, address) => {
    const nicId = group + "/providers/Microsoft.Network/networkInterfaces/" + name;
    return { endpoint: { id, location, tags, provisioningState: "Succeeded", subnet: { id: subnetId },
      privateLinkServiceConnections: [{ privateLinkServiceId: storageId, groupIds: ["blob"],
        privateLinkServiceConnectionState: { status: "Approved" } }], networkInterfaces: [{ id: nicId }] },
    adapter: { id: nicId, ipConfigurations: [{ privateIPAddress: address, subnet: { id: subnetId } }] } };
  };
  const arm = {
    deployment: { id: group + "/providers/Microsoft.Resources/deployments/" + plan.deploymentName, properties: {
      provisioningState: "Succeeded", mode: plan.mode,
      parameters: Object.fromEntries(Object.entries(plan.parameters).map(([name, value]) => [name, { value }])),
      outputs: { blobHostname: { value: blobHostname }, containerResourceId: { value: containerResourceId },
        endpointResourceId: { value: endpointResourceId } },
    } },
    storage: { id: storageId, location, tags, provisioningState: "Succeeded", publicNetworkAccess: "Disabled",
      allowBlobPublicAccess: false, allowSharedKeyAccess: false, minimumTlsVersion: "TLS1_2",
      primaryEndpoints: { blob: "https://" + blobHostname + "/" } },
    container: { id: containerResourceId, properties: { publicAccess: "None" } },
    ...link(endpointResourceId, input.resources.network.id + "/subnets/qualification", "blob-member", "10.64.0.17"),
  };
  const endpoint = readSignedIisPrivateBlobEndpoint({ registration, resources: input.resources, ...arm }, at);
  const principalId = "10000000-0000-4000-8000-000000000016";
  const assignmentId = "10000000-0000-4000-8000-000000000017";
  const reviewedSender = record({ scope: "signed-iis-private-sender-review-v1", receiverReadbackSha256: origin.sha256,
    manifestSha256: receiver.manifestSha256, expiresAt: receiver.expiresAt, containerResourceId,
    endpointResourceId: senderEndpointResourceId, subnetResourceId: senderSubnet, principalSha256: hash(principalId) });
  const probe = record({ scope: "signed-iis-private-sender-probe-v1", senderReviewSha256: reviewedSender.sha256, blobHostname,
    endpointResourceId: senderEndpointResourceId, privateAddress: "10.74.16.39", route: "10.74.16.39/32", status: 401,
    tlsVerified: true, credentialsUsed: false, observedAt: new Date(at).toISOString() });
  const ciphertext = { sha256: hash("synthetic ciphertext"), bytes: 100, canonical: true };
  const seal = { ...JSON.parse(endpoint.bytes), scope: "signed-iis-local-sealed-handoff-v1", transferred: false,
    receiverRunId: receiver.runId, receiverAttempt: receiver.attempt, receiverArtifactId: f.request.receiver.artifactId,
    memberVmIdSha256: receiver.memberVmIdSha256, descriptorSha256: f.descriptor.sha256, recipientSha256: hash(recipient),
    endpointReadbackSha256: endpoint.sha256, sourceCount: 8, ciphertextBytes: ciphertext.bytes,
    ciphertextSha256: ciphertext.sha256, blobName: "store-calibration-" + ciphertext.sha256 + ".age" };
  const sender = { arm, ciphertext, reviewedSender, probe, principalId, assignmentId, claimDirectory: path.join(__dirname, "claim"),
    senderArm: link(senderEndpointResourceId, senderSubnet, "blob-sender", "10.74.16.39"), sealed: record(seal) };
  const result = await prepareSignedIisTransferPlan({ ...input, sender }, f.readers, clock);
  assert.equal(result.authority, "plan-only");
  const send = JSON.parse(result.send.bytes);
  assert.equal(send.senderRoute, "10.74.16.39/32");
  assert.equal(send.writer.roleId, containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/" + assignmentId);
  assert.ok(send.writer.properties.condition.includes("StringEquals '" + seal.blobName + "'"));
  for (const change of [{ receiverArtifactId: "402" }, { descriptorSha256: hash("other descriptor") }, { recipientSha256: hash("other recipient") }]) {
    await assert.rejects(prepareSignedIisTransferPlan({ ...input, sender: { ...sender, sealed: record({ ...seal, ...change }) } },
      f.readers, clock), /not bound to this receiver artifact and verified member/);
  }
});

test("IIS admits the exact completed receiver ZIP and binds both private guest proofs to the reviewed toolkit", async () => {
  const fixture = prepare();
  const result = await prepareSignedIisPrivateMemberHandoff(fixture.request, fixture.readers, clock);
  assert.equal(result.origin.sha256, fixture.request.receiver.receiverReadbackSha256);
  assert.equal(result.descriptorSha256, fixture.descriptor.sha256);
  assert.equal(result.recipientSha256, hash(recipient));
  assert.ok(!JSON.stringify(result).includes(recipient));
  for (const change of [{ toolkitSha256: hash("another toolkit") }, { sha256: hash("another possession") }]) {
    const input = { ...fixture.request, possession: { ...fixture.request.possession, ...change } };
    await assert.rejects(prepareSignedIisPrivateMemberHandoff(input, fixture.readers, clock));
  }
  const kit = { ...JSON.parse(fixture.request.toolkit.bytes), scope: "signed-iis-age-guest-toolkit-local-measurements-v1" };
  await assert.rejects(prepareSignedIisPrivateMemberHandoff({ ...fixture.request, toolkit: record(kit) }, fixture.readers, clock));
});

test("IIS refuses an unfinished receiver, unverified job and unexpected ZIP contents", async () => {
  const f = prepare();
  f.run.status = "in_progress";
  f.run.conclusion = null;
  await assert.rejects(readCompletedSignedIisReceiver(f.request.receiver, f.readers, clock), /successful protected IIS receiver/);
  f.run.status = "completed";
  f.run.conclusion = "success";
  f.job.run_attempt = 2;
  await assert.rejects(readCompletedSignedIisReceiver(f.request.receiver, f.readers, clock), /exact IIS receiver job/);
  f.job.run_attempt = 1;
  f.artifact.workflow_run.head_sha = "a".repeat(40);
  await assert.rejects(readCompletedSignedIisReceiver(f.request.receiver, f.readers, clock));
  f.artifact.workflow_run.head_sha = workflowCommit;
  f.replaceArchive({ [name]: "{}", "extra.json": "{}" });
  await assert.rejects(readCompletedSignedIisReceiver(f.request.receiver, f.readers, clock), /exact IIS origin receipt/);
  f.replaceArchive({ [name]: "{}" });
  await assert.rejects(readCompletedSignedIisReceiver(f.request.receiver, f.readers, clock), /differs from the approved manifest/);
});

test("IIS Writer absence requires the full original ARM role assignment ID under store-media", () => {
  const containerResourceId = group + "/providers/Microsoft.Storage/storageAccounts/ttstore0123456789abc/blobServices/default/containers/store-media";
  const guid = "10000000-0000-4000-8000-000000000002";
  const roleId = containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/" + guid;
  const sendPlanSha256 = hash("exact plan bytes");
  const readback = { scope: "store-calibration-writer-absence-independent-v1", absent: true, armCode: "RoleAssignmentNotFound",
    roleId: roleId.toLowerCase(), sendPlanSha256, utc: "2026-12-04T00:59:00Z" };
  const valid = { writer: { roleId }, readback, containerResourceId, sendPlanSha256,
    leaseCreatedAt: "2026-12-04T00:00:00Z", expiresAt: "2026-12-04T04:00:00Z" };
  assert.doesNotThrow(() => verifySignedIisWriterAbsence(valid, at));
  for (const writer of [{ roleId: guid }, { roleId: roleId.replace("store-media", "other") }]) {
    assert.throws(() => verifySignedIisWriterAbsence({ ...valid, writer }, at), /container-scoped/);
  }
  for (const invalid of [{ absent: false }, { roleId: guid }, { sendPlanSha256: hash("another plan") }]) {
    assert.throws(() => verifySignedIisWriterAbsence({ ...valid, readback: { ...readback, ...invalid } }, at), /independent absence/);
  }
  assert.throws(() => verifySignedIisWriterAbsence({ ...valid, expiresAt: "2026-12-04T00:58:00Z" }, at), /inside the original live lease/);
});

function fixtureSignedMedia(root) {
  const stem = "tokentimer-agent-0.21.0-rc.2-windows-amd64";
  const archive = stem + ".tgz";
  const policy = "launcher-policy.json";
  const launcher = "tokentimer-agent-launcher.exe";
  const payloads = new Map([archive, stem + ".inventory.json", stem + ".inventory.json.p7", stem + ".cdx.json", policy, launcher]
    .map(name => [name, Buffer.from("Synthetic IIS fixture for " + name)]));
  const digest = name => hash(payloads.get(name));
  const common = { sourceCommit: "2".repeat(40), architecture: "amd64", disposition: "lab-only",
    launcherPolicySha256: digest(policy), encryptedHandoffSha256: "b".repeat(64) };
  payloads.set("package-receipt.json", wire({ ...common, workflowCommit: "3".repeat(40), runId: "200", runAttempt: "1",
    launcherRequiredBeforeInstallation: true, archive, archiveSha256: digest(archive), inventorySha256: digest(stem + ".inventory.json"),
    cmsSha256: digest(stem + ".inventory.json.p7"), sbomSha256: digest(stem + ".cdx.json") }));
  payloads.set("launcher-receipt.json", wire({ ...common, workflowCommit: "4".repeat(40), runId: "300", runAttempt: "1",
    launcher, signedLauncherSha256: digest(launcher), packageWorkflowCommit: "3".repeat(40), packageRunId: "200",
    packageRunAttempt: "1", packageArtifactId: "201" }));
  for (const [name, bytes] of payloads) fs.writeFileSync(path.join(root, name), bytes, { flag: "wx" });
  return { payloads, pins: { packageSha256: digest(archive), policySha256: digest(policy), launcherSha256: digest(launcher),
    packageReceiptSha256: digest("package-receipt.json"), launcherReceiptSha256: digest("launcher-receipt.json") } };
}

const age = process.env.TT_TEST_IIS_AGE_EXE;
const keygen = process.env.TT_TEST_IIS_AGE_KEYGEN_EXE;
test("custody preparation retains the exact measured inventory for protected role provisioning", async () => {
  const root = fs.mkdtempSync(path.join(__dirname, "iis-inventory-fixture-"));
  try {
    const mediaRoot = path.join(root, "media");
    fs.mkdirSync(mediaRoot);
    const { payloads, pins } = fixtureSignedMedia(mediaRoot);
    const f = prepare({ mediaPins: pins });
    const host = "ttstore0123456789abc.blob.core.windows.net";
    const endpoint = { scope: "signed-iis-private-blob-endpoint-v1",
      receiverReadbackSha256: f.request.receiver.receiverReadbackSha256,
      manifestSha256: f.request.receiver.binding.digest, expiresAt: "2026-12-04T04:00:00.0000000+00:00",
      blobHostname: host,
      containerResourceId: group + "/providers/Microsoft.Storage/storageAccounts/" + host.split(".")[0] + "/blobServices/default/containers/store-media",
      endpointResourceId: group + "/providers/Microsoft.Network/privateEndpoints/store-media-ingress", endpointPrivateAddress: "10.64.0.8" };
    const input = { member: f.request, approvedEndpoint: record(endpoint), privateMediaStage: mediaRoot };
    const original = await prepareSignedIisCustodySeal(input, f.readers, clock);
    assert.deepEqual(Object.keys(original).sort(), ["bytes", "sha256"]);
    const result = await prepareSignedIisCustodySealWithInventory(input, f.readers, clock);
    const plan = JSON.parse(result.bytes);
    const name = "tokentimer-agent-" + plan.version + "-windows-amd64.inventory.json";
    assert.deepEqual(result.inventoryRecord.bytes, payloads.get(name));
    assert.equal(result.inventoryRecord.sha256, plan.files[name]);
    assert.deepEqual(result.bytes, original.bytes);
    assert.equal(result.sha256, original.sha256);
    const filename = require.resolve("./prepare-signed-iis-custody-seal.cjs");
    const actual = createRequire(filename);
    const preflight = actual("../../../scripts/certops-adcs-store-media-preflight.js");
    let reads = 0;
    const module = { exports: {} };
    compileFunction(fs.readFileSync(filename, "utf8"), ["require", "module", "exports"], { filename })(name => {
      if (name !== "../../../scripts/certops-adcs-store-media-preflight.js") return actual(name);
      return { ...preflight, verifyStagedMedia(...args) {
        const measured = preflight.verifyStagedMedia(...args);
        fs.writeFileSync(path.join(mediaRoot, "tokentimer-agent-0.21.0-rc.2-windows-amd64.inventory.json"), "foreign inventory");
        return measured;
      }, measureRegularFile(...args) { reads++; return preflight.measureRegularFile(...args); } };
    }, module, module.exports);
    const unchanged = await module.exports.prepareSignedIisCustodySeal(input, f.readers, clock);
    assert.equal(reads, 0);
    assert.deepEqual(unchanged.bytes, original.bytes);
    fs.writeFileSync(path.join(mediaRoot, name), payloads.get(name));
    await assert.rejects(module.exports.prepareSignedIisCustodySealWithInventory(input, f.readers, clock),
      /inventory changed after measurement/);
    assert.equal(reads, 1);
    fs.writeFileSync(path.join(mediaRoot, name), payloads.get(name));
    await assert.rejects(prepareSignedIisCustodySealWithInventory(input, { ...f.readers, read() { throw new Error("reader unavailable"); } },
      clock));
    const manifest = f.request.receiver.binding.manifest;
    await assert.rejects(prepareSignedIisCustodySealWithInventory(input, { ...f.readers, download(...args) {
      f.request.receiver.binding.manifest = Buffer.from("{}");
      return f.readers.download(...args);
    } }, clock), /manifest changed during handoff verification/);
    f.request.receiver.binding.manifest = manifest;
    fs.writeFileSync(path.join(mediaRoot, name), "foreign inventory");
    await assert.rejects(prepareSignedIisCustodySealWithInventory(input, f.readers, clock), /digest mismatch/);
    assert.deepEqual(result.inventoryRecord.bytes, payloads.get(name));
  } finally {
    fs.rmSync(root, { recursive: true });
  }
});

test("the pinned AGE seals and reopens only the exact eight approved IIS fixture files", { skip: !age || !keygen }, async () => {
  const root = fs.mkdtempSync(path.join(__dirname, "iis-seal-fixture-"));
  assert.equal(path.dirname(root), __dirname);
  try {
    assert.equal(hash(fs.readFileSync(keygen)), "1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c");
    assert.equal(hash(fs.readFileSync(age)), "2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0");
    const identity = path.join(root, "ephemeral-test.agekey");
    let result = spawnSync(keygen, ["-o", identity], { windowsHide: true, stdio: "ignore", timeout: 15000 });
    assert.equal(result.status, 0);
    result = spawnSync(keygen, ["-y", identity], { windowsHide: true, timeout: 15000 });
    assert.equal(result.status, 0);
    const ephemeralRecipient = result.stdout.toString("utf8").trim();
    assert.match(ephemeralRecipient, /^age1[0-9a-z]{58}$/);
    const mediaRoot = path.join(root, "media");
    fs.mkdirSync(mediaRoot);
    const { payloads, pins } = fixtureSignedMedia(mediaRoot);
    const now = Math.floor(Date.now() / 1000) * 1000;
    const iso = t => new Date(t).toISOString().replace(/Z$/, "0000+00:00");
    const lease = { createdAt: iso(now - 3600000), expiresAt: iso(now + 3 * 3600000) };
    const f = prepare({ recipient: ephemeralRecipient, lease, mediaPins: pins, now });
    const host = "ttstore0123456789abc.blob.core.windows.net";
    const endpoint = { scope: "signed-iis-private-blob-endpoint-v1", receiverReadbackSha256: f.request.receiver.receiverReadbackSha256,
      manifestSha256: f.request.receiver.binding.digest, expiresAt: lease.expiresAt, blobHostname: host,
      containerResourceId: group + "/providers/Microsoft.Storage/storageAccounts/" + host.split(".")[0] + "/blobServices/default/containers/store-media",
      endpointResourceId: group + "/providers/Microsoft.Network/privateEndpoints/store-media-ingress", endpointPrivateAddress: "10.64.0.8" };
    const input = { member: f.request, approvedEndpoint: record(endpoint), privateMediaStage: mediaRoot };
    const plan = await prepareSignedIisCustodySeal(input, f.readers, () => now);
    const fields = JSON.parse(plan.bytes);
    assert.deepEqual(Object.keys(fields.files).sort(), [...payloads.keys()].sort());
    assert.equal(fields.expiresAt, endpoint.expiresAt);
    assert.equal(fields.endpointPrivateAddress, endpoint.endpointPrivateAddress);
    for (const edit of [{ expiresAt: iso(now + 3600000) }, { endpointPrivateAddress: "10.65.32.68" },
      { containerResourceId: endpoint.containerResourceId.replace("store-media", "other") }]) {
      await assert.rejects(prepareSignedIisCustodySeal({ ...input, approvedEndpoint: record({ ...endpoint, ...edit }) }, f.readers, () => now));
    }
    const cipher = path.join(root, "fixture-sealed.age");
    const planPath = path.join(root, "plan.json");
    const runSeal = (payload, digest = hash(payload)) => {
      fs.writeFileSync(planPath, payload);
      return spawnSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "Seal-SignedIisMedia.ps1"),
        "-PlanPath", planPath, "-PlanSha256", digest, "-MediaRoot", mediaRoot, "-AgePath", age, "-CiphertextPath", cipher],
      { windowsHide: true, timeout: 90000 });
    };
    result = runSeal(wire({ ...fields, recipient: "age1" + "q".repeat(58) }));
    assert.notEqual(result.status, 0);
    assert.ok(!fs.existsSync(cipher));
    const tamperedPath = path.join(mediaRoot, "launcher-policy.json");
    fs.writeFileSync(tamperedPath, "modified after approval");
    result = runSeal(plan.bytes);
    assert.notEqual(result.status, 0);
    assert.ok(!fs.existsSync(cipher));
    fs.writeFileSync(tamperedPath, payloads.get("launcher-policy.json"));
    result = runSeal(plan.bytes, plan.sha256);
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr.toString("utf8"));
    const receipt = JSON.parse(result.stdout.toString("utf8"));
    assert.equal(receipt.scope, "signed-iis-local-sealed-handoff-v1");
    assert.equal(receipt.ciphertextSha256, hash(fs.readFileSync(cipher)));
    assert.equal(receipt.sourceCount, 8);
    assert.equal(receipt.endpointReadbackSha256, input.approvedEndpoint.sha256);
    assert.equal(receipt.endpointPrivateAddress, endpoint.endpointPrivateAddress);
    assert.equal(receipt.expiresAt, endpoint.expiresAt);
    assert.equal(receipt.transferred, false);
    assert.ok(!result.stdout.includes(Buffer.from(ephemeralRecipient)));
    const decrypted = spawnSync(age, ["-d", "-i", identity, cipher], { windowsHide: true, timeout: 15000 });
    assert.equal(decrypted.status, 0);
    assert.deepEqual(readZip(decrypted.stdout), payloads);
    assert.ok(!fs.readdirSync(root).some(name => name.endsWith(".zip") || name.startsWith(".signed-iis-ciphertext-")));
    assert.notEqual(runSeal(plan.bytes).status, 0);
    assert.equal(hash(fs.readFileSync(cipher)), receipt.ciphertextSha256);
  } finally { fs.rmSync(root, { recursive: true }); }
});
