"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { read: readZip } = require("../../../scripts/certops-artifact-zip.cjs");
const { verifyArtifact } = require("../store-noiis-qualification-inputs.cjs");
const { prepareSignedIisRecipientBinding, verifySignedIisRecipientReadback } = require("./signed-iis-private-binding.cjs");
const { readSignedIisReceiverOrigin } = require("./verify-signed-iis-receiver.cjs");
const { verifyCompletedSignedIisTransferApproval } = require("./verify-signed-iis-transfer-approval.cjs");

const ID = /^[1-9][0-9]{0,15}$/;
const SHA = /^[a-f0-9]{64}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");

// `read` and `download` are the caller's existing authenticated GitHub readers.
// The exact ZIP is independently re-opened after the receiver has finished.
async function readCompletedSignedIisReceiver({ binding, artifactId, receiverReadbackSha256 }, { read, download }, clock = Date.now) {
  assert.match(artifactId, ID);
  assert.match(receiverReadbackSha256, SHA);
  const { runId, workflowCommit } = binding;
  const { expectedOrigin } = binding.provenance;
  assert.notEqual(runId, expectedOrigin.runId, "The IIS receiver must be a separate run from its preparation");
  const approval = await verifyCompletedSignedIisTransferApproval({ ...binding,
    provenance: { ...binding.provenance, now: clock() } }, read);
  const [artifact, listing] = await Promise.all([
    read("/actions/artifacts/" + artifactId),
    read("/actions/runs/" + runId + "/attempts/1/jobs?per_page=100"),
  ]);
  assert.ok(Array.isArray(listing?.jobs) && listing.total_count === listing.jobs.length,
    "Exact IIS receiver job listing required");
  const receiverJobs = listing.jobs.filter(job => job.name === "receiver");
  assert.equal(receiverJobs.length, 1, "Exactly one protected IIS receiver job required");
  const [job] = receiverJobs;
  assert.ok(String(job.run_id) === runId && String(job.run_attempt) === "1" && job.head_sha === workflowCommit &&
    job.status === "completed" && job.conclusion === "success", "The exact IIS receiver job did not succeed");
  verifyArtifact(artifact, artifactId, "disposable-signed-iis-receiver-origin-" + runId + "-1",
    { runId, repoId: expectedOrigin.repoId, prepareSha: workflowCommit }, clock());
  assert.ok(artifact.size_in_bytes <= (64 << 10), "The IIS receiver ZIP exceeds its bound");
  const raw = await download(artifactId, artifact);
  const now = clock();
  assert.ok(Buffer.isBuffer(raw) && raw.length === artifact.size_in_bytes && "sha256:" + hash(raw) === artifact.digest &&
    Date.parse(artifact.expires_at) > now, "The IIS receiver ZIP differs from the official artifact");
  const files = readZip(raw);
  const name = "signed-iis-receiver-origin.json";
  assert.deepEqual([...files.keys()], [name], "Only the exact IIS origin receipt may be present");
  const bytes = files.get(name);
  const origin = readSignedIisReceiverOrigin(approval, binding.provenance, now);
  assert.ok(bytes.length > 0 && bytes.length <= 4096 && hash(bytes) === receiverReadbackSha256 &&
    bytes.equals(Buffer.from(JSON.stringify(origin))), "The IIS origin receipt differs from the approved manifest or preparation");
  assert.ok(now < Date.parse(origin.expiresAt), "The original IIS lease expired during origin readback");
  return { bytes, sha256: receiverReadbackSha256 };
}

// The toolkit and the two guest responses stay with the protected caller.
// The public receiver artifact is used for origin binding only.
async function prepareSignedIisPrivateMemberHandoff({ receiver, toolkit, subscriptionId, bootstrap, possession }, readers,
  clock = Date.now) {
  const origin = await readCompletedSignedIisReceiver(receiver, readers, clock);
  assert.match(toolkit.sha256, SHA);
  assert.ok(Buffer.isBuffer(toolkit.bytes) && toolkit.bytes.length > 0 && toolkit.bytes.length <= 4096 &&
    hash(toolkit.bytes) === toolkit.sha256, "The reviewed IIS toolkit bytes differ");
  const kit = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(toolkit.bytes));
  assert.deepEqual(Object.keys(kit).sort(), ["scope", "receiverWorkflowCommit", "transportSha256", "guestSha256",
    "bootstrapSha256", "binderSha256", "fileGuardSha256", "pwshArchiveSha256", "pwshExeSha256"].sort());
  assert.ok(kit.scope === "signed-iis-age-guest-toolkit-v1" && kit.receiverWorkflowCommit === receiver.binding.workflowCommit &&
    Object.keys(kit).filter(key => key.endsWith("Sha256")).every(key => typeof kit[key] === "string" && SHA.test(kit[key])) &&
    kit.pwshArchiveSha256 === "ce7484804c0f0ad4dda10c958e71acdaf7eebfb22505c1b480f89e0e9f1da94d" &&
    kit.pwshExeSha256 === "2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233" &&
    toolkit.bytes.equals(Buffer.from(JSON.stringify(kit))), "Expected the exact reviewed IIS workflow toolkit");
  assert.ok(bootstrap.toolkitSha256 === toolkit.sha256 && possession.toolkitSha256 === toolkit.sha256,
    "The IIS guest results belong to a different reviewed toolkit");
  const ageBinding = prepareSignedIisRecipientBinding({ receiverBytes: origin.bytes, receiverSha256: origin.sha256,
    bootstrapBytes: bootstrap.bytes, bootstrapSha256: bootstrap.sha256, subscriptionId, fileGuardSha256: kit.fileGuardSha256 }, clock());
  const member = verifySignedIisRecipientReadback({ bindingBytes: ageBinding.bytes, bindingSha256: ageBinding.sha256,
    readbackBytes: possession.bytes, readbackSha256: possession.sha256 }, clock());
  return { origin, bindingSha256: ageBinding.sha256, descriptorSha256: member.descriptorSha256,
    recipientSha256: member.descriptor.recipientSha256 };
}

// Stock Writer receipts record the entire ARM ID of their existing scoped
// assignment. Nothing here creates the receiver, assignment or transfer.
function verifySignedIisWriterAbsence({ writer, readback, containerResourceId, sendPlanSha256, leaseCreatedAt, expiresAt }, now) {
  assert.match(containerResourceId, /^\/subscriptions\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/resourceGroups\/tt-certops-[1-9][0-9]{0,15}-[1-9][0-9]{0,15}\/providers\/Microsoft\.Storage\/storageAccounts\/ttstore[a-z0-9]{13}\/blobServices\/default\/containers\/store-media$/i);
  assert.match(sendPlanSha256, SHA);
  const prefix = containerResourceId + "/providers/Microsoft.Authorization/roleAssignments/";
  assert.ok(typeof writer?.roleId === "string" && writer.roleId.toLowerCase().startsWith(prefix.toLowerCase()) &&
    GUID.test(writer.roleId.slice(prefix.length).toLowerCase()), "Expected the exact container-scoped IIS Writer ARM ID");
  assert.ok(readback?.scope === "store-calibration-writer-absence-independent-v1" && readback.absent === true &&
    readback.armCode === "RoleAssignmentNotFound" && readback.sendPlanSha256 === sendPlanSha256 &&
    typeof readback.roleId === "string" && readback.roleId.toLowerCase() === writer.roleId.toLowerCase(),
  "Expected independent absence of the same IIS Writer assignment");
  const observed = Date.parse(readback.utc);
  assert.ok(Date.parse(leaseCreatedAt) <= observed && observed <= now && now < Date.parse(expiresAt),
    "Expected the IIS Writer absence readback inside the original live lease");
}

module.exports = { readCompletedSignedIisReceiver, prepareSignedIisPrivateMemberHandoff, verifySignedIisWriterAbsence };
