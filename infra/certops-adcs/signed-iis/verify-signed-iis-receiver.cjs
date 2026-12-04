"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { verifySignedIisProvenance } = require("./verify-signed-iis-provenance.cjs");
const { verifySignedIisTransferApproval } =
  require("./verify-signed-iis-transfer-approval.cjs");
const { verifyStagedMedia } =
  require("../../../scripts/certops-adcs-store-media-preflight.js");

const ID = /^[1-9][0-9]{0,15}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const PURPOSE = "certops-adcs-qualification";
const hash = value => createHash("sha256").update(value).digest("hex");

// Consume the original, read-only ARM results after protected approval. The
// subscription is supplied by that workflow's environment, never by the ZIP.
function verifyArmOrigin(subscriptionId, target, expectedOrigin) {
  assert.match(subscriptionId, GUID);
  const { runId, attempt, prepareSha, location, createdAt, expiresAt } = expectedOrigin;
  assert.match(runId, ID);
  assert.match(attempt, ID);
  const resourceGroup = `tt-certops-${runId}-${attempt}`;
  const groupId = `/subscriptions/${subscriptionId}/resourceGroups/${resourceGroup}`;
  assert.equal(hash(groupId), expectedOrigin.resourceGroupSha256, "IIS origin is outside the protected subscription");

  const { group, ca, member } = target;
  const ownsLease = tags => tags?.purpose === PURPOSE && tags.candidateSha === prepareSha && tags.expiresAt === expiresAt;
  assert.ok(group.id?.toLowerCase() === groupId.toLowerCase() && group.name === resourceGroup &&
    group.location === location && group.properties?.provisioningState === "Succeeded" &&
    ownsLease(group.tags) && group.tags.createdAt === createdAt, "The original IIS group or lease changed");
  for (const [vm, name, expectedVmIdSha256] of [
    [ca, "domain-ca", expectedOrigin.caVmIdSha256],
    [member, "windows-agent", expectedOrigin.memberVmIdSha256],
  ]) {
    const vmId = vm.vmId?.toLowerCase();
    const resourceId = `${groupId}/providers/Microsoft.Compute/virtualMachines/${name}`;
    assert.ok(vm.id?.toLowerCase() === resourceId.toLowerCase() && GUID.test(vmId) &&
      vmId !== "00000000-0000-0000-0000-000000000000" && hash(vmId) === expectedVmIdSha256 &&
      vm.provisioningState === "Succeeded" && ownsLease(vm.tags), "The original IIS CA or member changed");
  }
}

function readSignedIisReceiverOrigin(approval, provenance, now) {
  const { origin } = verifySignedIisProvenance({ ...provenance, now });
  const { runId, attempt, resourceGroupSha256 } = provenance.expectedOrigin;
  return { ...approval, scope: "signed-iis-receiver-bootstrap-readback-v1",
    prepareRunId: runId, prepareAttempt: attempt, expiresAt: origin.expiresAt, resourceGroupSha256,
    memberVmIdSha256: origin.memberVmIdSha256, caVmIdSha256: origin.caVmIdSha256,
    rootCaCertificateSha256: origin.rootCaCertificateSha256 };
}

async function verifySignedIisReceiverAdmission({ binding, subscriptionId, armOrigin }, read, clock = Date.now) {
  const { provenance } = binding;
  assert.ok(Buffer.isBuffer(binding.manifest) && binding.manifest.length > 0 && binding.manifest.length <= 16384);
  const manifest = Buffer.from(binding.manifest);
  const copiedOrigin = { ...provenance.expectedOrigin };
  const approval = await verifySignedIisTransferApproval({ ...binding, manifest,
    provenance: { ...provenance, expectedOrigin: copiedOrigin, now: clock() } }, read);
  assert.ok(clock() < Date.parse(copiedOrigin.expiresAt), "The original IIS lease expired during admission");
  const target = typeof armOrigin === "function" ? await armOrigin(copiedOrigin) : armOrigin;
  assert.ok(clock() < Date.parse(copiedOrigin.expiresAt), "The original IIS lease expired during origin readback");
  verifyArmOrigin(subscriptionId, target, copiedOrigin);
  return { approval, manifest: JSON.parse(manifest) };
}

// Local bytes only. A future protected member command must receive the manifest
// from the admitted run, after its separately authenticated Blob/AGE handoff.
function verifySignedIisReceiverMedia({ manifest, custodyReceipt, zipPath, privateStageParent }, clock = Date.now) {
  const { media, preparation } = manifest;
  assert.equal(manifest.schema, "certops-adcs-signed-iis-transfer-v1");
  assert.match(media.standardIisVersion, /^0\.21\.0(?:-rc\.[1-9][0-9]{0,3})?$/);
  const expiry = Date.parse(preparation.expiresAt);
  assert.ok(fs.lstatSync(privateStageParent).isDirectory(), "An existing private stage parent is required");
  const parent = fs.realpathSync(privateStageParent);
  const scratch = fs.mkdtempSync(path.join(parent, "signed-iis-"));
  assert.equal(path.dirname(scratch), parent);
  const stage = path.join(scratch, "media");
  try {
    const remaining = expiry - clock();
    assert.ok(remaining > 0, "The original IIS lease expired before media intake");
    try {
      execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "Stage-SignedIisZip.ps1"),
        "-ZipPath", path.resolve(zipPath), "-Stage", stage, "-Version", media.standardIisVersion],
      { timeout: remaining, stdio: "ignore", windowsHide: true });
    } catch {
      throw new Error("Signed IIS ZIP intake refused");
    }
    const observed = verifyStagedMedia(custodyReceipt, { receiptSha256: media.custodyReceiptSha256,
      packageReceiptPath: path.join(stage, "package-receipt.json"), launcherReceiptPath: path.join(stage, "launcher-receipt.json"),
      packageStage: stage, launcherPath: path.join(stage, "tokentimer-agent-launcher.exe"),
      standardIisVersion: media.standardIisVersion, now: clock() });
    assert.ok(clock() < expiry, "The original IIS lease expired during media intake");
    assert.ok(observed.sourceCommit === media.sourceCommit && observed.packageSha256 === media.archiveSha256 &&
      observed.launcherSha256 === media.launcherSha256 && observed.policySha256 === media.policySha256,
    "Measured IIS media differ from the protected manifest");
    return { archiveSha256: observed.packageSha256, launcherSha256: observed.launcherSha256,
      policySha256: observed.policySha256 };
  } finally {
    fs.rmSync(scratch, { recursive: true });
  }
}

async function verifySignedIisReceiverReadback({ zipPath, privateStageParent, ...admission }, read, clock = Date.now) {
  const { approval, manifest } = await verifySignedIisReceiverAdmission(admission, read, clock);
  const media = verifySignedIisReceiverMedia({ manifest, custodyReceipt: admission.binding.provenance.custodyReceipt,
    zipPath, privateStageParent }, clock);
  return { scope: "signed-iis-receiver-media-readback-v1", approval, ...media };
}

module.exports = { readSignedIisReceiverOrigin, verifySignedIisReceiverAdmission, verifySignedIisReceiverMedia,
  verifySignedIisReceiverReadback };
