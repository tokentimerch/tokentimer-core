"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { readAcmeStorePrivateManifest, verifyAcmeStorePrivateStage } = require("./certops-acme-store-private-stage.cjs");
const { verifyAcmeStoreWindowsReadback } = require("./certops-acme-store-media-intake.cjs");

const HASH = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const UUID = "[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}";
const MEMBER = new RegExp("^/subscriptions/" + UUID +
  "/resourceGroups/tt-certops-[1-9][0-9]*-1/providers/Microsoft[.]Compute/virtualMachines/windows-agent$");
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function exact(value, names) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  assert.deepEqual(Object.keys(value).sort(), [...names].sort(), "Unexpected protected ACME handoff fields");
}

function readBase64(value, max) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(max / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= max && bytes.toString("base64") === value,
    "An exact bounded base64 record is required");
  return bytes;
}

// approvedSha256 comes from protected receiver readback, outside the guest file and sealed ZIP.
function readAcmeStoreMemberHandoff(raw, approvedSha256, now = Date.now()) {
  assert.match(approvedSha256, HASH);
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= 49152);
  assert.equal(sha256(raw), approvedSha256, "The externally approved ACME member handoff changed");
  const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  exact(data, ["schema", "memberResourceId", "receiver", "manifestBase64", "approvedManifestSha256",
    "approvedToolsReceiptSha256", "custodyReceiptBase64", "custody", "recipientRecordSha256",
    "ciphertextSha256", "publisherProfileEku"]);
  assert.equal(data.schema, "certops-acme-store-member-handoff-v1");
  assert.match(data.memberResourceId, MEMBER);
  assert.match(data.recipientRecordSha256, HASH);
  assert.match(data.ciphertextSha256, HASH);
  assert.match(data.publisherProfileEku, /^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.){2,}[0-9]+$/);
  exact(data.receiver, ["memberVmId", "preparationSha256", "receiverRunId", "receiverAttempt", "recipientSha256", "expiresAt"]);
  assert.equal(data.receiver.receiverAttempt, "1", "A freshly approved ACME receiver is required");
  const expiry = Date.parse(data.receiver.expiresAt);
  assert.ok(Number.isFinite(expiry) && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)$/.test(data.receiver.expiresAt) &&
    now < expiry, "The ACME member handoff requires its original live UTC lease");
  const { custody } = data;
  exact(custody, ["receiptSha256", "sourceCommit", "version", "packageWorkflowCommit", "launcherWorkflowCommit",
    "publisherIssuerSha256", "qualificationCapabilitiesSha256"]);
  for (const name of ["sourceCommit", "packageWorkflowCommit", "launcherWorkflowCommit"]) assert.match(custody[name], COMMIT);
  for (const name of ["receiptSha256", "publisherIssuerSha256", "qualificationCapabilitiesSha256"]) assert.match(custody[name], HASH);
  const custodyBytes = readBase64(data.custodyReceiptBase64, 16384);
  assert.equal(sha256(custodyBytes), custody.receiptSha256, "The independently approved media custody changed");
  const input = { expectedReceiver: data.receiver, custody, custodyBytes, now,
    manifestBytes: readBase64(data.manifestBase64, 16384), approvedManifestSha256: data.approvedManifestSha256,
    approvedToolsReceiptSha256: data.approvedToolsReceiptSha256 };
  const { manifest, limits } = readAcmeStorePrivateManifest(input);
  return { input, data, plan: { receiver: data.receiver, memberResourceId: data.memberResourceId,
    recipientRecordSha256: data.recipientRecordSha256, ciphertextSha256: data.ciphertextSha256,
    manifestSha256: data.approvedManifestSha256, entries: manifest.entries, limits } };
}

function verifyAcmeStoreMemberStage(handoff, stage, pythonPath, pwshPath) {
  const { input, data, plan } = handoff;
  const now = Date.now();
  const custody = { ...input.custody, pythonPath };
  const staged = verifyAcmeStorePrivateStage({ ...input, stage, now, custody });
  const media = verifyAcmeStoreWindowsReadback(input.custodyBytes, { ...custody, now, packageStage: stage,
    packageReceiptPath: path.join(stage, "package-receipt.json"), launcherReceiptPath: path.join(stage, "launcher-receipt.json"),
    launcherPath: path.join(stage, "tokentimer-agent-launcher.exe") }, { publisherProfileEku: data.publisherProfileEku, pwshPath });
  assert.equal(media.scope, "acme-store-signed-staged-readback");
  assert.ok(Date.now() < Date.parse(plan.receiver.expiresAt), "The ACME member lease expired during readback");
  return { scope: "acme-store-member-staged-readback-v1", memberVmId: staged.memberVmId,
    preparationSha256: staged.preparationSha256, receiverRunId: staged.receiverRunId, receiverAttempt: staged.receiverAttempt,
    manifestSha256: staged.manifestSha256, ciphertextSha256: plan.ciphertextSha256, toolsReceiptSha256: staged.toolsReceiptSha256,
    packageSha256: media.packageSha256, launcherSha256: media.launcherSha256,
    publisherLeafSha256: media.publisherLeafSha256, qualificationPassed: false };
}

function main([action, approvedSha256, stage, pythonPath, pwshPath, ...rest]) {
  assert.equal(rest.length, 0);
  assert.ok(["--plan", "--verify-staged"].includes(action));
  const buffer = Buffer.alloc(65540);
  let size = 0;
  while (size < buffer.length) {
    const count = fs.readSync(0, buffer, size, buffer.length - size, null);
    if (count === 0) break;
    size += count;
  }
  assert.ok(size > 0 && size < buffer.length, "Bounded ACME handoff input required");
  const base64 = buffer.subarray(0, size).toString("ascii").trimEnd();
  const handoff = readAcmeStoreMemberHandoff(readBase64(base64, 49152), approvedSha256);
  if (action === "--plan") {
    assert.equal(stage, undefined);
    return handoff.plan;
  }
  assert.ok(process.platform === "win32" && process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST === "1",
    "Native ACME staged readback requires the authorized disposable member");
  for (const value of [stage, pythonPath, pwshPath]) assert.ok(path.isAbsolute(value), "Original staged paths are required");
  return verifyAcmeStoreMemberStage(handoff, stage, pythonPath, pwshPath);
}

if (require.main === module) {
  try { console.log(JSON.stringify(main(process.argv.slice(2)))); }
  catch { console.error("ACME member intake refused"); process.exitCode = 1; }
}
module.exports = { readAcmeStoreMemberHandoff };
