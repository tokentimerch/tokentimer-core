"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const { createHash } = require("node:crypto");
const age = require("./store-acme-age-runtime.json");
const { readAcmeStoreReceiverRequest, buildAcmeStoreReceiverManifest } = require("./store-acme-receiver-request.cjs");

const HASH = /^[a-f0-9]{64}$/;
const RECIPIENT = /^age1[023456789acdefghjklmnpqrstuvwxyz]{58}$/;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function bindAcmeMemberRecipient({ requestBytes, requestSha256, prepared, runId, recipient, now }) {
  assert.match(recipient, RECIPIENT, "Original AGE public recipient required");
  const request = readAcmeStoreReceiverRequest(requestBytes, requestSha256, prepared, now);
  const recipientSha256 = sha256(recipient);
  return { recipientSha256,
    manifestSha256: buildAcmeStoreReceiverManifest(request, { runId, attempt: "1", recipientSha256 }, now).manifestSha256 };
}

function verifyAcmeRecipientReadback(recipient, request, approval, now) {
  assert.ok(recipient && typeof recipient === "object");
  assert.deepEqual(Object.keys(recipient).sort(), ["scope", "manifestSha256", "recipientSha256", "recipientRecordSha256",
    "ageSha256", "possessionVerified", "archiveSha256", "keygenSha256", "roleAclSha256", "identityAclSha256", "publicRecipient"].sort());
  assert.equal(recipient.scope, "acme-store-member-recipient-readback-v1");
  assert.equal(recipient.possessionVerified, true, "Original member AGE possession was not verified");
  for (const name of ["recipientSha256", "recipientRecordSha256", "roleAclSha256", "identityAclSha256"]) assert.match(recipient[name], HASH);
  assert.equal(recipient.archiveSha256, age.archiveSha256);
  assert.equal(recipient.keygenSha256, age.keygenSha256);
  assert.equal(recipient.ageSha256, age.ageSha256, "Original member AGE executable differs from the pinned profile");
  assert.equal(recipient.ageSha256, request.ageSha256, "Original member AGE executable differs from the approved bootstrap");
  assert.match(recipient.publicRecipient, RECIPIENT);
  assert.equal(recipient.recipientSha256, sha256(recipient.publicRecipient), "Original AGE recipient bytes differ");
  const manifest = buildAcmeStoreReceiverManifest(request, { runId: approval.runId, attempt: approval.attempt,
    recipientSha256: recipient.recipientSha256 }, now);
  assert.equal(recipient.manifestSha256, manifest.manifestSha256, "The finalized ACME manifest differs from the approved plan and observed recipient");
  return manifest;
}

function main() {
  if (process.argv[2] === "--verify-readback") {
    const input = fs.readFileSync(0, "utf8");
    assert.ok(input.length <= 65000);
    const { recipient, binding } = JSON.parse(input);
    const requestBytes = Buffer.from(binding.requestBase64, "base64");
    assert.equal(requestBytes.toString("base64"), binding.requestBase64);
    const now = Date.now();
    const request = readAcmeStoreReceiverRequest(requestBytes, binding.approval.manifestSha256, binding.prepared, now);
    verifyAcmeRecipientReadback(recipient, request, binding.approval, now);
    process.stdout.write("ACME_RECIPIENT_READBACK_VERIFIED\n");
    return;
  }
  const [requestSha256, runId, memberVmId, preparationSha256, expiresAt, mediaSource, custodyDigest, recipient] = process.argv.slice(2);
  const encoded = fs.readFileSync(0, "utf8").trim();
  assert.ok(encoded.length <= 43692);
  const requestBytes = Buffer.from(encoded, "base64");
  assert.equal(requestBytes.toString("base64"), encoded);
  const prepared = { scope: "store-preparation-inputs-only", memberVmId, preparationDigest: preparationSha256, expiresAt, mediaSource, custodyDigest };
  process.stdout.write(JSON.stringify(bindAcmeMemberRecipient({ requestBytes, requestSha256, prepared, runId, recipient, now: Date.now() })) + "\n");
}

if (require.main === module) {
  try {
    main();
  } catch {
    console.error("Original ACME member recipient binding refused");
    process.exitCode = 1;
  }
}

module.exports = { bindAcmeMemberRecipient, verifyAcmeRecipientReadback };
