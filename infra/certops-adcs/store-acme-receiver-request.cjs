"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { acmeStorePrivateEntryLimits, readAcmeStorePrivateManifest } = require("../../scripts/certops-acme-store-private-stage.cjs");
const python = require("./store-acme-python-runtime.json");
const age = require("./store-acme-age-runtime.json");

const HASH = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)$/;
const sha256 = value => createHash("sha256").update(value).digest("hex");

function exact(record, keys) {
  assert.ok(record && typeof record === "object" && !Array.isArray(record));
  assert.deepEqual(Object.keys(record).sort(), [...keys].sort(), "Unexpected protected ACME receiver request fields");
}

function readAcmeStoreReceiverRequest(bytes, digest, prepared, now) {
  assert.match(digest, HASH);
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 32768, "Original bounded ACME receiver request required");
  assert.equal(sha256(bytes), digest, "Approved ACME receiver request bytes changed");
  const request = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  const fields = ["schema", "member", "entries", "approvedToolsReceiptSha256", "custody", "publisherProfileEku", "runtime", "ageSha256"];
  if (Object.hasOwn(request, "retention")) fields.push("retention");
  exact(request, fields);
  assert.equal(request.schema, "certops-acme-store-receiver-request-v1");
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  exact(request.member, ["memberVmId", "preparationSha256", "expiresAt"]);
  assert.deepEqual(request.member, { memberVmId: prepared.memberVmId, preparationSha256: prepared.preparationDigest,
    expiresAt: prepared.expiresAt }, "The approved ACME member does not match the original preparation");
  assert.match(request.member.memberVmId, UUID);
  assert.match(request.member.preparationSha256, HASH);
  assert.match(request.member.expiresAt, UTC);
  assert.ok(now < Date.parse(request.member.expiresAt), "The original ACME receiver lease expired");
  assert.match(request.publisherProfileEku, /^1\.3\.6\.1\.4\.1\.311\.97\.(?:[0-9]+\.){2,}[0-9]+$/);
  assert.equal(request.ageSha256, age.ageSha256, "The approved AGE executable differs");
  if (Object.hasOwn(request, "retention")) {
    exact(request.retention, ["scope", "controllerVmId"]);
    assert.equal(request.retention.scope, "certops-acme-native-retention-only-v1");
    assert.match(request.retention.controllerVmId, UUID);
    assert.notEqual(request.retention.controllerVmId, request.member.memberVmId);
  }
  const { custody } = request;
  exact(custody, ["receiptSha256", "sourceCommit", "version", "packageWorkflowCommit", "launcherWorkflowCommit",
    "publisherIssuerSha256", "qualificationCapabilitiesSha256"]);
  assert.equal(custody.sourceCommit, prepared.mediaSource);
  assert.equal(custody.receiptSha256, prepared.custodyDigest);
  for (const name of ["sourceCommit", "packageWorkflowCommit", "launcherWorkflowCommit"]) assert.match(custody[name], COMMIT);
  for (const name of ["receiptSha256", "publisherIssuerSha256", "qualificationCapabilitiesSha256"]) assert.match(custody[name], HASH);
  exact(request.entries, Object.keys(acmeStorePrivateEntryLimits(custody.version)));
  for (const value of Object.values(request.entries)) assert.match(value, HASH);
  assert.match(request.approvedToolsReceiptSha256, HASH);
  assert.equal(request.entries["pebble-build-receipt.json"], request.approvedToolsReceiptSha256);
  exact(request.runtime, ["node", "python"]);
  for (const pin of Object.values(request.runtime)) {
    exact(pin, ["archiveSha256", "executableSha256"]);
    assert.match(pin.archiveSha256, HASH);
    assert.match(pin.executableSha256, HASH);
  }
  assert.deepEqual(request.runtime.python, {
    archiveSha256: python.archiveSha256, executableSha256: python.executableSha256,
  }, "The approved CPython profile differs");
  return request;
}

// The reviewed request can predate GitHub's allocation and the member AGE
// readback. Only the actual receiver attempt may add those identities.
function buildAcmeStoreReceiverManifest(request, { runId, attempt, recipientSha256 }, now) {
  assert.match(runId, ID);
  assert.equal(attempt, "1");
  assert.match(recipientSha256, HASH);
  const expectedReceiver = { memberVmId: request.member.memberVmId, preparationSha256: request.member.preparationSha256,
    receiverRunId: runId, receiverAttempt: attempt, recipientSha256, expiresAt: request.member.expiresAt };
  const manifestBytes = Buffer.from(JSON.stringify({ schema: "certops-acme-store-private-media-v1", ...expectedReceiver,
    sourceCommit: request.custody.sourceCommit, version: request.custody.version, mediaReceiptSha256: request.custody.receiptSha256,
    toolsReceiptSha256: request.approvedToolsReceiptSha256,
    entries: Object.fromEntries(Object.keys(request.entries).sort().map(name => [name, request.entries[name]])) }));
  const manifestSha256 = sha256(manifestBytes);
  readAcmeStorePrivateManifest({ manifestBytes, approvedManifestSha256: manifestSha256, expectedReceiver,
    approvedToolsReceiptSha256: request.approvedToolsReceiptSha256, custody: request.custody, now });
  return { expectedReceiver, manifestBytes, manifestSha256 };
}

module.exports = { readAcmeStoreReceiverRequest, buildAcmeStoreReceiverManifest };
