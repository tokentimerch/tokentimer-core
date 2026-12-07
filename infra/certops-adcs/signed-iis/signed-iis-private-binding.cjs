"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { readSignedIisCleanupProof } = require("./verify-signed-iis-provenance.cjs");

const SHA = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,15}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}\+00:00$/;
const REPO = "tokentimerch/tokentimer-core";
const JANITOR = ".github/workflows/certops-adcs-lab-janitor.yml";
const AGE_ARCHIVE_SHA = "f48d8f8f9ebe903ab5027ed067652f2cc1db94bc206976430133b905dcd8e8c7";
const AGE_SHA = "2821a4ed191da07372acd302e5f6feae7a7985e285e1417765ebe74025af45f0";
const KEYGEN_SHA = "1549c7049be32695594bedd09bbd352a94b6013a9d5c43364f3c6cd7a09ab61c";
const RECEIVER_FIELDS = ["scope", "runId", "attempt", "reviewer", "manifestSha256", "workflowCommit", "prepareWorkflowCommit",
  "mediaSourceCommit", "originReceiptSha256", "custodyReceiptSha256", "prepareRunId", "prepareAttempt", "expiresAt",
  "resourceGroupSha256", "memberVmIdSha256", "caVmIdSha256", "rootCaCertificateSha256"];
const BINDING_FIELDS = ["scope", "subscriptionId", "receiverRunId", "receiverAttempt", "receiverWorkflowCommit",
  "receiverReadbackSha256", "prepareRunId", "prepareAttempt", "expiresAt", "resourceGroupSha256", "memberVmIdSha256",
  "preparationSha256", "manifestSha256", "bootstrapReceiptSha256", "ageSha256", "ageKeygenSha256", "fileGuardSha256", "recipientSha256"];

const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const matches = (value, pattern) => typeof value === "string" && value === value.trim() && pattern.test(value);

function pinned(bytes, digest, fields, scope, max = 4096) {
  assert.ok(matches(digest, SHA), "Invalid original IIS receipt digest");
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= max && hash(bytes) === digest,
    "An exact original IIS receipt is required");
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new Error("Malformed IIS receipt");
  }
  assert.ok(parsed && typeof parsed === "object" && !Array.isArray(parsed) && wire(parsed).equals(bytes),
    "Expected the exact compact IIS receipt");
  assert.ok(Object.keys(parsed).length === fields.length && fields.every(name => Object.hasOwn(parsed, name)),
    "Unexpected IIS receipt fields");
  if (scope) assert.ok(parsed.scope === scope, "Unexpected IIS receipt scope");
  return parsed;
}

function approvedReceiver(bytes, digest, now) {
  const value = pinned(bytes, digest, RECEIVER_FIELDS, "signed-iis-receiver-bootstrap-readback-v1");
  assert.ok(value.reviewer === "tokentimerch" && value.attempt === "1" &&
    [value.runId, value.prepareRunId, value.prepareAttempt].every(id => matches(id, ID)), "IIS receiver attempt differs");
  assert.ok(["workflowCommit", "prepareWorkflowCommit", "mediaSourceCommit"].every(name => matches(value[name], COMMIT)),
    "Invalid IIS receiver commit");
  assert.ok(RECEIVER_FIELDS.filter(name => name.endsWith("Sha256")).every(name => matches(value[name], SHA)),
    "Invalid IIS receiver digest");
  assert.ok(value.originReceiptSha256 !== value.custodyReceiptSha256);
  assert.ok(Number.isSafeInteger(now) && matches(value.expiresAt, UTC) && Date.parse(value.expiresAt) > now, "IIS origin lease is not live");
  return value;
}

// The caller supplies independently verified GitHub artifact bytes and pins.
// This gives the stock Bicep parameters. It does not attest ARM provisioning.
function verifySignedIisBlobRegistration({ receiverBytes, receiverSha256, preparationBytes,
  subscriptionId, provisionClientId, janitorWorkflow, janitorRun }, now = Date.now()) {
  assert.ok(matches(subscriptionId, GUID) && matches(provisionClientId, GUID), "Invalid IIS subscription or provisioning identity");
  const receiver = approvedReceiver(receiverBytes, receiverSha256, now);
  const group = "tt-certops-" + receiver.prepareRunId + "-" + receiver.prepareAttempt;
  const resourceGroupId = "/subscriptions/" + subscriptionId + "/resourceGroups/" + group;
  assert.equal(hash(resourceGroupId), receiver.resourceGroupSha256, "IIS receiver subscription or resource group differs");
  const preparation = pinned(preparationBytes, receiver.originReceiptSha256,
    ["scope", "resourceGroup", "location", "candidateSha", "runId", "attempt", "createdAt", "expiresAt",
      "cleanupProofSha256", "cleanupProofBase64", "caReceiptBase64", "caReceiptSha256", "memberReceiptBase64", "memberReceiptSha256"],
    "signed-iis-preparation", 16384);
  assert.ok(preparation.resourceGroup === group && preparation.candidateSha === receiver.prepareWorkflowCommit &&
    preparation.runId === receiver.prepareRunId && preparation.attempt === receiver.prepareAttempt &&
    preparation.expiresAt === receiver.expiresAt, "IIS registration differs from its original preparation");
  const created = Date.parse(preparation.createdAt);
  const hours = (Date.parse(preparation.expiresAt) - created) / 3600000;
  assert.ok(matches(preparation.createdAt, UTC) && created <= now && [4, 8].includes(hours), "Unexpected IIS preparation lease");
  const cleanup = readSignedIisCleanupProof(preparation);
  assert.ok(cleanup.subscriptionSha256 === hash(subscriptionId) &&
    cleanup.cleanupClientSha256 !== hash(provisionClientId), "IIS registration has no independent cleanup identity");
  assert.ok(matches(cleanup.janitorWorkflowId, ID) && matches(cleanup.janitorRunId, ID) &&
    String(janitorWorkflow?.id) === cleanup.janitorWorkflowId && janitorWorkflow.path === JANITOR && janitorWorkflow.state === "active" &&
    String(janitorRun?.id) === cleanup.janitorRunId && String(janitorRun.workflow_id) === cleanup.janitorWorkflowId &&
    janitorRun.repository?.full_name === REPO && janitorRun.event === "schedule" && janitorRun.head_branch === "main" &&
    janitorRun.status === "completed" && janitorRun.conclusion === "success", "IIS registration janitor workflow or run differs");

  // The stock template uses the nonce only to name the storage account. Keep it
  // stable across retries of this original lease, without adopting no-IIS tags.
  return { scope: "signed-iis-private-blob-registration-inputs-v1", resourceGroupId,
    receiverReadbackSha256: receiverSha256, memberVmIdSha256: receiver.memberVmIdSha256,
    cleanupProofSha256: preparation.cleanupProofSha256,
    bicep: { registrationNonce: hash("signed-iis-private-blob-v1\n" + receiver.originReceiptSha256),
      candidateSha: receiver.prepareWorkflowCommit, expiry: receiver.expiresAt } };
}

function prepareSignedIisRecipientBinding({ receiverBytes, receiverSha256, bootstrapBytes, bootstrapSha256,
  subscriptionId, fileGuardSha256 }, now = Date.now()) {
  assert.ok(matches(subscriptionId, GUID) && matches(fileGuardSha256, SHA), "Invalid IIS recipient subscription or file guard digest");
  const receiver = approvedReceiver(receiverBytes, receiverSha256, now);
  const bootstrap = pinned(bootstrapBytes, bootstrapSha256,
    ["scope", "preparationSha256", "receiverRunId", "receiverAttempt", "manifestSha256", "memberVmIdSha256", "receiverReadbackSha256",
      "ageArchiveSha256", "ageSha256", "ageKeygenSha256", "recipient", "recipientSha256"], "signed-iis-age-bootstrap-public-v1");
  assert.ok(bootstrap.preparationSha256 === receiver.originReceiptSha256 && bootstrap.receiverRunId === receiver.runId &&
    bootstrap.receiverAttempt === receiver.attempt && bootstrap.manifestSha256 === receiver.manifestSha256 &&
    bootstrap.memberVmIdSha256 === receiver.memberVmIdSha256 && bootstrap.receiverReadbackSha256 === receiverSha256 &&
    bootstrap.ageArchiveSha256 === AGE_ARCHIVE_SHA && bootstrap.ageSha256 === AGE_SHA && bootstrap.ageKeygenSha256 === KEYGEN_SHA &&
    matches(bootstrap.recipient, /^age1[0-9a-z]{58}$/) &&
    hash(bootstrap.recipient) === bootstrap.recipientSha256, "IIS AGE bootstrap differs from the original receiver");
  const groupId = "/subscriptions/" + subscriptionId + "/resourceGroups/tt-certops-" + receiver.prepareRunId + "-" + receiver.prepareAttempt;
  assert.equal(hash(groupId), receiver.resourceGroupSha256, "IIS recipient subscription or resource group differs");
  const bytes = wire({ scope: "signed-iis-member-recipient-binding-v1", subscriptionId,
    receiverRunId: receiver.runId, receiverAttempt: receiver.attempt, receiverWorkflowCommit: receiver.workflowCommit,
    receiverReadbackSha256: receiverSha256, prepareRunId: receiver.prepareRunId, prepareAttempt: receiver.prepareAttempt,
    expiresAt: receiver.expiresAt, resourceGroupSha256: receiver.resourceGroupSha256, memberVmIdSha256: receiver.memberVmIdSha256,
    preparationSha256: receiver.originReceiptSha256, manifestSha256: receiver.manifestSha256, bootstrapReceiptSha256: bootstrapSha256,
    ageSha256: AGE_SHA, ageKeygenSha256: KEYGEN_SHA, fileGuardSha256, recipientSha256: bootstrap.recipientSha256 });
  return { bytes, sha256: hash(bytes) };
}

function verifySignedIisRecipientReadback({ readbackBytes, readbackSha256, bindingBytes, bindingSha256 }, now = Date.now()) {
  const binding = pinned(bindingBytes, bindingSha256, BINDING_FIELDS, "signed-iis-member-recipient-binding-v1");
  assert.ok(Number.isSafeInteger(now) && matches(binding.expiresAt, UTC) && Date.parse(binding.expiresAt) > now, "IIS recipient lease is not live");
  const readback = pinned(readbackBytes, readbackSha256, ["scope", "descriptorSha256", "descriptorBase64"],
    "signed-iis-member-recipient-readback-v1", 8192);
  assert.ok(typeof readback.descriptorBase64 === "string" && readback.descriptorBase64.length <= 5464);
  const bytes = Buffer.from(readback.descriptorBase64, "base64");
  assert.equal(bytes.toString("base64"), readback.descriptorBase64);
  const descriptor = pinned(bytes, readback.descriptorSha256,
    ["scope", "bindingSha256", "receiverRunId", "receiverAttempt", "manifestSha256", "memberVmIdSha256",
      "recipient", "recipientSha256", "ageSha256", "identitySha256"], "signed-iis-member-recipient-v1");
  assert.ok(descriptor.bindingSha256 === bindingSha256 && matches(descriptor.recipient, /^age1[0-9a-z]{58}$/) &&
    hash(descriptor.recipient) === descriptor.recipientSha256 && matches(descriptor.identitySha256, SHA),
  "IIS AGE descriptor differs from possession readback");
  for (const name of ["receiverRunId", "receiverAttempt", "manifestSha256", "memberVmIdSha256", "recipientSha256", "ageSha256"]) {
    assert.ok(descriptor[name] === binding[name], "IIS AGE possession belongs to another binding");
  }
  return { descriptor, descriptorSha256: readback.descriptorSha256 };
}

module.exports = { verifySignedIisBlobRegistration, prepareSignedIisRecipientBinding, verifySignedIisRecipientReadback };
