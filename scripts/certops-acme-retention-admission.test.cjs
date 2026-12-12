"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { buildAcmeRetentionBinding, normalizeAcmeRetentionBinding } = require("../infra/certops-adcs/store-acme-retention-admission.cjs");
const { createAcmeStoreRetentionHttpsServer, openAcmeStoreRetentionHttpsClient } =
  require("../infra/certops-adcs/store-cut-custody-https.cjs");

test("ACME retention-only admission requires the exact two VM and receiver lease scope", () => {
  const binding = {
    scope: "certops-acme-retention-binding-v1",
    archiveSha256: "a".repeat(64),
    preparationSha256: "b".repeat(64),
    requestSha256: "c".repeat(64),
    workflowCommit: "d".repeat(40),
    receiverRunId: "100",
    receiverAttempt: "1",
    subscriptionId: "11111111-1111-1111-8111-111111111111",
    resourceGroup: "tt-certops-99-1",
    memberVmId: "22222222-2222-4222-8222-222222222222",
    controllerVmId: "33333333-3333-4333-8333-333333333333",
    createdUnixMs: 100000,
    expiresUnixMs: 200000,
  };
  assert.deepEqual(normalizeAcmeRetentionBinding(binding), binding);
  assert.throws(() => normalizeAcmeRetentionBinding({ ...binding, collectorSha256: "e".repeat(64) }), /fields differ/);
  assert.throws(() => normalizeAcmeRetentionBinding({ ...binding, controllerVmId: binding.memberVmId }));
  assert.throws(() => normalizeAcmeRetentionBinding({ ...binding, receiverAttempt: "2" }));
  assert.throws(() => normalizeAcmeRetentionBinding({ ...binding, resourceGroup: "tt-certops-99-2" }));
  assert.throws(() => normalizeAcmeRetentionBinding({ ...binding, expiresUnixMs: binding.createdUnixMs }), /bounded ACME lease/);
});

test("ACME retention-only constructors stop before TLS and native storage without a protected approval", () => {
  for (const open of [createAcmeStoreRetentionHttpsServer, openAcmeStoreRetentionHttpsClient]) {
    const denied = { admission: { preflight: undefined } };
    Object.defineProperties(denied, {
      tlsIdentity: { get() { assert.fail("TLS identity accessed"); } },
      retainedStore: { get() { assert.fail("Native storage accessed"); } },
    });
    assert.throws(() => open(denied), /Explicit protected ACME retention-only approval required/);
    assert.throws(() => open({}), /Explicit protected ACME retention-only approval required/);
  }
});

test("ACME retention role takes preflight fields and still requires independent control-plane VM readback", () => {
  const subscriptionId = "11111111-1111-1111-8111-111111111111";
  const memberVmId = "22222222-2222-4222-8222-222222222222";
  const controllerVmId = "33333333-3333-4333-8333-333333333333";
  const preparationDigest = "4".repeat(64), custodyDigest = "5".repeat(64);
  const resourceGroup = "tt-certops-99-1", createdAt = "2030-01-01T00:00:00Z", expiresAt = "2030-01-01T01:00:00Z";
  const version = "0.21.0", archive = "6".repeat(64);
  const preflight = {
    workflowCommit: "a".repeat(40),
    approval: { reviewer: "tokentimerch", runId: "100", attempt: "1", manifestSha256: "7".repeat(64) },
    registration: { subscriptionSha256: createHash("sha256").update(subscriptionId).digest("hex"),
      resourceGroup, runId: "99", runAttempt: "1", createdAt, expiresAt, mediaReceiptSha256: custodyDigest },
    prepared: { scope: "store-preparation-inputs-only", resourceGroup, prepareRunId: "99", prepareAttempt: "1",
      memberVmId, preparationDigest, custodyDigest, expiresAt },
    request: { member: { memberVmId, preparationSha256: preparationDigest, expiresAt },
      custody: { receiptSha256: custodyDigest, version },
      entries: { [`tokentimer-agent-${version}-windows-amd64-qualification-acme-store.tgz`]: archive } },
  };
  const input = { preflight, subscriptionId, observedMemberVmId: memberVmId,
    originalControllerVmId: controllerVmId, observedControllerVmId: controllerVmId };
  const binding = buildAcmeRetentionBinding(input);
  assert.equal(binding.archiveSha256, archive);
  assert.equal(binding.requestSha256, preflight.approval.manifestSha256);
  assert.equal(binding.createdUnixMs, Date.parse(createdAt));
  assert.throws(() => buildAcmeRetentionBinding({ ...input, originalControllerVmId: undefined }), /controller VM attestation/);
  assert.throws(() => buildAcmeRetentionBinding({ ...input, observedControllerVmId: memberVmId }), /controller VM readback differs/);
  assert.throws(() => buildAcmeRetentionBinding({ ...input, observedMemberVmId: controllerVmId }), /member VM readback differs/);
});
