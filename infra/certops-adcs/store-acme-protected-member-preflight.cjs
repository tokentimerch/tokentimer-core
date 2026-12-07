"use strict";

const assert = require("node:assert/strict");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readAcmeStagedPebblePlan } = require("./store-acme-staged-pebble.cjs");
const { verifyAcmeRetentionAdmission } = require("./store-acme-retention-admission.cjs");
const { readProtectedAcmeScenario, verifyAcmeInterruptionAdmission } = require("./store-acme-original-interruption.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");

// This is read-only preflight, not an admission of live native processes.
function preflightProtectedAcmeMember({ handoffBytes, handoffSha256, admission, scenario, processBinding,
  reviewerPublicKey, reviewerSpkiSha256, original, restart, signal, now = Date.now() }) {
  assert.ok(signal instanceof AbortSignal, "Original ACME member lease signal required");
  signal.throwIfAborted();
  const selected = readProtectedAcmeScenario(scenario);
  const joined = readAcmeStagedPebblePlan({ handoffBytes, handoffSha256, admission, now });
  const retention = verifyAcmeRetentionAdmission({ ...admission, now });
  assert.deepEqual(joined.binding, retention.binding, "Original ACME handoff and retention leases differ");
  const binding = normalizeBinding(processBinding);
  assert.ok(storeOperationDeadline(binding.expiresUnixMs, now) - now > 30000, "ACME member needs a cleanup reserve");
  for (const [role, restartQuiescence] of [[original, false], [restart, true]]) {
    assert.ok(role && typeof role === "object" && !Array.isArray(role), "Signed ACME interruption role required");
    assert.deepEqual(Object.keys(role).sort(), ["etwPublicKey", "review", "sourceLifetimeId"],
      "Exact signed ACME interruption role required");
    verifyAcmeInterruptionAdmission({ review: role.review, reviewerPublicKey, reviewerSpkiSha256,
      acmeBinding: retention.binding, processBinding: binding, etwPublicKey: role.etwPublicKey,
      drainagePublicKey: retention.signerPublicKey, sourceLifetimeId: role.sourceLifetimeId,
      ...selected, restartQuiescence, now });
  }
  assert.notEqual(original.sourceLifetimeId, restart.sourceLifetimeId, "Restart requires a fresh Security lifetime");
  signal.throwIfAborted();
  return Object.freeze({ scope: "acme-store-protected-member-preflight", scenario: selected,
    memberVmId: joined.binding.memberVmId, expiresUnixMs: joined.binding.expiresUnixMs, qualificationPassed: false });
}

function verifyProtectedAcmeMemberRoles(reviewed, phase) {
  assert.deepEqual(normalizeBinding(phase?.roles?.processBinding), normalizeBinding(reviewed.processBinding),
    "Original ACME process binding differs from preflight");
  for (const [expected, actual] of [[reviewed.original, phase.roles], [reviewed.restart, phase.restartWitness]]) {
    assert.ok(actual, "Original ACME native interruption role required");
    assert.deepEqual(actual.review, expected.review, "Original ACME native review differs from preflight");
    assert.equal(actual.reviewerPublicKey, reviewed.reviewerPublicKey);
    assert.equal(actual.reviewerSpkiSha256, reviewed.reviewerSpkiSha256);
    assert.equal(actual.etwPublicKey, expected.etwPublicKey);
    assert.equal(actual.securityReader?.lifetimeId, expected.sourceLifetimeId);
  }
}

module.exports = { preflightProtectedAcmeMember, verifyProtectedAcmeMemberRoles };
