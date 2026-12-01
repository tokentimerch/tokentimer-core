"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const test = require("node:test");
const { qualifyAdcsStoreProofOnly, verifyOriginalReceipt, verifyReplayObservation } =
  require("../tests/e2e/helpers/certops-adcs-store-proof-only");

const id = suffix => `6e7fb01f-fabd-460f-b19d-${suffix.toString(16).padStart(12, "0")}`;
const digest = character => character.repeat(64);

function receiptFixture() {
  const owned = { enrollmentId: id(1), agentId: id(2), originalJobId: id(3), originalClaimId: id(4), originalAttempt: 2,
    originalClaimDeadline: "2026-11-20 10:00:00.000001+00" };
  const deployTarget = { type: "windows-cert-store", reference: "proof.example.test", store: "My" };
  const snapshot = { original: { snapshot_sha256: digest("a"), deploy_target: deployTarget }, receipts: [{
    id: id(5), agent_id: owned.agentId, original_claim_id: owned.originalClaimId, original_attempt: owned.originalAttempt,
    receipt_claim_expires_at: owned.originalClaimDeadline, snapshot_sha256: digest("a"),
    destination_sha256: createHash("sha256").update(JSON.stringify(deployTarget)).digest("hex"),
    fingerprint_sha256: digest("b"), csr_spki_sha256: digest("c"), origin_visible: true, witnessed_in_time: true, authenticated_identity: true,
  }] };
  return { owned, snapshot };
}

test("proof-only preparation requires an authenticated receipt committed and witnessed during the original deadline", () => {
  const { owned, snapshot } = receiptFixture();
  const expected = verifyOriginalReceipt(snapshot, owned);
  assert.equal(expected.receiptId, id(5));
  assert.equal(expected.originalClaimId, owned.originalClaimId);
  assert.equal(expected.csrSpkiSha256, digest("c"));
  for (const change of [
    { authenticated_identity: false }, { origin_visible: false }, { witnessed_in_time: false },
    { receipt_claim_expires_at: "2026-11-20 10:00:00.000002+00" },
    { agent_id: id(9) }, { original_claim_id: id(9) }, { original_attempt: 1 },
    { snapshot_sha256: digest("d") }, { destination_sha256: digest("d") },
  ]) {
    const changed = { ...snapshot, receipts: [{ ...snapshot.receipts[0], ...change }] };
    assert.throws(() => verifyOriginalReceipt(changed, owned));
  }
  assert.throws(() => verifyOriginalReceipt({ ...snapshot, receipts: [] }, owned));
  assert.throws(() => verifyOriginalReceipt({ ...snapshot, receipts: [...snapshot.receipts, ...snapshot.receipts] }, owned));
});

function replayFixture() {
  const { owned, snapshot } = receiptFixture();
  const expected = verifyOriginalReceipt(snapshot, owned);
  const proofJobId = id(6);
  const now = Date.now();
  const at = offset => new Date(now + offset).toISOString();
  const ready = { observationRunId: "a".repeat(32), armedAt: at(-10000) };
  const inspection = { store: "LocalMachine\\My", fingerprintSha256: expected.fingerprintSha256,
    csrSpkiSha256: expected.csrSpkiSha256, containerName: `tokentimer-enr-${owned.enrollmentId}`,
    machineKey: true, nonExportable: true, keyPossessionVerified: true };
  const { agentId, ...identity } = expected;
  const committed = { observedAt: at(-5000), attemptIdentitySha256: digest("1"), evidenceBatchSha256: digest("2"), resultSha256: digest("3") };
  const completed = { observationRunId: ready.observationRunId, continuous: true, drainedAt: at(-2000), readBackAt: at(-1000),
    readbackSha256: { ca: digest("1"), cng: digest("2"), etw: digest("3"), security: digest("4"), store: digest("5"), transport: digest("6") },
    mutations: { caSubmissions: 0, caRetrievals: 0, keyCreations: 0, certificateAccepts: 0, storeMutations: 0, bindingMutations: 0 },
    inspection, wire: { action: "adcs-installation-proof", jobId: proofJobId, claimId: id(7), attempt: 1,
      agentId, principalSid: "S-1-5-18", expectedIdentity: expected },
    transport: { committed, replayed: { ...committed, observedAt: at(-3000) }, acknowledgementLostAt: at(-4000),
      evidenceDuplicate: true, resultDuplicate: true } };
  const state = { original: { ...snapshot.original, certificate_id: id(8), promotions: 1, reconciliations: 1,
    certificate_status: "active", enrollment_state: "installed", fingerprint_sha256: expected.fingerprintSha256,
    needs_operator_reconciliation: false, original_reason: "installation_verified_by_proof" }, jobs: [{
    id: proofJobId, assigned_agent_id: agentId, subject_id: id(8), status: "succeeded", mode: "real", key_mode: "os-store-managed",
    target: snapshot.original.deploy_target, attempt_count: 1,
  }], evidence: [{ job_id: proofJobId, claim_id: id(7), attempt_count: 1, created_by_agent_id: agentId, evidence_type: "validation.passed",
    metadata: { ...inspection, ...identity, ownerAgentId: agentId } }] };
  return { ready, completed, expected, proofJobId, state, leaseExpiresAt: at(60000) };
}

test("proof-only replay requires the same signed attempt, one claim-bound proof and one promotion", () => {
  assert.doesNotThrow(() => verifyReplayObservation(replayFixture()));
  for (const change of [
    ({ completed }) => { completed.wire.action = "continue-enrollment"; },
    ({ completed }) => { completed.wire.agentId = id(9); },
    ({ completed }) => { completed.wire.claimId = id(9); },
    ({ completed }) => { completed.transport.replayed.resultSha256 = digest("f"); },
    ({ completed }) => { completed.transport.acknowledgementLostAt = completed.transport.replayed.observedAt; },
    ({ completed }) => { completed.transport.evidenceDuplicate = false; },
    ({ state }) => { state.jobs[0].subject_id = id(9); },
    ({ state }) => { state.evidence.push(state.evidence[0]); },
    ({ state }) => { state.original.promotions++; },
  ]) {
    const evidence = replayFixture();
    change(evidence);
    assert.throws(() => verifyReplayObservation(evidence));
  }
});

test("scope changes, lost continuity, incomplete sources and any mutation invalidate proof-only evidence", () => {
  for (const change of [
    ({ completed }) => { completed.inspection.fingerprintSha256 = digest("f"); },
    ({ completed }) => { completed.inspection.csrSpkiSha256 = digest("f"); },
    ({ completed }) => { completed.inspection.store = "LocalMachine\\WebHosting"; },
    ({ completed }) => { completed.inspection.containerName = `tokentimer-enr-${id(9)}`; },
    ({ completed }) => { completed.inspection.nonExportable = false; },
    ({ completed }) => { completed.observationRunId = "b".repeat(32); },
    ({ completed }) => { completed.readbackSha256.etw = completed.readbackSha256.security; },
    ({ completed }) => { delete completed.readbackSha256.security; },
    ({ completed }) => { completed.continuous = false; },
    ({ completed }) => { completed.mutations.caSubmissions = 1; },
    ({ completed }) => { completed.mutations.keyCreations = 1; },
    ({ completed }) => { completed.mutations.certificateAccepts = 1; },
    ({ completed }) => { completed.mutations.storeMutations = 1; },
  ]) {
    const evidence = replayFixture();
    change(evidence);
    assert.throws(() => verifyReplayObservation(evidence));
  }
});

test("native entry fails before any operator request without its protected service adapter", async () => {
  const { owned } = receiptFixture();
  const missingIdentity = { ...owned, enrollmentId: id(9), originalJobId: id(10), originalClaimId: id(11) };
  await assert.rejects(qualifyAdcsStoreProofOnly({ fixture: { workspaceId: id(12) }, owned, missingIdentity }), /adapter required/);
});
