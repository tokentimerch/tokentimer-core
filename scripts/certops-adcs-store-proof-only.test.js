"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const test = require("node:test");
const {
  openProtectedProofReplay, qualifyAdcsStoreProofOnly, verifyOriginalReceipt, verifyReplayObservation,
  readControlledProofCaManifest, verifyControlledProofCaIdentity,
} = require("../tests/e2e/helpers/certops-adcs-store-proof-only");
const { buildEnrollmentContainerName } = require("../packages/agent/src/windows-cert-store");

const id = suffix => `6e7fb01f-fabd-460f-b19d-${suffix.toString(16).padStart(12, "0")}`;
const digest = character => character.repeat(64);
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

// These two public DER objects are from a disposable certificate fixture.
const controlledCsr = "MIHKMH4CAQAwSzFJMEcGA1UEAwxAY2VydG9wcy1hZGNzLTAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmLXN0b3JlLmV4YW1wbGUudGVzdDAqMAUGAytlcAMhADc/f8TsX1boZ59SXC+IlGhI0WoqkSrBTlSN9BpEth3HoAAwBQYDK2VwA0EAcgK+bmHZlpW/7QbrrlEtBjl0GIWGIaemUPxSIqZFcqLTxsYYvCvxdHD9ShzCiVaZ+AdnfL2Ld6CiGYo73+2EDw==";
const controlledLeaf = "MIIBZzCCARmgAwIBAgIBAjAFBgMrZXAwKzEpMCcGA1UEAwwgRGlzcG9zYWJsZSBDb250cm9sbGVkIENBIEZpeHR1cmUwHhcNMjYxMjAyMTE0MzA5WhcNMjYxMjAzMTE0MzA5WjBLMUkwRwYDVQQDDEBjZXJ0b3BzLWFkY3MtMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYtc3RvcmUuZXhhbXBsZS50ZXN0MCowBQYDK2VwAyEANz9/xOxfVuhnn1JcL4iUaEjRaiqRKsFOVI30GkS2HcejQjBAMB0GA1UdDgQWBBTNCXaqdcprEMIZwAqvkaQo/baxUTAfBgNVHSMEGDAWgBS2tg8UfUsZTkLJ3didc6Rgn9jUtjAFBgMrZXADQQDhqWBWDaM5yd42xxZUlAB6slznrmJ6W74JNhlIOMMdgL+zZRH+VZ15naEXypdS1Zgzg3Msudfw2gNTGnhv2BIO";

const subject = "certops-adcs-0123456789abcdef0123456789abcdef-store.example.test";

function originalArtifacts() {
  const { owned, snapshot } = receiptFixture();
  const csrPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + controlledCsr + "\n-----END CERTIFICATE REQUEST-----\n";
  const leafPem = "-----BEGIN CERTIFICATE-----\n" + controlledLeaf + "\n-----END CERTIFICATE-----\n";
  const leaf = new X509Certificate(leafPem);
  snapshot.receipts[0].fingerprint_sha256 = sha256(leaf.raw);
  snapshot.receipts[0].csr_spki_sha256 = sha256(leaf.publicKey.export({ type: "spki", format: "der" }));
  const expected = verifyOriginalReceipt(snapshot, owned);
  return {
    expected, original: snapshot.original,
    read: {
      kind: "valid",
      journal: { snapshotSha256: expected.snapshotSha256, containerName: buildEnrollmentContainerName(owned.enrollmentId),
        csrSpkiSha256: expected.csrSpkiSha256, csrSha256: sha256(csrPem) },
      artifacts: { csrPem, leafPem },
    },
  };
}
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
    ({ completed }) => { completed.mutations.caRetrievals = 1; },
    ({ completed }) => { completed.mutations.keyCreations = 1; },
    ({ completed }) => { completed.mutations.certificateAccepts = 1; },
    ({ completed }) => { completed.mutations.storeMutations = 1; },
    ({ completed }) => { completed.mutations.bindingMutations = 1; },
  ]) {
    const evidence = replayFixture();
    change(evidence);
    assert.throws(() => verifyReplayObservation(evidence));
  }
});

test("the replay verifier refuses every missing effect count", () => {
  for (const effect of ["caSubmissions", "caRetrievals", "keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    const evidence = replayFixture();
    delete evidence.completed.mutations[effect];
    assert.throws(() => verifyReplayObservation(evidence), new RegExp(effect));
  }
});

test("native entry fails before any operator request without its protected service adapter", async () => {
  const { owned } = receiptFixture();
  const missingIdentity = { ...owned, enrollmentId: id(9), originalJobId: id(10), originalClaimId: id(11) };
  await assert.rejects(qualifyAdcsStoreProofOnly({ fixture: { workspaceId: id(12) }, owned, missingIdentity }), /adapter required/);
});

test("the replay adapter reopens the original distinct custody handles under fresh nonces", async () => {
  const armedReceiptId = digest("1");
  const completeReceiptId = digest("2");
  const sourceReceiptIds = Object.fromEntries(["ca", "cng", "etw", "security", "store", "transport"].map((name, index) => [name, digest(String(index + 3))]));
  const transport = { jobId: id(1), claimId: id(2) };
  const reads = [];
  const resultGateway = {};
  const readOnlyPool = {};
  const binding = { challenge: "test custody binding" };
  const { signal } = new AbortController();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const alternateKey = generateKeyPairSync("ed25519").privateKey;
  const storeId = sha256(publicKey.export({ format: "der", type: "spki" }));
  let tamper;
  const nativeRetention = { publicKey, async readBack(input) {
    assert.equal(input.signal, signal);
    assert.match(input.nonce, /^[a-f0-9]{64}$/);
    reads.push(input);
    const bytes = Buffer.from(JSON.stringify({ fixtureHandle: input.receiptId }));
    const message = Buffer.from(JSON.stringify({
      receiptId: tamper === "receipt" ? digest("a") : input.receiptId,
      storeId, nonce: tamper === "nonce" ? digest("9") : input.nonce, contentSha256: sha256(bytes),
    }));
    return {
      bytes: tamper === "bytes" ? Buffer.from('{"changed":true}') : bytes,
      signature: tamper === "unsigned" ? undefined : sign(null, message, tamper === "key" ? alternateKey : privateKey),
    };
  } };
  assert.throws(() => openProtectedProofReplay({ nativeRetention, signal }), /independent installed-agent witness/);
  const withProtectedReplay = openProtectedProofReplay({ resultGateway, readOnlyPool, nativeRetention, signal,
    withOriginalObserver(observed, use) {
      assert.equal(observed, binding);
      return use({ armedReceiptId, async waitForCompleteReceipt(jobId, readback) {
        assert.equal(jobId, transport.jobId);
        assert.equal(readback, transport);
        return { envelopeReceiptId: completeReceiptId, sourceReceiptIds };
      } });
    },
  });
  await withProtectedReplay(binding, async input => {
    assert.deepEqual(input.readyEnvelope, { fixtureHandle: armedReceiptId });
    assert.equal(input.resultGateway, resultGateway);
    assert.equal(input.readOnlyPool, readOnlyPool);
    assert.equal(input.signal, signal);
    await assert.rejects(input.waitForSignedReplay(id(3), transport));
    const expected = Object.fromEntries(Object.entries(sourceReceiptIds).map(([name, handle]) =>
      [name, sha256(Buffer.from(JSON.stringify({ fixtureHandle: handle })))]));
    assert.deepEqual(await input.waitForSignedReplay(transport.jobId, transport), {
      envelope: { fixtureHandle: completeReceiptId }, readbackSha256: expected,
    });
    sourceReceiptIds.cng = sourceReceiptIds.ca;
    await assert.rejects(input.waitForSignedReplay(transport.jobId, transport), /handles must be distinct/);
  });
  assert.deepEqual(reads.map(input => input.receiptId), [armedReceiptId, completeReceiptId, ...["3", "4", "5", "6", "7", "8"].map(digest)]);
  assert.equal(new Set(reads.map(input => input.nonce)).size, 8);
  sourceReceiptIds.cng = digest("4");
  for (tamper of ["unsigned", "key", "receipt", "nonce", "bytes"]) {
    await assert.rejects(withProtectedReplay(binding, () => assert.fail("Invalid readback entered qualification")),
      /proof-only custody readback|Invalid retained export readback/);
  }
});

test("controlled proof-only evidence must match exact approved manifest bytes and the current protected flow", () => {
  const now = Date.now();
  const scope = {
    campaign: { workflowCommit: "a".repeat(40), candidateArchiveSha256: digest("b"), prepared: { memberVmId: id(13) } },
    calibration: { reviewed: now - 2000, expiresAt: new Date(now + 10000).toISOString(), sha256: digest("c") },
    workspaceId: id(12), owned: { enrollmentId: id(1) }, missingIdentity: { enrollmentId: id(16) },
  };
  const fields = {
    schema: "certops-adcs-store-proof-only-controlled-ca-v1",
    workflowCommit: scope.campaign.workflowCommit, candidateArchiveSha256: scope.campaign.candidateArchiveSha256,
    calibrationSha256: scope.calibration.sha256, memberVmId: id(13), workspaceId: id(12), enrollmentId: id(1),
    missingIdentityEnrollmentId: id(16), expiresAt: scope.calibration.expiresAt, notBeforeUnixMs: now - 1000,
    subject, caVmId: id(14), caCertificateSha256: digest("d"),
  };
  const manifest = Buffer.from(JSON.stringify(fields));
  const approvedManifestSha256 = sha256(manifest);
  const result = readControlledProofCaManifest({ manifest, approvedManifestSha256 }, scope);
  assert.equal(result.manifestSha256, approvedManifestSha256);
  assert.equal(result.caVmId, id(14));
  const amendedBytes = Buffer.concat([manifest, Buffer.from("\n")]);
  assert.throws(() => readControlledProofCaManifest({ manifest: amendedBytes, approvedManifestSha256 }, scope),
    /bytes changed/);
  for (const change of [{ enrollmentId: id(42) }, { memberVmId: id(32) }, { schema: "store-calibration-install-no-issuance" }]) {
    const changed = Buffer.from(JSON.stringify({ ...fields, ...change }));
    assert.throws(() => readControlledProofCaManifest({ manifest: changed, approvedManifestSha256: sha256(changed) }, scope),
      /original proof-only campaign/);
  }
});

test("controlled proof-only uses the original reread CSR DER and supports an unrecorded immediate RequestId", () => {
  const { read, original, expected } = originalArtifacts();
  const bound = verifyControlledProofCaIdentity(read, original, expected, subject);
  assert.equal(bound.csrSha256, sha256(Buffer.from(controlledCsr, "base64")));
  assert.notEqual(bound.csrSha256, read.journal.csrSha256);
  assert.equal(bound.certificateSha256, expected.fingerprintSha256);
  assert.equal(bound.spkiSha256, expected.csrSpkiSha256);
  assert.equal(bound.requestId, undefined);
  read.journal.requestId = 13;
  assert.equal(verifyControlledProofCaIdentity(read, { ...original, request_id: "13" }, expected, subject).requestId, 13);
  assert.throws(() => verifyControlledProofCaIdentity(read, { ...original, request_id: "14" }, expected, subject),
    /disagree about the CA RequestId/);
});

test("controlled proof-only refuses missing, altered, or foreign original evidence before dispatch", () => {
  const { read, original, expected } = originalArtifacts();
  assert.throws(() => verifyControlledProofCaIdentity({ kind: "missing" }, original, expected, subject), /reread/);
  assert.throws(() => verifyControlledProofCaIdentity({ ...read, artifacts: {} }, original, expected, subject), /CSR bytes are missing/);
  const changed = { ...read, artifacts: { ...read.artifacts, csrPem: read.artifacts.csrPem + "\n" } };
  assert.throws(() => verifyControlledProofCaIdentity(changed, original, expected, subject), /CSR bytes changed/);
  assert.throws(() => verifyControlledProofCaIdentity(read, original, { ...expected, fingerprintSha256: digest("e") }, subject),
    /leaf differs/);
  assert.throws(() => verifyControlledProofCaIdentity(read, original, expected, "other.example.test"), /approved proof-only subject/);
});
