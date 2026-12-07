"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const { mkdtemp, mkdir, writeFile, rm } = require("node:fs/promises");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const test = require("node:test");
const { bindProofOnlyWitness } = require("../infra/certops-adcs/store-proof-only-witness.cjs");
const { openProofOnlyRunnerPorts } = require("../infra/certops-adcs/store-proof-only-runner-ports.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");
const { HISTORICAL_COLLECTOR_SOURCE } = require("../infra/certops-adcs/store-controller-source-review.cjs");
const { prepareOriginalStoreDrainage } = require("../tests/e2e/helpers/certops-adcs-store-process-drainage");
const { openOriginalProofDrainage } = require("../tests/e2e/helpers/certops-adcs-proof-only-drainage");
const {
  openProtectedProofReplay, qualifyAdcsStoreProofOnly, verifyOriginalReceipt, verifyReplayObservation,
  readControlledProofCaManifest, verifyControlledProofCaIdentity,
  buildProofOnlyEffectCorrespondence, passReopenedHttpSysBindings,
  verifyProofOnlyResumeAfterAcceptance, verifyProofOnlyResumeAfterPending,
} = require("../tests/e2e/helpers/certops-adcs-store-proof-only");
const { buildEnrollmentContainerName } = require("../packages/agent/src/windows-cert-store");
const { inspectStoreOnlyCertificate } = require("../packages/agent/src/windows-cert-store/store-only");
const { proofOnlyCaCuts, caIdentity } = require("./certops-adcs-store-proof-only-ca-fixture.cjs");
const { retainProofOnlyHttpSysReads, httpSysRetentionLink } = require("../tests/e2e/helpers/certops-adcs-store-proof-only-effects");
const { proofOnlyOperationRestriction } = require("../packages/agent/src/adcs-proof-only");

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

test("proof-only authenticated bounds and identical reopened http.sys reads return one receipt", async () => {
  const { ready, completed, expected, proofJobId, state, leaseExpiresAt } = replayFixture();
  verifyReplayObservation({ ready, completed, proofJobId, state, expected, leaseExpiresAt });
  const caCuts = proofOnlyCaCuts();
  const bindings = [{ ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20) }];
  const snapshot = { ok: true, bindings };
  const mutations = { ...completed.mutations };
  delete mutations.caSubmissions;
  delete mutations.caRetrievals;
  const bound = {
    ...completed,
    mutations,
    inspection: { ...completed.inspection, fingerprintSha256: caIdentity.certificateSha256,
      csrSpkiSha256: caIdentity.spkiSha256 },
  };
  const identity = { ...expected, fingerprintSha256: caIdentity.certificateSha256,
    csrSpkiSha256: caIdentity.spkiSha256 };
  assert.throws(() => buildProofOnlyEffectCorrespondence({
    completed: { ...bound, httpSysBindings: { armed: snapshot, complete: { ...snapshot, bindings: bindings.map(binding => ({ ...binding })) } } },
    expected: identity, caCuts,
  }), /bindingMutations: Signed proof-only observation has no binding-surface reader/);
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" });
  const seal = payload => {
    const bytes = Buffer.from(JSON.stringify(payload));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, privateKey).toString("base64") };
  };
  const campaign = { approvalSha256: digest("a"), preparationSha256: digest("b"), candidateArchiveSha256: digest("c"),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32) };
  const host = { pid: 30, createdFileTime: "01" };
  const worker = { pid: 40, createdFileTime: "02" };
  const armedAt = "2026-12-07T16:00:00.000Z";
  const completedAt = "2026-12-07T16:00:01.000Z";
  bound.host = host;
  bound.worker = worker;
  bound.principalSid = "S-1-5-18";
  bound.observationRunId = campaign.observationRunId;
  bound.completedAt = completedAt;
  bound.binding = { expectedIdentity: { enrollmentId: identity.enrollmentId,
    fingerprintSha256: identity.fingerprintSha256, csrSpkiSha256: identity.csrSpkiSha256 } };
  bound.inspection.containerName = buildEnrollmentContainerName(identity.enrollmentId);
  bound.operationRestriction = proofOnlyOperationRestriction({
    service: { host, worker, principalSid: "S-1-5-18" },
    certificate: bound.binding.expectedIdentity,
    window: { observationRunId: campaign.observationRunId, armedAt, completedAt },
  });
  const retained = await retainProofOnlyHttpSysReads(
    { ok: true, platform: "win32", bindings },
    { ok: true, platform: "win32", bindings: bindings.map(binding => ({ ...binding })) });
  const armedLink = httpSysRetentionLink(retained.armed, campaign);
  const completeLink = httpSysRetentionLink(retained.complete, campaign);
  const receipt = passReopenedHttpSysBindings({
    result: { completed: bound, proofJobId },
    expected: identity, caCuts, publicKey: pem, readbacks: retained,
    armedReceipt: seal({ schema: "certops-adcs-proof-only-observation-v1", phase: "armed", armedAt, host, worker,
      principalSid: "S-1-5-18", observationRunId: campaign.observationRunId, protectedInstallation: true,
      proofOnlyCapability: true, binding: bound.binding, httpSysBindings: armedLink }),
    coverage: { incomplete: seal({ schema: "certops-adcs-proof-only-native-coverage-v2",
      code: "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE", scope: campaign,
      httpSysBindings: { armed: armedLink, complete: completeLink } }) },
  });
  const correspondence = receipt.effectCorrespondence;
  for (const effect of ["caSubmissions", "caRetrievals", "keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    assert.ok(correspondence[effect].coveredBy.length > 0, effect);
  }
  assert.equal(Object.hasOwn(bound.mutations, "caSubmissions"), false);
  assert.equal(Object.hasOwn(bound.mutations, "caRetrievals"), false);
  for (const effect of ["keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
    assert.equal(bound.mutations[effect], 0);
  }
  assert.equal(correspondence.caRetrievals.observed.prevented, true);
  assert.equal(correspondence.caRetrievals.observed.controlledIssuances, undefined);
  assert.equal(correspondence.caSubmissions.observed.controlledNewRequests, 0);
  assert.deepEqual(correspondence.bindingMutations.coveredBy,
    ["listHttpSysBindings", "adcs-installation-proof", "service", "certificate", "replay-window"]);
  assert.deepEqual(correspondence.bindingMutations.observed.bindings, bindings);
  // One promotion despite replay, same receipt bound to same expected identity.
  assert.equal(state.original.promotions, 1);
  assert.equal(state.original.reconciliations, 1);
  assert.equal(state.jobs.length, 1);
  assert.equal(state.evidence.length, 1);
  assert.equal(state.jobs[0].id, proofJobId);
  const resumedState = { ...state, original: { ...state.original, fingerprint_sha256: caIdentity.certificateSha256 } };
  const resumeAccept = verifyProofOnlyResumeAfterAcceptance({ completed: bound, state: resumedState, expected: identity,
    priorIssuance: { requestId: caIdentity.requestId, fingerprintSha256: caIdentity.certificateSha256,
      csrSpkiSha256: caIdentity.spkiSha256, csrSha256: caIdentity.csrSha256 }, caCuts });
  assert.equal(resumeAccept.requestId, caIdentity.requestId);
  assert.equal(resumeAccept.fingerprintSha256, caIdentity.certificateSha256);
  const resumePending = verifyProofOnlyResumeAfterPending({ completed: bound, state: resumedState, expected: identity,
    pending: { requestId: caIdentity.requestId, csrSha256: caIdentity.csrSha256,
      csrSpkiSha256: caIdentity.spkiSha256 }, caCuts });
  assert.equal(resumePending.requestId, caIdentity.requestId);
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

const issuerB64 = "MIIBWDCCAQqgAwIBAgIBATAFBgMrZXAwKzEpMCcGA1UEAwwgRGlzcG9zYWJsZSBDb250cm9sbGVkIENBIEZpeHR1cmUwHhcNMjYxMjAyMTE0MzA5WhcNMjYxMjAzMTE0MzA5WjArMSkwJwYDVQQDDCBEaXNwb3NhYmxlIENvbnRyb2xsZWQgQ0EgRml4dHVyZTAqMAUGAytlcAMhAOdnqhhXEb5WLHNouEmgKE+HqfIsEAYzAhMj5ud2Gbf1o1MwUTAdBgNVHQ4EFgQUtrYPFH1LGU5Cyd3YnXOkYJ/Y1LYwHwYDVR0jBBgwFoAUtrYPFH1LGU5Cyd3YnXOkYJ/Y1LYwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQAilc5EsmQCRINqlBYMEd4M7qycAVx92h4srjcN9vcFxgElwudKR9dZ9yFcQl8f2RVofy8KGAO0Uf6Bh249+H4L";

const CA_REQUEST_EVENTS = new Set([4868, 4869, 4886, 4887, 4888, 4889]);

function measuredProofRanges({ scope, armed, replay, expiresUnixMs, caKey, custodyKey }) {
  const seal = (payload, key) => {
    const bytes = Buffer.from(JSON.stringify(payload));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, key.privateKey).toString("base64") };
  };
  const binding = {
    archiveSha256: scope.candidateArchiveSha256, collectorSha256: armed.binding.collectorSha256,
    preparationSha256: scope.preparationSha256, observationRunId: scope.observationRunId,
    captureId: scope.captureId, expiresUnixMs,
  };
  const observationSha256 = sha256(JSON.stringify(armed));
  const replaySha256 = sha256(JSON.stringify(replay));
  const challenges = [
    { sequence: 1, challenge: "00" + "1".repeat(62) },
    { sequence: 2, challenge: "02" + "1".repeat(62) },
  ];
  const lifetimeId = "a".repeat(32);
  const identity = [37, "1234", digest("9"), "1234"];
  function caCut({ sequence, challenge, from, previousSha256 }) {
    const to = String(BigInt(from) + 1n);
    const records = [{ recordId: to, eventId: 4688 }];
    const requestEvents = records.filter(row => CA_REQUEST_EVENTS.has(row.eventId)).length;
    const raw = Buffer.from(JSON.stringify({
      scope: "native-ca-audit-cut-response-v1", lifetimeId, nonce: challenge, sequence, auditMask: 3, filter: 127,
      afterRecordId: from, throughRecordId: to, oldestRecordId: "1", originalPid: identity[0],
      originalCreationFileTime: identity[1], fileIdentitySha256: identity[2], logCreationUtcTicks: identity[3],
      nativeAdmission: false, records,
    }));
    const claim = {
      schema: "certops-adcs-store-source-cut-v1", binding, host: armed.host, challenge, sequence, source: "ca",
      lifetimeId, previousSha256, evidenceSha256: sha256(raw), lostRecords: 0,
    };
    const signedClaim = seal(claim, caKey);
    const packet = Buffer.from(JSON.stringify({
      claim, evidenceBase64: raw.toString("base64"), receiptBase64: signedClaim.receiptBase64,
      signatureBase64: signedClaim.signatureBase64,
    }));
    const retainedSha256 = sha256(packet);
    const receiptId = sha256(Buffer.from(`ca-${sequence}`));
    return {
      retainedSha256,
      checkpoint: {
        sequence, challenge, receiptId, retainedSha256, native: { from, to, identity, requestEvents },
        originalCutBase64: packet.toString("base64"),
        custodyReview: seal({
          schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256, binding,
          source: "ca", sequence, challenge,
        }, custodyKey),
      },
    };
  }
  const first = caCut({ sequence: 1, challenge: challenges[0].challenge, from: "10", previousSha256: digest("1") });
  const second = caCut({
    sequence: 2, challenge: challenges[1].challenge, from: first.checkpoint.native.to, previousSha256: first.retainedSha256,
  });
  const requestEvents = first.checkpoint.native.requestEvents + second.checkpoint.native.requestEvents;
  const caCoverage = {
    kind: "contiguous-ca-audit-records", requestEvents,
    requestActivity: requestEvents === 0 ? "not-observed-in-retained-cuts" : "observed-in-retained-cuts",
    retrievalActivity: "not-captured",
  };
  const range = (source, coverage, checkpoints) => ({
    schema: "certops-adcs-proof-only-native-range-v2", source, scope, binding, host: armed.host,
    observationSha256, replaySha256, replayCoverage: "unproven", coverage, checkpoints,
  });
  const other = source => range(source, source === "etw"
    ? { kind: "etw-session-health", loss: 0, processRecords: "not-captured-by-health-reader" }
    : source === "cng"
      ? { kind: "positive-cng-open-probes", keyCreations: "not-captured-by-probe-reader" }
      : { kind: "positive-security-process-probes", processRecords: "not-captured-by-probe-reader" },
  challenges.map(({ sequence, challenge }) => ({
    sequence, challenge, receiptId: sha256(`${source}-${sequence}`), retainedSha256: sha256(`${source}-retained-${sequence}`),
    native: { source, sequence },
  })));
  return {
    ca: range("ca", caCoverage, [first.checkpoint, second.checkpoint]),
    cng: other("cng"), etw: other("etw"), security: other("security"),
  };
}

test("protected qualification reopens witness http.sys snapshots into the six-effect receipt", { timeout: 60_000 }, async () => {
  const native = generateKeyPairSync("ed25519");
  const collectorKey = generateKeyPairSync("ed25519");
  const approvalKey = generateKeyPairSync("ed25519");
  const observationKey = generateKeyPairSync("ed25519");
  const drainageKey = generateKeyPairSync("ed25519");
  const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
  const seal = (payload, key) => {
    const bytes = Buffer.from(JSON.stringify(payload));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, key.privateKey).toString("base64") };
  };
  const nativePublicKey = pem(native);
  const now = Date.now();
  const at = millis => new Date(millis).toISOString();
  const expiresAt = at(now + 30 * 60 * 1000);
  const observedAt = at(now - 2 * 60 * 60 * 1000);
  const reviewedAt = at(now - 30 * 1000);
  const workflowCommit = "d".repeat(40);
  const collectorSource = "e".repeat(40);
  const binarySha256 = digest("f");
  const memberVmId = id(40);
  const workspaceId = id(41);
  const owned = { enrollmentId: id(1), agentId: id(2), originalJobId: id(3), originalClaimId: id(4), originalAttempt: 2,
    originalClaimDeadline: "2026-11-20 10:00:00.000001+00" };
  const missingIdentity = { ...owned, enrollmentId: id(9), originalJobId: id(10), originalClaimId: id(11), agentId: id(12) };
  const deployTarget = { type: "windows-cert-store", reference: "proof.example.test", store: "My" };
  const snapshotSha256 = digest("a");
  const destinationSha256 = sha256(JSON.stringify({ type: deployTarget.type, reference: deployTarget.reference, store: deployTarget.store }));
  const csrPem = "-----BEGIN CERTIFICATE REQUEST-----\n" + controlledCsr + "\n-----END CERTIFICATE REQUEST-----\n";
  const leafPem = "-----BEGIN CERTIFICATE-----\n" + controlledLeaf + "\n-----END CERTIFICATE-----\n";
  const prepared = {
    scope: "store-preparation-inputs-only", mediaSource: HISTORICAL_COLLECTOR_SOURCE,
    controller: { sourceCommit: HISTORICAL_COLLECTOR_SOURCE, apiImageId: "sha256:" + digest("1"), apiContainerId: digest("2") },
    prepareWorkflowSha: workflowCommit, prepareRunId: "11", prepareAttempt: "1", expiresAt, memberVmId,
    registrationDigest: digest("3"), preparationDigest: digest("4"), custodyDigest: digest("5"),
    resourceGroup: "tt-certops-1-1", controllerTlsCertificateSha256: digest("6"),
  };
  const submissionBody = {
    schema: "certops-adcs-store-collector-submission-v1", observedAt,
    preparation: {
      sourceCommit: prepared.mediaSource, workflowCommit, runId: prepared.prepareRunId, attempt: prepared.prepareAttempt,
      expiresAt, memberVmIdSha256: sha256(memberVmId), registrationSha256: prepared.registrationDigest,
      preparationSha256: prepared.preparationDigest, mediaReceiptSha256: prepared.custodyDigest,
      apiImageId: prepared.controller.apiImageId, apiContainerId: prepared.controller.apiContainerId,
    },
    collector: {
      artifactId: "7", artifactZipSha256: digest("7"), authenticodeReadbackSha256: digest("8"), binarySha256,
      principalSid: "S-1-5-18", procedureSha256: digest("9"), publisherLeafSha256: digest("0"),
      runAttempt: "1", runId: "8", signingWorkflowCommit: collectorSource, sourceCommit: collectorSource,
    },
  };
  const submission = seal(submissionBody, collectorKey);
  const calibrationBody = {
    schema: "certops-adcs-store-collector-calibration-v1",
    binding: {
      collectorSubmissionSha256: sha256(Buffer.from(submission.receiptBase64, "base64")),
      runningCollectorSha256: binarySha256, principalSid: "S-1-5-18", workflowCommit,
    },
    observation: {
      armedAt: at(now - 90 * 60 * 1000), lossDetectedAt: at(now - 80 * 60 * 1000),
      drainedAt: at(now - 70 * 60 * 1000), readBackAt: at(now - 60 * 60 * 1000),
      continuousUntilLoss: true, originalProcessesDrained: true,
      records: { ca: digest("b"), etw: digest("c"), lossSignal: digest("d"), processDrainage: digest("e"),
        runtime: digest("1"), security: digest("2") },
    },
    reviewedAt,
  };
  const calibration = seal(calibrationBody, native);
  const calibrationSha256 = sha256(Buffer.from(calibration.receiptBase64, "base64"));
  const caVmId = "12345678-0000-2222-4444-000000000001";
  const caCertificateSha256 = sha256(Buffer.from(issuerB64, "base64"));
  const manifest = {
    schema: "certops-adcs-store-proof-only-controlled-ca-v1", workflowCommit, candidateArchiveSha256: digest("d"),
    calibrationSha256, memberVmId, workspaceId, enrollmentId: owned.enrollmentId,
    missingIdentityEnrollmentId: missingIdentity.enrollmentId, expiresAt, notBeforeUnixMs: Date.parse(reviewedAt),
    subject, caVmId, caCertificateSha256,
  };
  const manifestBytes = Buffer.from(JSON.stringify(manifest));
  const configDir = await mkdtemp(join(tmpdir(), "proof-only-journal-"));
  const evidenceDirectory = await mkdtemp(join(tmpdir(), "proof-only-ca-"));
  const journalDir = join(configDir, "adcs-enrollments", owned.enrollmentId);
  await mkdir(journalDir, { recursive: true });
  await writeFile(join(journalDir, "csr.pem"), csrPem);
  await writeFile(join(journalDir, "leaf.pem"), leafPem);
  await writeFile(join(journalDir, "journal.json"), JSON.stringify({
    schemaVersion: 1, enrollmentId: owned.enrollmentId, state: "issued",
    containerName: buildEnrollmentContainerName(owned.enrollmentId), snapshotSha256,
    csrSha256: sha256(csrPem), csrSpkiSha256: caIdentity.spkiSha256, templateOid: "1.2.3.4",
    leafSha256: sha256(leafPem), requestId: caIdentity.requestId,
  }));
  const proofJobId = id(60);
  const claimId = id(70);
  const certificateId = id(80);
  const passId = "ab".repeat(16);
  const replayPassId = "cd".repeat(16);
  const attemptSha256 = digest("e");
  const evidencePayloadSha256 = digest("c");
  const resultPayloadSha256 = digest("b");
  const resultSha256 = digest("a");
  const leaseExpiresAt = "2027-01-01T00:00:00.000Z";
  let completedAt;
  let qualificationBinding;
  let qualificationWitness;
  let claimReady = Promise.resolve();
  const qualifiedIdentity = { receiptId: id(5), enrollmentId: owned.enrollmentId, agentId: owned.agentId,
    originalJobId: owned.originalJobId, originalClaimId: owned.originalClaimId, originalAttempt: owned.originalAttempt,
    snapshotSha256, destinationSha256, fingerprintSha256: caIdentity.certificateSha256, csrSpkiSha256: caIdentity.spkiSha256 };
  const reads = { [owned.enrollmentId]: 0, [missingIdentity.enrollmentId]: 0 };
  function reaped(scenario) {
    return { agent_id: scenario.agentId, certificate_id: certificateId, deployed_agent_id: scenario.agentId,
      current_job_id: scenario.originalJobId, snapshot_sha256: snapshotSha256, deploy_target: deployTarget,
      enrollment_state: "orphaned", original_status: "orphaned_unknown_effect", original_agent_id: scenario.agentId,
      attempt_count: scenario.originalAttempt, claim_id: null, lease_expires_at: null,
      completed_at: "2026-11-20T10:00:01.000Z", needs_operator_reconciliation: true,
      original_reason: "lease_expired_after_side_effect_window_agent_unresponsive",
      certificate_status: "unknown", fingerprint_sha256: digest("9"), reconciliation_reason: null,
      request_id: String(caIdentity.requestId), reaped: true, promotions: 0, reconciliations: 0 };
  }
  const receiptRow = { id: id(5), agent_id: owned.agentId, original_claim_id: owned.originalClaimId,
    original_attempt: owned.originalAttempt, snapshot_sha256: snapshotSha256, destination_sha256: destinationSha256,
    fingerprint_sha256: caIdentity.certificateSha256, csr_spki_sha256: caIdentity.spkiSha256,
    receipt_claim_expires_at: owned.originalClaimDeadline, committed_seen_at: "2026-11-20T09:00:00.000Z",
    origin_visible: true, witnessed_in_time: true, authenticated_identity: true };
  const pool = { async connect() {
    return { release() {}, async query(text, values) {
      if (text.startsWith("BEGIN") || text === "COMMIT" || text === "ROLLBACK") return { rows: [] };
      const enrollmentId = values[1];
      if (text.startsWith("SELECT e.agent_id")) {
        reads[enrollmentId] += 1;
        const row = reaped(enrollmentId === owned.enrollmentId ? owned : missingIdentity);
        if (enrollmentId === missingIdentity.enrollmentId && reads[enrollmentId] > 1) {
          row.reconciliation_reason = "expected_identity_unavailable";
        }
        if (enrollmentId === owned.enrollmentId && reads[enrollmentId] > 1) {
          return { rows: [{ ...row, enrollment_state: "installed", certificate_status: "active",
            fingerprint_sha256: caIdentity.certificateSha256, promotions: 1, reconciliations: 1,
            needs_operator_reconciliation: false, original_reason: "installation_verified_by_proof" }] };
        }
        return { rows: [row] };
      }
      if (text.includes("certops_adcs_expected_identity_receipts")) {
        return { rows: enrollmentId === owned.enrollmentId ? [receiptRow] : [] };
      }
      if (text.includes("payload->>'keyMode'")) {
        if (enrollmentId !== owned.enrollmentId || reads[owned.enrollmentId] < 2) return { rows: [] };
        return { rows: [{ id: proofJobId, assigned_agent_id: owned.agentId, subject_id: certificateId,
          status: "succeeded", attempt_count: 1, mode: "real", key_mode: "os-store-managed", target: deployTarget }] };
      }
      if (text.includes("adcs-proof-only")) {
        if (enrollmentId !== owned.enrollmentId || reads[owned.enrollmentId] < 2) return { rows: [] };
        return { rows: [{ id: id(81), job_id: proofJobId, claim_id: claimId, attempt_count: 1,
          created_by_agent_id: owned.agentId, evidence_type: "validation.passed", metadata: {
            receiptId: qualifiedIdentity.receiptId, enrollmentId: qualifiedIdentity.enrollmentId,
            ownerAgentId: qualifiedIdentity.agentId, originalJobId: qualifiedIdentity.originalJobId,
            originalClaimId: qualifiedIdentity.originalClaimId, originalAttempt: qualifiedIdentity.originalAttempt,
            snapshotSha256, destinationSha256, fingerprintSha256: qualifiedIdentity.fingerprintSha256,
            csrSpkiSha256: qualifiedIdentity.csrSpkiSha256, store: "LocalMachine\\My",
            machineKey: true, nonExportable: true, keyPossessionVerified: true,
          } }] };
      }
      throw new Error("Unexpected proof-state query");
    } };
  } };
  const readOnlyPool = { async query({ text }) {
    if (text.includes("transaction_read_only")) return { rows: [{ transaction_read_only: "on" }] };
    if (text.includes("certops_agents")) {
      return { rows: [{ claim_id: claimId, attempt_count: 1, lease_expires_at: leaseExpiresAt, agent_id: owned.agentId }] };
    }
    if (text.includes("certops_adcs_proof_recovery_intents") && !text.includes("WITH committed")) {
      return { rows: [{ completed_at: completedAt, attempt_sha256: attemptSha256 }] };
    }
    if (text.includes("WITH committed")) {
      const metadata = (kind, duplicate, prior) => ({ version: 1, jobId: proofJobId, attemptSha256, kind, duplicate,
        payloadSha256: kind === "evidence" ? evidencePayloadSha256 : resultPayloadSha256,
        passId: duplicate ? replayPassId : passId, ...(duplicate && { samePayload: true, originalAuditId: prior }) });
      return { rows: [
        { id: "1", completed_at: completedAt, attempt_sha256: attemptSha256, metadata: metadata("evidence", false) },
        { id: "2", completed_at: completedAt, attempt_sha256: attemptSha256, metadata: metadata("result", false) },
        { id: "3", completed_at: completedAt, attempt_sha256: attemptSha256, metadata: metadata("evidence", true, "1") },
        { id: "4", completed_at: completedAt, attempt_sha256: attemptSha256, metadata: metadata("result", true, "2") },
      ] };
    }
    throw new Error("Unexpected read-only query: " + text.slice(0, 120));
  } };
  let requests = 0;
  const fixture = { workspaceId, pool, async request(url) {
    if (url.includes(missingIdentity.enrollmentId)) {
      return { status: 200, body: { state: "expected_identity_unavailable", created: false } };
    }
    requests += 1;
    if (requests === 1) {
      return { status: 201, body: { state: "queued", job: { id: proofJobId, operation: "adcs-installation-proof",
        assignedAgentId: owned.agentId } } };
    }
    if (requests === 2) {
      await claimReady;
      return { status: 200, body: { state: "queued", job: { id: proofJobId } } };
    }
    return { status: 200, body: { state: "completed", job: { id: proofJobId } } };
  } };
  const resultGateway = {
    observation: () => ({ gatewayHealthy: true, mismatchedResults: 0 }),
    postCommitResponse: () => {
      completedAt ??= new Date().toISOString();
      return { jobId: proofJobId, claimId, upstreamStatus: 200, resultSha256, outboxPassId: passId, completedAt };
    },
    losePostCommitAcknowledgement() {},
    restoreDelivery() {},
    selectPostCommitJob(_jobId, hook) {
      const identity = qualificationBinding.expectedIdentity;
      claimReady = hook({ workspaceId, action: "adcs-installation-proof", mode: "real", jobId: proofJobId,
        claimId, attemptId: claimId, attemptCount: 1, agentId: identity.agentId, leaseExpiresAt,
        enrollment: { enrollmentId: identity.enrollmentId, snapshotSha256: identity.snapshotSha256 }, adcsProof: identity });
    },
  };
  const signal = AbortSignal.timeout(30_000);
  const ca = { config: "tt-ca.lab.certops.test\\TTQualificationRoot", vmId: caVmId, certificateDerB64: issuerB64,
    pid: 1400, creationFileTime: "134295823317869542" };
  const auditBase = { enabled: true, policyMask: 3, caFilter: 127, logCreatedFileTime: "134295814355410001",
    oldestRecordId: "7" };
  const inherited = { requestId: 1, commonName: "previous.example.test", requester: "previous", disposition: 20,
    requestSha256: digest("b"), certificateSha256: digest("c"), requestDerB64: null, certificateDerB64: null };
  const ownedRow = { requestId: caIdentity.requestId, commonName: subject, requester: "TTQUAL\\tt-agent$", disposition: 20,
    requestSha256: caIdentity.csrSha256, certificateSha256: caIdentity.certificateSha256,
    requestDerB64: controlledCsr, certificateDerB64: controlledLeaf };
  try {
    const receipt = await qualifyAdcsStoreProofOnly({
      fixture, owned, missingIdentity,
      campaign: { prepared, submission, calibration, collectorPublicKey: pem(collectorKey), nativePublicKey,
        workflowCommit, candidateArchiveSha256: manifest.candidateArchiveSha256, installedMediaReceiptSha256: digest("8") },
      controlledCa: { manifest: manifestBytes, approvedManifestSha256: sha256(manifestBytes), configDir, evidenceDirectory, signal,
        async execFileImpl(_file, args) {
          const phase = args[args.indexOf("-Phase") + 1];
          const clock = Date.now();
          const cut = phase === "before"
            ? { startedUnixMs: clock - 200, observedUnixMs: clock - 50, audit: { ...auditBase, afterRecordId: "40", throughRecordId: "40", records: [] } }
            : { startedUnixMs: clock, observedUnixMs: clock + 20, audit: { ...auditBase, afterRecordId: "40", throughRecordId: "41",
              records: [{ recordId: "41", eventId: 4688 }] } };
          return { stdout: Buffer.from(JSON.stringify({
            schema: "certops-adcs-store-controlled-ca-snapshot-v1", phase, manifestSha256: sha256(manifestBytes), subject,
            ...cut, ca, rows: [inherited, ownedRow],
          })) };
        } },
      async withProtectedReplay(binding, perform) {
        qualificationBinding = binding;
        const witness = openQualificationWitness({
          binding, prepared, native, approvalKey, observationKey, drainageKey, signal, leafPem,
          campaign: {
            manifestSha256: sha256(manifestBytes), caVmId, caCertificateSha256, subject,
            notBeforeUnixMs: manifest.notBeforeUnixMs, expiresUnixMs: Date.parse(prepared.expiresAt),
          },
        });
        qualificationWitness = witness;
        const ports = openProofOnlyRunnerPorts({
          roleDirectory: witness.roleDirectory, ingress: witness.ingress, drainage: witness.drainage,
          observationCustodyPublicKey: pem(observationKey), caExport: witness.caExport, lifetime: signal,
          roleRequest: witness.roleRequest,
        });
        return openProtectedProofReplay({
          resultGateway, readOnlyPool, nativeRetention: ports.nativeRetention,
          withOriginalObserver: ports.withOriginalObserver, signal,
        })(binding, perform);
      },
    });
    const effects = receipt.effectCorrespondence;
    for (const effect of ["caSubmissions", "caRetrievals", "keyCreations", "certificateAccepts", "storeMutations", "bindingMutations"]) {
      assert.ok(effects[effect].coveredBy.length > 0, effect);
      assert.equal(effects[effect].refused, undefined);
    }
    assert.equal(effects.caSubmissions.observed.controlledNewRequests, 0);
    assert.equal(effects.caRetrievals.observed.prevented, true);
    assert.equal(effects.caRetrievals.observed.controlledIssuances, undefined);
    assert.deepEqual(effects.bindingMutations.coveredBy,
      ["listHttpSysBindings", "adcs-installation-proof", "service", "certificate", "replay-window"]);
    assert.equal(effects.bindingMutations.observed.bindings[0].settings.sslFlags, 1);
    assert.equal(receipt.proofJobId, proofJobId);
    assert.equal(Object.hasOwn(receipt, "coverage"), false);
    const partial = readSignedReview({ ...qualificationWitness.completeReply.incomplete, publicKey: nativePublicKey });
    const measured = readSignedReview({ ...qualificationWitness.completeReply.completed, publicKey: nativePublicKey });
    assert.equal(partial.code, "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
    assert.equal(measured.phase, "complete");
    assert.equal(measured.mutations, undefined);
    assert.equal(measured.inspection.fingerprintSha256, caIdentity.certificateSha256);
    assert.equal(Object.hasOwn(measured, "transport"), false);
  } finally {
    await rm(configDir, { recursive: true, force: true });
    await rm(evidenceDirectory, { recursive: true, force: true });
  }
});

function openQualificationWitness({ binding, prepared, native, approvalKey, observationKey, drainageKey, signal, leafPem, campaign }) {
  const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
  const seal = (payload, key) => {
    const bytes = Buffer.from(JSON.stringify(payload));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, key.privateKey).toString("base64") };
  };
  const identity = binding.expectedIdentity;
  const replay = { workspaceId: binding.workspaceId, candidateArchiveSha256: binding.candidateArchiveSha256,
    enrollmentId: identity.enrollmentId, originalJobId: identity.originalJobId, originalClaimId: identity.originalClaimId,
    originalAttempt: identity.originalAttempt, wireAgentId: "proof-agent" };
  const trace = { observationRunId: "b".repeat(32), sessionGuid: id(42), afterOrdinal: "0", computer: "member" };
  const captureId = "c".repeat(32);
  const created = new Date(Date.now() - 2000).toISOString();
  const ticks = (BigInt(Date.parse(created)) + 11644473600000n) * 10000n;
  const fileTime = delta => (ticks + BigInt(delta)).toString(16).padStart(16, "0");
  const host = { pid: 30, createdFileTime: fileTime(0) };
  const worker = { pid: 40, createdFileTime: fileTime(1) };
  const hostImage = { ...host, image: "C:\\proof\\host.exe" };
  const workerImage = { ...worker, image: "C:\\proof\\node.exe" };
  const event = (eventId, recordId, image, processSequence, parentPid = 0, parentProcessSequence = "0") => ({
    provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: trace.computer, id: eventId, recordId: String(recordId),
    fields: { ...image, processSequence, parentPid, parentProcessSequence },
  });
  const bytes = prepareOriginalStoreDrainage({ trace, key: drainageKey.publicKey, captureId,
    candidateArchiveSha256: replay.candidateArchiveSha256, serviceProcess: { pid: host.pid, created },
    witness: { type: "exits", observationRunId: trace.observationRunId, captureId,
      candidateArchiveSha256: replay.candidateArchiveSha256, interruptionFileTime: fileTime(2),
      handles: { host: { ...hostImage, exitedFileTime: fileTime(6) }, worker: { ...workerImage, exitedFileTime: fileTime(5) } } },
    etw: { ...trace, throughOrdinal: "4", finalDrainProven: true, loss: { events: 0, realtimeBuffers: 0, logBuffers: 0 },
      events: [event(1, 1, hostImage, "1"), event(1, 2, workerImage, "2", host.pid, "1"),
        event(2, 3, workerImage, "2"), event(2, 4, hostImage, "1")] } });
  const records = new Map();
  const storeId = sha256(observationKey.publicKey.export({ type: "spki", format: "der" }));
  const observationRetention = { publicKey: observationKey.publicKey, async writeAndFlush({ bytes: body, contentSha256 }) {
    const receiptId = sha256(Buffer.from(JSON.stringify({ storeId, contentSha256 })));
    records.set(receiptId, body);
    return { receiptId, contentSha256, storeId, flushCompleted: true };
  }, async readBack({ receiptId, nonce }) {
    const body = records.get(receiptId);
    return { bytes: body, signature: sign(null, Buffer.from(JSON.stringify({
      receiptId, storeId, nonce, contentSha256: sha256(body),
    })), observationKey.privateKey) };
  } };
  const drainageRetention = { publicKey: pem(drainageKey), async writeAndFlush(raw) {
    return sha256(raw);
  }, async readBack() { throw new Error("drainage reopen is outside this qualification"); } };
  const caKey = generateKeyPairSync("ed25519");
  const leaf = new X509Certificate(leafPem);
  const original = { host, worker, trace, signal, workspaceId: replay.workspaceId, databaseSha256: digest("5"),
    binding: { archiveSha256: replay.candidateArchiveSha256, preparationSha256: prepared.preparationDigest, captureId,
      observationRunId: trace.observationRunId, collectorSha256: binding.collectorSha256,
      expiresUnixMs: Date.parse(prepared.expiresAt) },
    async check() {}, async drain() { return { bytes, evidenceSha256: sha256(bytes) }; },
    async inspect({ enrollmentId, fingerprintSha256, csrSpkiSha256 }, active) {
      assert.equal(sha256(leaf.raw), fingerprintSha256);
      assert.equal(sha256(leaf.publicKey.export({ type: "spki", format: "der" })), csrSpkiSha256);
      const containerName = buildEnrollmentContainerName(enrollmentId);
      const observed = await inspectStoreOnlyCertificate({
        certificatePem: leafPem, containerName, signal: active,
        now: Date.parse(leaf.validFrom) + 60_000,
        execFileImpl(file, args, _options, callback) {
          assert.equal(file, "powershell.exe");
          assert.match(args.at(-1), new RegExp(containerName));
          callback(null, JSON.stringify({
            present: true, fingerprintSha256: leaf.fingerprint256.replace(/:/g, "").toLowerCase(),
            thumbprint: leaf.fingerprint.replace(/:/g, ""), hasPrivateKey: true, machineKey: true,
            nonExportable: true, containerMatches: true, keyPossessionVerified: true,
            notBefore: leaf.validFrom, notAfter: leaf.validTo, serialNumber: leaf.serialNumber,
          }), "");
          return { kill() {} };
        },
      });
      assert.equal(observed.status, "complete", "Original machine Store inspection failed");
      assert.equal(observed.fingerprintSha256, fingerprintSha256);
      return { store: "LocalMachine\\My", fingerprintSha256, csrSpkiSha256, containerName,
        machineKey: true, nonExportable: true, keyPossessionVerified: true };
    },
    replayRanges: { custodyPublicKey: pem(observationKey), async arm() {}, async close(challenges) {
      return measuredProofRanges({
        ...challenges, expiresUnixMs: Date.parse(prepared.expiresAt), caKey, custodyKey: observationKey,
      });
    } } };
  const claimFence = { databaseSha256: original.databaseSha256, actorUserId: 42, observationCustodySpkiSha256: storeId,
    installedMediaReceiptSha256: binding.installedMediaReceiptSha256,
    controlledCaManifestSha256: binding.controlledCaManifestSha256 };
  const drainage = openOriginalProofDrainage({ ...original, captureId, retention: drainageRetention },
    { approvalPublicKey: pem(approvalKey), nativePublicKey: pem(native) });
  const approval = seal({ schema: "certops-adcs-store-proof-only-ingress-v1",
    scope: "original-controller-transport-after-proof-admission", resourceGroup: prepared.resourceGroup,
    prepareWorkflowSha: prepared.prepareWorkflowSha, registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest, memberVmId: prepared.memberVmId, expiresAt: prepared.expiresAt,
    apiOrigin: "https://10.64.0.6", controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
    replay, originalDrainage: drainage.approvalBinding, claimFence, stockConfigurationSha256: digest("6"), upstreamPort: 43211,
  }, approvalKey);
  const role = bindProofOnlyWitness({ original, prepared, replay, claimFence, approval, approvalPublicKey: pem(approvalKey),
    nativePublicKey: pem(native), signer: native.privateKey, observationRetention, drainageRetention,
    expectedArm: { calibrationSha256: binding.calibrationSha256, installedMediaReceiptSha256: binding.installedMediaReceiptSha256,
      controlledCaManifestSha256: binding.controlledCaManifestSha256 }, signal,
    platform: "win32",
    readHttpSysBindings: async () => ({ ok: true, bindings: [{
      ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20),
      storeName: "My", settings: { sslFlags: 1 },
    }] }),
  });
  const roleDirectory = "proof-only-role";
  const opened = {
    records, completeReply: null, roleDirectory,
    ingress: { nativePublicKey: pem(native), approvalPublicKey: pem(approvalKey), approval, prepared, replay, claimFence },
    drainage: { publicKey: pem(drainageKey), trace, captureId, host, worker },
    caExport: {
      publicKey: pem(caKey),
      binding: {
        archiveSha256: replay.candidateArchiveSha256, collectorSha256: binding.collectorSha256,
        preparationSha256: prepared.preparationDigest, observationRunId: trace.observationRunId, captureId,
        expiresUnixMs: campaign.expiresUnixMs,
      },
      auditBinding: { lifetimeId: "f".repeat(32) }, campaign,
    },
    roleRequest({ socketPath, path, scope, input, signal: attempt }) {
      if (socketPath.endsWith("witness.sock")) {
        return role.dispatch(path, { scope, input }, attempt).then(reply => {
          if (path === "/complete") opened.completeReply = reply;
          return reply;
        });
      }
      if (socketPath.endsWith("observation.sock")) {
        assert.equal(path, "/reopen");
        return observationRetention.readBack(input).then(record => ({
          bytes: record.bytes.toString("base64"), signature: record.signature.toString("base64"),
        }));
      }
      throw new Error("Unexpected proof-only role " + socketPath);
    },
  };
  return opened;
}
