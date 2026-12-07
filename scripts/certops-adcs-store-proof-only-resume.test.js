"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { verifyProofOnlyResumeAfterAcceptance, verifyProofOnlyResumeAfterPending } =
  require("../tests/e2e/helpers/certops-adcs-store-proof-only-resume");
const { buildEnrollmentContainerName } = require("../packages/agent/src/windows-cert-store");
const { proofOnlyCaCuts, caIdentity, auditRequest } = require("./certops-adcs-store-proof-only-ca-fixture.cjs");

const id = suffix => `6e7fb01f-fabd-460f-b19d-${suffix.toString(16).padStart(12, "0")}`;
const digest = character => character.repeat(64);

function makeCompleted(expected) {
  return {
    wire: { action: "adcs-installation-proof" },
    inspection: { store: "LocalMachine\\My", fingerprintSha256: expected.fingerprintSha256,
      csrSpkiSha256: expected.csrSpkiSha256, containerName: buildEnrollmentContainerName(expected.enrollmentId),
      machineKey: true, nonExportable: true, keyPossessionVerified: true },
    mutations: { keyCreations: 0, certificateAccepts: 0, storeMutations: 0, bindingMutations: 0 },
  };
}

function acceptanceFixture() {
  const expected = { enrollmentId: id(1), fingerprintSha256: caIdentity.certificateSha256,
    csrSpkiSha256: caIdentity.spkiSha256 };
  const completed = makeCompleted(expected);
  const state = { original: { promotions: 1, reconciliations: 1, enrollment_state: "installed",
    certificate_status: "active", fingerprint_sha256: expected.fingerprintSha256 } };
  const priorIssuance = { requestId: caIdentity.requestId, fingerprintSha256: caIdentity.certificateSha256,
    csrSpkiSha256: caIdentity.spkiSha256, csrSha256: caIdentity.csrSha256 };
  return { completed, state, expected, priorIssuance, caCuts: proofOnlyCaCuts() };
}

function pendingFixture() {
  const expected = { enrollmentId: id(1), fingerprintSha256: caIdentity.certificateSha256,
    csrSpkiSha256: caIdentity.spkiSha256 };
  const completed = makeCompleted(expected);
  const state = { original: { promotions: 1, reconciliations: 1 } };
  const pending = { requestId: caIdentity.requestId, csrSha256: caIdentity.csrSha256,
    csrSpkiSha256: caIdentity.spkiSha256 };
  return { completed, state, expected, pending, caCuts: proofOnlyCaCuts() };
}

test("resume after acceptance reuses the captured cuts, RequestId, CSR and key", () => {
  const result = verifyProofOnlyResumeAfterAcceptance(acceptanceFixture());
  assert.equal(result.kind, "resume-after-acceptance");
  assert.equal(result.requestId, caIdentity.requestId);
  assert.equal(result.fingerprintSha256, caIdentity.certificateSha256);
  assert.equal(result.csrSpkiSha256, caIdentity.spkiSha256);
  assert.equal(result.csrSha256, caIdentity.csrSha256);
  assert.throws(() => { result.requestId = 0; }, "resume receipt must be frozen");
});

test("resume after acceptance refuses leaf, key, RequestId or installed-state drift", () => {
  for (const mutate of [
    inputs => { inputs.completed.inspection.fingerprintSha256 = digest("f"); },
    inputs => { inputs.completed.inspection.csrSpkiSha256 = digest("f"); },
    inputs => { inputs.priorIssuance.fingerprintSha256 = digest("f"); },
    inputs => { inputs.priorIssuance.csrSpkiSha256 = digest("f"); },
    inputs => { inputs.priorIssuance.requestId = 0; },
    inputs => { inputs.state.original.enrollment_state = "installing"; },
    inputs => { inputs.state.original.certificate_status = "retired"; },
    inputs => { inputs.state.original.fingerprint_sha256 = digest("f"); },
    inputs => { inputs.state.original.promotions = 2; },
    inputs => { inputs.state.original.reconciliations = 0; },
  ]) {
    const inputs = acceptanceFixture();
    mutate(inputs);
    assert.throws(() => verifyProofOnlyResumeAfterAcceptance(inputs));
  }
});

test("resume after acceptance refuses a signed caSubmissions or caRetrievals field", () => {
  for (const effect of ["caSubmissions", "caRetrievals"]) {
    for (const value of [0, 1]) {
      const inputs = acceptanceFixture();
      inputs.completed.mutations[effect] = value;
      assert.throws(() => verifyProofOnlyResumeAfterAcceptance(inputs), new RegExp(effect));
    }
  }
});

test("resume after acceptance refuses a zero retrieval summary when no cut recorded event 4887", () => {
  const inputs = acceptanceFixture();
  delete inputs.caCuts;
  assert.throws(() => verifyProofOnlyResumeAfterAcceptance(inputs), /captured before and after/);
  inputs.caCuts = { scenario: "proof-only", observedIssuances: 0, observedNewRequests: 0 };
  assert.throws(() => verifyProofOnlyResumeAfterAcceptance(inputs), /handwritten coverage summary/);
});

test("resume after acceptance refuses a captured 4887 event", () => {
  const inputs = acceptanceFixture();
  inputs.caCuts = proofOnlyCaCuts(data => { data.after.audit.records[0] = auditRequest(41, 4887); });
  assert.throws(() => verifyProofOnlyResumeAfterAcceptance(inputs), /Native request events do not match/);
});

test("resume after acceptance refuses a wire action that is not the proof-only action", () => {
  const inputs = acceptanceFixture();
  inputs.completed.wire = { action: "continue-enrollment" };
  assert.throws(() => verifyProofOnlyResumeAfterAcceptance(inputs), /proof-only wire action/);
});

test("resume after pending reuses the same captured cuts, RequestId, CSR and key", () => {
  const result = verifyProofOnlyResumeAfterPending(pendingFixture());
  assert.equal(result.kind, "resume-after-pending");
  assert.equal(result.requestId, caIdentity.requestId);
  assert.equal(result.csrSha256, caIdentity.csrSha256);
  assert.equal(result.csrSpkiSha256, caIdentity.spkiSha256);
});

test("resume after pending refuses CSR, key, RequestId drift, a second submission or a retrieval", () => {
  for (const mutate of [
    inputs => { inputs.completed.inspection.csrSpkiSha256 = digest("f"); },
    inputs => { inputs.pending.csrSpkiSha256 = digest("f"); },
    inputs => { inputs.pending.requestId = 0; },
    inputs => { inputs.pending.csrSha256 = "nothexlength"; },
    inputs => { inputs.completed.mutations.caSubmissions = 1; },
    inputs => { inputs.completed.mutations.caRetrievals = 1; },
    inputs => { inputs.completed.mutations.keyCreations = 1; },
    inputs => { inputs.state.original.promotions = 2; },
    inputs => { delete inputs.caCuts; },
  ]) {
    const inputs = pendingFixture();
    mutate(inputs);
    assert.throws(() => verifyProofOnlyResumeAfterPending(inputs));
  }
});

test("resume after pending does not require the fingerprint on the expected identity", () => {
  const inputs = pendingFixture();
  delete inputs.expected.fingerprintSha256;
  assert.doesNotThrow(() => verifyProofOnlyResumeAfterPending(inputs));
  delete inputs.completed.mutations.keyCreations;
  assert.doesNotThrow(() => verifyProofOnlyResumeAfterPending(inputs));
});
