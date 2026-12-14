"use strict";

const assert = require("node:assert/strict");
const { readCapturedProofOnlyCa } = require("./certops-adcs-store-proof-only-effects");

const HASH = /^[a-f0-9]{64}$/;
const REQUEST_ID = /^[1-9][0-9]{0,9}$/;

// Resume after a prior AD CS acceptance. The leaf is already in the Store,
// the CA has already issued and the pending RequestId has been resolved. The
// replay must confirm the same RequestId, CSR, key and leaf are reused and
// that the captured cuts show no new submission or issuance.
function verifyProofOnlyResumeAfterAcceptance({ completed, state, expected, priorIssuance, caCuts }) {
  assertCommon({ completed, state, expected });
  assert.ok(priorIssuance && typeof priorIssuance === "object", "Prior acceptance identity required");
  requireIdentityDigests(priorIssuance);
  requireRequestId(priorIssuance);
  assert.match(priorIssuance.csrSha256, HASH, "Prior CSR bytes digest required");
  assert.equal(expected.fingerprintSha256, priorIssuance.fingerprintSha256,
    "Resume after acceptance reread a different leaf");
  assert.equal(expected.csrSpkiSha256, priorIssuance.csrSpkiSha256,
    "Resume after acceptance reread a different CSR key");
  assert.equal(completed.inspection?.fingerprintSha256, priorIssuance.fingerprintSha256,
    "Store leaf differs from the prior accepted leaf");
  assert.equal(completed.inspection?.csrSpkiSha256, priorIssuance.csrSpkiSha256,
    "Store key differs from the prior accepted key");
  requireQuietCuts(caCuts, priorIssuance);
  assert.equal(caCuts.expected.certificateSha256, priorIssuance.fingerprintSha256,
    "Captured CA cut is a different leaf");
  refuseSignedCaCounts(completed);
  assert.equal(state.original.certificate_status, "active",
    "Prior acceptance did not remain active");
  assert.equal(state.original.fingerprint_sha256, priorIssuance.fingerprintSha256,
    "Prior leaf fingerprint changed on resume");
  return Object.freeze({ kind: "resume-after-acceptance",
    requestId: Number(priorIssuance.requestId),
    fingerprintSha256: priorIssuance.fingerprintSha256,
    csrSpkiSha256: priorIssuance.csrSpkiSha256,
    csrSha256: priorIssuance.csrSha256 });
}

// Resume after a prior pending request. The CA holds a pending RequestId
// for the original CSR; no leaf has been accepted yet. The replay must
// confirm the same RequestId, CSR and key are reused and the captured cuts
// show no second submission and no new issuance.
function verifyProofOnlyResumeAfterPending({ completed, state, expected, pending, caCuts }) {
  assertCommon({ completed, state, expected }, { pending: true });
  assert.ok(pending && typeof pending === "object", "Pending identity required");
  assert.match(pending.csrSpkiSha256, HASH, "Pending CSR key digest required");
  assert.match(pending.csrSha256, HASH, "Pending CSR bytes digest required");
  requireRequestId(pending);
  assert.equal(expected.csrSpkiSha256, pending.csrSpkiSha256,
    "Resume after pending reread a different CSR key");
  assert.equal(completed.inspection?.csrSpkiSha256, pending.csrSpkiSha256,
    "Store key differs from the pending CSR key");
  requireQuietCuts(caCuts, pending);
  refuseSignedCaCounts(completed);
  if (Object.hasOwn(completed.mutations ?? {}, "keyCreations")) {
    assert.equal(completed.mutations.keyCreations, 0, "Resume after pending created a new key");
  }
  return Object.freeze({ kind: "resume-after-pending",
    requestId: Number(pending.requestId),
    csrSha256: pending.csrSha256,
    csrSpkiSha256: pending.csrSpkiSha256 });
}

function refuseSignedCaCounts(completed) {
  const mutations = completed?.mutations;
  if (!mutations || typeof mutations !== "object") return;
  for (const effect of ["caSubmissions", "caRetrievals"]) {
    if (Object.hasOwn(mutations, effect)) {
      throw new Error(`Signed ${effect} is not a submission or retrieval measurement`);
    }
  }
}

function requireQuietCuts(caCuts, identity) {
  assert.ok(caCuts, "Resume requires the captured before and after CA cuts");
  const observed = readCapturedProofOnlyCa(caCuts);
  assert.equal(observed.observedNewRequests, 0, "Captured CA cuts recorded a new request");
  assert.equal(observed.observedIssuances, 0, "Captured CA cuts recorded a new issuance");
  assert.equal(observed.requestId, Number(identity.requestId), "Captured CA cut is a different RequestId");
  assert.equal(caCuts.expected.csrSha256, identity.csrSha256, "Captured CA cut is a different CSR");
  assert.equal(caCuts.expected.spkiSha256, identity.csrSpkiSha256, "Captured CA cut is a different CSR key");
  return observed;
}

function assertCommon({ completed, state, expected }, { pending = false } = {}) {
  assert.ok(completed && typeof completed === "object", "Completed observation required");
  assert.ok(state?.original && typeof state.original === "object", "Replay state required");
  assert.ok(expected && typeof expected === "object", "Expected identity required");
  assert.match(expected.csrSpkiSha256, HASH, "Expected CSR key digest required");
  if (!pending) assert.match(expected.fingerprintSha256, HASH, "Expected leaf digest required");
  assert.equal(completed.wire?.action, "adcs-installation-proof",
    "Resume requires the proof-only wire action");
  assert.equal(state.original.promotions, 1,
    "Resume must promote exactly one existing result");
  assert.equal(state.original.reconciliations, 1,
    "Resume must reconcile exactly once");
  if (pending) return;
  // After acceptance, the installed state must be stable.
  assert.equal(state.original.enrollment_state, "installed",
    "Resume after acceptance requires the installed state");
}

function requireIdentityDigests(value) {
  assert.ok(value && typeof value === "object", "Identity required");
  assert.match(value.fingerprintSha256 ?? "", HASH, "fingerprint digest required");
  assert.match(value.csrSpkiSha256, HASH, "CSR key digest required");
}

function requireRequestId(value) {
  const requestId = String(value.requestId);
  assert.match(requestId, REQUEST_ID, "CA RequestId required");
  assert.ok(Number(requestId) <= 2147483647, "CA RequestId exceeds the native range");
}

module.exports = { verifyProofOnlyResumeAfterAcceptance, verifyProofOnlyResumeAfterPending };
