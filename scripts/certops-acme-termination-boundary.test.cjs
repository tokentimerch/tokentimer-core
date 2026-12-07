"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { preserveAcmeContinuationOutcome } = require("../infra/certops-adcs/store-acme-outcome.cjs");
const { requireAcmeTerminationContract } = require("../infra/certops-adcs/store-acme-termination-contract.cjs");
const { runStagedAcmeInterruptionPilot, runStagedAcmeProtectedReadiness } =
  require("../infra/certops-adcs/store-acme-original-interruption.cjs");
const { withAcmeStagedMemberPebble } = require("../infra/certops-adcs/store-acme-staged-pebble.cjs");
const { readAcmeRestart } = require("../infra/certops-adcs/store-acme-restart-readbacks.cjs");

function validWitness({ lease = new AbortController().signal, scope = "acme-restart" } = {}) {
  const reader = new AbortController();
  const observedAt = Date.now() - 1000;
  reader.abort(new Error("reader exited"));
  return { scope, lease,
    reader: { signal: reader.signal, terminationKind: "observed-exit", exitedAtUnixMs: observedAt },
    handles: [{ pid: 101, exitedAtUnixMs: observedAt + 5 }],
    scm: { stoppedAtUnixMs: observedAt + 10, compensationAtUnixMs: observedAt + 20 } };
}

test("standalone staging and pilot refuse before opening any resource", async () => {
  let opened = false;
  const run = () => { opened = true; };
  await assert.rejects(withAcmeStagedMemberPebble({}, run), /termination and isolation are not proven/);
  await assert.rejects(runStagedAcmeInterruptionPilot({ openOriginalPhase: run }),
    /termination and isolation are not proven/);
  await assert.rejects(runStagedAcmeProtectedReadiness({
    openOriginalPhase: run, scenario: { phase: "after-finalization-before-save" },
    memberReview: { original: {}, restart: {}, processBinding: {}, reviewerPublicKey: "", reviewerSpkiSha256: "" },
    signal: new AbortController().signal,
    runDirectory: "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-" + "1".repeat(32),
    handoffPath: "C:\\nonexistent-handoff",
  }), /termination and isolation are not proven/);
  assert.equal(opened, false);
});

test("restart refuses before selection, SCM, readers or cleanup", async () => {
  let calls = 0;
  const action = () => { calls++; };
  await assert.rejects(readAcmeRestart({
    recovery: { selectContinuation: action, readHeldCheckpoint: action },
    signal: new AbortController().signal,
    scm: { readService: action, enableAndStart: action, restoreAfterFailure: action },
  }), /termination and isolation are not proven/);
  assert.equal(calls, 0);
});

test("the termination contract accepts a complete witness and returns a frozen receipt", () => {
  const witness = validWitness();
  const receipt = requireAcmeTerminationContract(witness);
  assert.equal(receipt.scope, "acme-restart");
  assert.equal(receipt.reader.terminationKind, "observed-exit");
  assert.equal(receipt.handles.length, 1);
  assert.throws(() => { receipt.handles[0].pid = 999; }, /read only|Cannot assign|not extensible/i);
});

test("the termination contract refuses bare aborts, lost leases and incomplete barriers", () => {
  const unproven = pattern => error => error.code === "ACME_TERMINATION_UNPROVEN" && pattern.test(error.message);
  // Missing witness entirely.
  assert.throws(() => requireAcmeTerminationContract(), unproven(/native termination and isolation are not proven$/));
  // A bare AbortSignal without an observed-exit kind is not termination.
  const live = new AbortController();
  live.abort();
  assert.throws(() => requireAcmeTerminationContract({ ...validWitness(),
    reader: { signal: live.signal, terminationKind: "aborted", exitedAtUnixMs: Date.now() } }),
  unproven(/must be observed, not timed out/));
  // Lost lease: successor identity is uncertain.
  const lostLease = new AbortController();
  lostLease.abort();
  assert.throws(() => requireAcmeTerminationContract(validWitness({ lease: lostLease.signal })), unproven(/lease lost/));
  // SCM compensation cannot precede the stop.
  const w = validWitness();
  w.scm.compensationAtUnixMs = w.scm.stoppedAtUnixMs - 1;
  assert.throws(() => requireAcmeTerminationContract(w), unproven(/compensation cannot precede stop/));
  // An unknown scope is not admitted.
  assert.throws(() => requireAcmeTerminationContract({ ...validWitness(), scope: "acme-unknown" }), unproven(/unknown scope/));
});

test("unknown continuation survives nested disposal and aggregate cleanup errors", () => {
  const unknown = Object.assign(new Error("POST may commit"), { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  const close = new Error("phase close failed");
  const fixture = new Error("fixture release failed");
  const wrapped = new Error("outer wrapper", {
    cause: new AggregateError([new SuppressedError(close, unknown), fixture]),
  });
  const classified = preserveAcmeContinuationOutcome(wrapped);
  assert.equal(classified.code, unknown.code);
  assert.equal(classified.cause, wrapped);
  assert.equal(classified.cause.cause.errors[0].suppressed, unknown);
  assert.equal(classified.cause.cause.errors[0].error, close);
  assert.equal(classified.cause.cause.errors[1], fixture);
  assert.equal(preserveAcmeContinuationOutcome(unknown), unknown);
  const unrelated = new Error("ordinary error");
  unrelated.cause = unrelated;
  assert.equal(preserveAcmeContinuationOutcome(unrelated), unrelated);
});
