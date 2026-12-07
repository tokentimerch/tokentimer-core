"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { preserveAcmeContinuationOutcome } = require("../infra/certops-adcs/store-acme-outcome.cjs");
const { runStagedAcmeInterruptionPilot, runStagedAcmeProtectedReadiness } =
  require("../infra/certops-adcs/store-acme-original-interruption.cjs");
const { withAcmeStagedMemberPebble } = require("../infra/certops-adcs/store-acme-staged-pebble.cjs");
const { readAcmeRestart } = require("../infra/certops-adcs/store-acme-restart-readbacks.cjs");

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
