"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { readProtectedAcmeScenario, verifyProtectedAcmeScenario, runStagedAcmeProtectedReadiness } =
  require("../infra/certops-adcs/store-acme-original-interruption.cjs");

test("protected readiness selects one exact phase and an explicit issued fault", () => {
  const before = { phase: "after-finalization-before-save" };
  const refused = { phase: "after-save-upload-lost", faultMode: "pre-send" };
  const committed = { phase: "after-save-upload-lost", faultMode: "committed-ack-loss" };
  for (const scenario of [before, refused, committed]) {
    const result = readProtectedAcmeScenario(scenario);
    assert.deepEqual(result, scenario);
    assert.ok(Object.isFrozen(result));
    assert.notEqual(result, scenario);
  }
  for (const invalid of [undefined, {}, { phase: "unknown" },
    { ...before, faultMode: "pre-send" }, { phase: refused.phase },
    { ...refused, faultMode: "unknown" }, { ...committed, qualificationPassed: true }]) {
    assert.throws(() => readProtectedAcmeScenario(invalid));
  }
});

test("the owned phase cannot substitute another fault or phase", () => {
  const expected = readProtectedAcmeScenario({ phase: "after-save-upload-lost", faultMode: "committed-ack-loss" });
  verifyProtectedAcmeScenario(expected, { ...expected, extraRole: true });
  assert.throws(() => verifyProtectedAcmeScenario(expected, { ...expected, phase: "after-finalization-before-save" }),
    /phase differs/);
  assert.throws(() => verifyProtectedAcmeScenario(expected, { ...expected, faultMode: "pre-send" }), /fault mode differs/);
  assert.throws(() => verifyProtectedAcmeScenario(expected), /phase differs/);
});

test("protected readiness refuses an unspecified scenario before opening the member", async () => {
  let opened = false;
  await assert.rejects(runStagedAcmeProtectedReadiness({
    openOriginalPhase() { opened = true; },
  }), /Exact protected ACME scenario required/);
  assert.equal(opened, false);
});

test("protected readiness refuses absent signed member roles before staging", async () => {
  let opened = false;
  await assert.rejects(runStagedAcmeProtectedReadiness({
    scenario: { phase: "after-finalization-before-save" },
    openOriginalPhase() { opened = true; },
  }), /Signed ACME member role preflight required/);
  assert.equal(opened, false);
});

test("protected readiness refuses a withdrawn lease before reading or staging", async () => {
  let opened = false;
  const abort = new AbortController();
  abort.abort(new Error("lease withdrawn"));
  await assert.rejects(runStagedAcmeProtectedReadiness({
    scenario: { phase: "after-finalization-before-save" },
    memberReview: { original: {}, restart: {}, processBinding: {}, reviewerPublicKey: "", reviewerSpkiSha256: "" },
    signal: abort.signal,
    openOriginalPhase() { opened = true; },
  }), /lease withdrawn/);
  assert.equal(opened, false);
});
