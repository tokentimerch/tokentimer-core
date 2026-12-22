"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { executeJob } = require("../index");
test("issuer revocation is blocked without compiled qualification", async () => {
  const outcome = await executeJob({ job: { action: "revoke-from-issuer", mode: "real" }, jobId: "job-1", claimId: "claim-1", executionContext: { execution: { dryRun: false } }, policyEngine: {}, client: {} });
  assert.equal(outcome.status, "blocked");
  assert.match(outcome.errorMessage, /not qualified/);
});
test("prospective account is blocked when capability is unqualified", async () => {
  const outcome = await executeJob({ job: { action: "renew", certbotAccount: { accountId: "a".repeat(32) } }, jobId: "first-job", claimId: "claim-1", executionContext: { execution: { dryRun: false } }, policyEngine: {}, client: {} });
  assert.equal(outcome.status, "blocked");
  assert.match(outcome.errorMessage, /not qualified/);
});
test("issuer outcomes are bounded and ambiguous sends require reconciliation", () => {
  const { reportIssuerRevocation } = require("./issuer-execution");
  for (const outcome of ["refused", "pre_send_failure", "ca_rejected", "ca_accepted", "outcome_unknown", "status_only"]) {
    const result = reportIssuerRevocation({ status: outcome, secret: "unused" });
    assert.deepEqual(result.issuerRevocationResult, { outcome });
    assert.equal(result.status, outcome === "ca_accepted" ? "succeeded" : ["outcome_unknown", "status_only"].includes(outcome) ? "orphaned_unknown_effect" : "blocked");
    assert.equal(JSON.stringify(result).includes("unused"), false);
  }
  assert.equal(reportIssuerRevocation({ status: "unexpected" }).status, "orphaned_unknown_effect");
});
