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
test("blocked revocation reports and logs only an outcome-specific cause", async () => {
  const { executeIssuerRevocation, reportIssuerRevocation } = require("./issuer-execution");
  const { formatExecutionFinishLine } = require("../index");
  const refused = await executeIssuerRevocation({ observedRevocation: { enabled: true, allowedOrigins: [] } });
  for (const [result, code] of [
    [refused, "issuer_policy_unavailable"],
    [{ status: "refused", reason: "private detail" }, "issuer_policy_unavailable"],
    [{ status: "refused", reason: "issuer_origin_denied" }, "issuer_origin_denied"],
    [{ status: "refused", detail: "account directory unavailable" }, "issuer_account_unavailable"],
    [{ status: "pre_send_failure", reason: "private detail" }, "issuer_pre_send_failure"],
    [{ status: "ca_rejected", detail: "private detail" }, "issuer_ca_rejected"],
  ]) {
    const report = reportIssuerRevocation(result);
    assert.equal(report.errorMessage, code);
    const line = formatExecutionFinishLine("job-1", report);
    assert.ok(line.includes(code));
    assert.doesNotMatch(line, /private detail/);
  }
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

test("unqualified revocation refuses explicitly before any send", async () => {
  const outcome = await executeJob({ job: { action: "revoke-from-issuer", mode: "real", jobId: "job-1", claimId: "claim-1" }, jobId: "job-1", claimId: "claim-1", executionContext: { execution: { dryRun: false } }, policyEngine: {}, client: {} });
  assert.equal(outcome.status, "blocked");
  assert.deepEqual(outcome.issuerRevocationResult, { outcome: "refused" });
});

test("unqualified issuer revocation check fails without a status", async () => {
  const outcome = await executeJob({ job: { action: "verify-issuer-revocation", mode: "real", jobId: "job-2", claimId: "claim-2" }, jobId: "job-2", claimId: "claim-2", executionContext: { execution: { dryRun: false } }, policyEngine: {}, client: {} });
  assert.equal(outcome.status, "failed");
  assert.match(outcome.errorMessage, /not qualified/);
  assert.equal("issuerRevocationStatus" in outcome, false);
});

test("lease loss keeps a finished revocation and never reports a bare abort for it", () => {
  const { completedJobLeaseLossOutcome } = require("../index");
  const abort = { status: "blocked", errorMessage: "lease lost" };
  const accepted = { status: "succeeded", issuerRevocationResult: { outcome: "ca_accepted" } };
  assert.equal(completedJobLeaseLossOutcome({ action: "revoke-from-issuer" }, accepted, abort), accepted);
  const unknown = completedJobLeaseLossOutcome({ action: "revoke-from-issuer" }, { status: "succeeded" }, abort);
  assert.equal(unknown.status, "orphaned_unknown_effect");
  assert.deepEqual(unknown.issuerRevocationResult, { outcome: "outcome_unknown" });
  const check = completedJobLeaseLossOutcome({ action: "verify-issuer-revocation" }, { status: "succeeded", issuerRevocationStatus: { verdict: "good" } }, abort);
  assert.equal(check.status, "failed");
  assert.equal("issuerRevocationStatus" in check, false);
  assert.equal(completedJobLeaseLossOutcome({ action: "renew" }, { status: "succeeded" }, abort), abort);
});

test("durable outbox replays issuerRevocationStatus unchanged", async () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const path = require("node:path");
  const { enqueueOutboxEntry, transmitOutboxEntry } = require("../outbox");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "outbox-status-"));
  try {
    const status = { certificateSha256: "a".repeat(64), issuerSha256: "b".repeat(64), verdict: "good", chainStatus: "valid", checkedAt: "2030-01-01T00:00:00.000Z", validUntil: "2030-01-02T00:00:00.000Z" };
    const entry = enqueueOutboxEntry(dir, { result: { jobId: "job-3", attemptId: "00000000-0000-4000-8000-000000000003", status: "succeeded", issuerRevocationStatus: status }, evidence: [] });
    let sent = null;
    await transmitOutboxEntry(entry, { reportEvidence: async () => {}, reportResult: async (result) => { sent = result; } });
    assert.deepEqual(sent.issuerRevocationStatus, status);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
