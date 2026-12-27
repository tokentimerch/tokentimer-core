"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { createWorkspace, pool, query } = require("./issuer-revocation-fixture");
const { ensureActiveSigningKey } = require("../../apps/api/services/certops/jobSigning");
const { cancelCertificateJob } = require("../../apps/api/services/certops/jobCancellation");

const { fenceAgentInFlightWork, retireAgent } = require("../../apps/api/services/certops/agentRegistry");
const { validateSignedJob } = require("../../packages/contracts/certops/validate-signed-job.cjs");

const DAY = 86400000;
// The lease ends while the agent is down, then the maintenance worker looks.
async function reapLease(f, jobId) {
  const { reapExpiredLeases } = await import("../../apps/worker/src/certops-worker.js");
  await query("UPDATE certops_agents SET last_seen_at = NOW() - INTERVAL '2 days' WHERE id = $1", [f.agentRowId]);
  await query("UPDATE certificate_jobs SET lease_expires_at = NOW() - INTERVAL '1 day' WHERE id = $1", [jobId]);
  const client = await pool.connect();
  try { await reapExpiredLeases({ client }); } finally { client.release(); }
}
const verification = async id => (await query("SELECT * FROM certops_issuer_revocation_verifications WHERE job_id = $1", [id]))[0];
const due = id => query("UPDATE certops_issuer_revocation_verifications SET next_check_at = NOW() WHERE job_id = $1", [id]);
const count = async (f, operation) => (await query("SELECT count(*)::int AS n FROM certificate_jobs WHERE workspace_id = $1 AND operation = $2", [f.workspaceId, operation]))[0].n;
const only = async f => (await f.read()).requests[0];

before(() => ensureActiveSigningKey());
after(() => pool.end());

test("an accepted request is confirmed only by revoked evidence, even after a replacement", async () => {
  const f = await createWorkspace({ approval: true });
  const jobId = await f.finish("ca_accepted", "succeeded");
  let state = await verification(jobId);
  assert.deepEqual([state.basis, state.state], ["accepted", "checking"]);
  assert.ok(state.deadline_at - state.started_at <= 7 * DAY && state.deadline_at > state.started_at);
  let shown = await only(f);
  assert.deepEqual([shown.request.state, shown.caResponse.state, shown.confirmation.state], ["done", "accepted", "checking"]);
  // A revocation deploys nothing, so it is not reported as an unproven renewal.
  assert.deepEqual(await query("SELECT reconciliation_reason FROM managed_certificates WHERE id = $1", [f.registrationId]), [{ reconciliation_reason: null }]);
  assert.deepEqual(await query("SELECT action FROM audit_events WHERE workspace_id = $1 AND action LIKE '%UNRECONCILED'", [f.workspaceId]), []);

  await f.sweep();
  assert.equal(await count(f, "verify-issuer-revocation"), 0);
  await f.replace();
  await query("UPDATE certops_management_periods SET ended_at = NOW() WHERE managed_certificate_id = $1", [f.registrationId]);
  await due(jobId);
  await f.sweep();
  assert.equal(await count(f, "verify-issuer-revocation"), 1);
  assert.equal((await only(f)).confirmation.checkInProgress, true);
  assert.equal((await f.check(jobId)).created, false);
  const signed = await f.observe({ verdict: "good" });
  assert.deepEqual(validateSignedJob(signed).valid, true);
  assert.deepEqual([signed.payload.issuerRevocationCheck.certificateSha256, signed.payload.issuerRevocationCheck.requestJobId], [f.fingerprint, jobId]);
  assert.equal((await verification(jobId)).state, "checking");

  assert.equal((await f.check(jobId)).created, true);
  await f.observe();
  state = await verification(jobId);
  assert.deepEqual([state.state, state.next_check_at, state.confirmed_verdict], ["confirmed", null, "revoked"]);
  shown = await only(f);
  assert.deepEqual([shown.replaced, shown.confirmation.state, shown.confirmation.lastObservation.verdict, shown.actions.checkNow],
    [true, "confirmed", "revoked", false]);
  assert.equal(shown.certificate.fingerprintSha256, f.fingerprint);
  await assert.rejects(f.check(jobId), { code: "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE" });
});

test("evidence that is stale, future, untrusted, incomplete or about the issuer never confirms", async () => {
  const f = await createWorkspace({ approval: false });
  const jobId = await f.finish("ca_accepted", "succeeded");
  const at = offset => new Date(Date.now() + offset).toISOString();
  const cases = [
    [{ checkedAt: at(-7200000), validUntil: at(-3600000) }, "unknown"],
    [{ checkedAt: at(3600000), validUntil: at(7200000) }, "unknown"],
    [{ validUntil: undefined }, "unknown"],
    [{ chainStatus: "invalid" }, "unknown"],
    [{ verdict: "issuer_revoked", revokedIssuerSha256: f.issuerFingerprint }, "issuer_revoked"],
    [{ verdict: "not_configured", chainStatus: "unknown", validUntil: undefined }, "not_configured"],
  ];
  for (const [changes, verdict] of cases) {
    await f.check(jobId);
    await f.observe(changes);
    assert.equal((await only(f)).confirmation.lastObservation.verdict, verdict);
    assert.equal((await verification(jobId)).state, "checking");
  }
  // Evidence for another leaf or issuer is refused and stores nothing.
  await f.check(jobId);
  const [signed] = await f.claim();
  await f.start(signed);
  for (const changes of [{ certificateSha256: "c".repeat(64) }, { issuerSha256: "d".repeat(64) }]) {
    await assert.rejects(f.report(signed, { status: "succeeded", issuerRevocationStatus: f.status(changes) }), { code: "CERTOPS_AGENT_RESULT_STATUS_INVALID" });
  }
  await assert.rejects(f.report(signed, { status: "succeeded" }), { code: "CERTOPS_AGENT_RESULT_STATUS_INVALID" });
  const [{ n }] = await query("SELECT count(*)::int AS n FROM certops_issuer_revocation_observations WHERE request_job_id = $1", [jobId]);
  assert.equal(n, cases.length);
});

test("a failed request without a first lease confirmation was never sent", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  for (let i = 0; i < 3; i++) {
    if (i) await query("UPDATE certificate_jobs SET next_attempt_at = NOW() WHERE id = $1", [job.id]);
    assert.equal((await f.claim())[0].jobId, job.id);
    await reapLease(f, job.id);
  }
  const row = await f.job(job.id);
  assert.deepEqual([row.status, row.issuer_revocation_started_at], ["failed", null]);
  assert.equal((await only(f)).caResponse.state, "not_sent");
  assert.equal((await f.request()).created, true);
});

test("concurrent status checks share one job regardless of UUID case", async () => {
  const f = await createWorkspace();
  const jobId = await f.finish("ca_accepted", "succeeded");
  const checks = await Promise.all([f.check(jobId.toUpperCase()), f.check(jobId)]);
  assert.equal(checks[0].job.id, checks[1].job.id);
  assert.equal((await f.job(checks[0].job.id)).subject_id, jobId);
  assert.equal(await count(f, "verify-issuer-revocation"), 1);
});

test("retirement closes queued checks and requests without resending or discarding the original result", async () => {
  for (const operation of ["request", "check"]) {
    const f = await createWorkspace({ approval: false });
    const sent = operation === "check" ? await f.finish("ca_accepted", "succeeded") : null;
    const { job } = sent ? await f.check(sent) : await f.request();
    await retireAgent({ workspaceId: f.workspaceId, agentId: f.agentRowId, retiredBy: f.owner, env: f.env });
    await f.sweep();
    const shown = await only(f);
    assert.equal((await f.job(job.id)).status, "rejected");
    assert.equal(shown.confirmation.agentRetired, true);
    assert.equal(shown.confirmation.nextCheckAt, null);
    assert.equal(shown.confirmation.checkInProgress, false);
    assert.equal(shown.actions.checkNow, false);
    assert.equal(shown.caResponse.state, sent ? "accepted" : "none");
    if (!sent) assert.equal(shown.request.state, "cancelled");
  }
});

test("a lost reply is checked and never sent again", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  const [signed] = await f.claim();
  await f.start(signed);
  await reapLease(f, job.id);
  assert.equal((await f.job(job.id)).needs_operator_reconciliation, true);
  await assert.rejects(f.report(signed, { status: "succeeded", issuerRevocationResult: { outcome: "ca_accepted" } }),
    { code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH" });
  assert.equal((await only(f)).caResponse.state, "no_reply");
  assert.deepEqual((await f.read()).eligibility.reasons.map(reason => reason.code), ["request_exists"]);
  await assert.rejects(f.request(), { constraint: "uq_certops_issuer_revocation_leaf" });
  assert.equal((await f.sweep()).adopted >= 1, true);
  assert.equal((await verification(job.id)).basis, "unknown");
  await due(job.id);
  await f.sweep();
  await f.sweep();
  assert.deepEqual([await count(f, "revoke-from-issuer"), await count(f, "verify-issuer-revocation")], [1, 1]);
  await f.observe();
  const row = await f.job(job.id);
  assert.deepEqual([row.status, row.needs_operator_reconciliation], ["orphaned_unknown_effect", false]);
  assert.equal((await verification(job.id)).state, "confirmed");
});

test("a request cancelled after it started is checked too", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  const [signed] = await f.claim();
  await f.start(signed);
  await cancelCertificateJob({ client: pool, workspaceId: f.workspaceId, jobId: job.id, actorUserId: f.owner });
  await f.sweep();
  assert.equal((await verification(job.id)).basis, "unknown");
  await f.check(job.id);
  const [check] = await f.claim();
  await f.start(check);
  // A status check only reads, so cancelling it leaves nothing to reconcile.
  assert.deepEqual(await cancelCertificateJob({ client: pool, workspaceId: f.workspaceId, jobId: check.jobId, actorUserId: f.owner }),
    { jobId: check.jobId, status: "cancelled", needsOperatorReconciliation: false });
});

test("a status check that loses its agent ends without anything to reconcile", async () => {
  const f = await createWorkspace({ approval: false });
  const jobId = await f.finish("ca_accepted", "succeeded");
  const end = async (stop) => {
    await f.check(jobId);
    const [signed] = await f.claim();
    await f.start(signed);
    await stop(signed.jobId);
    const row = await f.job(signed.jobId);
    return [row.status, row.needs_operator_reconciliation];
  };
  assert.deepEqual(await end(id => reapLease(f, id)), ["failed", false]);
  assert.deepEqual(await end(() => fenceAgentInFlightWork({ client: pool, agentId: f.agentRowId })), ["cancelled", false]);
  assert.equal((await verification(jobId)).state, "checking");
});

test("the status observed instead of a second send belongs to the request", async () => {
  const f = await createWorkspace({ approval: false });
  const jobId = await f.finish("status_only", "orphaned_unknown_effect", { issuerRevocationStatus: f.status() });
  assert.deepEqual([(await verification(jobId)).state, (await verification(jobId)).basis], ["confirmed", "unknown"]);
  assert.equal((await f.job(jobId)).needs_operator_reconciliation, false);
});

test("the deadline stops automatic checks, and a later proof still counts", async () => {
  const f = await createWorkspace({ approval: false });
  const jobId = await f.finish("outcome_unknown", "orphaned_unknown_effect");
  await due(jobId);
  await f.sweep();
  await f.observe({ verdict: "good" });
  const [{ next }] = await query("SELECT next_check_at - started_at = INTERVAL '30 minutes' AS next FROM certops_issuer_revocation_verifications WHERE job_id = $1", [jobId]);
  assert.equal(next, true);
  // The deadline is immutable, so move the clock of the row instead.
  await query("ALTER TABLE certops_issuer_revocation_verifications DISABLE TRIGGER USER");
  await query("UPDATE certops_issuer_revocation_verifications SET started_at = NOW() - INTERVAL '8 days', deadline_at = NOW() - INTERVAL '1 day', next_check_at = NOW() WHERE job_id = $1", [jobId]);
  await query("ALTER TABLE certops_issuer_revocation_verifications ENABLE TRIGGER USER");
  await f.sweep();
  const shown = await only(f);
  assert.deepEqual([shown.confirmation.state, shown.confirmation.nextCheckAt, shown.actions.checkNow], ["deadline_passed", null, true]);
  assert.equal(await count(f, "verify-issuer-revocation"), 1);
  await f.check(jobId);
  await f.observe();
  assert.equal((await only(f)).confirmation.state, "confirmed");
});

test("automatic checks slow down and never pass the deadline", async () => {
  const f = await createWorkspace({ approval: false });
  const jobId = await f.finish("ca_accepted", "succeeded");
  const steps = [["10 minutes", "started_at + INTERVAL '30 minutes'"], ["1 hour", "started_at + INTERVAL '2 hours'"],
    ["3 hours", "started_at + INTERVAL '15 hours'"], ["6 days 20 hours", "deadline_at"]];
  for (const [elapsed, expected] of steps) {
    await query("ALTER TABLE certops_issuer_revocation_verifications DISABLE TRIGGER USER");
    await query(`UPDATE certops_issuer_revocation_verifications SET started_at = NOW() - $2::interval,
      deadline_at = NOW() - $2::interval + INTERVAL '7 days', next_check_at = NOW() WHERE job_id = $1`, [jobId, elapsed]);
    await query("ALTER TABLE certops_issuer_revocation_verifications ENABLE TRIGGER USER");
    await f.sweep();
    const [{ drift }] = await query(`SELECT ABS(EXTRACT(EPOCH FROM next_check_at - (${expected})))::float AS drift
      FROM certops_issuer_revocation_verifications WHERE job_id = $1`, [jobId]);
    assert.ok(drift < 60, `${elapsed}: ${drift} s from ${expected}`);
    // Checks stop at the deadline, so that moment is not announced as a check.
    assert.equal((await f.read()).requests[0].confirmation.nextCheckAt === null, expected === "deadline_at");
  }
});

test("a request that cannot be checked does not hold back the others", async () => {
  const broken = await createWorkspace({ approval: false }), healthy = await createWorkspace({ approval: false });
  const ids = [await broken.finish("ca_accepted", "succeeded"), await healthy.finish("ca_accepted", "succeeded")];
  const checks = async id => (await query("SELECT COUNT(*)::int AS n FROM certificate_jobs WHERE subject_id = $1 AND operation = 'verify-issuer-revocation'", [id]))[0].n;
  await query(`UPDATE certops_issuer_revocation_verifications SET next_check_at = NOW() - CASE job_id WHEN $1 THEN INTERVAL '2 minutes' ELSE INTERVAL '1 minute' END
    WHERE job_id = ANY($2::uuid[])`, [ids[0], ids]);
  await query(`CREATE FUNCTION refuse_test_check() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$`);
  await query(`CREATE TRIGGER refuse_test_check BEFORE INSERT ON certificate_jobs FOR EACH ROW WHEN (NEW.subject_id = '${ids[0]}') EXECUTE FUNCTION refuse_test_check()`);
  try {
    await assert.rejects(healthy.sweep(), /refused by the test/);
  } finally {
    await query("DROP TRIGGER refuse_test_check ON certificate_jobs");
    await query("DROP FUNCTION refuse_test_check()");
  }
  assert.deepEqual([await checks(ids[0]), await checks(ids[1])], [0, 1]);
});

test("the CA response exposes only known refusal codes for the reported outcome", async () => {
  const f = await createWorkspace({ approval: false });
  for (const [outcome, errorMessage, expected] of [
    ["refused", "issuer_origin_denied", "issuer_origin_denied"],
    ["refused", "issuer_account_unavailable", "issuer_account_unavailable"],
    ["pre_send_failure", "issuer_ca_unreachable", "issuer_ca_unreachable"],
    ["ca_rejected", "issuer_ca_rejected", "issuer_ca_rejected"],
    ["ca_rejected", "issuer_origin_denied", null],
    ["refused", "issuer_ca_unreachable", null],
    ["pre_send_failure", "account directory /private/example", null],
  ]) {
    await f.finish(outcome, "blocked", { errorMessage });
    const shown = await only(f);
    assert.equal(shown.caResponse.reasonCode, expected);
    assert.doesNotMatch(JSON.stringify(shown), /private\/example/);
  }
});

test("a CA rejection and a proven non-send allow one new request", async () => {
  const f = await createWorkspace({ approval: false });
  const rejected = await f.finish("ca_rejected", "blocked");
  assert.deepEqual([(await f.job(rejected)).issuer_revocation_release, await verification(rejected)], ["ca_rejected", undefined]);
  assert.equal((await f.read()).eligibility.eligible, true);
  const unsent = await f.finish("pre_send_failure", "blocked");
  assert.equal((await f.job(unsent)).issuer_revocation_release, "not_sent");
  const sent = await f.finish("ca_accepted", "succeeded");
  await assert.rejects(f.request(), { constraint: "uq_certops_issuer_revocation_leaf" });
  assert.deepEqual((await f.read()).requests.map(row => row.caResponse.state), ["accepted", "not_sent", "rejected"]);
  assert.ok(await verification(sent));
});

test("a result without an outcome after the start counts as a lost reply", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  const [signed] = await f.claim();
  await f.start(signed);
  for (const body of [{ status: "succeeded" }, { status: "failed", issuerRevocationResult: { outcome: "refused" } },
    { status: "succeeded", issuerRevocationResult: { outcome: "ca_accepted" }, issuerRevocationStatus: f.status() }]) {
    await assert.rejects(f.report(signed, body), { code: "CERTOPS_AGENT_RESULT_STATUS_INVALID" });
  }
  await f.report(signed, { status: "failed" });
  assert.equal((await verification(job.id)).basis, "unknown");
  await assert.rejects(f.request(), { constraint: "uq_certops_issuer_revocation_leaf" });
});

test("checks wait while the workspace is paused and stop with a retired agent", async () => {
  const f = await createWorkspace({ approval: false });
  const jobId = await f.finish("ca_accepted", "succeeded");
  await due(jobId);
  await query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [f.workspaceId]);
  await f.sweep();
  assert.equal(await count(f, "verify-issuer-revocation"), 0);
  await query("UPDATE workspaces SET certops_paused = FALSE WHERE id = $1", [f.workspaceId]);
  await f.retireAgent();
  await f.sweep();
  assert.equal(await count(f, "verify-issuer-revocation"), 0);
  assert.equal((await verification(jobId)).state, "checking");
  assert.equal((await only(f)).actions.checkNow, false);
  await assert.rejects(f.check(jobId), { code: "CERTOPS_ISSUER_REVOCATION_CHECK_UNAVAILABLE" });
});
