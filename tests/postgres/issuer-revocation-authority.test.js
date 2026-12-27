"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { createRequire } = require("node:module");
const supertest = require("supertest");
const { createWorkspace, pool, query } = require("./issuer-revocation-fixture");
const { createCertOpsExecutorRouter } = require("../../apps/api/routes/certops-executor");
const { requireAuth } = require("../../apps/api/middleware/auth");
const { loadWorkspace, requireWorkspaceMembership } = require("../../apps/api/services/rbac");
const { createApiToken } = require("../../apps/api/services/certops/apiTokens");
const { auditMetadataForViewer } = require("../../apps/api/services/certops/viewerVisibility");
const { rejectJob } = require("../../apps/api/services/certops/jobApprovals");
const { cancelCertificateJob } = require("../../apps/api/services/certops/jobCancellation");
const { ensureActiveSigningKey } = require("../../apps/api/services/certops/jobSigning");
const { requestIssuerRevocation } = require("../../apps/api/services/certops/issuerRevocationJobs");

const apiRequire = createRequire(require.resolve("../../apps/api/routes/certops-executor"));
const CLEARED = "CERTOPS_ISSUER_REVOCATION_CONFIRMATION_CLEARED";
const reviews = jobId => query(`SELECT sequence, requires_independent_approval AS independent, approved_by_user_id AS approver, cleared_reason AS cleared
  FROM certops_issuer_revocation_reviews WHERE job_id = $1 ORDER BY sequence`, [jobId]);
const only = async f => (await f.read()).requests[0];

before(() => ensureActiveSigningKey());
after(() => pool.end());

test("with Job approval off the confirmed request is dispatched without an approver", async () => {
  const f = await createWorkspace({ approval: false });
  const before = await f.read();
  assert.deepEqual(before.eligibility, { eligible: true, approvalRequired: false, reasons: [] });
  assert.equal(before.certificate.directoryOrigin, "https://ca.example");
  const { job } = await f.request();
  assert.equal(job.status, "pending");
  assert.deepEqual(await reviews(job.id), [{ sequence: 1, independent: false, approver: null, cleared: null }]);
  assert.equal((await only(f)).approval.state, "not_required");
  const [signed] = await f.claim();
  assert.equal(signed.payload.issuerRevocation.certificateSha256, f.fingerprint);
  assert.equal(signed.payload.issuerRevocationReceiptJobId, undefined);
});

test("Job approval on requires a different manager even when solo confirmation is enabled", async () => {
  const f = await createWorkspace();
  f.env.CERTOPS_DISABLE_JOB_APPROVALS = "true";
  const { job } = await f.request();
  assert.equal(job.status, "pending_approval");
  assert.equal((await f.read()).eligibility.approvalRequired, true);
  await assert.rejects(f.approve(job.id, f.requester), { code: "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN" });
  assert.deepEqual(await f.claim(), []);
  await f.approve(job.id);
  assert.equal((await f.claim())[0].jobId, job.id);
});

test("unknown certificates return 404 and a missing receipt never prompts setup", async () => {
  const f = await createWorkspace({ receipt: false });
  const [missing] = (await f.read()).eligibility.reasons;
  assert.equal(missing.code, "receipt_missing");
  assert.match(missing.message, /packaged agent/i);
  assert.doesNotMatch(missing.message, /map the account/i);
  await assert.rejects(f.request(), { statusCode: 409 });
  for (const registrationId of [randomUUID(), (await createWorkspace()).registrationId]) {
    await assert.rejects(requestIssuerRevocation({
      workspaceId: f.workspaceId, registrationId, userId: f.requester, env: f.env,
      body: { confirmed: true, expectedFingerprintSha256: f.fingerprint, reason: 1, idempotencyKey: randomUUID() },
    }), { statusCode: 404, code: "CERTOPS_CERTIFICATE_NOT_FOUND" });
  }
});

test("switching Job approval on, off or back clears the confirmation and its approval", async () => {
  const f = await createWorkspace({ approval: true });
  const { job } = await f.request();
  await f.approve(job.id);
  await f.setApproval(false);
  await f.setApproval(true);
  // Shown at once, before the agent or the maintenance worker looks at it.
  let shown = await only(f);
  assert.equal(shown.request.state, "cleared");
  assert.equal(shown.approval.state, "cleared");
  assert.equal(shown.actions.reconfirm, true);
  assert.equal((await f.read(f.approver)).requests[0].actions.reconfirm, false);

  assert.deepEqual(await f.claim(), []);
  let row = await f.job(job.id);
  assert.deepEqual([row.status, row.error_code, row.approved_at], ["pending_approval", CLEARED, null]);
  assert.deepEqual(await reviews(job.id), [{ sequence: 1, independent: true, approver: f.approver, cleared: "workspace_policy_changed" }]);
  // The cleared request can be neither approved nor dispatched.
  await assert.rejects(f.approve(job.id), { code: CLEARED });
  assert.deepEqual(await f.claim(), []);
  await assert.rejects(f.confirm(job.id, f.approver), { code: "INSUFFICIENT_ROLE" });

  assert.equal((await f.confirm(job.id)).status, "pending_approval");
  assert.deepEqual(await f.claim(), []);
  await f.approve(job.id);
  shown = await only(f);
  assert.deepEqual([shown.request.state, shown.approval.state, shown.approval.by], ["waiting", "approved", "Approver"]);

  // Turning the setting off changes the kind of confirmation that is needed.
  await f.setApproval(false);
  assert.deepEqual(await f.claim(), []);
  assert.equal((await reviews(job.id)).at(-1).cleared, "approval_setting_changed");
  assert.equal((await f.confirm(job.id)).status, "pending");
  row = await f.job(job.id);
  assert.deepEqual([row.error_code, row.approved_by_user_id], [null, null]);
  assert.equal((await f.claim()).length, 1);
});

test("a lost role clears the request, whether the requester or the approver lost it", async () => {
  const f = await createWorkspace({ approval: true });
  const { job } = await f.request();
  await f.approve(job.id);
  await f.setRole(f.approver, "viewer");
  assert.deepEqual(await f.claim(), []);
  assert.equal((await reviews(job.id))[0].cleared, "permission_changed");
  await f.setRole(f.approver, "workspace_manager");
  await f.confirm(job.id);
  await assert.rejects(f.approve(job.id, f.requester), { code: "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN" });
  await f.setRole(f.requester, "viewer");
  await assert.rejects(f.approve(job.id), { code: CLEARED });
  await assert.rejects(f.confirm(job.id), { code: "INSUFFICIENT_ROLE" });
  // The worker clears it even when no agent asks for work.
  assert.equal((await f.sweep()).cleared >= 1, true);
  assert.deepEqual((await reviews(job.id)).map(row => row.cleared), ["permission_changed", "permission_changed"]);
  const [{ n }] = await query("SELECT count(*)::int AS n FROM certificate_job_log WHERE job_id = $1 AND event_type = 'approval.invalidated'", [job.id]);
  assert.equal(n, 2);
});

test("an identical request is replayed after a policy change and a second one is refused", async () => {
  const f = await createWorkspace({ approval: true });
  const body = { idempotencyKey: "6f1c1d0e-8f0b-4c5e-9d53-1f2a3b4c5d6e" };
  const first = await f.request(body);
  await f.setApproval(false);
  const replay = await f.request(body);
  assert.deepEqual([replay.created, replay.job.id], [false, first.job.id]);
  assert.equal((await reviews(first.job.id)).length, 1);
  await assert.rejects(f.request(), { constraint: "uq_certops_issuer_revocation_leaf" });
  await assert.rejects(f.request({ expectedFingerprintSha256: "c".repeat(64) }), { code: "CERTOPS_ISSUER_REVOCATION_INELIGIBLE" });
  assert.deepEqual((await f.read()).eligibility.reasons.map(reason => reason.code), ["request_exists"]);
  assert.deepEqual((await f.read(f.owner)).requests[0].actions, { reconfirm: false, cancel: true, checkNow: false });
});

test("simultaneous requests for one certificate create a single job", async () => {
  const f = await createWorkspace({ approval: false });
  const results = await Promise.allSettled([f.requester, f.approver, f.requester, f.approver].map(userId => f.request({}, userId)));
  assert.equal(results.filter(({ status }) => status === "fulfilled").length, 1);
  for (const { reason } of results.filter(({ status }) => status === "rejected")) assert.equal(reason.constraint, "uq_certops_issuer_revocation_leaf", reason.message);
  const [{ total }] = await query("SELECT COUNT(*)::int AS total FROM certificate_jobs WHERE workspace_id = $1 AND operation = 'revoke-from-issuer'", [f.workspaceId]);
  assert.equal(total, 1);
  assert.equal((await f.claim()).length, 1);
});

test("a renewal holding the agent can still update its certificate when a revocation is requested", async () => {
  const f = await createWorkspace();
  const renewal = await pool.connect();
  let request;
  try {
    await renewal.query("BEGIN");
    await renewal.query("SELECT id FROM certops_agents WHERE id = $1 FOR UPDATE", [f.agentRowId]);
    request = f.request();
    // Wait until the request is actually queued on this session, then check the inverse lock without deadlocking.
    for (let i = 0; ; i++) {
      const { rows } = await renewal.query("SELECT 1 FROM pg_stat_activity WHERE pg_backend_pid() = ANY(pg_blocking_pids(pid))");
      if (rows.length) break;
      assert.ok(i < 200, "the request did not wait for the agent");
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    await renewal.query("SELECT id FROM managed_certificates WHERE id = $1 FOR UPDATE NOWAIT", [f.registrationId]);
  } finally {
    await renewal.query("ROLLBACK");
    renewal.release();
    if (request) await request;
  }
});

test("a replaced certificate ends an unapproved request even without any agent polling", async () => {
  const f = await createWorkspace();
  const { job } = await f.request();
  await f.replace();
  await Promise.all([f.sweep(), f.sweep()]);
  const row = await f.job(job.id);
  assert.deepEqual([row.status, row.error_code, row.issuer_revocation_started_at],
    ["rejected", "CERTOPS_ISSUER_REVOCATION_TARGET_CHANGED", null]);
  assert.equal((await only(f)).approval.state, "not_given");
  const [{ n }] = await query("SELECT COUNT(*)::int AS n FROM certificate_job_log WHERE job_id = $1 AND event_type = 'job.rejected'", [job.id]);
  assert.equal(n, 1);
  await assert.rejects(f.approve(job.id), { code: "CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL" });
});

test("a busy row leaves the request untouched, a replaced certificate ends it unsent", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT 1 FROM managed_certificates WHERE id = $1 FOR UPDATE", [f.registrationId]);
    assert.deepEqual(await f.claim(), []);
    await client.query("ROLLBACK");
  } finally { client.release(); }
  assert.equal((await f.job(job.id)).status, "pending");
  assert.equal((await reviews(job.id))[0].cleared, null);

  await f.replace();
  assert.deepEqual(await f.claim(), []);
  const row = await f.job(job.id);
  assert.deepEqual([row.status, row.error_code, row.issuer_revocation_started_at], ["rejected", "CERTOPS_ISSUER_REVOCATION_TARGET_CHANGED", null]);
  const shown = await only(f);
  assert.deepEqual([shown.request.state, shown.caResponse.state, shown.replaced], ["cancelled", "none", true]);
  assert.match(shown.request.clearedMessage, /Nothing was sent to the CA/);
});

test("a short lock while the agent confirms its claim does not end the request", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  const [signed] = await f.claim();
  for (const [table, id] of [["workspaces", f.workspaceId], ["managed_certificates", f.registrationId]]) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(`SELECT 1 FROM ${table} WHERE id = $1 FOR UPDATE`, [id]);
      const started = f.start(signed);
      await new Promise(resolve => setTimeout(resolve, 150));
      await client.query("ROLLBACK");
      await started;
    } finally { client.release(); }
  }
  assert.ok((await f.job(job.id)).issuer_revocation_started_at);
});

test("a policy change after the claim stops the agent before it sends", async () => {
  const f = await createWorkspace({ approval: false });
  const { job } = await f.request();
  const [signed] = await f.claim();
  await f.setApproval(true);
  await assert.rejects(f.start(signed), { code: "CERTOPS_AGENT_LEASE_INVALID" });
  await f.report(signed, { status: "blocked", issuerRevocationResult: { outcome: "refused" } });
  const row = await f.job(job.id);
  assert.deepEqual([row.status, row.issuer_revocation_release, row.issuer_revocation_started_at], ["blocked", "not_sent", null]);
  assert.equal((await only(f)).caResponse.state, "not_sent");
  assert.equal((await f.request()).created, true);
});

test("the reasons follow the paused workspace, the viewer role and the agent", async () => {
  const f = await createWorkspace({ approval: false });
  const codes = async viewer => (await f.read(viewer)).eligibility.reasons.map(reason => reason.code);
  await query("UPDATE certops_agents SET declared_capabilities = '[]' WHERE id = $1", [f.agentRowId]);
  assert.deepEqual(await codes(null), ["role_required", "agent_capability_missing"]);
  await f.retireAgent();
  assert.deepEqual(await codes(), ["agent_unavailable"]);
  await query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [f.workspaceId]);
  await f.replace();
  assert.deepEqual(await codes(), ["workspace_paused", "receipt_missing"]);
  assert.equal((await f.read()).certificate, null);
});

test("a request refused by the approver or cancelled before approval does not wait for one", async () => {
  const f = await createWorkspace({ approval: true });
  const refused = await f.request();
  await rejectJob({ workspaceId: f.workspaceId, jobId: refused.job.id, approverUserId: f.approver, env: f.env });
  assert.deepEqual([(await only(f)).request.state, (await only(f)).approval.state], ["cancelled", "rejected"]);
  const { job } = await f.request();
  assert.equal((await only(f)).approval.state, "pending");
  await cancelCertificateJob({ client: pool, workspaceId: f.workspaceId, jobId: job.id, actorUserId: f.owner });
  const shown = await only(f);
  assert.deepEqual([shown.request.state, shown.approval.state, shown.request.clearedMessage], ["cancelled", "not_given", null]);
});

test("an executor token cannot move a revocation or its status check", async () => {
  const f = await createWorkspace({ approval: false });
  const { plaintextToken } = await createApiToken({ workspaceId: f.workspaceId, name: "Executor", createdBy: f.owner,
    scopes: ["certops:events:write"], expiresAt: new Date(Date.now() + 3600000) });
  const app = apiRequire("express")();
  app.use(apiRequire("express").json(), createCertOpsExecutorRouter());
  const refused = async jobId => {
    const before = (await f.job(jobId)).status;
    for (const [eventType, status] of [["job.started", "running"], ["job.progress", "running"], ["job.completed", "succeeded"]]) {
      const response = await supertest(app).post(`/api/v1/certops/jobs/${jobId}/events`).set("Authorization", `Bearer ${plaintextToken}`)
        .send({ schemaVersion: 1, eventId: randomUUID(), eventType, status, occurredAt: new Date().toISOString(), message: "executor" });
      assert.deepEqual([response.status, response.body.code], [409, "CERTOPS_EXECUTOR_JOB_AGENT_CLAIMED"], eventType);
    }
    assert.equal((await f.job(jobId)).status, before);
  };
  const { job } = await f.request();
  await refused(job.id);
  const [signed] = await f.claim();
  await f.start(signed);
  await f.report(signed, { status: "succeeded", issuerRevocationResult: { outcome: "ca_accepted" } });
  await refused((await f.check(job.id)).job.id);
  await f.observe();
  assert.equal((await only(f)).confirmation.state, "confirmed");
});

test("a viewer follows a revocation without server names, managers see them", async t => {
  const names = { agent: "edge-agent-private", host: "web-host-private", reference: "/srv/private/app.pem", detail: "private check detail",
    ca: "ca.example" };
  const settings = { TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted", CERTOPS_ENABLED: "true" };
  const saved = Object.fromEntries(Object.keys(settings).map(key => [key, process.env[key]]));
  Object.assign(process.env, settings);
  t.after(() => Object.entries(saved).forEach(([key, value]) => {
    if (value === undefined) delete process.env[key]; else process.env[key] = value;
  }));

  const f = await createWorkspace({ approval: false });
  await query("UPDATE certops_agents SET agent_id = $2 WHERE id = $1", [f.agentRowId, names.agent]);
  f.agent.agentId = names.agent;
  const [target] = await query(`INSERT INTO certificate_targets(workspace_id, name, hostname, target_type, deployment_reference)
    VALUES ($1, $2, $2, 'host', $3) RETURNING id`, [f.workspaceId, names.host, names.reference]);
  await query(`INSERT INTO certificate_instances(workspace_id, managed_certificate_id, target_id, deployment_reference, observed_fingerprint_sha256, observed_at)
    VALUES ($1, $2, $3, $4, $5, NOW())`, [f.workspaceId, f.registrationId, target.id, names.reference, f.fingerprint]);
  const jobId = await f.finish("ca_accepted", "succeeded");
  const checkId = (await f.check(jobId)).job.id;
  await f.observe({ verdict: "good", detail: names.detail });
  await f.check(jobId);
  await f.observe({ detail: names.detail });
  await f.setRole(f.approver, "viewer");

  const app = apiRequire("express")();
  app.use((req, _res, next) => {
    req.user = { id: Number(req.get("X-Test-Session")), auth_method: "local" };
    req.isAuthenticated = () => true;
    next();
  });
  app.use("/api/v1/workspaces/:id", requireAuth, loadWorkspace, requireWorkspaceMembership);
  app.use(require("../../apps/api/routes/certops"));
  const get = async (userId, path) => {
    const response = await supertest(app).get(`/api/v1/workspaces/${f.workspaceId}/certops/${path}`).set("X-Test-Session", String(userId));
    assert.equal(response.status, 200, `${path}: ${JSON.stringify(response.body)}`);
    return response.body;
  };
  const revocation = `certificates/${f.registrationId}/issuer-revocation`;

  for (const manager of [f.owner, f.requester]) {
    const full = await get(manager, revocation);
    assert.equal(full.certificate.agentName, names.agent);
    assert.deepEqual(full.deployments.items.map(item => item.label), [names.host]);
    assert.equal(full.requests[0].confirmation.lastObservation.detail, names.detail);
    assert.equal(full.certificate.directoryOrigin, "https://ca.example");
    assert.equal("topologyRedacted" in full, false);
    const { job } = await get(manager, `jobs/${jobId}`);
    assert.deepEqual([job.payload.issuerRevocation.agentId, job.payload.issuerRevocation.directoryUrl, "topologyRedacted" in job],
      [names.agent, "https://ca.example/directory", false]);
    assert.match(JSON.stringify(await get(manager, `jobs/${jobId}/log`)), /edge-agent-private/);
  }

  const view = await get(f.approver, revocation);
  assert.deepEqual(view.deployments, { items: [], total: 1 });
  assert.equal(view.certificate.fingerprintSha256, f.fingerprint);
  assert.deepEqual([view.certificate.directoryOrigin, view.certificate.agentName, view.topologyRedacted], [null, null, true]);
  const [followed] = view.requests;
  assert.deepEqual([followed.jobId, followed.request.state, followed.request.by, followed.caResponse.state, followed.confirmation.state,
    followed.confirmation.lastObservation.verdict], [jobId, "done", "Requester", "accepted", "confirmed", "revoked"]);
  assert.deepEqual(followed.actions, { reconfirm: false, cancel: false, checkNow: false });
  const { job } = await get(f.approver, `jobs/${jobId}`);
  assert.deepEqual(job.payload, { mode: "real",
    issuerRevocation: { certificateSha256: f.fingerprint, issuerSha256: f.issuerFingerprint, reason: 1 } });
  assert.deepEqual([job.status, job.errorCode, job.resultMetadata, job.topologyRedacted],
    ["succeeded", null, { issuerRevocationSubmissionOutcome: "ca_accepted" }, true]);
  const { items: log } = await get(f.approver, `jobs/${jobId}/log`);
  const confirmed = log.find(entry => entry.eventType === "evidence.attached");
  assert.equal(confirmed.message, "Signed CA status evidence confirms that the certificate is revoked.");
  assert.deepEqual(Object.keys(confirmed.metadata).sort(), ["checkedAt", "observationId", "sourceJobId"]);
  for (const path of [revocation, "jobs", ...[jobId, checkId].flatMap(id => [`jobs/${id}`, `jobs/${id}/log`, `jobs/${id}/evidence`])]) {
    const body = JSON.stringify(await get(f.approver, path));
    for (const name of Object.values(names)) assert.equal(body.includes(name), false, `${path} shows ${name}`);
  }
  const audit = await query("SELECT action, metadata FROM audit_events WHERE workspace_id = $1 AND action LIKE 'CERTOPS_%'", [f.workspaceId]);
  assert.ok(audit.some(row => row.action === "CERTOPS_ISSUER_REVOCATION_VERIFIED"));
  for (const row of audit) {
    const seen = JSON.stringify(auditMetadataForViewer(row.metadata));
    for (const name of Object.values(names)) assert.equal(seen.includes(name), false, `${row.action} shows ${name}`);
  }
});

test("a certificate without a receipt only says so, one that is no longer managed is not active", async () => {
  const stop = f => query("UPDATE certops_management_periods SET ended_at = NOW(), ended_reason = 'stopped' WHERE managed_certificate_id = $1 AND ended_at IS NULL", [f.registrationId]);
  for (const [receipt, expected] of [[false, "receipt_missing"], [true, "certificate_not_active"]]) {
    const f = await createWorkspace({ receipt });
    await stop(f);
    assert.deepEqual((await f.read()).eligibility.reasons.map(reason => reason.code), [expected]);
  }
});
