"use strict";

// Dedicated migrated PostgreSQL only: the renewal sweep reads every workspace.
// Jobs, agent evidence, agent results and alerts go through the real services;
// only the clock is simulated, by moving completed_at into the past.
const { before, beforeEach, after, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /^acme_renewal_retry_.*test$/);
assert.equal(process.env.NODE_ENV, "test");
const { pool } = require("../../apps/api/db/database");
const { runRenewalSchedulerSweep } = require("../../apps/api/services/certops/renewalScheduler");
const { RETRY_DELAYS_HOURS } = require("../../apps/api/services/certops/renewalRetry");
const { claimJobs, ingestResult } = require("../../apps/api/services/certops/agentDispatch");
const { lockAutomaticRenewalForClaim } = require("../../apps/api/services/certops/managementClaim");
const { attachJobPendingReasons } = require("../../apps/api/services/certops/jobPendingReason");
const { cancelCertificateJob } = require("../../apps/api/services/certops/jobCancellation");
const { countInFlightRenewalJobsByCaEndpoint } = require("../../apps/api/services/certops/renewalScheduler");
const { updateRenewalProfile } = require("../../apps/api/services/certops/renewalProfileAdmin");
const { persistAgentJobEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
const { queueCertRenewalFailedAlert } = require("../../apps/api/services/certops/renewalFailureAlerts");
const { listRenewalAlertTimeline } = require("../../apps/api/services/certops/renewalAlertTimeline");
const { createAutomationToken, transaction } = require("../../apps/api/services/automationTokens");
const { createRenewPlan, submitRenewRequest } = require("../../apps/api/services/operator/renewRequests");
const { webrootRefusal } = require("../../packages/agent/src/issuers");
const { endLapsedWindows } = require("../../apps/api/services/operator/requestMaintenance");

const hex = (bytes) => crypto.randomBytes(bytes).toString("hex");
const TARGET = { type: "endpoint", reference: "host/web", certPath: "/etc/ssl/certs/app.pem", reloadService: "nginx" };
const renewalProfile = (overrides = {}) => ({
  schemaVersion: 1,
  sanPolicy: { mode: "exact", sans: ["app.example.com"], allowWildcards: false },
  keyAlgorithm: "rsa",
  keySize: 2048,
  keyRotationPolicy: { rotateOnRenew: true },
  preferredChain: null,
  ca: { endpoint: "https://acme-v02.api.letsencrypt.org/directory", accountRef: null, eabRef: null },
  acme: { kind: "certbot", commandRef: "acme-renew-default" },
  dns: { provider: "cloudflare", zone: "example.com" },
  deploymentTargets: [TARGET],
  target: TARGET,
  verification: { host: "app.example.com", port: 443, requireMatch: true },
  ...overrides,
});

let userId, workspaceId, agent, profileId, certificateId;

async function sweep(env = {}) {
  const summary = await runRenewalSchedulerSweep({
    dbPool: pool,
    env: { ...process.env, CERTOPS_ENABLED: "true", ...env },
  });
  assert.deepEqual(summary.errors, []);
  return summary;
}

async function jobs() {
  return (
    await pool.query(
      `SELECT * FROM certificate_jobs
        WHERE workspace_id=$1 AND subject_id=$2 AND operation='renew'
        ORDER BY created_at, id`,
      [workspaceId, certificateId],
    )
  ).rows;
}

async function newestJob(expectedCount) {
  const all = await jobs();
  assert.equal(all.length, expectedCount);
  return all.at(-1);
}

async function claim(job) {
  const claimId = crypto.randomUUID();
  await pool.query(
    `UPDATE certificate_jobs
        SET status='running', assigned_agent_id=$2, claimed_by_agent_id=$2, claim_id=$3,
            attempt_count=1, lease_expires_at=NOW()+INTERVAL '5 minutes', updated_at=NOW()
      WHERE id=$1`,
    [job.id, agent.id, claimId],
  );
  return claimId;
}

// The step the agent reports tells an order failure from a later one.
async function agentReports(job, { status = "failed", step = "acme", exitCode = 1, code, evidence } = {}) {
  const claimId = await claim(job);
  const deps = { assertCurrentAgentCredential: async () => {}, enforceAgentSequence: async () => {} };
  if (step) {
    await persistAgentJobEvidenceBatch({
      dbPool: pool,
      agent,
      jobId: job.id,
      claimId,
      envelope: {},
      evidenceItems: (evidence ?? [{
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        summary: `Step ${step} failed.`,
        metadata: [
          { name: "step", value: step },
          { name: "exitCode", value: exitCode },
          ...(code ? [{ name: "code", value: code }] : []),
        ],
      }]).map((item) => ({ ...item, evidenceId: `evidence:${hex(6)}` })),
      deps,
    });
  }
  await ingestResult({
    dbPool: pool,
    agent,
    body: { jobId: job.id, claimId, nonce: hex(24), status, errorMessage: "simulated" },
    deps: { ...deps, consumeNonce: async () => ({ consumed: true }) },
  });
}

async function endedHoursAgo(job, hours) {
  await pool.query(
    "UPDATE certificate_jobs SET completed_at=NOW()-make_interval(hours => $2, mins => 1) WHERE id=$1",
    [job.id, hours],
  );
}

// A CI pipeline previews and submits a renewal with its workspace token.
async function ciRenews() {
  const { token: automationToken } = await createAutomationToken({
    workspaceId, userId, options: { name: "Pipeline", scopes: ["renew"], days: 30, track: false },
  });
  const identity = await pool.query(
    `SELECT i.id FROM certops_certificate_identities i JOIN managed_certificates mc
        ON mc.workspace_id=i.workspace_id AND certops_normalize_fingerprint(mc.fingerprint_sha256)=i.fingerprint_sha256
      WHERE mc.id=$1`,
    [certificateId],
  );
  const plan = await transaction((client) =>
    createRenewPlan({ client, automationToken, identityId: identity.rows[0].id }));
  const { jobId } = await transaction((client) => submitRenewRequest({
    client, automationToken, planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID(),
  }));
  const job = (await jobs()).find((row) => row.id === jobId);
  assert.equal(job.source, "api");
  assert.match(job.idempotency_key, /^automation-renew:/);
  return job;
}

const alertFor = (job) =>
  queueCertRenewalFailedAlert({ client: pool, jobId: job.id, workspaceId });

async function failIntermediateRetry() {
  await sweep();
  const initial = await newestJob(1);
  await agentReports(initial);
  await endedHoursAgo(initial, RETRY_DELAYS_HOURS[0]);
  await sweep();
  const intermediate = await newestJob(2);
  await agentReports(intermediate);
  assert.equal((await alertFor(intermediate)).reason, "automatic_retry_scheduled");
  return intermediate;
}

// The agent asks for work through the real claim service.
async function agentPolls() {
  await pool.query(
    `UPDATE certops_agents SET platform='linux', last_seen_at=NOW(), capabilities_updated_at=NOW(),
        declared_target_selectors='["host/web","app.example.com"]', declared_command_profile_names='["acme-renew-default"]',
        supported_dns_providers='["cloudflare"]', declared_capabilities='["evidence-claim-binding-v1","acme-http01-webroot-v1"]'
      WHERE id=$1`,
    [agent.id],
  );
  const { jobs: taken } = await claimJobs({
    dbPool: pool,
    agent: { ...agent, platform: "linux", status: "active", protocolVersion: "1.0.0", agentVersion: "0.24.0" },
    body: { supportedActions: ["renew"], supportedDnsProviders: ["cloudflare"] },
    env: { ...process.env, CERTOPS_ENABLED: "true", CERTOPS_AGENT_LOG_STORAGE_ENABLED: "false" },
    deps: {
      assertCurrentAgentCredential: async () => {},
      enforceAgentSequence: async () => {},
      signJobForDispatch: async ({ job }) => ({
        ...job, nonce: hex(16), issuedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 300000).toISOString(), signingKeyId: "synthetic", signature: "synthetic",
      }),
    },
  });
  return taken.length;
}

const switchRenewal = (autoRenewEnabled) =>
  updateRenewalProfile({ dbPool: pool, workspaceId, profileId, autoRenewEnabled, actorUserId: userId });

async function waitingReason(job) {
  const [shown] = await attachJobPendingReasons({
    db: pool, workspaceId,
    jobs: [{ id: job.id, status: job.status, source: job.source, operation: job.operation, assignedAgentId: null }],
  });
  return shown.pendingReason?.code;
}

async function blockedAlerts(job) {
  const result = await pool.query(
    `SELECT metadata->>'retryBlockReason' AS reason FROM certificate_job_log
      WHERE workspace_id=$1 AND job_id=$2 AND message='Renewal alert queued'`,
    [workspaceId, job.id],
  );
  return result.rows.map((row) => row.reason);
}

describe("Automatic ACME renewal retries (real PostgreSQL)", { concurrency: false }, () => {
  before(async () => {
    userId = (
      await pool.query(
        `INSERT INTO users(email,display_name,email_verified,password_hash)
         VALUES($1,'Retry test',TRUE,'synthetic-fixture') RETURNING id`,
        [`retry-${crypto.randomUUID()}@example.test`],
      )
    ).rows[0].id;
  });

  beforeEach(async () => {
    workspaceId = crypto.randomUUID();
    await pool.query("INSERT INTO workspaces(id,name,created_by) VALUES($1,'Retry',$2)", [workspaceId, userId]);
    await pool.query(
      `INSERT INTO workspace_memberships(user_id,workspace_id,role) VALUES($1,$2,'admin')
       ON CONFLICT (user_id,workspace_id) DO UPDATE SET role='admin'`,
      [userId, workspaceId],
    );
    await pool.query(
      `INSERT INTO workspace_settings(workspace_id,email_alerts_enabled,contact_groups,default_contact_group_id)
       VALUES($1,TRUE,$2::jsonb,'g')
       ON CONFLICT (workspace_id) DO UPDATE SET email_alerts_enabled=TRUE,
         contact_groups=EXCLUDED.contact_groups, default_contact_group_id='g'`,
      [workspaceId, JSON.stringify([{ id: "g", name: "Operations", email_contact_ids: ["c"] }])],
    );
    const agentId = `agent-${hex(4)}`;
    const id = (
      await pool.query(
        `INSERT INTO certops_agents(workspace_id,agent_id,agent_version,protocol_version,credential_prefix,credential_hash)
         VALUES($1,$2,'1.0.0','1.0.0',$3,$4) RETURNING id`,
        [workspaceId, agentId, `ttagent_${hex(8)}`, hex(32)],
      )
    ).rows[0].id;
    agent = { id, workspaceId, agentId };
    profileId = (
      await pool.query(
        `INSERT INTO certificate_profiles(workspace_id,name,status,source,source_ref,renew_before_days,key_mode,public_metadata,created_by)
         VALUES($1,'web','active','manual',$2,30,'agent-local',$3::jsonb,$4) RETURNING id`,
        [workspaceId, hex(4), JSON.stringify({ renewalProfile: renewalProfile() }), userId],
      )
    ).rows[0].id;
    const tokenId = (
      await pool.query(
        `INSERT INTO tokens(workspace_id,user_id,name,type,category,expiration)
         VALUES($1,$2,'app.example.com','ssl_cert','cert',CURRENT_DATE+20) RETURNING id`,
        [workspaceId, userId],
      )
    ).rows[0].id;
    certificateId = (
      await pool.query(
        `INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,name,common_name,
           subject_alt_names,not_after,key_mode,profile_id,token_id,status)
         VALUES($1,'agent_filesystem',$2,$3,'app','app.example.com',ARRAY['app.example.com'],
           NOW()+INTERVAL '20 days','agent-local',$4,$5,'active') RETURNING id`,
        [workspaceId, hex(4), hex(32), profileId, tokenId],
      )
    ).rows[0].id;
  });

  after(async () => {
    await pool.end();
  });

  it("notifies once when a due retry is capped, then resumes without duplicate alerts", async () => {
    const intermediate = await failIntermediateRetry();
    const { rows: [occupied] } = await pool.query(
      `INSERT INTO certificate_jobs(workspace_id,operation,status,source,mode,payload)
       VALUES($1,'renew','pending','api','real',$2::jsonb) RETURNING id`,
      [workspaceId, JSON.stringify(intermediate.payload)],
    );
    const env = { CERTOPS_RENEWAL_PER_CA_CAP: "1" };
    await sweep(env);
    assert.deepEqual(await blockedAlerts(intermediate), [], "the retry delay still applies");
    await endedHoursAgo(intermediate, RETRY_DELAYS_HOURS[1]);
    const [first, second] = await Promise.all([sweep(env), sweep(env)]);
    assert.equal([first, second].filter((result) => result.lockAcquired).length, 1);
    assert.deepEqual(await blockedAlerts(intermediate), ["ca_capacity"]);
    await sweep(env);
    assert.deepEqual(await blockedAlerts(intermediate), ["ca_capacity"]);

    await pool.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1", [occupied.id]);
    await sweep(env);
    const retry = await newestJob(3);
    await pool.query("UPDATE certificate_jobs SET assigned_agent_id=$2 WHERE id=$1", [retry.id, agent.id]);
    await pool.query("UPDATE certops_agents SET last_seen_at=NOW()-INTERVAL '1 day' WHERE id=$1", [agent.id]);
    await sweep(env);
    assert.deepEqual(await blockedAlerts(intermediate), ["ca_capacity"], "the reason can change without another delivery");
    assert.equal(retry.status, "pending");

    await pool.query("DELETE FROM alert_queue WHERE alert_key=$1", [`cert_renewal_failed:${intermediate.id}`]);
    await pool.query("UPDATE certops_agents SET last_seen_at=NOW() WHERE id=$1", [agent.id]);
    await agentReports(retry);
    await endedHoursAgo(retry, RETRY_DELAYS_HOURS[2]);
    await pool.query("UPDATE certificate_jobs SET status='pending' WHERE id=$1", [occupied.id]);
    await sweep(env);
    assert.equal((await newestJob(3)).id, retry.id);
    assert.deepEqual(await blockedAlerts(retry), [], "the series remains notified after queue retention");
  });

  it("notifies only when a waiting retry has an assigned offline agent", async () => {
    const intermediate = await failIntermediateRetry();
    await endedHoursAgo(intermediate, RETRY_DELAYS_HOURS[1]);
    await sweep();
    const retry = await newestJob(3);
    await pool.query("UPDATE certificate_jobs SET assigned_agent_id=NULL WHERE id=$1", [retry.id]);
    await pool.query("UPDATE certops_agents SET last_seen_at=NOW()-INTERVAL '1 day' WHERE id=$1", [agent.id]);
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), [], "unassigned is not proven blocked");

    await pool.query("UPDATE certificate_jobs SET assigned_agent_id=$2, attempt_count=1 WHERE id=$1", [retry.id, agent.id]);
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), [], "a previous claim is not an initial dispatch blocker");

    await pool.query("UPDATE certificate_jobs SET attempt_count=0 WHERE id=$1", [retry.id]);
    await Promise.all([sweep(), sweep()]);
    assert.deepEqual(await blockedAlerts(intermediate), ["agent_offline"]);
    await pool.query("UPDATE certops_agents SET last_seen_at=NOW() WHERE id=$1", [agent.id]);
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), ["agent_offline"]);
    assert.equal((await newestJob(3)).status, "pending");
  });

  it("stays silent while the renewal profile is off, then notifies once when it is on again", async () => {
    const intermediate = await failIntermediateRetry();
    await endedHoursAgo(intermediate, RETRY_DELAYS_HOURS[1]);
    await sweep();
    const retry = await newestJob(3);
    await pool.query("UPDATE certificate_jobs SET assigned_agent_id=$2 WHERE id=$1", [retry.id, agent.id]);
    await pool.query("UPDATE certops_agents SET last_seen_at=NOW()-INTERVAL '1 day' WHERE id=$1", [agent.id]);

    await pool.query("UPDATE certificate_profiles SET status='disabled' WHERE id=$1", [profileId]);
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), [], "a profile that is off sends no alert");

    await pool.query("UPDATE certificate_profiles SET status='active' WHERE id=$1", [profileId]);
    await sweep();
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), ["agent_offline"]);
  });

  it("notifies when the agent assigned to a waiting retry was retired", async () => {
    const intermediate = await failIntermediateRetry();
    await endedHoursAgo(intermediate, RETRY_DELAYS_HOURS[1]);
    await sweep();
    const retry = await newestJob(3);
    await pool.query("UPDATE certificate_jobs SET assigned_agent_id=$2 WHERE id=$1", [retry.id, agent.id]);
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), [], "a live agent can still take it");

    await pool.query("UPDATE certops_agents SET status='retired', retired_at=NOW() WHERE id=$1", [agent.id]);
    await sweep();
    await sweep();
    assert.deepEqual(await blockedAlerts(intermediate), ["agent_offline"]);
    assert.equal((await newestJob(3)).status, "pending");
  });

  for (const approvalRequired of [false, true]) {
    it(`notifies once when the HTTP-01 agent was retired before the next retry existed${approvalRequired ? ", with job approval on" : ""}`, async () => {
      const { dns: _dns, ...profile } = renewalProfile({ challenge: { type: "http-01", webrootRef: "site" } });
      await pool.query("UPDATE certificate_profiles SET public_metadata=$2::jsonb WHERE id=$1",
        [profileId, JSON.stringify({ renewalProfile: profile })]);
      await pool.query("UPDATE managed_certificates SET deployed_agent_id=$2 WHERE id=$1", [certificateId, agent.id]);
      const intermediate = await failIntermediateRetry();
      await pool.query("UPDATE workspaces SET certops_require_approval_always=$2 WHERE id=$1", [workspaceId, approvalRequired]);
      await pool.query("UPDATE certops_agents SET status='retired', retired_at=NOW() WHERE id=$1", [agent.id]);
      await sweep();
      assert.deepEqual(await blockedAlerts(intermediate), [], "the retry delay still applies");

      await endedHoursAgo(intermediate, RETRY_DELAYS_HOURS[1]);
      await sweep();
      await sweep();
      assert.deepEqual(await blockedAlerts(intermediate), ["agent_offline"]);
      await newestJob(2);
    });
  }

  for (const status of ["pending", "pending_approval"]) {
    it(`holds a renewal that is ${status} while its profile is off`, async () => {
      await sweep();
      let job = await newestJob(1);
      await pool.query("UPDATE certificate_jobs SET status=$2 WHERE id=$1", [job.id, status]);
      const inFlight = async () =>
        [...(await countInFlightRenewalJobsByCaEndpoint({ db: pool, terminalStatuses: ["succeeded"], workspaceId })).values()];
      assert.deepEqual(await inFlight(), [1]);

      await switchRenewal(false);
      job = await newestJob(1);
      assert.equal(job.status, status, "switching off keeps the job");
      assert.equal(await waitingReason(job), "auto_renew_disabled");
      assert.deepEqual(await inFlight(), [], "other certificates of this CA can renew");
      // Approval after the switch does not start the job either.
      await pool.query("UPDATE certificate_jobs SET status='pending' WHERE id=$1", [job.id]);
      assert.equal(await agentPolls(), 0);
      job = await newestJob(1);
      assert.equal(job.status, "pending");
      assert.equal(job.next_attempt_at, null);

      await switchRenewal(true);
      assert.notEqual(await waitingReason(job), "auto_renew_disabled");
      assert.equal(await agentPolls(), 1);
      assert.equal((await newestJob(1)).status, "claimed");
      // An agent has it now: switching off no longer holds it.
      await switchRenewal(false);
      assert.deepEqual(await inFlight(), [1]);
    });
  }

  it("holds a waiting renewal after its profile was detached, and lets an operator cancel it", async () => {
    await sweep();
    const job = await newestJob(1);
    await pool.query("UPDATE managed_certificates SET profile_id=NULL WHERE id=$1", [certificateId]);
    assert.equal(await waitingReason(job), "auto_renew_disabled");
    assert.equal(await agentPolls(), 0);

    await pool.query("UPDATE certificate_jobs SET approved_at=NOW(), assigned_agent_id=NULL WHERE id=$1", [job.id]);
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await cancelCertificateJob({ client, workspaceId, jobId: job.id, actorUserId: userId });
      assert.equal(result.status, "cancelled");
      await client.query("COMMIT");
    } finally {
      client.release();
    }
  });

  it("switches renewal off either before a claim or after it, never during it", async () => {
    await sweep();
    const job = await newestJob(1);
    const [claiming, operator] = [await pool.connect(), await pool.connect()];
    try {
      const admitted = () => lockAutomaticRenewalForClaim({ client: claiming, job, workspaceId });
      const off = ["UPDATE certificate_profiles SET status='disabled' WHERE id=$1", [profileId]];
      await operator.query("BEGIN");
      await operator.query(...off);
      await claiming.query("BEGIN");
      assert.equal(await admitted(), false, "a switch in progress is not ignored");
      await operator.query("ROLLBACK");
      assert.equal(await admitted(), true);
      await operator.query("BEGIN");
      await operator.query("SET LOCAL lock_timeout='200ms'");
      await assert.rejects(operator.query(...off), (error) => error.code === "55P03");
      await operator.query("ROLLBACK");
      await claiming.query("ROLLBACK");
    } finally {
      claiming.release();
      operator.release();
    }
  });

  it("retries a failed order with growing delays, then stops, and alerts twice at most", async () => {
    const alerts = [];
    await sweep();
    let job = await newestJob(1);
    for (const [index, delay] of RETRY_DELAYS_HOURS.entries()) {
      await agentReports(job);
      alerts.push(await alertFor(job));

      await endedHoursAgo(job, delay - 1);
      await sweep();
      await newestJob(index + 1);

      await endedHoursAgo(job, delay);
      await sweep();
      const next = await newestJob(index + 2);
      assert.equal(next.source, "automation");
      assert.equal(next.status, "pending");
      assert.deepEqual(next.payload, job.payload, "a retry repeats the same order");
      const audit = await pool.query(
        `SELECT metadata FROM audit_events
          WHERE workspace_id=$1 AND action='CERTOPS_JOB_CREATED_AUTOMATIC' AND metadata->>'jobId'=$2`,
        [workspaceId, next.id],
      );
      assert.equal(audit.rows[0].metadata.retryAttempt, index + 1);
      assert.equal(audit.rows[0].metadata.previousJobId, job.id);
      job = next;
    }

    await agentReports(job);
    alerts.push(await alertFor(job));
    await endedHoursAgo(job, 24 * 30);
    await sweep();
    await newestJob(RETRY_DELAYS_HOURS.length + 1);

    assert.equal(alerts[0].queued, true, "the first failure alerts");
    assert.equal(alerts.at(-1).queued, true, "the last failure alerts");
    const stages = await pool.query(
      `SELECT metadata->>'retryStage' AS stage FROM certificate_job_log
        WHERE workspace_id=$1 AND message='Renewal alert queued' ORDER BY created_at`, [workspaceId],
    );
    assert.deepEqual(stages.rows.map(row => row.stage), ["eligible", "exhausted"]);
    for (const alert of alerts.slice(1, -1)) {
      assert.equal(alert.reason, "automatic_retry_scheduled");
    }
  });

  it("starts a new series when the certificate has a new expiry date", async () => {
    await sweep();
    await agentReports(await newestJob(1));
    await pool.query("UPDATE managed_certificates SET not_after=not_after+INTERVAL '1 day' WHERE id=$1", [certificateId]);
    await sweep();
    assert.doesNotMatch((await newestJob(2)).idempotency_key, /:retry:/);
  });

  it("retries a job that no agent started", async () => {
    const { reapExpiredLeases } = await import("../../apps/worker/src/certops-worker.js");
    for (const [errorCode, seen] of [["lease_expired", "1 minute"], ["agent_offline", "30 days"]]) {
      await sweep();
      const job = (await jobs()).at(-1);
      await claim(job);
      await pool.query(
        "UPDATE certificate_jobs SET status='claimed', attempt_count=max_attempts, lease_expires_at=NOW()-INTERVAL '1 day' WHERE id=$1",
        [job.id],
      );
      await pool.query("UPDATE certops_agents SET last_seen_at=NOW()-$2::interval WHERE id=$1", [agent.id, seen]);
      const client = await pool.connect();
      try {
        await reapExpiredLeases({ client });
      } finally {
        client.release();
      }
      const reaped = (await jobs()).at(-1);
      assert.equal(reaped.status, "failed");
      assert.equal(reaped.error_code, errorCode);
      await endedHoursAgo(job, 24);
    }
    await sweep();
    await newestJob(3);
  });

  it("retries an HTTP-01 renewal, except when Certbot was killed", async () => {
    const { dns: _dns, ...profile } = renewalProfile({ challenge: { type: "http-01", webrootRef: "site" } });
    await pool.query("UPDATE certificate_profiles SET public_metadata=$2::jsonb WHERE id=$1",
      [profileId, JSON.stringify({ renewalProfile: profile })]);
    await pool.query("UPDATE managed_certificates SET deployed_agent_id=$2 WHERE id=$1", [certificateId, agent.id]);
    await sweep();
    let job = await newestJob(1);
    assert.equal(job.payload.challengeType, "http-01");
    // The CA refused, then the agent found a problem before it started Certbot.
    const refusals = ["HTTP01_WEBROOT_READ_ONLY", "HTTP01_CLIENT_BUSY", "HTTP01_STATE_LOCK_FAILED"].map((code) => ({
      evidence: webrootRefusal({ code, detail: code }, job.id).evidence,
    }));
    const reports = [{ code: "HTTP01_PORT80_UNREACHABLE" }, ...refusals];
    for (const [index, report] of reports.entries()) {
      await agentReports(job, report);
      await endedHoursAgo(job, RETRY_DELAYS_HOURS[index]);
      await sweep();
      const next = await newestJob(index + 2);
      assert.deepEqual(next.payload, job.payload);
      assert.equal(next.assigned_agent_id, agent.id, "the webroot belongs to this host");
      job = next;
    }
    await agentReports(job, { code: "HTTP01_PORT80_UNREACHABLE", exitCode: null });
    await endedHoursAgo(job, 24 * 30);
    await sweep();
    await newestJob(reports.length + 1);
  });

  it("does not order again once a certificate was issued or the cause is unknown", async () => {
    // No exit code: the ACME client was killed or timed out.
    for (const report of [
      { step: "deploy" }, { step: "reload" }, { step: "verify" }, { step: null },
      ...[null, 0, 128, 137, 255, 3221225477].map(exitCode => ({ exitCode })),
    ]) {
      await sweep();
      const job = (await jobs()).at(-1);
      await agentReports(job, report);
      await endedHoursAgo(job, 24 * 30);
      const before = (await jobs()).length;
      await sweep();
      await newestJob(before);
      assert.equal((await alertFor(job)).queued, true);
      await pool.query("UPDATE managed_certificates SET not_after=not_after+INTERVAL '1 hour' WHERE id=$1", [certificateId]);
    }
  });

  it("does not retry an uncertain, refused, blocked or cancelled job", async () => {
    for (const status of ["orphaned_unknown_effect", "rejected", "blocked", "cancelled"]) {
      await sweep();
      const job = (await jobs()).at(-1);
      if (status === "cancelled") {
        await pool.query("UPDATE certificate_jobs SET status='cancelled' WHERE id=$1", [job.id]);
      } else {
        await agentReports(job, { status });
      }
      await endedHoursAgo(job, 24 * 30);
      const before = (await jobs()).length;
      await sweep();
      await newestJob(before);
      await pool.query("UPDATE managed_certificates SET not_after=not_after+INTERVAL '1 hour' WHERE id=$1", [certificateId]);
    }
  });

  it("lets a later manual renewal decide", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first);
    await endedHoursAgo(first, 24);
    const manual = (
      await pool.query(
        `INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,source,mode,payload)
         VALUES($1,'managed_certificate',$2,'renew','pending','api','real',$3::jsonb) RETURNING *`,
        [workspaceId, certificateId, JSON.stringify(first.payload)],
      )
    ).rows[0];
    await agentReports(manual);
    assert.equal((await alertFor(manual)).queued, true, "a manual renewal always alerts");
    await sweep();
    await newestJob(2);
    await endedHoursAgo(manual, 1);
    await sweep();
    const retry = await newestJob(3);
    await pool.query("UPDATE certificate_jobs SET status='cancelled' WHERE id=$1", [retry.id]);
    await endedHoursAgo(retry, 24 * 30);
    await sweep();
    await newestJob(3);
  });

  it("continues a failed renewal after an unapproved CI request expires", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first, { exitCode: 127 });
    await endedHoursAgo(first, 30);
    await pool.query("UPDATE workspaces SET certops_require_approval_always=TRUE WHERE id=$1", [workspaceId]);
    const request = await ciRenews();
    assert.equal(request.status, "pending_approval");
    await pool.query("UPDATE operator_action_requests SET approval_expires_at=NOW()-INTERVAL '1 minute' WHERE job_id=$1", [request.id]);
    assert.equal(await transaction((client) => endLapsedWindows(client, workspaceId)), 1);
    await sweep();
    const next = await newestJob(3);
    assert.equal(next.idempotency_key, first.idempotency_key + ":retry:1");
    assert.equal(next.status, "pending_approval", "retries still honor the workspace approval setting");
  });

  it("restarts the current delay when a CI renewal fails during a series", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first);
    await endedHoursAgo(first, 1);
    await sweep();
    const retry = await newestJob(2);
    await agentReports(retry);
    await endedHoursAgo(retry, 24);

    const ci = await ciRenews();
    await sweep();
    assert.equal((await newestJob(3)).id, ci.id, "no retry while the CI renewal is in progress");
    await agentReports(ci);
    await endedHoursAgo(ci, 2);
    await sweep();
    await newestJob(3);
    await endedHoursAgo(ci, 3);
    await sweep();
    assert.match((await newestJob(4)).idempotency_key, /:retry:2$/, "the CI renewal uses no retry");
  });

  it("adds at most one order an hour to CI renewals that keep failing", async () => {
    for (let ciOrders = 1; ciOrders <= 4; ciOrders += 1) {
      await agentReports(await ciRenews());
      await sweep();
      const last = (await jobs()).at(-1);
      if (last.status === "pending") await agentReports(last);
      await sweep();
      // Four failed CI orders and this one reach Let's Encrypt's hourly limit of 5.
      assert.equal((await jobs()).filter((job) => job.source === "automation").length, 1);
      assert.equal((await jobs()).length, ciOrders + 1);
    }
    await endedHoursAgo((await jobs()).at(-1), 1);
    await sweep();
    assert.match((await newestJob(6)).idempotency_key, /:retry:1$/);
  });

  it("alerts when a retry fails after the certificate was issued", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first);
    await endedHoursAgo(first, 1);
    await sweep();
    const retry = await newestJob(2);
    await agentReports(retry, { step: "deploy" });
    assert.equal((await alertFor(retry)).queued, true);
  });

  it("never retries a shared publication or a Windows store order", async () => {
    for (const change of [{ publication: { type: "vault-kv2" } }, { target: { type: "windows-cert-store" } }]) {
      await sweep();
      const job = (await jobs()).at(-1);
      await agentReports(job);
      await pool.query("UPDATE certificate_jobs SET payload=payload || $2::jsonb WHERE id=$1", [job.id, JSON.stringify(change)]);
      await endedHoursAgo(job, 24 * 30);
      const before = (await jobs()).length;
      await sweep();
      await newestJob(before);
      await pool.query("UPDATE managed_certificates SET not_after=not_after+INTERVAL '1 hour' WHERE id=$1", [certificateId]);
    }
  });

  it("keeps approval, pause, the per-CA cap and a disabled profile in charge of retries", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first);
    await endedHoursAgo(first, 24);

    await pool.query("UPDATE certificate_profiles SET status='disabled' WHERE id=$1", [profileId]);
    await sweep();
    await newestJob(1);
    await pool.query("UPDATE certificate_profiles SET status='active' WHERE id=$1", [profileId]);

    await pool.query("UPDATE workspaces SET certops_paused=TRUE WHERE id=$1", [workspaceId]);
    await sweep();
    await newestJob(1);
    await pool.query("UPDATE workspaces SET certops_paused=FALSE WHERE id=$1", [workspaceId]);

    const others = (
      await pool.query(
        `INSERT INTO certificate_jobs(workspace_id,subject_type,subject_id,operation,status,source,mode,payload)
         SELECT $1,'external','other-' || n,'renew','pending','api','real',$2::jsonb
           FROM generate_series(1,5) n RETURNING id`,
        [workspaceId, JSON.stringify(first.payload)],
      )
    ).rows.map((row) => row.id);
    await sweep();
    await newestJob(1);
    await pool.query("UPDATE certificate_jobs SET status='cancelled' WHERE id=ANY($1::uuid[])", [others]);

    await pool.query("UPDATE workspaces SET certops_require_approval_always=TRUE WHERE id=$1", [workspaceId]);
    await sweep();
    const held = await newestJob(2);
    assert.equal(held.status, "pending_approval");
    await pool.query("UPDATE certificate_jobs SET status='rejected' WHERE id=$1", [held.id]);
    await endedHoursAgo(held, 24 * 30);
    await sweep();
    await newestJob(2);
  });

  it("finds a due retry beyond a full page of earlier incomplete profiles", async () => {
    await sweep();
    const failed = await newestJob(1);
    await agentReports(failed);
    await endedHoursAgo(failed, 3);
    const { rows: [incomplete] } = await pool.query(
      `INSERT INTO certificate_profiles(workspace_id,name,status,source,source_ref,renew_before_days,key_mode,public_metadata,created_by)
       VALUES($1,'incomplete','active','manual',$2,30,'agent-local','{}',$3) RETURNING id`,
      [workspaceId, hex(4), userId],
    );
    const blocked = await pool.query(
      `INSERT INTO managed_certificates(workspace_id,source,source_ref,fingerprint_sha256,name,common_name,
           subject_alt_names,not_after,key_mode,profile_id,status)
       SELECT $1,'agent_filesystem','blocked-'||i,repeat(md5(i::text),2),'blocked','blocked.example.test',
              ARRAY['blocked.example.test'],NOW()+INTERVAL '2 days','agent-local',$2,'active'
         FROM generate_series(1,201) i RETURNING id`, [workspaceId, incomplete.id],
    );
    try {
      const result = await runRenewalSchedulerSweep({ dbPool: pool, env: { ...process.env, CERTOPS_ENABLED: "true" } });
      assert.deepEqual(result.errors, []);
      assert.ok(result.skippedIncompleteProfile >= 201, JSON.stringify(result));
      assert.equal((await newestJob(2)).idempotency_key, failed.idempotency_key + ":retry:1");
    } finally {
      await pool.query("DELETE FROM managed_certificates WHERE id=ANY($1::uuid[])", [blocked.rows.map(row => row.id)]);
    }
  });

  it("creates one retry when two schedulers run together", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first);
    await endedHoursAgo(first, 24);
    await Promise.all([sweep(), sweep()]);
    await newestJob(2);
  });

  it("names the skipped alert in the job timeline", async () => {
    await sweep();
    const first = await newestJob(1);
    await agentReports(first);
    await endedHoursAgo(first, 24);
    await sweep();
    const retry = await newestJob(2);
    await agentReports(retry);
    const { drainCertOpsOutbox } = await import("../../apps/worker/src/certops-worker.js");
    // The dedicated test database still holds the other cases' outbox rows.
    await drainCertOpsOutbox({ dbPool: pool, batchSize: 200, env: { ...process.env, CERTOPS_ENABLED: "true" } });
    const timeline = await listRenewalAlertTimeline({ client: pool, workspaceId, jobId: retry.id });
    assert.match(
      timeline.find((item) => item.eventType === "alert.skipped").message,
      /automatic_retry_scheduled/,
    );
  });
});
