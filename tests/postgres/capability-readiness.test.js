"use strict";

// Every readiness state against real PostgreSQL rows, through the real route
// and its guards. Needs a migrated, disposable database.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const { createRequire } = require("node:module");
const { after, before, test } = require("node:test");
const Ajv = require("ajv");
const addFormats = require("ajv-formats");

assert.equal(process.env.NODE_ENV, "test");
assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /_test$/);
process.env.CERTOPS_ENABLED = "true";
// The webhook test below posts to a loopback server.
process.env.WEBHOOK_ALLOW_PRIVATE_IPS = "true";

const apiRequire = createRequire(require.resolve("../../apps/api/package.json"));
const express = apiRequire("express");
const { pool } = require("../../apps/api/db/database");
const { fetchCapabilityReadiness } = require("../../apps/api/services/readiness");
const { listCertificateIdentities, retireCertificateIdentity, stopManagingSource } = require("../../apps/api/services/certops/certificateIdentity");
const {
  recordAlertChannelTest,
  emailProviderFingerprint,
  webhookFingerprint,
} = require("../../apps/api/services/readiness/alertChannelTests");
const schema = require("../../packages/contracts/api/capability-readiness.schema.json");

const ajv = new Ajv({ allErrors: true, allowUnionTypes: true });
addFormats(ajv);
const validate = ajv.compile(schema);
const hex = (bytes = 32) => crypto.randomBytes(bytes).toString("hex");
const admin = { workspaceRole: "admin", isSystemAdmin: true };
const users = {};
let caller = null;
let server;

async function one(sql, params) {
  return (await pool.query(sql, params)).rows[0];
}

async function createUser(label) {
  const { id } = await one(
    `INSERT INTO users (email, display_name, password_hash, auth_method, email_verified)
     VALUES ($1, $2, 'synthetic-fixture', 'local', TRUE) RETURNING id`,
    [`readiness-${label}-${hex(6)}@example.test`, label],
  );
  return id;
}

async function createWorkspace(settings = {}) {
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO workspaces (id, name, created_by, plan) VALUES ($1, 'Readiness fixture', $2, 'oss')", [id, users.admin]);
  for (const [role, user] of [["admin", users.admin], ["workspace_manager", users.manager], ["viewer", users.viewer]]) {
    await pool.query("INSERT INTO workspace_memberships (user_id, workspace_id, role, invited_by) VALUES ($1, $2, $3, $4)", [user, id, role, users.admin]);
  }
  await pool.query(
    `INSERT INTO workspace_settings (workspace_id, email_alerts_enabled, contact_groups, webhook_urls, default_contact_group_id)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (workspace_id) DO UPDATE SET email_alerts_enabled = EXCLUDED.email_alerts_enabled,
       contact_groups = EXCLUDED.contact_groups, webhook_urls = EXCLUDED.webhook_urls,
       default_contact_group_id = EXCLUDED.default_contact_group_id`,
    [id, settings.emailAlerts ?? true, JSON.stringify(settings.groups || []), JSON.stringify(settings.webhooks || []), settings.defaultGroup || null],
  );
  return id;
}

async function report(workspaceId, options = {}) {
  const body = await fetchCapabilityReadiness({ db: pool, workspaceId, viewer: admin, ...options });
  assert.ok(validate(body), JSON.stringify(validate.errors));
  assert.equal(body.isComplete, true);
  return body;
}

async function outcome(workspaceId, id, options) {
  const item = (await report(workspaceId, options)).capabilities.find((entry) => entry.id === id);
  return [item.state, item.reason.code];
}

async function createAgent(workspaceId, { lastSeen = "0 seconds" } = {}) {
  const { id } = await one(
    `INSERT INTO certops_agents (workspace_id, agent_id, name, agent_version, protocol_version, credential_prefix,
       credential_hash, last_seen_at, supported_operations, declared_target_selectors, supported_dns_providers, declared_command_profile_names)
     VALUES ($1, $2, 'edge', '0.23.0', '1.0.0', $3, $4, NOW() - $5::interval, '["renew"]', '["host/web"]', '["cloudflare"]', '["renew.web"]')
     RETURNING id`,
    [workspaceId, `agent-${hex(4)}`, `ttagent_${hex(8)}`, hex(), lastSeen],
  );
  return id;
}

async function addJob(workspaceId, { agentId = null, assignedAgentId = null, errorCode = null, payload = {}, status = "succeeded", operation = "noop", subjectId = null, uncertain = false, ago = "0 seconds" }) {
  const { id } = await one(
    `INSERT INTO certificate_jobs (workspace_id, operation, status, claimed_by_agent_id, subject_type, subject_id,
       needs_operator_reconciliation, created_at, updated_at, completed_at, assigned_agent_id, error_code, payload)
     VALUES ($1, $2, $3, $4, $5, $6, $7, NOW() - $8::interval, NOW() - $8::interval, NOW() - $8::interval, $9, $10, $11) RETURNING id`,
    [workspaceId, operation, status, agentId, subjectId ? "managed_certificate" : null, subjectId, uncertain, ago,
      assignedAgentId, errorCode, JSON.stringify(payload)],
  );
  return id;
}

async function createProfile(workspaceId, status = "active") {
  const target = { type: "endpoint", reference: "host/web", certPath: "/etc/ssl/app.pem" };
  const { id } = await one(
    `INSERT INTO certificate_profiles (workspace_id, name, status, public_metadata) VALUES ($1, $2, $3, $4) RETURNING id`,
    [workspaceId, `profile-${hex(4)}`, status, JSON.stringify({
      renewalProfile: {
        schemaVersion: 1, profileId: "profile-1", profileName: "web-tls",
        sanPolicy: { mode: "exact", sans: ["app.example.com"], allowWildcards: false },
        keyAlgorithm: "rsa", keySize: 2048, keyRotationPolicy: { rotateOnRenew: true }, preferredChain: null,
        ca: { endpoint: "https://acme.example.test/directory", accountRef: null, eabRef: null },
        acme: { kind: "certbot", commandRef: "renew.web" }, dns: { provider: "cloudflare", zone: "example.com" },
        deploymentTargets: [target], target, verification: { host: null, port: null, requireMatch: false },
      },
    })],
  );
  return id;
}

async function createCertificate(workspaceId, { profileId = null, tokenId = null, keyMode = "agent-local", fingerprint = hex(), automation = true, name = "app.example.com", source = "manual" } = {}) {
  const { id } = await one(
    `INSERT INTO managed_certificates (workspace_id, name, common_name, status, source, profile_id, token_id, key_mode, fingerprint_sha256, not_after)
     VALUES ($1, $2, $2, 'active', $3, $4, $5, $6, $7, NOW() + INTERVAL '40 days') RETURNING id`,
    [workspaceId, name, source, profileId, tokenId, keyMode, fingerprint],
  );
  if (profileId) {
    await pool.query("UPDATE certops_management_periods SET automation_enabled = $2 WHERE managed_certificate_id = $1 AND ended_at IS NULL", [id, automation]);
  }
  return id;
}

async function createToken(workspaceId) {
  const { id } = await one(
    `INSERT INTO tokens (user_id, workspace_id, created_by, name, expiration, type, category)
     VALUES ($1, $2, $1, $3, CURRENT_DATE + 40, 'ssl_cert', 'cert') RETURNING id`,
    [users.admin, workspaceId, `asset-${hex(4)}`],
  );
  return id;
}

async function call(user, method, path, body) {
  caller = user;
  const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
    method,
    headers: { "content-type": "application/json" },
    body: body && JSON.stringify(body),
  });
  return { status: response.status, body: await response.json().catch(() => null) };
}

const readinessPath = (workspaceId) => `/api/v1/workspaces/${workspaceId}/control-center/readiness`;

before(async () => {
  for (const role of ["admin", "manager", "viewer", "outsider"]) users[role] = await createUser(role);
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    req.user = { id: caller, email_verified: true, auth_method: "local" };
    req.isAuthenticated = () => Boolean(caller);
    next();
  });
  app.use(require("../../apps/api/routes/controlCenter"));
  app.use(require("../../apps/api/routes/alerts"));
  app.use(require("../../apps/api/routes/integrations"));
  app.use(require("../../apps/api/routes/whatsapp"));
  server = await new Promise((resolve) => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
});

after(async () => {
  await new Promise((resolve) => { server.close(resolve); });
  await pool.end();
});

test("a fresh workspace has nothing configured and nothing uncovered", async () => {
  const body = await report(await createWorkspace());
  assert.deepEqual([...new Set(body.capabilities.map((item) => item.state))], ["not_configured"]);
  assert.ok(body.capabilities.every((item) => item.action.kind === "set_up" && item.action.allowed));
  assert.equal(body.coverage.total, 0);
});

test("imports: completed, finished with errors, fixed, then stale", async () => {
  const ws = await createWorkspace();
  const addImport = (errors, ago = "0 seconds", trigger = "manual") =>
    pool.query(
      `INSERT INTO audit_events (occurred_at, actor_user_id, subject_user_id, workspace_id, action, target_type, metadata)
       VALUES (NOW() - $2::interval, $3, $3, $1, 'TOKENS_IMPORTED', 'workspace', $4)`,
      [ws, ago, users.admin, JSON.stringify({ error_count: errors, trigger })],
    );
  await addImport(0, "31 days");
  assert.deepEqual(await outcome(ws, "asset_import"), ["not_verified", "import_evidence_expired"]);
  await addImport(2, "2 hours");
  assert.deepEqual(await outcome(ws, "asset_import"), ["needs_attention", "import_partial"]);
  await addImport(0, "1 hour");
  assert.deepEqual(await outcome(ws, "asset_import"), ["ready", "import_verified"]);
  // An automatic sync proves auto-sync, not manual imports.
  await addImport(5, "0 seconds", "auto_sync");
  assert.deepEqual(await outcome(ws, "asset_import"), ["ready", "import_verified"]);
});

test("a file import counts once the browser reports how it ended", async () => {
  const ws = await createWorkspace();
  const post = (user, body) => call(user, "POST", `/api/v1/integrations/file-import-result?workspace_id=${ws}`, body);
  const counts = (created, errors) => ({ created_count: created, updated_count: 0, error_count: errors });
  assert.equal((await post(users.viewer, counts(1, 0))).status, 403);
  assert.ok([403, 404].includes((await post(users.outsider, counts(1, 0))).status));
  for (const invalid of [counts(0, 0), counts(5001, 0), counts("1", 0), counts(-1, 2), {}]) {
    assert.equal((await post(users.manager, invalid)).status, 400, JSON.stringify(invalid));
  }
  assert.deepEqual(await outcome(ws, "asset_import"), ["not_configured", "no_import"]);
  assert.equal((await post(users.manager, counts(1, 1))).status, 204);
  assert.deepEqual(await outcome(ws, "asset_import"), ["needs_attention", "import_partial"]);
  assert.equal((await post(users.manager, counts(2, 0))).status, 204);
  assert.deepEqual(await outcome(ws, "asset_import"), ["ready", "import_verified"]);
  // Cancelled after three rows of 500: the three assets are real, the import is not complete.
  for (const invalid of [{ ...counts(4999, 0), cancelled_count: 2 }, { ...counts(1, 0), cancelled_count: -1 }]) {
    assert.equal((await post(users.manager, invalid)).status, 400, JSON.stringify(invalid));
  }
  assert.equal((await post(users.manager, { ...counts(3, 0), cancelled_count: 497 })).status, 204);
  assert.deepEqual(await outcome(ws, "asset_import"), ["needs_attention", "import_cancelled"]);
});

test("imports: the domain checker and PEM certificates count too", async () => {
  const add = (ws, action, metadata) => pool.query(
    `INSERT INTO audit_events (actor_user_id, subject_user_id, workspace_id, action, target_type, metadata)
     VALUES ($2, $2, $1, $3, 'workspace', $4)`,
    [ws, users.admin, action, JSON.stringify(metadata)],
  );
  const scan = (imported, duplicate, unreachable, invalid = 0) => ({
    trigger: "manual", imported, skipped_duplicate: duplicate, skipped_unreachable: unreachable, skipped_other_invalid: invalid,
  });
  const domains = await createWorkspace();
  for (const [metadata, expected] of [
    [scan(0, 0, 12), ["needs_attention", "import_partial"]],
    [scan(12, 0, 0), ["ready", "import_verified"]],
    [scan(11, 0, 0, 1), ["needs_attention", "import_partial"]],
    [scan(0, 12, 0), ["ready", "import_verified"]],
  ]) {
    await add(domains, "DOMAIN_CHECKER_IMPORT", metadata);
    assert.deepEqual(await outcome(domains, "asset_import"), expected, JSON.stringify(metadata));
  }
  const pem = await createWorkspace();
  await add(pem, "CERTOPS_CERTIFICATE_REGISTERED", { source: "api", count: 1 });
  assert.deepEqual(await outcome(pem, "asset_import"), ["not_configured", "no_import"]);
  await add(pem, "CERTOPS_CERTIFICATE_IMPORTED", { source: "import", count: 1 });
  assert.deepEqual(await outcome(pem, "asset_import"), ["ready", "import_verified"]);
});

test("imports: batches of one domain checker import are judged together", async () => {
  const ws = await createWorkspace();
  const batch = (importId, submitted, unreachable, total, ago) => pool.query(
    `INSERT INTO audit_events (occurred_at, actor_user_id, subject_user_id, workspace_id, action, target_type, metadata)
     VALUES (NOW() - $3::interval, $2, $2, $1, 'DOMAIN_CHECKER_IMPORT', 'workspace', $4)`,
    [ws, users.admin, ago, JSON.stringify({
      trigger: "manual", import_id: importId, import_total: total, submitted, imported: submitted - unreachable, skipped_unreachable: unreachable,
    })],
  );
  const [failed, lost, complete] = [hex(16), hex(16), hex(16)];
  await batch(failed, 25, 3, 50, "60 minutes");
  await batch(failed, 25, 0, 50, "59 minutes");
  assert.deepEqual(await outcome(ws, "asset_import"), ["needs_attention", "import_partial"]);
  await batch(lost, 25, 0, 50, "40 minutes");
  assert.deepEqual(await outcome(ws, "asset_import"), ["needs_attention", "import_partial"], "the second batch never arrived");
  await batch(complete, 25, 0, 50, "20 minutes");
  await batch(complete, 25, 0, 50, "19 minutes");
  const item = (await report(ws)).capabilities.find((entry) => entry.id === "asset_import");
  assert.deepEqual([item.state, item.reason.code], ["ready", "import_verified"]);
});

test("auto-sync: a worker that dies during every run does not stay ready", async () => {
  const ws = await createWorkspace();
  const { id } = await one(
    `INSERT INTO auto_sync_configs (workspace_id, provider, credentials_encrypted, created_by, connection_key, last_sync_status, last_sync_at, next_sync_at)
     VALUES ($1, 'github', 'synthetic', $2, 'main', 'success', NOW() - INTERVAL '2 days', NOW() + INTERVAL '1 day') RETURNING id`,
    [ws, users.admin],
  );
  const addRun = (generation, status, scanVersion = 1) => one(
    `INSERT INTO auto_sync_runs (config_id, config_id_snapshot, workspace_id, provider, name_snapshot, trigger, generation, scan_version, status, started_at)
     VALUES ($1, $1, $2, 'github', 'main', 'schedule', $3, $4, $5, NOW() - INTERVAL '1 day') RETURNING run_id`,
    [id, ws, generation, scanVersion, status],
  );
  const lease = (runId, until) =>
    pool.query("UPDATE auto_sync_configs SET active_run_id = $2, lease_until = NOW() + $3::interval WHERE id = $1", [id, runId, until]);
  const first = await addRun(1, "running");
  await lease(first.run_id, "5 minutes");
  assert.deepEqual(await outcome(ws, "auto_sync"), ["ready", "sync_verified"], "a run in progress is no problem");
  // No worker is left to replace the run.
  await lease(first.run_id, "-61 minutes");
  assert.deepEqual(await outcome(ws, "auto_sync"), ["not_verified", "sync_overdue"]);
  // Another worker replaced it, as claimDueAutoSyncRuns does.
  await pool.query("UPDATE auto_sync_runs SET status = 'superseded', finished_at = NOW() WHERE run_id = $1", [first.run_id]);
  const second = await addRun(2, "running");
  await lease(second.run_id, "5 minutes");
  const item = (await report(ws)).capabilities.find((entry) => entry.id === "auto_sync");
  assert.deepEqual([item.state, item.reason.code, item.reference], ["needs_attention", "sync_interrupted", first.run_id]);
  // Changing the settings also replaces a run. That is not a failure.
  await pool.query("UPDATE auto_sync_configs SET scan_version = 2 WHERE id = $1", [id]);
  assert.deepEqual(await outcome(ws, "auto_sync"), ["ready", "sync_verified"]);
});

test("auto-sync: never run, failed with its run reference, fixed, late, paused", async () => {
  const ws = await createWorkspace();
  const { id } = await one(
    `INSERT INTO auto_sync_configs (workspace_id, provider, credentials_encrypted, created_by, connection_key, next_sync_at)
     VALUES ($1, 'github', 'synthetic', $2, 'main', NOW() + INTERVAL '1 day') RETURNING id`,
    [ws, users.admin],
  );
  assert.deepEqual(await outcome(ws, "auto_sync"), ["not_verified", "sync_never_ran"]);
  const run = await one(
    `INSERT INTO auto_sync_runs (config_id, config_id_snapshot, workspace_id, provider, name_snapshot, trigger, generation, scan_version, status, finished_at)
     VALUES ($1, $1, $2, 'github', 'main', 'schedule', 1, 1, 'failed', NOW()) RETURNING run_id`,
    [id, ws],
  );
  const settle = (status, next = "1 day") =>
    pool.query("UPDATE auto_sync_configs SET last_sync_status = $2, last_sync_at = NOW(), next_sync_at = NOW() + $3::interval WHERE id = $1", [id, status, next]);
  await settle("failed");
  const failed = (await report(ws)).capabilities.find((item) => item.id === "auto_sync");
  assert.deepEqual([failed.state, failed.reason.code, failed.reference], ["needs_attention", "sync_failed", run.run_id]);
  await settle("success");
  assert.deepEqual(await outcome(ws, "auto_sync"), ["ready", "sync_verified"]);
  await settle("success", "-59 minutes");
  assert.deepEqual(await outcome(ws, "auto_sync"), ["ready", "sync_verified"]);
  await settle("success", "-61 minutes");
  assert.deepEqual(await outcome(ws, "auto_sync"), ["not_verified", "sync_overdue"]);
  await pool.query("UPDATE auto_sync_configs SET enabled = FALSE WHERE id = $1", [id]);
  assert.deepEqual(await outcome(ws, "auto_sync"), ["not_verified", "sync_paused"]);
});

test("agents: connected is not enough, a failed job shows, a later success clears it", async () => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws);
  assert.deepEqual(await outcome(ws, "agents"), ["not_verified", "agent_job_missing"]);
  const failedJob = await addJob(ws, { agentId, status: "failed", ago: "2 hours" });
  const failed = (await report(ws)).capabilities.find((item) => item.id === "agents");
  assert.deepEqual([failed.state, failed.reason.code, failed.reference], ["needs_attention", "agent_job_failed", failedJob]);
  assert.equal(failed.action.params.jobId, failedJob);
  await addJob(ws, { agentId, ago: "1 hour" });
  assert.deepEqual(await outcome(ws, "agents"), ["ready", "agent_verified"]);
  await pool.query("UPDATE certops_agents SET last_seen_at = NOW() - INTERVAL '11 minutes' WHERE id = $1", [agentId]);
  assert.deepEqual(await outcome(ws, "agents"), ["needs_attention", "agent_offline"]);
  await pool.query("UPDATE certops_agents SET last_seen_at = NOW() WHERE id = $1", [agentId]);
  assert.deepEqual(await outcome(ws, "agents"), ["ready", "agent_verified"]);
  const uncertainJob = await addJob(ws, { agentId, status: "failed", uncertain: true });
  const uncertain = (await report(ws)).capabilities.find((item) => item.id === "agents");
  assert.deepEqual([uncertain.reason.code, uncertain.action.kind, uncertain.reference], ["agent_job_uncertain", "verify", uncertainJob]);
  // A later success says nothing about the unconfirmed job. Only its proof does.
  await addJob(ws, { agentId, ago: "30 minutes" });
  assert.deepEqual(await outcome(ws, "agents"), ["needs_attention", "agent_job_uncertain"]);
  await pool.query(
    `UPDATE certificate_jobs SET needs_operator_reconciliation = FALSE, result_metadata = '{"reconciliationJobId": "synthetic"}' WHERE id = $1`,
    [uncertainJob],
  );
  assert.deepEqual(await outcome(ws, "agents"), ["ready", "agent_verified"]);
});

test("a job reconciled by proof counts as confirmed, one refused by an agent as failed", async () => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws);
  const job = { agentId, operation: "renew", subjectId: await createCertificate(ws, { profileId: await createProfile(ws) }) };
  const all = async () => [await outcome(ws, "agents"), await outcome(ws, "renewals"), await outcome(ws, "issuers")];
  const orphan = await addJob(ws, { ...job, status: "orphaned_unknown_effect", uncertain: true, ago: "3 days" });
  assert.deepEqual(await all(), [
    ["needs_attention", "agent_job_uncertain"], ["needs_attention", "renewal_uncertain"], ["needs_attention", "issuance_uncertain"],
  ]);
  await pool.query("UPDATE certificate_jobs SET needs_operator_reconciliation = FALSE, reconciliation_reason = 'installation_verified_by_proof' WHERE id = $1", [orphan]);
  const ready = [["ready", "agent_verified"], ["ready", "renewal_verified"], ["ready", "issuer_verified"]];
  assert.deepEqual(await all(), ready);
  // Declined by a person before any agent took it.
  await addJob(ws, { ...job, agentId: null, status: "rejected", ago: "2 days" });
  assert.deepEqual(await all(), ready);
  await addJob(ws, { ...job, status: "rejected", ago: "1 day" });
  assert.deepEqual(await all(), [
    ["needs_attention", "agent_job_failed"], ["needs_attention", "renewal_failed"], ["needs_attention", "issuance_failed"],
  ]);
});

test("a job that lost its agent stays visible until the same work succeeds", async () => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws);
  const subjectId = await createCertificate(ws, { profileId: await createProfile(ws) });
  await addJob(ws, { agentId, ago: "5 days" });
  // The lease reaper clears claimed_by_agent_id on both kinds of rows.
  const reaped = { assignedAgentId: agentId, subjectId, uncertain: true, status: "orphaned_unknown_effect" };
  const lost = await addJob(ws, { ...reaped, operation: "deploy", ago: "4 days" });
  let agents = (await report(ws)).capabilities.find((item) => item.id === "agents");
  assert.deepEqual([agents.reason.code, agents.reference, agents.reason.subject.name], ["agent_job_uncertain", lost, "edge"]);
  await addJob(ws, { agentId, subjectId, operation: "revoke", ago: "3 days" });
  assert.deepEqual(await outcome(ws, "agents"), ["needs_attention", "agent_job_uncertain"], "other work proves nothing");
  await addJob(ws, { agentId, subjectId, operation: "renew", ago: "2 days" });
  assert.deepEqual(await outcome(ws, "agents"), ["ready", "agent_verified"]);
  assert.deepEqual(await outcome(ws, "issuers"), ["ready", "issuer_verified"]);

  await addJob(ws, { assignedAgentId: agentId, subjectId, status: "failed", errorCode: "lease_expired", operation: "deploy", ago: "1 day" });
  assert.deepEqual(await outcome(ws, "agents"), ["needs_attention", "agent_job_failed"]);
  await addJob(ws, { agentId, subjectId, operation: "deploy", ago: "12 hours" });

  // A renewal still settles an earlier issuance on the issuer card.
  await addJob(ws, { ...reaped, operation: "renew", ago: "10 hours" });
  assert.deepEqual(await outcome(ws, "issuers"), ["needs_attention", "issuance_uncertain"]);
  await addJob(ws, { agentId, subjectId, operation: "renew", ago: "8 hours" });
  assert.deepEqual(await outcome(ws, "issuers"), ["ready", "issuer_verified"]);

  const nobody = await addJob(ws, { ...reaped, assignedAgentId: null, operation: "deploy" });
  agents = (await report(ws)).capabilities.find((item) => item.id === "agents");
  assert.deepEqual([agents.reason.code, agents.reason.subject, agents.reference], ["agent_job_uncertain", null, nobody]);
  assert.deepEqual(agents.counts, { total: 1, ready: 1 }, "the lost job is not an agent");
});

test("ACME issuers: a success counts for the authority that issued", async () => {
  const ws = await createWorkspace();
  const subjectId = await createCertificate(ws, { profileId: await createProfile(ws) });
  const issue = (caEndpoint) => addJob(ws, { operation: "issue", subjectId, payload: { caEndpoint } });
  await issue("https://staging.example.test/directory");
  assert.deepEqual(await outcome(ws, "issuers"), ["not_verified", "issuance_missing"]);
  await issue("https://acme.example.test/directory");
  assert.deepEqual(await outcome(ws, "issuers"), ["ready", "issuer_verified"]);
});

test("renewals: only certificates that TokenTimer renews are judged", async () => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws, { lastSeen: "1 day" });
  const profileId = await createProfile(ws);
  await createCertificate(ws, { profileId, automation: false });
  assert.deepEqual(await outcome(ws, "renewals"), ["not_configured", "no_renewal"]);
  const certificateId = await createCertificate(ws, { profileId });
  assert.deepEqual(await outcome(ws, "renewals"), ["needs_attention", "renewal_path_unavailable"]);
  const period = await one("SELECT id FROM certops_management_periods WHERE managed_certificate_id = $1 AND ended_at IS NULL", [certificateId]);
  await stopManagingSource({ workspaceId: ws, periodId: period.id, actorUserId: users.admin });
  assert.deepEqual(await outcome(ws, "renewals"), ["not_configured", "no_renewal"]);
  assert.ok(agentId);
});

test("renewals: an AD CS certificate waiting for its next CA check is healthy", async (t) => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws);
  const certificateId = await createCertificate(ws, { profileId: await createProfile(ws) });
  await addJob(ws, { agentId, subjectId: certificateId, operation: "renew" });
  const health = require("../../apps/api/services/certops/renewalPathHealth");
  let reason = health.RENEWAL_PATH_REASONS.WAITING_FOR_FRESH_PREFLIGHT;
  // The resolver needs a real CA answer to reach this state.
  t.mock.method(health, "resolveRenewalPathsForWorkspace", async () => [
    { certificateId, commonName: "app.example.com", renewalPathState: health.RENEWAL_PATH_STATES.UNAVAILABLE, renewalPathReason: reason },
  ]);
  const providersPath = require.resolve("../../apps/api/services/readiness/providers");
  const cached = require.cache[providersPath];
  delete require.cache[providersPath];
  try {
    const { loadRenewals } = require(providersPath);
    const codes = async () => (await loadRenewals({ db: pool, workspaceId: ws, env: process.env })).checks.map((check) => check.problem?.code || null);
    assert.deepEqual(await codes(), [null]);
    reason = health.RENEWAL_PATH_REASONS.NO_AGENT || "no_agent";
    assert.deepEqual(await codes(), [null, "renewal_path_unavailable"]);
  } finally {
    require.cache[providersPath] = cached;
  }
});

test("ACME issuers: an issuance without a confirmed result is not a missing one", async () => {
  const ws = await createWorkspace();
  const subjectId = await createCertificate(ws, { profileId: await createProfile(ws) });
  const orphan = await addJob(ws, { operation: "issue", subjectId, status: "orphaned_unknown_effect", uncertain: true });
  const issuers = (await report(ws)).capabilities.find((item) => item.id === "issuers");
  assert.deepEqual(
    [issuers.state, issuers.reason.code, issuers.action.kind, issuers.reference],
    ["needs_attention", "issuance_uncertain", "verify", orphan],
  );
});

test("a failed renewal keeps the date of an earlier success", async () => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws);
  const profileId = await createProfile(ws);
  const job = { agentId, operation: "renew", subjectId: await createCertificate(ws, { profileId }) };
  await createCertificate(ws, { profileId });
  await addJob(ws, { ...job, ago: "10 days" });
  await addJob(ws, { ...job, status: "failed", ago: "1 day" });
  const renewals = (await report(ws)).capabilities.find((item) => item.id === "renewals");
  assert.deepEqual([renewals.state, renewals.reason.code], ["needs_attention", "renewal_failed"]);
  assert.ok(!renewals.checks.some((check) => check.reason.code === "renewal_missing"));
  assert.equal(Math.round((Date.now() - Date.parse(renewals.evidence.lastVerifiedAt)) / 86400000), 10);
  assert.deepEqual(renewals.counts, { total: 2, ready: 1 });
});

test("a renewal finished by a continuation job counts", async () => {
  const bytes = Buffer.from("{}");
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  const setUp = async () => {
    const ws = await createWorkspace();
    const agentId = await createAgent(ws);
    return { ws, agentId, subjectId: await createCertificate(ws, { profileId: await createProfile(ws) }) };
  };
  const continued = ({ ws, agentId, subjectId }, extra) => addJob(ws, { agentId, subjectId, operation: "continue-enrollment", ...extra });

  // The issuer approves later.
  const adcs = await setUp();
  const { id: issuerId } = await one("INSERT INTO certificate_issuers (workspace_id, kind, name, current_version) VALUES ($1, 'adcs', 'Corp CA', 1) RETURNING id", [adcs.ws]);
  await pool.query(
    "INSERT INTO certificate_issuer_versions (workspace_id, issuer_id, version, ca_config, template) VALUES ($1, $2, 1, 'ca.example.test\\Corp CA', 'WebServer')",
    [adcs.ws, issuerId],
  );
  const enroll = async (state, operation) => {
    const { id } = await one(
      `INSERT INTO certificate_enrollments (workspace_id, certificate_id, issuer_id, issuer_version, agent_id, state, snapshot_bytes, snapshot_sha256, deploy_target)
       VALUES ($1, $2, $3, 1, $4, $5, $6, $7, '{}') RETURNING id`,
      [adcs.ws, adcs.subjectId, issuerId, adcs.agentId, state, bytes, sha256],
    );
    const bind = (jobId) => pool.query("UPDATE certificate_jobs SET enrollment_id = $2 WHERE id = $1", [jobId, id]);
    await bind(await addJob(adcs.ws, { agentId: adcs.agentId, subjectId: adcs.subjectId, operation, status: "awaiting_issuer", ago: "2 hours" }));
    await bind(await continued(adcs));
  };
  await enroll("cancelled", "renew"); // This continuation only freed the key.
  await enroll("denied", "renew");
  await enroll("installed", "issue"); // A first issuance, not a renewal.
  assert.deepEqual(await outcome(adcs.ws, "renewals"), ["not_verified", "renewal_missing"]);
  await enroll("installed", "renew");
  assert.deepEqual(await outcome(adcs.ws, "renewals"), ["ready", "renewal_verified"]);

  // An operator recovers an ACME renewal whose agent stopped answering.
  const acme = await setUp();
  const original = await addJob(acme.ws, { ...acme, operation: "renew", status: "failed", ago: "2 hours" });
  const recovery = await continued(acme);
  const enrollmentId = crypto.randomUUID();
  await pool.query(
    `INSERT INTO certops_acme_store_enrollments (id, workspace_id, certificate_id, agent_id, original_job_id, current_job_id, container_name, request_bytes, request_sha256, state)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'installed')`,
    [enrollmentId, acme.ws, acme.subjectId, acme.agentId, original, recovery, `tokentimer-enr-${enrollmentId}`, bytes, sha256],
  );
  assert.deepEqual(await outcome(acme.ws, "issuers"), ["ready", "issuer_verified"]);
  assert.deepEqual(await outcome(acme.ws, "renewals"), ["needs_attention", "renewal_failed"], "an unrelated continuation is no renewal");
  await pool.query("UPDATE certificate_jobs SET idempotency_key = $2 WHERE id = $1", [recovery, `acme-recovery:${enrollmentId}:${original}`]);
  assert.deepEqual(await outcome(acme.ws, "renewals"), ["ready", "renewal_verified"]);
});

test("renewals and ACME issuers: missing, failed, renewed, no path, paused", async () => {
  const ws = await createWorkspace();
  const agentId = await createAgent(ws);
  const certificateId = await createCertificate(ws, { profileId: await createProfile(ws) });
  assert.deepEqual(await outcome(ws, "renewals"), ["not_verified", "renewal_missing"]);
  assert.deepEqual(await outcome(ws, "issuers"), ["not_verified", "issuance_missing"]);
  const job = { agentId, operation: "renew", subjectId: certificateId };
  await addJob(ws, { ...job, status: "failed", ago: "2 hours" });
  assert.deepEqual(await outcome(ws, "renewals"), ["needs_attention", "renewal_failed"]);
  assert.deepEqual(await outcome(ws, "issuers"), ["needs_attention", "issuance_failed"]);
  await addJob(ws, { ...job, ago: "1 hour" });
  assert.deepEqual(await outcome(ws, "renewals"), ["ready", "renewal_verified"]);
  assert.deepEqual(await outcome(ws, "issuers"), ["ready", "issuer_verified"]);
  await pool.query("UPDATE certops_agents SET last_seen_at = NOW() - INTERVAL '1 day' WHERE id = $1", [agentId]);
  assert.deepEqual(await outcome(ws, "renewals"), ["needs_attention", "renewal_path_unavailable"]);
  await pool.query("UPDATE certops_agents SET last_seen_at = NOW() WHERE id = $1", [agentId]);
  await pool.query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [ws]);
  assert.deepEqual(await outcome(ws, "renewals"), ["needs_attention", "renewals_paused"]);
});

test("AD CS issuers: a passed check is not an issued certificate", async () => {
  const ws = await createWorkspace();
  const issuer = await one("INSERT INTO certificate_issuers (workspace_id, kind, name) VALUES ($1, 'adcs', 'Corp CA') RETURNING id", [ws]);
  assert.deepEqual(await outcome(ws, "issuers"), ["not_configured", "no_issuer"]);
  await pool.query("UPDATE certificate_issuers SET current_version = 1 WHERE id = $1", [issuer.id]);
  assert.deepEqual(await outcome(ws, "issuers"), ["not_verified", "issuance_missing"]);
  await pool.query("UPDATE certificate_issuers SET revalidation_required = TRUE WHERE id = $1", [issuer.id]);
  assert.deepEqual(await outcome(ws, "issuers"), ["needs_attention", "issuer_revalidation_required"]);
});

test("alert channels: untested, tested, refused, recovered, provider missing", async () => {
  const requests = [];
  let respond = 200;
  const receiver = http.createServer((req, res) => {
    requests.push(req.url);
    req.resume();
    res.statusCode = respond;
    res.end("ok");
  });
  await new Promise((resolve) => { receiver.listen(0, "127.0.0.1", resolve); });
  try {
    const url = `http://127.0.0.1:${receiver.address().port}/hook`;
    const ws = await createWorkspace({
      emailAlerts: false,
      groups: [{ id: "ops", name: "Ops", webhook_names: ["Ops hook"] }],
      webhooks: [{ name: "Ops hook", kind: "generic", url }, { name: "Unused", kind: "generic", url: `${url}/unused` }],
    });
    assert.deepEqual(await outcome(ws, "alert_channels"), ["not_verified", "channel_untested"]);
    const send = (user, extra) => call(user, "POST", "/api/test-webhook", { url, kind: "generic", ...extra });

    // A viewer or another workspace's member cannot create evidence here.
    assert.equal((await send(users.viewer, { workspace_id: ws })).status, 403);
    assert.ok([403, 404].includes((await send(users.outsider, { workspace_id: ws })).status));
    assert.equal(requests.length, 0);
    assert.deepEqual(await outcome(ws, "alert_channels"), ["not_verified", "channel_untested"]);

    assert.equal((await send(users.manager, { workspace_id: ws })).status, 200);
    assert.deepEqual(await outcome(ws, "alert_channels"), ["ready", "channel_verified"]);
    const body = await report(ws);
    assert.equal(body.capabilities.at(-1).counts.total, 1, "an unused webhook is not a channel");
    assert.ok(!JSON.stringify(body).includes(url), "destinations stay out of the report");

    const deliver = (status, ago) => pool.query(
      `INSERT INTO alert_delivery_log (user_id, workspace_id, channel, status, sent_at, metadata)
       VALUES ($1, $2, 'webhooks', $3, NOW() + $4::interval, $5)`,
      [users.admin, ws, status, ago, JSON.stringify({ urlHash: crypto.createHash("sha256").update(url).digest("hex") })],
    );
    await deliver("failed", "1 minute");
    assert.deepEqual(await outcome(ws, "alert_channels"), ["needs_attention", "channel_failed"]);
    await deliver("deferred", "2 minutes");
    assert.deepEqual(await outcome(ws, "alert_channels"), ["needs_attention", "channel_failed"]);
    await deliver("success", "3 minutes");
    assert.deepEqual(await outcome(ws, "alert_channels"), ["ready", "channel_verified"]);
    const later = Date.now() + 31 * 86400000;
    assert.deepEqual(await outcome(ws, "alert_channels", { now: later }), ["not_verified", "channel_untested"]);

    // Same destination, another workspace: its evidence does not carry over.
    const other = await createWorkspace({
      emailAlerts: false,
      groups: [{ id: "ops", name: "Ops", webhook_names: ["Ops hook"] }],
      webhooks: [{ name: "Ops hook", kind: "generic", url }],
    });
    assert.deepEqual(await outcome(other, "alert_channels"), ["not_verified", "channel_untested"]);
  } finally {
    await new Promise((resolve) => { receiver.close(resolve); });
  }
});

test("PagerDuty: incidents count for the destination they were sent to", async () => {
  const webhook = { name: "Pager", kind: "pagerduty", url: "https://events.pagerduty.com/v2/enqueue", routingKey: "synthetic-routing-key" };
  const ws = await createWorkspace({ emailAlerts: false, groups: [{ id: "ops", name: "Ops", webhook_names: ["Pager"] }], webhooks: [webhook] });
  // The shape pagerduty-incidents.js writes: a destination, no urlHash.
  const deliver = (status, ago) => pool.query(
    `INSERT INTO alert_delivery_log (user_id, workspace_id, channel, status, sent_at, metadata)
     VALUES ($1, $2, 'webhooks', $3, NOW() - $4::interval, $5)`,
    [users.admin, ws, status, ago, JSON.stringify({ kind: "pagerduty", event_action: "trigger", destination_id: webhookFingerprint(ws, webhook) })],
  );
  assert.deepEqual(await outcome(ws, "alert_channels"), ["not_verified", "channel_untested"]);
  await deliver("success", "2 hours");
  assert.deepEqual(await outcome(ws, "alert_channels"), ["ready", "channel_verified"]);
  await deliver("failed", "1 hour");
  assert.deepEqual(await outcome(ws, "alert_channels"), ["needs_attention", "channel_failed"]);
});

test("alert channels: the plan and its monthly limit stop alerts, not tests", async () => {
  const url = "https://hooks.example.test/limit";
  const ws = await createWorkspace({
    emailAlerts: false, groups: [{ id: "ops", name: "Ops", webhook_names: ["Hook"] }], webhooks: [{ name: "Hook", kind: "generic", url }],
  });
  const urlHash = crypto.createHash("sha256").update(url).digest("hex");
  const log = (status, error, metadata, at) => pool.query(
    `INSERT INTO alert_delivery_log (user_id, workspace_id, channel, status, error_message, sent_at, metadata)
     VALUES ($1, $2, 'webhooks', $3, $4, ${at}, $5)`,
    [users.admin, ws, status, error, JSON.stringify(metadata)],
  );
  await log("success", null, { urlHash }, "NOW() - INTERVAL '20 seconds'");
  // Last month's limit no longer applies.
  await log("blocked", "PLAN_LIMIT", { limit: 1 }, "date_trunc('month', NOW() AT TIME ZONE 'UTC') - INTERVAL '1 minute'");
  assert.deepEqual(await outcome(ws, "alert_channels"), ["ready", "channel_verified"]);
  await log("blocked", "PLAN_LIMIT", { limit: 1 }, "NOW()");
  await recordAlertChannelTest(pool, {
    workspaceId: ws, channel: "webhooks", fingerprint: urlHash, outcome: "accepted", userId: users.admin,
  });
  assert.deepEqual(await outcome(ws, "alert_channels"), ["needs_attention", "channel_over_limit"]);
  assert.deepEqual(
    await outcome(ws, "alert_channels", { channelsNotInPlan: ["webhooks"] }),
    ["needs_attention", "channel_not_in_plan"],
  );
});

test("WhatsApp: a dry run never counts as proof", async (t) => {
  t.mock.method(require("../../packages/recipient-verification"), "authorizeWorkspaceTest", async ({ destination }) => ({ destination }));
  const sender = t.mock.method(require("../../apps/api/services/twilioWhatsApp"), "sendWhatsApp", async () => ({ success: true, messageSid: "DRY_RUN_SID" }));
  const provider = { TWILIO_ACCOUNT_SID: "synthetic", TWILIO_AUTH_TOKEN: "synthetic", TWILIO_WHATSAPP_FROM: "whatsapp:+14155550100" };
  const saved = Object.fromEntries([...Object.keys(provider), "WHATSAPP_DRY_RUN"].map((key) => [key, process.env[key]]));
  Object.assign(process.env, provider, { WHATSAPP_DRY_RUN: "true" });
  try {
    const ws = await createWorkspace({ emailAlerts: false, groups: [{ id: "ops", name: "Ops", whatsapp_contact_ids: [crypto.randomUUID()] }] });
    const send = async () => assert.equal(
      (await call(users.manager, "POST", "/api/test-whatsapp", { workspace_id: ws, phone_e164: "+14155550101", contact_id: "c" })).status, 200);
    const deliver = (messageSid) => pool.query(
      "INSERT INTO alert_delivery_log (user_id, workspace_id, channel, status, sent_at, metadata) VALUES ($1, $2, 'whatsapp', 'success', NOW(), $3)",
      [users.admin, ws, JSON.stringify({ messageSid })],
    );
    await send();
    await deliver("DRY_RUN_SID");
    assert.equal(sender.mock.callCount(), 1);
    assert.deepEqual(await outcome(ws, "alert_channels"), ["not_verified", "whatsapp_dry_run"]);
    // Turning the dry run off does not turn its messages into real ones.
    delete process.env.WHATSAPP_DRY_RUN;
    assert.deepEqual(await outcome(ws, "alert_channels"), ["not_verified", "channel_untested"]);
    await send();
    assert.deepEqual(await outcome(ws, "alert_channels"), ["ready", "channel_verified"]);
    // Twilio took the message, then reported that it never arrived.
    await deliver("SM_later");
    await pool.query("UPDATE alert_delivery_log SET metadata = metadata || '{\"status\": \"undelivered\"}' WHERE metadata->>'messageSid' = 'SM_later' AND workspace_id = $1", [ws]);
    assert.deepEqual(await outcome(ws, "alert_channels"), ["needs_attention", "channel_failed"]);
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("email: a missing mail server is a problem only a system admin can fix", async () => {
  const ws = await createWorkspace({ groups: [{ id: "ops", name: "Ops", email_contact_ids: [crypto.randomUUID()] }] });
  const saved = process.env.SMTP_HOST;
  try {
    delete process.env.SMTP_HOST;
    const manager = { workspaceRole: "workspace_manager", isSystemAdmin: false };
    const item = (await report(ws, { viewer: manager })).capabilities.at(-1);
    assert.deepEqual([item.state, item.reason.code], ["needs_attention", "channel_provider_missing"]);
    assert.deepEqual([item.action.requiredRole, item.action.allowed], ["system_admin", false]);
  } finally {
    if (saved !== undefined) process.env.SMTP_HOST = saved;
  }
  const fingerprint = await emailProviderFingerprint(pool);
  const record = (result) => recordAlertChannelTest(pool, { channel: "email", fingerprint, outcome: result, userId: users.admin });
  assert.equal(await record("accepted"), true);
  assert.equal(await record("failed"), true);
  const { rows } = await pool.query("SELECT outcome FROM alert_channel_tests WHERE workspace_id IS NULL AND target_fingerprint = $1", [fingerprint]);
  assert.deepEqual(rows, [{ outcome: "failed" }], "only the latest test is kept");
});

test("each coverage count equals the list its filter opens, with the reason", async () => {
  const groups = [
    { id: "mail", name: "Mail", email_contact_ids: [crypto.randomUUID()] },
    { id: "chat", name: "Chat", whatsapp_contact_ids: [crypto.randomUUID()] },
  ];
  const ws = await createWorkspace({ groups, defaultGroup: "mail" });
  const [active, disabled] = [await createProfile(ws), await createProfile(ws, "disabled")];
  const assign = (tokenId, group) => pool.query(
    "INSERT INTO token_contact_groups (workspace_id, token_id, contact_group_id) VALUES ($1, $2, $3)",
    [ws, tokenId, group],
  );
  const [covered, silent] = [await createToken(ws), await createToken(ws)];
  await assign(silent, "chat");
  const shared = hex();
  await createCertificate(ws, { profileId: active, tokenId: covered });
  await createCertificate(ws, { profileId: active, tokenId: silent });
  await createCertificate(ws, { profileId: disabled });
  await createCertificate(ws, { profileId: active, automation: false });
  await createCertificate(ws, { keyMode: "external-unknown" });
  await createCertificate(ws, { keyMode: "os-store-managed", profileId: active });
  await createCertificate(ws, { fingerprint: null });
  // One certificate seen by two sources counts once; a retired one never does.
  await createCertificate(ws, { fingerprint: shared, source: "agent_filesystem" });
  await createCertificate(ws, { fingerprint: shared, source: "agent_filesystem", profileId: active });
  const retired = hex();
  await createCertificate(ws, { fingerprint: retired });
  const identity = await one("SELECT id FROM certops_certificate_identities WHERE workspace_id = $1 AND fingerprint_sha256 = $2", [ws, retired]);
  await retireCertificateIdentity({
    workspaceId: ws, identityId: identity.id, expectedFingerprintSha256: retired, status: "revoked",
    reason: "Retired by the readiness test", acknowledgeUncertainty: true, actorUserId: users.admin,
  });

  const { coverage } = await report(ws);
  const counts = Object.fromEntries(coverage.gaps.map((gap) => [gap.filter, gap.count]));
  assert.deepEqual(
    { total: coverage.total, ...counts },
    { total: 8, noFailureAlerts: 7, noRenewalProfile: 2, renewalDisabled: 2, keyNotAgentDeployable: 1 },
  );
  assert.deepEqual(
    Object.fromEntries(coverage.gaps[0].reasons.map((reason) => [reason.code, reason.count])),
    { no_linked_asset: 6, no_channel: 1 },
  );
  for (const gap of coverage.gaps) {
    const list = (value) => listCertificateIdentities({
      workspaceId: ws, limit: 50, excludeRetired: true, includeAlertCoverage: true, [gap.filter]: value,
    });
    const [inside, outside] = [await list("true"), await list("false")];
    assert.equal(inside.pagination.total, gap.count, gap.filter);
    assert.equal(outside.pagination.total, coverage.total - gap.count, gap.filter);
    if (gap.filter === "noFailureAlerts") {
      assert.ok(inside.items.every((item) => item.failureAlertGap?.summary));
      assert.ok(outside.items.every((item) => item.failureAlertGap === null));
    }
  }
  await assert.rejects(
    listCertificateIdentities({ workspaceId: ws, limit: 50, noFailureAlerts: "maybe" }),
    (error) => /noFailureAlerts/.test(error.message),
  );
});

test("the route serves managers of this workspace only", async () => {
  const ws = await createWorkspace();
  for (const [user, status] of [[users.admin, 200], [users.manager, 200], [users.viewer, 403], [null, 401]]) {
    assert.equal((await call(user, "GET", readinessPath(ws))).status, status, String(user));
  }
  assert.ok([403, 404].includes((await call(users.outsider, "GET", readinessPath(ws))).status));
  const { body } = await call(users.manager, "GET", readinessPath(ws));
  assert.ok(validate(body), JSON.stringify(validate.errors));
});

test("a feature the deployment turned off has no state", async () => {
  const ws = await createWorkspace();
  process.env.CERTOPS_ENABLED = "false";
  try {
    const { body } = await call(users.manager, "GET", readinessPath(ws));
    const agents = body.capabilities.find((item) => item.id === "agents");
    assert.deepEqual([agents.state, agents.availability.reason.code], [null, "disabled_on_deployment"]);
    assert.equal(body.coverage, null);
  } finally {
    process.env.CERTOPS_ENABLED = "true";
  }
});
