"use strict";

// Renew requests from an operator connection, on real PostgreSQL (ADR-0015).
//
// The properties under test are the ones that make an assistant's write safe:
// it follows workspace approval policy, a revocation or a pause
// always wins a race, a retry never repeats work, and nothing here can be made
// to skip a gate by what the caller sends.

const { before, after, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const express = require("../../apps/api/node_modules/express");
const request = require("supertest");
const Ajv = require("ajv");
const addFormats = require("ajv-formats");
const { pool } = require("../../apps/api/db/database");
const connections = require("../../apps/api/services/operator/connections");
const approvals = require("../../apps/api/services/certops/jobApprovals");
const { loadWorkspace, requireWorkspaceMembership } = require("../../apps/api/services/rbac");
const { guardOperatorCredentials } = require("../../apps/api/middleware/operator-connection-auth");

const contractsDir = path.resolve(__dirname, "../../packages/contracts/mcp");
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(contractsDir, name), "utf8"));
const renewSchema = readJson("mcp-renew-tools.schema.json");
const ajv = new Ajv({ allErrors: true, strict: false });
addFormats(ajv);
ajv.addSchema(readJson("mcp-common.schema.json"));
ajv.addSchema(renewSchema);
const valid = (name) => ajv.getSchema(`${renewSchema.$id}#/definitions/${name}`);

async function approveReviewed(options) {
  let review;
  try { ({ review } = await approvals.requestApprovalReview(options)); } catch { /* decision owns the authoritative refusal */ }
  return approvals.approveJob({ ...options, reviewHash: review?.reviewHash });
}

const WRITE = ["mcp:identity:read", "mcp:certs:read", "mcp:requests:read", "mcp:renew:request"];

let app;
let owner;
let manager;
let approver;
let viewer;
let workspaceId;
let otherWorkspaceId;
let certA;
let sequence = 0;
let credential;
let connectionId;

const profile = () => ({
  schemaVersion: 1,
  profileId: "profile-1",
  profileName: "web-tls",
  sanPolicy: { mode: "exact", sans: ["app.example.com"], allowWildcards: false },
  keyAlgorithm: "rsa",
  keySize: 2048,
  keyRotationPolicy: { rotateOnRenew: true },
  preferredChain: null,
  ca: { endpoint: "https://acme-v02.api.letsencrypt.org/directory", accountRef: null, eabRef: null },
  acme: { kind: "certbot", commandRef: "acme-renew-default" },
  dns: { provider: "cloudflare", zone: "example.com" },
  deploymentTargets: [{ type: "endpoint", reference: "host/web", certPath: "/etc/ssl/certs/app.pem", reloadService: "nginx" }],
  target: { type: "endpoint", reference: "host/web", certPath: "/etc/ssl/certs/app.pem" },
  verification: { host: "app.example.com", port: 443, requireMatch: true },
});

async function createUser(label) {
  const result = await pool.query(
    `INSERT INTO users (email, display_name, auth_method, password_hash, email_verified) VALUES ($1, $2, 'local', 'x', TRUE) RETURNING id`,
    [`${label}-${crypto.randomUUID()}@example.test`, label],
  );
  return result.rows[0].id;
}

async function createWorkspace(createdBy) {
  const id = crypto.randomUUID();
  await pool.query("INSERT INTO workspaces (id, name, created_by) VALUES ($1, $2, $3)", [id, `ws-${++sequence}`, createdBy]);
  return id;
}

async function member(userId, workspace, role) {
  await pool.query(
    `INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES ($1, $2, $3)
     ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = EXCLUDED.role`,
    [userId, workspace, role],
  );
}

async function seedRenewable(workspace, label) {
  const fingerprint = crypto.createHash("sha256").update(`renew-${label}`).digest("hex");
  const profileRow = await pool.query(
    `INSERT INTO certificate_profiles (workspace_id, name, status, source, source_ref, issuer_id, renew_before_days, key_mode, public_metadata, created_by)
     VALUES ($1, $2, 'active', 'manual', $3, NULL, 30, 'agent-local', $4::jsonb, $5) RETURNING id`,
    [workspace, `profile-${label}`, `ref:${label}`, JSON.stringify({ renewalProfile: profile() }), owner],
  );
  const cert = await pool.query(
    `INSERT INTO managed_certificates
       (workspace_id, source, source_ref, fingerprint_sha256, common_name, issuer, not_after, key_mode, key_reference, subject_alt_names, profile_id)
     VALUES ($1, 'agent_filesystem', $4, $2, 'app.example.com', 'CN=Example CA', NOW() + INTERVAL '20 days',
             'agent-local', 'vault://SENTINEL_KEY_REF', ARRAY['app.example.com']::text[], $3) RETURNING id`,
    [workspace, fingerprint, profileRow.rows[0].id, `file:///SENTINEL_SOURCE/${label}.pem`],
  );
  const identity = await pool.query(
    "SELECT id FROM certops_certificate_identities WHERE workspace_id = $1 AND fingerprint_sha256 = $2",
    [workspace, fingerprint],
  );
  return { managedId: cert.rows[0].id, identityId: identity.rows[0].id, fingerprint, profileId: profileRow.rows[0].id };
}

function buildApp() {
  const server = express();
  server.use(express.json());
  server.use("/api", guardOperatorCredentials);
  server.use("/auth", guardOperatorCredentials);
  server.use(require("../../apps/api/middleware/automation-token-boundary").guardAutomationTokenRoutes);
  server.use(require("../../apps/api/routes/automation-renewals"));
  server.use(
    "/api/v1/workspaces/:id",
    (req, res, next) => {
      const id = req.headers["x-test-user"];
      if (!id) return res.status(401).json({ error: "Not authenticated" });
      req.user = { id: Number(id) };
      return next();
    },
    loadWorkspace,
    requireWorkspaceMembership,
  );
  server.use(require("../../apps/api/routes/operator"));
  server.use(require("../../apps/api/routes/certops"));
  return server;
}

const as = (userId) => ({ "x-test-user": String(userId) });
const post = (route, body, who = credential) =>
  request(app).post(route).set("Authorization", `Bearer ${who}`).send(body);
const get = (route, who = credential) => request(app).get(route).set("Authorization", `Bearer ${who}`);

async function newConnection(userId, scopes = WRITE, roleCeiling = "workspace_manager") {
  const created = await connections.createConnection({ workspaceId, userId, name: `c-${++sequence}`, scopes, roleCeiling });
  return { credential: created.plaintextCredential, id: created.connection.id };
}

// Preview and submit in one step, each with its own plan and request id.
const fileRequest = async (who = credential, identityId = certA.identityId) =>
  submit((await preview(identityId, who)).body, crypto.randomUUID(), who);
const mustFile = async (who = credential, identityId = certA.identityId) => {
  const response = await fileRequest(who, identityId);
  assert.equal(response.status, 201, `could not file a request: ${response.status} ${JSON.stringify(response.body)}`);
  return response.body;
};
const preview = (identityId = certA.identityId, who = credential) => post("/api/v1/operator/renewals/preview", { identityId }, who);
const submit = (plan, requestId = crypto.randomUUID(), who = credential) =>
  post("/api/v1/operator/renewals/requests", { planId: plan.planId, planHash: plan.planHash, requestId }, who);

async function jobRow(jobId) {
  return (await pool.query("SELECT * FROM certificate_jobs WHERE id = $1", [jobId])).rows[0];
}
async function countJobs(subjectId) {
  return (await pool.query("SELECT COUNT(*)::int AS n FROM certificate_jobs WHERE workspace_id = $1 AND subject_id = $2 AND operation = 'renew'", [workspaceId, String(subjectId)])).rows[0].n;
}
// The per-CA capacity gate counts renewals in flight, which is shared state.
// Tests that need room start from nothing in flight, and the one that tests the
// gate itself fills it deliberately.
async function clearInFlight() {
  await pool.query(
    `UPDATE certificate_jobs SET status = 'cancelled', canceled_at = NOW(), updated_at = NOW()
      WHERE workspace_id = $1 AND operation = 'renew' AND status IN ('pending_approval','approved','pending','claimed','running')`,
    [workspaceId],
  );
}
async function restoreRoles() {
  await member(manager, workspaceId, "workspace_manager");
  await member(approver, workspaceId, "workspace_manager");
  await member(viewer, workspaceId, "viewer");
}
async function setWorkspaceWrites(value) {
  await pool.query("UPDATE workspaces SET operator_writes_enabled = $2 WHERE id = $1", [workspaceId, value]);
}

describe("operator renew requests on PostgreSQL", { concurrency: false }, () => {
  before(async () => {
    assert.match(process.env.DB_NAME || "", /_mcp_test$/, "Use a disposable *_mcp_test database");
    process.env.MCP_OPERATOR_INTERFACE_ENABLED = "true";
    process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
    process.env.CERTOPS_ENABLED = "true";
    owner = await createUser("owner");
    manager = await createUser("manager");
    approver = await createUser("approver");
    viewer = await createUser("viewer");
    workspaceId = await createWorkspace(owner);
    otherWorkspaceId = await createWorkspace(owner);
    await member(manager, workspaceId, "workspace_manager");
    await member(approver, workspaceId, "workspace_manager");
    await member(viewer, workspaceId, "viewer");
    certA = await seedRenewable(workspaceId, "a");
    await setWorkspaceWrites(true);
    await pool.query("UPDATE workspaces SET certops_require_approval_always = TRUE WHERE id = $1", [workspaceId]);
    app = buildApp();
    ({ credential, id: connectionId } = await newConnection(manager));
  });

  it("freezes discovered names on first renewal and refuses a stale review", async () => {
    const cert = await seedRenewable(workspaceId, "dns-setup");
    const names = ["app.example.com", "*.example.com"];
    await pool.query(
      `UPDATE managed_certificates SET status='active', profile_id=NULL, deployed_cert_path='/etc/ssl/site.pem',
         subject_alt_names=$2 WHERE id=$1`,
      [cert.managedId, ["DNS:app.example.com", "DNS:*.Example.com"]],
    );
    const setup = sans => request(app)
      .post(`/api/v1/workspaces/${workspaceId}/certops/certificates/${cert.managedId}/renewal-setup`)
      .set(as(manager)).send({ payload: {
        caEndpoint: "https://acme.example.test/directory", commandRef: "renew.web",
        dnsZone: "example.com", dnsProvider: "cloudflare", sans,
      } });
    try {
      const stale = await setup([names[0]]);
      assert.equal(stale.status, 400, JSON.stringify(stale.body));
      assert.equal(stale.body.code, "CERTOPS_JOB_EXECUTION_FIELD_INVALID");
      assert.equal(await countJobs(cert.managedId), 0);
      const accepted = await setup();
      assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
      const { payload } = await jobRow(accepted.body.job.id);
      assert.deepEqual(payload.sans, names);
      const { resolveJobSans } = require("../../packages/agent/src");
      assert.deepEqual(resolveJobSans(payload).sans, names);
    } finally {
      await clearInFlight();
    }
  });

  it("keeps renewal automation workspace-owned and independent from MCP gates", async () => {
    const { createAutomationToken, revokeAutomationToken } = require("../../apps/api/services/automationTokens");
    const base = `/api/v1/workspaces/${workspaceId}/automation-renewals`;
    const makeToken = scopes => createAutomationToken({
      workspaceId, userId: manager, options: { name: "Pipeline example", scopes, days: 30, track: false },
    });
    const token = await makeToken(["renew"]);
    const other = await makeToken(["renew"]);
    const scan = await makeToken(["scan"]);
    const raw = token.plaintextToken;
    const setApproval = enabled => pool.query(
      "UPDATE workspaces SET certops_require_approval_always = $2 WHERE id = $1", [workspaceId, enabled],
    );
    await setWorkspaceWrites(false);
    process.env.MCP_OPERATOR_INTERFACE_ENABLED = "false";
    process.env.MCP_OPERATOR_WRITES_ENABLED = "false";
    try {
      const payload = { identityId: certA.identityId };
      assert.equal((await post(`${base}/preview`, payload, scan.plaintextToken)).status, 403);
      assert.equal((await post(`${base}/preview`, payload, credential)).status, 403);
      assert.equal((await post(`${base}/preview`, payload, raw).set("Cookie", "session=example")).status, 401);
      assert.equal((await post(`/api/v1/workspaces/${otherWorkspaceId}/automation-renewals/preview`, payload, raw)).status, 403);
      assert.equal((await post(`${base}/preview`, payload, raw)).status, 201);
      await pool.query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [workspaceId]);
      assert.equal((await post(`${base}/preview`, payload, raw)).body.code, "CERTOPS_WORKSPACE_PAUSED");
      await pool.query("UPDATE workspaces SET certops_paused = FALSE WHERE id = $1", [workspaceId]);
      const planned = await post(`${base}/preview`, payload, raw);
      assert.equal(planned.status, 201, JSON.stringify(planned.body));
      const { planId, planHash } = planned.body;
      const submission = { planId, planHash, requestId: crypto.randomUUID() };
      const { createRenewPlan, submitRenewRequest } = require("../../apps/api/services/operator/renewRequests");
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const automationToken = { id: token.token.id, workspace_id: workspaceId, scopes: ["renew"] };
        await client.query("UPDATE workspace_automation_tokens SET scopes=ARRAY['scan'] WHERE id=$1", [token.token.id]);
        await assert.rejects(submitRenewRequest({ client, automationToken, ...submission }), { code: "AUTOMATION_SCOPE_DENIED" });
        await client.query("UPDATE workspace_automation_tokens SET revoked_at=NOW() WHERE id=$1", [token.token.id]);
        await assert.rejects(createRenewPlan({ client, automationToken, ...payload }), { code: "AUTOMATION_TOKEN_UNAUTHORIZED" });
        await assert.rejects(submitRenewRequest({ client, automationToken, ...submission }), { code: "AUTOMATION_TOKEN_UNAUTHORIZED" });
      } finally {
        await client.query("ROLLBACK");
        client.release();
      }
      assert.equal((await post(`${base}/requests`, submission, other.plaintextToken)).status, 409);
      assert.equal((await post(`${base}/requests`, { ...submission, planHash: "0".repeat(64) }, raw)).status, 409);
      assert.equal((await post(`${base}/requests`, { ...submission, requiresApproval: false }, raw)).status, 400);
      await setApproval(false);
      assert.equal((await post(`${base}/requests`, submission, raw)).body.code, "OPERATOR_INTENT_STALE");
      await setApproval(true);
      const results = await Promise.all([post(`${base}/requests`, submission, raw), post(`${base}/requests`, submission, raw)]);
      assert.deepEqual(results.map(result => result.status).sort(), [200, 201], JSON.stringify(results.map(result => result.body)));
      const [{ body: result }] = results;
      assert.equal(result.state, "pending_approval");
      assert.equal(results[1].body.jobId, result.jobId);
      assert.equal((await jobRow(result.jobId)).requested_by_user_id, null);
      assert.equal((await get(`${base}/requests/${result.requestRecordId}`, other.plaintextToken)).status, 404);
      await pool.query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [workspaceId]);
      assert.equal((await get(`${base}/requests/${result.requestRecordId}`, raw)).body.state, "pending_approval");
      assert.equal((await post(`${base}/requests`, submission, raw)).body.replayed, true);
      await pool.query("UPDATE workspaces SET certops_paused = FALSE WHERE id = $1", [workspaceId]);
      assert.equal((await post(`/api/v1/certops/jobs/${result.jobId}/approve`, {}, raw)).status, 401);
      const events = await pool.query(
        "SELECT actor_user_id, metadata FROM audit_events WHERE workspace_id = $1 AND action = 'AUTOMATION_RENEWAL_REQUESTED'",
        [workspaceId],
      );
      assert.equal(events.rowCount, 1);
      assert.equal(events.rows[0].actor_user_id, null);
      assert.equal(events.rows[0].metadata.automation_token_id, token.token.id);
      assert.equal(events.rows[0].metadata.auth_method, "workspace_automation_token");
      assert.equal(events.rows[0].metadata.auth_transport, "http_api");
      assert.ok(!JSON.stringify(events.rows).includes(raw));
      const jobs = `/api/v1/workspaces/${workspaceId}/certops/jobs`;
      const job = `${jobs}/${result.jobId}`;
      const approve = (id, body = {}) => request(app).post(`${job}/approve`).set(as(id)).send(body);
      assert.equal((await approve(viewer)).status, 403);
      const denied = await approve(manager);
      assert.equal(denied.status, 403, JSON.stringify(denied.body));
      assert.equal(denied.body.code, "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN");
      for (const id of [manager, approver]) {
        const listed = await request(app).get(jobs).set(as(id));
        assert.equal(listed.status, 200, JSON.stringify(listed.body));
        const item = listed.body.items.find(entry => entry.id === result.jobId);
        assert.equal(item.requestedViaAutomationToken, true);
        assert.equal(item.isAutomationTokenCreator, id === manager);
        assert.equal(item.soloConfirmationEligible, false);
        assert.equal(item.requestedByUserId, null);
        assert.ok(!JSON.stringify(item).includes(token.token.id));
        const detail = await request(app).get(job).set(as(id));
        assert.equal(detail.status, 200, JSON.stringify(detail.body));
        assert.equal(detail.body.job.requestedViaAutomationToken, true);
        assert.equal(detail.body.job.isAutomationTokenCreator, id === manager);
      }
      const previous = process.env.CERTOPS_DISABLE_JOB_APPROVALS;
      process.env.CERTOPS_DISABLE_JOB_APPROVALS = "true";
      try {
        for (const enabled of [true, false]) {
          await setApproval(enabled);
          const review = await request(app).get(`${job}/approval-review`).set(as(manager));
          assert.equal(review.status, 200, JSON.stringify(review.body));
          assert.deepEqual(review.body.soloReview, { canConfirm: false, reviewHash: null });
          const solo = await approve(manager, { soloConfirm: true });
          assert.equal(solo.status, 403, JSON.stringify(solo.body));
          assert.equal(solo.body.code, "CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE");
          assert.equal((await jobRow(result.jobId)).status, "pending_approval");
        }
      } finally {
        await setApproval(true);
        if (previous === undefined) delete process.env.CERTOPS_DISABLE_JOB_APPROVALS;
        else process.env.CERTOPS_DISABLE_JOB_APPROVALS = previous;
      }
      await revokeAutomationToken({ workspaceId, tokenId: token.token.id, userId: owner });
      assert.equal((await get(`${base}/requests/${result.requestRecordId}`, raw)).status, 401);
      assert.equal((await approve(manager)).status, 403);
      const accepted = await approve(approver);
      assert.equal(accepted.status, 200, JSON.stringify(accepted.body));
      const approved = await jobRow(result.jobId);
      assert.equal(approved.status, "pending");
      assert.equal(approved.approved_by_user_id, approver);
      await clearInFlight();
      await setApproval(false);
      const queuedPlan = await post(`${base}/preview`, payload, other.plaintextToken);
      const queued = await post(`${base}/requests`, {
        planId: queuedPlan.body.planId, planHash: queuedPlan.body.planHash, requestId: crypto.randomUUID(),
      }, other.plaintextToken);
      assert.equal(queued.status, 201, JSON.stringify(queued.body));
      assert.equal(queued.body.state, "pending");
      const direct = await jobRow(queued.body.jobId);
      assert.equal(direct.status, "pending");
      assert.equal(direct.approved_by_user_id, null);
      assert.equal(direct.approved_at, null);
      assert.equal((await pool.query("SELECT 1 FROM certops_job_approvals WHERE job_id = $1", [direct.id])).rowCount, 0);
      const duplicate = await post(`${base}/preview`, payload, other.plaintextToken);
      assert.equal(duplicate.status, 409);
      assert.deepEqual([duplicate.body.code, duplicate.body.jobId],
        ["CERTOPS_RENEWAL_ALREADY_IN_PROGRESS", direct.id]);
      const third = await makeToken(["renew"]);
      const hiddenReference = await post(`${base}/preview`, payload, third.plaintextToken);
      assert.equal(hiddenReference.status, 409);
      assert.equal(hiddenReference.body.code, duplicate.body.code);
      assert.equal(Object.hasOwn(hiddenReference.body, "jobId"), false);
    } finally {
      await clearInFlight();
      await setApproval(true);
      await pool.query("UPDATE workspaces SET certops_paused = FALSE WHERE id = $1", [workspaceId]);
      await setWorkspaceWrites(true);
      process.env.MCP_OPERATOR_INTERFACE_ENABLED = "true";
      process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
    }
  });

  const run = async (fn) => {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await fn(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  };

  it("keeps HTTP-01 setup and manual renewals on the agent serving the webroot", async () => {
    const deployed = crypto.randomUUID();
    const other = crypto.randomUUID();
    for (const id of [deployed, other]) {
      await pool.query(
        `INSERT INTO certops_agents(id, workspace_id, agent_id, name, agent_version, protocol_version,
           credential_prefix, credential_hash, status, platform, declared_target_selectors, declared_capabilities, capabilities_updated_at)
         VALUES($1, $2, $3, $4, '0.24.0', '1.0.0', $5, $6, 'active', 'linux', $7, $8, NOW())`,
        [id, workspaceId, crypto.randomUUID(), "web-" + id, "ttagent_" + crypto.randomBytes(8).toString("hex"),
          crypto.randomBytes(32).toString("hex"), JSON.stringify(["app.example.com"]),
          JSON.stringify(["acme-http01-webroot-v1", "evidence-claim-binding-v1"])],
      );
    }
    const base = `/api/v1/workspaces/${workspaceId}/certops`;
    const target = { type: "domain", reference: "app.example.com", certPath: "/etc/ssl/app.pem" };
    const renewalProfile = { ...profile(), target, deploymentTargets: [target], challenge: { type: "http-01", webrootRef: "site" } };
    delete renewalProfile.dns;
    try {
      for (const setup of [true, false]) {
        await clearInFlight();
        const cert = await seedRenewable(workspaceId, setup ? "http-setup" : "http-manual");
        await pool.query("UPDATE certificate_profiles SET public_metadata=$2 WHERE id=$1",
          [cert.profileId, JSON.stringify({ renewalProfile })]);
        await pool.query(
          "UPDATE managed_certificates SET status='active', deployed_agent_id=$2, deployed_cert_path=$3, profile_id=$4 WHERE id=$1",
          [cert.managedId, deployed, setup ? "/etc/ssl/setup.pem" : target.certPath, setup ? null : cert.profileId],
        );
        const path = setup ? `${base}/certificates/${cert.managedId}/renewal-setup` : `${base}/jobs`;
        const body = setup
          ? { payload: { challengeType: "http-01", webrootRef: "site", commandRef: "renew.web", caEndpoint: "https://acme.example.test/directory" } }
          : { operation: "renew", subjectType: "managed_certificate", subjectId: cert.managedId };
        const send = assignedAgentId => request(app).post(path).set(as(manager)).send({ ...body, assignedAgentId });
        if (setup) {
          for (const field of ["dnsProvider", "dnsZone"]) {
            const bad = await request(app).post(path).set(as(manager))
              .send({ payload: { ...body.payload, [field]: null } });
            assert.equal(bad.status, 400, JSON.stringify(bad.body));
            assert.equal(bad.body.code, "CERTOPS_JOB_EXECUTION_FIELD_INVALID");
          }
        }
        const refused = await send(other);
        assert.equal(refused.status, 409, JSON.stringify(refused.body));
        assert.equal(refused.body.code, "CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE");
        assert.equal(await countJobs(cert.managedId), 0);
        for (const agentId of [undefined, deployed]) {
          const accepted = await send(agentId);
          assert.equal(accepted.status, 201, JSON.stringify(accepted.body));
          assert.equal((await jobRow(accepted.body.job.id)).assigned_agent_id, deployed);
          await clearInFlight();
        }
        await pool.query("UPDATE certops_agents SET status='retired', retired_at=NOW() WHERE id=$1", [deployed]);
        for (const agentId of [undefined, deployed, other]) {
          const denied = await send(agentId);
          assert.equal(denied.status, 409, JSON.stringify(denied.body));
          assert.equal(denied.body.code, "CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE");
        }
        await pool.query("UPDATE certops_agents SET status='active', retired_at=NULL WHERE id=$1", [deployed]);
      }
    } finally {
      await clearInFlight();
    }
  });

  it("binds Windows ACME store renewals to the original agent for tokens and assistants", async () => {
    const { createAutomationToken } = require("../../apps/api/services/automationTokens");
    const token = await createAutomationToken({
      workspaceId, userId: manager, options: { name: "Store renewals", scopes: ["renew"], days: 30, track: false },
    });
    const agentId = crypto.randomUUID();
    await pool.query(
      `INSERT INTO certops_agents(id, workspace_id, agent_id, name, agent_version, protocol_version,
         credential_prefix, credential_hash, status, platform, declared_target_selectors, declared_capabilities, capabilities_updated_at)
       VALUES($1, $2, $3, 'ACME', '0.18.0', '1.0.0', $4, $5, 'active', 'win32', $6, $7, NOW())`,
      [agentId, workspaceId, crypto.randomUUID(), "ttagent_" + crypto.randomBytes(8).toString("hex"),
        crypto.randomBytes(32).toString("hex"), JSON.stringify(["app.example.com"]),
        JSON.stringify(["windows-store-only-acme-v1", "evidence-claim-binding-v1"])],
    );
    const renewalProfile = {
      ...profile(), target: { type: "windows-cert-store", reference: "app.example.com", store: "My" },
      deploymentTargets: [], verification: { host: null, port: null, requireMatch: false },
    };
    try {
      const assistant = await newConnection(manager);
      for (const [source, base, secret] of [
        ["token", `/api/v1/workspaces/${workspaceId}/automation-renewals`, token.plaintextToken],
        ["assistant", "/api/v1/operator/renewals", assistant.credential],
      ]) {
        const cert = await seedRenewable(workspaceId, `store-${source}`);
        await pool.query("UPDATE certificate_profiles SET public_metadata=$2 WHERE id=$1",
          [cert.profileId, JSON.stringify({ renewalProfile })]);
        await pool.query(
          `UPDATE managed_certificates SET source='agent_issuance', status='active', source_ref=$3,
             key_mode='os-store-managed', deployed_agent_id=$2 WHERE id=$1`,
          [cert.managedId, agentId, crypto.randomUUID()],
        );
        const plan = async () => {
          const response = await post(`${base}/preview`, { identityId: cert.identityId }, secret);
          assert.equal(response.status, 201, JSON.stringify(response.body));
          const { planId, planHash } = response.body;
          return { planId, planHash, requestId: crypto.randomUUID() };
        };
        const body = await plan();
        const send = input => post(`${base}/requests`, input, secret);
        await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW()-INTERVAL '2 days' WHERE id=$1", [agentId]);
        const staleAgent = await send(body);
        assert.equal(staleAgent.status, 400, JSON.stringify(staleAgent.body));
        assert.equal(staleAgent.body.code, "CERTOPS_ACME_STORE_INVALID");
        assert.match(staleAgent.body.error, /original agent's capabilities/);
        assert.equal(await countJobs(cert.managedId), 0);
        await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW() WHERE id=$1", [agentId]);
        const result = await send(body);
        assert.equal(result.status, 201, JSON.stringify(result.body));
        const job = await jobRow(result.body.jobId);
        assert.equal(job.status, "pending_approval");
        assert.equal(job.assigned_agent_id, agentId);
        assert.equal((await send(body)).body.jobId, job.id);
        const open = await send(await plan());
        assert.equal(open.status, 409, JSON.stringify(open.body));
        assert.equal(open.body.code, "CERTOPS_ACME_STORE_ORDER_UNCERTAIN");
        assert.match(open.body.error, /Resolve the existing Windows store enrollment/);
        assert.equal(await countJobs(cert.managedId), 1);
        const enrollmentState = async id => (await pool.query(
          "SELECT state FROM certops_acme_store_enrollments WHERE workspace_id=$1 AND original_job_id=$2",
          [workspaceId, id],
        )).rows[0].state;
        if (source === "token") {
          await pool.query("UPDATE operator_action_requests SET approval_expires_at=NOW()-INTERVAL '1 minute' WHERE job_id=$1", [job.id]);
          const worker = await import("../../apps/worker/src/certops-worker.js");
          const env = Object.fromEntries(Object.values(worker.CERTOPS_SWEEP_CONFIG)
            .map(({ enableEnv }) => [enableEnv, "false"]));
          env.CERTOPS_SWEEP_OPERATOR_REQUESTS_ENABLED = "true";
          const maintenance = await worker.runCertOpsMaintenance({
            dbPool: pool,
            env,
            log: { info() {}, warn() {}, error() {} },
            pushMetricsFn: async () => {},
          });
          assert.equal(maintenance.operatorRequestSweep.status, "success");
          assert.deepEqual(maintenance.operatorRequestSweep.result, { lapsed: 1, orphaned: 0 });
          const expiredRequest = await pool.query(
            "SELECT state_override, state_reason FROM operator_action_requests WHERE job_id=$1",
            [job.id],
          );
          assert.deepEqual(expiredRequest.rows[0], {
            state_override: "expired",
            state_reason: "approval_window_ended",
          });
        } else {
          const { reapExpiredLeases } = await import("../../apps/worker/src/certops-worker.js");
          const workerClient = await pool.connect();
          try {
            await pool.query(
              `UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=$3,
                attempt_count=1,lease_expires_at=NOW()-INTERVAL '10 hours' WHERE id=$1`,
              [job.id, crypto.randomUUID(), agentId],
            );
            const sweep = await reapExpiredLeases({ client: workerClient, batchSize: 1 });
            assert.equal(sweep.requeued, 1);
            assert.equal((await jobRow(job.id)).status, "pending");
          } finally {
            workerClient.release();
          }
          const withdrawn = await post(`/api/v1/operator/requests/${result.body.requestRecordId}/cancel`, {}, secret);
          assert.equal(withdrawn.status, 200, JSON.stringify(withdrawn.body));
        }
        assert.equal((await jobRow(job.id)).status, "cancelled");
        assert.equal(await enrollmentState(job.id), "cancelled_no_effect");
        const next = await send(await plan());
        assert.equal(next.status, 201, JSON.stringify(next.body));
        assert.equal(await enrollmentState(next.body.jobId), "keygen_intent");
        if (source === "token") {
          const rejected = await request(app).post(`/api/v1/workspaces/${workspaceId}/certops/jobs/${next.body.jobId}/reject`)
            .set(as(manager)).send({ reason: "Superseded renewal" });
          assert.equal(rejected.status, 200, JSON.stringify(rejected.body));
          assert.equal((await jobRow(next.body.jobId)).status, "rejected");
          assert.equal(await enrollmentState(next.body.jobId), "cancelled_no_effect");
          // Earlier versions could leave a cancelled job holding its order.
          const legacy = await send(await plan());
          assert.equal(legacy.status, 201, JSON.stringify(legacy.body));
          await pool.query("UPDATE certificate_jobs SET status='cancelled',canceled_at=NOW() WHERE id=$1", [legacy.body.jobId]);
          const recovered = await send(await plan());
          assert.equal(recovered.status, 201, JSON.stringify(recovered.body));
          assert.equal(await enrollmentState(legacy.body.jobId), "cancelled_no_effect");
          await pool.query("UPDATE certificate_jobs SET status='cancelled',canceled_at=NOW(),attempt_count=1 WHERE id=$1", [recovered.body.jobId]);
          const blocked = await send(await plan());
          assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
          assert.equal(blocked.body.code, "CERTOPS_ACME_STORE_ORDER_UNCERTAIN");
          assert.equal(await enrollmentState(recovered.body.jobId), "keygen_intent");
          const persistence = require("../../apps/api/services/certops/acmeStorePersistence");
          const lookup = jobId => persistence.lookupAcmeStoreRecoveryByJob({ client: pool, workspaceId, jobId });
          const uncertain = await lookup(recovered.body.jobId);
          assert.equal(uncertain.outcomeUncertain, true);
          assert.equal(uncertain.recoveryAvailable, false);
        } else {
          await connections.revokeConnection({ workspaceId, connectionId: assistant.id, revokedBy: manager });
          assert.equal((await jobRow(next.body.jobId)).status, "cancelled");
          assert.equal(await enrollmentState(next.body.jobId), "cancelled_no_effect");

          const tokenRoute = `/api/v1/workspaces/${workspaceId}/automation-renewals`;
          const tokenPlan = await post(`${tokenRoute}/preview`, { identityId: cert.identityId }, token.plaintextToken);
          assert.equal(tokenPlan.status, 201, JSON.stringify(tokenPlan.body));
          const queued = await post(`${tokenRoute}/requests`, {
            planId: tokenPlan.body.planId, planHash: tokenPlan.body.planHash, requestId: crypto.randomUUID(),
          }, token.plaintextToken);
          assert.equal(queued.status, 201, JSON.stringify(queued.body));
          const jobId = queued.body.jobId;
          const persistence = require("../../apps/api/services/certops/acmeStorePersistence");
          const { rows: [enrollment] } = await pool.query(
            "SELECT id,container_name,request_sha256 FROM certops_acme_store_enrollments WHERE workspace_id=$1 AND original_job_id=$2",
            [workspaceId, jobId],
          );
          const claimId = crypto.randomUUID();
          await pool.query(
            `UPDATE certificate_jobs SET status='running',claim_id=$2,claimed_by_agent_id=$3,attempt_count=1,
              started_at=NOW(),lease_renewed_at=NOW(),lease_expires_at=NOW()+INTERVAL '5 minutes' WHERE id=$1`,
            [jobId, claimId, agentId],
          );
          const spki = "b".repeat(64);
          const record = (state, fields, currentJobId = jobId, currentClaim = claimId) => run(client => persistence.applyAcmeStoreReceiptTx({
            client, workspaceId, enrollmentId: enrollment.id, authenticatedAgentRowId: agentId, claimId: currentClaim,
            receiptId: crypto.randomUUID(),
            evidence: {
              agentId, jobId: currentJobId, enrollmentId: enrollment.id, claimId: currentClaim, state,
              containerName: enrollment.container_name, requestSha256: enrollment.request_sha256,
              csrSha256: "a".repeat(64), csrSpkiSha256: spki, ...fields,
            },
          }));
          await record("prepared");
          await record("submitting");
          await record("issued", { leafSpkiSha256: spki, fingerprintSha256: "c".repeat(64) });
          // An older installation may already have a terminal cancellation with a durable receipt.
          await pool.query(
            `UPDATE certificate_jobs SET status='cancelled',canceled_at=NOW(),
              claim_id=NULL,claimed_by_agent_id=NULL,lease_expires_at=NULL WHERE id=$1`,
            [jobId],
          );
          const lookup = () => persistence.lookupAcmeStoreRecoveryByJob({ client: pool, workspaceId, jobId });
          assert.deepEqual(await lookup(), {
            enrollmentId: enrollment.id, state: "issued", outcomeUncertain: true, recoveryAvailable: true,
          });
          const continuation = await run(client => persistence.continueAcmeStoreEnrollmentTx({
            client, workspaceId, enrollmentId: enrollment.id, orphanedJobId: jobId,
            actorUserId: owner, acknowledgeUnknownEffect: true, reason: "Resume the recorded order on its owner",
          }));
          assert.equal(continuation.created, true);
          const continuationJob = await jobRow(continuation.jobId);
          assert.equal(continuationJob.operation, "continue-enrollment");
          assert.equal(continuationJob.assigned_agent_id, agentId);
          assert.equal(continuationJob.status, "pending_approval");
          const binding = await run(client => persistence.loadAcmeStoreBindingTx({
            client, workspaceId, jobId: continuation.jobId, agentId,
          }));
          assert.equal(binding.enrollmentId, enrollment.id);
          assert.equal(binding.originalJobId, jobId);
          assert.equal(binding.requestSha256, enrollment.request_sha256);
          assert.equal((await lookup()).recoveryAvailable, false);
          const audit = await pool.query(`SELECT actor_user_id FROM audit_events
            WHERE workspace_id=$1 AND action='CERTOPS_ACME_STORE_RECOVERY_REQUESTED'
              AND metadata->>'continuationJobId'=$2`, [workspaceId, continuation.jobId]);
          assert.deepEqual(audit.rows, [{ actor_user_id: owner }]);
          const continuationClaim = crypto.randomUUID();
          await pool.query(
            `UPDATE certificate_jobs SET status='running',claim_id=$2,claimed_by_agent_id=$3,
              lease_expires_at=NOW()+INTERVAL '5 minutes' WHERE id=$1`,
            [continuation.jobId, continuationClaim, agentId],
          );
          const fingerprintSha256 = "c".repeat(64);
          await record("installing", { fingerprintSha256 }, continuation.jobId, continuationClaim);
          await record("installed", {
            fingerprintSha256, store: "LocalMachine\\My",
            keyPossessionVerified: true, machineKey: true, nonExportable: true,
          }, continuation.jobId, continuationClaim);
          await run(async client => {
            await client.query("UPDATE certificate_jobs SET status='succeeded',completed_at=NOW() WHERE id=$1", [continuation.jobId]);
            await persistence.reconcileAcmeStoreRecoveryTx({ client, workspaceId, jobId: continuation.jobId, agentId });
          });
          const historical = await jobRow(jobId);
          assert.equal(historical.status, "cancelled");
          assert.equal(historical.needs_operator_reconciliation, false);
          assert.equal(historical.result_metadata.reconciliationJobId, continuation.jobId);
        }
        await clearInFlight();
      }
    } finally {
      await clearInFlight();
    }
  });

  after(async () => {
    delete process.env.MCP_OPERATOR_INTERFACE_ENABLED;
    delete process.env.MCP_OPERATOR_WRITES_ENABLED;
    delete process.env.CERTOPS_ENABLED;
    await pool.end();
  });

  it("approves first renewal setup before linking a profile on verified success", async () => {
    const { handleProfileDerivationIntent } = await import("../../apps/worker/src/certops-worker.js");
    const agent = crypto.randomUUID();
    await pool.query(
      `INSERT INTO certops_agents(id, workspace_id, agent_id, name, agent_version, protocol_version,
         credential_prefix, credential_hash, status, platform, declared_capabilities, capabilities_updated_at)
       VALUES($1, $2, $3, 'Setup', '0.24.0', '1.0.0', $4, $5, 'active', 'linux', $6, NOW())`,
      [agent, workspaceId, crypto.randomUUID(), "ttagent_" + crypto.randomBytes(8).toString("hex"),
        crypto.randomBytes(32).toString("hex"), JSON.stringify(["acme-http01-webroot-v1", "evidence-claim-binding-v1"])],
    );
    const path = `/api/v1/workspaces/${workspaceId}/certops`;
    try {
      for (const http of [false, true]) {
        await clearInFlight();
        await pool.query("UPDATE workspaces SET certops_require_approval_always=$2 WHERE id=$1", [workspaceId, http]);
        const cert = await seedRenewable(workspaceId, http ? "approval-http" : "approval-dns");
        const certPath = http ? "/etc/ssl/http.pem" : "/etc/ssl/dns.pem";
        await pool.query("UPDATE managed_certificates SET status='active', profile_id=NULL, deployed_agent_id=$2, deployed_cert_path=$3 WHERE id=$1",
          [cert.managedId, agent, certPath]);
        const payload = {
          commandRef: "renew.web", caEndpoint: "https://acme.example.test/directory",
          ...(http ? { challengeType: "http-01", webrootRef: "site" } : { dnsProvider: "cloudflare", dnsZone: "example.com" }),
        };
        const setup = await request(app).post(`${path}/certificates/${cert.managedId}/renewal-setup`)
          .set(as(manager)).send({ payload, requiresApproval: !http });
        assert.equal(setup.status, 201, JSON.stringify(setup.body));
        const job = await jobRow(setup.body.job.id);
        assert.equal(job.status, "pending_approval");
        const snapshot = job.payload.renewalProfile;
        assert.equal(snapshot.profileId, null);
        assert.equal(snapshot.target.certPath, certPath);
        assert.equal(snapshot.acme.commandRef, payload.commandRef);
        assert.equal(snapshot.ca.endpoint, payload.caEndpoint);
        assert.deepEqual(snapshot.sanPolicy.sans, ["app.example.com"]);
        assert.equal(snapshot.keyRotationPolicy.rotateOnRenew, false);
        if (http) assert.deepEqual(snapshot.challenge, { type: "http-01", webrootRef: "site" });
        else assert.deepEqual(snapshot.dns, { provider: "cloudflare", zone: "example.com" });

        const decide = user => request(app).post(`${path}/jobs/${job.id}/approve`).set(as(user)).send({ reason: "Reviewed setup" });
        assert.equal((await decide(manager)).status, 403);
        const approved = await decide(approver);
        assert.equal(approved.status, 200, JSON.stringify(approved.body));
        const pending = await jobRow(job.id);
        assert.equal(pending.status, "pending");
        assert.deepEqual(pending.payload, job.payload);
        assert.ok(pending.approved_payload_hash);
        const linkedProfile = async () => (await pool.query("SELECT profile_id FROM managed_certificates WHERE id=$1", [cert.managedId])).rows[0].profile_id;
        assert.equal(await linkedProfile(), null);

        // Simulate the agent's verified result and run the real outbox handler.
        const row = (await pool.query(
          `UPDATE certops_outbox SET claim_id=gen_random_uuid(), claimed_until=NOW()+INTERVAL '1 minute'
            WHERE workspace_id=$1 AND event_type='profile_derivation_requested' AND payload->>'jobId'=$2 RETURNING *`,
          [workspaceId, job.id],
        )).rows[0];
        const derive = () => handleProfileDerivationIntent({ dbPool: pool, row, claimId: row.claim_id, payload: row.payload });
        assert.equal((await derive()).deferred, true);
        const claim = crypto.randomUUID();
        await pool.query("UPDATE certificate_jobs SET status='succeeded',claim_id=$2,completed_at=NOW() WHERE id=$1", [job.id, claim]);
        await pool.query(
          `INSERT INTO certificate_evidence(workspace_id,job_id,claim_id,evidence_type,metadata)
           VALUES($1,$2,$3,'validation.passed','{"step":"verify"}')`, [workspaceId, job.id, claim],
        );
        assert.equal((await derive()).terminalStatus, "succeeded");
        assert.ok(await linkedProfile());
      }
    } finally {
      await clearInFlight();
      await pool.query("UPDATE workspaces SET certops_require_approval_always=TRUE WHERE id=$1", [workspaceId]);
    }
  });

  it("reviews issuance, follows workspace approval, and does not repeat a request", async () => {
    const c = await newConnection(manager, ["mcp:identity:read", "mcp:certs:read", "mcp:jobs:read", "mcp:issue:request"]);
    const agent = (await pool.query(
      `INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status)
       VALUES($1,$2,'Issuance fixture','0.18.0','1.0.0',$3,$4,'active') RETURNING id`,
      [workspaceId, crypto.randomUUID(), "ttagent_" + crypto.randomBytes(8).toString("hex"), crypto.randomBytes(32).toString("hex")],
    )).rows[0];
    const issuance = { agentId: agent.id, commonName: "example.test", sans: ["example.test"],
      commandRef: "certbot", caEndpoint: "https://ca.example.test/directory", dnsZone: "example.test",
      dnsProvider: "cloudflare", certPath: "/etc/ssl/certs/private-fixture.pem" };
    const previewIssue = () => post("/api/v1/operator/issuance/preview", { issuance }, c.credential);
    const submitIssue = (plan, requestId = crypto.randomUUID(), input = issuance) =>
      post("/api/v1/operator/issuance/request", { issuance: input, planId: plan.planId, planHash: plan.planHash, requestId }, c.credential);
    try {
      assert.equal((await previewIssue()).status, 403);
      await pool.query("UPDATE workspaces SET operator_issuance_enabled=TRUE WHERE id=$1", [workspaceId]);
      for (const approval of [false, true]) {
        issuance.certPath = `/etc/ssl/certs/private-fixture-${approval}.pem`;
        await pool.query("UPDATE certops_agents SET name=$2 WHERE id=$1", [agent.id, approval ? "Issuance fixture" : null]);
        await pool.query("UPDATE workspaces SET certops_require_approval_always=$2 WHERE id=$1", [workspaceId, approval]);
        const preview = await previewIssue();
        assert.equal(preview.status, 200, JSON.stringify(preview.body));
        const tools = require("../../packages/mcp/src/tools").loadTools({ includeWrites: true });
        assert.equal(tools.find(tool => tool.name === "tt_preview_issuance").validateOutput(preview.body), true);
        assert.equal(preview.body.effect.agent.name?.value ?? null, approval ? "Issuance fixture" : null);
        assert.equal(preview.body.effect.approvalAuthority, approval ? "other_manager_or_admin" : "none");
        assert.ok(!JSON.stringify(preview.body).includes(issuance.certPath));
        const stored = (await pool.query("SELECT effect::text FROM operator_action_plans WHERE id=$1", [preview.body.planId])).rows[0];
        assert.ok(!stored.effect.includes(issuance.certPath));
        assert.equal((await submitIssue(preview.body, crypto.randomUUID(), { ...issuance, certPath: "/etc/ssl/certs/other.pem" })).body.code, "OPERATOR_INTENT_STALE");
        const requestId = crypto.randomUUID(), submitted = await submitIssue(preview.body, requestId);
        assert.equal(submitted.status, 200, JSON.stringify(submitted.body));
        assert.equal(tools.find(tool => tool.name === "tt_request_issuance").validateOutput(submitted.body), true);
        assert.equal(submitted.body.state, approval ? "pending_approval" : "pending");
        const events = await pool.query(
          "SELECT metadata FROM audit_events WHERE workspace_id=$1 AND action='CERTOPS_JOB_CREATED_MANUAL' AND metadata->>'jobId'=$2",
          [workspaceId, String(submitted.body.jobId)],
        );
        assert.equal(events.rowCount, 1);
        assert.equal(events.rows[0].metadata.connection_id, c.id);
        assert.equal(events.rows[0].metadata.request_id, requestId);
        const source = await pool.query("SELECT subject_id FROM certificate_jobs WHERE id=$1", [submitted.body.jobId]);
        const certificateId = source.rows[0].subject_id;
        const certificates = await get("/api/v1/operator/certificates", c.credential);
        assert.ok(certificates.body.items.some(item => item.id === certificateId && item.kind === "provisional"));
        const jobs = await get(`/api/v1/operator/jobs?subjectId=${certificateId}`, c.credential);
        assert.ok(jobs.body.items.some(item => item.id === submitted.body.jobId && item.subjectId === certificateId));
        const jobDetail = await get(`/api/v1/operator/jobs/${submitted.body.jobId}`, c.credential);
        assert.equal(jobDetail.body.job.summary.subjectId, certificateId);
        const target = await pool.query(
          "INSERT INTO certificate_targets(workspace_id,name,target_type) VALUES($1,'Observed fixture','other') RETURNING id",
          [workspaceId],
        );
        try {
          await pool.query(
            `INSERT INTO certificate_instances(workspace_id,managed_certificate_id,target_id,observed_fingerprint_sha256)
             VALUES($1,$2,$3,$4)`,
            [workspaceId, certificateId, target.rows[0].id, crypto.randomBytes(32).toString("hex")],
          );
          const observedJobs = await get(`/api/v1/operator/jobs?subjectId=${certificateId}`, c.credential);
          assert.ok(!observedJobs.body.items.some(item => item.id === submitted.body.jobId));
          const observedDetail = await get(`/api/v1/operator/jobs/${submitted.body.jobId}`, c.credential);
          assert.equal(observedDetail.body.job.summary.subjectId, null);
        } finally {
          await pool.query("DELETE FROM certificate_targets WHERE id=$1", [target.rows[0].id]);
        }
        await pool.query("UPDATE operator_action_plans SET created_at=NOW()-INTERVAL '2 minutes',expires_at=NOW()-INTERVAL '1 second' WHERE id=$1", [preview.body.planId]);
        const changedReplay = await submitIssue(preview.body, requestId, { ...issuance, sans: ["example.test", "other.example.test"] });
        assert.equal(changedReplay.status, 409);
        assert.equal(changedReplay.body.code, "OPERATOR_IDEMPOTENCY_CONFLICT");
        const replay = await submitIssue(preview.body, requestId);
        assert.equal(replay.body.jobId, submitted.body.jobId);
        assert.equal(replay.body.replayed, true);
        if (approval) {
          await assert.rejects(() => approveReviewed({ workspaceId, jobId: submitted.body.jobId, approverUserId: manager, reason: "reviewed" }));
          await approveReviewed({ workspaceId, jobId: submitted.body.jobId, approverUserId: approver, reason: "reviewed" });
        }
        const disabled = await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/issuance-settings`).set(as(owner)).send({ issuanceEnabled: false });
        assert.equal(disabled.status, 200, JSON.stringify(disabled.body));
        const state = (await jobRow(submitted.body.jobId)).status;
        assert.equal(state, approval ? "pending" : "cancelled");
        assert.equal((await pool.query("SELECT operator_writes_enabled FROM workspaces WHERE id=$1", [workspaceId])).rows[0].operator_writes_enabled, true);
        await pool.query("UPDATE workspaces SET operator_issuance_enabled=TRUE WHERE id=$1", [workspaceId]);
      }
      issuance.certPath = '/etc/ssl/certs/private-fixture-withdraw.pem';
      const withdrawPreview = await previewIssue();
      const withdraw = await submitIssue(withdrawPreview.body);
      assert.equal(withdraw.status, 200, JSON.stringify(withdraw.body));
      const priorCap = process.env.CERTOPS_RENEWAL_PER_CA_CAP;
      process.env.CERTOPS_RENEWAL_PER_CA_CAP = "2";
      try {
        const limitedInput = { ...issuance, certPath: "/etc/ssl/certs/private-fixture-limit.pem" };
        const limitPlan = await post("/api/v1/operator/issuance/preview", { issuance: limitedInput }, c.credential);
        assert.equal(limitPlan.status, 200, JSON.stringify(limitPlan.body));
        const refused = await submitIssue(limitPlan.body, crypto.randomUUID(), limitedInput);
        assert.equal(refused.status, 429);
        assert.equal(refused.body.code, "OPERATOR_PENDING_LIMIT");
        assert.equal(refused.body.error, "Too many automation token or assistant requests are waiting for approval");
      } finally {
        if (priorCap === undefined) delete process.env.CERTOPS_RENEWAL_PER_CA_CAP;
        else process.env.CERTOPS_RENEWAL_PER_CA_CAP = priorCap;
      }
      const path = `/api/v1/operator/requests/${withdraw.body.requestRecordId}`;
      const listed = await get("/api/v1/operator/requests", c.credential);
      assert.equal(listed.status, 200);
      assert.ok(listed.body.items.some(item => item.requestRecordId === withdraw.body.requestRecordId));
      assert.equal((await get(path, c.credential)).body.jobId, withdraw.body.jobId);
      assert.equal((await post(path + "/cancel", {}, credential)).status, 404);
      assert.equal((await post(path + "/cancel", {}, c.credential)).body.state, "cancelled");
      assert.equal((await post(path + "/cancel", {}, c.credential)).body.replayed, true);
      const stale = await previewIssue();
      await pool.query("UPDATE workspaces SET certops_require_approval_always=FALSE WHERE id=$1", [workspaceId]);
      assert.equal((await submitIssue(stale.body)).body.code, "OPERATOR_INTENT_STALE");
      const revoked = await previewIssue();
      await connections.revokeConnection({ workspaceId, connectionId: c.id, revokedBy: manager });
      assert.equal((await submitIssue(revoked.body)).status, 401);
    } finally {
      await pool.query("UPDATE certificate_jobs SET status='cancelled',canceled_at=NOW() WHERE workspace_id=$1 AND operation='issue' AND requested_by_connection_id=$2 AND status IN ('pending','pending_approval')", [workspaceId, c.id]);
      await pool.query("UPDATE workspaces SET operator_issuance_enabled=FALSE,certops_require_approval_always=TRUE WHERE id=$1", [workspaceId]);
    }
  });

  it("retains verified issuance identity through rotation, evidence removal, and conservative backfill", async () => {
    const c = await newConnection(manager, ["mcp:certs:read", "mcp:jobs:read", "mcp:issue:request"]);
    const agent = (await pool.query(
      `INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status)
       VALUES($1,$2,'Identity fixture','0.18.0','1.0.0',$3,$4,'active') RETURNING id`,
      [workspaceId, crypto.randomUUID(), "ttagent_" + crypto.randomBytes(8).toString("hex"), crypto.randomBytes(32).toString("hex")],
    )).rows[0];
    const issuance = { agentId: agent.id, commonName: "identity.example.test", sans: ["identity.example.test"],
      commandRef: "certbot", caEndpoint: "https://ca.example.test/directory", dnsZone: "example.test",
      dnsProvider: "cloudflare", certPath: `/etc/ssl/certs/identity-${crypto.randomUUID()}.pem` };
    let jobId;
    try {
      await pool.query("UPDATE workspaces SET operator_issuance_enabled=TRUE,certops_require_approval_always=FALSE WHERE id=$1", [workspaceId]);
      const previewResponse = await post("/api/v1/operator/issuance/preview", { issuance }, c.credential);
      assert.equal(previewResponse.status, 200, JSON.stringify(previewResponse.body));
      const submitted = await post("/api/v1/operator/issuance/request", {
        issuance, planId: previewResponse.body.planId, planHash: previewResponse.body.planHash, requestId: crypto.randomUUID(),
      }, c.credential);
      assert.equal(submitted.status, 200, JSON.stringify(submitted.body));
      jobId = submitted.body.jobId;
      const claimId = crypto.randomUUID(), fingerprint = crypto.randomBytes(32).toString("hex");
      const client = await pool.connect();
      let sourceId;
      try {
        await client.query("BEGIN");
        await client.query("UPDATE certificate_jobs SET claim_id=$2,status='succeeded',completed_at=clock_timestamp() WHERE id=$1", [jobId, claimId]);
        const job = (await client.query("SELECT * FROM certificate_jobs WHERE id=$1", [jobId])).rows[0];
        sourceId = job.subject_id;
        await client.query(
          `INSERT INTO certificate_evidence(workspace_id,job_id,claim_id,evidence_type,metadata,created_at)
           VALUES($1,$2,$3,'validation.passed',$4::jsonb,clock_timestamp() - INTERVAL '1 second')`,
          [workspaceId, jobId, claimId, JSON.stringify({ step: "verify", fingerprintSha256: fingerprint, validTo: "2030-01-01T00:00:00Z" })],
        );
        const result = await require("../../apps/api/services/certops/agentDispatch")._test.reconcileProvisionedCertificate({
          client, workspaceId, job, linkToken: async () => {}, ensureRenewalProfile: async () => ({ reason: "already_linked" }),
        });
        assert.equal(result.promoted, true);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
      const identity = (await pool.query("SELECT id FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=$2", [workspaceId, fingerprint])).rows[0].id;
      const jobs = await get(`/api/v1/operator/jobs?subjectId=${identity}`, c.credential);
      assert.ok(jobs.body.items.some(item => item.id === jobId && item.subjectId === identity));
      assert.equal((await get(`/api/v1/operator/jobs/${jobId}`, c.credential)).body.job.summary.subjectId, identity);
      await assert.rejects(pool.query("UPDATE certops_issuance_job_identities SET identity_id=gen_random_uuid() WHERE job_id=$1", [jobId]), /immutable/);
      const migration = fs.readFileSync(path.resolve(__dirname, "../../apps/api/migrations/107-certops-issuance-job-identity.sql"), "utf8");
      const migrationClient = await pool.connect();
      try {
        await migrationClient.query("BEGIN");
        await migrationClient.query("DELETE FROM certops_issuance_job_identities WHERE job_id=$1", [jobId]);
        await migrationClient.query("DELETE FROM audit_events WHERE workspace_id=$1 AND action='CERTOPS_CERTIFICATE_ISSUED' AND metadata->>'jobId'=$2", [workspaceId, jobId]);
        await migrationClient.query(migration);
        assert.equal((await migrationClient.query("SELECT 1 FROM certops_issuance_job_identities WHERE job_id=$1", [jobId])).rowCount, 0);
        await migrationClient.query("ROLLBACK");
        await migrationClient.query("BEGIN");
        await migrationClient.query("DELETE FROM certops_issuance_job_identities WHERE job_id=$1", [jobId]);
        await migrationClient.query(migration);
        assert.equal((await migrationClient.query("SELECT identity_id FROM certops_issuance_job_identities WHERE job_id=$1", [jobId])).rows[0].identity_id, identity);
        await migrationClient.query("ROLLBACK");
      } finally {
        await migrationClient.query("ROLLBACK");
        migrationClient.release();
      }
      const replacementFingerprint = crypto.randomBytes(32).toString("hex");
      await pool.query("UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1", [sourceId, replacementFingerprint]);
      const replacement = (await pool.query("SELECT id FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=$2", [workspaceId, replacementFingerprint])).rows[0].id;
      await pool.query("DELETE FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2", [workspaceId, jobId]);
      const afterRotation = await get(`/api/v1/operator/jobs?subjectId=${identity}`, c.credential);
      assert.ok(afterRotation.body.items.some(item => item.id === jobId && item.subjectId === identity));
      assert.equal((await get(`/api/v1/operator/jobs/${jobId}`, c.credential)).body.job.summary.subjectId, identity);
      const replacementJobs = await get(`/api/v1/operator/jobs?subjectId=${replacement}`, c.credential);
      assert.ok(!replacementJobs.body.items.some(item => item.id === jobId));
      // Exercise the actual transfer function and keep the shared fixture intact.
      const transferClient = await pool.connect();
      try {
        await transferClient.query("BEGIN");
        await assert.rejects(transferClient.query("UPDATE certops_issuance_job_identities SET workspace_id=$2 WHERE job_id=$1", [jobId, otherWorkspaceId]), /immutable/);
        await transferClient.query("ROLLBACK");
        await transferClient.query("BEGIN");
        const moved = await transferClient.query("SELECT certops_transfer_management_sources($1,$2,ARRAY[$3::uuid]) AS moved", [workspaceId, otherWorkspaceId, sourceId]);
        assert.equal(moved.rows[0].moved, 1);
        const mapping = await transferClient.query(`SELECT m.workspace_id, i.workspace_id AS identity_workspace, i.fingerprint_sha256
          FROM certops_issuance_job_identities m JOIN certops_certificate_identities i ON i.id=m.identity_id WHERE m.job_id=$1`, [jobId]);
        assert.equal(mapping.rows[0].workspace_id, otherWorkspaceId);
        assert.equal(mapping.rows[0].identity_workspace, otherWorkspaceId);
        assert.equal(mapping.rows[0].fingerprint_sha256, fingerprint);
        await transferClient.query("ROLLBACK");
      } finally {
        await transferClient.query("ROLLBACK");
        transferClient.release();
      }
    } finally {
      await pool.query("UPDATE workspaces SET operator_issuance_enabled=FALSE,certops_require_approval_always=TRUE WHERE id=$1", [workspaceId]);
    }
  });

  it("retains issuance identity when discovery precedes the successful result", async () => {
    const c = await newConnection(manager, ["mcp:certs:read", "mcp:jobs:read", "mcp:issue:request"]);
    const agent = (await pool.query(
      `INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status)
       VALUES($1,$2,'Identity fixture','0.18.0','1.0.0',$3,$4,'active') RETURNING id`,
      [workspaceId, crypto.randomUUID(), "ttagent_" + crypto.randomBytes(8).toString("hex"), crypto.randomBytes(32).toString("hex")],
    )).rows[0];
    const issuance = { agentId: agent.id, commonName: "identity.example.test", sans: ["identity.example.test"],
      commandRef: "certbot", caEndpoint: "https://ca.example.test/directory", dnsZone: "example.test",
      dnsProvider: "cloudflare", certPath: `/etc/ssl/certs/identity-${crypto.randomUUID()}.pem` };
    let jobId;
    try {
      await pool.query("UPDATE workspaces SET operator_issuance_enabled=TRUE,certops_require_approval_always=FALSE WHERE id=$1", [workspaceId]);
      const previewResponse = await post("/api/v1/operator/issuance/preview", { issuance }, c.credential);
      assert.equal(previewResponse.status, 200, JSON.stringify(previewResponse.body));
      const submitted = await post("/api/v1/operator/issuance/request", {
        issuance, planId: previewResponse.body.planId, planHash: previewResponse.body.planHash, requestId: crypto.randomUUID(),
      }, c.credential);
      assert.equal(submitted.status, 200, JSON.stringify(submitted.body));
      jobId = submitted.body.jobId;
      const claimId = crypto.randomUUID(), fingerprint = crypto.randomBytes(32).toString("hex");
      const client = await pool.connect();
      let sourceId;
      try {
        await client.query("BEGIN");
        await client.query("UPDATE certificate_jobs SET claim_id=$2,status='succeeded',completed_at=clock_timestamp() WHERE id=$1", [jobId, claimId]);
        const job = (await client.query("SELECT * FROM certificate_jobs WHERE id=$1", [jobId])).rows[0];
        sourceId = job.subject_id;
        await client.query(
          `INSERT INTO certificate_evidence(workspace_id,job_id,claim_id,evidence_type,metadata,created_at)
           VALUES($1,$2,$3,'validation.passed',$4::jsonb,clock_timestamp() - INTERVAL '1 second')`,
          [workspaceId, jobId, claimId, JSON.stringify({ step: "verify", fingerprintSha256: fingerprint, validTo: "2030-01-01T00:00:00Z" })],
        );
        // Model a filesystem observation winning the race with result ingestion.
        await client.query("UPDATE managed_certificates SET status='discovered', fingerprint_sha256=$2, identity_observed_at=clock_timestamp() WHERE id=$1", [sourceId, fingerprint]);
        const dispatch = require("../../apps/api/services/certops/agentDispatch")._test;
        const promotion = await dispatch.reconcileProvisionedCertificate({ client, workspaceId, job });
        assert.equal(promotion, null);
        const result = await dispatch.refreshRenewedCertificateEvidence({ client, workspaceId, job, linkToken: async () => {} });
        assert.equal(result.refreshed, true);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
      const identity = (await pool.query("SELECT id FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=$2", [workspaceId, fingerprint])).rows[0].id;
      const jobs = await get(`/api/v1/operator/jobs?subjectId=${identity}`, c.credential);
      assert.ok(jobs.body.items.some(item => item.id === jobId && item.subjectId === identity));
      assert.equal((await get(`/api/v1/operator/jobs/${jobId}`, c.credential)).body.job.summary.subjectId, identity);
      await assert.rejects(pool.query("UPDATE certops_issuance_job_identities SET identity_id=gen_random_uuid() WHERE job_id=$1", [jobId]), /immutable/);
      const replacementFingerprint = crypto.randomBytes(32).toString("hex");
      await pool.query("UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE id=$1", [sourceId, replacementFingerprint]);
      const replacement = (await pool.query("SELECT id FROM certops_certificate_identities WHERE workspace_id=$1 AND fingerprint_sha256=$2", [workspaceId, replacementFingerprint])).rows[0].id;
      await pool.query("DELETE FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2", [workspaceId, jobId]);
      const afterRotation = await get(`/api/v1/operator/jobs?subjectId=${identity}`, c.credential);
      assert.ok(afterRotation.body.items.some(item => item.id === jobId && item.subjectId === identity));
      assert.equal((await get(`/api/v1/operator/jobs/${jobId}`, c.credential)).body.job.summary.subjectId, identity);
      const replacementJobs = await get(`/api/v1/operator/jobs?subjectId=${replacement}`, c.credential);
      assert.ok(!replacementJobs.body.items.some(item => item.id === jobId));
    } finally {
      await pool.query("UPDATE workspaces SET operator_issuance_enabled=FALSE,certops_require_approval_always=TRUE WHERE id=$1", [workspaceId]);
    }
  });

  describe("workspace job approval policy", () => {
    const { afterEach } = require("node:test");
    before(clearInFlight);
    afterEach(async () => {
      await clearInFlight();
      await setWorkspaceWrites(true);
      await pool.query("UPDATE workspaces SET certops_require_approval_always = TRUE WHERE id = $1", [workspaceId]);
    });
    const policy = async (enabled) => pool.query("UPDATE workspaces SET certops_require_approval_always = $2 WHERE id = $1", [workspaceId, enabled]);

    it("rejects a preview after automatic filesystem or Windows executor routing changes", async () => {
      const agents = (await pool.query(
        `INSERT INTO certops_agents(workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status)
         SELECT $1,gen_random_uuid()::text,'Routing fixture','0.18.0','1.0.0',
                'ttagent_' || substr(md5(random()::text),1,16),md5(random()::text) || md5(random()::text),'active'
         FROM generate_series(1,2) RETURNING id,agent_id`,
        [workspaceId],
      )).rows;
      const setRoute = (source, agent) => pool.query(
        `UPDATE managed_certificates SET source=$2, deployed_agent_id=$3,
                public_metadata=jsonb_build_object('controllerObservation',jsonb_build_object('agentId',$4::text))
          WHERE id=$1`, [certA.managedId, source, agent?.id ?? null, agent?.agent_id ?? null],
      );
      try {
        for (const source of ["agent_filesystem", "agent_windows"]) {
          await setRoute(source, agents[0]);
          const before = await preview();
          assert.equal(before.status, 201, JSON.stringify(before.body));
          await setRoute(source, agents[1]);
          const stale = await submit(before.body);
          assert.equal(stale.status, 409);
          assert.equal(stale.body.code, "OPERATOR_INTENT_STALE");
        }
      } finally {
        await setRoute("agent_filesystem", null);
      }
    });

    it("queues a renewal without inventing approval when the workspace policy is off", async () => {
      await policy(false);
      const plan = (await preview()).body;
      assert.equal(plan.effect.approvalAuthority, "none");
      assert.ok(plan.effect.warnings.some(warning => warning.startsWith("No eligible agent")));
      const requestId = crypto.randomUUID();
      const response = await submit(plan, requestId);
      assert.equal(response.status, 201);
      const queued = response.body;
      assert.equal(valid("tt_request_renew_output")(queued), true);
      assert.equal(queued.state, "pending");
      assert.equal(queued.approvalExpiresAt, null);
      const job = await jobRow(queued.jobId);
      assert.equal(job.status, "pending");
      assert.equal(job.approved_at, null);
      assert.equal(job.started_at, null);
      assert.equal(job.requested_by_user_id, manager);
      assert.equal(job.requested_by_connection_id, connectionId);
      for (const replay of await Promise.all([submit(plan, requestId), submit(plan, requestId)])) {
        assert.equal(replay.status, 200);
        assert.equal(replay.body.replayed, true);
        assert.equal(replay.body.jobId, queued.jobId);
        assert.equal(replay.body.state, "pending");
      }
      assert.equal((await get(`/api/v1/operator/requests/${queued.requestRecordId}`)).body.state, "pending");
      const mine = (await get("/api/v1/operator/requests")).body.items;
      assert.equal(mine.find(r => r.requestRecordId === queued.requestRecordId).approvalExpiresAt, null);
      await pool.query("UPDATE operator_action_requests SET approval_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [queued.requestRecordId]);
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await require("../../apps/api/services/operator/requestMaintenance").endLapsedWindows(client, workspaceId);
        await client.query("COMMIT");
      } finally { client.release(); }
      assert.equal((await jobRow(queued.jobId)).status, "pending", "a non-approval job has no approval timeout");
      const cancelled = await post(`/api/v1/operator/requests/${queued.requestRecordId}/cancel`, {});
      assert.equal(cancelled.status, 200);
      assert.equal(cancelled.body.state, "cancelled");
    });

    it("accepts only one simultaneous renewal and only shows its reference to its owner", async () => {
      await policy(false);
      const cert = await seedRenewable(workspaceId, "unique-renewal");
      const other = await newConnection(approver);
      const [one, two, foreign] = await Promise.all([
        preview(cert.identityId), preview(cert.identityId), preview(cert.identityId, other.credential),
      ]);
      for (const plan of [one, two, foreign]) assert.equal(plan.status, 201, JSON.stringify(plan.body));
      const responses = await Promise.all([submit(one.body), submit(two.body)]);
      assert.deepEqual(responses.map(result => result.status).sort(), [201, 409]);
      const jobId = responses.find(result => result.status === 201).body.jobId;
      const ownConflict = responses.find(result => result.status === 409);
      assert.equal(ownConflict.body.code, "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS");
      assert.equal(ownConflict.body.jobId, jobId);
      assert.equal(await countJobs(cert.managedId), 1);
      const previewConflict = await preview(cert.identityId);
      assert.equal(previewConflict.status, 409);
      assert.equal(previewConflict.body.jobId, jobId);
      const direct = await request(app).post(`/api/v1/workspaces/${workspaceId}/certops/jobs`)
        .set(as(manager)).send({
          operation: "renew", subjectType: "managed_certificate", subjectId: cert.managedId.toUpperCase(),
        });
      assert.equal(direct.status, 409);
      assert.equal(direct.body.jobId, jobId);
      for (const conflict of [
        await preview(cert.identityId, other.credential),
        await submit(foreign.body, crypto.randomUUID(), other.credential),
      ]) {
        assert.equal(conflict.status, 409);
        assert.equal(conflict.body.code, "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS");
        assert.equal(Object.hasOwn(conflict.body, "jobId"), false);
      }
    });

    it("serializes dashboard cancellation with a real agent claim", async () => {
      await policy(false);
      const cert = await seedRenewable(workspaceId, "claim-cancel-race");
      const queued = await mustFile(credential, cert.identityId);
      const rawCredential = crypto.randomUUID();
      const agent = (await pool.query(
        `INSERT INTO certops_agents(workspace_id,agent_id,name,platform,agent_version,protocol_version,credential_prefix,
          credential_hash,status,last_seen_at,capabilities_updated_at,declared_target_selectors,supported_dns_providers,declared_command_profile_names)
         VALUES($1,$2,'Claim fixture','linux','0.23.0','1.0.0',$3,$4,'active',NOW(),NOW(),
          '["host/web"]','["cloudflare"]','["acme-renew-default"]')
         RETURNING id,agent_id`,
        [workspaceId, crypto.randomUUID(), `ttagent_${crypto.randomBytes(8).toString("hex")}`,
          crypto.createHash("sha256").update(rawCredential).digest("hex")],
      )).rows[0];
      const { claimJobs } = require("../../apps/api/services/certops/agentDispatch");
      const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
      const claim = () => claimJobs({
        dbPool: pool,
        agent: bindAuthenticatedCredential({
          id: agent.id, agentId: agent.agent_id, workspaceId, status: "active",
          platform: "linux", protocolVersion: "1.0.0", agentVersion: "0.23.0",
        }, rawCredential),
        body: { maxJobs: 1, supportedActions: ["renew"], supportedDnsProviders: ["cloudflare"] },
        deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job }) => job },
      });
      const cancel = (jobId, user = manager) => request(app)
        .post(`/api/v1/workspaces/${workspaceId}/certops/jobs/${jobId}/cancel`)
        .set(as(user)).send({});
      assert.equal((await cancel(queued.jobId, viewer)).status, 403);
      const [claimed, cancelled] = await Promise.all([claim(), cancel(queued.jobId)]);
      if (cancelled.status === 200) {
        assert.equal(claimed.jobs.length, 0);
        assert.equal((await jobRow(queued.jobId)).status, "cancelled");
      } else {
        assert.equal(cancelled.status, 409);
        assert.equal(cancelled.body.code, "CERTOPS_JOB_CANCELLATION_UNSUPPORTED");
        assert.equal(claimed.jobs[0].jobId, queued.jobId);
      }
      await clearInFlight();
      const next = await mustFile(credential, cert.identityId);
      assert.equal((await claim()).jobs[0].jobId, next.jobId);
      assert.equal((await cancel(next.jobId)).status, 409);
      const withdrawal = await post(`/api/v1/operator/requests/${next.requestRecordId}/cancel`, {});
      assert.equal(withdrawal.status, 409);
      assert.equal((await jobRow(next.jobId)).status, "claimed");
    });

    it("lists the approved queue after approval changes execution status to pending", async () => {
      const approved = await mustFile();
      await approveReviewed({ workspaceId, jobId: approved.jobId, approverUserId: approver, reason: "reviewed" });
      const waiting = await mustFile();
      await policy(false);
      const unreviewed = await mustFile(credential, (await seedRenewable(workspaceId, "unreviewed-queue")).identityId);
      const legacy = (await pool.query(
        `INSERT INTO certificate_jobs (workspace_id, operation, status, source, payload, subject_type, subject_id)
         VALUES ($1, 'noop', 'approved', 'api', '{}'::jsonb, 'managed_certificate', $2) RETURNING id`,
        [workspaceId, String(certA.managedId)],
      )).rows[0];
      const jobs = require("../../apps/api/services/certops/jobs");
      const filtered = await jobs.listCertificateJobs({ workspaceId, status: "approved", limit: 1 });
      assert.equal(filtered.pagination.total, 2, "count uses the same approved-queue predicate as the page");
      const second = await jobs.listCertificateJobs({ workspaceId, status: "approved", limit: 1, offset: 1 });
      assert.deepEqual(new Set([...filtered.items, ...second.items].map(j => j.id)), new Set([approved.jobId, legacy.id]));
      assert.ok(![...filtered.items, ...second.items].some(j => [waiting.jobId, unreviewed.jobId].includes(j.id)));
      await pool.query("UPDATE certificate_jobs SET status = 'running' WHERE id = $1", [approved.jobId]);
      const remaining = await jobs.listCertificateJobs({ workspaceId, status: "approved" });
      assert.deepEqual(remaining.items.map(j => j.id), [legacy.id], "already executing work is not queued");
      assert.equal((await jobs.listCertificateJobs({ workspaceId: otherWorkspaceId, status: "approved" })).items.length, 0);
    });

    it("requires a fresh preview after either direction of approval-policy change", async () => {
      for (const enabled of [false, true]) {
        await policy(enabled);
        const plan = (await preview()).body;
        await policy(!enabled);
        const response = await submit(plan);
        assert.equal(response.status, 409);
        assert.equal(response.body.code, "OPERATOR_INTENT_STALE");
      }
    });

    it("uses ordinary capacity when approval is off, not the waiting-approval reserve", async () => {
      const waiting = await mustFile();
      await mustFile();
      await policy(false);
      const queued = await fileRequest(credential, (await seedRenewable(workspaceId, "ordinary-capacity")).identityId);
      assert.equal(queued.status, 201);
      assert.equal(queued.body.state, "pending");
      assert.equal((await jobRow(waiting.jobId)).status, "pending_approval", "changing policy preserves existing approvals");
    });

    it("write-disable contains an unapproved queued job but preserves human-approved work", async () => {
      const approved = await mustFile();
      await approveReviewed({ workspaceId, jobId: approved.jobId, approverUserId: approver, reason: "reviewed" });
      await policy(false);
      const queued = await mustFile(credential, (await seedRenewable(workspaceId, "write-disabled-queue")).identityId);
      const result = await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(owner)).send({ writesEnabled: false });
      assert.equal(result.status, 200);
      assert.equal((await jobRow(queued.jobId)).status, "cancelled");
      assert.equal((await jobRow(queued.jobId)).error_code, "writes_disabled");
      assert.equal((await jobRow(approved.jobId)).status, "pending");
    });
  });

  describe("the three write gates", () => {
    it("refuses every write route until the instance flag, the workspace setting and the scope are all on", async () => {
      const routes = [
        ["/api/v1/operator/renewals/preview", { identityId: certA.identityId }],
        ["/api/v1/operator/renewals/requests", { planId: crypto.randomUUID(), planHash: "a".repeat(64), requestId: crypto.randomUUID() }],
      ];
      const attempt = async () => {
        const out = [];
        for (const [route, body] of routes) out.push((await post(route, body)).body.code);
        return out;
      };
      try {
        delete process.env.MCP_OPERATOR_WRITES_ENABLED;
        assert.deepEqual(await attempt(), ["OPERATOR_WRITES_DISABLED", "OPERATOR_WRITES_DISABLED"], "instance flag off");
        process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
        await setWorkspaceWrites(false);
        assert.deepEqual(await attempt(), ["OPERATOR_WRITES_DISABLED", "OPERATOR_WRITES_DISABLED"], "workspace setting off");
        await setWorkspaceWrites(true);
        const noScope = await newConnection(manager, ["mcp:identity:read", "mcp:certs:read"]);
        for (const [route, body] of routes) {
          const response = await post(route, body, noScope.credential);
          assert.equal(response.status, 403);
          assert.equal(response.body.code, "OPERATOR_CONNECTION_SCOPE_DENIED");
        }
      } finally {
        process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
        await setWorkspaceWrites(true);
      }
      assert.equal((await preview()).status, 201, "and with all three on, it works");
    });

    it("is off by default for a new workspace and for a new instance", async () => {
      const fresh = await createWorkspace(owner);
      const row = await pool.query("SELECT operator_writes_enabled FROM workspaces WHERE id = $1", [fresh]);
      assert.equal(row.rows[0].operator_writes_enabled, false);
    });

    it("reports the real write state in whoami", async () => {
      assert.equal((await get("/api/v1/operator/whoami")).body.certops.mcpWritesEnabled, true);
      await setWorkspaceWrites(false);
      try {
        assert.equal((await get("/api/v1/operator/whoami")).body.certops.mcpWritesEnabled, false);
      } finally {
        await setWorkspaceWrites(true);
      }
    });

    it("requires an owner or manager session to change the workspace setting and audits both changes", async () => {
      const auditBefore = (await pool.query("SELECT COUNT(*)::int AS n FROM audit_events WHERE workspace_id = $1 AND action IN ('OPERATOR_WRITES_ENABLED','OPERATOR_WRITES_DISABLED')", [workspaceId])).rows[0].n;
      const viaConnection = await request(app)
        .put(`/api/v1/workspaces/${workspaceId}/operator/settings`)
        .set("Authorization", `Bearer ${credential}`)
        .send({ writesEnabled: true });
      assert.equal(viaConnection.status, 403);
      const asViewer = await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(viewer)).send({ writesEnabled: false });
      assert.equal(asViewer.status, 403);
      const asManager = await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(manager)).send({ writesEnabled: false });
      assert.equal(asManager.status, 200);
      const asOwner = await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(owner)).send({ writesEnabled: false });
      assert.equal(asOwner.status, 200);
      assert.equal((await request(app).get(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(manager))).body.writesEnabled, false);
      await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(owner)).send({ writesEnabled: true });
      const audit = await pool.query("SELECT COUNT(*)::int AS n FROM audit_events WHERE workspace_id = $1 AND action IN ('OPERATOR_WRITES_ENABLED','OPERATOR_WRITES_DISABLED')", [workspaceId]);
      assert.equal(audit.rows[0].n - auditBefore, 2, "both changes are audited");
      for (const body of [{}, { writesEnabled: "yes" }, { writesEnabled: true, extra: 1 }]) {
        assert.equal((await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(owner)).send(body)).status, 400);
      }
    });
  });

  describe("previewing", () => {
    before(clearInFlight);
    it("returns a plan that matches the contract, and creates no job and contacts nothing", async () => {
      const before = await countJobs(certA.managedId);
      const response = await preview();
      assert.equal(response.status, 201);
      assert.equal(response.headers["cache-control"], "no-store");
      const check = valid("tt_preview_renew_output");
      assert.equal(check(response.body), true, JSON.stringify(check.errors));
      assert.equal(response.body.effect.issuerEffect, "contacts_issuer");
      assert.equal(response.body.effect.standingRenewal.createsAutomaticRenewal, false);
      assert.equal(response.body.effect.approvalAuthority, "other_manager_or_admin");
      assert.equal(await countJobs(certA.managedId), before, "a preview never creates a job");
      const text = JSON.stringify(response.body);
      for (const hidden of ["SENTINEL", "vault://", "file://", "/etc/ssl"]) assert.ok(!text.includes(hidden), hidden);
    });

    it("expires in ten minutes at most, and is stored with the facts it was computed from", async () => {
      const response = await preview();
      const ttl = Date.parse(response.body.expiresAt) - Date.now();
      assert.ok(ttl > 9 * 60 * 1000 && ttl <= 10 * 60 * 1000, `ttl ${ttl}`);
      const row = (await pool.query("SELECT * FROM operator_action_plans WHERE id = $1", [response.body.planId])).rows[0];
      assert.equal(row.connection_id, connectionId);
      assert.equal(row.bound_fingerprint_sha256, certA.fingerprint);
      assert.equal(row.bound_profile_id, certA.profileId);
      await assert.rejects(pool.query("UPDATE operator_action_plans SET expires_at = created_at + INTERVAL '2 hours' WHERE id = $1", [row.id]), /expiry_check/);
    });

    it("refuses what cannot be renewed, with a reason that names no internal detail", async () => {
      const unmanaged = crypto.createHash("sha256").update("unmanaged").digest("hex");
      await pool.query(
        `INSERT INTO managed_certificates (workspace_id, source, source_ref, fingerprint_sha256, common_name, key_mode, key_reference, not_after)
         VALUES ($1, 'agent_filesystem', 'file:///x', $2, 'no-profile.example.com', 'external-unknown', 'vault://k', NOW() + INTERVAL '30 days')`,
        [workspaceId, unmanaged],
      );
      const identity = (await pool.query("SELECT id FROM certops_certificate_identities WHERE workspace_id = $1 AND fingerprint_sha256 = $2", [workspaceId, unmanaged])).rows[0].id;
      const noProfile = await preview(identity);
      assert.equal(noProfile.status, 409);
      assert.ok(["OPERATOR_RENEWAL_NOT_POSSIBLE", "OPERATOR_CERTIFICATE_NOT_MANAGED"].includes(noProfile.body.code), noProfile.body.code);
      assert.ok(!JSON.stringify(noProfile.body).includes("vault://"));
      const rows = await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_plans WHERE identity_id = $1", [identity]);
      assert.equal(rows.rows[0].n, 0, "a refused preview stores nothing");
    });

    it("answers one 404 for another workspace's certificate and a missing one", async () => {
      const other = await seedRenewable(otherWorkspaceId, "other");
      const bodies = new Set();
      for (const id of [other.identityId, crypto.randomUUID(), "not-a-uuid"]) {
        const response = await preview(id);
        assert.equal(response.status, 404, id);
        bodies.add(JSON.stringify(response.body));
      }
      assert.equal(bodies.size, 1);
    });

    it("refuses unknown, missing and misshapen input", async () => {
      for (const body of [{}, { identityId: certA.identityId, force: true }, { identityId: certA.identityId, workspaceId }, { identityId: 5 }, []]) {
        const response = await post("/api/v1/operator/renewals/preview", body);
        assert.equal(response.status, 400, JSON.stringify(body));
        assert.equal(response.body.code, "OPERATOR_VALIDATION_ERROR");
      }
    });
  });

  describe("submitting", () => {
    before(clearInFlight);
    // Each test here leaves one request waiting; stay under the shared cap.
    const { afterEach } = require("node:test");
    afterEach(clearInFlight);

    it("creates one ordinary job that waits for someone else, attributed to the person and the connection", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const response = await submit(plan, requestId);
      assert.equal(response.status, 201);
      const check = valid("tt_request_renew_output");
      assert.equal(check(response.body), true, JSON.stringify(check.errors));
      assert.equal(response.body.state, "pending_approval");
      assert.equal(response.body.replayed, false);
      assert.equal(response.body.requestId, requestId);

      const job = await jobRow(response.body.jobId);
      assert.equal(job.operation, "renew");
      assert.equal(job.status, "pending_approval", "it can never start without approval");
      assert.equal(job.requested_by_user_id, manager, "never null, never anonymous");
      assert.equal(job.requested_by_connection_id, connectionId);
      assert.equal(job.source, "api");
      assert.equal(job.subject_id, String(certA.managedId));
      assert.equal(job.approved_by_user_id, null);

      const audit = (await pool.query("SELECT actor_user_id, metadata FROM audit_events WHERE workspace_id = $1 AND action = 'OPERATOR_RENEW_REQUESTED' ORDER BY occurred_at DESC LIMIT 1", [workspaceId])).rows[0];
      assert.equal(audit.actor_user_id, manager);
      assert.equal(audit.metadata.via, "operator_connection");
      assert.equal(audit.metadata.connection_id, connectionId);
      assert.equal(audit.metadata.job_id, response.body.jobId);
    });

    it("takes exactly planId, planHash and requestId, so there is nowhere to put a bypass", async () => {
      const plan = (await preview()).body;
      const good = { planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID() };
      for (const extra of ["force", "skipApproval", "requiresApproval", "acknowledge", "status", "payload", "operation", "workspaceId", "mode", "idempotencyKey", "requestedByUserId"]) {
        const response = await post("/api/v1/operator/renewals/requests", { ...good, [extra]: extra === "requiresApproval" ? false : true });
        assert.equal(response.status, 400, extra);
        assert.equal(response.body.code, "OPERATOR_VALIDATION_ERROR");
      }
      assert.equal(await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE plan_id = $1", [plan.planId]).then((r) => r.rows[0].n), 0, "nothing was created by any of those");
    });

    it("rejects a plan hash that is not the one previewed, and a plan from another connection", async () => {
      const plan = (await preview()).body;
      const wrong = await post("/api/v1/operator/renewals/requests", { planId: plan.planId, planHash: "0".repeat(64), requestId: crypto.randomUUID() });
      assert.equal(wrong.status, 409);
      assert.equal(wrong.body.code, "OPERATOR_PLAN_MISMATCH");

      const second = await newConnection(manager);
      const stolen = await submit(plan, crypto.randomUUID(), second.credential);
      assert.equal(stolen.status, 409);
      assert.equal(stolen.body.code, "OPERATOR_PLAN_MISMATCH", "another connection's plan looks exactly like a wrong one");
      const missing = await post("/api/v1/operator/renewals/requests", { planId: crypto.randomUUID(), planHash: plan.planHash, requestId: crypto.randomUUID() });
      assert.deepEqual(stolen.body, missing.body);
    });

    it("refuses an expired preview, but still replays a request made before it expired", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const first = await submit(plan, requestId);
      assert.equal(first.status, 201);
      await pool.query("UPDATE operator_action_plans SET created_at = NOW() - INTERVAL '20 minutes', expires_at = NOW() - INTERVAL '10 minutes' WHERE id = $1", [plan.planId]);
      const replay = await submit(plan, requestId);
      assert.equal(replay.status, 200, "a lost response is never answered with 'expired'");
      assert.equal(replay.body.replayed, true);
      const fresh = await submit(plan, crypto.randomUUID());
      assert.equal(fresh.status, 410);
      assert.equal(fresh.body.code, "OPERATOR_PLAN_EXPIRED");
    });
  });

  describe("approval by a different person", () => {
    const { afterEach } = require("node:test");
    before(clearInFlight);
    afterEach(clearInFlight);

    async function pendingRequest(c = credential, cert = certA) {
      const plan = (await preview(cert.identityId, c)).body;
      const response = await submit(plan, crypto.randomUUID(), c);
      assert.equal(response.status, 201, `submit failed: ${JSON.stringify(response.body)}`);
      return response.body;
    }
    const approve = (jobId, userId) => approveReviewed({ workspaceId, jobId, approverUserId: userId, reason: "ok" });

    it("exposes review only to human managers in the same workspace", async () => {
      const pending = await pendingRequest();
      const route = `/api/v1/workspaces/${workspaceId}/certops/jobs/${pending.jobId}/approval-review`;
      const reviewer = await request(app).get(route).set(as(approver));
      assert.equal(reviewer.status, 200);
      assert.equal(reviewer.headers["cache-control"], "no-store");
      assert.equal(reviewer.body.review.canApprove, true);
      const self = await request(app).get(route).set(as(manager));
      assert.equal(self.body.review.canApprove, false);
      assert.equal((await request(app).get(route).set(as(viewer))).status, 403);
      assert.equal((await get(route)).status, 403);
      const other = `/api/v1/workspaces/${otherWorkspaceId}/certops/jobs/${pending.jobId}/approval-review`;
      assert.equal((await request(app).get(other).set(as(owner))).status, 404);
    });

    it("allows independent approval from an explicitly non-expiring connection", async () => {
      const original = (await pool.query("SELECT expires_at FROM operator_connections WHERE id=$1", [connectionId])).rows[0].expires_at;
      try {
        await pool.query("UPDATE operator_connections SET expires_at=NULL WHERE id=$1", [connectionId]);
        const pending = await pendingRequest();
        const options = { workspaceId, jobId: pending.jobId, approverUserId: approver };
        const { review } = await approvals.requestApprovalReview(options);
        assert.equal(review.current, true);
        assert.equal(review.canApprove, true);
        assert.equal(review.connection.expiresAt, null);
        await approvals.approveJob({ ...options, reviewHash: review.reviewHash });
        const approved = await jobRow(pending.jobId);
        assert.equal(approved.status, "pending");
        assert.equal(approved.approved_by_user_id, approver);
        assert.ok(approved.approved_at);
      } finally {
        await pool.query("UPDATE operator_connections SET expires_at=$2 WHERE id=$1", [connectionId, original]);
      }
    });

    it("requires the exact human review and rejects an edited intent without creating a decision", async () => {
      const pending = await pendingRequest();
      const options = { workspaceId, jobId: pending.jobId, approverUserId: approver };
      const { review } = await approvals.requestApprovalReview(options);
      assert.equal(review.origin, "assistant");
      assert.equal(review.current, true);
      assert.equal(review.requester.id, String(manager));
      assert.equal(review.connection.id, connectionId);
      assert.equal(review.effect.renewalProfile.ca.endpoint, profile().ca.endpoint);
      assert.equal(review.effect.renewalProfile.deploymentTargets[0].certPath, "/etc/ssl/certs/app.pem");
      assert.ok(review.approvalExpiresAt && review.connection.expiresAt);
      assert.ok(!JSON.stringify(review).includes("SENTINEL_KEY_REF"));
      await assert.rejects(approvals.approveJob(options), { code: "CERTOPS_APPROVAL_REVIEW_REQUIRED" });
      await assert.rejects(approvals.approveJob({ ...options, reviewHash: "0".repeat(64) }), { code: "CERTOPS_APPROVAL_REVIEW_REQUIRED" });
      await pool.query("UPDATE certificate_jobs SET payload = jsonb_set(payload, '{caEndpoint}', '\"https://changed.example.test\"') WHERE id = $1", [pending.jobId]);
      await assert.rejects(approvals.approveJob({ ...options, reviewHash: review.reviewHash }), { code: "CERTOPS_APPROVAL_REQUEST_STALE" });
      assert.equal((await jobRow(pending.jobId)).status, "pending_approval");
      const decisions = await pool.query("SELECT id FROM certops_job_approvals WHERE job_id = $1", [pending.jobId]);
      assert.equal(decisions.rowCount, 0);
    });

    it("does not approve a source profile changed after review", async () => {
      const pending = await pendingRequest();
      const options = { workspaceId, jobId: pending.jobId, approverUserId: approver };
      const { review } = await approvals.requestApprovalReview(options);
      const original = (await pool.query("SELECT public_metadata FROM certificate_profiles WHERE id = $1", [certA.profileId])).rows[0].public_metadata;
      try {
        await pool.query("UPDATE certificate_profiles SET public_metadata = jsonb_set(public_metadata, '{renewalProfile,ca,endpoint}', '\"https://changed.example.test\"') WHERE id = $1", [certA.profileId]);
        const after = await approvals.requestApprovalReview(options);
        assert.equal(after.review.current, false);
        await assert.rejects(approvals.approveJob({ ...options, reviewHash: review.reviewHash }), { code: "CERTOPS_APPROVAL_REQUEST_STALE" });
      } finally { await pool.query("UPDATE certificate_profiles SET public_metadata = $2::jsonb WHERE id = $1", [certA.profileId, JSON.stringify(original)]); }
    });

    it("requires a fresh human review if execution routing changes without a payload edit", async () => {
      const pending = await pendingRequest();
      const options = { workspaceId, jobId: pending.jobId, approverUserId: approver };
      const { review } = await approvals.requestApprovalReview(options);
      assert.ok(Object.hasOwn(review.effect.executionRouting, "assignedAgentId"));
      const before = await jobRow(pending.jobId);
      await pool.query("UPDATE certificate_jobs SET required_command_profile='other-command' WHERE id=$1", [pending.jobId]);
      const after = await jobRow(pending.jobId);
      assert.deepEqual(after.payload, before.payload);
      await assert.rejects(approvals.approveJob({ ...options, reviewHash: review.reviewHash }), { code: "CERTOPS_APPROVAL_REVIEW_REQUIRED" });
      assert.equal((await jobRow(pending.jobId)).status, "pending_approval");
    });

    it("accepted requests remain approvable after preview submission expiry", async () => {
      const pending = await pendingRequest();
      await pool.query("UPDATE operator_action_plans SET expires_at = NOW() - INTERVAL '1 minute', created_at = NOW() - INTERVAL '11 minutes' WHERE id = (SELECT plan_id FROM operator_action_requests WHERE job_id = $1)", [pending.jobId]);
      await approve(pending.jobId, approver);
      assert.equal((await jobRow(pending.jobId)).status, "pending");
    });

    it("refuses approval immediately after requester demotion or removal without a sweep", async () => {
      for (const removed of [false, true]) {
        await restoreRoles();
        await clearInFlight();
        const request = await mustFile();
        try {
          if (removed) await pool.query("DELETE FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2", [workspaceId, manager]);
          else await member(manager, workspaceId, "viewer");
          await assert.rejects(approveReviewed({ workspaceId, jobId: request.jobId, approverUserId: approver, reason: "reviewed" }), { code: "CERTOPS_APPROVAL_REQUEST_STALE" });
          assert.equal((await jobRow(request.jobId)).status, "pending_approval");
        } finally { await restoreRoles(); }
      }
    });

    it("cannot be approved by the person who owns the connection, whatever role they hold", async () => {
      const request = await pendingRequest();
      for (const self of [manager]) {
        await assert.rejects(approve(request.jobId, self), (e) => e.code === "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN");
      }
      assert.equal((await jobRow(request.jobId)).status, "pending_approval");
      // Even if the same person is later promoted to admin.
      await member(manager, workspaceId, "admin");
      try {
        await assert.rejects(approve(request.jobId, manager), (e) => e.code === "CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN");
      } finally {
        await member(manager, workspaceId, "workspace_manager");
      }
    });

    it("can be approved by someone else, then reads as approved without a second copy of the state", async () => {
      const request = await pendingRequest();
      const decision = await approve(request.jobId, approver);
      const yaml = require("node:module").createRequire(require.resolve("mocha/package.json"))("js-yaml");
      const spec = yaml.load(fs.readFileSync(path.resolve(__dirname, "../../packages/contracts/openapi/openapi.yaml"), "utf8"));
      const validateDecision = ajv.compile(spec.components.schemas.CertOpsJobApprovalDecisionResponse);
      assert.equal(validateDecision(decision), true, JSON.stringify(validateDecision.errors));
      const job = await jobRow(request.jobId);
      assert.equal(job.status, "pending", "now claimable by an agent, as any approved job is");
      assert.equal(job.approved_by_user_id, approver);
      const read = await get(`/api/v1/operator/requests/${request.requestRecordId}`);
      assert.equal(read.status, 200);
      assert.equal(read.body.state, "approved");
      assert.equal(valid("tt_get_action_request_output")(read.body), true);
    });

    it("shows a rejection to the requester, with a stable state", async () => {
      const request = await pendingRequest();
      await approvals.rejectJob({ workspaceId, jobId: request.jobId, approverUserId: approver, reason: "not now" });
      const read = await get(`/api/v1/operator/requests/${request.requestRecordId}`);
      assert.equal(read.body.state, "rejected");
    });

    it("lets the requester see only their own requests, with the same 404 for anyone else's", async () => {
      const mine = await pendingRequest();
      const other = await newConnection(manager);
      const seen = await get(`/api/v1/operator/requests/${mine.requestRecordId}`, other.credential);
      const none = await get(`/api/v1/operator/requests/${crypto.randomUUID()}`, other.credential);
      assert.equal(seen.status, 404);
      assert.deepEqual(seen.body, none.body);
      const listed = await get("/api/v1/operator/requests", other.credential);
      assert.ok(!JSON.stringify(listed.body).includes(mine.requestRecordId));
      const own = await get("/api/v1/operator/requests");
      const listCheck = valid("tt_list_my_requests_output");
      assert.equal(listCheck(own.body), true, JSON.stringify(listCheck.errors));
      assert.equal(own.body.completeness.totalKnown, true);
      assert.ok(own.body.items.some((r) => r.requestRecordId === mine.requestRecordId));
      for (const item of own.body.items) assert.equal(valid("requestRecord")(item), true);
    });

    it("refuses approval once the connection is revoked, so a model that was cut off cannot have its request run", async () => {
      const own = await newConnection(manager);
      const request = await pendingRequest(own.credential);
      await connections.revokeConnection({ workspaceId, connectionId: own.id, revokedBy: owner });
      const job = await jobRow(request.jobId);
      assert.equal(job.status, "cancelled", "revocation ends the unapproved request");
      await assert.rejects(approve(request.jobId, approver), (e) => ["CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL", "CERTOPS_APPROVAL_REQUEST_STALE"].includes(e.code));
    });

    it("refuses approval after the approval window, and after a connection expires", async () => {
      const request = await pendingRequest();
      await pool.query("UPDATE operator_action_requests SET approval_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [request.requestRecordId]);
      await assert.rejects(approve(request.jobId, approver), (e) => e.code === "CERTOPS_APPROVAL_REQUEST_STALE");
      assert.equal((await get(`/api/v1/operator/requests/${request.requestRecordId}`)).body.state, "expired");

      const own = await newConnection(manager);
      const second = await pendingRequest(own.credential);
      await pool.query("ALTER TABLE operator_connections DISABLE TRIGGER ALL");
      try {
        await pool.query("UPDATE operator_connections SET created_at = NOW() - INTERVAL '40 days', expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [own.id]);
      } finally {
        await pool.query("ALTER TABLE operator_connections ENABLE TRIGGER ALL");
      }
      await assert.rejects(approve(second.jobId, approver), (e) => e.code === "CERTOPS_APPROVAL_REQUEST_STALE");
    });

    it("does not change how an ordinary job is approved", async () => {
      const plain = await pool.query(
        `INSERT INTO certificate_jobs (workspace_id, operation, status, source, payload, subject_type, subject_id, requested_by_user_id)
         VALUES ($1, 'noop', 'pending_approval', 'api', '{}'::jsonb, 'managed_certificate', $2, $3) RETURNING id`,
        [workspaceId, String(certA.managedId), owner],
      );
      const done = await approve(plain.rows[0].id, approver);
      assert.ok(done);
      assert.equal((await jobRow(plain.rows[0].id)).requested_by_connection_id, null);
    });
  });

  describe("the shared capacity and pause gates", () => {
    const { afterEach } = require("node:test");
    before(clearInFlight);
    afterEach(async () => {
      await clearInFlight();
      await pool.query("UPDATE workspaces SET certops_paused = FALSE WHERE id = $1", [workspaceId]);
    });

    it("stops unapproved assistant requests at half the shared cap, so people and the scheduler keep room", async () => {
      // The default per-CA cap is 5, so the assistant may have 2 waiting.
      const results = [];
      for (let i = 0; i < 5; i += 1) results.push(await fileRequest());
      assert.equal(results.filter((r) => r.status === 201).length, 2, "exactly the workspace limit gets through");
      for (const refused of results.filter((r) => r.status !== 201)) {
        assert.equal(refused.status, 429);
        assert.equal(refused.body.code, "OPERATOR_PENDING_LIMIT");
        assert.match(refused.body.error, /automation token or assistant/);
      }
      // The point of the limit: a person can still renew right now.
      const personsRenewal = await pool.connect();
      try {
        await personsRenewal.query("BEGIN");
        const created = await require("../../apps/api/services/certops/jobs").manualRenewalJobCreator({
          certificateId: certA.managedId,
        })({
          client: personsRenewal,
          workspaceId,
          subjectType: "managed_certificate",
          subjectId: certA.managedId,
          payload: {},
          source: "api",
          requestedByUserId: owner,
          requiresApproval: false,
          idempotencyKey: `human-${crypto.randomUUID()}`,
          returnOutcome: true,
        });
        await personsRenewal.query("COMMIT");
        assert.ok((created.job || created).id, "a person's renewal still fits under the shared cap");
      } finally {
        personsRenewal.release();
      }
    });

    it("applies the limit across connections, so opening more of them gains nothing", async () => {
      const a = await newConnection(manager);
      const b = await newConnection(manager);
      const c = await newConnection(manager);
      let created = 0;
      for (const conn of [a, b, c, a, b, c]) {
        const plan = (await preview(certA.identityId, conn.credential)).body;
        const response = await submit(plan, crypto.randomUUID(), conn.credential);
        if (response.status === 201) created += 1;
      }
      assert.equal(created, 2, "two connections' worth of requests is the whole workspace's share");
    });

    it("lets withdrawing a request free its place straight away", async () => {
      const first = await fileRequest();
      const second = await fileRequest();
      assert.equal(first.status, 201);
      assert.equal(second.status, 201);
      assert.equal((await fileRequest()).status, 429);
      const cancelled = await post(`/api/v1/operator/requests/${first.body.requestRecordId}/cancel`, {});
      assert.equal(cancelled.status, 200);
      assert.equal(cancelled.body.state, "cancelled");
      assert.equal((await fileRequest()).status, 201);
    });

    it("refuses a submission while the workspace is paused, and a pause that commits first always wins", async () => {
      const plan = (await preview()).body;
      await pool.query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [workspaceId]);
      const response = await submit(plan, crypto.randomUUID());
      assert.equal(response.status, 409);
      assert.equal(response.body.code, "CERTOPS_WORKSPACE_PAUSED");
      assert.equal(await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE plan_id = $1", [plan.planId]).then((r) => r.rows[0].n), 0);
    });
  });

  describe("resolved preview intent", () => {
    const { afterEach } = require("node:test");
    afterEach(clearInFlight);
    it("returns the known certificate name and expiry", async () => {
      const response = await preview();
      assert.equal(response.status, 201);
      assert.equal(response.body.effect.target.commonName.value, "app.example.com");
      assert.ok(response.body.effect.target.notAfter);
    });
    it("rejects an in-place edit of the previewed profile", async () => {
      const plan = (await preview()).body;
      const original = (await pool.query("SELECT public_metadata FROM certificate_profiles WHERE id = $1", [certA.profileId])).rows[0].public_metadata;
      try {
        await pool.query("UPDATE certificate_profiles SET public_metadata = jsonb_set(public_metadata, '{renewalProfile,keySize}', '4096') WHERE id = $1", [certA.profileId]);
        const response = await submit(plan, crypto.randomUUID());
        assert.equal(response.status, 409);
        assert.equal(response.body.code, "OPERATOR_INTENT_STALE");
        assert.equal((await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE plan_id = $1", [plan.planId])).rows[0].n, 0);
      } finally {
        await pool.query("UPDATE certificate_profiles SET public_metadata = $2::jsonb WHERE id = $1", [certA.profileId, JSON.stringify(original)]);
      }
    });
    it("preserves human capacity when the configured cap is one", async () => {
      const previous = process.env.CERTOPS_RENEWAL_PER_CA_CAP;
      process.env.CERTOPS_RENEWAL_PER_CA_CAP = "1";
      try {
        const response = await submit((await preview()).body, crypto.randomUUID());
        assert.equal(response.status, 429);
        assert.equal(response.body.code, "OPERATOR_PENDING_LIMIT");
      } finally {
        if (previous === undefined) delete process.env.CERTOPS_RENEWAL_PER_CA_CAP;
        else process.env.CERTOPS_RENEWAL_PER_CA_CAP = previous;
      }
    });
  });

  describe("identity, replay and staleness", () => {
    const { afterEach } = require("node:test");
    before(clearInFlight);
    afterEach(clearInFlight);

    it("replays an identical retry without a second job, and says it was a replay", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const first = await submit(plan, requestId);
      const again = await submit(plan, requestId);
      const third = await submit(plan, requestId);
      assert.equal(first.status, 201);
      assert.equal(again.status, 200);
      assert.equal(again.body.replayed, true);
      assert.equal(again.body.requestRecordId, first.body.requestRecordId);
      assert.equal(third.body.jobId, first.body.jobId);
      const jobs = await pool.query("SELECT COUNT(*)::int AS n FROM certificate_jobs WHERE requested_by_connection_id = $1 AND idempotency_key LIKE 'mcp-renew:%'", [connectionId]);
      const mine = await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE connection_id = $1 AND request_id = $2", [connectionId, requestId]);
      assert.equal(mine.rows[0].n, 1);
      assert.ok(jobs.rows[0].n >= 1);
    });

    it("replays after the request reached a final state, and never resurrects withdrawn work", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const first = await submit(plan, requestId);
      await post(`/api/v1/operator/requests/${first.body.requestRecordId}/cancel`, {});
      const replay = await submit(plan, requestId);
      assert.equal(replay.status, 200);
      assert.equal(replay.body.state, "cancelled", "a retry does not bring cancelled work back");
      assert.equal((await jobRow(first.body.jobId)).status, "cancelled");
    });

    it("answers the same request id with different content as a conflict, and changes nothing", async () => {
      const planA = (await preview()).body;
      const planB = (await preview()).body;
      const requestId = crypto.randomUUID();
      assert.equal((await submit(planA, requestId)).status, 201);
      const conflict = await submit(planB, requestId);
      assert.equal(conflict.status, 409);
      assert.equal(conflict.body.code, "OPERATOR_IDEMPOTENCY_CONFLICT");
      // The hash is content-addressed: two previews of the same unchanged
      // certificate share one, so presenting the other plan's hash with this
      // plan's id is a genuine replay. A hash that really differs is the conflict.
      assert.equal(planA.planHash, planB.planHash, "previews of the same unchanged state hash identically");
      const wrongHash = await post("/api/v1/operator/renewals/requests", { planId: planA.planId, planHash: "f".repeat(64), requestId });
      assert.equal(wrongHash.status, 409);
      assert.equal(wrongHash.body.code, "OPERATOR_IDEMPOTENCY_CONFLICT");
    });

    it("never lets one connection adopt or see another's request id", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const mine = await submit(plan, requestId);
      const other = await newConnection(manager);
      const theirPlan = (await preview(certA.identityId, other.credential)).body;
      const theirs = await submit(theirPlan, requestId, other.credential);
      assert.equal(theirs.status, 201, "the same request id on another connection is a different request");
      assert.notEqual(theirs.body.requestRecordId, mine.body.requestRecordId);
      assert.notEqual(theirs.body.jobId, mine.body.jobId);
    });

    it("runs exactly one of many simultaneous identical submissions", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const results = await Promise.all(Array.from({ length: 6 }, () => submit(plan, requestId)));
      const created = results.filter((r) => r.status === 201);
      assert.equal(created.length, 1, "one creates it");
      assert.ok(results.every((r) => [200, 201].includes(r.status)), JSON.stringify(results.map((r) => r.status)));
      assert.equal(new Set(results.map((r) => r.body.requestRecordId)).size, 1);
      const n = await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE connection_id = $1 AND request_id = $2", [connectionId, requestId]);
      assert.equal(n.rows[0].n, 1);
    });

    it("refuses a plan when the certificate changed since the preview", async () => {
      const plan = (await preview()).body;
      await pool.query("UPDATE managed_certificates SET profile_id = NULL WHERE id = $1", [certA.managedId]);
      try {
        const response = await submit(plan, crypto.randomUUID());
        assert.equal(response.status, 409);
        assert.equal(response.body.code, "OPERATOR_INTENT_STALE");
      } finally {
        await pool.query("UPDATE managed_certificates SET profile_id = $2 WHERE id = $1", [certA.managedId, certA.profileId]);
      }
      const retired = (await preview()).body;
      const row = await pool.query("SELECT identity_id FROM operator_action_plans WHERE id = $1", [retired.planId]);
      assert.equal(row.rows.length, 1);
    });
  });

  describe("races that must always resolve the safe way", () => {
    const { afterEach } = require("node:test");
    before(clearInFlight);
    afterEach(clearInFlight);

    async function waitForWorkspaceLock(waiter, holder) {
      const deadline = Date.now() + 5000;
      while (Date.now() < deadline) {
        const result = await pool.query("SELECT $2::int = ANY(pg_blocking_pids($1::int)) AS blocked", [waiter, holder]);
        if (result.rows[0].blocked) return;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      assert.fail("the competing transaction did not wait for the workspace lock");
    }

    it("a write-disable transaction that commits first prevents a concurrent submission", async () => {
      const plan = (await preview()).body;
      const admin = await pool.connect();
      const submitter = await pool.connect();
      let pending;
      try {
        await admin.query("BEGIN");
        await submitter.query("BEGIN");
        const adminPid = (await admin.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
        const submitterPid = (await submitter.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
        // Use an explicit manager membership, so the owner fallback cannot
        // accidentally provide the workspace lock the write gate needs.
        await admin.query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE", [workspaceId]);
        await admin.query("UPDATE workspaces SET operator_writes_enabled = FALSE WHERE id = $1", [workspaceId]);
        pending = require("../../apps/api/services/operator/renewRequests").submitRenewRequest({
          client: submitter, operator: { connectionId, userId: manager, workspaceId },
          planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID(),
        }).then((value) => ({ value }), (error) => ({ error }));
        await waitForWorkspaceLock(submitterPid, adminPid);
        await require("../../apps/api/services/operator/requestMaintenance").endWaitingForWorkspace(admin, workspaceId);
        await admin.query("COMMIT");
        const outcome = await pending;
        assert.equal(outcome.error?.code, "OPERATOR_WRITES_DISABLED", JSON.stringify(outcome.value));
        const created = await submitter.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE plan_id = $1", [plan.planId]);
        assert.equal(created.rows[0].n, 0, "no request or job can slip past the completed disable sweep");
      } finally {
        await admin.query("ROLLBACK").catch(() => {});
        if (pending) await pending;
        await submitter.query("ROLLBACK").catch(() => {});
        admin.release();
        submitter.release();
        await setWorkspaceWrites(true);
      }
    });

    it("write-disable waits for an authorized submission and then cancels its pending job", async () => {
      const plan = (await preview()).body;
      const submitter = await pool.connect();
      const admin = await pool.connect();
      let disabling;
      try {
        await submitter.query("BEGIN");
        await admin.query("BEGIN");
        const submitterPid = (await submitter.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
        const adminPid = (await admin.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
        const created = await require("../../apps/api/services/operator/renewRequests").submitRenewRequest({
          client: submitter, operator: { connectionId, userId: manager, workspaceId },
          planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID(),
        });
        disabling = admin.query("SELECT id FROM workspaces WHERE id = $1 FOR UPDATE", [workspaceId]);
        await waitForWorkspaceLock(adminPid, submitterPid);
        await submitter.query("COMMIT");
        await disabling;
        await admin.query("UPDATE workspaces SET operator_writes_enabled = FALSE WHERE id = $1", [workspaceId]);
        const cancelled = await require("../../apps/api/services/operator/requestMaintenance").endWaitingForWorkspace(admin, workspaceId);
        await admin.query("COMMIT");
        assert.equal(cancelled, 1);
        assert.equal((await jobRow(created.jobId)).status, "cancelled");
        assert.equal((await get(`/api/v1/operator/requests/${created.requestRecordId}`)).body.state, "cancelled");
      } finally {
        await submitter.query("ROLLBACK").catch(() => {});
        if (disabling) await disabling.catch(() => {});
        await admin.query("ROLLBACK").catch(() => {});
        submitter.release();
        admin.release();
        await setWorkspaceWrites(true);
      }
    });

    it("a revocation that commits first always beats a submission, and the submission cannot slip in after", async () => {
      const own = await newConnection(manager);
      const plan = (await preview(certA.identityId, own.credential)).body;
      // Hold a submission open mid-transaction, as a slow request would.
      const holder = await pool.connect();
      try {
        await holder.query("BEGIN");
        const renewService = require("../../apps/api/services/operator/renewRequests");
        const operator = { connectionId: own.id, userId: manager, workspaceId };
        const held = await renewService.submitRenewRequest({ client: holder, operator, planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID() });

        let revokeDone = false;
        const revoke = connections.revokeConnection({ workspaceId, connectionId: own.id, revokedBy: owner }).then((r) => { revokeDone = true; return r; });
        await new Promise((resolve) => setTimeout(resolve, 400));
        assert.equal(revokeDone, false, "revocation waits for the in-flight authorization instead of racing past it");

        await holder.query("COMMIT");
        const revoked = await revoke;
        assert.equal(revoked.revokedNow, true);
        assert.equal(revoked.cancelledJobs, 1, "and then ends the request the submission created");
        assert.equal((await jobRow(held.jobId)).status, "cancelled");
      } finally {
        await holder.query("ROLLBACK").catch(() => {});
        holder.release();
      }
      const after = await post("/api/v1/operator/renewals/requests", { planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID() }, own.credential);
      assert.equal(after.status, 401, "nothing can be authorized after the revocation");
    });

    it("withdrawal and approval race on the job, and exactly one wins", async () => {
      const plan = (await preview()).body;
      const request = (await submit(plan, crypto.randomUUID())).body;
      const [withdrawn, approved] = await Promise.allSettled([
        post(`/api/v1/operator/requests/${request.requestRecordId}/cancel`, {}),
        approveReviewed({ workspaceId, jobId: request.jobId, approverUserId: approver, reason: "go" }),
      ]);
      const withdrewOk = withdrawn.status === "fulfilled" && withdrawn.value.status === 200;
      const approvedOk = approved.status === "fulfilled";
      assert.notEqual(withdrewOk, approvedOk, "never both, never neither");
      const final = (await jobRow(request.jobId)).status;
      assert.equal(final, withdrewOk ? "cancelled" : "pending");
      if (!withdrewOk) assert.equal(withdrawn.value.body.code, "OPERATOR_REQUEST_NOT_CANCELLABLE", "and it does not claim to have prevented anything");
    });

    it("lets a request be withdrawn even when writes are off or the workspace is paused", async () => {
      const plan = (await preview()).body;
      const request = (await submit(plan, crypto.randomUUID())).body;
      await setWorkspaceWrites(false);
      await pool.query("UPDATE workspaces SET certops_paused = TRUE WHERE id = $1", [workspaceId]);
      try {
        const response = await post(`/api/v1/operator/requests/${request.requestRecordId}/cancel`, {});
        assert.equal(response.status, 200, "taking a request back must not depend on new work being allowed");
        assert.equal(response.body.state, "cancelled");
        const blocked = await preview();
        assert.equal(blocked.status, 403, "while starting new work is still refused");
      } finally {
        await setWorkspaceWrites(true);
        await pool.query("UPDATE workspaces SET certops_paused = FALSE WHERE id = $1", [workspaceId]);
      }
    });

    it("lets only the owning connection withdraw, with the same answer as a missing request", async () => {
      const request = (await submit((await preview()).body, crypto.randomUUID())).body;
      const other = await newConnection(manager);
      const theirs = await post(`/api/v1/operator/requests/${request.requestRecordId}/cancel`, {}, other.credential);
      const missing = await post(`/api/v1/operator/requests/${crypto.randomUUID()}/cancel`, {}, other.credential);
      assert.equal(theirs.status, 404);
      assert.deepEqual(theirs.body, missing.body);
      assert.equal((await jobRow(request.jobId)).status, "pending_approval", "nothing was withdrawn");
    });

    it("does not let a demoted owner keep requesting", async () => {
      const own = await newConnection(manager);
      await member(manager, workspaceId, "viewer");
      try {
        const response = await post("/api/v1/operator/renewals/preview", { identityId: certA.identityId }, own.credential);
        assert.equal(response.status, 403);
        assert.equal(response.body.code, "OPERATOR_CONNECTION_SCOPE_DENIED");
      } finally {
        await member(manager, workspaceId, "workspace_manager");
      }
    });
  });

  describe("a preview is spent once", () => {
    const { afterEach } = require("node:test");
    before(clearInFlight);
    afterEach(clearInFlight);

    it("turns a second submission of the same preview away, with a stable code", async () => {
      const plan = (await preview()).body;
      assert.equal((await submit(plan, crypto.randomUUID())).status, 201);
      const again = await submit(plan, crypto.randomUUID());
      assert.equal(again.status, 409);
      assert.equal(again.body.code, "OPERATOR_PLAN_USED");
      assert.equal(await pool.query("SELECT COUNT(*)::int AS n FROM operator_action_requests WHERE plan_id = $1", [plan.planId]).then((r) => r.rows[0].n), 1);
    });

    it("lets exactly one of many simultaneous submissions of one preview through", async () => {
      const plan = (await preview()).body;
      const results = await Promise.all(Array.from({ length: 6 }, () => submit(plan, crypto.randomUUID())));
      assert.equal(results.filter((r) => r.status === 201).length, 1, JSON.stringify(results.map((r) => r.status)));
      for (const other of results.filter((r) => r.status !== 201)) assert.equal(other.body.code, "OPERATOR_PLAN_USED");
      const fromThisPlan = await pool.query(
        `SELECT COUNT(*)::int AS n FROM operator_action_requests r WHERE r.plan_id = $1 AND r.job_id IS NOT NULL`,
        [plan.planId],
      );
      assert.equal(fromThisPlan.rows[0].n, 1, "one preview is one order");
    });

    it("is also enforced by the database, so a bug elsewhere cannot spend a preview twice", async () => {
      const plan = (await preview()).body;
      const first = await submit(plan, crypto.randomUUID());
      assert.equal(first.status, 201);
      await assert.rejects(
        pool.query(
          `INSERT INTO operator_action_requests (workspace_id, connection_id, user_id, request_id, plan_id, plan_hash, operation, identity_id, subject_id, approval_expires_at)
           SELECT workspace_id, connection_id, user_id, gen_random_uuid(), plan_id, plan_hash, operation, identity_id, subject_id, approval_expires_at
             FROM operator_action_requests WHERE plan_id = $1`,
          [plan.planId],
        ),
        /uq_operator_action_requests_plan/,
      );
    });

    it("still replays the one request made from it", async () => {
      const plan = (await preview()).body;
      const requestId = crypto.randomUUID();
      const first = await submit(plan, requestId);
      const again = await submit(plan, requestId);
      assert.equal(again.status, 200);
      assert.equal(again.body.requestRecordId, first.body.requestRecordId);
    });
  });

  describe("requests that can no longer be approved or run", () => {
    const { afterEach } = require("node:test");
    const maintenance = require("../../apps/api/services/operator/requestMaintenance");
    before(async () => {
      await restoreRoles();
      await clearInFlight();
    });
    afterEach(async () => {
      await restoreRoles();
      await clearInFlight();
      await setWorkspaceWrites(true);
    });
    const lapse = (requestRecordId) =>
      pool.query("UPDATE operator_action_requests SET approval_expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [requestRecordId]);
    it("ends a request whose approval window closed, so it stops holding a slot, and says why", async () => {
      const request = await mustFile();
      await lapse(request.requestRecordId);
      assert.equal((await jobRow(request.jobId)).status, "pending_approval", "only a label until something ends it");
      const ended = await run((client) => maintenance.endLapsedWindows(client, workspaceId));
      assert.equal(ended, 1);
      const job = await jobRow(request.jobId);
      assert.equal(job.status, "cancelled", "terminal, so the scheduler and the per-CA cap are free of it");
      const read = (await get(`/api/v1/operator/requests/${request.requestRecordId}`)).body;
      assert.equal(read.state, "expired");
      assert.equal(read.stateReason, "approval_window_ended");
    });

    it("does not let a lapsed request hold the assistant's limit, even if the sweep never ran", async () => {
      const first = await mustFile();
      const second = await mustFile();
      assert.equal((await fileRequest()).status, 429, "the workspace limit is full");
      await lapse(first.requestRecordId);
      await lapse(second.requestRecordId);
      const fresh = await fileRequest();
      assert.equal(fresh.status, 201, "submitting ended the lapsed ones itself");
      assert.equal((await jobRow(first.jobId)).status, "cancelled");
      assert.equal((await jobRow(second.jobId)).status, "cancelled");
    });

    it("frees the certificate for the scheduler: no non-terminal renewal is left behind", async () => {
      const request = await mustFile();
      await lapse(request.requestRecordId);
      await run((client) => maintenance.sweepOperatorRequests({ client }));
      const open = await pool.query(
        "SELECT COUNT(*)::int AS n FROM certificate_jobs WHERE workspace_id = $1 AND subject_id = $2 AND operation = 'renew' AND status IN ('pending_approval','approved','pending','claimed','running')",
        [workspaceId, String(certA.managedId)],
      );
      assert.equal(open.rows[0].n, 0);
    });

    it("leaves a request still inside its window, and one a person already approved, alone", async () => {
      const waiting = await mustFile();
      const approvedOne = await mustFile();
      await approveReviewed({ workspaceId, jobId: approvedOne.jobId, approverUserId: approver, reason: "ok" });
      await lapse(approvedOne.requestRecordId);
      await run((client) => maintenance.sweepOperatorRequests({ client }));
      assert.equal((await jobRow(waiting.jobId)).status, "pending_approval");
      assert.equal((await jobRow(approvedOne.jobId)).status, "pending", "a person approved it, so a lapsed window does not undo that");
    });

    it("never waits on a request someone is working on, so a sweep cannot deadlock with an approval", async () => {
      const request = await mustFile();
      await lapse(request.requestRecordId);
      const holder = await pool.connect();
      try {
        await holder.query("BEGIN");
        await holder.query("SELECT 1 FROM operator_action_requests WHERE id = $1 FOR UPDATE", [request.requestRecordId]);
        const started = Date.now();
        const ended = await run((client) => maintenance.endLapsedWindows(client, workspaceId));
        assert.equal(ended, 0, "it skipped the row that was in use");
        assert.ok(Date.now() - started < 2000, "and did not wait for it");
      } finally {
        await holder.query("ROLLBACK");
        holder.release();
      }
      assert.equal(await run((client) => maintenance.endLapsedWindows(client, workspaceId)), 1, "next time it gets it");
    });

    it("ends the work of a connection that expired, including work a person already approved", async () => {
      const own = await newConnection(manager);
      const waiting = (await mustFile(own.credential));
      const approvedOne = (await mustFile(own.credential));
      await approveReviewed({ workspaceId, jobId: approvedOne.jobId, approverUserId: approver, reason: "ok" });
      await expireConnection(own.id);
      const ended = await run((client) => maintenance.endOrphanedRequests(client, workspaceId));
      assert.equal(ended, 2);
      for (const r of [waiting, approvedOne]) {
        assert.equal((await jobRow(r.jobId)).status, "cancelled");
        const read = await pool.query("SELECT state_override, state_reason FROM operator_action_requests WHERE job_id = $1", [r.jobId]);
        assert.equal(read.rows[0].state_override, "cancelled");
        assert.equal(read.rows[0].state_reason, "connection_expired");
      }
    });

    it("releases the renewal of an anonymized creator even when its connection has no expiry", async () => {
      const request = await mustFile();
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("UPDATE workspaces SET created_by = $1 WHERE id = $2", [manager, workspaceId]);
        await client.query("DELETE FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2", [workspaceId, manager]);
        await client.query("UPDATE operator_connections SET expires_at = NULL WHERE workspace_id = $1", [workspaceId]);
        assert.equal(await maintenance.endOrphanedRequests(client, workspaceId), 0);
        await client.query(
          "UPDATE users SET email = $2, display_name = 'Deleted Account' WHERE id = $1",
          [manager, `deleted+${manager}@example.invalid`],
        );
        assert.equal(await maintenance.endOrphanedRequests(client, workspaceId), 1);
        const result = await client.query(
          `SELECT j.status, r.state_reason FROM certificate_jobs j
             JOIN operator_action_requests r ON r.job_id = j.id WHERE j.id = $1`, [request.jobId],
        );
        assert.deepEqual(result.rows, [{ status: "cancelled", state_reason: "requester_lost_access" }]);
      } finally {
        await client.query("ROLLBACK");
        client.release();
      }
    });

    it("ends the work of someone who is no longer a manager, but not a request that an agent already holds", async () => {
      const own = await newConnection(manager);
      const request = (await mustFile(own.credential));
      await member(manager, workspaceId, "viewer");
      try {
        assert.equal(await run((client) => maintenance.endOrphanedRequests(client, workspaceId)), 1);
        assert.equal((await jobRow(request.jobId)).status, "cancelled");
      } finally {
        await member(manager, workspaceId, "workspace_manager");
      }
      const held = (await mustFile(own.credential));
      await approveReviewed({ workspaceId, jobId: held.jobId, approverUserId: approver, reason: "ok" });
      await pool.query("UPDATE certificate_jobs SET status = 'claimed', claim_id = gen_random_uuid() WHERE id = $1", [held.jobId]);
      await member(manager, workspaceId, "viewer");
      try {
        assert.equal(await run((client) => maintenance.endOrphanedRequests(client, workspaceId)), 0);
        assert.equal((await jobRow(held.jobId)).status, "claimed", "work an agent holds runs on, to be reconciled by the existing paths");
      } finally {
        await member(manager, workspaceId, "workspace_manager");
        await pool.query("UPDATE certificate_jobs SET status = 'cancelled' WHERE id = $1", [held.jobId]);
      }
    });

    it("leaves work an agent already holds when its connection expires, to be reconciled by the existing paths", async () => {
      const own = await newConnection(manager);
      const held = await mustFile(own.credential);
      await approveReviewed({ workspaceId, jobId: held.jobId, approverUserId: approver, reason: "ok" });
      await pool.query("UPDATE certificate_jobs SET status = 'claimed', claim_id = gen_random_uuid() WHERE id = $1", [held.jobId]);
      await expireConnection(own.id);
      assert.equal(await run((client) => maintenance.endOrphanedRequests(client, workspaceId)), 0);
      assert.equal((await jobRow(held.jobId)).status, "claimed", "ending a claimed job here would strand an agent mid-run");
      const row = await pool.query("SELECT state_override FROM operator_action_requests WHERE job_id = $1", [held.jobId]);
      assert.equal(row.rows[0].state_override, null, "and the request is not relabelled as ended");
      await pool.query("UPDATE certificate_jobs SET status = 'cancelled' WHERE id = $1", [held.jobId]);
    });

    it("ends the waiting requests the moment an admin switches assistant writes off, and leaves approved ones", async () => {
      const waiting = await mustFile();
      const approvedOne = await mustFile();
      await approveReviewed({ workspaceId, jobId: approvedOne.jobId, approverUserId: approver, reason: "ok" });
      const off = await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(owner)).send({ writesEnabled: false });
      assert.equal(off.status, 200);
      assert.equal((await jobRow(waiting.jobId)).status, "cancelled");
      const read = await pool.query("SELECT state_override, state_reason FROM operator_action_requests WHERE job_id = $1", [waiting.jobId]);
      assert.equal(read.rows[0].state_reason, "writes_disabled");
      assert.equal((await jobRow(approvedOne.jobId)).status, "pending", "a person approved it; that stands");
      await request(app).put(`/api/v1/workspaces/${workspaceId}/operator/settings`).set(as(owner)).send({ writesEnabled: true });
    });

    // eslint-disable-next-line no-inner-declarations
    async function expireConnection(id) {
      await pool.query("ALTER TABLE operator_connections DISABLE TRIGGER ALL");
      try {
        await pool.query("UPDATE operator_connections SET created_at = NOW() - INTERVAL '40 days', expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [id]);
      } finally {
        await pool.query("ALTER TABLE operator_connections ENABLE TRIGGER ALL");
      }
    }
  });

  it("previews and submits using the held transaction client without a second pool query", async () => {
    await clearInFlight();
    const client = await pool.connect();
    const originalQuery = pool.query;
    try {
      await client.query("BEGIN");
      // A saturated pool cannot serve a second query while this client is held.
      pool.query = () => { throw new Error("unexpected pool query while transaction client is held"); };
      const service = require("../../apps/api/services/operator/renewRequests");
      const operator = { connectionId, userId: manager, workspaceId };
      const plan = await service.createRenewPlan({ client, operator, identityId: certA.identityId });
      const renewal = await service.submitRenewRequest({ client, operator, planId: plan.planId, planHash: plan.planHash, requestId: crypto.randomUUID() });
      assert.ok(renewal.jobId);
    } finally {
      pool.query = originalQuery;
      await client.query("ROLLBACK");
      client.release();
    }
  });

  describe("an agent will not start work from a connection that has ended", () => {
    const { afterEach } = require("node:test");
    const dispatch = require("../../apps/api/services/certops/agentDispatch");
    const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
    const agentCredential = crypto.randomBytes(32).toString("hex");
    let agentRow;
    before(async () => {
      await restoreRoles();
      await clearInFlight();
      const made = await pool.query(
        `INSERT INTO certops_agents (workspace_id, agent_id, name, agent_version, protocol_version, credential_prefix, credential_hash,
                                     status, declared_capabilities, capabilities_updated_at, last_seen_at, supported_operations,
                                     declared_target_selectors, declared_command_profile_names, supported_dns_providers)
         VALUES ($1, $2, 'claim-agent', '0.18.0', '1.0.0', $3, $4, 'active', '[]'::jsonb, NOW(), NOW(), '["renew"]'::jsonb,
                 '["host/web"]'::jsonb, '["acme-renew-default"]'::jsonb, '["cloudflare"]'::jsonb)
         RETURNING id, agent_id`,
        [workspaceId, `claim-${crypto.randomUUID()}`, `ttagent_${crypto.randomBytes(8).toString("hex")}`, crypto.createHash("sha256").update(agentCredential).digest("hex")],
      );
      agentRow = made.rows[0];
    });
    afterEach(async () => {
      await restoreRoles();
      await clearInFlight();
    });

    // Signing is the one dependency stubbed; the selection SQL under test is real.
    const claim = () =>
      dispatch.claimJobs({
        agent: bindAuthenticatedCredential({ id: agentRow.id, workspaceId, agentId: agentRow.agent_id, status: "active", protocolVersion: "1.0.0", agentVersion: "0.18.0" }, agentCredential),
        body: { supportedActions: ["renew"], supportedDnsProviders: ["cloudflare"], maxJobs: 5 },
        deps: {
          // Return whatever id the claim handed to signing, whatever it is named.
          signJobForDispatch: ({ job }) => Promise.resolve({ jobId: job.jobId || job.id || job.job_id }),
          enforceAgentSequence: async () => {},
          computeAgentCompatibility: () => ({ compatibilityState: "compatible" }),
        },
      });
    const approved = async (who = credential) => {
      const request = await mustFile(who);
      await approveReviewed({ workspaceId, jobId: request.jobId, approverUserId: approver, reason: "ok" });
      return request;
    };
    const expire = async (id) => {
      await pool.query("ALTER TABLE operator_connections DISABLE TRIGGER ALL");
      try {
        await pool.query("UPDATE operator_connections SET created_at = NOW() - INTERVAL '40 days', expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1", [id]);
      } finally {
        await pool.query("ALTER TABLE operator_connections ENABLE TRIGGER ALL");
      }
    };

    it("claims policy-off work without human approval, rechecks write gates, and refuses late withdrawal", async () => {
      await pool.query("UPDATE workspaces SET certops_require_approval_always = FALSE WHERE id = $1", [workspaceId]);
      try {
        const queued = await mustFile();
        assert.equal(queued.state, "pending");
        process.env.MCP_OPERATOR_WRITES_ENABLED = "false";
        assert.deepEqual((await claim()).jobs, []);
        process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
        await setWorkspaceWrites(false);
        assert.deepEqual((await claim()).jobs, []);
        await setWorkspaceWrites(true);
        process.env.MCP_OPERATOR_WRITES_ENABLED = " TrUe ";
        const result = await claim();
        assert.deepEqual(result.jobs.map(j => j.jobId), [queued.jobId]);
        const job = await jobRow(queued.jobId);
        assert.equal(job.status, "claimed");
        assert.equal(job.approved_at, null);
        const cancelled = await post(`/api/v1/operator/requests/${queued.requestRecordId}/cancel`, {});
        assert.equal(cancelled.status, 409);
        assert.equal(cancelled.body.code, "OPERATOR_REQUEST_NOT_CANCELLABLE");
      } finally {
        process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
        await setWorkspaceWrites(true);
        await pool.query("UPDATE workspaces SET certops_require_approval_always = TRUE WHERE id = $1", [workspaceId]);
      }
    });

    it("claims an approved request from a live connection, which proves the harness really claims", async () => {
      const request = await approved();
      const result = await claim();
      assert.deepEqual(result.jobs.map((j) => j.jobId), [request.jobId]);
      assert.equal((await jobRow(request.jobId)).status, "claimed");
    });

    for (const requireApproval of [false, true]) {
      it(`claims a non-expiring connection's renewal with approval ${requireApproval ? "on" : "off"}`, async () => {
        const own = await newConnection(manager);
        await pool.query("UPDATE operator_connections SET expires_at = NULL WHERE id = $1", [own.id]);
        await pool.query("UPDATE workspaces SET certops_require_approval_always = $2 WHERE id = $1", [workspaceId, requireApproval]);
        try {
          const renewal = await mustFile(own.credential);
          if (requireApproval) await approveReviewed({ workspaceId, jobId: renewal.jobId, approverUserId: approver, reason: "ok" });
          assert.deepEqual((await claim()).jobs.map((job) => job.jobId), [renewal.jobId]);
          assert.equal((await jobRow(renewal.jobId)).status, "claimed");
        } finally {
          await pool.query("UPDATE workspaces SET certops_require_approval_always = TRUE WHERE id = $1", [workspaceId]);
        }
      });
    }

    it("preserves human-approved dispatch when new MCP writes are disabled", async () => {
      const request = await approved();
      await setWorkspaceWrites(false);
      process.env.MCP_OPERATOR_WRITES_ENABLED = "false";
      try {
        assert.deepEqual((await claim()).jobs.map(j => j.jobId), [request.jobId]);
      } finally {
        process.env.MCP_OPERATOR_WRITES_ENABLED = "true";
        await setWorkspaceWrites(true);
      }
    });

    it("invalidates an assistant approval if its eligible executor routing changes", async () => {
      const request = await approved();
      const before = await jobRow(request.jobId);
      assert.equal(before.assigned_agent_id, null);
      await pool.query("UPDATE certificate_jobs SET assigned_agent_id=$2 WHERE id=$1", [request.jobId, agentRow.id]);
      assert.deepEqual((await claim()).jobs, []);
      const after = await jobRow(request.jobId);
      assert.deepEqual(after.payload, before.payload);
      assert.equal(after.status, "pending_approval");
      const history = await pool.query("SELECT decision FROM certops_job_approvals WHERE job_id=$1 ORDER BY created_at DESC", [request.jobId]);
      assert.equal(history.rows[0].decision, "invalidated");
    });

    it("does not claim approved work once the connection has expired", async () => {
      const own = await newConnection(manager);
      const request = await approved(own.credential);
      await expire(own.id);
      const result = await claim();
      assert.deepEqual(result.jobs, [], "the person approved it, but the connection that asked is gone");
      assert.equal((await jobRow(request.jobId)).status, "pending", "and the job was not touched by the attempt");
    });

    it("does not claim approved work once the connection is revoked, even if something else left the job pending", async () => {
      const own = await newConnection(manager);
      const request = await approved(own.credential);
      await pool.query("UPDATE operator_connections SET status = 'revoked', revoked_at = NOW() WHERE id = $1", [own.id]);
      assert.deepEqual((await claim()).jobs, []);
      assert.equal((await jobRow(request.jobId)).status, "pending");
    });

    it("does not claim approved work after requester demotion or removal without a sweep", async () => {
      for (const removed of [false, true]) {
        await clearInFlight();
        await restoreRoles();
        const request = await approved();
        try {
          if (removed) await pool.query("DELETE FROM workspace_memberships WHERE workspace_id = $1 AND user_id = $2", [workspaceId, manager]);
          else await member(manager, workspaceId, "viewer");
          assert.deepEqual((await claim()).jobs, []);
          assert.equal((await jobRow(request.jobId)).status, "pending");
        } finally { await restoreRoles(); }
      }
    });

    it("skips a connection or membership being changed concurrently instead of deadlocking", async () => {
      for (const membership of [false, true]) {
        await clearInFlight();
        const request = await approved();
        const holder = await pool.connect();
        try {
          await holder.query("BEGIN");
          if (membership) await holder.query("UPDATE workspace_memberships SET role = 'viewer' WHERE workspace_id = $1 AND user_id = $2", [workspaceId, manager]);
          else await holder.query("UPDATE operator_connections SET status = 'revoked', revoked_at = NOW() WHERE id = $1", [connectionId]);
          assert.deepEqual((await claim()).jobs, []);
          assert.equal((await jobRow(request.jobId)).status, "pending");
          await holder.query("ROLLBACK");
          assert.deepEqual((await claim()).jobs.map(j => j.jobId), [request.jobId]);
        } finally { await holder.query("ROLLBACK"); holder.release(); }
      }
    });

    it("still claims ordinary work that came from nobody's connection, so existing behaviour is unchanged", async () => {
      await pool.query("UPDATE workspaces SET certops_require_approval_always = FALSE WHERE id = $1", [workspaceId]);
      // A job a person creates, through the same service, with no connection.
      const person = await pool.connect();
      let plainId;
      try {
        await person.query("BEGIN");
        const created = await require("../../apps/api/services/certops/jobs").manualRenewalJobCreator({ certificateId: certA.managedId })({
          client: person,
          workspaceId,
          subjectType: "managed_certificate",
          subjectId: certA.managedId,
          payload: {},
          source: "api",
          requestedByUserId: owner,
          requiresApproval: false,
          idempotencyKey: `plain-${crypto.randomUUID()}`,
          returnOutcome: true,
        });
        plainId = (created.job || created).id;
        await person.query("COMMIT");
      } finally {
        person.release();
      }
      assert.equal((await jobRow(plainId)).requested_by_connection_id, null);
      const result = await claim();
      assert.ok(result.jobs.some((j) => j.jobId === plainId), "a job with no connection is claimed as before");
    });
  });

  it("keeps hosted admission refusals actionable without exposing internal error details", async () => {
    const service = require("../../apps/api/services/operator/renewRequests");
    const original = service.createRenewPlan;
    const who = (await newConnection(owner)).credential;
    try {
      for (const [code, status] of [
        ["PLAN_FEATURE_REQUIRED", 402], ["WORKSPACE_FROZEN", 403], ["CERTOPS_RENEWAL_QUOTA_EXCEEDED", 429],
      ]) {
        service.createRenewPlan = async () => { throw Object.assign(new Error("SENTINEL_INTERNAL_DETAIL"), { code }); };
        const response = await preview(certA.identityId, who);
        assert.equal(response.status, status);
        assert.equal(response.body.code, code);
        assert.equal(JSON.stringify(response.body).includes("SENTINEL_INTERNAL_DETAIL"), false);
      }
    } finally { service.createRenewPlan = original; }
  });
});
