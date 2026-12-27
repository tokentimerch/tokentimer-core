"use strict";

// Shared by the issuer revocation suites. Dedicated migrated PostgreSQL only.
const assert = require("node:assert/strict");
const { createHash, randomBytes, randomUUID, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /_test$/);
const { pool } = require("../../apps/api/db/database");
const { approveJob } = require("../../apps/api/services/certops/jobApprovals");
const { claimJobs, ingestResult, renewJobLease } = require("../../apps/api/services/certops/agentDispatch");
const { readIssuerRevocation } = require("../../apps/api/services/certops/issuerRevocationRead");
const { confirmIssuerRevocationAgain, requestIssuerRevocation } = require("../../apps/api/services/certops/issuerRevocationJobs");
const { requestStatusCheck, sweepIssuerRevocations } = require("../../apps/api/services/certops/issuerRevocationVerification");

const CAPABILITIES = JSON.stringify(["issuer-acme-revocation-v1", "evidence-claim-binding-v1"]);
const ACTIONS = ["revoke-from-issuer", "verify-issuer-revocation"];
const read = file => new X509Certificate(fs.readFileSync(path.resolve(__dirname, "../../packages/agent/src/verify/fixtures", file))).toString();
const leafPem = read("leaf.crt.pem"), issuerPem = read("ca.crt.pem");
const sha256 = pem => createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");
const fingerprint = sha256(leafPem), issuerFingerprint = sha256(issuerPem);

// The suites share one CI database, so they must wrap its signing key alike.
function useSharedSigningKey() {
  process.env.CERTOPS_SIGNING_ENCRYPTION_KEY = createHash("sha256").update(process.env.DB_NAME).digest("hex");
}
useSharedSigningKey();

async function query(sql, values) { return (await pool.query(sql, values)).rows; }

async function user(label) {
  const [{ id }] = await query("INSERT INTO users(email, display_name, password_hash) VALUES ($1, $2, 'fixture') RETURNING id",
    [`${randomUUID()}@example.test`, label]);
  return id;
}

// One workspace with a requester (owner), a manager who approves, an issuing
// agent and an active certificate with its issuance receipt.
async function createWorkspace({ approval = true, receipt = true } = {}) {
  const workspaceId = randomUUID(), registrationId = randomUUID(), agentRowId = randomUUID();
  const owner = await user("Owner"), requester = await user("Requester"), approver = await user("Approver");
  const env = { ...process.env, TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted", CERTOPS_ENABLED: "true" };
  delete env.CERTOPS_DISABLE_JOB_APPROVALS;
  await query("INSERT INTO workspaces(id, name, created_by, certops_require_approval_always) VALUES ($1, 'Issuer revocation', $2, $3)", [workspaceId, owner, approval]);
  for (const id of [requester, approver]) {
    await query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1, $2, 'workspace_manager')", [workspaceId, id]);
  }
  await query(`INSERT INTO certops_agents(id, workspace_id, agent_id, platform, agent_version, protocol_version, credential_prefix,
      credential_hash, declared_capabilities, capabilities_updated_at) VALUES ($1, $2, 'issuer', 'linux', '0.23.0', '1.0.0', $3, $4, $5, NOW())`,
  [agentRowId, workspaceId, `ttagent_${randomBytes(8).toString("hex")}`, randomBytes(32).toString("hex"), CAPABILITIES]);
  await query(`INSERT INTO managed_certificates(id, workspace_id, status, key_mode, certificate_pem, fingerprint_sha256)
    VALUES ($1, $2, 'active', 'agent-local', $3, $4)`, [registrationId, workspaceId, leafPem, fingerprint]);
  const [period] = await query("SELECT id, current_identity_id FROM certops_management_periods WHERE managed_certificate_id = $1 AND ended_at IS NULL", [registrationId]);
  const [issuance] = await query(`INSERT INTO certificate_jobs(workspace_id, operation, status, source, executor_kind, subject_type, subject_id, assigned_agent_id)
    VALUES ($1, 'issue', 'succeeded', 'api', 'agent', 'managed_certificate', $2, $3) RETURNING id`, [workspaceId, registrationId, agentRowId]);
  if (receipt) await query(`INSERT INTO certops_acme_file_issuance_receipts(workspace_id, job_id, claim_id, attempt_count, agent_id, managed_certificate_id,
      certificate_identity_id, certificate_pem, issuer_pem, operation_id, fingerprint_sha256, issuer_fingerprint_sha256, directory_url, account_id, account_uri)
    VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $8, $9, $10, $11, 'https://ca.example/directory', $12, 'https://ca.example/acct/1')`,
  [workspaceId, issuance.id, randomUUID(), agentRowId, registrationId, period.current_identity_id, leafPem, issuerPem, issuance.id,
    fingerprint, issuerFingerprint, "a".repeat(32)]);

  const agent = { id: agentRowId, workspaceId, agentId: "issuer", agentVersion: "0.23.0", protocolVersion: "1.0.0" };
  const deps = { assertCurrentAgentCredential: async () => {} };
  let sequence = 0;
  const envelope = () => ({ sequence: ++sequence });
  const f = {
    workspaceId, registrationId, agentRowId, issuanceJobId: issuance.id, identityId: period.current_identity_id,
    owner, requester, approver, env, agent, fingerprint, issuerFingerprint,
    job: async id => (await query("SELECT * FROM certificate_jobs WHERE id = $1", [id]))[0],
    setApproval: value => query("UPDATE workspaces SET certops_require_approval_always = $2 WHERE id = $1", [workspaceId, value]),
    setRole: (id, role) => query("UPDATE workspace_memberships SET role = $3 WHERE workspace_id = $1 AND user_id = $2", [workspaceId, id, role]),
    request: (body = {}, userId = requester) => requestIssuerRevocation({ workspaceId, registrationId, userId, env,
      body: { confirmed: true, expectedFingerprintSha256: fingerprint, reason: 1, idempotencyKey: randomUUID(), ...body } }),
    approve: (jobId, approverUserId = approver) => approveJob({ workspaceId, jobId, approverUserId, env }),
    confirm: (jobId, userId = requester) => confirmIssuerRevocationAgain({ workspaceId, registrationId, jobId, userId, env,
      body: { confirmed: true, expectedFingerprintSha256: fingerprint } }),
    check: (jobId, userId = requester) => requestStatusCheck({ workspaceId, registrationId, jobId, userId, env }),
    deps, envelope,
    claim: async () => (await claimJobs({ agent, envelope: envelope(), body: { supportedActions: ACTIONS, maxJobs: 5 }, env, deps })).jobs,
    start: signed => renewJobLease({ agent, jobId: signed.jobId, claimId: signed.claimId, envelope: envelope(), env, deps }),
    report: (signed, body) => ingestResult({ agent, envelope: envelope(), env, deps,
      body: { jobId: signed.jobId, claimId: signed.claimId, nonce: signed.nonce, ...body } }),
    sweep: () => sweepIssuerRevocations({ dbPool: pool, env }),
    read: (viewerUserId = requester) => readIssuerRevocation({ workspaceId, registrationId, viewerUserId, env }),
    status: (changes = {}) => ({ certificateSha256: fingerprint, issuerSha256: issuerFingerprint, verdict: "revoked", chainStatus: "valid",
      checkedAt: new Date(Date.now() - 1000).toISOString(), validUntil: new Date(Date.now() + 3600000).toISOString(), ...changes }),
    retireAgent: () => query("UPDATE certops_agents SET status = 'retired', retired_at = NOW() WHERE id = $1", [agentRowId]),
    // A renewal replaces the current leaf; the receipt keeps the original one.
    replace: async () => {
      const next = randomBytes(32).toString("hex");
      await query("UPDATE managed_certificates SET fingerprint_sha256 = $2, certificate_pem = NULL, identity_observed_at = clock_timestamp() WHERE id = $1", [registrationId, next]);
      return next;
    },
  };
  // Runs one request up to the agent's result.
  f.finish = async (outcome, status, extra = {}) => {
    const { job } = await f.request();
    if (job.status === "pending_approval") await f.approve(job.id);
    const [signed] = await f.claim();
    assert.equal(signed.jobId, job.id);
    await f.start(signed);
    await f.report(signed, { status, issuerRevocationResult: { outcome }, ...extra });
    return job.id;
  };
  // Runs the live status check with the given evidence.
  f.observe = async (changes) => {
    const [signed] = await f.claim();
    assert.equal(signed.action, "verify-issuer-revocation");
    await f.start(signed);
    await f.report(signed, { status: "succeeded", issuerRevocationStatus: f.status(changes) });
    return signed;
  };
  return f;
}

module.exports = { createWorkspace, issuerPem, pool, query, useSharedSigningKey };
