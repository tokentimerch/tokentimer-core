"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, randomBytes, X509Certificate, createHash } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

test("a migrated database binds revocation approval, signed claim, lease and CA submission", async () => {
  assert.equal(process.env.DB_HOST, "127.0.0.1");
  assert.match(process.env.DB_NAME, /_test$/);
  process.env.CERTOPS_SIGNING_ENCRYPTION_KEY = randomBytes(32).toString("hex");
  const { pool } = require("../../apps/api/db/database");
  const { requestIssuerRevocation } = require("../../apps/api/services/certops/issuerRevocationJobs");
  const { approveJob } = require("../../apps/api/services/certops/jobApprovals");
  const { ensureActiveSigningKey } = require("../../apps/api/services/certops/jobSigning");
  const { claimJobs, renewJobLease, ingestResult } = require("../../apps/api/services/certops/agentDispatch");
  const { validateSignedJob } = require("../../packages/contracts/certops/validate-signed-job.cjs");
  const { verifyJobEnvelope } = require("../../packages/agent/src/signing");

  const workspaceId = randomUUID(), agentId = randomUUID(), registrationId = randomUUID();
  const agent = { id: agentId, workspaceId, agentId: "issuer-fixture", agentVersion: "0.23.0", protocolVersion: "1.0.0" };
  const env = { ...process.env, TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted", CERTOPS_ENABLED: "true" };
  const deps = { assertCurrentAgentCredential: async () => {} };
  const cert = fs.readFileSync(path.resolve(__dirname, "../../packages/agent/src/verify/fixtures/selfsigned.crt.pem"), "utf8").trim();
  const fingerprint = createHash("sha256").update(new X509Certificate(cert).raw).digest("hex");
  const directory = "https://issuer.example/directory", accountUri = "https://issuer.example/acct/1";
  const account = "a".repeat(32);

  try {
    const { rows: [requester, approver] } = await pool.query(
      "INSERT INTO users(email, display_name, password_hash) VALUES ($1, 'Requester', 'fixture'), ($2, 'Approver', 'fixture') RETURNING id",
      [`${workspaceId}@request.example`, `${workspaceId}@approval.example`],
    );
    await pool.query("INSERT INTO workspaces(id, name, created_by, certops_require_approval_always) VALUES ($1, 'Issuer fixture', $2, true)", [workspaceId, requester.id]);
    await pool.query("INSERT INTO workspace_memberships(workspace_id, user_id, role) VALUES ($1, $2, 'workspace_manager')", [workspaceId, approver.id]);
    await pool.query(`INSERT INTO certops_agents(id, workspace_id, agent_id, platform, agent_version, protocol_version, credential_prefix,
        credential_hash, declared_capabilities, capabilities_updated_at)
      VALUES ($1, $2, $3, 'linux', '0.23.0', '1.0.0', $4, $5, $6, NOW())`,
      [agentId, workspaceId, agent.agentId, "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex"),
        JSON.stringify(["issuer-acme-revocation-v1", "evidence-claim-binding-v1"])]);
    await pool.query(`INSERT INTO managed_certificates(id, workspace_id, status, key_mode, certificate_pem, fingerprint_sha256)
      VALUES ($1, $2, 'active', 'agent-local', $3, $4)`, [registrationId, workspaceId, cert, fingerprint]);
    const { rows: [period] } = await pool.query(
      "SELECT current_identity_id FROM certops_management_periods WHERE managed_certificate_id = $1 AND ended_at IS NULL", [registrationId],
    );
    assert.ok(period.current_identity_id);
    const { rows: [source] } = await pool.query(`INSERT INTO certificate_jobs(workspace_id, operation, status, source,
        executor_kind, subject_type, subject_id, assigned_agent_id)
      VALUES ($1, 'issue', 'succeeded', 'api', 'agent', 'managed_certificate', $2, $3) RETURNING id`,
      [workspaceId, registrationId, agentId]);
    await pool.query(`INSERT INTO certops_acme_file_issuance_receipts(workspace_id, job_id, claim_id, attempt_count, agent_id,
        managed_certificate_id, certificate_identity_id, certificate_pem, issuer_pem, operation_id,
        fingerprint_sha256, issuer_fingerprint_sha256, directory_url, account_id, account_uri)
      VALUES ($1, $2, $3, 1, $4, $5, $6, $7, $7, $8, $9, $9, $10, $11, $12)`,
      [workspaceId, source.id, randomUUID(), agentId, registrationId, period.current_identity_id,
        cert, source.id, fingerprint, directory, account, accountUri]);

    const body = { confirmed: true, expectedFingerprintSha256: fingerprint, reason: 1, idempotencyKey: randomUUID() };
    const request = () => requestIssuerRevocation({ workspaceId, registrationId, userId: requester.id, body, env });
    await pool.query("UPDATE certops_agents SET declared_capabilities = '[]'::jsonb WHERE id = $1", [agentId]);
    await assert.rejects(request(), { code: "CERTOPS_ISSUER_REVOCATION_CAPABILITY_UNAVAILABLE" });
    assert.equal((await pool.query("SELECT count(*)::int AS n FROM certificate_jobs WHERE workspace_id = $1 AND operation = 'revoke-from-issuer'", [workspaceId])).rows[0].n, 0);
    await pool.query("UPDATE certops_agents SET declared_capabilities = $2, capabilities_updated_at = NOW() - interval '30 days' WHERE id = $1", [agentId, JSON.stringify(["issuer-acme-revocation-v1", "evidence-claim-binding-v1"])]);
    await assert.rejects(request(), { code: "CERTOPS_ISSUER_REVOCATION_CAPABILITY_UNAVAILABLE" });
    await pool.query("UPDATE certops_agents SET capabilities_updated_at = NOW() WHERE id = $1", [agentId]);
    const { job, created } = await request();
    assert.equal(created, true);
    assert.equal(job.status, "pending_approval");
    await pool.query("UPDATE certops_agents SET declared_capabilities = '[]'::jsonb WHERE id = $1", [agentId]);
    assert.equal((await request()).created, false);
    await pool.query("UPDATE certops_agents SET declared_capabilities = $2, capabilities_updated_at = NOW() WHERE id = $1", [agentId, JSON.stringify(["issuer-acme-revocation-v1", "evidence-claim-binding-v1"])]);
    assert.equal((await request()).created, false);
    const key = await ensureActiveSigningKey();
    assert.ok(key.publicKeyPem);
    const claim = sequence => claimJobs({ agent, envelope: { sequence }, body: { supportedActions: ["revoke-from-issuer"] }, env, deps });
    assert.equal((await claim(1)).jobs.length, 0);
    await approveJob({ workspaceId, jobId: job.id, approverUserId: approver.id });
    const { jobs } = await claim(2);
    assert.equal(jobs.length, 1);
    const signed = jobs[0];
    assert.equal(validateSignedJob(signed).valid, true);
    const verified = verifyJobEnvelope({ claimed: signed, publicKeyPem: key.publicKeyPem, pinnedSigningKeyId: key.signingKeyId });
    assert.equal(verified.allowed, true);
    assert.equal(signed.payload.issuerRevocation.certificateSha256, fingerprint);
    assert.equal(signed.payload.issuerRevocation.accountUri, accountUri);
    assert.ok(signed.signature && signed.nonce);
    const renew = sequence => renewJobLease({ agent, jobId: job.id, claimId: signed.claimId, envelope: { sequence }, env, deps });
    assert.equal((await renew(3)).status, "running");
    await pool.query("UPDATE workspaces SET certops_require_approval_always = false WHERE id = $1", [workspaceId]);
    await pool.query("UPDATE workspaces SET certops_require_approval_always = true WHERE id = $1", [workspaceId]);
    await assert.rejects(renew(4), { code: "CERTOPS_AGENT_LEASE_INVALID" });

    const report = { status: "succeeded", jobId: job.id, claimId: signed.claimId, nonce: signed.nonce,
      issuerRevocationResult: { outcome: "ca_accepted" } };
    const ingest = (sequence, body) => ingestResult({ agent, body, envelope: { sequence }, env, deps });
    assert.equal((await ingest(5, report)).status, "succeeded");
    assert.equal((await ingest(6, report)).status, "succeeded");
    await assert.rejects(ingest(7, { ...report, issuerRevocationResult: { outcome: "ca_rejected" } }),
      { code: "CERTOPS_AGENT_RESULT_STATUS_INVALID" });
    const { rows: [submission] } = await pool.query(`
      SELECT submission_state, approved_by_user_id, fingerprint_sha256, issuance_job_id
        FROM certops_issuer_revocation_submissions WHERE workspace_id = $1 AND job_id = $2`, [workspaceId, job.id]);
    assert.deepEqual(submission, { submission_state: "accepted", approved_by_user_id: approver.id,
      fingerprint_sha256: fingerprint, issuance_job_id: source.id });
  } finally {
    await pool.end();
  }
});
