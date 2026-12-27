"use strict";

// Dedicated migrated PostgreSQL only: the database itself must refuse a second
// send, a confirmation without fresh evidence and any rewrite of the history.
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, randomBytes } = require("node:crypto");

assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /_test$/);
const { pool } = require("../../apps/api/db/database");
const { transferTokenAssociations } = require("../../apps/api/services/workspaceTokenTransfer");

const AGENT_FACTS = ["linux", "0.23.0", "1.0.0"];
let owner;

async function rows(sql, values) { return (await pool.query(sql, values)).rows; }
async function insert(table, row, returning = "id") {
  const keys = Object.keys(row);
  return (await rows(`INSERT INTO ${table}(${keys.join(",")}) VALUES(${keys.map((_, i) => `$${i + 1}`).join(",")}) RETURNING ${returning}`,
    Object.values(row)))[0][returning];
}

async function fixture() {
  const workspaceId = randomUUID(), agentId = randomUUID(), registrationId = randomUUID();
  const fingerprint = randomBytes(32).toString("hex"), issuer = randomBytes(32).toString("hex");
  await pool.query("INSERT INTO workspaces(id, name, created_by) VALUES ($1, 'Revocation records', $2)", [workspaceId, owner]);
  await insert("certops_agents", { id: agentId, workspace_id: workspaceId, agent_id: "issuer", platform: AGENT_FACTS[0], agent_version: AGENT_FACTS[1],
    protocol_version: AGENT_FACTS[2], credential_prefix: `ttagent_${randomBytes(8).toString("hex")}`, credential_hash: randomBytes(32).toString("hex") });
  const tokenId = await insert("tokens", { user_id: owner, workspace_id: workspaceId, name: "leaf", type: "ssl_cert", category: "cert", expiration: "2030-01-01" });
  await insert("managed_certificates", { id: registrationId, workspace_id: workspaceId, token_id: tokenId, status: "active", key_mode: "agent-local", fingerprint_sha256: fingerprint });
  const [period] = await rows("SELECT id, current_identity_id FROM certops_management_periods WHERE managed_certificate_id = $1 AND ended_at IS NULL", [registrationId]);
  const issuance = await insert("certificate_jobs", { workspace_id: workspaceId, operation: "issue", status: "succeeded", source: "api", executor_kind: "agent",
    subject_type: "managed_certificate", subject_id: registrationId, assigned_agent_id: agentId, management_period_id: period.id });
  await insert("certops_acme_file_issuance_receipts", { workspace_id: workspaceId, job_id: issuance, claim_id: randomUUID(), attempt_count: 1, agent_id: agentId,
    managed_certificate_id: registrationId, certificate_identity_id: period.current_identity_id, certificate_pem: "leaf", issuer_pem: "issuer", operation_id: issuance,
    fingerprint_sha256: fingerprint, issuer_fingerprint_sha256: issuer, directory_url: "https://ca.example/directory", account_id: "account", account_uri: "https://ca.example/acct/1" }, "job_id");
  const request = (status = "pending") => insert("certificate_jobs", { workspace_id: workspaceId, operation: "revoke-from-issuer", status, source: "api", executor_kind: "agent",
    subject_type: "managed_certificate", subject_id: registrationId, assigned_agent_id: agentId, payload: { issuerRevocation: { certificateSha256: fingerprint } } });
  const check = (requestId, status = "succeeded") => insert("certificate_jobs", { workspace_id: workspaceId, operation: "verify-issuer-revocation", status, source: "control-plane",
    executor_kind: "agent", subject_type: "external", subject_id: requestId, assigned_agent_id: agentId });
  const verify = (requestId, changes = {}) => insert("certops_issuer_revocation_verifications", { workspace_id: workspaceId, job_id: requestId, issuance_job_id: issuance,
    fingerprint_sha256: fingerprint, issuer_fingerprint_sha256: issuer, basis: "accepted", deadline_at: new Date(Date.now() + 86400000), next_check_at: new Date(), ...changes }, "job_id");
  const observe = async (requestId, changes = {}) => insert("certops_issuer_revocation_observations", { workspace_id: workspaceId, request_job_id: requestId, fingerprint_sha256: fingerprint,
    issuer_fingerprint_sha256: issuer, source_job_id: await check(requestId), claim_id: randomUUID(), attempt_count: 1, agent_id: agentId, verdict: "revoked", chain_status: "valid",
    checked_at: new Date(Date.now() - 1000), valid_until: new Date(Date.now() + 3600000), ...changes });
  const confirm = (requestId, observationId, verdict = "revoked") => pool.query(`UPDATE certops_issuer_revocation_verifications SET state = 'confirmed', next_check_at = NULL,
    confirmed_observation_id = $3, confirmed_verdict = $4, confirmed_at = NOW() WHERE workspace_id = $1 AND job_id = $2`, [workspaceId, requestId, observationId, verdict]);
  return { workspaceId, agentId, registrationId, tokenId, issuance, fingerprint, issuer, request, check, verify, observe, confirm };
}

const LEAF = { code: "23505", constraint: "uq_certops_issuer_revocation_leaf" };
const set = (id, sql) => pool.query(`UPDATE certificate_jobs SET ${sql} WHERE id = $1`, [id]);

before(async () => {
  [{ id: owner }] = await rows("INSERT INTO users(email, display_name, password_hash) VALUES ($1, 'Owner', 'fixture') RETURNING id", [`${randomUUID()}@example.test`]);
});
after(() => pool.end());

test("a leaf accepts a new request only after proof that the previous one did not revoke it", async () => {
  const f = await fixture();
  const first = await f.request();
  await assert.rejects(f.request(), LEAF);
  // Claimed but never started: nothing can have run on the agent.
  await set(first, "status = 'claimed', attempt_count = 1");
  await set(first, "status = 'cancelled'");
  const second = await f.request();
  await set(second, "status = 'running', lease_renewed_at = NOW()");
  // Clearing the lease or finishing the job never removes the proof of a start.
  await set(second, "status = 'failed', lease_renewed_at = NULL");
  assert.ok((await rows("SELECT issuer_revocation_started_at AS at FROM certificate_jobs WHERE id = $1", [second]))[0].at);
  await assert.rejects(f.request(), LEAF);
  await assert.rejects(set(second, "issuer_revocation_release = 'not_sent'"), { code: "23514" });
  await set(second, "status = 'blocked', issuer_revocation_release = 'not_sent'");
  await assert.rejects(set(second, "issuer_revocation_release = NULL"), { code: "23514" });
  await assert.rejects(set(second, "status = 'pending'"), { code: "23514" });
  const third = await f.request();
  await set(third, "status = 'running', lease_renewed_at = NOW()");
  await set(third, "status = 'blocked', issuer_revocation_release = 'ca_rejected'");
  assert.ok(await f.request());
  await assert.rejects(set(f.issuance, "status = 'blocked', issuer_revocation_release = 'not_sent'"), { code: "23514" });
});

test("a review keeps one approval from another person and is cleared once", async () => {
  const f = await fixture();
  const job = await f.request("pending_approval");
  const review = (sequence, changes = {}) => insert("certops_issuer_revocation_reviews", { workspace_id: f.workspaceId, job_id: job, sequence,
    confirmed_by_user_id: 10, policy_revision: 1, requires_independent_approval: true, ...changes }, "sequence");
  const change = (sequence, sql) => pool.query(`UPDATE certops_issuer_revocation_reviews SET ${sql} WHERE job_id = $1 AND sequence = $2`, [job, sequence]);
  await review(1);
  await assert.rejects(review(2), { constraint: "uq_certops_issuer_revocation_live_review" });
  await assert.rejects(change(1, "approved_by_user_id = 10, approved_at = NOW()"), { code: "23514" });
  await change(1, "approved_by_user_id = 11, approved_at = NOW()");
  await assert.rejects(change(1, "approved_by_user_id = 12"), { code: "23514" });
  await assert.rejects(change(1, "policy_revision = 2"), { code: "23514" });
  await change(1, "cleared_at = NOW(), cleared_reason = 'permission_changed'");
  await assert.rejects(change(1, "cleared_at = NULL, cleared_reason = NULL"), { code: "23514" });
  await review(2, { requires_independent_approval: false });
  await assert.rejects(change(2, "approved_by_user_id = 11, approved_at = NOW()"), { code: "23514" });
  await assert.rejects(pool.query("DELETE FROM certops_issuer_revocation_reviews WHERE job_id = $1", [job]), { code: "23514" });
});

test("only fresh revoked evidence for the original pair confirms a request", async () => {
  const f = await fixture();
  const job = await f.request();
  await assert.rejects(f.verify(job, { fingerprint_sha256: "c".repeat(64) }), { code: "23503" });
  await f.verify(job);
  const live = await f.check(job, "pending");
  await assert.rejects(f.check(job, "claimed"), { constraint: "uq_certops_live_issuer_revocation_check" });
  await set(live, "status = 'failed'");

  await assert.rejects(f.observe(job, { issuer_fingerprint_sha256: "d".repeat(64) }), { code: "23503" });
  await assert.rejects(f.observe(job, { chain_status: "unknown" }), { code: "23514" });
  await assert.rejects(f.observe(job, { checked_at: new Date(Date.now() - 7200000), valid_until: new Date(Date.now() - 3600000) }), { code: "23514" });
  const issuerRevoked = await f.observe(job, { verdict: "issuer_revoked" });
  await assert.rejects(f.confirm(job, issuerRevoked, "issuer_revoked"), { code: "23514" });
  await assert.rejects(f.confirm(job, issuerRevoked), { code: "23503" });

  // Late proof still resolves a request whose automatic checks have stopped.
  const state = (value, next) => pool.query("UPDATE certops_issuer_revocation_verifications SET state = $2, next_check_at = $3 WHERE job_id = $1", [job, value, next]);
  await state("deadline_passed", null);
  await assert.rejects(state("checking", new Date()), { code: "23514" });
  const proof = await f.observe(job);
  const other = await fixture(), otherJob = await other.request();
  await other.verify(otherJob);
  await assert.rejects(other.confirm(otherJob, proof), { code: "23503" });
  await f.confirm(job, proof);
  await assert.rejects(state("deadline_passed", null), { code: "23514" });
  await assert.rejects(pool.query("UPDATE certops_issuer_revocation_observations SET detail = 'changed' WHERE id = $1", [proof]), { code: "23514" });
  await assert.rejects(pool.query("DELETE FROM certops_issuer_revocation_verifications WHERE job_id = $1", [otherJob]), { code: "23514" });
});

test("the history leaves with its workspace and never follows a transferred certificate", async () => {
  const transfer = async (f) => {
    const destination = randomUUID();
    await pool.query("INSERT INTO workspaces(id, name, created_by) VALUES ($1, 'Destination', $2)", [destination, owner]);
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await transferTokenAssociations(client, { tokenIds: [f.tokenId], fromWorkspaceId: f.workspaceId, toWorkspaceId: destination, targetOwnerId: owner });
      await client.query("COMMIT");
      return result;
    } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); }
  };
  const plain = await fixture();
  assert.equal((await transfer(plain)).movedCertificates, 1);
  assert.equal((await rows("SELECT 1 FROM certops_acme_file_issuance_receipts WHERE job_id = $1", [plain.issuance])).length, 0);

  const f = await fixture(), job = await f.request();
  await assert.rejects(transfer(f), /revocation request must stay in its workspace/);
  await insert("certops_issuer_revocation_reviews", { workspace_id: f.workspaceId, job_id: job, sequence: 1, confirmed_by_user_id: 10, policy_revision: 1, requires_independent_approval: false }, "sequence");
  await insert("certops_issuer_revocation_submissions", { workspace_id: f.workspaceId, job_id: job, claim_id: randomUUID(), attempt_count: 1, agent_id: f.agentId, issuance_job_id: f.issuance,
    certificate_identity_id: (await rows("SELECT certificate_identity_id AS id FROM certops_acme_file_issuance_receipts WHERE job_id = $1", [f.issuance]))[0].id,
    fingerprint_sha256: f.fingerprint, submission_state: "accepted" }, "job_id");
  await f.verify(job);
  await f.confirm(job, await f.observe(job));
  await pool.query("DELETE FROM workspaces WHERE id = $1", [f.workspaceId]);
  for (const table of ["reviews", "submissions", "verifications", "observations"]) {
    assert.equal((await rows(`SELECT 1 FROM certops_issuer_revocation_${table} WHERE workspace_id = $1`, [f.workspaceId])).length, 0, table);
  }
});
