"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, sign } = require("node:crypto");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readSignedReview } = require("./store-native-proof-review.cjs");
const { storeCalibrationDatabaseSha256 } = require("./store-calibration-issuance-check.cjs");

const SHA256 = /^[a-f0-9]{64}$/;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const SQL = `
  SELECT current_setting('transaction_read_only')::boolean AS read_only,
    current_database() AS backend_database, inet_server_addr()::text AS backend_address,
    inet_server_port() AS backend_port,
    (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started,
    w.certops_paused, w.certops_distribution_authorization_revision::text AS revision,
    pause.id::text AS audit_id, pause.actor_user_id, pause.action, pause.metadata,
    NOT EXISTS (
      SELECT 1 FROM certificate_jobs j WHERE j.workspace_id = w.id
        AND j.status IN ('pending', 'claimed', 'running')
    ) AS no_live_jobs
  FROM workspaces w
  LEFT JOIN LATERAL (
    SELECT id, actor_user_id, action, metadata FROM audit_events
    WHERE workspace_id = w.id AND action IN ('CERTOPS_WORKSPACE_PAUSED', 'CERTOPS_WORKSPACE_RESUMED')
    ORDER BY id DESC LIMIT 1
  ) pause ON true
  WHERE w.id = $1`;

function openProofOnlyAdmissionFence({ binding, workspaceId, readOnlyPool, request, acme = false }) {
  assert.match(workspaceId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.match(binding?.databaseSha256, SHA256);
  assert.ok(Number.isSafeInteger(binding?.actorUserId) && binding.actorUserId > 0);
  assert.equal(typeof readOnlyPool?.query, "function");
  assert.equal(typeof request, "function");
  const { databaseSha256, actorUserId } = binding;
  let open, committed, opening = false, closing = false;

  async function read(signal) {
    const { rows } = await beforeAbort(signal, () => readOnlyPool.query({
      text: SQL, values: [workspaceId], query_timeout: 5_000,
    }));
    assert.equal(rows.length, 1, "Original proof-only workspace required");
    const row = rows[0];
    assert.equal(row.read_only, true, "Proof-only fence readback must be read-only");
    assert.equal(storeCalibrationDatabaseSha256(row), databaseSha256, "Original proof-only PostgreSQL backend changed");
    assert.match(row.revision, DECIMAL);
    if (row.audit_id !== null) assert.match(row.audit_id, DECIMAL);
    return row;
  }

  function requireCommitted(row, reason) {
    assert.equal(row.certops_paused, true, "The proof-only workspace is not paused");
    assert.ok(row.audit_id && BigInt(row.audit_id) > BigInt(open.audit_id ?? "0"),
      "A new committed proof-only pause audit is required");
    assert.ok(BigInt(row.revision) > BigInt(open.revision), "Workspace admission revision did not advance");
    assert.equal(row.actor_user_id, actorUserId, "Proof-only pause was committed by another operator");
    assert.equal(row.action, "CERTOPS_WORKSPACE_PAUSED");
    for (const [field, value] of Object.entries({ workspaceId, reason,
      previousCertOpsPaused: false, certOpsPaused: true, certOpsActive: false })) {
      assert.equal(row.metadata?.[field], value, "Original proof-only pause audit differs");
    }
    return { auditId: row.audit_id, revision: row.revision };
  }

  return Object.freeze({
    async verifyOpen(signal) {
      assert.equal(opening, false, "A proof-only admission fence is single-use");
      opening = true;
      const row = await read(signal);
      assert.equal(row.certops_paused, false, "Proof-only rehearsal requires the admitted active workspace");
      assert.equal(row.no_live_jobs, true, "Unrelated live work prevents proof-only admission");
      open = { audit_id: row.audit_id, revision: row.revision };
    },
    async close({ approvalSha256, nonce }, signal) {
      assert.ok(open && !closing, "A verified open proof-only admission is required");
      closing = true;
      assert.match(approvalSha256, SHA256);
      assert.match(nonce, SHA256);
      const reason = (acme ? "Close ACME Store lab admission " : "Close proof-only lab admission ") + nonce;
      const response = await beforeAbort(signal, () => request(`/api/v1/workspaces/${workspaceId}/certops/settings`,
        "PUT", { certOpsPaused: true, reason }, { signal }));
      assert.equal(response.status, 200, "Proof-only admission pause request failed");
      assert.equal(response.body?.workspaceId, workspaceId);
      assert.equal(response.body?.certOpsPaused, true);
      assert.equal(response.body?.certOpsActive, false);
      assert.equal(response.body?.changed, true, "A fresh audited proof-only pause is required");
      const transition = requireCommitted(await read(signal), reason);
      committed = { reason, transition };
      return Object.freeze({
        schema: acme ? "certops-acme-store-admission-fence-v1" : "certops-adcs-store-proof-only-admission-fence-v1",
        approvalSha256, nonce, workspaceId, databaseSha256, actorUserId, ...transition,
      });
    },
    async verifyClosed(signal) {
      assert.ok(committed, "Original proof-only pause has not been verified");
      assert.deepEqual(requireCommitted(await read(signal), committed.reason), committed.transition,
        "Proof-only admission changed after the original pause");
    },
  });
}

function proofOnlyFenceSha256(receipt) {
  return createHash("sha256").update(JSON.stringify(receipt)).digest("hex");
}

function stagingRequest(binding, workspaceId, databaseSha256, nonce) {
  return { schema: "certops-adcs-store-proof-only-staging-fence-v1", binding, workspaceId, databaseSha256, nonce };
}

// Allows the member to measure the process pair before ingress is approved,
// while the original workspace still cannot dispatch work.
function openProofOnlyStagingFenceSource({ binding, workspaceId, databaseSha256, readOnlyPool, signer }) {
  binding = normalizeBinding(binding);
  return async function readStagingFence(request, { signal }) {
    assert.match(request.nonce, SHA256);
    assert.deepEqual(request, stagingRequest(binding, workspaceId, databaseSha256, request.nonce));
    const { rows } = await beforeAbort(signal, () => readOnlyPool.query({
      text: SQL, values: [workspaceId], query_timeout: 5000,
    }));
    assert.equal(rows.length, 1);
    const row = rows[0];
    assert.equal(storeCalibrationDatabaseSha256(row), databaseSha256);
    assert.ok(row.read_only === true && row.certops_paused === true && row.no_live_jobs === true);
    assert.match(row.revision, DECIMAL);
    assert.ok(Date.now() < binding.expiresUnixMs);
    signal.throwIfAborted();
    const bytes = Buffer.from(JSON.stringify({ ...request, revision: row.revision }));
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, signer).toString("base64") };
  };
}

function openProofOnlyStagingFence({ binding, workspaceId, databaseSha256, publicKey, readEvidence }) {
  binding = normalizeBinding(binding);
  assert.match(workspaceId, /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/);
  assert.match(databaseSha256, SHA256);
  assert.equal(typeof readEvidence, "function");
  let originalRevision;
  return Object.freeze({ workspaceId, databaseSha256, async check(signal) {
    const request = stagingRequest(binding, workspaceId, databaseSha256, randomBytes(32).toString("hex"));
    const envelope = await beforeAbort(signal, () => readEvidence(request, { signal }));
    const { revision, ...echo } = readSignedReview({ ...envelope, publicKey });
    assert.deepEqual(echo, request);
    assert.match(revision, DECIMAL);
    assert.ok(Date.now() < binding.expiresUnixMs);
    originalRevision ??= revision;
    assert.equal(revision, originalRevision, "Proof-only staging admission changed");
  } });
}

module.exports = { openProofOnlyAdmissionFence, proofOnlyFenceSha256, openProofOnlyStagingFence, openProofOnlyStagingFenceSource };
