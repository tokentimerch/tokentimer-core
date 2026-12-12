"use strict";

const assert = require("node:assert/strict");

function readOutboxPassId(value) {
  return typeof value === "string" && value.length === 32 && /^[a-f0-9]{32}$/.test(value) ? value : null;
}

const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ACTION = "CERTOPS_ADCS_STORE_OUTBOX_RECEIPT";
const READ_COMMITTED_PAIR = `SELECT j.completed_at, original.metadata->>'attemptSha256' AS attempt_sha256
  FROM certificate_jobs j
  JOIN audit_events original ON original.workspace_id = j.workspace_id AND original.action = $7
    AND original.target_type = 'certificate_job' AND original.metadata @> jsonb_build_object(
      'jobId', j.id::text, 'passId', $6::text, 'kind', 'result', 'duplicate', false)
  WHERE j.workspace_id = $1 AND j.claimed_by_agent_id = $2 AND j.enrollment_id = $3
    AND j.id = $4 AND j.claim_id = $5 AND j.mode = 'real'
    AND j.status = 'succeeded'
    AND j.payload #>> '{target,type}' = 'windows-cert-store' AND j.payload #>> '{target,store}' = 'My'
    AND EXISTS (
      SELECT 1 FROM audit_events evidence
       WHERE evidence.workspace_id = j.workspace_id AND evidence.action = original.action
         AND evidence.target_type = original.target_type AND evidence.metadata @> jsonb_build_object(
           'jobId', j.id::text, 'passId', $6::text, 'kind', 'evidence', 'duplicate', false,
           'attemptSha256', original.metadata->>'attemptSha256')
    )`;
const READ_COMMIT = `${READ_COMMITTED_PAIR}
  AND j.operation IN ('issue', 'renew', 'continue-enrollment')
  LIMIT 2`;
const READ_PROOF_COMMIT = `${READ_COMMITTED_PAIR}
  AND j.operation = 'adcs-installation-proof' AND j.attempt_count = 1
  AND j.payload->>'keyMode' = 'os-store-managed'
  AND EXISTS (
    SELECT 1 FROM certops_adcs_proof_recovery_intents i
    JOIN certops_adcs_expected_identity_receipts r ON r.workspace_id = i.workspace_id AND r.id = i.receipt_id
    WHERE i.workspace_id = j.workspace_id AND i.enrollment_id = j.enrollment_id
      AND i.agent_id = j.claimed_by_agent_id AND i.proof_job_id = j.id
      AND r.enrollment_id = j.enrollment_id AND r.agent_id = j.claimed_by_agent_id
      AND r.id = $8 AND r.original_job_id = $9 AND r.original_claim_id = $10
      AND r.committed_seen_at IS NOT NULL AND r.committed_seen_at < r.receipt_claim_expires_at
  )
  LIMIT 2`;

const READ_PROOF_REPLAY = `
  WITH committed AS (${READ_PROOF_COMMIT})
  SELECT a.id::text, a.metadata, committed.completed_at, committed.attempt_sha256
  FROM audit_events a CROSS JOIN committed
  WHERE a.workspace_id = $1 AND a.action = $7 AND a.target_type = 'certificate_job'
    AND a.metadata->>'jobId' = $4::text
  ORDER BY a.id
  LIMIT 5`;

// Inject into the disposable controller's test router. The normal router and
// result service still handle authentication, validation and persistence.
function createAdcsStoreResultCheckpoint({
  fixture, readOnlyPool, ingestResult,
}) {
  const { workspaceId, agentId, enrollmentId, jobId, claimId, proofOnly } = fixture;
  const ownedIds = proofOnly
    ? [proofOnly.receiptId, proofOnly.originalJobId, proofOnly.originalClaimId] : [jobId, claimId];
  assert.ok([workspaceId, agentId, enrollmentId, ...ownedIds].every(id => typeof id === "string" && UUID.test(id)));
  const deadline = proofOnly && Date.parse(proofOnly.expiresAt);
  if (proofOnly) {
    assert.equal(jobId, undefined);
    assert.equal(claimId, undefined);
    assert.ok(Number.isFinite(deadline) && Date.now() < deadline, "A live protected proof-only lease is required");
  }
  assert.equal(typeof readOnlyPool?.query, "function");
  if (ingestResult !== undefined) assert.equal(typeof ingestResult, "function");
  let observation = null;

  async function readOriginalCommit({ jobId: reportedJobId, claimId: reportedClaimId, outboxPassId, completedAt }) {
    if ((proofOnly
      ? Date.now() >= deadline || !UUID.test(reportedJobId ?? "") || !UUID.test(reportedClaimId ?? "")
      : reportedJobId !== jobId || reportedClaimId !== claimId) || !readOutboxPassId(outboxPassId)) {
      return null;
    }
    const completed = Date.parse(completedAt);
    if (!Number.isFinite(completed)) return null;

    // The original evidence and result must be visible together to a
    // reader independent of the transaction that acknowledged the result.
    let rows;
    try {
      ({ rows } = await readOnlyPool.query({
        text: proofOnly ? READ_PROOF_COMMIT : READ_COMMIT,
        values: [workspaceId, agentId, enrollmentId, reportedJobId, reportedClaimId, outboxPassId, ACTION,
          ...(proofOnly ? ownedIds : [])],
        query_timeout: 5_000,
      }));
    } catch {
      return null;
    }
    if ((proofOnly && Date.now() >= deadline) || !Array.isArray(rows) || rows.length !== 1 ||
        !SHA256.test(rows[0]?.attempt_sha256 ?? "") || !rows[0]?.completed_at ||
        new Date(rows[0].completed_at).getTime() !== completed) {
      return null;
    }
    return Object.freeze({
      completedAt,
      outboxPassId,
      attemptSha256: rows[0].attempt_sha256,
      ...(proofOnly && { jobId: reportedJobId, claimId: reportedClaimId }),
    });
  }

  async function readProofReplay(original) {
    assert.ok(proofOnly && Date.now() < deadline, "A live protected proof-only lease is required");
    const { jobId, claimId, outboxPassId, completedAt, attemptSha256 } = original;
    assert.match(jobId, UUID);
    assert.match(claimId, UUID);
    assert.ok(readOutboxPassId(outboxPassId));
    assert.match(attemptSha256, SHA256);
    const completed = Date.parse(completedAt);
    assert.ok(Number.isFinite(completed));
    const { rows } = await readOnlyPool.query({
      text: READ_PROOF_REPLAY,
      values: [workspaceId, agentId, enrollmentId, jobId, claimId, outboxPassId, ACTION, ...ownedIds],
      query_timeout: 5_000,
    });
    assert.ok(Date.now() < deadline, "Proof replay readback exceeded its original lease");
    assert.ok(rows.length >= 2 && rows.length <= 4, "Original proof receipts are missing or ambiguous");

    for (const [index, row] of rows.entries()) {
      const { metadata } = row;
      const duplicate = index >= 2;
      assert.match(row.id, /^[1-9][0-9]*$/);
      assert.equal(new Date(row.completed_at).getTime(), completed);
      assert.equal(row.attempt_sha256, attemptSha256);
      assert.equal(metadata.version, 1);
      assert.equal(metadata.jobId, jobId);
      assert.equal(metadata.attemptSha256, attemptSha256);
      assert.equal(metadata.kind, index % 2 === 0 ? "evidence" : "result");
      assert.equal(metadata.duplicate, duplicate);
      assert.match(metadata.payloadSha256, SHA256);
      if (duplicate) {
        const prior = rows[index - 2];
        assert.equal(metadata.samePayload, true);
        assert.equal(metadata.originalAuditId, prior.id, "Replay refers to a different original audit row");
        assert.equal(metadata.payloadSha256, prior.metadata.payloadSha256, "Replay payload differs from its original");
        assert.ok(readOutboxPassId(metadata.passId) && metadata.passId !== outboxPassId, "A distinct replay pass is required");
        assert.equal(metadata.passId, rows[2].metadata.passId, "Evidence and result belong to different replay passes");
      } else {
        assert.equal(metadata.passId, outboxPassId);
      }
    }
    if (rows.length !== 4) return null;
    return Object.freeze({
      jobId, claimId, attemptSha256, completedAt, outboxPassId, replayPassId: rows[2].metadata.passId,
      evidencePayloadSha256: rows[0].metadata.payloadSha256, resultPayloadSha256: rows[1].metadata.payloadSha256,
    });
  }

  return {
    readOriginalCommit,
    readProofReplay,
    async ingestResult(input) {
      const persist = ingestResult ?? require("../../apps/api/services/certops/agentDispatch").ingestResult;
      const result = await persist(input);
      const reportedJobId = input.body?.jobId;
      const reportedClaimId = input.body?.claimId;
      if (observation || input.agent?.workspaceId !== workspaceId || input.agent?.id !== agentId ||
          result?.ok !== true || result.jobId !== reportedJobId || result.status !== "succeeded" ||
          result.duplicate !== undefined) {
        return result;
      }
      const readback = await readOriginalCommit({
        jobId: reportedJobId, claimId: reportedClaimId, outboxPassId: input.outboxPassId, completedAt: result.completedAt,
      });
      if (observation || !readback) return result;
      observation = readback;
      // The stock error handler emits a transient error for the one armed
      // result. The normal transaction and both receipts already committed.
      throw new Error("AD CS Store qualification result acknowledgement unavailable");
    },
    observation: () => observation,
  };
}

module.exports = { createAdcsStoreResultCheckpoint };
