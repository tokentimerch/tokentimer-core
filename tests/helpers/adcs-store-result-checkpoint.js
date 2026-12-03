"use strict";

const assert = require("node:assert/strict");
const { ingestResult: persistResult } = require("../../apps/api/services/certops/agentDispatch");
const { readOutboxPassId } = require("../../apps/api/services/certops/storeOutboxReceipts");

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

// Inject into the disposable controller's test router. The normal router and
// result service still handle authentication, validation and persistence.
function createAdcsStoreResultCheckpoint({
  fixture, readOnlyPool, ingestResult = persistResult,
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
  assert.equal(typeof ingestResult, "function");
  let observation = null;

  return {
    async ingestResult(input) {
      const result = await ingestResult(input);
      const reportedJobId = input.body?.jobId;
      const reportedClaimId = input.body?.claimId;
      if (observation || input.agent?.workspaceId !== workspaceId || input.agent?.id !== agentId ||
          (proofOnly
            ? Date.now() >= deadline || !UUID.test(reportedJobId ?? "") || !UUID.test(reportedClaimId ?? "")
            : reportedJobId !== jobId || reportedClaimId !== claimId) ||
          result?.ok !== true || result.jobId !== reportedJobId || result.status !== "succeeded" ||
          result.duplicate !== undefined || !readOutboxPassId(input.outboxPassId)) {
        return result;
      }
      const completedAt = Date.parse(result.completedAt);
      if (!Number.isFinite(completedAt)) return result;

      // Persistence returns after commit. Require independent readback of the
      // original evidence and result for this exact owned attempt and pass.
      let rows;
      try {
        ({ rows } = await readOnlyPool.query({
          text: proofOnly ? READ_PROOF_COMMIT : READ_COMMIT,
          values: [workspaceId, agentId, enrollmentId, reportedJobId, reportedClaimId, input.outboxPassId, ACTION,
            ...(proofOnly ? ownedIds : [])],
          query_timeout: 5_000,
        }));
      } catch {
        return result;
      }
      if (observation || (proofOnly && Date.now() >= deadline) || !Array.isArray(rows) || rows.length !== 1 ||
          !SHA256.test(rows[0]?.attempt_sha256 ?? "") || !rows[0]?.completed_at ||
          new Date(rows[0].completed_at).getTime() !== completedAt) {
        return result;
      }
      observation = Object.freeze({
        completedAt: result.completedAt,
        outboxPassId: input.outboxPassId,
        attemptSha256: rows[0].attempt_sha256,
        ...(proofOnly && { jobId: reportedJobId, claimId: reportedClaimId }),
      });
      // The stock error handler emits a transient error for the one armed
      // result. The normal transaction and both receipts already committed.
      throw new Error("AD CS Store qualification result acknowledgement unavailable");
    },
    observation: () => observation,
  };
}

module.exports = { createAdcsStoreResultCheckpoint };
