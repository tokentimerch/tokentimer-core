"use strict";

const assert = require("node:assert/strict");
const { ingestResult: persistResult } = require("../../apps/api/services/certops/agentDispatch");
const { readOutboxPassId } = require("../../apps/api/services/certops/storeOutboxReceipts");

const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ACTION = "CERTOPS_ADCS_STORE_OUTBOX_RECEIPT";
const READ_COMMIT = `SELECT j.completed_at, original.metadata->>'attemptSha256' AS attempt_sha256
  FROM certificate_jobs j
  JOIN audit_events original ON original.workspace_id = j.workspace_id AND original.action = $7
    AND original.target_type = 'certificate_job' AND original.metadata @> jsonb_build_object(
      'jobId', j.id::text, 'passId', $6::text, 'kind', 'result', 'duplicate', false)
  WHERE j.workspace_id = $1 AND j.claimed_by_agent_id = $2 AND j.enrollment_id = $3
    AND j.id = $4 AND j.claim_id = $5 AND j.mode = 'real'
    AND j.operation IN ('issue', 'renew', 'continue-enrollment') AND j.status = 'succeeded'
    AND j.payload #>> '{target,type}' = 'windows-cert-store' AND j.payload #>> '{target,store}' = 'My'
    AND EXISTS (
      SELECT 1 FROM audit_events evidence
       WHERE evidence.workspace_id = j.workspace_id AND evidence.action = original.action
         AND evidence.target_type = original.target_type AND evidence.metadata @> jsonb_build_object(
           'jobId', j.id::text, 'passId', $6::text, 'kind', 'evidence', 'duplicate', false,
           'attemptSha256', original.metadata->>'attemptSha256')
    )
  LIMIT 2`;

// Inject into the disposable controller's test router. The normal router and
// result service still handle authentication, validation and persistence.
function createAdcsStoreResultCheckpoint({
  fixture, readOnlyPool, ingestResult = persistResult,
}) {
  const { workspaceId, agentId, enrollmentId, jobId, claimId } = fixture;
  assert.ok([workspaceId, agentId, enrollmentId, jobId, claimId].every(id => typeof id === "string" && UUID.test(id)));
  assert.equal(typeof readOnlyPool?.query, "function");
  assert.equal(typeof ingestResult, "function");
  let observation = null;

  return {
    async ingestResult(input) {
      const result = await ingestResult(input);
      if (observation || input.agent?.workspaceId !== workspaceId || input.agent?.id !== agentId ||
          input.body?.jobId !== jobId || input.body?.claimId !== claimId ||
          result?.ok !== true || result.jobId !== jobId || result.status !== "succeeded" ||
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
          text: READ_COMMIT,
          values: [workspaceId, agentId, enrollmentId, jobId, claimId, input.outboxPassId, ACTION],
          query_timeout: 5_000,
        }));
      } catch {
        return result;
      }
      if (observation || !Array.isArray(rows) || rows.length !== 1 ||
          !SHA256.test(rows[0]?.attempt_sha256 ?? "") || !rows[0]?.completed_at ||
          new Date(rows[0].completed_at).getTime() !== completedAt) {
        return result;
      }
      observation = Object.freeze({
        completedAt: result.completedAt,
        outboxPassId: input.outboxPassId,
        attemptSha256: rows[0].attempt_sha256,
      });
      // The stock error handler emits a transient error for the one armed
      // result. The normal transaction and both receipts already committed.
      throw new Error("AD CS Store qualification result acknowledgement unavailable");
    },
    observation: () => observation,
  };
}

module.exports = { createAdcsStoreResultCheckpoint };
