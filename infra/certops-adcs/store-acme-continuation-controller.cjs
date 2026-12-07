"use strict";

const assert = require("node:assert/strict");
const { setTimeout: delay } = require("node:timers/promises");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { storeCalibrationDatabaseSha256 } = require("./store-calibration-issuance-check.cjs");
const { observeAcmeCampaignTermination } = require("./store-acme-termination-contract.cjs");

const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HASH = /^[a-f0-9]{64}$/;
const REASON = "Continue the original ACME Store enrollment after protected native interruption";
const BACKEND = `current_setting('transaction_read_only')::boolean AS read_only,
  current_database() AS backend_database, inet_server_addr()::text AS backend_address,
  inet_server_port() AS backend_port,
  (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started`;
const ORIGINAL = `SELECT ${BACKEND}, e.current_job_id, j.status,
  (j.needs_operator_reconciliation IS TRUE AND j.claim_id IS NULL AND j.claimed_by_agent_id IS NULL
    AND j.lease_expires_at IS NULL AND j.completed_at IS NOT NULL AND j.error_code='effects_unknown'
    AND j.reconciliation_reason='lease_expired_after_side_effect_window_agent_unresponsive' AND EXISTS (
      SELECT 1 FROM certificate_job_log l WHERE (l.workspace_id,l.job_id)=(j.workspace_id,j.id)
        AND l.event_type='job.failed' AND l.status=j.status AND l.metadata->>'sweep'='lease-reaper'
        AND l.metadata->>'outcome'=j.status AND l.metadata->>'errorCode'=j.error_code
        AND l.metadata->>'reconciliationReason'=j.reconciliation_reason
  )) AS reaped
  FROM certops_acme_store_enrollments e
  JOIN certificate_jobs j ON (j.workspace_id,j.id)=(e.workspace_id,e.original_job_id)
  WHERE e.workspace_id=$1 AND e.id=$2 AND e.original_job_id=$3 AND e.agent_id=$4 AND e.request_sha256=$5
    AND j.assigned_agent_id=e.agent_id AND j.operation='issue' AND j.mode='real' AND j.executor_kind='agent'
    AND j.enrollment_id IS NULL AND j.subject_type='managed_certificate' AND j.subject_id=e.certificate_id::text`;
const CONTINUATION = `SELECT ${BACKEND}
  FROM certops_acme_store_enrollments e
  JOIN certificate_jobs j ON (j.workspace_id,j.id)=(e.workspace_id,e.current_job_id)
  JOIN audit_events a ON a.workspace_id=e.workspace_id AND a.actor_user_id=$7
  WHERE e.workspace_id=$1 AND e.id=$2 AND e.original_job_id=$3 AND e.agent_id=$4 AND e.request_sha256=$5
    AND j.id=$6 AND j.assigned_agent_id=e.agent_id AND j.operation='continue-enrollment'
    AND j.idempotency_key='acme-recovery:' || e.id::text || ':' || e.original_job_id::text
    AND j.mode='real' AND j.executor_kind='agent' AND j.status='pending' AND j.claim_id IS NULL
    AND j.claimed_by_agent_id IS NULL AND j.subject_type='managed_certificate' AND j.subject_id=e.certificate_id::text
    AND a.action='CERTOPS_ACME_STORE_RECOVERY_REQUESTED' AND a.metadata @> $8::jsonb
  LIMIT 2`;

function openAcmeContinuationController({ readOnlyPool, request, databaseSha256, workspaceId, enrollmentId,
  originalJobId, agentRowId, requestSha256, actorUserId }) {
  for (const id of [workspaceId, enrollmentId, originalJobId, agentRowId]) assert.match(id, UUID);
  for (const hash of [databaseSha256, requestSha256]) assert.match(hash, HASH);
  assert.ok(Number.isSafeInteger(actorUserId) && actorUserId > 0);
  assert.equal(typeof readOnlyPool?.query, "function");
  assert.equal(typeof request, "function");
  const identity = [workspaceId, enrollmentId, originalJobId, agentRowId, requestSha256];
  let used = false;
  async function read(text, values, signal) {
    const { rows } = await beforeAbort(signal, () => readOnlyPool.query({ text, values, query_timeout: 5000 }));
    assert.equal(rows.length, 1, "One independent ACME continuation record is required");
    const [row] = rows;
    assert.equal(row.read_only, true, "ACME continuation readback must be read-only");
    assert.equal(storeCalibrationDatabaseSha256(row), databaseSha256, "Original ACME PostgreSQL backend changed");
    return row;
  }
  return async function selectContinuation(input) {
    // Identity reuse waits until this campaign's readers, handles, SCM compensation
    // and a stopped readService have been observed. A reaped SQL row is not that
    // observation and is checked only after it. The POST below stays single-use:
    // a withdrawal after submit is ACME_CONTINUATION_OUTCOME_UNKNOWN, not a retry.
    await observeAcmeCampaignTermination({
      scope: "acme-continuation", lease: input?.signal, readers: input?.readers, handles: input?.handles,
      scm: input?.scm, compensation: input?.compensation, readContext: input?.scmContext,
      terminationKind: input?.terminationKind, reader: input?.reader, terminationWitness: input?.terminationWitness,
    });
    assert.equal(input.originalJobId, originalJobId);
    assert.equal(input.requestSha256, requestSha256);
    const { signal } = input;
    signal.throwIfAborted();
    assert.equal(used, false, "Original ACME recovery selection is single-use");
    used = true;
    for (;;) {
      const original = await read(ORIGINAL, identity, signal);
      assert.equal(original.current_job_id, originalJobId, "Original ACME enrollment was already superseded");
      if (original.status === "orphaned_unknown_effect") {
        assert.equal(original.reaped, true, "Original ACME orphan must have the committed lease-reaper decision");
        break;
      }
      assert.ok(["claimed", "running"].includes(original.status), "Original ACME job cannot be recovered");
      await delay(250, undefined, { signal });
    }
    const scope = `/api/v1/workspaces/${workspaceId}/certops/acme-store-enrollments/${enrollmentId}/recover`;
    let submitted = false;
    try {
      const { status, body } = await beforeAbort(signal, () => {
        submitted = true;
        return request(scope, "POST",
          { orphanedJobId: originalJobId, acknowledgeUnknownEffect: true, reason: REASON }, { signal });
      });
      assert.equal(status, 201, "A fresh original ACME continuation is required");
      assert.equal(body?.created, true);
      const { jobId } = body;
      assert.match(jobId, UUID);
      assert.notEqual(jobId, originalJobId);
      await read(CONTINUATION, [...identity, jobId, actorUserId,
        JSON.stringify({ enrollmentId, orphanedJobId: originalJobId, continuationJobId: jobId, reason: REASON })], signal);
      signal.throwIfAborted();
      return Object.freeze({ jobId });
    } catch (failure) {
      if (!submitted) throw failure;
      const unknown = new Error("ACME continuation outcome is unconfirmed", { cause: failure });
      unknown.code = "ACME_CONTINUATION_OUTCOME_UNKNOWN";
      throw unknown;
    }
  };
}

module.exports = { openAcmeContinuationController };
