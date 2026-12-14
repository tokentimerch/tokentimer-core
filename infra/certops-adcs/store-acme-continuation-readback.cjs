"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { addAbortListener } = require("node:events");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");
const { storeCalibrationDatabaseSha256 } = require("./store-calibration-issuance-check.cjs");
const { freezeAcmeStoreRequest } = require("../../apps/api/services/certops/acmeStoreContract");

const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const HASH = /^[a-f0-9]{64}$/;
const REASON = "Continue the original ACME Store enrollment after protected native interruption";
const SQL = `
  SELECT current_setting('transaction_read_only')::boolean AS read_only,
    current_database() AS backend_database, inet_server_addr()::text AS backend_address,
    inet_server_port() AS backend_port,
    (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started,
    j.id::text AS job_id, j.status AS job_status, e.certificate_id::text AS certificate_id,
    owner.agent_id AS agent_public_id, o.payload AS original_payload, e.request_bytes
  FROM certops_acme_store_enrollments e
  JOIN certops_agents owner ON (owner.workspace_id,owner.id)=(e.workspace_id,e.agent_id)
  JOIN certificate_jobs o ON (o.workspace_id,o.id)=(e.workspace_id,e.original_job_id)
  JOIN certificate_jobs j ON (j.workspace_id,j.id)=(e.workspace_id,e.current_job_id)
  JOIN audit_events a ON a.workspace_id=e.workspace_id AND a.actor_user_id=$6
  WHERE e.workspace_id=$1 AND e.id=$2 AND e.original_job_id=$3 AND e.agent_id=$4 AND e.request_sha256=$5
    AND o.assigned_agent_id=e.agent_id AND o.operation='issue' AND o.mode='real' AND o.executor_kind='agent'
    AND o.enrollment_id IS NULL AND o.subject_type='managed_certificate' AND o.subject_id=e.certificate_id::text
    AND o.status='orphaned_unknown_effect'
    AND o.claim_id IS NULL AND o.claimed_by_agent_id IS NULL AND o.lease_expires_at IS NULL
    AND o.completed_at IS NOT NULL AND o.error_code='effects_unknown'
    AND ((o.needs_operator_reconciliation IS TRUE
          AND o.reconciliation_reason='lease_expired_after_side_effect_window_agent_unresponsive')
      OR (o.needs_operator_reconciliation IS FALSE
          AND o.reconciliation_reason='installation_verified_by_acme_continuation'
          AND o.result_metadata->>'reconciliationJobId'=j.id::text
          AND e.state='installed' AND j.status='succeeded'
          AND EXISTS (SELECT 1 FROM audit_events r WHERE r.workspace_id=e.workspace_id
            AND r.action='CERTOPS_ACME_STORE_RECOVERY_RECONCILED' AND r.target_type='certificate_job'
            AND r.metadata @> jsonb_build_object('enrollmentId', e.id::text, 'originalJobId', o.id::text,
              'reconciliationJobId', j.id::text))))
    AND EXISTS (SELECT 1 FROM certificate_job_log l WHERE (l.workspace_id,l.job_id)=(o.workspace_id,o.id)
      AND l.event_type='job.failed' AND l.status=o.status AND l.metadata->>'sweep'='lease-reaper'
      AND l.metadata->>'outcome'=o.status AND l.metadata->>'errorCode'=o.error_code
      AND l.metadata->>'reconciliationReason'='lease_expired_after_side_effect_window_agent_unresponsive')
    AND j.id<>o.id AND j.assigned_agent_id=e.agent_id AND j.operation='continue-enrollment'
    AND j.idempotency_key='acme-recovery:' || e.id::text || ':' || o.id::text
    AND j.mode='real' AND j.executor_kind='agent' AND j.enrollment_id IS NULL
    AND j.source='api' AND j.requested_by_user_id=$6
    AND j.subject_type='managed_certificate' AND j.subject_id=e.certificate_id::text
    AND o.payload->'target'->>'type'='windows-cert-store'
    AND NOT EXISTS (
      SELECT 1 FROM unnest(ARRAY['target','sans','caEndpoint','commandRef','dnsProvider','dnsZone',
        'keyAlgorithm','keySize','acmeKind','preferredChain','eabRef','accountRef','keyRotation','keyMode']) AS field(name)
      WHERE j.payload->field.name IS DISTINCT FROM o.payload->field.name
    )
    AND a.action='CERTOPS_ACME_STORE_RECOVERY_REQUESTED' AND a.target_type='certificate_job'
    AND a.metadata @> jsonb_build_object('enrollmentId', e.id::text, 'orphanedJobId', o.id::text,
      'continuationJobId', j.id::text, 'reason', $7::text)
  LIMIT 2`;

// The caller must independently supply the database pin and a least-privilege pool.
// An aborted pool wait can remain queued; any eventual connection is discarded.
// The snapshot cannot establish permissions, independence or authority to resume.
async function readAcmeContinuationCommit({ readOnlyPool, databaseSha256, workspaceId, enrollmentId,
  originalJobId, agentRowId, requestSha256, actorUserId, signal }) {
  let client, subscription, released = false;
  const release = () => {
    if (client && !released) {
      released = true;
      client.release(true);
    }
  };
  try {
    for (const id of [workspaceId, enrollmentId, originalJobId, agentRowId]) assert.match(id, UUID);
    for (const hash of [databaseSha256, requestSha256]) assert.match(hash, HASH);
    assert.ok(Number.isSafeInteger(actorUserId) && actorUserId > 0);
    assert.equal(typeof readOnlyPool?.connect, "function");
    assert.ok(signal instanceof AbortSignal);
    const bounded = AbortSignal.any([signal, AbortSignal.timeout(5000)]);
    bounded.throwIfAborted();
    const acquisition = Promise.resolve().then(() => readOnlyPool.connect());
    try {
      client = await beforeAbort(bounded, () => acquisition);
    } catch (error) {
      acquisition.then(late => late.release(true), () => {});
      throw error;
    }
    assert.equal(typeof client.release, "function");
    subscription = addAbortListener(bounded, release);
    await beforeAbort(bounded, () => client.query("BEGIN READ ONLY"));
    // A closed socket may leave the server executing until this deadline.
    await beforeAbort(bounded, () => client.query("SET LOCAL statement_timeout = '4s'"));
    await beforeAbort(bounded, () => client.query("SET LOCAL lock_timeout = '1s'"));
    const { rows } = await beforeAbort(bounded, () => client.query({ text: SQL,
      values: [workspaceId, enrollmentId, originalJobId, agentRowId, requestSha256, actorUserId, REASON],
      query_timeout: 5000 }));
    bounded.throwIfAborted();
    assert.equal(rows.length, 1, "A single matching ACME continuation is required");
    const [row] = rows;
    assert.equal(row.read_only, true, "ACME diagnostic transaction must be read-only");
    assert.equal(storeCalibrationDatabaseSha256(row), databaseSha256, "Original ACME PostgreSQL backend changed");
    assert.match(row.job_id, UUID);
    assert.notEqual(row.job_id, originalJobId);
    assert.ok(Buffer.isBuffer(row.request_bytes));
    assert.equal(createHash("sha256").update(row.request_bytes).digest("hex"), requestSha256);
    const request = JSON.parse(row.request_bytes.toString("utf8"));
    assert.equal(request.workspaceId, workspaceId);
    assert.equal(request.agentId, agentRowId);
    assert.equal(request.agentPublicId, row.agent_public_id);
    assert.equal(request.jobId, originalJobId);
    assert.equal(request.certificateId, row.certificate_id);
    const payload = row.original_payload;
    assert.equal(payload.keyMode, "os-store-managed");
    assert.notEqual(payload.keyRotation, false);
    const keyAlgorithm = payload.keyAlgorithm === "rsa" ? `rsa-${payload.keySize}`
      : payload.keyAlgorithm === "ecdsa" ? `ec-p${payload.keySize}` : null;
    const frozen = freezeAcmeStoreRequest({ workspaceId, certificateId: row.certificate_id,
      agentId: agentRowId, agentPublicId: row.agent_public_id, jobId: originalJobId,
      target: payload.target, dnsNames: payload.sans, caEndpoint: payload.caEndpoint,
      commandRef: payload.commandRef, dnsProvider: payload.dnsProvider, dnsZone: payload.dnsZone,
      keyAlgorithm, acmeKind: payload.acmeKind || "certbot", preferredChain: payload.preferredChain || null,
      eabAccountRef: payload.eabRef || payload.accountRef || null,
      issuanceMode: "issue", predecessorFingerprintSha256: null });
    assert.deepEqual(request, frozen.request);
    assert.equal(typeof row.job_status, "string");
    await beforeAbort(bounded, () => client.query("ROLLBACK"));
    bounded.throwIfAborted();
    return Object.freeze({ state: "diagnostic-observation", jobId: row.job_id, jobStatus: row.job_status,
      resumeAuthorized: false, qualificationPassed: false });
  } catch (failure) {
    const unknown = new Error(`ACME continuation outcome is unconfirmed: ${failure?.message ?? String(failure)}`, { cause: failure });
    unknown.code = "ACME_CONTINUATION_OUTCOME_UNKNOWN";
    throw unknown;
  } finally {
    subscription?.[Symbol.dispose]();
    release();
  }
}

module.exports = { readAcmeContinuationCommit };
