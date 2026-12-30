"use strict";

/**
 * Automatic retries of an ACME renewal that failed before a certificate was
 * issued. AD CS renewals have their own retry rule in renewalScheduler.js.
 *
 * The delays keep one certificate well under Let's Encrypt's limit of 5 failed
 * validations per name and hour, and the series outlasts a weekend.
 * https://letsencrypt.org/docs/rate-limits/
 */

const { STATES_BEFORE_ORDER } = require("./acmeStoreContract");
const { resolveAgentOfflineAfterMs } = require("./agentLiveness");

const RETRY_DELAYS_HOURS = Object.freeze([1, 3, 6, 12, 24, 24, 24]);

// Why a due retry cannot start, saved with its alert. Core sets no quota:
// that reason is for editions that limit managed certificates.
const RENEWAL_RETRY_BLOCK = Object.freeze({
  CA_CAPACITY: "ca_capacity",
  AGENT_OFFLINE: "agent_offline",
  WORKSPACE_QUOTA: "workspace_quota",
});

/**
 * The host is unchanged and no certificate was issued: the ACME client reported
 * a failure or never started, or the lease expired before an agent started.
 * A client that was killed or timed out can report no exit code or a
 * signal-style code (128+).
 * Its order may have completed. That case and later failures stay manual,
 * because each new attempt would order one more certificate. Shared
 * publications resume their original order. So does a Windows store job,
 * unless its enrollment shows that no order was placed.
 */
const SAFE_FAILURE_SQL = `(
  j.operation = 'renew' AND j.mode = 'real' AND j.status = 'failed'
  AND j.executor_kind = 'agent' AND j.enrollment_id IS NULL
  AND j.needs_operator_reconciliation IS NOT TRUE
  AND NOT (j.payload ? 'publication')
  AND (j.payload->'target'->>'type' IS DISTINCT FROM 'windows-cert-store' OR EXISTS (
    SELECT 1 FROM certops_acme_store_enrollments s
     WHERE s.workspace_id = j.workspace_id AND s.current_job_id = j.id
       AND s.state IN (${[...STATES_BEFORE_ORDER, "cancelled_no_effect"].map((state) => `'${state}'`).join(", ")})))
  AND (j.error_code IN ('lease_expired', 'agent_offline') OR EXISTS (
    SELECT 1 FROM certificate_evidence e
     WHERE e.workspace_id = j.workspace_id AND e.job_id = j.id
       AND e.created_by_agent_id IS NOT NULL
       AND e.evidence_type = 'validation.failed'
       AND e.metadata->>'step' = 'acme'
       AND (e.metadata->>'exitCode' ~ '^([1-9]|[1-9][0-9]|1[01][0-9]|12[0-7])$'
            OR e.metadata->>'clientStarted' = 'false')))
)`;

const retryKey = (initialKey, attempt) => `${initialKey}:retry:${attempt}`;

/**
 * Decides whether a due certificate gets a renewal job now.
 *
 * The newest renewal of the certificate decides, whoever requested it: a
 * refused, deliberately cancelled or uncertain job stops the series. An
 * operator request that expired before execution never took its place.
 *
 * @returns {Promise<{ key: string, attempt: number, previousJobId?: string }
 *   | { existingId: string }>} the key of the job to create, or the job that
 *   already covers this expiry.
 */
async function nextRenewalAttempt({ client, workspaceId, certificateId, initialKey }) {
  const keys = [
    initialKey,
    ...RETRY_DELAYS_HOURS.map((_, index) => retryKey(initialKey, index + 1)),
  ];
  const series = await client.query(
    `SELECT id, idempotency_key FROM certificate_jobs
      WHERE workspace_id = $1 AND idempotency_key = ANY($2::text[])`,
    [workspaceId, keys],
  );
  if (series.rows.length === 0) return { key: initialKey, attempt: 0 };

  const last = series.rows.reduce((a, b) =>
    keys.indexOf(a.idempotency_key) > keys.indexOf(b.idempotency_key) ? a : b);
  const attempt = keys.indexOf(last.idempotency_key) + 1;
  if (attempt > RETRY_DELAYS_HOURS.length) return { existingId: last.id };

  const newest = await client.query(
    `SELECT j.id, ${SAFE_FAILURE_SQL}
              AND COALESCE(j.completed_at, j.updated_at) <= NOW() - make_interval(hours => $3)
              AS retry_now
       FROM certificate_jobs j
      WHERE j.workspace_id = $1 AND j.operation = 'renew' AND j.mode = 'real'
        AND j.subject_type = 'managed_certificate' AND j.subject_id = $2
        AND NOT (j.status = 'cancelled' AND COALESCE(j.error_code, '') IN
            ('approval_window_ended', 'connection_expired') AND EXISTS (
          SELECT 1 FROM operator_action_requests r
           WHERE r.workspace_id = j.workspace_id AND r.job_id = j.id
             AND r.state_reason = j.error_code AND r.state_override IN ('expired', 'cancelled')
        ))
      ORDER BY j.created_at DESC, j.id DESC
      LIMIT 1`,
    [workspaceId, String(certificateId), RETRY_DELAYS_HOURS[attempt - 1]],
  );
  if (newest.rows[0]?.retry_now !== true) return { existingId: last.id };
  return { key: keys[attempt], attempt, previousJobId: newest.rows[0].id };
}

/**
 * Classify the failed job at enqueue time. Eligibility is not a guarantee
 * that the scheduler or an agent will be able to start the next job.
 */
async function renewalRetryStage({ client, workspaceId, jobId }) {
  const result = await client.query(
    `SELECT j.idempotency_key FROM certificate_jobs j
      WHERE j.workspace_id = $1 AND j.id = $2 AND j.source = 'automation'
        AND ${SAFE_FAILURE_SQL}`,
    [workspaceId, jobId],
  );
  const key = result.rows[0]?.idempotency_key;
  if (!key?.startsWith("certops-renewal:")) return null;
  const attempt = Number(/:retry:(\d+)$/.exec(key)?.[1] || 0);
  if (attempt === 0) return "eligible";
  return attempt < RETRY_DELAYS_HOURS.length ? "intermediate" : "exhausted";
}

// Workers that only consume the suppression decision can upgrade separately.
async function isFollowedByRetry(context) {
  return (await renewalRetryStage(context)) === "intermediate";
}

// Only an assigned, unclaimed retry and a known offline or retired agent prove
// this blocker. A waiting job without an assignment could still be claimed.
async function findRetriesBlockedByOfflineAgent({ client, env }) {
  const result = await client.query(
    `SELECT j.id AS "jobId", j.workspace_id AS "workspaceId"
       FROM certificate_jobs retry
       JOIN managed_certificates mc ON mc.workspace_id = retry.workspace_id
         AND mc.id::text = retry.subject_id
       JOIN workspaces w ON w.id = retry.workspace_id
       JOIN certops_agents a ON a.id = retry.assigned_agent_id AND a.workspace_id = retry.workspace_id
       JOIN certificate_jobs j ON j.workspace_id = retry.workspace_id
         AND j.subject_type = 'managed_certificate' AND j.subject_id = retry.subject_id
         AND j.idempotency_key = left(retry.idempotency_key, -1) ||
           translate(right(retry.idempotency_key, 1), '234567', '123456')
      WHERE retry.operation = 'renew' AND retry.source = 'automation' AND retry.mode = 'real'
        AND retry.executor_kind = 'agent' AND retry.status = 'pending'
        AND retry.claim_id IS NULL AND retry.attempt_count = 0
        AND retry.subject_type = 'managed_certificate' AND retry.enrollment_id IS NULL
        AND retry.idempotency_key ~ (
          '^certops-renewal:' || mc.id::text || ':' ||
          trunc(extract(epoch FROM mc.not_after) * 1000)::bigint::text || ':retry:[2-7]$')
        AND NOT w.certops_paused
        AND EXISTS (SELECT 1 FROM certops_management_periods period
          WHERE period.workspace_id = mc.workspace_id AND period.managed_certificate_id = mc.id
            AND period.ended_at IS NULL AND period.automation_enabled = TRUE)
        AND (a.status IN ('offline', 'retired') OR (a.status = 'active' AND COALESCE(a.last_seen_at, a.created_at)
             <= NOW() - ($1::bigint * INTERVAL '1 millisecond')))
        AND j.source = 'automation' AND ${SAFE_FAILURE_SQL}
        AND NOT EXISTS (SELECT 1 FROM certificate_job_log l
           WHERE l.workspace_id = j.workspace_id AND l.job_id = j.id
             AND l.event_type = 'job.progress' AND l.message = 'Renewal alert queued'
             AND l.created_by_user_id IS NULL AND l.created_by_api_token_id IS NULL
             AND l.metadata->>'renewalAlert' = 'queued')`,
    [resolveAgentOfflineAfterMs(env)],
  );
  return result.rows;
}

module.exports = {
  RETRY_DELAYS_HOURS, RENEWAL_RETRY_BLOCK, isFollowedByRetry,
  renewalRetryStage, nextRenewalAttempt, findRetriesBlockedByOfflineAgent,
};
