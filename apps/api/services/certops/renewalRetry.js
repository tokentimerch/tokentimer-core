"use strict";

/**
 * Automatic retries of an ACME renewal that failed before a certificate was
 * issued. AD CS renewals have their own retry rule in renewalScheduler.js.
 *
 * The delays keep one certificate well under Let's Encrypt's limit of 5 failed
 * validations per name and hour, and the series outlasts a weekend.
 * https://letsencrypt.org/docs/rate-limits/
 */

const RETRY_DELAYS_HOURS = Object.freeze([1, 3, 6, 12, 24, 24, 24]);

/**
 * The host is unchanged and no certificate was issued: the ACME client reported
 * a failure or never started, or the lease expired before an agent started.
 * A client that was killed or timed out can report no exit code or a
 * signal-style code (128+).
 * Its order may have completed. That case and later failures stay manual,
 * because each new attempt would order one more certificate. Shared
 * publications and Windows store jobs resume their original order.
 */
const SAFE_FAILURE_SQL = `(
  j.operation = 'renew' AND j.mode = 'real' AND j.status = 'failed'
  AND j.executor_kind = 'agent' AND j.enrollment_id IS NULL
  AND j.needs_operator_reconciliation IS NOT TRUE
  AND NOT (j.payload ? 'publication')
  AND j.payload->'target'->>'type' IS DISTINCT FROM 'windows-cert-store'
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

module.exports = { RETRY_DELAYS_HOURS, isFollowedByRetry, renewalRetryStage, nextRenewalAttempt };
