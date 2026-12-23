"use strict";

// Only expose lifecycle facts here: delivery metadata can contain addresses,
// endpoint details and provider errors which are not job-timeline data.
function projectRenewalAlertTimeline(intent, receipts = []) {
  if (!intent) return [];
  const item = (id, eventType, createdAt, message) => ({
    id, eventType, createdAt, message, metadata: {},
  });
  const result = intent.id ? [item(`alert-request-${intent.id}`, "alert.requested", intent.created_at,
    "A renewal failure alert was requested.")] : [];
  if (intent.status === "skipped" && intent.outcome_reason !== "already_queued") {
    const reasons = new Set(["job_or_workspace_missing", "job_not_found", "operation_not_alerting", "no_managed_certificate_subject", "managed_certificate_not_found", "no_linked_token", "certificate_retired", "no_recipient", "no_channels", "no_subject_certificate", "no_workspace_admin", "no_deliverable_channel", "automatic_retry_scheduled"]);
    const reason = reasons.has(intent.outcome_reason) ? intent.outcome_reason : "reason not recorded";
    result.push(item(`alert-skip-${intent.id}`, "alert.skipped", intent.updated_at,
      `Alert skipped: ${reason}.`));
  } else if (intent.status === "failed") {
    result.push(item(`alert-error-${intent.id}`, "alert.failed", intent.updated_at,
      "Alert processing failed; delivery is not confirmed."));
  }
  if (intent.queue_id || intent.queue_snapshot) {
    const snapshot = intent.queue_snapshot;
    const groups = Array.isArray(snapshot?.groups) ? snapshot.groups.slice(0, 100).map(group => String(group?.name || group?.id || "").slice(0, 256)).filter(Boolean) : [];
    const channels = Array.isArray(snapshot?.channels) ? snapshot.channels.filter(channel => ["email", "webhooks"].includes(channel)) : [];
    const detail = snapshot ? `Eligible groups: ${groups.join(", ") || "none"}; channels: ${channels.join(", ") || "none"}.`
      : "Historical group details were not recorded.";
    result.push(item(`alert-queue-${intent.job_id}`, "alert.queued", intent.queue_created_at || intent.snapshot_created_at,
      detail));
  }
  if (["blocked", "failed", "partial", "limit_exceeded"].includes(intent.queue_status)) {
    result.push(item(`alert-state-${intent.queue_id}`, "alert.state", intent.queue_updated_at,
      `Alert queue state: ${intent.queue_status}. Check delivery attempts for recorded results.`));
  }
  for (const receipt of receipts.slice(0, 100)) {
    const channel = ["email", "webhooks"].includes(receipt.channel) ? receipt.channel : "other";
    const status = ["success", "failed", "blocked", "deferred"].includes(receipt.status)
      ? receipt.status : "unknown";
    const allowedReasons = new Set(["PLAN_LIMIT", "NO_VERIFIED_RECIPIENTS", "RECIPIENT_NOT_VERIFIED", "RECIPIENT_OPTED_OUT", "RECIPIENT_VERIFICATION_UNAVAILABLE", "WEBHOOK_INVALID_URL"]);
    const code = allowedReasons.has(receipt.metadata?.code) ? receipt.metadata.code
      : allowedReasons.has(receipt.error_message) ? receipt.error_message : null;
    const groups = Array.isArray(receipt.metadata?.renewalAlertGroups)
      ? receipt.metadata.renewalAlertGroups.slice(0, 100).map((group) => String(group?.name || group?.id || "").slice(0, 256)).filter(Boolean)
      : [];
    const context = groups.length ? ` Eligible groups: ${groups.join(", ")}.` : " Group context not recorded.";
    result.push(item(`alert-receipt-${receipt.id}`, "alert.delivery", receipt.sent_at,
      `${channel}: ${status}${code ? ` (${code})` : ""}.${context}`));
  }
  if (receipts.length > 100) {
    result.push(item(`alert-receipts-truncated-${intent.id}`, "alert.delivery", receipts[99].sent_at,
      "Only the 100 most recent delivery receipts are shown."));
  }
  return result;
}

async function listRenewalAlertTimeline({ client, workspaceId, jobId }) {
  const result = await client.query(
    `SELECT j.id AS job_id, o.id, o.status, o.outcome_reason, o.created_at, o.updated_at,
            q.id AS queue_id, q.created_at::timestamptz AS queue_created_at,
            q.status AS queue_status, q.updated_at::timestamptz AS queue_updated_at,
            s.metadata AS queue_snapshot, s.created_at AS snapshot_created_at
       FROM certificate_jobs j
       LEFT JOIN certops_outbox o ON o.workspace_id = j.workspace_id
         AND o.event_type = 'renewal_alert_requested' AND o.dedupe_key = j.id::text
       LEFT JOIN LATERAL (SELECT l.metadata, l.created_at FROM certificate_job_log l
              WHERE l.workspace_id = j.workspace_id AND l.job_id = j.id
                AND l.event_type = 'job.progress' AND l.message = 'Renewal alert queued'
                AND l.created_by_user_id IS NULL AND l.created_by_api_token_id IS NULL
                AND l.metadata->>'renewalAlert' = 'queued'
              ORDER BY l.created_at ASC, l.id ASC LIMIT 1) s ON TRUE
       LEFT JOIN alert_queue q ON q.alert_key = 'cert_renewal_failed:' || j.id::text
       WHERE j.workspace_id = $1 AND j.id = $2 AND j.operation = 'renew'`,
    [workspaceId, jobId],
  );
  const intent = result.rows[0];
  if (!intent || (!intent.id && !intent.queue_id && !intent.queue_snapshot)) return [];
  const receipts = intent.queue_id ? await client.query(
    `SELECT id, channel, status, sent_at::timestamptz AS sent_at, metadata, error_message FROM alert_delivery_log
      WHERE workspace_id = $1 AND alert_queue_id = $2
      ORDER BY sent_at DESC, id DESC LIMIT 101`,
    [workspaceId, intent.queue_id],
  ) : { rows: [] };
  return projectRenewalAlertTimeline(intent, receipts.rows);
}

module.exports = { listRenewalAlertTimeline, projectRenewalAlertTimeline };
