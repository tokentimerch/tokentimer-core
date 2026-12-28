"use strict";

/**
 * cert_renewal_failed alert resolution.
 *
 * This is the delivery half of the renewal-failure path. It does not decide
 * whether to alert: that decision is made by renewalAlertPolicy.js at the
 * moment of the terminal transition and recorded in certops_outbox, so the
 * intent survives a failure here. This function resolves the recorded intent
 * into an alert_queue row and is called by the outbox drain sweep.
 *
 * CertOps alerts ride the pipeline anchored on the linked token row
 * (alert_queue.token_id INTEGER NOT NULL): the anchor comes from the job's
 * subject managed_certificate row (managed_certificates.token_id). Jobs with
 * no managed_certificate subject or an unlinked certificate skip the insert
 * (never violate the NOT NULL) and return a reason instead.
 *
 * Idempotency mirrors the endpoint_health pattern in
 * apps/worker/src/endpoint-check-worker.js: one alert_key per job
 * (cert_renewal_failed:<jobId>), existence-checked before insert. That anchor
 * is what makes a redelivered outbox event safe. Automatic retries are separate
 * jobs: only the first and the last failure of a series alert.
 *
 * Zero-custody: alert rows carry only ids and the frozen error code; the
 * delivery worker renders name/type from the joined token row. No payload
 * contents ever reach the queue.
 */

const { pool } = require("../../db/database");
const {
  RENEWAL_ALERTING_OPERATIONS,
} = require("./renewalAlertPolicy");
const { RETRY_DELAYS_HOURS, RENEWAL_RETRY_BLOCK, renewalRetryStage } = require("./renewalRetry");
const {
  shouldSkipRetiredCertificateAlert,
  loadRenewalAlertCertificate,
} = require("../../src/shared/retiredCertificateAlerts");
const {
  resolveContactGroupsForAsset,
  hasEmailContacts,
  hasWebhookNames,
  getWebhookNames,
  dedupeNormalizedDestinations,
} = require("../../src/shared/contactGroups");
const { loadAssignedGroupIds } = require("../../src/shared/replaceAssetContactGroups");
const {
  unreachableGroupsForAsset,
} = require("../../../../packages/recipient-verification/groupReach");

function unionSingleShotChannels(groups, settings) {
  const channels = [];
  if (
    settings.email_alerts_enabled !== false &&
    groups.some(hasEmailContacts)
  ) {
    channels.push("email");
  }

  if (groups.some(hasWebhookNames)) {
    const selectedWebhookNames = dedupeNormalizedDestinations(
      groups.flatMap((group) => getWebhookNames(group)),
    );
    const workspaceWebhooks = Array.isArray(settings.webhook_urls)
      ? settings.webhook_urls
      : [];
    const matchingWebhookCount = workspaceWebhooks.filter((webhook) =>
      selectedWebhookNames.includes(String(webhook?.name || "").trim()),
    ).length;
    if (matchingWebhookCount > 0) {
      channels.push("webhooks");
    }
  }

  return channels;
}

const CERT_RENEWAL_FAILED_ALERT_PREFIX = "cert_renewal_failed:";

function certRenewalFailedAlertKey(jobId) {
  return `${CERT_RENEWAL_FAILED_ALERT_PREFIX}${jobId}`;
}

/**
 * Queue a cert_renewal_failed alert for a terminally failed renew job.
 *
 * Accepts either a preloaded job row/object ({ id, workspaceId | workspace_id,
 * operation, subjectType | subject_type, subjectId | subject_id }) or a bare
 * jobId (+ workspaceId), in which case the job row is fetched.
 *
 * Returns { queued: boolean, reason?: string, alertKey?: string }.
 * Never throws for expected skip conditions; DB errors propagate so the
 * caller's try/catch can log them.
 */
async function queueCertRenewalFailedAlert({
  client = pool,
  job = null,
  jobId = null,
  workspaceId = null,
  errorCode = null,
  retryBlockReason = null,
} = {}) {
  let jobRow = job;
  const resolvedWorkspaceId =
    workspaceId || job?.workspaceId || job?.workspace_id || null;
  const resolvedJobId = jobId || job?.id || null;

  if (!resolvedJobId || !resolvedWorkspaceId) {
    return { queued: false, reason: "job_or_workspace_missing" };
  }

  if (!jobRow || jobRow.operation === undefined) {
    const jobRes = await client.query(
      `SELECT id, workspace_id, operation, subject_type, subject_id
         FROM certificate_jobs
        WHERE id = $1
          AND workspace_id = $2
        LIMIT 1`,
      [resolvedJobId, resolvedWorkspaceId],
    );
    jobRow = jobRes.rows[0] || null;
    if (!jobRow) return { queued: false, reason: "job_not_found" };
  }

  const operation = jobRow.operation;
  if (!RENEWAL_ALERTING_OPERATIONS.has(operation)) {
    return { queued: false, reason: "operation_not_alerting" };
  }

  const subjectType = jobRow.subjectType ?? jobRow.subject_type ?? null;
  const subjectId = jobRow.subjectId ?? jobRow.subject_id ?? null;
  if (subjectType !== "managed_certificate" || !subjectId) {
    return { queued: false, reason: "no_managed_certificate_subject" };
  }

  const alertKey = certRenewalFailedAlertKey(resolvedJobId);
  // A prior queue snapshot remains authoritative after queue retention.
  const existing = await client.query(
    `SELECT id::text FROM alert_queue WHERE alert_key = $1
     UNION ALL
     SELECT id::text FROM certificate_job_log
      WHERE workspace_id = $2 AND job_id = $3 AND event_type = 'job.progress'
        AND message = 'Renewal alert queued' AND created_by_user_id IS NULL
        AND created_by_api_token_id IS NULL AND metadata->>'renewalAlert' = 'queued'
     LIMIT 1`,
    [alertKey, resolvedWorkspaceId, resolvedJobId],
  );
  if (existing.rows.length > 0) {
    return { queued: false, reason: "already_queued", alertKey };
  }

  const retryStage = await renewalRetryStage({ client, workspaceId: resolvedWorkspaceId, jobId: resolvedJobId });
  const retryBlocked = Object.values(RENEWAL_RETRY_BLOCK).includes(retryBlockReason);
  if (retryBlocked && retryStage !== "intermediate") {
    return { queued: false, reason: "retry_not_intermediate", alertKey };
  }
  if (retryStage === "intermediate" && !retryBlocked) {
    return { queued: false, reason: "automatic_retry_scheduled", alertKey };
  }

  // Anchor token: the linked token row of the subject managed certificate.
  const cert = await loadRenewalAlertCertificate(client, {
    certificateId: subjectId, workspaceId: resolvedWorkspaceId, jobId: resolvedJobId,
  });
  if (!cert) return { queued: false, reason: "managed_certificate_not_found" };
  if (!cert.token_id) return { queued: false, reason: "no_linked_token" };

  if (shouldSkipRetiredCertificateAlert(cert.status)) {
    return { queued: false, reason: "certificate_retired" };
  }
  const tokenId = cert.token_id;

  // Recipient: workspace admin, same resolution as endpoint-check-worker.
  const userRes = await client.query(
    `SELECT wm.user_id FROM workspace_memberships wm
     WHERE wm.workspace_id = $1 AND wm.role = 'admin'
     LIMIT 1`,
    [resolvedWorkspaceId],
  );
  if (userRes.rows.length === 0) {
    return { queued: false, reason: "no_recipient" };
  }
  const userId = userRes.rows[0].user_id;

  // Channels: join-table membership, then union every resolved group.
  // Renewal failure is single-shot, so there is no threshold-window filter.
  const settingsRes = await client.query(
    "SELECT email_alerts_enabled, contact_groups, default_contact_group_id, webhook_urls FROM workspace_settings WHERE workspace_id = $1",
    [resolvedWorkspaceId],
  );
  const settings = settingsRes.rows[0] || {};
  const assignedIds = await loadAssignedGroupIds({
    client,
    kind: "token",
    assetId: tokenId,
    workspaceId: resolvedWorkspaceId,
  });
  const resolvedGroups = resolveContactGroupsForAsset({
    contactGroups: settings.contact_groups,
    assignedIds,
    defaultContactGroupId: settings.default_contact_group_id,
    unreachableGroups: await unreachableGroupsForAsset(client, {
      workspaceId: resolvedWorkspaceId,
      settings,
      assignedIds,
      whatsapp: false,
    }),
  });
  const channels = unionSingleShotChannels(resolvedGroups, settings);

  // WhatsApp is intentionally NOT queued: the WhatsApp delivery path picks a
  // per-alert-type Twilio content template (see endpoint_health ContentSid
  // handling in delivery-worker.js) and none exists for cert_renewal_failed.
  // Email + webhooks only.

  if (channels.length === 0) {
    return { queued: false, reason: "no_channels" };
  }

  // Keep the queue-time context with the job, atomically with the queue row.
  // Group membership can change before delivery; this is not delivery proof.
  const groups = resolvedGroups.map((group) => ({
    id: String(group.id).slice(0, 128),
    name: String(group.name || "").slice(0, 256),
  }));
  const inserted = await client.query(
    `WITH queued AS (
       INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, channels, status)
       VALUES ($1, $2, $3, $4, CURRENT_DATE, $5::jsonb, 'pending')
       ON CONFLICT (alert_key) DO NOTHING RETURNING id
     ), snapshot AS (
       INSERT INTO certificate_job_log (workspace_id, job_id, event_type, message, metadata)
       SELECT $6, $7, 'job.progress', 'Renewal alert queued', $8::jsonb FROM queued
       RETURNING id
     ) SELECT id FROM queued`,
    [
      userId,
      tokenId,
      alertKey,
      0, // threshold_days not applicable for renewal failure alerts, use 0
      JSON.stringify(channels),
      resolvedWorkspaceId,
      resolvedJobId,
      JSON.stringify({
        renewalAlert: "queued", groups, channels,
        ...(retryStage ? { retryStage } : {}),
        ...(retryBlocked ? { retryBlockReason } : {}),
      }),
    ],
  );

  if (inserted.rowCount === 0) return { queued: false, reason: "already_queued", alertKey };
  return { queued: true, alertKey, tokenId, errorCode: errorCode || null };
}

async function queueBlockedRenewalRetryAlert({ dbPool = pool, workspaceId, jobId, retryBlockReason }) {
  if (!Object.values(RENEWAL_RETRY_BLOCK).includes(retryBlockReason)) return;
  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    // All attempts for this expiry share the initial job. Lock it while checking
    // the durable queue snapshots and recording the first blocked retry.
    const { rows: [series] } = await client.query(
      `SELECT first_job.idempotency_key AS key
         FROM certificate_jobs failed
         JOIN certificate_jobs first_job ON first_job.workspace_id = failed.workspace_id
          AND first_job.idempotency_key = regexp_replace(failed.idempotency_key, ':retry:[0-9]+$', '')
        WHERE failed.workspace_id = $1 AND failed.id = $2
          AND failed.idempotency_key ~ '^certops-renewal:[a-f0-9-]+:[0-9]+:retry:[0-9]+$'
        FOR UPDATE OF first_job`,
      [workspaceId, jobId],
    );
    if (series) {
      const keys = RETRY_DELAYS_HOURS.slice(1).map((_, index) => `${series.key}:retry:${index + 1}`);
      const previous = await client.query(
        `SELECT 1 FROM certificate_jobs j JOIN certificate_job_log l
           ON l.workspace_id = j.workspace_id AND l.job_id = j.id
          WHERE j.workspace_id = $1 AND j.idempotency_key = ANY($2::text[])
            AND l.event_type = 'job.progress' AND l.message = 'Renewal alert queued'
            AND l.created_by_user_id IS NULL AND l.created_by_api_token_id IS NULL
            AND l.metadata->>'renewalAlert' = 'queued'
            AND l.metadata->>'retryBlockReason' = ANY($3::text[])
          LIMIT 1`,
        [workspaceId, keys, Object.values(RENEWAL_RETRY_BLOCK)],
      );
      if (previous.rowCount === 0) {
        await queueCertRenewalFailedAlert({ client, workspaceId, jobId, retryBlockReason });
      }
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

module.exports = {
  CERT_RENEWAL_FAILED_ALERT_PREFIX,
  certRenewalFailedAlertKey,
  queueCertRenewalFailedAlert,
  queueBlockedRenewalRetryAlert,
};
