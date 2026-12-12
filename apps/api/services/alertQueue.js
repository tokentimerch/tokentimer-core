const { pool } = require("../db/database");
const { currentWorkspaceAccessSql } = require("./rbac");
const { resolvedTokenWorkspaceSql } = require("@tokentimer/alert-eligibility");
const { bulkRequeueWebhookSql } = require("../../../packages/recipient-verification");
const { logger } = require("../utils/logger");
const { getRequestContext } = require("../utils/request-context");

const REQUEUED_ALERT_LOG_BATCH_SIZE = 50;

function logRequeuedAlerts(rows) {
  if (!getRequestContext()) return;

  for (let start = 0; start < rows.length; start += REQUEUED_ALERT_LOG_BATCH_SIZE) {
    const alertIds = rows
      .slice(start, start + REQUEUED_ALERT_LOG_BATCH_SIZE)
      .map((row) => row.id);
    logger.info("Alert delivery requeued", { alertIds });
  }
}

/**
 * Requeue failed/blocked alerts for a user or a specific workspace.
 *
 * @param {Object} params
 * @param {string} params.userId - The user's ID
 * @param {string} [params.workspaceId] - Optional workspace to scope the requeue to
 * @param {boolean} [params.includePlanLimitBlocked] - Whether to include PLAN_LIMIT blocked alerts
 * @returns {Promise<number>} Number of alerts requeued
 */
async function requeueAlertsCore({
  userId,
  workspaceId = null,
  includePlanLimitBlocked = false,
}) {
  if (!userId) return 0;
  if (workspaceId) {
    const blockedCondition = includePlanLimitBlocked
      ? `aq.status = 'blocked'`
      : `(aq.status = 'blocked' AND aq.error_message IS NOT NULL AND aq.error_message <> 'PLAN_LIMIT' AND aq.error_message NOT ILIKE '%PLAN_LIMIT%')`;
    const r = await pool.query(
      `WITH retry_pagerduty AS (
         UPDATE pagerduty_incidents pi SET retry_exhausted = FALSE, action_attempts = 0,
           next_attempt_at = NOW(), updated_at = NOW()
         WHERE pi.workspace_id = $1
           AND (${currentWorkspaceAccessSql("pi.workspace_id", "$2")})
           AND pi.state IN ('trigger_pending','resolve_pending') AND pi.retry_exhausted
           AND (pi.claimed_until IS NULL OR pi.claimed_until <= NOW())
         RETURNING pi.id
       )
       UPDATE alert_queue aq
       SET channels = ${bulkRequeueWebhookSql()},
           status = 'pending', attempts = 0, attempts_email = 0, attempts_webhooks = 0, attempts_whatsapp = 0,
           error_message = NULL, next_attempt_at = NOW(), updated_at = NOW()
       WHERE COALESCE(
         (SELECT ${resolvedTokenWorkspaceSql("t")} FROM tokens t WHERE t.id = aq.token_id),
         (SELECT ca.workspace_id FROM certops_agents ca WHERE ca.id = aq.certops_agent_id)
       ) = $1 AND (
         aq.status IN ('failed','limit_exceeded') OR
         (aq.status = 'partial' AND (aq.error_message IS NULL OR aq.error_message NOT ILIKE '%PLAN_LIMIT%')) OR
         ${blockedCondition}
       )
       RETURNING aq.id`,
      [workspaceId, userId],
    );
    logRequeuedAlerts(r.rows);
    await resolveRequeuedNotifications(r.rows, workspaceId);
    return r.rowCount || 0;
  }
  const blockedCondition = includePlanLimitBlocked
    ? `aq.status = 'blocked'`
    : `(aq.status = 'blocked' AND aq.error_message IS NOT NULL AND aq.error_message <> 'PLAN_LIMIT' AND aq.error_message NOT ILIKE '%PLAN_LIMIT%')`;
  const workspaceAnchor = `COALESCE(
    (SELECT ${resolvedTokenWorkspaceSql("t")} FROM tokens t WHERE t.id = aq.token_id),
    (SELECT ca.workspace_id FROM certops_agents ca WHERE ca.id = aq.certops_agent_id)
  )`;
  const r = await pool.query(
    `WITH retry_pagerduty AS (
       UPDATE pagerduty_incidents pi SET retry_exhausted = FALSE, action_attempts = 0,
         next_attempt_at = NOW(), updated_at = NOW()
       WHERE (${currentWorkspaceAccessSql("pi.workspace_id", "$1")})
         AND EXISTS (SELECT 1 FROM alert_queue original
           WHERE original.id = pi.trigger_alert_queue_id AND original.user_id = $1)
         AND pi.state IN ('trigger_pending','resolve_pending') AND pi.retry_exhausted
         AND (pi.claimed_until IS NULL OR pi.claimed_until <= NOW())
       RETURNING pi.id
     )
     UPDATE alert_queue aq
     SET channels = ${bulkRequeueWebhookSql()},
         status = 'pending', attempts = 0, attempts_email = 0, attempts_webhooks = 0, attempts_whatsapp = 0,
         error_message = NULL, next_attempt_at = NOW(), updated_at = NOW()
     WHERE aq.user_id = $1
       AND (${currentWorkspaceAccessSql(workspaceAnchor, "$1")}
            OR (aq.token_id IS NULL AND aq.certops_agent_id IS NULL))
       AND (
       aq.status IN ('failed','limit_exceeded') OR
       (aq.status = 'partial' AND (aq.error_message IS NULL OR aq.error_message NOT ILIKE '%PLAN_LIMIT%')) OR
       ${blockedCondition}
     )
     RETURNING aq.id, ${workspaceAnchor} AS workspace_id`,
    [userId],
  );
  logRequeuedAlerts(r.rows);
  await resolveRequeuedNotifications(r.rows);
  return r.rowCount || 0;
}

/**
 * Clear any open delivery_blocked/delivery_degraded bell notification for
 * each alert row that was just moved back to 'pending'. Requeuing resets
 * attempts to 0, so the prior incident is no longer accurate; the delivery
 * worker will raise a fresh notification if the retry fails again.
 *
 * @param {Array<{id: number|string, workspace_id?: string}>} rows
 * @param {string} [fixedWorkspaceId] - Use this workspace id for every row
 *   instead of reading it off the row (workspace-scoped call site already
 *   knows it).
 */
async function resolveRequeuedNotifications(rows, fixedWorkspaceId = null) {
  if (!Array.isArray(rows) || rows.length === 0) return;
  const workspaceIds = [];
  const dedupeKeys = [];
  for (const row of rows) {
    const wsId = fixedWorkspaceId || row.workspace_id;
    if (!wsId) continue;
    for (const type of ["delivery_blocked", "delivery_degraded"]) {
      workspaceIds.push(wsId);
      dedupeKeys.push(`${type}:${row.id}`);
    }
  }
  if (dedupeKeys.length === 0) return;
  try {
    await pool.query(
      `UPDATE operational_notifications n
          SET resolved_at = NOW(), updated_at = NOW()
         FROM unnest($1::uuid[], $2::text[]) AS keys(workspace_id, dedupe_key)
        WHERE n.workspace_id = keys.workspace_id
          AND n.dedupe_key = keys.dedupe_key
          AND n.resolved_at IS NULL`,
      [workspaceIds, dedupeKeys],
    );
  } catch (err) {
    console.warn("resolveRequeuedNotifications failed", { error: err.message });
  }
}

module.exports = { requeueAlertsCore, resolveRequeuedNotifications };
