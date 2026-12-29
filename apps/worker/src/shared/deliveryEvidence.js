import crypto from "node:crypto";
import { resolveWebhookProviderKind } from "./webhookProviderKind.js";
import { webhookDestinationId } from "./webhookDestinations.js";

export async function recordAlertDelivery(client, alert, {
  channel, status, errorMessage, metadata, claimId = null,
}) {
  // Preserve the resolved owner for legacy queue rows unless the queue was
  // reassigned after this worker claimed it. Lock referenced rows before the
  // queue in the same order used by account deletion and token transfer.
  const ownerAtWrite = "CASE WHEN q.user_id = $2 THEN $3 ELSE q.user_id END";
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const result = await client.query(
      `WITH owner AS MATERIALIZED (
         SELECT u.id FROM alert_queue q JOIN users u ON u.id = ${ownerAtWrite}
          WHERE q.id = $1 FOR KEY SHARE OF u
       ), locked_token AS MATERIALIZED (
         SELECT t.id FROM tokens t CROSS JOIN owner WHERE t.id = $4 FOR KEY SHARE OF t
       ), locked_queue AS (
         SELECT q.id, o.id AS owner_id FROM alert_queue q
         JOIN owner o ON o.id = ${ownerAtWrite}
          WHERE q.id = $1 AND ($4::int IS NULL OR EXISTS (SELECT 1 FROM locked_token))
            AND ($10::text IS NULL OR q.delivery_claim_id::text = $10)
          FOR SHARE OF q
       )
       INSERT INTO alert_delivery_log
         (alert_queue_id, user_id, token_id, workspace_id, channel, status, error_message, metadata)
       SELECT id, owner_id, $4, $5, $6, $7, $8, COALESCE($9::jsonb, '{}'::jsonb) FROM locked_queue`,
      [alert.id, alert.user_id, alert.owner_user_id, alert.token_id, alert.workspace_id,
        channel, status, errorMessage ?? null, metadata ?? null, claimId],
    );
    if (result.rowCount) return;
    if (claimId) {
      const claim = await client.query("SELECT delivery_claim_id FROM alert_queue WHERE id = $1", [alert.id]);
      if (claim.rows[0]?.delivery_claim_id !== claimId) return;
    }
    // The queue can have a new owner after we waited for the user lock.
    // Run again with a fresh snapshot rather than sending the alert again.
  }
  throw new Error("Could not record delivery under the current alert owner");
}

export function webhookUrlHash(webhook) {
  return crypto
    .createHash("sha256")
    .update(String(webhook?.url || "").trim())
    .digest("hex");
}

// An endpoint hash cannot prove the historical routing key, even with only one
// current integration. Only exact destination evidence can establish delivery.
export function webhookDeliveryEvidence(
  workspaceId,
  webhook,
  _configuredWebhooks,
  history,
) {
  const successes = (Array.isArray(history) ? history : []).filter(
    (row) =>
      row.channel === "webhooks" &&
      row.status === "success" &&
      (row.workspace_id == null ||
        String(row.workspace_id) === String(workspaceId)) &&
      (row.metadata?.event_action || "trigger") === "trigger",
  );
  const identity = webhookDestinationId(workspaceId, webhook);
  if (resolveWebhookProviderKind(webhook) !== "pagerduty") {
    return successes.some((row) => row.metadata?.urlHash === identity)
      ? "delivered"
      : "pending";
  }
  if (successes.some((row) => row.metadata?.destination_id === identity))
    return "delivered";
  const urlHash = webhookUrlHash(webhook);
  if (
    !successes.some(
      (row) =>
        row.metadata?.kind === "pagerduty" &&
        !row.metadata?.destination_id &&
        row.metadata?.urlHash === urlHash,
    )
  )
    return "pending";
  return "legacy_ambiguous";
}

export function recipientDeliveryComplete(channel, recipients, history) {
  const normalize = (value) =>
    channel === "email"
      ? String(value || "")
          .trim()
          .toLowerCase()
      : String(value || "").trim();
  const targets = new Set(recipients.map(normalize).filter(Boolean));
  if (!targets.size) return false;
  const delivered = new Set(
    history
      .filter((row) => row.channel === channel && row.status === "success")
      .map((row) => normalize(row.metadata?.recipient))
      .filter(Boolean),
  );
  return [...targets].every((target) => delivered.has(target));
}
