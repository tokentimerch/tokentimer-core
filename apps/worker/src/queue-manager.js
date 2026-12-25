import { pool, withClient } from "./db.js";
import { isNodeEntrypoint } from "./is-node-entrypoint.js";
import { warnIfNodeUseEnvProxyUnsupported } from "./proxy-compat-check.js";
import {
  gQueueDepth,
  gQueueDueNow,
  gRunnerUp,
  pushMetrics,
} from "./metrics.js";
import { logger } from "./logger.js";
import {
  computeDaysLeft,
  findThresholdWindow,
  isStaleImportThreshold,
} from "./shared/thresholds.js";
import {
  resolveContactGroupsForAsset,
  canonicalLegacyContactGroupId,
  defaultGroupTookOver,
  hasEmailContacts,
  hasWhatsAppContacts,
  hasWebhookNames,
  getWebhookNames,
  unionGroupsForThresholdWindow,
  unionEffectiveThresholds,
} from "./shared/contactGroups.js";
import { shouldSkipRetiredCertificateAlert } from "./shared/retiredCertificateAlerts.js";
import alertEligibility from "@tokentimer/alert-eligibility";
import recipientVerification from "../../../packages/recipient-verification/index.js";
import {
  loadOtherAlertSources,
  loadUnreachableGroups,
  retryBlockedAlertWithDefaultGroup,
  syncContactGroupWarnings,
} from "./shared/contactGroupWarnings.js";

function storedChannelsInput(value) {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) return trimmed;
  return trimmed.split(/[,\s]+/).map((part) => part.trim()).filter(Boolean);
}

const DEFAULT_THRESHOLDS = (process.env.ALERT_THRESHOLDS || "30,14,7,1,0")
  .split(",")
  .map((s) => parseInt(s.trim(), 10))
  .filter((n) => Number.isFinite(n));

function assignedIdsFromRow(value) {
  return Array.isArray(value) ? value : [];
}

function channelsFromGroups(groups, { emailEnabled, webhookUrls }) {
  const list = Array.isArray(groups) ? groups : [];
  const channels = [];
  if (emailEnabled && list.some(hasEmailContacts)) {
    channels.push("email");
  }

  const webhooks = Array.isArray(webhookUrls) ? webhookUrls : [];
  let hasWebhook = false;
  try {
    const names = new Set();
    for (const group of list) {
      if (!hasWebhookNames(group)) continue;
      for (const name of getWebhookNames(group)) {
        if (name) names.add(name);
      }
    }
    if (names.size > 0) {
      hasWebhook = webhooks.some((webhook) =>
        names.has(String(webhook?.name || "").trim()),
      );
    }
  } catch (_) {
    hasWebhook = true;
  }
  if (hasWebhook) channels.push("webhooks");

  if (list.some(hasWhatsAppContacts)) {
    channels.push("whatsapp");
  }
  return channels;
}

function contactGroupAuditFields(assignedIds, resolvedGroups, contactGroups) {
  const groups = Array.isArray(contactGroups) ? contactGroups : [];
  const replaced = defaultGroupTookOver({
    contactGroups,
    assignedIds,
    resolvedGroups,
  });
  const contactGroupId =
    (!replaced && canonicalLegacyContactGroupId(assignedIds)) ||
    (resolvedGroups[0] ? String(resolvedGroups[0].id) : null);
  const contactGroupName = contactGroupId
    ? groups.find((g) => String(g.id) === String(contactGroupId))?.name || null
    : null;
  return { contactGroupId, contactGroupName };
}

async function writeAudit(
  client,
  {
    actorUserId = null,
    subjectUserId,
    action,
    targetType = "token",
    targetId,
    channel = null,
    workspaceId = null,
    dedupeThreshold = null,
    metadata = {},
  },
) {
  if (dedupeThreshold !== null) {
    return client.query(
      `INSERT INTO audit_events (actor_user_id, subject_user_id, action, target_type, target_id, channel, metadata, workspace_id)
       SELECT $1::integer,$2::integer,$3::varchar(64),$4::varchar(64),
              $5::integer,$6::varchar(16),$7::jsonb,$8::uuid
        WHERE NOT EXISTS (
          SELECT 1
            FROM audit_events
           WHERE action = $3::varchar(64)
             AND target_type = $4::varchar(64)
             AND target_id = $5::integer
             AND metadata->>'threshold' = $9
        )`,
      [
        actorUserId,
        subjectUserId,
        action,
        targetType,
        targetId,
        channel,
        metadata,
        workspaceId,
        String(dedupeThreshold),
      ],
    );
  }
  await client.query(
    `INSERT INTO audit_events (actor_user_id, subject_user_id, action, target_type, target_id, channel, metadata, workspace_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      actorUserId,
      subjectUserId,
      action,
      targetType,
      targetId,
      channel,
      metadata,
      workspaceId,
    ],
  );
}

// Graceful shutdown handler
let isShuttingDown = false;
const shutdown = async (signal) => {
  if (isShuttingDown) return;
  isShuttingDown = true;
  logger.info(
    JSON.stringify({
      level: "INFO",
      message: "queue-manager-shutdown",
      signal,
    }),
  );
  try {
    await pool.end();
  } catch (err) {
    logger.error(
      JSON.stringify({
        level: "ERROR",
        message: "queue-manager-shutdown-error",
        error: err.message,
      }),
    );
  }
  process.exit(0);
};

export async function queueDiscoveryJob({ closePool = true } = {}) {
  const startedAt = Date.now();
  let scanned = 0,
    queued = 0,
    updated = 0,
    skipped = 0;

  await withClient(async (client) => {
    // Get all tokens with their workspace-scoped settings
    const tokensRes = await client.query(
      `SELECT 
         t.id AS token_id,
         t.user_id,
         t.created_by,
         t.created_at,
         t.imported_at,
         t.name AS token_name,
         COALESCE(t.workspace_id, wf.id, wj.id) AS workspace_id,
         COALESCE(w.name, wf.name, wj.name) AS workspace_name,
         t.expiration::date AS expiration,
         COALESCE(assigned_groups.assigned_ids, ARRAY[]::text[]) AS assigned_ids,
         COALESCE(w.created_by, wf.created_by, wj.created_by, t.user_id) AS owner_user_id,
         u.email AS owner_email,
         COALESCE(ws.alert_thresholds, wsf.alert_thresholds, wjj.alert_thresholds) AS alert_thresholds,
         COALESCE(ws.webhook_urls, wsf.webhook_urls, wjj.webhook_urls) AS webhook_urls,
         COALESCE(ws.contact_groups, wsf.contact_groups, wjj.contact_groups) AS contact_groups,
         COALESCE(ws.default_contact_group_id, wsf.default_contact_group_id, wjj.default_contact_group_id) AS default_contact_group_id,
         COALESCE(ws.email_alerts_enabled, wsf.email_alerts_enabled, wjj.email_alerts_enabled) AS ws_email_alerts_enabled,
         COALESCE(ws.webhooks_alerts_enabled, wsf.webhooks_alerts_enabled, wjj.webhooks_alerts_enabled, FALSE) AS webhooks_alerts_enabled,
         COALESCE(ws.delivery_window_start, wsf.delivery_window_start, wjj.delivery_window_start) AS delivery_window_start,
         COALESCE(ws.delivery_window_end, wsf.delivery_window_end, wjj.delivery_window_end) AS delivery_window_end,
         COALESCE(ws.delivery_window_tz, wsf.delivery_window_tz, wjj.delivery_window_tz) AS delivery_window_tz,
         t.cert_lifecycle_status
       FROM tokens t
       LEFT JOIN workspaces w ON w.id = t.workspace_id
       LEFT JOIN LATERAL (
         SELECT w2.*
         FROM workspaces w2
         WHERE w2.created_by = t.user_id
         ORDER BY w2.created_at ASC
         LIMIT 1
       ) wf ON TRUE
       LEFT JOIN LATERAL (
         SELECT w3.*
         FROM workspaces w3
         JOIN workspace_memberships wm3 ON wm3.workspace_id = w3.id AND wm3.user_id = t.user_id
         WHERE wm3.role IN ('admin','workspace_manager')
         ORDER BY w3.created_at ASC
         LIMIT 1
       ) wj ON TRUE
       LEFT JOIN workspace_settings ws ON ws.workspace_id = w.id
       LEFT JOIN workspace_settings wsf ON wsf.workspace_id = wf.id
       LEFT JOIN workspace_settings wjj ON wjj.workspace_id = wj.id
       LEFT JOIN users u ON u.id = COALESCE(w.created_by, wf.created_by, wj.created_by, t.user_id)
       LEFT JOIN LATERAL (
         SELECT COALESCE(array_agg(tcg.contact_group_id), ARRAY[]::text[]) AS assigned_ids
         FROM token_contact_groups tcg
         WHERE tcg.token_id = t.id AND tcg.workspace_id = t.workspace_id
       ) assigned_groups ON TRUE
       WHERE t.expiration IS NOT NULL
         AND (t.source_dimensions->>'kvDeadline') IS DISTINCT FROM 'needed'`,
    );
    const tokens = tokensRes.rows;
    const alertable = tokens.filter(
      (t) => !shouldSkipRetiredCertificateAlert(t.cert_lifecycle_status),
    );
    const alertSources = [
      ...alertable,
      ...(await loadOtherAlertSources(client)),
    ];
    const unreachableGroups = await loadUnreachableGroups(client, alertSources);
    await syncContactGroupWarnings(client, alertSources, unreachableGroups);

    // Helper: current UTC day string, overridable for tests
    const getUtcDayString = () => {
      const override = process.env.ALERT_TEST_UTC_DAY;
      if (override && /^\d{4}-\d{2}-\d{2}$/.test(override)) return override;
      const now = new Date();
      const y = now.getUTCFullYear();
      const m = String(now.getUTCMonth() + 1).padStart(2, "0");
      const d = String(now.getUTCDate()).padStart(2, "0");
      return `${y}-${m}-${d}`;
    };

    for (const t of tokens) {
      scanned++;
      if (
        shouldSkipRetiredCertificateAlert(t.cert_lifecycle_status)
      ) {
        skipped++;
        logger.info(
          JSON.stringify({
            level: "INFO",
            message: "skipping-retired-certificate-alert",
            token_id: t.token_id,
            token_name: t.token_name,
            cert_lifecycle_status: t.cert_lifecycle_status,
          }),
        );
        continue;
      }
      const days = computeDaysLeft(t.expiration);

      let workspaceThresholds = DEFAULT_THRESHOLDS;
      try {
        if (Array.isArray(t.alert_thresholds)) {
          workspaceThresholds = t.alert_thresholds.filter((n) =>
            Number.isFinite(n),
          );
        }
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }

      const assignedIds = assignedIdsFromRow(t.assigned_ids);
      const resolvedGroups = resolveContactGroupsForAsset({
        contactGroups: t.contact_groups,
        assignedIds,
        defaultContactGroupId: t.default_contact_group_id,
        unreachableGroups: unreachableGroups.get(String(t.workspace_id)),
      });
      const { contactGroupId, contactGroupName } = contactGroupAuditFields(
        assignedIds,
        resolvedGroups,
        t.contact_groups,
      );

      const unionThresholds = unionEffectiveThresholds(
        resolvedGroups,
        workspaceThresholds,
      );
      // Empty membership still uses workspace thresholds so the existing
      // NO_ELIGIBLE_CHANNEL path can fire once a window is reached.
      const thresholdResult = findThresholdWindow(
        days,
        unionThresholds.length > 0 ? unionThresholds : workspaceThresholds,
      );
      if (!thresholdResult) {
        continue; // No threshold reached
      }
      const { thresholdReached, negativeWindow } = thresholdResult;

      // For imported tokens, we avoid "catch-up" alerts for thresholds already passed before the import.
      if (
        isStaleImportThreshold(
          t.imported_at,
          t.expiration,
          thresholdReached,
          negativeWindow,
        )
      ) {
        skipped++;
        logger.info(
          JSON.stringify({
            level: "INFO",
            message: "skipping-stale-import-alert",
            token_id: t.token_id,
            token_name: t.token_name,
            threshold: thresholdReached,
            type: negativeWindow ? "post-expiration" : "pre-expiration",
          }),
        );
        continue;
      }

      // Calculate due date (UTC day for current threshold); allow test override
      const dayStr = getUtcDayString();
      const dueDate = new Date(`${dayStr}T00:00:00.000Z`);

      // Generate alert key per threshold window ONLY (no daily suffix) so it triggers once per window
      const alertKey = negativeWindow
        ? `token_expiry:${t.token_id}:negwin:${thresholdReached}`
        : `token_expiry:${t.token_id}:poswin:${thresholdReached}`;

      const eligibleGroups = unionGroupsForThresholdWindow(
        resolvedGroups,
        workspaceThresholds,
        thresholdReached,
      );
      const channels = channelsFromGroups(eligibleGroups, {
        emailEnabled: t.ws_email_alerts_enabled !== false,
        webhookUrls: t.webhook_urls,
      });

      // Check if alert already exists for this window
      const existingRes = await client.query(
        "SELECT id, status, channels FROM alert_queue WHERE alert_key = $1",
        [alertKey],
      );

      if (existingRes.rows.length > 0) {
        const existing = existingRes.rows[0];
        // Update channels if they changed (added webhooks, contacts, etc.)
        if (
          existing.status === "pending"
          || existing.status === "failed"
          || existing.status === "partial"
        ) {
          // Preserve a versioned delivery ledger. A legacy array stays an array
          // and still means "channels left to try", so a success is not added back.
          const reconciled = recipientVerification.reconcileDeliveryChannels(
            storedChannelsInput(existing.channels),
            channels,
          );
          if (!reconciled.changed) {
            skipped++;
          } else {
            const write = await client.query(
              `UPDATE alert_queue
                 SET channels = $1, updated_at = NOW()
               WHERE id = $2
                 AND status = ANY($3::text[])
                 AND delivery_claim_id IS NULL
                 AND channels = $4`,
              [
                JSON.stringify(reconciled.channels),
                existing.id,
                ["pending", "failed", "partial"],
                JSON.stringify(existing.channels),
              ],
            );
            if (write.rowCount === 0) {
              skipped++;
            } else {
              try {
                await writeAudit(client, {
                  subjectUserId: t.user_id,
                  action: "ALERT_CHANNELS_UPDATED",
                  targetId: t.token_id,
                  workspaceId: t.workspace_id,
                  metadata: {
                    alert_id: existing.id,
                    alert_key: alertKey,
                    alertKey,
                    from: existing.channels,
                    to: reconciled.channels,
                    workspace_name: t.workspace_name,
                    token_name: t.token_name,
                    contact_group_id: contactGroupId,
                    contact_group_name: contactGroupName,
                  },
                });
              } catch (_err) {
                logger.debug("Non-critical operation failed", {
                  error: _err.message,
                });
              }
              updated++;
            }
          }
        } else if (
          existing.status === "blocked" &&
          channels.length > 0 &&
          defaultGroupTookOver({
            contactGroups: t.contact_groups,
            assignedIds,
            resolvedGroups,
          }) &&
          (await retryBlockedAlertWithDefaultGroup(
            client,
            existing.id,
            channels,
          ))
        ) {
          updated++;
          await writeAudit(client, {
            subjectUserId: t.user_id,
            action: "ALERT_CHANNELS_UPDATED",
            targetId: t.token_id,
            workspaceId: t.workspace_id,
            metadata: {
              alert_id: existing.id,
              alert_key: alertKey,
              alertKey,
              from: existing.channels,
              to: channels,
              workspace_name: t.workspace_name,
              token_name: t.token_name,
              contact_group_id: contactGroupId,
              contact_group_name: contactGroupName,
            },
          });
        } else if (existing.status === "sent") {
          // Alert was already sent successfully - skip to prevent duplicates
          skipped++;
          logger.info(`Skipping already sent alert: ${alertKey}`);
        } else {
          skipped++; // Already sent or limit exceeded
        }
        continue;
      }

      // Backward-compat & dedupe: if any alert exists for this token/threshold that was already sent,
      // skip creating a new one regardless of due_date or legacy key format (ensures once per threshold window).
      if (existingRes.rows.length === 0) {
        const alreadySentRes = await client.query(
          `SELECT id FROM alert_queue WHERE token_id = $1 AND threshold_days = $2 AND status = 'sent'
             AND alert_key LIKE 'token_expiry:%'
             AND alert_key NOT LIKE '%:previous_expiration:%' LIMIT 1`,
          [t.token_id, thresholdReached],
        );
        if (alreadySentRes.rows.length > 0) {
          skipped++;
          logger.info(
            `Skipping already-sent window due to existing sent alert: token ${t.token_id}, threshold ${thresholdReached}`,
          );
          continue;
        }
      }

      // Do not queue if no channels are eligible
      if (!Array.isArray(channels) || channels.length === 0) {
        skipped++;
        // Persist this transition once per token/threshold. Discovery runs
        // frequently, so an unconditional audit would create fake activity.
        try {
          await writeAudit(client, {
            subjectUserId: t.user_id,
            action: "ALERT_NOT_QUEUED_NO_CHANNEL",
            targetId: t.token_id,
            workspaceId: t.workspace_id,
            dedupeThreshold: thresholdReached,
            metadata: {
              reason: "NO_ELIGIBLE_CHANNEL",
              threshold: thresholdReached,
              alert_id: null,
              alert_key: alertKey,
              workspace_name: t.workspace_name,
              token_name: t.token_name,
              contact_group_id: contactGroupId,
              contact_group_name: contactGroupName,
            },
          });
        } catch (_err) {
          logger.debug("Non-critical operation failed", {
            error: _err.message,
          });
        }
        continue;
      }

      // Insert new alert into queue
      // Resolve owner for alert context: subscription owner (workspace.created_by) -> token creator -> legacy token user
      const ownerUserId = t.owner_user_id || t.created_by || t.user_id;
      const queuedAlert = await client.query(
        `WITH live_token AS MATERIALIZED (
           SELECT id FROM tokens WHERE id=$2 AND expiration=$7::date
             AND (cert_lifecycle_status IS NULL OR cert_lifecycle_status NOT IN ('revoked','decommissioned'))
           FOR SHARE
         )
         INSERT INTO alert_queue (user_id, token_id, alert_key, threshold_days, due_date, channels, status)
         SELECT $1,$2,$3,$4,$5,$6,'pending' FROM live_token
         ON CONFLICT (alert_key) DO NOTHING RETURNING id`,
        [
          ownerUserId,
          t.token_id,
          alertKey,
          thresholdReached,
          dueDate.toISOString().slice(0, 10),
          JSON.stringify(channels),
          alertEligibility.formatCalendarDay(t.expiration),
        ],
      );

      if (!queuedAlert.rows.length) {
        skipped++;
        continue;
      }

      queued++;
      await writeAudit(client, {
        subjectUserId: ownerUserId,
        action: "ALERT_QUEUED",
        targetId: t.token_id,
        workspaceId: t.workspace_id,
        metadata: {
          daysUntil: days,
          threshold: thresholdReached,
          alert_id: queuedAlert.rows?.[0]?.id ?? null,
          alert_key: alertKey,
          dueDate: dueDate.toISOString().slice(0, 10),
          workspace_name: t.workspace_name,
          token_name: t.token_name,
          contact_group_id: contactGroupId,
          contact_group_name: contactGroupName,
        },
      });
    }
  });

  const durationMs = Date.now() - startedAt;
  logger.info(
    JSON.stringify({
      timestamp: new Date().toISOString(),
      level: "INFO",
      message: "alert-queue-discovery-finished",
      scanned,
      queued,
      updated,
      skipped,
      durationMs,
    }),
  );

  // Best-effort gauges for current depths
  try {
    await withClient(async (client) => {
      const pending = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE status='pending'`,
      );
      const failedQ = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE status='failed'`,
      );
      const blocked = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE status='blocked'`,
      );
      gQueueDepth.labels("pending").set(pending.rows[0].c || 0);
      gQueueDepth.labels("failed").set(failedQ.rows[0].c || 0);
      gQueueDepth.labels("blocked").set(blocked.rows[0].c || 0);
      const dueNow = await client.query(
        `SELECT COUNT(*)::int AS c FROM alert_queue WHERE (status IS NULL OR status IN ('pending','failed')) AND due_date <= CURRENT_DATE AND (next_attempt_at IS NULL OR next_attempt_at <= NOW())`,
      );
      gQueueDueNow.set(dueNow.rows[0].c || 0);
      gRunnerUp.labels("queue-manager").set(1);
    });
  } catch (_err) {
    logger.warn("DB operation failed", { error: _err.message });
  }

  try {
    await pushMetrics("queue-manager");
  } catch (_err) {
    logger.warn("DB operation failed", { error: _err.message });
  }

  // Only close pool for one-shot execution. Long-running runners keep it open.
  if (closePool && !isShuttingDown) {
    try {
      await pool.end();
    } catch (err) {
      logger.error(
        JSON.stringify({
          level: "ERROR",
          message: "queue-manager-pool-end-error",
          error: err.message,
        }),
      );
    }
  }
}

// Run queue discovery if this file is executed directly
if (isNodeEntrypoint(import.meta.url)) {
  warnIfNodeUseEnvProxyUnsupported();
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  queueDiscoveryJob().catch(async (e) => {
    logger.error(
      JSON.stringify({
        level: "ERROR",
        message: "queue-discovery-error",
        error: e.message,
        stack: e.stack,
      }),
    );
    try {
      if (!isShuttingDown) {
        await pool.end();
      }
    } catch (err) {
      logger.error(
        JSON.stringify({
          level: "ERROR",
          message: "queue-discovery-error-cleanup-failed",
          error: err.message,
        }),
      );
    }
    process.exit(1);
  });
}
