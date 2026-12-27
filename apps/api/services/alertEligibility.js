"use strict";

const { pool } = require("../db/database");
const {
  evaluateAlertEligibility,
  resolvedTokenWorkspaceSql,
} = require("@tokentimer/alert-eligibility");
const { logger } = require("../utils/logger");
const {
  unreachableContactGroups,
  expiryTemplate,
} = require("../../../packages/recipient-verification/groupReach");
const { safeAlertErrorMessage } = require("./alertErrorRedaction");
const { discardedAlertReason } = require("./alertDeliveryDisposition");
const { planAllowsWebhooks } = require("./planLimits");
const {
  resolveContactGroupsForAsset,
  unionEffectiveThresholds,
  unionContactIds,
  getWebhookNames,
} = require("../src/shared/contactGroups");

const DEFAULT_THRESHOLDS = (process.env.ALERT_THRESHOLDS || "30,14,7,1,0")
  .split(",")
  .map((value) => Number.parseInt(value.trim(), 10))
  .filter((value) => Number.isFinite(value));

function parseChannels(value) {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (trimmed && !trimmed.startsWith("[") && !trimmed.startsWith("{")) {
      return trimmed.split(/[,\s]+/).map((channel) => channel.trim()).filter(Boolean);
    }
  }
  const recipientVerification = require("../../../packages/recipient-verification");
  return recipientVerification.publicDeliveryChannels(value).map((row) => row.channel);
}

function deliveryReason(row) {
  if (!row.alert_id) return null;
  const status = String(row.alert_status || "").toLowerCase();
  const error = String(row.alert_error_message || "");
  const discardedReason = discardedAlertReason(status, error);
  if (discardedReason) return discardedReason;
  if (status === "sent" && row.alert_success_evidence === false) {
    return "delivery_unverified";
  }
  if (error === "OUT_OF_WINDOW") return "delivery_window";
  if (status === "limit_exceeded" || /PLAN_LIMIT/i.test(error)) {
    return "monthly_plan_limit";
  }
  if (status === "blocked" && /MAX_ATTEMPTS/i.test(error)) {
    return "max_attempts";
  }
  if (
    row.next_attempt_at &&
    ["pending", "failed", "partial"].includes(status)
  ) {
    return "retry_scheduled";
  }
  return null;
}

function buildDeliveryState(row) {
  if (!row.alert_id) return null;
  const reason = deliveryReason(row);
  const latestAttempt = row.delivery_attempt_id
    ? {
        id: row.delivery_attempt_id,
        channel: row.delivery_attempt_channel,
        status: row.delivery_attempt_status,
        attempted_at: row.delivery_attempt_at,
        error_message: safeAlertErrorMessage(row.delivery_attempt_error),
      }
    : row.last_attempt
      ? {
          id: null,
          channel: null,
          status: row.alert_status,
          attempted_at: row.last_attempt,
          error_message: safeAlertErrorMessage(row.alert_error_message),
        }
      : null;

  return {
    alert_id: row.alert_id,
    status: ["retired_certificate", "endpoint_recovered", "alert_discarded"].includes(reason)
      ? "discarded"
      : reason === "delivery_unverified"
        ? "sent_unverified"
        : row.alert_status,
    reason,
    threshold_days: row.alert_threshold_days,
    due_date: row.alert_due_date,
    channels: parseChannels(row.alert_channels),
    attempts: row.alert_attempts,
    attempts_email: row.alert_attempts_email,
    attempts_webhooks: row.alert_attempts_webhooks,
    attempts_whatsapp: row.alert_attempts_whatsapp,
    error_message: safeAlertErrorMessage(row.alert_error_message),
    created_at: row.alert_created_at,
    updated_at: row.alert_updated_at,
    last_attempt_at: row.last_attempt || null,
    next_attempt_at: row.next_attempt_at || null,
    latest_attempt: latestAttempt,
  };
}

function parseJsonArray(value) {
  if (Array.isArray(value)) return value;
  if (typeof value !== "string") return [];
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch (_) {
    return [];
  }
}

function assignedIdsFromRow(value) {
  return Array.isArray(value) ? value : [];
}

function workspaceThresholdsFromRow(row) {
  if (Array.isArray(row.alert_thresholds)) {
    return row.alert_thresholds.filter((n) => Number.isFinite(n));
  }
  return DEFAULT_THRESHOLDS;
}

function unionWebhookNames(groups) {
  const names = [];
  const seen = new Set();
  for (const group of Array.isArray(groups) ? groups : []) {
    for (const name of getWebhookNames(group)) {
      if (!name || seen.has(name)) continue;
      seen.add(name);
      names.push(name);
    }
  }
  return names;
}

/**
 * Join-table ids are the membership source of truth. Empty assigned set
 * means workspace default; do not consult the singular column.
 * evaluateAlertEligibility still resolves one group, so fold assigned
 * groups into a synthetic group with unioned thresholds and channels.
 */
function toUnionedEligibilityAsset(row, unreachableGroups = new Map()) {
  const contactGroups = parseJsonArray(row.contact_groups);
  const assignedIds = assignedIdsFromRow(row.assigned_ids);
  const routing = {
    contactGroups,
    assignedIds,
    defaultContactGroupId: row.default_contact_group_id,
  };
  const resolvedGroups = resolveContactGroupsForAsset({
    ...routing,
    unreachableGroups,
  });

  if (resolvedGroups.length === 0) {
    return {
      ...row,
      contact_groups: contactGroups,
      contact_group_id: null,
    };
  }

  // The asset's own groups, before the workspace default takes over.
  const ownGroups = resolveContactGroupsForAsset(routing);
  const reasonOf = (group) => unreachableGroups.get(String(group.id));
  // An intentional email pause only explains the whole outage if every
  // affected group is email-only. Group ID order must not change the status.
  const blockedGroup = (groups) => groups.every(reasonOf)
    ? groups.find((group) => reasonOf(group) !== "email_disabled") || groups[0]
    : null;
  const unreachable = blockedGroup(ownGroups);
  const blocked = blockedGroup(resolvedGroups);

  const primary = resolvedGroups[0];
  const syntheticGroup = {
    id: primary.id,
    name: primary.name,
    thresholds: unionEffectiveThresholds(
      resolvedGroups,
      workspaceThresholdsFromRow(row),
    ),
    email_contact_ids: unionContactIds(resolvedGroups, "email_contact_ids"),
    whatsapp_contact_ids: unionContactIds(
      resolvedGroups,
      "whatsapp_contact_ids",
    ),
    webhook_names: unionWebhookNames(resolvedGroups),
  };

  return {
    ...row,
    contact_groups: [syntheticGroup],
    contact_group_id: primary.id,
    unreachable_reason: blocked ? reasonOf(blocked) : null,
    unreachable_contact_group: unreachable && {
      id: unreachable.id,
      name: unreachable.name || null,
      reason: reasonOf(unreachable),
    },
  };
}

/**
 * Contact groups that cannot alert anybody now, by workspace, for the rows of
 * one request.
 */
async function unreachableGroupsByWorkspace(queryable, rows, referenceDate) {
  const keyOf = (row) =>
    `${row.settings_workspace_id}:${expiryTemplate(row.expiration, referenceDate)}`;
  const workspaces = new Map();
  for (const row of rows) {
    if (!row.settings_workspace_id) continue;
    const key = keyOf(row);
    if (!workspaces.has(key)) {
      workspaces.set(key, { row, groupIds: new Set() });
    }
    const { groupIds } = workspaces.get(key);
    assignedIdsFromRow(row.assigned_ids).forEach((id) => groupIds.add(id));
    if (row.default_contact_group_id) groupIds.add(row.default_contact_group_id);
  }
  const unreachable = new Map();
  for (const [key, { row, groupIds }] of workspaces) {
    unreachable.set(
      key,
      await unreachableContactGroups(queryable, {
        workspaceId: row.settings_workspace_id,
        whatsappTemplate: expiryTemplate(row.expiration, referenceDate),
        contactGroups: parseJsonArray(row.contact_groups),
        webhookUrls: parseJsonArray(row.webhook_urls),
        groupIds: [...groupIds],
        email: row.ws_email_alerts_enabled !== false,
      }),
    );
  }
  return (row) => unreachable.get(keyOf(row));
}

// A saved webhook can outlive its entitlement. Both group selection and
// channel display must use the destinations available to this workspace.
function withAvailableWebhooks(row) {
  return planAllowsWebhooks(row.workspace_plan) ? row : { ...row, webhook_urls: [] };
}

function buildAlertState(row, referenceDate, unreachableGroups) {
  return {
    eligibility: evaluateAlertEligibility(
      toUnionedEligibilityAsset(row, unreachableGroups),
      { defaultThresholds: DEFAULT_THRESHOLDS, referenceDate },
    ),
    delivery: buildDeliveryState(row),
  };
}

function buildEligibilityOnlyState(row, referenceDate, unreachableGroups) {
  return {
    eligibility: evaluateAlertEligibility(
      toUnionedEligibilityAsset(row, unreachableGroups),
      { defaultThresholds: DEFAULT_THRESHOLDS, referenceDate },
    ),
    delivery: null,
  };
}

function normalizeTokenIds(tokenIds) {
  return [
    ...new Set(
      (Array.isArray(tokenIds) ? tokenIds : [])
        .map((id) => Number.parseInt(String(id), 10))
        .filter((id) => Number.isFinite(id)),
    ),
  ];
}

const TOKEN_SETTINGS_JOINS = `
     FROM tokens t
     LEFT JOIN workspaces w ON w.id = ${resolvedTokenWorkspaceSql("t")}
     LEFT JOIN workspace_settings ws ON ws.workspace_id = w.id
     LEFT JOIN LATERAL (
       SELECT COALESCE(array_agg(tcg.contact_group_id), ARRAY[]::text[]) AS assigned_ids
       FROM token_contact_groups tcg
       WHERE tcg.token_id = t.id AND tcg.workspace_id = w.id
     ) assigned_groups ON TRUE`;

const TOKEN_ELIGIBILITY_COLUMNS = `
       t.id AS token_id,
       t.expiration::date AS expiration,
       t.imported_at,
       t.contact_group_id,
       w.id AS settings_workspace_id,
       w.plan AS workspace_plan,
       COALESCE(assigned_groups.assigned_ids, ARRAY[]::text[]) AS assigned_ids,
       t.cert_lifecycle_status,
       ws.alert_thresholds AS alert_thresholds,
       ws.webhook_urls AS webhook_urls,
       ws.contact_groups AS contact_groups,
       ws.default_contact_group_id AS default_contact_group_id,
       ws.email_alerts_enabled AS ws_email_alerts_enabled`;

async function loadAlertStates(tokenIds, { queryable = pool, referenceDate } = {}) {
  const ids = normalizeTokenIds(tokenIds);
  if (ids.length === 0) return new Map();

  // Match queue API date/instant projections, including legacy timestamp columns.
  const result = await queryable.query(
    `SELECT
       ${TOKEN_ELIGIBILITY_COLUMNS},
       aq.id AS alert_id,
       aq.threshold_days AS alert_threshold_days,
       to_char(aq.due_date, 'YYYY-MM-DD') AS alert_due_date,
       aq.status AS alert_status,
       aq.channels AS alert_channels,
       aq.attempts AS alert_attempts,
       aq.attempts_email AS alert_attempts_email,
       aq.attempts_webhooks AS alert_attempts_webhooks,
       aq.attempts_whatsapp AS alert_attempts_whatsapp,
       aq.error_message AS alert_error_message,
       aq.created_at::timestamptz AS alert_created_at,
       aq.updated_at::timestamptz AS alert_updated_at,
       aq.last_attempt::timestamptz AS last_attempt,
       aq.next_attempt_at::timestamptz AS next_attempt_at,
       CASE WHEN aq.status = 'sent' THEN
         EXISTS (
           SELECT 1 FROM alert_delivery_log success
            WHERE success.alert_queue_id = aq.id AND success.status = 'success'
         ) OR EXISTS (
           SELECT 1 FROM audit_events sent_audit
            WHERE sent_audit.action = 'ALERT_SENT'
              AND sent_audit.target_type = 'token'
              AND sent_audit.target_id = t.id
              AND (sent_audit.metadata->>'alert_id' = aq.id::text
                   OR (sent_audit.metadata->>'alert_id' IS NULL
                       AND sent_audit.metadata->>'alert_key' = aq.alert_key))
              AND sent_audit.occurred_at >= aq.created_at
         )
       ELSE FALSE END AS alert_success_evidence,
       attempt.id AS delivery_attempt_id,
       attempt.channel AS delivery_attempt_channel,
       attempt.status AS delivery_attempt_status,
       attempt.sent_at::timestamptz AS delivery_attempt_at,
       attempt.error_message AS delivery_attempt_error
     ${TOKEN_SETTINGS_JOINS}
     LEFT JOIN LATERAL (
       SELECT aq1.*
       FROM alert_queue aq1
       WHERE aq1.token_id = t.id
         AND aq1.alert_key LIKE 'token_expiry:%'
         AND aq1.alert_key NOT LIKE '%:previous_expiration:%'
       ORDER BY aq1.created_at DESC, aq1.id DESC
       LIMIT 1
     ) aq ON TRUE
     LEFT JOIN LATERAL (
       SELECT log.id, log.channel, log.status, log.sent_at, log.error_message
       FROM alert_delivery_log log
       WHERE log.alert_queue_id = aq.id
       ORDER BY log.sent_at DESC, log.id DESC
       LIMIT 1
     ) attempt ON TRUE
     WHERE t.id = ANY($1::int[])`,
    [ids],
  );

  const rows = result.rows.map(withAvailableWebhooks);
  const unreachableFor = await unreachableGroupsByWorkspace(queryable, rows, referenceDate);
  return new Map(
    rows.map((row) => [
      String(row.token_id),
      buildAlertState(row, referenceDate, unreachableFor(row)),
    ]),
  );
}

async function loadEligibilityOnlyStates(
  tokenIds,
  { queryable = pool, referenceDate } = {},
) {
  const ids = normalizeTokenIds(tokenIds);
  if (ids.length === 0) return new Map();

  const result = await queryable.query(
    `SELECT
       ${TOKEN_ELIGIBILITY_COLUMNS}
     ${TOKEN_SETTINGS_JOINS}
     WHERE t.id = ANY($1::int[])`,
    [ids],
  );

  const rows = result.rows.map(withAvailableWebhooks);
  const unreachableFor = await unreachableGroupsByWorkspace(queryable, rows, referenceDate);
  return new Map(
    rows.map((row) => [
      String(row.token_id),
      buildEligibilityOnlyState(row, referenceDate, unreachableFor(row)),
    ]),
  );
}

async function enrichTokensWithAlertState(tokens, options = {}) {
  const source = Array.isArray(tokens) ? tokens : [];
  const states = await loadAlertStates(
    source.map((token) => token.id),
    options,
  );
  return source.map((token) => ({
    ...token,
    alert_state: states.get(String(token.id)) || null,
  }));
}

async function enrichTokenWithAlertState(token, options = {}) {
  if (!token) return token;
  const [enriched] = await enrichTokensWithAlertState([token], options);
  return enriched;
}

async function enrichTokenWithAlertStateBestEffort(token, options = {}) {
  if (!token) return token;
  try {
    return await enrichTokenWithAlertState(token, options);
  } catch (err) {
    logger.warn("Alert state enrichment failed after successful mutation", {
      error: err.message,
      tokenId: token.id,
    });
    return { ...token, alert_state: null };
  }
}

async function countWorkspaceAlertEligibility(
  workspaceId,
  { queryable = pool, referenceDate } = {},
) {
  const result = await queryable.query(
    "SELECT id FROM tokens WHERE workspace_id = $1 ORDER BY id",
    [workspaceId],
  );
  const states = await loadEligibilityOnlyStates(
    result.rows.map((row) => row.id),
    { queryable, referenceDate },
  );
  const counts = { outside_threshold: 0, due: 0, blocked: 0, suppressed: 0 };
  for (const state of states.values()) {
    const status = state.eligibility?.status;
    if (Object.hasOwn(counts, status)) counts[status]++;
  }
  return { total: result.rows.length, counts };
}

module.exports = {
  buildAlertState,
  buildDeliveryState,
  loadAlertStates,
  loadEligibilityOnlyStates,
  enrichTokensWithAlertState,
  enrichTokenWithAlertState,
  enrichTokenWithAlertStateBestEffort,
  countWorkspaceAlertEligibility,
};
