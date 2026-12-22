"use strict";

/**
 * Which managed certificates nobody would warn about, or that will not renew,
 * and why.
 *
 * The same SQL predicates drive the counts and the certificate list filters, so
 * a count can never disagree with the list it opens. Rows are read under the
 * aliases mc (managed_certificates), cp (certificate_profiles) and period (the
 * open management period).
 */

const { pool } = require("../../db/database");
const {
  dedupeNormalizedDestinations,
  getWebhookNames,
  hasEmailContacts,
  hasWebhookNames,
} = require("../../src/shared/contactGroups");
const {
  AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST,
  AUTO_RENEW_DISABLED_PROFILE_STATUS_SQL_LIST,
} = require("./inventory");

const COVERAGE_GAPS = Object.freeze({
  NO_FAILURE_ALERTS: "no_failure_alerts",
  NO_RENEWAL_PROFILE: "no_renewal_profile",
  RENEWAL_DISABLED: "renewal_disabled",
  KEY_NOT_AGENT_DEPLOYABLE: "key_not_agent_deployable",
});

/** Certificate list parameter that selects exactly the certificates in a gap. */
const COVERAGE_FILTERS = Object.freeze({
  [COVERAGE_GAPS.NO_FAILURE_ALERTS]: "noFailureAlerts",
  [COVERAGE_GAPS.NO_RENEWAL_PROFILE]: "noRenewalProfile",
  [COVERAGE_GAPS.RENEWAL_DISABLED]: "renewalDisabled",
  [COVERAGE_GAPS.KEY_NOT_AGENT_DEPLOYABLE]: "keyNotAgentDeployable",
});

const NO_RENEWAL_PROFILE_SQL = "mc.profile_id IS NULL";

// Same two causes as classifyRenewalBlock in renewalProfileAdmin.js.
const RENEWAL_DISABLED_SQL = `(mc.profile_id IS NOT NULL AND (
  LOWER(COALESCE(cp.status, '')) IN (${AUTO_RENEW_DISABLED_PROFILE_STATUS_SQL_LIST})
  OR period.automation_enabled IS NOT TRUE))`;

// Same rule as isAgentRenewableKeyMode in jobs.js: a vault-managed key renews
// only when its profile publishes to a destination.
const KEY_NOT_AGENT_DEPLOYABLE_SQL = `(
  COALESCE(mc.key_mode, '') NOT IN (${AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST})
  AND NOT (COALESCE(mc.key_mode, '') = 'vault-managed'
    AND COALESCE(jsonb_typeof(cp.public_metadata->'renewalProfile'->'publicationDestination'), 'null') <> 'null'))`;

/**
 * Contact groups through which a renewal failure can leave the workspace.
 * Mirrors unionSingleShotChannels in renewalFailureAlerts.js: email and
 * webhooks only, because WhatsApp has no template for this alert.
 */
async function loadFailureAlertRouting({ db = pool, workspaceId }) {
  const { rows } = await db.query(
    `SELECT s.email_alerts_enabled, s.contact_groups, s.default_contact_group_id, s.webhook_urls,
            EXISTS (SELECT 1 FROM workspace_memberships m
              WHERE m.workspace_id = w.id AND m.role = 'admin') AS has_recipient
       FROM workspaces w
       LEFT JOIN workspace_settings s ON s.workspace_id = w.id
      WHERE w.id = $1`,
    [workspaceId],
  );
  const settings = rows[0] || {};
  const groups = (Array.isArray(settings.contact_groups) ? settings.contact_groups : [])
    .filter((group) => group && group.id !== undefined && group.id !== null);
  const savedWebhooks = new Set(
    (Array.isArray(settings.webhook_urls) ? settings.webhook_urls : [])
      .map((webhook) => String(webhook?.name || "").trim())
      .filter(Boolean),
  );
  const reaches = (group) =>
    (settings.email_alerts_enabled !== false && hasEmailContacts(group)) ||
    (Boolean(hasWebhookNames(group)) &&
      dedupeNormalizedDestinations(getWebhookNames(group)).some((name) => savedWebhooks.has(name)));
  const knownGroupIds = [...new Set(groups.map((group) => String(group.id)))];
  const reachingGroupIds = knownGroupIds.filter((id) =>
    reaches(groups.find((group) => String(group.id) === id)),
  );
  const defaultId = String(settings.default_contact_group_id || "").trim();
  return {
    hasRecipient: settings.has_recipient === true,
    knownGroupIds,
    reachingGroupIds,
    defaultReaches: Boolean(defaultId) && reachingGroupIds.includes(defaultId),
  };
}

/**
 * SQL expression naming why a renewal failure would alert nobody, or NULL when
 * it would. Appends its parameters to `params`.
 */
function failureAlertGapSql(routing, params) {
  const known = `$${params.push(routing.knownGroupIds)}::text[]`;
  const reaching = `$${params.push(routing.reachingGroupIds)}::text[]`;
  const fallback = `$${params.push(routing.defaultReaches)}::boolean`;
  const recipient = `$${params.push(routing.hasRecipient)}::boolean`;
  const assigned = (list) => `EXISTS (
    SELECT 1 FROM token_contact_groups membership
     WHERE membership.workspace_id = mc.workspace_id AND membership.token_id = mc.token_id
       AND btrim(membership.contact_group_id) = ANY(${list}))`;
  return `CASE
    WHEN mc.token_id IS NULL THEN 'no_linked_asset'
    WHEN NOT ${recipient} THEN 'no_recipient'
    WHEN ${assigned(reaching)} THEN NULL
    WHEN ${fallback} AND NOT ${assigned(known)} THEN NULL
    ELSE 'no_channel' END`;
}

const FAILURE_ALERT_GAP_REASONS = Object.freeze({
  no_linked_asset: "Not linked to an asset",
  no_recipient: "No workspace admin to notify",
  no_channel: "No email or webhook in its contact groups",
});

const COVERAGE_ROWS_SQL = `FROM managed_certificates mc
    JOIN certops_management_periods period
      ON period.workspace_id = mc.workspace_id AND period.managed_certificate_id = mc.id
     AND period.ended_at IS NULL
    LEFT JOIN certificate_profiles cp
      ON cp.workspace_id = mc.workspace_id AND cp.id = mc.profile_id`;

/**
 * Subquery of the managed certificate ids matching the requested coverage
 * filters, or null when none was requested. `filters` holds true, false or
 * null per list parameter. Appends to `params`, whose first entry must be the
 * workspace id.
 */
async function renewalCoverageSelection({ db = pool, workspaceId, params, filters }) {
  const requested = Object.entries(filters).filter(([, wanted]) => wanted !== null);
  if (requested.length === 0) return null;
  const conditions = [];
  for (const [field, wanted] of requested) {
    let predicate;
    if (field === "noRenewalProfile") predicate = NO_RENEWAL_PROFILE_SQL;
    else if (field === "renewalDisabled") predicate = RENEWAL_DISABLED_SQL;
    else if (field === "keyNotAgentDeployable") predicate = KEY_NOT_AGENT_DEPLOYABLE_SQL;
    else if (field === "noFailureAlerts") {
      const routing = await loadFailureAlertRouting({ db, workspaceId });
      predicate = `((${failureAlertGapSql(routing, params)}) IS NOT NULL)`;
    } else throw new Error(`Unknown coverage filter ${field}`);
    conditions.push(wanted ? predicate : `NOT ${predicate.startsWith("(") ? predicate : `(${predicate})`}`);
  }
  return `SELECT mc.id ${COVERAGE_ROWS_SQL} WHERE mc.workspace_id = $1 AND ${conditions.join(" AND ")}`;
}

/** Why a renewal failure would alert nobody, for the certificates that have a gap. */
async function failureAlertGaps({ db = pool, workspaceId, certificateIds }) {
  const ids = [...new Set((certificateIds || []).filter(Boolean).map(String))];
  if (ids.length === 0) return new Map();
  const params = [workspaceId, ids];
  const gap = failureAlertGapSql(await loadFailureAlertRouting({ db, workspaceId }), params);
  const { rows } = await db.query(
    `SELECT mc.id, ${gap} AS code FROM managed_certificates mc
      WHERE mc.workspace_id = $1 AND mc.id = ANY($2::uuid[])`,
    params,
  );
  return new Map(
    rows
      .filter((row) => row.code)
      .map((row) => [String(row.id), { code: row.code, summary: FAILURE_ALERT_GAP_REASONS[row.code] }]),
  );
}

/**
 * Counts gaps over the certificates the workspace currently manages. One row
 * per certificate identity, as the certificate list shows them.
 */
async function countRenewalCoverage({ db = pool, workspaceId }) {
  const routing = await loadFailureAlertRouting({ db, workspaceId });
  const params = [workspaceId];
  const alertGap = failureAlertGapSql(routing, params);
  const { rows } = await db.query(
    `WITH managed AS (
       SELECT DISTINCT ON (COALESCE(identity.id, mc.id))
              ${alertGap} AS alert_gap,
              ${NO_RENEWAL_PROFILE_SQL} AS no_profile,
              ${RENEWAL_DISABLED_SQL} AS renewal_disabled,
              ${KEY_NOT_AGENT_DEPLOYABLE_SQL} AS key_not_deployable,
              -- The list shows an identity's own lifecycle, not its source's.
              COALESCE(identity.lifecycle_status, mc.status) AS status
         FROM certops_management_periods period
         JOIN managed_certificates mc
           ON mc.workspace_id = period.workspace_id AND mc.id = period.managed_certificate_id
         LEFT JOIN certificate_profiles cp
           ON cp.workspace_id = mc.workspace_id AND cp.id = mc.profile_id
         LEFT JOIN certops_certificate_identities identity
           ON identity.workspace_id = period.workspace_id AND identity.id = period.current_identity_id
         LEFT JOIN LATERAL (
           SELECT a.associated_at, a.id FROM certops_management_associations a
            WHERE a.workspace_id = period.workspace_id AND a.period_id = period.id
              AND a.identity_id = identity.id
            ORDER BY a.associated_at DESC, a.id DESC LIMIT 1
         ) association ON identity.id IS NOT NULL
        WHERE period.workspace_id = $1 AND period.ended_at IS NULL
          AND (association.id IS NOT NULL OR certops_normalize_fingerprint(mc.fingerprint_sha256) IS NULL)
        ORDER BY COALESCE(identity.id, mc.id), (mc.profile_id IS NOT NULL) DESC,
          association.associated_at DESC NULLS LAST, association.id DESC NULLS LAST
     )
     SELECT COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE alert_gap = 'no_linked_asset')::int AS no_linked_asset,
            COUNT(*) FILTER (WHERE alert_gap = 'no_recipient')::int AS no_recipient,
            COUNT(*) FILTER (WHERE alert_gap = 'no_channel')::int AS no_channel,
            COUNT(*) FILTER (WHERE no_profile)::int AS no_profile,
            COUNT(*) FILTER (WHERE renewal_disabled)::int AS renewal_disabled,
            COUNT(*) FILTER (WHERE key_not_deployable)::int AS key_not_deployable
       FROM managed
      WHERE status NOT IN ('revoked', 'decommissioned')`,
    params,
  );
  const row = rows[0];
  const alertReasons = Object.entries(FAILURE_ALERT_GAP_REASONS)
    .filter(([code]) => row[code] > 0)
    .map(([code, summary]) => ({ code, summary, count: row[code] }));
  const gap = (code, title, count, gapReasons = []) => ({
    code,
    title,
    count,
    reasons: gapReasons,
    filter: COVERAGE_FILTERS[code],
  });
  return {
    total: row.total,
    gaps: [
      gap(
        COVERAGE_GAPS.NO_FAILURE_ALERTS,
        "No renewal failure alerts",
        row.no_linked_asset + row.no_recipient + row.no_channel,
        alertReasons,
      ),
      gap(COVERAGE_GAPS.NO_RENEWAL_PROFILE, "No renewal profile", row.no_profile),
      gap(COVERAGE_GAPS.RENEWAL_DISABLED, "Renewal turned off", row.renewal_disabled),
      gap(
        COVERAGE_GAPS.KEY_NOT_AGENT_DEPLOYABLE,
        "Key not deployable by an agent",
        row.key_not_deployable,
      ),
    ],
  };
}

module.exports = {
  COVERAGE_FILTERS,
  COVERAGE_GAPS,
  countRenewalCoverage,
  failureAlertGaps,
  loadFailureAlertRouting,
  renewalCoverageSelection,
};
