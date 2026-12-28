"use strict";

const { hasAtLeastRole } = require("../rbac");
const { auditActionSql } = require("../audit");
const { auditMetadataForViewer } = require("./viewerVisibility");

// Use the same role-specific metadata for personal and workspace audit reads.
// Keep the stored event intact for users with current management access.
const MACHINE_TOKEN_FIELDS = ["name", "token_prefix", "scopes"];
const AUDIT_TOPOLOGY_FIELDS_BY_ACTION = Object.freeze({
  CERTOPS_API_TOKEN_CREATED: MACHINE_TOKEN_FIELDS,
  CERTOPS_API_TOKEN_REVOKED: MACHINE_TOKEN_FIELDS,
  CERTOPS_AGENT_BOOTSTRAP_TOKEN_CREATED: MACHINE_TOKEN_FIELDS,
  CERTOPS_AGENT_BOOTSTRAP_TOKEN_REVOKED: MACHINE_TOKEN_FIELDS,
  CERTOPS_RENEWAL_PROFILE_DERIVED: [
    "commandRef",
    "caEndpoint",
    "certPath",
    "dnsProvider",
    "dnsZone",
    "webrootRef",
  ],
  CERTOPS_CERTIFICATE_ISSUED: ["deployedCertPath"],
  CERTOPS_ISSUER_PREFLIGHT_DISPATCHED: ["caConfig"],
  CERTOPS_ISSUER_KEY_CONFIRMED: ["caConfig"],
  CERTOPS_WINDOWS_STORE_REASSOCIATED: ["dnsName"],
});

function redactAuditTopologyForRole(row, role) {
  if (hasAtLeastRole(role, "workspace_manager")) return row;
  const action = String(row?.action || "");
  if (!action.startsWith("CERTOPS_") && !action.startsWith("certops.")) return row;
  const metadata = auditMetadataForViewer(
    row.metadata,
    AUDIT_TOPOLOGY_FIELDS_BY_ACTION[row.action],
  );
  return metadata === row.metadata ? row : { ...row, metadata };
}

// Workspace credentials survive creator deletion. Their immutable lifecycle
// events identify the person acting on the credential only as the actor.
const PERSONAL_AUDIT_SCOPE = `(ae.subject_user_id = $1 OR (
  ae.subject_user_id IS NULL AND ae.actor_user_id = $1 AND (
    ae.action IN ('AUTOMATION_TOKEN_CREATED', 'AUTOMATION_TOKEN_REVOKED')
    OR (ae.action = 'TOKEN_DELETED' AND ae.metadata->>'reason' = 'automation_token_revoked')
  )
))`;

// Some enrollment events keep their documented dotted action names.
const CERTOPS_ACTION_SQL = "(starts_with(p.action, 'CERTOPS_') OR starts_with(p.action, 'certops.'))";

// Only the current role in an event's own workspace can authorize access
// to its CertOps details. Apply this before filtering or paging.
async function loadPersonalAuditRows({
  db, userId, systemAdmin, limit, offset = 0, since, until, actionFilter, searchQuery,
}) {
  const params = [userId, systemAdmin, limit, offset];
  const filters = [];
  if (since) filters.push(`occurred_at >= $${params.push(since)}`);
  if (until) filters.push(`occurred_at <= $${params.push(until)}`);
  if (actionFilter) filters.push(`action = $${params.push(actionFilter)}`);
  if (searchQuery) {
    const escaped = searchQuery.replace(/[%_\\]/g, "\\$&");
    const index = params.push(`%${escaped}%`);
    filters.push(`(action ILIKE $${index} OR
      (NOT viewer_details AND metadata::text ILIKE $${index}))`);
  }
  const { rows } = await db.query(
    `WITH personal AS (
       SELECT ae.id, ae.occurred_at, ae.actor_user_id, ae.subject_user_id,
              ${auditActionSql("ae.action")} AS action,
              ae.target_type, ae.target_id, ae.channel, ae.metadata,
              COALESCE(ae.workspace_id, (ae.metadata->>'workspaceId')::uuid) AS workspace_id
         FROM audit_events ae
        WHERE ${PERSONAL_AUDIT_SCOPE}
     ), visible AS (
       SELECT p.*, u.display_name AS actor_display_name, w.name AS workspace_name,
              (${CERTOPS_ACTION_SQL} AND NOT $2::boolean AND
               (p.workspace_id IS NULL OR wm.role NOT IN ('admin', 'workspace_manager'))) AS viewer_details
         FROM personal p
         LEFT JOIN users u ON u.id = p.actor_user_id
         LEFT JOIN workspaces w ON w.id = p.workspace_id
         LEFT JOIN workspace_memberships wm ON wm.workspace_id = p.workspace_id AND wm.user_id = $1
        WHERE NOT ${CERTOPS_ACTION_SQL} OR p.workspace_id IS NULL
           OR $2::boolean OR wm.role IS NOT NULL
     )
     SELECT * FROM visible
     ${filters.length ? `WHERE ${filters.join(" AND ")}` : ""}
     ORDER BY occurred_at DESC, id DESC LIMIT $3 OFFSET $4`,
    params,
  );
  return rows.map(({ viewer_details, ...row }) =>
    viewer_details ? redactAuditTopologyForRole(row, "viewer") : row,
  );
}

module.exports = {
  AUDIT_TOPOLOGY_FIELDS_BY_ACTION,
  loadPersonalAuditRows,
  redactAuditTopologyForRole,
};
