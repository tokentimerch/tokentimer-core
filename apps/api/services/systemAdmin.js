"use strict";

/** Postgres advisory lock key for system-admin mutations (TTSA). */
const SYSTEM_ADMIN_LOCK_KEY = 0x5454_5341;

/** SQL predicate for a live system administrator (excludes GDPR tombstones). */
const ACTIVE_SYSTEM_ADMIN_WHERE = `
  is_admin = TRUE
  AND email NOT LIKE '%@example.invalid'
  AND display_name IS DISTINCT FROM 'Deleted Account'
`;

function isActiveSystemAdminRow(row) {
  if (!row || row.is_admin !== true) return false;
  const email = String(row.email || "");
  if (email.endsWith("@example.invalid")) return false;
  if (row.display_name === "Deleted Account") return false;
  return true;
}

async function lockSystemAdminMutation(client) {
  await client.query("SELECT pg_advisory_xact_lock($1)", [SYSTEM_ADMIN_LOCK_KEY]);
}

async function countActiveSystemAdmins(queryable) {
  const { rows } = await queryable.query(
    `SELECT COUNT(*)::int AS c FROM users WHERE ${ACTIVE_SYSTEM_ADMIN_WHERE}`,
  );
  return rows[0]?.c || 0;
}

async function countOtherActiveSystemAdmins(queryable, userId) {
  const { rows } = await queryable.query(
    `SELECT COUNT(*)::int AS c FROM users WHERE id <> $1 AND ${ACTIVE_SYSTEM_ADMIN_WHERE}`,
    [userId],
  );
  return rows[0]?.c || 0;
}

/**
 * Give an installation system admin workspace_manager on every workspace.
 * Missing memberships are created and viewers are raised. Both are marked in
 * system_admin_grant so that removing the role can undo them. Other
 * memberships stay unchanged.
 *
 * @returns {{ applied: number }}
 */
async function ensureSystemAdminWorkspaceAccess(db, userId) {
  // The row lock keeps a concurrent removal of the role from missing new rows.
  const result = await db.query(
    `WITH admin AS MATERIALIZED (
       SELECT id FROM users WHERE id = $1 AND is_admin = TRUE FOR SHARE
     )
     INSERT INTO workspace_memberships
       (user_id, workspace_id, role, invited_by, system_admin_grant)
     SELECT admin.id, w.id, 'workspace_manager', NULL, 'created'
       FROM admin CROSS JOIN workspaces w
     ON CONFLICT (user_id, workspace_id) DO UPDATE
       SET role = EXCLUDED.role, system_admin_grant = 'raised'
     WHERE workspace_memberships.role = 'viewer'
     RETURNING workspace_id`,
    [userId],
  );
  return { applied: result.rowCount || 0 };
}

module.exports = {
  SYSTEM_ADMIN_LOCK_KEY,
  ACTIVE_SYSTEM_ADMIN_WHERE,
  isActiveSystemAdminRow,
  lockSystemAdminMutation,
  countActiveSystemAdmins,
  countOtherActiveSystemAdmins,
  ensureSystemAdminWorkspaceAccess,
};
