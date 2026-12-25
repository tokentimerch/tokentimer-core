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

/**
 * Lock order for every transaction that changes workspace access. Take only the
 * locks you need, always in this order. Another order can deadlock:
 *
 * 1. the SSO provider
 * 2. this system admin lock
 * 3. users, by id
 * 4. workspaces, by id
 * 5. workspace_memberships
 *
 * Lock workspaces with lockWorkspaces() before you change memberships: deleting a
 * workspace takes the workspace first, then its memberships. Lock them all in one call.
 * A second call can need a workspace that comes before the ones you hold.
 */
async function lockSystemAdminMutation(client) {
  await client.query("SELECT pg_advisory_xact_lock($1)", [SYSTEM_ADMIN_LOCK_KEY]);
}

/**
 * Lock the workspaces that a query selects. Triggers on workspace_memberships take
 * the same FOR UPDATE lock when a manager changes, so a weaker one could deadlock.
 *
 * @param {string} idsSql A query that returns workspace IDs. Never user input.
 * @returns {string[]} The IDs of the locked workspaces.
 */
async function lockWorkspaces(client, idsSql, params) {
  const { rows } = await client.query(
    `SELECT id FROM workspaces WHERE id IN (${idsSql}) ORDER BY id FOR UPDATE`,
    params,
  );
  return rows.map((row) => row.id);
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
 * @param {string[]} [lockedIds] Only change these workspaces, which the caller already locked.
 * @returns {{ applied: number }}
 */
async function ensureSystemAdminWorkspaceAccess(db, userId, lockedIds) {
  // The row lock keeps a concurrent removal of the role from missing new rows.
  const result = await db.query(
    `WITH admin AS MATERIALIZED (
       SELECT id FROM users WHERE id = $1 AND is_admin = TRUE FOR SHARE
     ), missing AS MATERIALIZED (
       SELECT w.id
         FROM workspaces w
        WHERE EXISTS (SELECT 1 FROM admin)${lockedIds ? " AND w.id = ANY($2::uuid[])" : ""}
          AND NOT EXISTS (
            SELECT 1 FROM workspace_memberships m
             WHERE m.user_id = $1 AND m.workspace_id = w.id AND m.role <> 'viewer'
          )
        ORDER BY w.id
          FOR UPDATE OF w
     )
     INSERT INTO workspace_memberships
       (user_id, workspace_id, role, invited_by, system_admin_grant)
     SELECT admin.id, missing.id, 'workspace_manager', NULL, 'created'
       FROM admin CROSS JOIN missing
     ON CONFLICT (user_id, workspace_id) DO UPDATE
       SET role = EXCLUDED.role, system_admin_grant = 'raised'
     WHERE workspace_memberships.role = 'viewer'
     RETURNING workspace_id`,
    lockedIds ? [userId, lockedIds] : [userId],
  );
  return { applied: result.rowCount || 0 };
}

module.exports = {
  SYSTEM_ADMIN_LOCK_KEY,
  ACTIVE_SYSTEM_ADMIN_WHERE,
  isActiveSystemAdminRow,
  lockSystemAdminMutation,
  lockWorkspaces,
  countActiveSystemAdmins,
  countOtherActiveSystemAdmins,
  ensureSystemAdminWorkspaceAccess,
};
