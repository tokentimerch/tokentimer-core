"use strict";

const { writeAudit } = require("./audit");
const { lockWorkspaces } = require("./systemAdmin");
const { logger } = require("../utils/logger");

/**
 * Manager memberships of people who are not system admins, when they are still
 * marked as added by that role or when the audit trail does not show that a
 * person granted them. An earlier version can remove the role and leave the mark.
 * The trail can be incomplete, so this is a review list.
 *
 * @param {{ userId?: number|null }} [options] Limit the list to one person.
 */
async function findManagerAccessWithoutRecordedGrant(db, { userId = null } = {}) {
  const { rows } = await db.query(
    `SELECT m.user_id, m.workspace_id, m.source, m.source_provider_slug,
            recorded.role AS last_recorded_role
       FROM workspace_memberships m
       JOIN users u ON u.id = m.user_id
       LEFT JOIN LATERAL (
         SELECT CASE WHEN a.action <> 'MEMBER_REMOVED' THEN a.metadata->>'role' END AS role
           FROM audit_events a
          WHERE a.subject_user_id = m.user_id
            AND a.workspace_id = m.workspace_id
            AND (a.action IN ('WORKSPACE_MEMBERSHIP_ACCEPTED', 'MEMBER_ROLE_CHANGED', 'MEMBER_REMOVED')
              -- An email invitation records the inviter as its subject.
              OR (a.action = 'MEMBER_INVITED_OR_UPDATED'
                AND a.actor_user_id IS DISTINCT FROM a.subject_user_id))
          ORDER BY a.occurred_at DESC, a.id DESC
          LIMIT 1
       ) recorded ON TRUE
      WHERE m.role = 'workspace_manager'
        AND u.is_admin IS NOT TRUE
        AND u.email NOT LIKE '%@example.invalid'
        AND u.display_name IS DISTINCT FROM 'Deleted Account'
        AND (m.system_admin_grant IS NOT NULL
          OR recorded.role IS DISTINCT FROM 'workspace_manager')
        AND ($1::int IS NULL OR m.user_id = $1)
      ORDER BY m.user_id, m.workspace_id`,
    [userId],
  );
  return rows;
}

/**
 * Undo the workspace access that the system admin role gave to this person.
 * Runs in the caller's transaction, after users.is_admin became false and with
 * the user row locked. Access of unknown origin is kept and reported.
 *
 * @returns {{ workspaceAccess: object, accessToReview: Array<{ workspace_id: string, workspace_name: string }> }}
 *   Counts for the audit event, and the workspaces where the person is still Manager without a record of who gave it.
 */
async function revokeSystemAdminWorkspaceAccess(client, { userId, actorUserId = null }) {
  await lockWorkspaces(
    client,
    "SELECT workspace_id FROM workspace_memberships WHERE user_id = $1 AND system_admin_grant IS NOT NULL",
    [userId],
  );
  const removed = await client.query(
    `DELETE FROM workspace_memberships
      WHERE user_id = $1 AND system_admin_grant = 'created'
      RETURNING workspace_id`,
    [userId],
  );
  const lowered = await client.query(
    `UPDATE workspace_memberships
        SET role = 'viewer', system_admin_grant = NULL
      WHERE user_id = $1 AND system_admin_grant = 'raised'
      RETURNING workspace_id`,
    [userId],
  );
  const event = { client, actorUserId, subjectUserId: userId, targetType: "workspace" };
  const reason = "system_admin_revoked";
  for (const { workspace_id: workspaceId } of removed.rows) {
    await writeAudit({
      ...event,
      action: "MEMBER_REMOVED",
      workspaceId,
      metadata: { removed_role: "workspace_manager", reason },
    });
  }
  for (const { workspace_id: workspaceId } of lowered.rows) {
    await writeAudit({
      ...event,
      action: "MEMBER_ROLE_CHANGED",
      workspaceId,
      metadata: { role: "viewer", previous_role: "workspace_manager", reason },
    });
  }

  const toReview = (await findManagerAccessWithoutRecordedGrant(client, { userId }))
    .map((row) => row.workspace_id);
  let accessToReview = [];
  if (toReview.length > 0) {
    logger.warn("Former system admin keeps workspace access of unknown origin", {
      userId,
      workspaceIds: toReview,
    });
    accessToReview = (await client.query(
      `SELECT id AS workspace_id, name AS workspace_name
         FROM workspaces WHERE id = ANY($1::uuid[]) ORDER BY name, id`,
      [toReview],
    )).rows;
  }
  return {
    workspaceAccess: {
      workspaces_removed: removed.rows.length,
      workspaces_lowered: lowered.rows.length,
      workspaces_to_review: toReview.length,
    },
    accessToReview,
  };
}

module.exports = {
  findManagerAccessWithoutRecordedGrant,
  revokeSystemAdminWorkspaceAccess,
};
