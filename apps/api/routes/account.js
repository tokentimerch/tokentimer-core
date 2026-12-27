const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { requireAuth } = require("../middleware/auth");
const { getApiLimiter } = require("../middleware/rateLimit");
const {
  resolveClearSessionCookieOptions,
} = require("../session-cookie-options.js");
const bcrypt = require("bcryptjs");
const {
  isActiveSystemAdminRow,
  countOtherActiveSystemAdmins,
  lockSystemAdminMutation,
} = require("../services/systemAdmin");
const { deleteWorkspaces } = require("../services/workspaceDeletion");
const { writeAudit } = require("../services/audit");
const { revokeConnection } = require("../services/operator/connections");

const router = require("express").Router();

router.delete(
  "/api/account",
  getApiLimiter(),
  requireAuth,
  async (req, res) => {
    logger.info("Account deletion attempt", {
      authenticated: req.isAuthenticated(),
      userId: req.user?.id,
      ip: req.ip,
    });

    const userId = req.user.id;
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await lockSystemAdminMutation(client);

      // Lock the user row for the duration of the transaction
      const _ures = await client.query(
        "SELECT email, display_name, is_admin FROM users WHERE id = $1 FOR UPDATE",
        [userId],
      );
      if (_ures.rowCount === 0) {
        await client.query("ROLLBACK");
        return res.status(404).json({
          error: "User not found",
          code: "NOT_FOUND",
        });
      }

      const lockedUser = _ures.rows[0];
      if (isActiveSystemAdminRow(lockedUser)) {
        const otherActiveAdmins = await countOtherActiveSystemAdmins(
          client,
          userId,
        );
        if (otherActiveAdmins === 0) {
          await client.query("ROLLBACK");
          logger.warn(
            "Account deletion blocked: user is the last active system admin",
            { userId },
          );
          return res.status(409).json({
            error:
              "You are the last system administrator. Grant system admin to another user before deleting your account.",
            code: "LAST_SYSTEM_ADMIN",
          });
        }
      }

      // Lock parents before the grants and connections that workspace deletion
      // cascades to. Include accounts that no longer have a membership.
      await client.query(
        `SELECT w.id
           FROM workspaces w
          WHERE w.created_by = $1
             OR EXISTS (
               SELECT 1 FROM workspace_memberships m
                WHERE m.workspace_id = w.id AND m.user_id = $1
             )
             OR EXISTS (
               SELECT 1 FROM operator_connections c
                WHERE c.workspace_id = w.id AND c.user_id = $1 AND c.status = 'active'
             )
             OR EXISTS (
               SELECT 1 FROM operator_enrollment_grants g
                WHERE g.workspace_id = w.id AND g.user_id = $1 AND g.status = 'pending'
             )
          ORDER BY w.id
            FOR UPDATE OF w`,
        [userId],
      );

      // Settle pending enrollments before collecting active connections. A
      // concurrent redemption that finishes first must be included below.
      const grants = await client.query(
        `UPDATE operator_enrollment_grants
            SET status = 'revoked', revoked_at = NOW(), revoked_by = $1, updated_at = NOW()
          WHERE user_id = $1 AND status = 'pending'
          RETURNING id, workspace_id, expires_at > NOW() AS was_valid`,
        [userId],
      );
      for (const grant of grants.rows) {
        if (!grant.was_valid) continue;
        await writeAudit({
          client,
          subjectUserId: userId,
          action: "OPERATOR_ENROLLMENT_REVOKED",
          targetType: "operator_enrollment",
          workspaceId: grant.workspace_id,
          metadata: { enrollment_id: grant.id, reason: "account_deleted" },
        });
      }

      // Revocation cancels unclaimed jobs in the account transaction.
      const connections = await client.query(
        `SELECT id, workspace_id FROM operator_connections
          WHERE user_id = $1 AND status = 'active' ORDER BY workspace_id, id`,
        [userId],
      );
      for (const connection of connections.rows) {
        const result = await revokeConnection({
          client,
          workspaceId: connection.workspace_id,
          connectionId: connection.id,
          revokedBy: userId,
        });
        if (result.revokedNow) {
          await writeAudit({
            client,
            subjectUserId: userId,
            action: "OPERATOR_CONNECTION_REVOKED",
            targetType: "operator_connection",
            workspaceId: connection.workspace_id,
            metadata: { connection_id: connection.id, reason: "account_deleted" },
          });
        }
      }

      // Remove sessions where passport.user equals this userId
      await client.query(
        "DELETE FROM session WHERE sess->'passport'->>'user' = $1",
        [userId.toString()],
      );

      // Determine if user requested forced deletion (with workspace wipe)
      const forceParam = String(req.query?.force || "").toLowerCase();
      const forceDeleteWorkspaces =
        forceParam === "1" || forceParam === "true" || forceParam === "yes";

      // Check for any workspaces where this user is the sole admin and there are other members
      const soleAdmin = await client.query(
        `SELECT w.id, w.name
         FROM workspaces w
         JOIN workspace_memberships wm
           ON wm.workspace_id = w.id
        WHERE wm.user_id = $1
          AND wm.role = 'admin'
          AND NOT (
            w.created_by = $1 AND (SELECT COUNT(*) FROM workspace_memberships x WHERE x.workspace_id = w.id) = 1
          )
          AND NOT EXISTS (
            SELECT 1 FROM workspace_memberships wm2
             WHERE wm2.workspace_id = w.id AND wm2.role = 'admin' AND wm2.user_id <> $1
          )`,
        [userId],
      );
      if (soleAdmin.rowCount > 0) {
        if (forceDeleteWorkspaces) {
          const ids = (soleAdmin.rows || []).map((r) => r.id).filter(Boolean);
          if (ids.length > 0) {
            await deleteWorkspaces(client, ids);
          }
        } else {
          await client.query("ROLLBACK");
          logger.warn(
            "Account deletion blocked: user is sole admin of workspaces",
            { userId, workspaces: soleAdmin.rows },
          );
          return res.status(409).json({
            error:
              "You are the only admin of one or more workspaces. Transfer admin or delete the workspace(s) first.",
            code: "ONLY_ADMIN",
            workspaces: soleAdmin.rows, // [{ id, name }]
          });
        }
      }

      // Delete the workspaces this user created and is the only member of.
      // A creator may have no membership, so the remaining member can be someone else.
      const ownedSolo = await client.query(
        `SELECT w.id
           FROM workspaces w
          WHERE w.created_by = $1
            AND EXISTS (
              SELECT 1 FROM workspace_memberships m
               WHERE m.workspace_id = w.id AND m.user_id = $1
            )
            AND NOT EXISTS (
              SELECT 1 FROM workspace_memberships m
               WHERE m.workspace_id = w.id AND m.user_id <> $1
            )`,
        [userId],
      );
      await deleteWorkspaces(
        client,
        ownedSolo.rows.map((r) => r.id),
      );

      // Transfer ownership of remaining workspaces created by this user to their admin (if present).
      // Never pick a manager or viewer: a creator can hold implicit admin access.
      await client.query(
        `UPDATE workspaces w
       SET created_by = sub.new_owner
       FROM (
         SELECT w.id AS workspace_id, MIN(wm2.user_id) AS new_owner
         FROM workspaces w
         JOIN workspace_memberships wm2
           ON wm2.workspace_id = w.id AND wm2.user_id <> $1 AND wm2.role = 'admin'
         WHERE w.created_by = $1
         GROUP BY w.id
       ) AS sub
       WHERE w.id = sub.workspace_id`,
        [userId],
      );
      const withoutAdmin = await client.query(
        "SELECT id FROM workspaces WHERE created_by = $1 ORDER BY id",
        [userId],
      );
      if (withoutAdmin.rowCount > 0) {
        logger.warn("Account deletion leaves workspaces without an admin", {
          userId,
          workspaceIds: withoutAdmin.rows.map((r) => r.id),
        });
      }

      const anonEmail = `deleted+${userId}@example.invalid`;
      const dummyHash = await bcrypt.hash(
        `account-deleted-${userId}-${Date.now()}`,
        10,
      );
      await client.query(
        `UPDATE users SET 
           email = $1,
           email_original = NULL,
           display_name = $2,
           first_name = NULL,
           last_name = NULL,
           password_hash = $3,
           auth_method = 'local',
           photo = NULL,
           access_token = NULL,
           refresh_token = NULL,
           token_expiry = NULL,
           email_verified = FALSE,
           verification_token = NULL,
           verification_token_expires = NULL,
           reset_token = NULL,
           reset_token_expires = NULL,
           two_factor_enabled = FALSE,
           two_factor_secret = NULL,
           is_admin = FALSE,
           is_admin_manual = FALSE,
           updated_at = NOW()
         WHERE id = $4`,
        [anonEmail, "Deleted Account", dummyHash, userId],
      );

      await client.query("DELETE FROM external_identities WHERE user_id = $1", [userId]);
      await client.query("DELETE FROM sso_system_admin_grants WHERE user_id = $1", [userId]);

      // Proactively remove memberships so the anonymized account no longer belongs to orgs
      await client.query(
        "DELETE FROM workspace_memberships WHERE user_id = $1",
        [userId],
      );
      // section_memberships legacy table removed - no action needed

      // A queue entry belongs to its token or agent. Deleting a workspace cascades
      // to those entries. Retain sent keys and pending attempts for surviving ones.
      await client.query(
        `UPDATE alert_queue q
            SET user_id = w.created_by
           FROM workspaces w
          WHERE q.user_id = $1 AND w.created_by <> $1
            AND w.id = COALESCE(
              (SELECT workspace_id FROM tokens WHERE id = q.token_id),
              (SELECT workspace_id FROM certops_agents WHERE id = q.certops_agent_id)
            )`,
        [userId],
      );

      // Delivery history can outlive both the queue and the asset. Keep the
      // original workspace attribution, but bill the current owner of a live asset.
      await client.query(
        `WITH retained AS (
           SELECT d.id, w.created_by
             FROM alert_delivery_log d
             LEFT JOIN alert_queue q ON q.id = d.alert_queue_id
             LEFT JOIN tokens t ON t.id = COALESCE(d.token_id, q.token_id)
             LEFT JOIN certops_agents a ON a.id = q.certops_agent_id
             JOIN workspaces w ON w.id = COALESCE(t.workspace_id, a.workspace_id, d.workspace_id)
            WHERE d.user_id = $1
         ), reassigned AS (
           UPDATE alert_delivery_log d
              SET user_id = r.created_by
             FROM retained r
            WHERE d.id = r.id AND d.user_id = $1 AND r.created_by <> $1
         )
         DELETE FROM alert_delivery_log d
          WHERE d.user_id = $1 AND NOT EXISTS (SELECT 1 FROM retained r WHERE r.id = d.id)`,
        [userId],
      );

      // Remove the remaining references to this user. Do not catch an error here:
      // PostgreSQL cancels the whole transaction after a failed statement.
      await client.query(
        "UPDATE audit_events SET actor_user_id = NULL WHERE actor_user_id = $1",
        [userId],
      );
      await client.query(
        "UPDATE workspace_invitations SET invited_by = NULL WHERE invited_by = $1",
        [userId],
      );

      // COMMIT does not throw when PostgreSQL rolls back a failed transaction.
      const commit = await client.query("COMMIT");
      if (commit.command !== "COMMIT") {
        throw new Error("Account deletion was rolled back");
      }

      res.clearCookie(
        "sessionId",
        resolveClearSessionCookieOptions(process.env),
      );

      // Logout and destroy session properly through Passport.js
      req.logout((err) => {
        if (err) {
          logger.error("Logout error during account deletion:", {
            error: err.message,
            stack: err.stack,
          });
        }
      });

      res.json({ message: "Account deleted successfully" });
    } catch (error) {
      // A lost connection must not prevent the error response below.
      await client.query("ROLLBACK").catch(() => {});
      logger.error("Error deleting user account:", {
        error: error.message,
        stack: error.stack,
      });
      res
        .status(500)
        .json({ error: "Failed to delete account", code: "INTERNAL_ERROR" });
    } finally {
      client.release();
    }
  },
);

module.exports = router;
