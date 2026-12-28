#!/usr/bin/env node
"use strict";

/**
 * Give an existing ownerless workspace an admin. Deleted workspaces cannot
 * be recovered with this command.
 *
 * There is no HTTP route for this. The command refuses to run while the
 * workspace still has an active admin, and records the reason in the audit
 * history of the workspace. All changes share one transaction.
 *
 * Usage, inside the API container:
 * node apps/api/scripts/recover-workspace-admin.js \
 *   --workspace <workspace ID> --user <user ID or email> --reason "<text>"
 */

const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { writeAudit } = require("../services/audit");
const { canonicalizeEmail } = require("../db/models/User");

const USAGE =
  'recover-workspace-admin.js --workspace <workspace ID> --user <user ID or email> --reason "<text>"';
const MAX_REASON_LENGTH = 512;
const MAX_USER_ID = 2147483647;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

const refuse = (code, message) => Object.assign(new Error(message), { code, expected: true });

function parseArguments(argv) {
  const values = {};
  for (let index = 0; index < argv.length; index += 2) {
    const name = /^--(workspace|user|reason)$/.exec(argv[index])?.[1];
    const value = argv[index + 1];
    if (!name || name in values || typeof value !== "string" || value.startsWith("--")) throw refuse("USAGE", USAGE);
    values[name] = value.trim();
  }
  const { workspace = "", user = "", reason = "" } = values;
  if (!workspace || !user || !reason) throw refuse("USAGE", USAGE);
  if (!UUID.test(workspace)) throw refuse("USAGE", "--workspace must be a workspace ID.");
  const isId = /^[1-9]\d*$/.test(user) && Number(user) <= MAX_USER_ID;
  if (!isId && !/^[^\s@]+@[^\s@]+$/.test(user)) {
    throw refuse("USAGE", "--user must be a user ID or an email address.");
  }
  if (reason.length > MAX_REASON_LENGTH || /\p{Cc}/u.test(reason)) {
    throw refuse("USAGE", `--reason must be one line of at most ${MAX_REASON_LENGTH} characters.`);
  }
  return {
    workspaceId: workspace.toLowerCase(),
    user: isId ? { id: Number(user) } : { email: user.toLowerCase() },
    reason,
  };
}

// Deleted accounts are anonymized, not removed. See ACTIVE_SYSTEM_ADMIN_WHERE.
const isDeleted = (user) =>
  user.email.endsWith("@example.invalid") || user.display_name === "Deleted Account";

async function lockTargetUser(client, { id = null, email = null }) {
  const addresses = email ? [email, canonicalizeEmail(email)] : [];
  const { rows } = await client.query(
    `SELECT id, email, display_name, auth_method, email_verified
       FROM users
      WHERE id = $1 OR LOWER(email) = ANY($2::text[])
      ORDER BY id FOR SHARE`,
    [id, addresses],
  );
  if (rows.length > 1) throw refuse("USER_AMBIGUOUS", "Several accounts use this email. Pass the user ID.");
  const [user] = rows;
  if (!user || isDeleted(user)) throw refuse("USER_NOT_FOUND", "No active account matches --user.");
  if (user.auth_method === "local" && user.email_verified !== true) {
    throw refuse("USER_NOT_VERIFIED", `User ${user.id} must verify their email address first.`);
  }
  return user;
}

async function recoverWorkspaceAdmin(database, { workspaceId, user, reason }) {
  const client = await database.connect();
  let releaseError;
  const onError = (error) => { releaseError = error; };
  client.on("error", onError);
  try {
    await client.query("BEGIN");
    await client.query("SET LOCAL lock_timeout = '10s'");
    const target = await lockTargetUser(client, user);
    const workspace = (await client.query(
      "SELECT id, created_by FROM workspaces WHERE id = $1 FOR UPDATE",
      [workspaceId],
    )).rows[0];
    if (!workspace) throw refuse("WORKSPACE_NOT_FOUND", "No workspace has this ID.");

    const memberships = (await client.query(
      `SELECT m.user_id, m.role, u.email, u.display_name
         FROM workspace_memberships m JOIN users u ON u.id = m.user_id
        WHERE m.workspace_id = $1
          AND (m.role = 'admin' OR m.user_id = $2 OR m.user_id = $3)
          FOR UPDATE OF m`,
      [workspaceId, target.id, workspace.created_by],
    )).rows;
    const activeAdmin = memberships.find((row) => row.role === "admin" && !isDeleted(row));
    if (activeAdmin) {
      throw refuse("ACTIVE_ADMIN_EXISTS",
        `User ${activeAdmin.user_id} is an active admin of this workspace.`);
    }

    // An active creator without a membership still has admin access.
    const creator = (await client.query(
      "SELECT id, email, display_name FROM users WHERE id = $1",
      [workspace.created_by],
    )).rows[0];
    const creatorActive = Boolean(creator) && !isDeleted(creator);
    if (creatorActive && creator.id !== target.id &&
        !memberships.some((row) => row.user_id === creator.id)) {
      throw refuse("ACTIVE_ADMIN_EXISTS",
        `User ${creator.id} created this workspace and still has admin access to it.`);
    }

    // Only deleted accounts can still hold the role at this point.
    await client.query(
      "DELETE FROM workspace_memberships WHERE workspace_id = $1 AND role = 'admin'",
      [workspaceId],
    );
    const previousRole = memberships.find((row) => row.user_id === target.id)?.role || null;
    await client.query(
      `INSERT INTO workspace_memberships (user_id, workspace_id, role, invited_by)
       VALUES ($1, $2, 'admin', NULL)
       ON CONFLICT (user_id, workspace_id) DO UPDATE
         SET role = 'admin', source = 'manual', source_provider_slug = NULL`,
      [target.id, workspaceId],
    );
    // A creator without a membership is an implicit admin. Tie that authority
    // to the recovered owner so removing a former member cannot restore it.
    const creatorChanged = workspace.created_by !== target.id;
    if (creatorChanged) {
      await client.query("UPDATE workspaces SET created_by = $2 WHERE id = $1", [workspaceId, target.id]);
      await client.query(
        `UPDATE alert_queue q SET user_id = $3
          WHERE q.user_id = $2 AND $1 = COALESCE(
            (SELECT workspace_id FROM tokens WHERE id = q.token_id),
            (SELECT workspace_id FROM certops_agents WHERE id = q.certops_agent_id)
          )`,
        [workspaceId, workspace.created_by, target.id],
      );
      await client.query(
        `WITH retained AS (
           SELECT d.id
             FROM alert_delivery_log d
             LEFT JOIN alert_queue q ON q.id = d.alert_queue_id
             LEFT JOIN tokens t ON t.id = COALESCE(d.token_id, q.token_id)
             LEFT JOIN certops_agents a ON a.id = q.certops_agent_id
            WHERE d.user_id = $2 AND $1 = COALESCE(t.workspace_id, a.workspace_id, d.workspace_id)
              AND date_trunc('month', d.sent_at AT TIME ZONE 'UTC') =
                  date_trunc('month', NOW() AT TIME ZONE 'UTC')
         )
         UPDATE alert_delivery_log d SET user_id = $3
           FROM retained r WHERE d.id = r.id AND d.user_id = $2`,
        [workspaceId, workspace.created_by, target.id],
      );
    }
    await writeAudit({
      client,
      actorUserId: null,
      subjectUserId: target.id,
      action: "WORKSPACE_ADMIN_RECOVERED",
      targetType: "workspace",
      workspaceId,
      metadata: {
        role: "admin",
        previous_role: previousRole,
        creator_changed: creatorChanged,
        reason,
        via: "server_command",
      },
    });
    await client.query("COMMIT");
    return {
      workspace_id: workspaceId,
      user_id: target.id,
      role: "admin",
      previous_role: previousRole,
      creator_changed: creatorChanged,
    };
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (rollbackError) {
      releaseError = rollbackError;
    }
    throw error;
  } finally {
    client.off("error", onError);
    client.release(releaseError);
  }
}

async function main(argv = process.argv.slice(2)) {
  const options = parseArguments(argv);
  // Connection logs would mix with the result on standard output.
  logger.silent = true;
  try {
    process.stdout.write(`${JSON.stringify(await recoverWorkspaceAdmin(pool, options))}\n`);
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((error) => {
    // Driver messages can contain the host, user or database name.
    if (error.code === "55P03" || error.code === "40P01") {
      console.error(`${error.code}: The workspace is busy. Nothing was changed. Try again.`);
    } else if (error.expected) {
      console.error(`${error.code}: ${error.message}${error.code === "USAGE" ? "" : " Nothing was changed."}`);
    } else {
      console.error(`Workspace admin recovery failed (${error.code || "unknown error"}). Check the workspace members before you try again.`);
    }
    process.exitCode = 1;
  });
}

module.exports = { parseArguments, recoverWorkspaceAdmin };
