#!/usr/bin/env node
"use strict";

/**
 * Report how workspace access is granted in an existing database: workspaces
 * without an admin membership, role conflicts with the workspace creator,
 * inactive accounts, access managed by SSO, access given to system
 * administrators and active automation tokens.
 *
 * Every query runs in one read-only transaction that is always rolled back.
 * The JSON output identifies users and workspaces by ID only. Automation tokens
 * also show their name and public prefix. It contains no user or workspace
 * names, email addresses, credentials or connection settings.
 *
 * Usage, inside the API container:
 * node apps/api/scripts/workspace-access-report.js [--inactive-days <days>]
 */

const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { DEFAULT_WORKSPACE_NAME } = require("../services/workspace");

const REPORT_VERSION = 1;
const DEFAULT_INACTIVE_DAYS = 180;
const MAX_INACTIVE_DAYS = 3650;

// The deleted-account test matches ACTIVE_SYSTEM_ADMIN_WHERE in systemAdmin.js.
function accountStateSql(alias) {
  return `CASE
    WHEN ${alias}.id IS NULL THEN 'missing'
    WHEN ${alias}.email LIKE '%@example.invalid' OR ${alias}.display_name = 'Deleted Account' THEN 'deleted'
    WHEN ${alias}.auth_method = 'local' AND ${alias}.email_verified IS NOT TRUE THEN 'unverified'
    ELSE 'active'
  END`;
}

const usageError = (message) => Object.assign(new Error(message), { code: "USAGE" });

function parseArguments(argv) {
  const options = { inactiveDays: DEFAULT_INACTIVE_DAYS };
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] !== "--inactive-days") throw usageError("Unknown option");
    const value = argv[(index += 1)];
    if (!/^[1-9]\d{0,3}$/.test(value || "") || Number(value) > MAX_INACTIVE_DAYS) {
      throw usageError(`--inactive-days must be between 1 and ${MAX_INACTIVE_DAYS}`);
    }
    options.inactiveDays = Number(value);
  }
  return options;
}

// SSO provenance, operator connections and some columns were added during 0.x.
// A section whose schema is absent is reported as null, never as an empty list.
async function detectSchema(client) {
  const { rows } = await client.query(
    `SELECT table_name, column_name
       FROM information_schema.columns
      WHERE table_schema = ANY (current_schemas(false))
        AND table_name IN ('users', 'workspace_memberships', 'sso_providers',
                           'sso_system_admin_grants', 'operator_connections',
                           'workspace_automation_tokens')`,
  );
  const columns = new Set(rows.map((row) => `${row.table_name}.${row.column_name}`));
  return {
    membershipSource:
      columns.has("workspace_memberships.source") &&
      columns.has("workspace_memberships.source_provider_slug") &&
      columns.has("sso_providers.enabled"),
    systemAdminGrants:
      columns.has("users.is_admin_manual") &&
      columns.has("sso_system_admin_grants.provider_slug"),
    operatorConnections: columns.has("operator_connections.role_ceiling"),
    automationTokens: columns.has("workspace_automation_tokens.revoked_at"),
  };
}

// A creator without a membership still counts as an admin for recovery. An
// unverified one blocks a replacement until that person verifies the email
// address. A creator with another role does not block it.
function resolutionForWorkspaceWithoutAdmin({ creator_state: state, creator_role: role }) {
  if (state !== "active" && state !== "unverified") return "choose_admin";
  if (role !== null) return "review_creator_role";
  return state === "unverified" ? "verify_creator" : "add_creator_membership";
}

async function findWorkspacesWithoutAdmin(client) {
  const { rows } = await client.query(
    `SELECT w.id AS workspace_id, w.created_by AS creator_user_id,
            ${accountStateSql("u")} AS creator_state,
            creator.role AS creator_role,
            (SELECT COUNT(*)::int FROM workspace_memberships m
              WHERE m.workspace_id = w.id) AS member_count
       FROM workspaces w
       LEFT JOIN users u ON u.id = w.created_by
       LEFT JOIN workspace_memberships creator
         ON creator.workspace_id = w.id AND creator.user_id = w.created_by
      WHERE NOT EXISTS (
        SELECT 1 FROM workspace_memberships admin
         WHERE admin.workspace_id = w.id AND admin.role = 'admin')
      ORDER BY w.created_at, w.id`,
  );
  return rows.map((row) => ({
    ...row,
    suggested_resolution: resolutionForWorkspaceWithoutAdmin(row),
  }));
}

// The creator is not the admin. Without a membership of its own, an active
// creator still has implicit admin access next to the recorded admin.
async function findCreatorRoleConflicts(client) {
  const { rows } = await client.query(
    `SELECT w.id AS workspace_id, w.created_by AS creator_user_id,
            ${accountStateSql("u")} AS creator_state,
            creator.role AS creator_role,
            ARRAY(SELECT admin.user_id FROM workspace_memberships admin
                   WHERE admin.workspace_id = w.id AND admin.role = 'admin'
                   ORDER BY admin.user_id) AS admin_user_ids
       FROM workspaces w
       LEFT JOIN users u ON u.id = w.created_by
       LEFT JOIN workspace_memberships creator
         ON creator.workspace_id = w.id AND creator.user_id = w.created_by
      WHERE creator.role IS DISTINCT FROM 'admin'
        AND EXISTS (
          SELECT 1 FROM workspace_memberships admin
           WHERE admin.workspace_id = w.id AND admin.role = 'admin')
      ORDER BY w.created_at, w.id`,
  );
  return rows.map((row) => ({
    ...row,
    creator_has_implicit_admin: row.creator_state === "active" && row.creator_role === null,
  }));
}

async function findWorkspacesWithSeveralAdmins(client) {
  const { rows } = await client.query(
    `SELECT workspace_id, ARRAY_AGG(user_id ORDER BY user_id) AS admin_user_ids
       FROM workspace_memberships
      WHERE role = 'admin'
      GROUP BY workspace_id
     HAVING COUNT(*) > 1
      ORDER BY workspace_id`,
  );
  return rows;
}

async function findInactiveAccountMemberships(client) {
  const { rows } = await client.query(
    `SELECT m.user_id, account.state, m.workspace_id, m.role
       FROM workspace_memberships m
       JOIN users u ON u.id = m.user_id
       CROSS JOIN LATERAL (SELECT ${accountStateSql("u")} AS state) account
      WHERE account.state <> 'active'
      ORDER BY m.user_id, m.workspace_id`,
  );
  return rows;
}

// Sign-ins come from the audit trail, which retention or account deletion may
// have shortened. A missing entry is a prompt for review, not proof of disuse.
async function findAdminsWithoutRecentSignIn(client, inactiveDays) {
  const { rows } = await client.query(
    `WITH privileged AS (
       SELECT u.id AS user_id, COALESCE(u.is_admin, FALSE) AS is_system_admin,
              (SELECT COUNT(*)::int FROM workspace_memberships m
                WHERE m.user_id = u.id AND m.role = 'admin') AS admin_workspace_count
         FROM users u
        WHERE ${accountStateSql("u")} = 'active'
     ), sign_ins AS (
       SELECT actor_user_id AS user_id, MAX(occurred_at) AS last_sign_in
         FROM audit_events
        WHERE action IN ('LOGIN_SUCCESS', 'LOGIN_SUCCESS_2FA')
        GROUP BY actor_user_id
     )
     SELECT p.user_id, p.is_system_admin, p.admin_workspace_count,
            TO_CHAR(s.last_sign_in, 'YYYY-MM-DD') AS last_sign_in_date
       FROM privileged p
       LEFT JOIN sign_ins s ON s.user_id = p.user_id
      WHERE (p.is_system_admin OR p.admin_workspace_count > 0)
        AND (s.last_sign_in IS NULL OR s.last_sign_in < NOW() - MAKE_INTERVAL(days => $1))
      ORDER BY p.user_id`,
    [inactiveDays],
  );
  return rows;
}

async function describeSystemAdmins(client, schema) {
  const { rows } = await client.query(
    `SELECT u.id AS user_id, ${accountStateSql("u")} AS state,
            ${schema.systemAdminGrants ? "u.is_admin_manual" : "NULL::boolean"} AS granted_manually,
            ${schema.systemAdminGrants
              ? `ARRAY(SELECT g.provider_slug FROM sso_system_admin_grants g
                        WHERE g.user_id = u.id ORDER BY g.provider_slug)`
              : "NULL::text[]"} AS granted_by_sso_providers,
            COUNT(m.workspace_id) FILTER (WHERE m.role = 'admin')::int AS admin_memberships,
            COUNT(m.workspace_id) FILTER (WHERE m.role = 'workspace_manager')::int AS manager_memberships,
            COUNT(m.workspace_id) FILTER (WHERE m.role = 'viewer')::int AS viewer_memberships,
            ((SELECT COUNT(*) FROM workspaces) - COUNT(m.workspace_id))::int AS workspaces_without_membership
       FROM users u
       LEFT JOIN workspace_memberships m ON m.user_id = u.id
      WHERE u.is_admin = TRUE
      GROUP BY u.id
      ORDER BY u.id`,
  );
  return rows;
}

// Access given to system administrators has no inviter, but neither does an
// accepted invitation. The audit trail separates the two while it is retained.
async function findManagersWithoutRecordedOrigin(client, schema) {
  const { rows } = await client.query(
    `WITH latest_invitation_or_removal AS MATERIALIZED (
       SELECT DISTINCT ON (workspace_id, subject_user_id) workspace_id, subject_user_id, action
         FROM audit_events
        WHERE action IN ('WORKSPACE_MEMBERSHIP_ACCEPTED', 'MEMBER_REMOVED')
        ORDER BY workspace_id, subject_user_id, occurred_at DESC, id DESC
     )
     SELECT m.user_id, COALESCE(u.is_admin, FALSE) AS is_system_admin,
            COUNT(*)::int AS workspace_count,
            ARRAY_AGG(m.workspace_id ORDER BY m.workspace_id) AS workspace_ids
       FROM workspace_memberships m
       JOIN users u ON u.id = m.user_id
      WHERE m.role = 'workspace_manager'
        AND m.invited_by IS NULL
        ${schema.membershipSource ? "AND m.source = 'manual'" : ""}
        AND NOT EXISTS (
          SELECT 1 FROM latest_invitation_or_removal a
           WHERE a.workspace_id = m.workspace_id
             AND a.action = 'WORKSPACE_MEMBERSHIP_ACCEPTED'
             AND a.subject_user_id = m.user_id)
      GROUP BY m.user_id, u.is_admin
      ORDER BY m.user_id`,
  );
  return rows;
}

async function summarizeSsoMemberships(client) {
  const { rows } = await client.query(
    `SELECT m.source_provider_slug AS provider_slug, p.enabled AS provider_enabled,
            m.role, COUNT(*)::int AS membership_count,
            COUNT(DISTINCT m.user_id)::int AS user_count
       FROM workspace_memberships m
       LEFT JOIN sso_providers p ON p.slug = m.source_provider_slug
      WHERE m.source = 'sso'
      GROUP BY m.source_provider_slug, p.enabled, m.role
      ORDER BY m.source_provider_slug, m.role`,
  );
  return rows;
}

// Follows the lookup in services/workspace.js: the oldest workspace carrying
// the default name, otherwise the only workspace of the installation.
async function describeDefaultWorkspace(client) {
  const { rows } = await client.query(
    `SELECT id, LOWER(TRIM(name)) = LOWER($1) AS has_default_name
       FROM workspaces
      ORDER BY created_at, id`,
    [DEFAULT_WORKSPACE_NAME],
  );
  const named = rows.filter((row) => row.has_default_name).map((row) => row.id);
  const sole = rows.length === 1 ? rows[0].id : null;
  return {
    workspace_count: rows.length,
    workspace_ids_with_default_name: named,
    selected_workspace_id: named[0] || sole,
    selected_by: named.length > 0 ? "name" : sole ? "only_workspace" : null,
  };
}

async function findPendingAdminInvitations(client) {
  const { rows } = await client.query(
    `SELECT id AS invitation_id, workspace_id
       FROM workspace_invitations
      WHERE role = 'admin' AND accepted_at IS NULL
      ORDER BY created_at, id`,
  );
  return rows;
}

async function findConnectionsUsingCreatorAccess(client) {
  const { rows } = await client.query(
    `SELECT c.id AS connection_id, c.workspace_id, c.user_id, c.role_ceiling
       FROM operator_connections c
       JOIN workspaces w ON w.id = c.workspace_id AND w.created_by = c.user_id
       JOIN users u ON u.id = c.user_id
      WHERE c.status = 'active'
        AND u.email NOT LIKE '%@example.invalid'
        AND u.display_name IS DISTINCT FROM 'Deleted Account'
        AND (c.expires_at IS NULL OR c.expires_at > NOW())
        AND NOT EXISTS (
          SELECT 1 FROM workspace_memberships m
           WHERE m.workspace_id = c.workspace_id AND m.user_id = c.user_id)
      ORDER BY c.created_at, c.id`,
  );
  return rows;
}

// These tokens belong to the workspace and outlive their creator's access.
async function findActiveAutomationTokens(client) {
  const { rows } = await client.query(
    `SELECT t.workspace_id, t.name, t.token_prefix, t.scopes,
            TO_CHAR(t.expires_at, 'YYYY-MM-DD') AS expiration_date,
            t.created_by AS creator_user_id,
            ${accountStateSql("u")} AS creator_state,
            m.role AS creator_role
       FROM workspace_automation_tokens t
       LEFT JOIN users u ON u.id = t.created_by
       LEFT JOIN workspace_memberships m
         ON m.workspace_id = t.workspace_id AND m.user_id = t.created_by
      WHERE t.revoked_at IS NULL AND t.expires_at > NOW()
      ORDER BY t.workspace_id, t.name, t.id`,
  );
  return rows;
}

async function hasSingleAdminIndex(client) {
  const { rows } = await client.query(
    `SELECT EXISTS (
       SELECT 1 FROM pg_indexes
        WHERE schemaname = ANY (current_schemas(false))
          AND indexname = 'uq_one_admin_per_workspace') AS present`,
  );
  return rows[0].present;
}

async function collectReport(client, { inactiveDays = DEFAULT_INACTIVE_DAYS } = {}) {
  const schema = await detectSchema(client);
  const findings = {
    workspaces_without_admin: await findWorkspacesWithoutAdmin(client),
    creator_role_conflicts: await findCreatorRoleConflicts(client),
    workspaces_with_several_admins: await findWorkspacesWithSeveralAdmins(client),
    inactive_account_memberships: await findInactiveAccountMemberships(client),
    admins_without_recent_sign_in: await findAdminsWithoutRecentSignIn(client, inactiveDays),
    managers_without_recorded_origin: await findManagersWithoutRecordedOrigin(client, schema),
    pending_admin_invitations: await findPendingAdminInvitations(client),
    connections_using_creator_access: schema.operatorConnections
      ? await findConnectionsUsingCreatorAccess(client)
      : null,
    active_automation_tokens: schema.automationTokens
      ? await findActiveAutomationTokens(client)
      : null,
  };
  const generated = await client.query(
    "SELECT NOW() AS at, (SELECT MAX(version) FROM migrations) AS migration",
  );
  return {
    report_version: REPORT_VERSION,
    generated_at: generated.rows[0].at.toISOString(),
    latest_migration: generated.rows[0].migration,
    inactive_days: inactiveDays,
    single_admin_index_present: await hasSingleAdminIndex(client),
    summary: Object.fromEntries(
      Object.entries(findings).map(([name, items]) => [name, items === null ? null : items.length]),
    ),
    default_workspace: await describeDefaultWorkspace(client),
    system_admins: await describeSystemAdmins(client, schema),
    sso_memberships: schema.membershipSource ? await summarizeSsoMemberships(client) : null,
    ...findings,
  };
}

async function runReport(database, options) {
  const client = await database.connect();
  let releaseError;
  const onError = (error) => { releaseError = error; };
  client.on("error", onError);
  try {
    await client.query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
    await client.query("SET LOCAL statement_timeout = '60s'");
    await client.query("SET LOCAL lock_timeout = '5s'");
    return await collectReport(client, options);
  } finally {
    try {
      await client.query("ROLLBACK");
    } catch (error) {
      releaseError = error;
    }
    client.off("error", onError);
    client.release(releaseError);
  }
}

async function main(argv = process.argv.slice(2)) {
  const options = parseArguments(argv);
  // Connection logs would mix with the JSON document on standard output.
  logger.silent = true;
  try {
    const report = await runReport(pool, options);
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((error) => {
    // Driver messages can contain the host, user or database name.
    console.error(
      error.code === "USAGE"
        ? `${error.message}. Usage: workspace-access-report.js [--inactive-days <days>]`
        : `Workspace access report failed (${error.code || "unknown error"}). Nothing was changed.`,
    );
    process.exitCode = 1;
  });
}

module.exports = { collectReport, parseArguments, resolutionForWorkspaceWithoutAdmin, runReport };
