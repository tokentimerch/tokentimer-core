#!/usr/bin/env node
"use strict";

/**
 * List former system admins who still have Manager access that no recorded
 * invitation or role change explains. The query runs in a read-only
 * transaction and the command changes nothing.
 *
 * After an upgrade, run it when every API replica runs 0.24.0 or later. An older
 * replica can still add access to this list.
 *
 * The JSON output identifies users and workspaces by ID only.
 *
 * Usage, inside the API container:
 * node apps/api/scripts/former-system-admin-access.js
 */

const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { findManagerAccessWithoutRecordedGrant } = require("../services/systemAdminAccess");

const REPORT_VERSION = 1;

async function findRecordedSystemAdmins(client) {
  const { rows } = await client.query(
    `SELECT subject_user_id AS user_id, TO_CHAR(MAX(occurred_at), 'YYYY-MM-DD') AS last_event_date
       FROM audit_events
      WHERE action = 'SYSTEM_ADMIN_CHANGED'
         OR (action = 'MEMBERSHIP_SYNCED_FROM_SSO' AND metadata->>'change' = 'admin_granted')
      GROUP BY subject_user_id`,
  );
  return new Map(rows.map((row) => [row.user_id, row.last_event_date]));
}

async function collectReport(client) {
  const recorded = await findRecordedSystemAdmins(client);
  const former = new Map();
  const others = new Set();
  for (const { user_id: userId, ...access } of await findManagerAccessWithoutRecordedGrant(client)) {
    if (!recorded.has(userId)) {
      others.add(userId);
      continue;
    }
    if (!former.has(userId)) {
      former.set(userId, {
        user_id: userId,
        last_system_admin_event_date: recorded.get(userId),
        workspaces: [],
      });
    }
    former.get(userId).workspaces.push(access);
  }
  const { rows } = await client.query("SELECT NOW() AS at");
  return {
    report_version: REPORT_VERSION,
    generated_at: rows[0].at.toISOString(),
    former_system_admins: [...former.values()],
    // No system admin event is on record for these people.
    other_user_ids_without_recorded_grant: [...others],
  };
}

async function runReport(database) {
  const client = await database.connect();
  let releaseError;
  const onError = (error) => { releaseError = error; };
  client.on("error", onError);
  try {
    await client.query("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY");
    await client.query("SET LOCAL statement_timeout = '60s'");
    return await collectReport(client);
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
  if (argv.length > 0) throw Object.assign(new Error("This command takes no options"), { code: "USAGE" });
  // Connection logs would mix with the JSON document on standard output.
  logger.silent = true;
  try {
    process.stdout.write(`${JSON.stringify(await runReport(pool), null, 2)}\n`);
  } finally {
    await pool.end();
  }
}

if (require.main === module) {
  main().catch((error) => {
    // Driver messages can contain the host, user or database name.
    console.error(
      error.code === "USAGE"
        ? `${error.message}.`
        : `Former system admin report failed (${error.code || "unknown error"}). Nothing was changed.`,
    );
    process.exitCode = 1;
  });
}

module.exports = { collectReport, runReport };
