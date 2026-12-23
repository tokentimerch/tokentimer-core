"use strict";

// Audit trail for what an operator connection does without changing anything
// (ADR-0017): completed MCP handshakes and successful reads. Writes keep their
// own events.
//
// Two rules shape this module:
//  - It records what the API observed. A local adapter's handshake never
//    reaches the API, so a local connection shows up through its first read.
//  - It is best effort, like sign-in events: nothing was changed that would
//    have to be rolled back, so an audit failure is logged and the request
//    still succeeds.

const { pool } = require("../../db/database");
const { logger } = require("../../utils/logger");
const { writeAudit } = require("../audit");

const CONNECTION_INITIALIZED = "OPERATOR_CONNECTION_INITIALIZED";
const READ_ACTIVITY = "OPERATOR_READ_ACTIVITY";
const READ_GROUP_WINDOW = "1 hour";

// Route -> the catalog tool it serves. This mirrors
// packages/contracts/mcp/mcp-tool-catalog.json; a unit test keeps the two in
// step. The route template is used, never the URL, so no argument is recorded.
const READ_TOOL_BY_ROUTE = Object.freeze({
  "/api/v1/operator/whoami": "tt_whoami",
  "/api/v1/operator/tokens": "tt_list_tokens",
  "/api/v1/operator/tokens/:tokenId": "tt_get_token",
  "/api/v1/operator/tokens/:tokenId/similar": "tt_list_similar_tokens",
  "/api/v1/operator/sections": "tt_list_sections",
  "/api/v1/operator/groups/sources": "tt_list_group_sources",
  "/api/v1/operator/certificates": "tt_list_certificates",
  "/api/v1/operator/certificates/:identityId": "tt_get_certificate",
  "/api/v1/operator/certificates/:identityId/observations": "tt_get_certificate_observations",
  "/api/v1/operator/certificates/:identityId/explain": "tt_explain_certificate_state",
  "/api/v1/operator/agents": "tt_get_agent_health",
  "/api/v1/operator/jobs": "tt_list_jobs",
  "/api/v1/operator/jobs/:jobId": "tt_get_job",
  "/api/v1/operator/requests": "tt_list_my_requests",
  "/api/v1/operator/requests/:requestRecordId": "tt_get_action_request",
});

function writeActivity({ client, action, operator, transport, details }) {
  return writeAudit({
    client,
    actorUserId: operator.userId,
    subjectUserId: operator.userId,
    action,
    targetType: "operator_connection",
    targetId: null,
    workspaceId: operator.workspaceId,
    metadata: {
      via: "operator_connection",
      connection_id: operator.connectionId,
      transport,
      ...details,
    },
  });
}

// Database error text can quote row values, so only its code is logged.
function reportFailure(action, error) {
  logger.error("Operator activity audit write failed", { action, code: error?.code || null });
}

// Every completed handshake is its own event, however close together.
async function recordInitialization({ operator, transport, handshake }) {
  try {
    await writeActivity({ action: CONNECTION_INITIALIZED, operator, transport, details: { handshake } });
  } catch (error) {
    reportFailure(CONNECTION_INITIALIZED, error);
  }
}

// A read belongs to an existing group when the same connection already used the
// same tool within the window and has not initialized again since.
async function isGrouped(db, { operator, tool }) {
  const found = await db.query(
    `SELECT 1
       FROM audit_events seen
      WHERE seen.workspace_id = $1
        AND seen.action = $2
        AND seen.occurred_at > LOCALTIMESTAMP - INTERVAL '${READ_GROUP_WINDOW}'
        AND seen.metadata->>'connection_id' = $3
        AND seen.metadata->>'tool' = $4
        AND NOT EXISTS (
          SELECT 1
            FROM audit_events started
           WHERE started.workspace_id = seen.workspace_id
             AND started.action = $5
             AND started.occurred_at > seen.occurred_at
             AND started.metadata->>'connection_id' = $3
        )
      LIMIT 1`,
    [operator.workspaceId, READ_ACTIVITY, operator.connectionId, tool, CONNECTION_INITIALIZED],
  );
  return found.rows.length > 0;
}

async function recordRead({ operator, transport, route }) {
  const tool = READ_TOOL_BY_ROUTE[route] || "unlisted";
  const group = { operator, tool };
  try {
    // Most reads stop here, without a transaction or a lock.
    if (await isGrouped(pool, group)) return;
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      // Parallel first reads, on any API replica, must open one group.
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
        `operator-read:${operator.connectionId}:${tool}`,
      ]);
      if (!(await isGrouped(client, group))) {
        await writeActivity({ client, action: READ_ACTIVITY, operator, transport, details: { tool } });
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => {});
      throw error;
    } finally {
      client.release();
    }
  } catch (error) {
    reportFailure(READ_ACTIVITY, error);
  }
}

// Records a read once its handler has produced a successful answer, and before
// that answer leaves. Refused, invalid and not-found requests return no data
// and are not recorded.
function recordSuccessfulRead({ req, res, next, operator, transport, record = recordRead }) {
  const sendJson = res.json;
  res.json = function sendRecordedJson(body) {
    res.json = sendJson;
    if (res.statusCode >= 400) return sendJson.call(res, body);
    return record({ operator, transport, route: req.route?.path })
      .then(() => sendJson.call(res, body))
      .catch(next);
  };
}

module.exports = {
  CONNECTION_INITIALIZED,
  READ_ACTIVITY,
  READ_GROUP_WINDOW,
  READ_TOOL_BY_ROUTE,
  recordInitialization,
  recordRead,
  recordSuccessfulRead,
};
