"use strict";

const { pool } = require("../db/database");
const Token = require("../db/models/Token");
const { writeAudit } = require("./audit");
const family = require("./credentials/automationTokenFamily");
const { safeCompareSha256Hex, sha256Hex } = require("./credentials/primitives");

const SCOPES = Object.freeze(["scan", "import", "cleanup"]);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SAFE_FIELDS = `id, workspace_id, name, token_prefix, scopes,
  inventory_token_id, created_at, expires_at, revoked_at,
  CASE WHEN revoked_at IS NOT NULL THEN 'revoked'
       WHEN expires_at <= NOW() THEN 'expired' ELSE 'active' END AS status`;

function tokenAuditMetadata(token) {
  return {
    automation_token_id: token.id,
    automation_token_prefix: token.token_prefix,
    automation_token_name: token.name,
  };
}

async function transaction(operation) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await operation(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function parseCreation(body = {}) {
  const { scopes, expires_in_days: days = 90, track_inventory: track = true } = body;
  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (name.length < 3 || name.length > 100 || /[\u0000-\u001f]/u.test(name) || family.containsEmbedded(name)) return null;
  if (!Array.isArray(scopes) || scopes.length === 0 || !scopes.every((scope) => SCOPES.includes(scope))) return null;
  if (!Number.isInteger(days) || days < 1 || days > 365 || typeof track !== "boolean") return null;
  return { name, scopes: [...new Set(scopes)], days, track };
}

async function createAutomationToken({ workspaceId, userId, options }) {
  const plaintextToken = family.generate();
  const { lookupPrefix } = family.parse(plaintextToken);
  return transaction(async (client) => {
    const { rows: [token] } = await client.query(
      `INSERT INTO workspace_automation_tokens
         (workspace_id, name, token_prefix, token_hash, scopes, created_by, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW() + $7 * INTERVAL '24 hours')
       RETURNING ${SAFE_FIELDS}`,
      [workspaceId, options.name, lookupPrefix, sha256Hex(plaintextToken), options.scopes, userId, options.days],
    );
    if (options.track) {
      const inventory = await Token.create({
        workspaceId,
        userId: null,
        name: options.name,
        expiration: token.expires_at.toISOString().slice(0, 10),
        type: "api_key",
        category: "key_secret",
        location: `TokenTimer automation token: ${lookupPrefix}`,
      }, { client });
      await client.query("UPDATE workspace_automation_tokens SET inventory_token_id = $2 WHERE id = $1", [token.id, inventory.id]);
      token.inventory_token_id = inventory.id;
    }
    await writeAudit({
      client, workspaceId, actorUserId: userId,
      action: "AUTOMATION_TOKEN_CREATED", targetType: "automation_token",
      metadata: { ...tokenAuditMetadata(token), scopes: token.scopes, expires_at: token.expires_at, inventory_token_id: token.inventory_token_id },
    });
    return { token, plaintextToken };
  });
}

async function listAutomationTokens(workspaceId) {
  const { rows } = await pool.query(
    `SELECT ${SAFE_FIELDS} FROM workspace_automation_tokens WHERE workspace_id = $1 ORDER BY created_at DESC, id`,
    [workspaceId],
  );
  return rows;
}

async function revokeAutomationToken({ workspaceId, tokenId, userId }) {
  return transaction(async (client) => {
    const { rows: [token] } = await client.query(
      `SELECT ${SAFE_FIELDS} FROM workspace_automation_tokens WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
      [workspaceId, tokenId],
    );
    if (!token || token.revoked_at) return token;
    const { rows: [revoked] } = await client.query(
      `UPDATE workspace_automation_tokens SET revoked_at = NOW(), inventory_token_id = NULL
       WHERE id = $1 RETURNING ${SAFE_FIELDS}`,
      [token.id],
    );
    if (token.inventory_token_id) {
      await client.query("DELETE FROM tokens WHERE workspace_id = $1 AND id = $2", [workspaceId, token.inventory_token_id]);
    }
    await writeAudit({
      client, workspaceId, actorUserId: userId,
      action: "AUTOMATION_TOKEN_REVOKED", targetType: "automation_token",
      metadata: tokenAuditMetadata(revoked),
    });
    return revoked;
  });
}

async function authenticateAutomationToken(raw) {
  const parsed = family.parse(raw);
  if (!parsed) return null;
  const { rows: [token] } = await pool.query(
    `SELECT id, workspace_id, name, token_prefix, scopes, token_hash
       FROM workspace_automation_tokens
      WHERE token_prefix = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
    [parsed.lookupPrefix],
  );
  const { token_hash: hash, ...principal } = token || {};
  return safeCompareSha256Hex(sha256Hex(parsed.raw), hash) ? principal : null;
}

module.exports = {
  UUID, parseCreation, createAutomationToken, listAutomationTokens, revokeAutomationToken,
  authenticateAutomationToken, tokenAuditMetadata,
};
