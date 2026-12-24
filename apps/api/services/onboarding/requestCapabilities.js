"use strict";

// Evaluates the edition's capabilities for one request. Shared by the
// onboarding guide and the Control Center so both give the same answer about
// what this edition, deployment and role can use.

const { pool } = require("../../db/database");
const { logger } = require("../../utils/logger");
const { isSmtpConfigured } = require("../systemSettings");
const { isCertOpsEnabled } = require("../certops/settings");
const {
  UNKNOWN,
  evaluateCapabilities,
  hasCapabilityContextProviders,
  readCapabilityContext,
} = require("./capabilities");

async function settle(fn, fallback = UNKNOWN) {
  try {
    return await fn();
  } catch (e) {
    logger.warn("Onboarding signal unavailable", { error: e.message });
    return fallback;
  }
}

// Mirrors the admin guard: trust a hydrated flag, otherwise ask the database.
async function resolveIsSystemAdmin(req) {
  if (req.user?.is_admin === true) return true;
  return settle(async () => {
    const { rows } = await pool.query(
      "SELECT is_admin FROM users WHERE id = $1 LIMIT 1",
      [req.user.id],
    );
    return rows[0]?.is_admin === true;
  }, false);
}

async function readSignals() {
  const [smtpConfigured, certopsEnabled] = await Promise.all([
    settle(() => isSmtpConfigured(pool)),
    settle(() => isCertOpsEnabled({ dbPool: pool })),
  ]);
  return { smtpConfigured, certopsEnabled };
}

async function evaluateRequestCapabilities(req) {
  const signals = await readSignals();
  const isSystemAdmin = await resolveIsSystemAdmin(req);
  const workspaceRole = req.authz?.workspaceRole || null;
  const edition = hasCapabilityContextProviders()
    ? await readCapabilityContext(pool, {
        workspaceId: req.workspace.id,
        user: { id: req.user.id, workspaceRole, isSystemAdmin },
      })
    : undefined;
  const items = evaluateCapabilities({
    workspaceRole: req.authz?.workspaceRole,
    isSystemAdmin,
    ...signals,
    edition,
  });
  return { items, viewer: { workspaceRole, isSystemAdmin } };
}

module.exports = { evaluateRequestCapabilities, resolveIsSystemAdmin, settle };
