"use strict";

const { rateLimit } = require("express-rate-limit");
const { requireAuth } = require("./auth");
const { automationBearer, hasCookies, isAutomationRoute } = require("./automation-token-boundary");
const { authenticateAutomationToken, UUID } = require("../services/automationTokens");
const { pool } = require("../db/database");

function createAutomationLimiter({ limit = 30, store } = {}) {
  return rateLimit({
    windowMs: 60_000,
    limit,
    keyGenerator: (req) => `automation-token:${req.automationToken.id}`,
    ...(store ? { store } : {}),
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: { error: "Automation token rate limit exceeded", code: "AUTOMATION_TOKEN_RATE_LIMIT" },
  });
}

const automationLimiter = createAutomationLimiter();

function allowAutomationToken(scope, { authenticate = authenticateAutomationToken, limiter, tokenOnly = false } = {}) {
  return async function authenticateIntegrationAutomation(req, res, next) {
    const raw = automationBearer(req);
    if (!raw) {
      if (tokenOnly) return res.status(401).json({ error: "Automation token required" });
      return requireAuth(req, res, next);
    }
    if (!isAutomationRoute(req.originalUrl.split("?")[0], req) ||
        hasCookies(req) || req.user || req.isAuthenticated?.() || req.isWorkerCall) {
      return res.status(401).json({ error: "Automation tokens require a listed route and a cookie-free request" });
    }
    try {
      const token = await authenticate(raw);
      if (!token) return res.status(401).json({ error: "Invalid automation token" });
      req.automationToken = token;
      const tokenLimiter = limiter || req.app?.locals?.automationTokenLimiter || automationLimiter;
      return tokenLimiter(req, res, (error) => {
        if (error) return next(error);
        if (!token.scopes.includes(scope)) {
          return res.status(403).json({ error: "Automation token scope denied", code: "AUTOMATION_SCOPE_DENIED" });
        }
        for (const source of [req.query, req.body, req.params]) {
          for (const key of ["workspace_id", "workspaceId"]) {
            if (Object.hasOwn(source || {}, key) &&
                (typeof source[key] !== "string" || source[key].toLowerCase() !== token.workspace_id)) {
              return res.status(403).json({ error: "Automation token workspace mismatch", code: "AUTOMATION_WORKSPACE_MISMATCH" });
            }
          }
        }
        req.authz = { ...req.authz, workspaceRole: "workspace_manager" };
        return next();
      });
    } catch (error) {
      return next(error);
    }
  };
}

function enforceAutomationImportProvenance(req, res, { itemCount, isBound }) {
  if (!req.automationToken) return true;
  for (let index = 0; index < itemCount; index += 1) {
    if (!isBound(index)) {
      res.status(403).json({
        error: "Automation imports must include only items from the referenced scan",
        code: "AUTOMATION_IMPORT_ITEM_MISMATCH",
      });
      return false;
    }
  }
  return true;
}

function requireAutomationImportScan(provider, db = pool) {
  return async (req, res, next) => {
    if (!req.automationToken) return next();
    const { scan_id: scanId, cleanup } = req.body || {};
    if (cleanup?.enabled === true && !req.automationToken.scopes.includes("cleanup")) {
      return res.status(403).json({ error: "Automation token cleanup scope required", code: "AUTOMATION_SCOPE_DENIED" });
    }
    if (typeof scanId !== "string" || !UUID.test(scanId) ||
        [cleanup?.scanId, cleanup?.scan_id].some((id) => id !== undefined && id !== scanId)) {
      return res.status(400).json({ error: "Automation imports require one top-level scan_id" });
    }
    try {
      const { rows } = await db.query(
        `SELECT id FROM integration_scans
          WHERE id = $1 AND workspace_id = $2 AND completed_at IS NOT NULL
            AND ($3::text IS NULL OR provider = $3)`,
        [scanId, req.workspace.id, provider],
      );
      if (!rows[0]) return res.status(403).json({ error: "No matching completed scan in this workspace" });
      return next();
    } catch (error) {
      return next(error);
    }
  };
}

module.exports = {
  allowAutomationToken,
  createAutomationLimiter,
  requireAutomationImportScan,
  enforceAutomationImportProvenance,
};
