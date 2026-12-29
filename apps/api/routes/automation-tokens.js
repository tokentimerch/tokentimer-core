"use strict";

const router = require("express").Router();
const { getApiLimiter } = require("../middleware/rateLimit");
const { requireAuth } = require("../middleware/auth");
const { loadWorkspace, requireWorkspaceManager } = require("../services/rbac");
const {
  UUID, parseCreation, createAutomationToken, listAutomationTokens, revokeAutomationToken,
} = require("../services/automationTokens");

const manage = [
  getApiLimiter(),
  requireAuth,
  (req, res, next) => req.isWorkerCall || !req.user?.id
    ? res.status(401).json({ error: "A user session is required" })
    : next(),
  loadWorkspace,
  requireWorkspaceManager,
  (_req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  },
];

router.get("/api/v1/workspaces/:workspaceId/automation-tokens", ...manage, async (req, res, next) => {
  try {
    return res.json({ tokens: await listAutomationTokens(req.workspace.id) });
  } catch (error) {
    return next(error);
  }
});

router.post("/api/v1/workspaces/:workspaceId/automation-tokens", ...manage, async (req, res, next) => {
  const options = parseCreation(req.body || {});
  if (!options) {
    return res.status(400).json({ error: "Provide a valid name, scopes, and expiry between 1 and 365 days" });
  }
  try {
    return res.status(201).json(await createAutomationToken({
      workspaceId: req.workspace.id, userId: req.user.id, options,
    }));
  } catch (error) {
    if (error?.code === "INSUFFICIENT_ROLE") {
      return res.status(403).json({ error: error.message, code: error.code });
    }
    return next(error);
  }
});

router.delete("/api/v1/workspaces/:workspaceId/automation-tokens/:tokenId", ...manage, async (req, res, next) => {
  if (!UUID.test(req.params.tokenId)) return res.status(404).json({ error: "Automation token not found" });
  try {
    const token = await revokeAutomationToken({
      workspaceId: req.workspace.id, tokenId: req.params.tokenId, userId: req.user.id,
    });
    if (!token) return res.status(404).json({ error: "Automation token not found" });
    return res.json({ token });
  } catch (error) {
    if (error?.code === "INSUFFICIENT_ROLE") {
      return res.status(403).json({ error: error.message, code: error.code });
    }
    return next(error);
  }
});

module.exports = router;
