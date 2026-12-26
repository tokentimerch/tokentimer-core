"use strict";

const express = require("express");
const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { getApiLimiter } = require("../middleware/rateLimit");
const { requireAuth } = require("../middleware/auth");
const {
  loadWorkspace,
  requireWorkspaceMembership,
} = require("../services/rbac");
const { contactGroupRemovalImpact } = require("../services/contactGroupImpact");

const router = express.Router({ mergeParams: true });

router.get(
  "/api/v1/workspaces/:id/contact-groups/removal-impact",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    if (!["admin", "workspace_manager"].includes(req.authz?.workspaceRole)) {
      return res.status(403).json({ error: "Forbidden", code: "FORBIDDEN" });
    }
    const text = (value) =>
      typeof value === "string" && value.trim() ? value.trim() : null;
    const contactId = text(req.query.contact_id);
    const webhookName = text(req.query.webhook_name);
    if (Boolean(contactId) === Boolean(webhookName)) {
      return res.status(400).json({
        error: "Provide either contact_id or webhook_name",
        code: "VALIDATION_ERROR",
      });
    }
    try {
      return res.json(
        await contactGroupRemovalImpact(pool, {
          workspaceId: req.workspace.id,
          contactId,
          webhookName,
        }),
      );
    } catch (err) {
      logger.error("Contact group removal impact error", {
        error: err.message,
      });
      return res.status(500).json({
        error: "Failed to check contact groups",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

module.exports = router;
