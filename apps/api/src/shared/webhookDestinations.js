"use strict";

/**
 * Identity of a webhook destination, as the delivery worker records it in
 * alert_delivery_log. Kept identical to
 * apps/worker/src/shared/webhookDestinations.js by a parity test: a different
 * digest here would silently detach a channel from its own deliveries.
 */

const crypto = require("crypto");

function detectWebhookProviderKind(host) {
  const h = String(host || "").toLowerCase();
  if (h === "hooks.slack.com") return "slack";
  if (
    h === "discord.com" ||
    h.endsWith(".discord.com") ||
    h === "discordapp.com" ||
    h.endsWith(".discordapp.com")
  ) {
    return "discord";
  }
  if (
    h === "outlook.office.com" ||
    h === "webhook.office.com" ||
    h === "office365.com" ||
    h.endsWith(".office365.com") ||
    h.endsWith(".office.com")
  ) {
    return "teams";
  }
  if (h === "pagerduty.com" || h.endsWith(".pagerduty.com")) return "pagerduty";
  return null;
}

function resolveWebhookProviderKind(webhook) {
  const kind = String(webhook?.kind || "generic").trim().toLowerCase() || "generic";
  if (kind !== "generic") return kind;
  try {
    return detectWebhookProviderKind(new URL(webhook?.url).hostname) || kind;
  } catch (_err) {
    return kind;
  }
}

function webhookDestinationId(workspaceId, webhook) {
  const url = String(webhook?.url || "").trim();
  const value =
    resolveWebhookProviderKind(webhook) === "pagerduty"
      ? JSON.stringify([
          "pagerduty-destination-v1",
          String(workspaceId),
          url,
          String(webhook?.routingKey || "").trim(),
        ])
      : url;
  return crypto.createHash("sha256").update(value).digest("hex");
}

module.exports = { resolveWebhookProviderKind, webhookDestinationId };
