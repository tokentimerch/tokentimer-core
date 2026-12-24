"use strict";

/**
 * Remembers the latest result of an alert channel test so that "Send test" can
 * count as evidence. Only a digest of the destination is stored.
 */

const crypto = require("crypto");
const { logger } = require("../../utils/logger");
const systemSettings = require("../systemSettings");
const { webhookDestinationId } = require("../../src/shared/webhookDestinations");

const RETENTION_DAYS = 90;
const TEST_OUTCOMES = Object.freeze({
  ACCEPTED: "accepted",
  FAILED: "failed",
  UNCERTAIN: "uncertain",
});

function digest(parts) {
  return crypto.createHash("sha256").update(JSON.stringify(parts)).digest("hex");
}

/** Changing the mail server makes an earlier test irrelevant. */
async function emailProviderFingerprint(db) {
  const values = await Promise.all(
    ["smtp_host", "smtp_port", "smtp_user", "smtp_from_email"].map((key) =>
      systemSettings.getSettingValue(db, key),
    ),
  );
  return digest(["email-provider-v1", ...values.map((value) => String(value ?? ""))]);
}

async function whatsAppProviderFingerprint(db) {
  const values = await Promise.all(
    ["twilio_account_sid", "twilio_whatsapp_from"].map((key) =>
      systemSettings.getSettingValue(db, key),
    ),
  );
  return digest(["whatsapp-provider-v1", ...values.map((value) => String(value ?? ""))]);
}

/**
 * Best effort by design: the operator's test already ran, so failing to record
 * it must not turn its real result into an error.
 */
async function recordAlertChannelTest(
  db,
  { workspaceId = null, channel, fingerprint, outcome, errorCode = null, userId = null },
) {
  try {
    const code = errorCode ? String(errorCode).slice(0, 128) : null;
    const target = workspaceId
      ? "(workspace_id, channel, target_fingerprint) WHERE workspace_id IS NOT NULL"
      : "(channel, target_fingerprint) WHERE workspace_id IS NULL";
    await db.query(
      `INSERT INTO alert_channel_tests
         (workspace_id, channel, target_fingerprint, outcome, error_code, tested_by_user_id, tested_at)
       VALUES ($1, $2, $3, $4, $5, $6, NOW())
       ON CONFLICT ${target} DO UPDATE
          SET outcome = EXCLUDED.outcome,
              error_code = EXCLUDED.error_code,
              tested_by_user_id = EXCLUDED.tested_by_user_id,
              tested_at = EXCLUDED.tested_at`,
      [workspaceId, channel, fingerprint, outcome, code, userId],
    );
    // A test of an unsaved destination leaves a row nothing refers to.
    await db.query(
      `DELETE FROM alert_channel_tests
        WHERE workspace_id IS NOT DISTINCT FROM $1::uuid
          AND tested_at < NOW() - make_interval(days => $2)`,
      [workspaceId, RETENTION_DAYS],
    );
    return true;
  } catch (error) {
    logger.warn("Alert channel test result was not recorded", {
      channel,
      error: error.message,
    });
    return false;
  }
}

module.exports = {
  TEST_OUTCOMES,
  emailProviderFingerprint,
  recordAlertChannelTest,
  webhookFingerprint: webhookDestinationId,
  whatsAppProviderFingerprint,
};
