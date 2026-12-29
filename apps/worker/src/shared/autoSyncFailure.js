import { logger } from "../logger.js";
import requestContext from "../../../api/utils/request-context.js";
import { sanitizeAutoSyncLocation } from "./autoSyncLocation.js";
import {
  raiseOperationalNotification,
  resolveOperationalNotification,
  sendOperationalIncidentEmail,
} from "./opNotifications.js";

// Consecutive failed runs at/above which an auto-sync incident escalates
// from a bell-only warning to a critical (emailed) incident.
const thresholdText = process.env.AUTO_SYNC_CRITICAL_THRESHOLD?.trim();
const thresholdNumber = Number(thresholdText);
const AUTO_SYNC_CRITICAL_THRESHOLD =
  /^[1-9]\d*$/.test(thresholdText || "") &&
  Number.isSafeInteger(thresholdNumber)
    ? thresholdNumber
    : 3;

export async function requestAutoSyncApi(runId, phase, send) {
  let response;
  try {
    response = await send();
    return response;
  } catch (error) {
    response = error?.response;
    throw error;
  } finally {
    // The API generates this reference. Do not log arbitrary headers or a
    // provider response body, which can contain credentials.
    const correlationId = response?.headers?.["x-request-id"];
    if (requestContext.isRequestCorrelationId(correlationId)) {
      logger.info("Auto-sync API response", { runId, phase, correlationId });
    }
  }
}

/**
 * Prefer API error body over generic Axios message for last_sync_error / audit.
 */
export function sanitizeAutoSyncError(value) {
  if (value == null) return null;
  const text = String(value);
  const safe = /^(?:Provider request failed \(HTTP \d{3}\)\.|Provider request timed out\.|Auto-sync failed; review provider access and scan settings\.|Scan or import was incomplete; associations were retained\.|Scan found \d+ item\(s\) but none were imported \(all failed validation or were rejected\)\.|\d+ of \d+ scanned item\(s\) failed to import\.|Integration host is not listed in (?:VAULT|AZURE_VAULT|GITHUB|GITLAB)_ADDRESS_ALLOWLIST\.)$/;
  return safe.test(text) ? text : "Auto-sync failed; review provider access and scan settings.";
}

export function formatAutoSyncError(err) {
  const status = Number(err?.response?.status);
  const { code, setting } = err?.response?.data || {};
  if (status === 400 && code === "INTEGRATION_HOST_ALLOWLIST_DENIED") {
    // Only our own wording passes the filter. Anything else keeps the status line.
    const message = `Integration host is not listed in ${setting}.`;
    if (sanitizeAutoSyncError(message) === message) return message;
  }
  if (Number.isInteger(status) && status >= 400 && status <= 599) return `Provider request failed (HTTP ${status}).`;
  if (["ECONNABORTED", "ETIMEDOUT"].includes(err?.code)) return "Provider request timed out.";
  return "Auto-sync failed; review provider access and scan settings.";
}

/**
 * Bounded per-item error sample from the import endpoint response, suitable
 * for audit metadata (mirrors summarizeImportErrors in the API import route).
 */
export function summarizeImportErrors(errors) {
  return (Array.isArray(errors) ? errors : []).slice(0, 5).map((e) => ({
    item: "Imported item",
    error: sanitizeAutoSyncError(e?.error || "unknown error").substring(0, 300),
  }));
}

/**
 * Human-readable "Details: ..." suffix for last_sync_error so partial runs
 * explain which items failed validation and why, not just how many.
 */
export function formatImportErrorDetail(importErrors, totalErrorCount = 0) {
  const sample = Array.isArray(importErrors) ? importErrors : [];
  if (sample.length === 0) return "";
  const shown = sample
    .slice(0, 3)
    .map((e) => `${e.item}: ${e.error}`)
    .join("; ");
  const remaining =
    Math.max(totalErrorCount, sample.length) - Math.min(3, sample.length);
  const more = remaining > 0 ? ` (+${remaining} more)` : "";
  return `Details: ${shown}${more}`.substring(0, 800);
}

function nonEmptyText(value) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  return text && !/^(undefined|null|n\/a|-)$/i.test(text) ? text : null;
}

function autoSyncIncidentContext({ configId, workspaceId, provider, config }) {
  // Only copy known, non-secret scan fields; credentials_encrypted stays out.
  const scan = config?.scan_params || {};
  const context = {
    ...(nonEmptyText(provider) ? { provider: provider.trim() } : {}),
    ...(nonEmptyText(configId) ? { auto_sync_config_id: configId } : {}),
    ...(nonEmptyText(workspaceId) ? { workspace_id: workspaceId } : {}),
    ...(nonEmptyText(config?.connection_key)
      ? { connection_key: config.connection_key.trim() }
      : {}),
  };
  const location =
    provider === "github" || provider === "gitlab"
      ? scan.baseUrl
      : provider === "vault"
        ? scan.address
        : provider === "azure"
          ? scan.vaultUrl
          : null;
  const safeLocation = sanitizeAutoSyncLocation(location);
  if (safeLocation) context.location = safeLocation;
  if (
    provider === "aws" &&
    !["all-regions", "global"].includes(scan.scanMode) &&
    nonEmptyText(scan.region) &&
    !["all-regions", "global"].includes(scan.region)
  ) {
    context.region = scan.region.trim();
  }
  if (provider === "gcp" && nonEmptyText(scan.projectId)) {
    context.project_id = scan.projectId.trim();
  }
  return context;
}

async function resolveAuditSubjectUserId(client, workspaceId, createdBy) {
  if (createdBy) return createdBy;
  const adminRes = await client.query(
    `SELECT user_id FROM workspace_memberships
     WHERE workspace_id = $1 AND role = 'admin'
     ORDER BY user_id ASC LIMIT 1`,
    [workspaceId],
  );
  if (adminRes.rows[0]?.user_id) return adminRes.rows[0].user_id;
  const mgrRes = await client.query(
    `SELECT user_id FROM workspace_memberships
     WHERE workspace_id = $1 AND role = 'workspace_manager'
     ORDER BY user_id ASC LIMIT 1`,
    [workspaceId],
  );
  return mgrRes.rows[0]?.user_id || null;
}

async function writeAutoSyncAudit(
  client,
  { workspaceId, subjectUserId, action, metadata },
) {
  if (!subjectUserId) return;
  await client.query(
    `INSERT INTO audit_events
       (actor_user_id, subject_user_id, action, target_type, target_id, channel, metadata, workspace_id)
     VALUES (NULL, $1, $2, 'auto_sync_config', NULL, NULL, $3, $4)`,
    [subjectUserId, action, metadata, workspaceId],
  );
}

/**
 * Emit AUTO_SYNC_COMPLETED audit after a scheduled worker run finishes with
 * success or partial status. Manual runs write AUTO_SYNC_TRIGGERED from the
 * API; without this, scheduled runs left no audit trail unless they failed.
 */
export async function recordAutoSyncCompleted(
  client,
  {
    configId,
    workspaceId,
    provider,
    createdBy = null,
    status,
    itemsScanned = null,
    itemsImported = null,
    created = null,
    updated = null,
    detached = null,
    deleted = null,
    errors = null,
    error = null,
    importErrors = null,
  },
) {
  try {
    const subjectUserId = await resolveAuditSubjectUserId(
      client,
      workspaceId,
      createdBy,
    );
    await writeAutoSyncAudit(client, {
      workspaceId,
      subjectUserId,
      action: "AUTO_SYNC_COMPLETED",
      metadata: {
        provider,
        status,
        items_scanned: itemsScanned,
        items_imported: itemsImported,
        ...(created != null ? { created } : {}),
        ...(updated != null ? { updated } : {}),
        ...(detached != null ? { detached } : {}),
        ...(deleted != null ? { deleted } : {}),
        ...(errors != null ? { errors } : {}),
        ...(error ? { error } : {}),
        ...(Array.isArray(importErrors) && importErrors.length > 0
          ? { import_errors: importErrors }
          : {}),
        config_id: configId,
      },
    });
  } catch (err) {
    logger.warn("Audit write failed (AUTO_SYNC_COMPLETED)", {
      error: err.message,
      workspace_id: workspaceId,
      provider,
    });
  }
}

/**
 * Persist auto-sync failure and emit AUTO_SYNC_FAILED audit on first transition
 * into failed state (avoids hourly duplicate audit rows). Also tracks a
 * consecutive_failures counter and raises a bell notification: warning on the
 * first failure, escalating to critical once AUTO_SYNC_CRITICAL_THRESHOLD
 * consecutive failures are reached.
 * The worker defers critical email until after its config transaction commits.
 */
export async function recordAutoSyncFailure(
  client,
  {
    configId,
    workspaceId,
    provider,
    createdBy = null,
    previousStatus = null,
    errorMessage,
    httpStatus = null,
    nextSync,
    config = null,
  },
  deferIncidentEmail = null,
) {
  const updateRes = await client.query(
    `UPDATE auto_sync_configs
     SET last_sync_at = NOW(), last_sync_status = 'failed',
         last_sync_error = $1, next_sync_at = $2, updated_at = NOW(),
         consecutive_failures = consecutive_failures + 1
     WHERE id = $3 AND workspace_id = $4
     RETURNING consecutive_failures`,
    [errorMessage, nextSync, configId, workspaceId],
  );
  if (!updateRes.rows[0]) return;
  const consecutiveFailures = updateRes.rows[0].consecutive_failures;

  if (workspaceId) {
    const critical = consecutiveFailures >= AUTO_SYNC_CRITICAL_THRESHOLD;
    const context = autoSyncIncidentContext({
      configId,
      workspaceId,
      provider,
      config,
    });
    const incidentMetadata = {
      ...context,
      ...(nonEmptyText(configId) ? { config_id: configId } : {}),
      ...(httpStatus == null ? {} : { http_status: httpStatus }),
      consecutive_failures: consecutiveFailures,
    };
    const notifId = await raiseOperationalNotification(client, {
      workspaceId,
      tokenId: null,
      category: "auto_sync",
      type: "auto_sync_failed",
      severity: critical ? "critical" : "warning",
      dedupeKey: `auto_sync_failed:${configId}`,
      title: critical
        ? `Auto-sync failing repeatedly: ${provider}`
        : `Auto-sync failed: ${provider}`,
      message: errorMessage || "Auto-sync run failed",
      metadata: incidentMetadata,
    });
    if (notifId && critical) {
      const incidentEmail = {
        notificationId: notifId,
        workspaceId,
        tokenId: null,
        category: "auto_sync",
        title: `Auto-sync failing repeatedly: ${provider}`,
        message: errorMessage || "Auto-sync run failed",
        metadata: incidentMetadata,
      };
      if (deferIncidentEmail) deferIncidentEmail(incidentEmail);
      else await sendOperationalIncidentEmail(client, incidentEmail);
    }
  }

  if (previousStatus === "failed") return;

  try {
    const subjectUserId = await resolveAuditSubjectUserId(
      client,
      workspaceId,
      createdBy,
    );
    await writeAutoSyncAudit(client, {
      workspaceId,
      subjectUserId,
      action: "AUTO_SYNC_FAILED",
      metadata: {
        provider,
        error: errorMessage,
        http_status: httpStatus,
        config_id: configId,
        consecutive_failures: consecutiveFailures,
      },
    });
  } catch (err) {
    logger.warn("Audit write failed (AUTO_SYNC_FAILED)", {
      error: err.message,
      workspace_id: workspaceId,
      provider,
    });
  }
}

/**
 * Reset the consecutive-failure counter and resolve any open auto-sync
 * notification for this config. Call on a fully successful sync run so that
 * the bell incident clears once the integration recovers.
 */
export async function recordAutoSyncRecovery(
  client,
  { configId, workspaceId },
) {
  try {
    await client.query(
      `UPDATE auto_sync_configs
       SET consecutive_failures = 0
       WHERE id = $1 AND workspace_id = $2 AND consecutive_failures != 0`,
      [configId, workspaceId],
    );
    if (workspaceId) {
      await resolveOperationalNotification(
        client,
        workspaceId,
        `auto_sync_failed:${configId}`,
      );
    }
  } catch (err) {
    logger.warn("recordAutoSyncRecovery failed", {
      error: err.message,
      workspace_id: workspaceId,
      config_id: configId,
    });
  }
}
