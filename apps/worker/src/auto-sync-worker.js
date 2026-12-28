/**
 * Auto-Sync Worker (Core)
 *
 * Processes scheduled integration scans from auto_sync_configs.
 * Picks up configs where next_sync_at <= NOW() and enabled = TRUE,
 * runs the corresponding scan, imports results, and updates status.
 * The API uses the same executor for on-demand syncs.
 *
 * Core supports github and gitlab only. Downstream compositions may replace
 * this worker to schedule additional supported integration providers.
 */

import { pool, withClient } from "./db.js";
import { isNodeEntrypoint } from "./is-node-entrypoint.js";
import { warnIfNodeUseEnvProxyUnsupported } from "./proxy-compat-check.js";
import { logger } from "./logger.js";
import { workerErrorCode } from "./worker-error-code.js";
import {
  cAutoSync,
  cAutoSyncItems,
  gAutoSyncLastRun,
  pushMetrics,
} from "./metrics.js";
import crypto from "crypto";
import axios from "axios";
import { isAutoSyncProviderAllowed } from "./auto-sync-providers.js";
import {
  formatAutoSyncError,
  formatImportErrorDetail,
  recordAutoSyncCompleted,
  recordAutoSyncFailure,
  recordAutoSyncRecovery,
  requestAutoSyncApi,
  sanitizeAutoSyncError,
  summarizeImportErrors,
} from "./shared/autoSyncFailure.js";
import {
  buildAutoSyncImportBody,
  gitlabFiltersForAutoSync,
} from "./shared/autoSyncImportBody.js";
import { sendOperationalIncidentEmail } from "./shared/opNotifications.js";
import {
  claimDueAutoSyncRuns,
  finishAutoSyncRun,
  renewAutoSyncLease,
  runContext,
  withCurrentRun,
} from "./shared/autoSyncRuns.js";

const DEFAULT_SCAN_MAX_ITEMS = 2000;

function readConfiguredScanMaxItems() {
  const value = process.env.AUTO_SYNC_MAX_ITEMS?.trim();
  if (!value) return undefined;

  const maxItems = Number(value);
  if (/^\d+$/.test(value) && maxItems >= 1 && maxItems <= DEFAULT_SCAN_MAX_ITEMS) {
    return maxItems;
  }

  logger.warn(`AUTO_SYNC_MAX_ITEMS must be an integer from 1 to ${DEFAULT_SCAN_MAX_ITEMS} and will be ignored`);
  return undefined;
}

const configuredScanMaxItems = readConfiguredScanMaxItems();

// Encryption helpers — must mirror systemSettings.js exactly
const KDF_SALT = "tokentimer-settings-encryption";

// Derive the key once per process; scryptSync is intentionally expensive.
let _encryptionKey = null;
let _legacyEncryptionKey = null;

function getEncryptionKey() {
  if (!_encryptionKey) {
    const secret = process.env.SESSION_SECRET || "";
    _encryptionKey = crypto.scryptSync(secret, KDF_SALT, 32);
  }
  return _encryptionKey;
}

// Legacy key used before the scrypt KDF was introduced (pre-v0.1 values)
function getLegacyEncryptionKey() {
  if (!_legacyEncryptionKey) {
    const secret = process.env.SESSION_SECRET || "";
    _legacyEncryptionKey = crypto.createHash("sha256").update(secret).digest();
  }
  return _legacyEncryptionKey;
}

function decryptWithKey(ciphertext, key) {
  const parts = ciphertext.split(":");
  if (parts.length !== 3) return null;
  const iv = Buffer.from(parts[0], "hex");
  const tag = Buffer.from(parts[1], "hex");
  const encrypted = parts[2];
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  let decrypted = decipher.update(encrypted, "hex", "utf8");
  decrypted += decipher.final("utf8");
  return decrypted;
}

function decrypt(ciphertext) {
  if (!ciphertext) return null;
  try {
    return decryptWithKey(ciphertext, getEncryptionKey());
  } catch (_) {
    try {
      return decryptWithKey(ciphertext, getLegacyEncryptionKey());
    } catch (e) {
      logger.error("Failed to decrypt auto-sync credentials", {
        error: e.message,
      });
      return null;
    }
  }
}

/**
 * Convert a local time (HH:MM) in a given IANA timezone to a UTC Date for
 * the given calendar date string (YYYY-MM-DD).
 */
function localTimeToUtc(dateStr, hours, minutes, tz) {
  // Parse the date string as if it were UTC, then adjust for the timezone offset
  const naive = new Date(
    `${dateStr}T${String(hours).padStart(2, "0")}:${String(minutes).padStart(2, "0")}:00Z`,
  );
  // Determine what local time `naive` represents in `tz` so we can compute the offset
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: tz,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).formatToParts(naive);
  const get = (type) => {
    const part = parts.find((x) => x.type === type);
    return part ? parseInt(part.value, 10) : 0;
  };
  const localInTz = new Date(
    Date.UTC(
      get("year"),
      get("month") - 1,
      get("day"),
      get("hour") === 24 ? 0 : get("hour"),
      get("minute"),
      get("second"),
    ),
  );
  // offset = localInTz - naive  (positive means tz is ahead of UTC)
  const offsetMs = localInTz.getTime() - naive.getTime();
  return new Date(naive.getTime() - offsetMs);
}

/**
 * Safely advance a date by N months without overflowing.
 * e.g. Jan 31 + 1 month = Feb 28 (or 29), not Mar 3.
 */
function addMonthsClamped(date, months) {
  const result = new Date(date);
  const targetMonth = result.getMonth() + months;
  result.setMonth(targetMonth);
  // If the day overflowed (e.g. 31 -> next month 3rd), clamp to last day
  if (result.getMonth() !== ((targetMonth % 12) + 12) % 12) {
    result.setDate(0); // sets to last day of previous month
  }
  return result;
}

/**
 * Compute the next sync time respecting user-chosen schedule_time and schedule_tz.
 *
 * 1. Figure out "today at HH:MM in the user's timezone" as a UTC timestamp.
 * 2. If that moment is still in the future, use it as the first sync.
 * 3. Otherwise, advance by one period and keep advancing until it is in the future.
 */
function computeNextSync(frequency, scheduleTime, scheduleTz) {
  const tz = scheduleTz || "UTC";
  const [rawH, rawM] = (scheduleTime || "09:00").split(":").map(Number);
  const h = Number.isFinite(rawH) ? rawH : 9;
  const m = Number.isFinite(rawM) ? rawM : 0;
  const nowUtc = new Date();

  // Get "today" in the user's timezone as YYYY-MM-DD
  const todayInTz = new Intl.DateTimeFormat("en-CA", {
    timeZone: tz,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(nowUtc);

  // Start with "today at the scheduled time" converted to UTC
  let candidate = localTimeToUtc(todayInTz, h, m, tz);

  // If that time has already passed, advance by one period
  function advance(d) {
    if (frequency === "monthly") return addMonthsClamped(d, 1);
    if (frequency === "weekly") return new Date(d.getTime() + 7 * 86400000);
    return new Date(d.getTime() + 86400000); // daily
  }

  // Keep advancing until the candidate is strictly in the future
  while (candidate <= nowUtc) {
    candidate = advance(candidate);
  }

  return candidate;
}

async function runAutoSync() {
  logger.info("Auto-sync worker started");
  const configs = await claimDueAutoSyncRuns();
  if (configs.length === 0) {
    logger.info("No auto-sync configs due");
    return;
  }
  logger.info(`Processing ${configs.length} auto-sync configs`);
  const results = await executeAutoSyncRuns(configs, { followUp: true });

  await pushMetrics("auto-sync").catch((e) =>
    logger.warn("Failed to push metrics", { errorCode: workerErrorCode(e) }),
  );

  // A provider failure or a replaced run ends normally. A rejection means that
  // PostgreSQL failed while the worker recorded the result, or just before it
  // sent the incident email. The scheduled job must report both.
  let stopped = 0;
  for (const [index, { status, reason }] of results.entries()) {
    if (status !== "rejected") continue;
    stopped += 1;
    logger.error("Auto-sync run stopped unexpectedly", {
      runId: configs[index].runId,
      workspace_id: configs[index].workspace_id,
      provider: configs[index].provider,
      errorCode: workerErrorCode(reason),
    });
  }
  if (stopped > 0) {
    throw new Error(`${stopped} auto-sync run(s) stopped unexpectedly`);
  }
  logger.info("Auto-sync worker finished");
}

async function runRequestedAutoSync(target, options) {
  const [config] = await claimDueAutoSyncRuns(1, { request: target, db: options?.db });
  if (!config) return false;
  const [result] = await executeAutoSyncRuns([config], options);
  if (result.status === "rejected") throw result.reason;
  return true;
}

// Executes configurations that are already claimed, whatever triggered them.
function executeAutoSyncRuns(configs, {
  db = pool,
  apiUrl = process.env.API_URL || "http://api:4000",
  http = axios,
  followUp = false,
} = {}) {
  return Promise.allSettled(configs.map(async (config) => {
    await executeAutoSyncRun(config, { db, apiUrl, http });
    if (followUp) {
      // Take one request queued during this run before the scheduled job exits.
      await runRequestedAutoSync({ configId: config.id, workspaceId: config.workspace_id });
    }
  }));
}

async function executeAutoSyncRun(config, { db, apiUrl, http }) {
    const pendingIncidentEmails = [];
    const deferIncidentEmail = (incident) =>
      pendingIncidentEmails.push(incident);
    let leaseLost = false;
    const leaseTimer = setInterval(() => {
      void renewAutoSyncLease(config, db).then((renewed) => {
        if (!renewed) leaseLost = true;
      }).catch(() => { leaseLost = true; });
    }, 60000);
    try {
        const {
          id,
          workspace_id,
          provider,
          credentials_encrypted,
          scan_params,
          frequency,
          schedule_time,
          schedule_tz,
          last_sync_status: previousStatus,
          created_by: createdBy,
          cleanup_obsolete: cleanupObsoleteFlag,
        } = config;
        const runLogContext = { runId: config.runId, workspace_id, provider };
        logger.info("Auto-sync run started", runLogContext);

        // Guard against stale rows (e.g. restored from an enterprise backup).
        // Core rejects providers outside the github/gitlab allowlist without
        // calling the scan API.
        if (!isAutoSyncProviderAllowed(provider)) {
          const nextSync = computeNextSync(
            frequency,
            schedule_time,
            schedule_tz,
          );
          const message = `Auto-sync for ${provider} is not available in this edition.`;
          await withCurrentRun(config, async (client) => {
            await recordAutoSyncFailure(client, {
              configId: id,
              workspaceId: workspace_id,
              provider,
              createdBy,
              previousStatus,
              errorMessage: message,
              nextSync,
              config,
            }, deferIncidentEmail);
            await finishAutoSyncRun(client, config, {
              status: "failed", error: message, errors: 1, nextSync,
            });
          }, db);
          logger.warn(message, runLogContext);
          cAutoSync.inc({ provider, status: "failure" });
          gAutoSyncLastRun.set(
            { provider, status: "failure" },
            Date.now() / 1000,
          );
          return;
        }

        try {
          // Decrypt credentials
          const credJson = decrypt(credentials_encrypted);
          if (!credJson) {
            throw new Error("Failed to decrypt credentials");
          }
          const creds = JSON.parse(credJson);

          // Validate that required credential fields are present before hitting
          // the scan endpoint, so missing-field errors surface with clear context
          // rather than an opaque 400 from the downstream API.
          const REQUIRED_CRED_FIELDS = {
            github: ["token"],
            gitlab: ["token"],
          };
          const missing = (REQUIRED_CRED_FIELDS[provider] || []).filter(
            (f) => !creds[f],
          );
          if (missing.length > 0) {
            const detail = missing.map((f) =>
              f in creds ? `${f} (empty)` : `${f} (absent)`,
            );
            throw new Error(
              `Invalid credentials for ${provider}: ${detail.join(", ")}. ` +
                `Re-save the auto-sync config with valid credentials.`,
            );
          }

          // Call the API's scan endpoint via HTTP
          const workerKey =
            process.env.WORKER_API_KEY || process.env.SESSION_SECRET;
          const authHeaders = workerKey
            ? { Authorization: `Bearer ${workerKey}` }
            : {};
          let scanUrl;
          let scanBody;
          const maxItems = configuredScanMaxItems ?? (scan_params?.maxItems || DEFAULT_SCAN_MAX_ITEMS);
          const filterRules = Array.isArray(scan_params?.filterRules)
            ? scan_params.filterRules
            : undefined;
          const cleanupObsolete =
            cleanupObsoleteFlag === true ||
            scan_params?.cleanupObsolete === true;

          switch (provider) {
            case "github":
              scanUrl = `${apiUrl}/api/v1/integrations/github/scan?workspace_id=${workspace_id}`;
              scanBody = {
                baseUrl: creds.baseUrl || "https://api.github.com",
                token: creds.token,
                include: scan_params?.include || {
                  tokens: true,
                  sshKeys: true,
                  deployKeys: true,
                  secrets: true,
                },
                maxItems,
                filterRules,
              };
              break;
            case "gitlab":
              scanUrl = `${apiUrl}/api/v1/integrations/gitlab/scan?workspace_id=${workspace_id}`;
              scanBody = {
                baseUrl: creds.baseUrl || "https://gitlab.com",
                token: creds.token,
                include: scan_params?.include || { tokens: true, keys: true },
                maxItems,
                filters: gitlabFiltersForAutoSync(
                  scan_params?.filters,
                  cleanupObsolete,
                ),
                filterRules,
              };
              break;
            default:
              throw new Error(`Unknown provider: ${provider}`);
          }

          // 1. Scan: discover items from the provider
          const scanResponse = await requestAutoSyncApi(config.runId, "scan", () =>
            http.post(scanUrl, { ...scanBody, auto_sync_run: runContext(config) }, {
              timeout: 120000,
              headers: authHeaders,
            }),
          );
          const scanResult = scanResponse.data;
          const itemsCount = scanResult?.items?.length || 0;
          const scanId = scanResult?.scan_id || null;
          if (!scanId || leaseLost) {
            throw new Error("Scan did not produce a current persisted scan");
          }

          // 2. Import: delegate to the existing import endpoint so deduplication,
          //    sanitization, type validation, and audit logging are identical to
          //    what a user gets when importing manually from the dashboard.
          let importedCount = 0;
          let importErrorCount = 0;
          let importErrors = [];
          let deletedCount = 0;
          let detachedCount = 0;
          let createdCount = 0;
          let updatedCount = 0;
          let cleanupComplete = true;
          let scanComplete = false;
          // A scan that legitimately finds zero items in a fully-scanned,
          // complete scope is still a real "everything here is now obsolete"
          // result -- it must still reach the import endpoint (with an empty
          // items array) so the cleanup engine gets a chance to run, not be
          // silently skipped just because there was nothing new to import.
          if (scanId) {
            const importUrl = `${apiUrl}/api/v1/integrations/import?workspace_id=${workspace_id}`;
            // The cleanup request itself is fully provider-agnostic: it just
            // points the shared cleanup engine at this scan's scan_id,
            // exactly like a manual import does. The engine (not this
            // worker) is the one place that knows which sub-scopes are
            // complete and safe to clean.
            let cleanup;
            if (cleanupObsolete && scanId) {
              cleanup = {
                enabled: true,
                provider,
                scanId,
                reason: "auto_sync_cleanup",
              };
            } else if (cleanupObsolete && !scanId) {
              // The scan endpoint didn't persist a scan record (e.g. it
              // couldn't resolve identity for this provider) -- refuse to
              // guess at scope rather than skip cleanup silently.
              logger.warn(
                `Auto-sync cleanup requested for ${provider} but the scan did not return a scan_id; skipping cleanup this run`,
                { workspace_id, configId: id },
              );
            }
            const importResponse = await requestAutoSyncApi(config.runId, "import", () =>
              http.post(
                importUrl,
                buildAutoSyncImportBody({
                  items: scanResult.items,
                  scanId,
                  cleanup,
                  autoSyncRun: runContext(config),
                  contactGroupIds: scan_params?.contactGroupIds,
                  filterRules: scan_params?.filterRules,
                }),
                { timeout: 60000, headers: authHeaders },
              ),
            );
            const importResult = importResponse.data || {};
            importedCount =
              (importResult.created_count || 0) +
              (importResult.updated_count || 0);
            createdCount = importResult.created_count || 0;
            updatedCount = importResult.updated_count || 0;
            importErrorCount = importResult.error_count || 0;
            importErrors = summarizeImportErrors(importResult.errors);
            deletedCount = importResult.deleted_count || 0;
            detachedCount = importResult.detached_count || 0;
            scanComplete = importResult.scan_complete === true;
            cleanupComplete = !cleanupObsolete || importResult.cleanup_complete === true;
            if (deletedCount > 0) {
              logger.info(
                `Auto-sync cleanup removed ${deletedCount} obsolete token(s) for config ${config.id}`,
              );
            }
          }

          // A run only counts as a real success if items that were scanned
          // actually made it into the workspace. Otherwise surface a 'partial'
          // status so the discrepancy between "sync completed" and "no tokens
          // visible" is visible to the user instead of silently reporting success.
          const syncStatus =
            !cleanupComplete || !scanComplete || (itemsCount > 0 && importedCount === 0)
              ? "partial"
              : importErrorCount > 0
                ? "partial"
                : "success";
          const syncError =
            syncStatus === "partial"
              ? sanitizeAutoSyncError([
                  !cleanupComplete || !scanComplete
                    ? "Scan or import was incomplete; associations were retained."
                    : itemsCount > 0 && importedCount === 0
                    ? `Scan found ${itemsCount} item(s) but none were imported (all failed validation or were rejected).`
                    : `${importErrorCount} of ${itemsCount} scanned item(s) failed to import.`,
                  formatImportErrorDetail(importErrors, importErrorCount),
                ]
                  .filter(Boolean)
                  .join(" "))
              : null;

          // Update config: success/partial
          const nextSync = computeNextSync(
            frequency,
            schedule_time,
            schedule_tz,
          );
          await withCurrentRun(config, async (client) => {
            await client.query(
            `UPDATE auto_sync_configs
             SET last_sync_at = NOW(), last_sync_status = $1, last_sync_error = $2,
                 last_sync_items_count = $3, updated_at = NOW()
             WHERE id = $4`,
            [syncStatus, syncError, importedCount, id],
            );

          // Scheduled runs must leave an audit trail like manual runs do
          // (AUTO_SYNC_TRIGGERED is only written by the API "run now" path).
          await recordAutoSyncCompleted(client, {
            configId: id,
            workspaceId: workspace_id,
            provider,
            createdBy,
            status: syncStatus,
            itemsScanned: itemsCount,
            itemsImported: importedCount,
            created: createdCount,
            updated: updatedCount,
            detached: detachedCount,
            deleted: deletedCount,
            errors: importErrorCount,
            error: syncError,
            importErrors,
          });

          // A 'success' run fully recovers the integration; reset the
          // consecutive-failure counter and clear any open bell incident.
          // 'partial' runs leave the counter untouched (not a full failure,
          // but not a clean recovery either).
          if (syncStatus === "success") {
            await recordAutoSyncRecovery(client, {
              configId: id,
              workspaceId: workspace_id,
            });
          }
          await finishAutoSyncRun(client, config, {
            status: syncStatus, discovered: itemsCount, created: createdCount,
            updated: updatedCount, detached: detachedCount, deleted: deletedCount,
            errors: importErrorCount, error: syncError, nextSync,
          });
          }, db);

          cAutoSync.inc({ provider, status: syncStatus });
          cAutoSyncItems.inc({ provider }, importedCount);
          gAutoSyncLastRun.set(
            { provider, status: syncStatus },
            Date.now() / 1000,
          );
          logger.info(
            `Auto-sync ${provider} completed: ${importedCount}/${itemsCount} items imported (${syncStatus})`,
            runLogContext,
          );
        } catch (syncErr) {
          logger.error(`Auto-sync ${provider} failed`, {
            ...runLogContext,
            error: formatAutoSyncError(syncErr),
            httpStatus: syncErr?.response?.status,
          });

          cAutoSync.inc({ provider, status: "failure" });
          gAutoSyncLastRun.set(
            { provider, status: "failure" },
            Date.now() / 1000,
          );
          const nextSync = computeNextSync(
            frequency,
            schedule_time,
            schedule_tz,
          );
          await withCurrentRun(config, async (client) => {
            await recordAutoSyncFailure(client, {
              configId: id,
              workspaceId: workspace_id,
              provider,
              createdBy,
              previousStatus,
              errorMessage: formatAutoSyncError(syncErr),
              httpStatus: syncErr?.response?.status || null,
              nextSync,
              config,
            }, deferIncidentEmail);
            await finishAutoSyncRun(client, config, {
              status: "failed", errors: 1,
              error: formatAutoSyncError(syncErr), nextSync,
            });
          }, db);
        }
    } finally {
      clearInterval(leaseTimer);
    }
    // The incident rows and sent timestamps must be visible to other workers
    // before the workspace-scoped email cap is checked.
    for (const incident of pendingIncidentEmails) {
      await withClient((client) => sendOperationalIncidentEmail(client, incident), db);
    }
}

// Entry point
if (isNodeEntrypoint(import.meta.url)) {
  warnIfNodeUseEnvProxyUnsupported();
  void (async () => {
    try {
      await runAutoSync();
      await pool.end();
      process.exit(0);
    } catch (error) {
      logger.error("Auto-sync worker fatal error", {
        error: error.message,
        stack: error.stack,
      });
      try {
        await pool.end();
      } catch (_err) {
        logger.debug("Non-critical operation failed", { error: _err.message });
      }
      process.exit(1);
    }
  })();
}

export { runAutoSync, runRequestedAutoSync, executeAutoSyncRuns, buildAutoSyncImportBody };
