const { assertOutboundUrl, isAllowedOutboundUrl, OUTBOUND_POLICY_DENIED } = require("@tokentimer/config/network");
const { normalizeMetricSettings, deploymentMetricLabelOptions, readSystemMetricPolicy, systemMetricSettingsError, assertMetricSettingsEditable, HIGH_CARDINALITY_LABELS, EXPLICIT_SELECTION_LABELS } = require("../services/autoSyncMetricLabels");
const { pool } = require("../db/database");
const { logger } = require("../utils/logger");
const { writeAudit } = require("../services/audit");
const { requireAuth } = require("../middleware/auth");
const {
  getApiLimiter,
  getDomainCheckerLookupLimiter,
} = require("../middleware/rateLimit");
const systemSettings = require("../services/systemSettings");
const {
  AUTO_SYNC_MULTI_CONFIG_HREF,
  multiConfigEnabled,
  isMultiConfigActivationError,
  multiConfigDisabledBody,
  normalizeConnectionName,
  validateAutoSyncSettings,
  preserveIntegrationSelection,
  scanSettingsEqual,
  sanitizePublicAutoSyncError,
} = require("../services/autoSyncProvenance");
const {
  loadWorkspace,
  requireWorkspaceMembership,
  authorize,
} = require("../services/rbac");
const { formatDateYmd } = require("../services/integrationUtils");
const {
  validateAutoSyncCredentials,
} = require("../services/autoSyncCredentials");
const {
  getDomainCheckerDiscoveryMaxResults,
  getDomainCheckerImportMaxCertificates,
} = require("../services/planLimits");
const {
  lookupDomain,
  normalizeHostname,
  normalizeRootDomain,
  isWithinRootDomain,
  fetchHostnameCertificate,
  liveCertificateImportSkipDetail,
} = require("../services/domainChecker");
const {
  bridgeEndpointCertificateObservation,
} = require("../services/certops/monitorBridge");
const { containsPrivateKeyMaterial } = require("../utils/secretMaterial");
const {
  PRIVATE_KEY_MATERIAL_REJECTED,
} = require("../middleware/reject-key-material");
const {
  replaceAssetContactGroups,
} = require("../src/shared/replaceAssetContactGroups");
const {
  interpretContactGroupWrite,
  canonicalLegacyContactGroupId,
} = require("../src/shared/contactGroups");
const {
  assertContactGroupIds,
} = require("../src/shared/assertContactGroupIds");

const DNS_LIVE_CERT_SKIP_DETAILS = new Set([
  "live_certificate_dns_unresolved",
  "live_certificate_dns_temporary",
]);

function hasBodyField(body, key) {
  return Object.prototype.hasOwnProperty.call(body || {}, key);
}

function interpretBodyContactGroups(body) {
  return interpretContactGroupWrite({
    contactGroupIds: body?.contact_group_ids,
    contactGroupId: body?.contact_group_id,
    hasPlural: hasBodyField(body, "contact_group_ids"),
    hasSingular: hasBodyField(body, "contact_group_id"),
  });
}

function invalidContactGroupResponse(res) {
  return res.status(400).json({
    error: "Invalid contact_group_id for workspace",
    code: "VALIDATION_ERROR",
  });
}

async function membershipIdsForAssetWrite(client, workspaceId, body) {
  const membership = interpretBodyContactGroups(body);
  if (membership.action === "set") {
    await assertContactGroupIds(client, workspaceId, membership.ids);
    return membership.ids;
  }
  return [];
}

const router = require("express").Router();

function domainMonitorAuditFields(monitor) {
  let origin = null;
  try {
    const url = new URL(monitor.url);
    if (url.protocol === "http:" || url.protocol === "https:") {
      origin = url.origin;
    }
  } catch {
    // Legacy malformed URLs can still be identified by their monitor ID.
  }
  return { monitor_id: monitor.id, url: origin };
}

function autoSyncNotificationHref(provider, configId, workspaceId) {
  const href = `/dashboard?import=${encodeURIComponent(provider || "")}&autoSyncManage=1`;
  return typeof configId === "string" && configId.trim()
    ? `${href}&autoSyncConfigId=${encodeURIComponent(configId.trim())}&workspace=${encodeURIComponent(workspaceId)}`
    : href;
}

function publicToolErrors(toolErrors) {
  if (!Array.isArray(toolErrors) || toolErrors.length === 0) return undefined;
  return toolErrors.map((error) => ({
    tool: error.tool || "unknown",
    code: error.code || "DOMAIN_CHECKER_TOOL_ERROR",
    message: error.message || "Discovery tool failed",
  }));
}

async function withDbTransaction(work) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackErr) {
      /* connection may already be closed */
    }
    throw error;
  } finally {
    client.release();
  }
}

const IMPORT_RUN_ID_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;
const IMPORT_RUN_MAX_TOTAL = 100000;

function attachLongRunningDomainImportSocket(req, res) {
  try {
    res.setHeader("X-Accel-Buffering", "no");
  } catch (_) {}
  try {
    if (req.socket) {
      const ms = Number(process.env.DOMAIN_CHECKER_IMPORT_SOCKET_TIMEOUT_MS);
      if (Number.isFinite(ms) && ms > 0) req.socket.setTimeout(ms);
      else req.socket.setTimeout(0);
    }
  } catch (_) {}
}

function normalizeTokenSectionInput(value) {
  if (value === undefined || value === null || value === "") return null;
  const parts = Array.isArray(value) ? value : String(value).split(",");
  const flat = [];
  for (const p of parts) {
    if (p === undefined || p === null || p === "") continue;
    if (typeof p === "string") {
      for (const piece of p.split(",")) {
        const t = piece.trim();
        if (t) flat.push(t.slice(0, 200));
      }
    } else {
      const s = String(p).trim();
      if (s) flat.push(s.slice(0, 200));
    }
  }
  const uniq = [...new Set(flat)];
  return uniq.length ? uniq : null;
}

async function recordCertOpsMonitorObservation(options) {
  try {
    await bridgeEndpointCertificateObservation({
      dbPool: pool,
      ...options,
    });
  } catch (err) {
    logger.warn("CertOps monitor bridge failed", {
      workspaceId: options.workspaceId,
      domainMonitorId: options.domainMonitorId,
      code: err.code || null,
      error: err.message,
    });
  }
}

// ============================================================
// AUTO-SYNC CONFIGURATION ENDPOINTS
// ============================================================

const CORE_AUTO_SYNC_PROVIDERS = ["github", "gitlab"];

function isCoreAutoSyncProvider(provider) {
  return CORE_AUTO_SYNC_PROVIDERS.includes(provider);
}

/**
 * Convert a local time (HH:MM) in a given IANA timezone to a UTC Date for
 * the given calendar date string (YYYY-MM-DD).
 */
function localTimeToUtcApi(dateStr, hours, minutes, tz) {
  const naive = new Date(
    `${dateStr}T${String(hours).padStart(2, "0")}:${String(minutes).padStart(2, "0")}:00Z`,
  );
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
  const offsetMs = localInTz.getTime() - naive.getTime();
  return new Date(naive.getTime() - offsetMs);
}

function addMonthsClampedApi(date, months) {
  const result = new Date(date);
  const targetMonth = result.getMonth() + months;
  result.setMonth(targetMonth);
  if (result.getMonth() !== ((targetMonth % 12) + 12) % 12) {
    result.setDate(0);
  }
  return result;
}

/**
 * Compute the next sync timestamp respecting user-chosen schedule_time and timezone.
 * If "today at schedule_time" is still in the future, that is the first sync.
 * Otherwise, advance by frequency until we find a future time.
 */
function computeNextSyncAt(frequency, scheduleTime, scheduleTz) {
  const tz = scheduleTz || "UTC";
  const [rawH, rawM] = (scheduleTime || "09:00").split(":").map(Number);
  const h = Number.isFinite(rawH) ? rawH : 9;
  const m = Number.isFinite(rawM) ? rawM : 0;
  const nowUtc = new Date();

  const todayInTz = new Intl.DateTimeFormat("en-CA", {
    timeZone: tz,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(nowUtc);

  let candidate = localTimeToUtcApi(todayInTz, h, m, tz);

  function advance(d) {
    if (frequency === "monthly") return addMonthsClampedApi(d, 1);
    if (frequency === "weekly") return new Date(d.getTime() + 7 * 86400000);
    return new Date(d.getTime() + 86400000);
  }

  while (candidate <= nowUtc) {
    candidate = advance(candidate);
  }

  return candidate;
}

// Dashboard stores the checkbox in scan_params.cleanupObsolete and (now)
// also sends cleanup_obsolete. Accept either so a config created from only
// the nested flag still drives scheduled cleanup.
function resolveCleanupObsoleteFlag(cleanup_obsolete, scan_params) {
  if (cleanup_obsolete === true) return true;
  if (cleanup_obsolete === false) return false;
  return Boolean(
    scan_params &&
    typeof scan_params === "object" &&
    scan_params.cleanupObsolete === true,
  );
}

// System-wide defaults use the same environment > database > default settings resolver.
router.get("/api/v1/admin/auto-sync/metrics", getApiLimiter(), requireAuth, async (req, res) => {
  try {
    const admin = await pool.query("SELECT is_admin FROM users WHERE id = $1", [req.user.id]);
    if (!admin.rows[0]?.is_admin) return res.status(403).json({ error: "System admin required" });
    const policy = await readSystemMetricPolicy(pool);
    res.json({ ...policy, enabled: policy.enabled === true, ...deploymentMetricLabelOptions() });
  } catch (_error) { res.status(500).json({ error: "Failed to load auto-sync metric settings" }); }
});
router.put("/api/v1/admin/auto-sync/metrics", getApiLimiter(), requireAuth, async (req, res) => {
  try {
    const admin = await pool.query("SELECT is_admin FROM users WHERE id = $1", [req.user.id]);
    if (!admin.rows[0]?.is_admin) return res.status(403).json({ error: "System admin required" });
    const body = req.body || {};
    if (typeof body.enabled !== "boolean" || !Array.isArray(body.labels) || systemMetricSettingsError(body))
      return res.status(400).json({ error: "Invalid auto-sync metric defaults" });
    const options = deploymentMetricLabelOptions();
    const payload = { ...body };
    const currentPolicy = await readSystemMetricPolicy(pool);
    if (currentPolicy.locked) delete payload.override_metrics;
    if (currentPolicy.monitoring_group_locked) delete payload.override_monitoring_group;
    if (currentPolicy.labels_locked) delete payload.labels;
    else if (options.extra_labels_locked) {
      const previous = await systemSettings.getJsonSetting(pool, "auto_sync_metrics", "labels");
      // Explicit selections remain editable within the deployment allowlist.
      const editable = label => !HIGH_CARDINALITY_LABELS.includes(label) ||
        (EXPLICIT_SELECTION_LABELS.includes(label) && options.extra_labels.includes(label));
      payload.labels = [...body.labels.filter(editable),
        ...(Array.isArray(previous.value) ? previous.value.filter(label => !editable(label)) : [])];
    }
    await systemSettings.saveJsonColumn(pool, "auto_sync_metrics", payload, req.user.id, { strictKeys: true });
    const policy = await readSystemMetricPolicy(pool);
    res.json({ ...policy, enabled: policy.enabled === true, ...options });
  } catch (_error) { res.status(500).json({ error: "Failed to save auto-sync metric settings" }); }
});

// Activation is an operator action after draining old workers and verifying
// the fenced worker image. It cannot be reversed while multiple configs exist.
router.get("/api/v1/admin/auto-sync/activation", getApiLimiter(), requireAuth,
  async (req, res) => {
    const admin = await pool.query("SELECT is_admin FROM users WHERE id = $1", [req.user.id]);
    if (!admin.rows[0]?.is_admin) return res.status(403).json({ error: "System admin required" });
    const { rows } = await pool.query(
      "SELECT multi_config_enabled, activated_at FROM auto_sync_feature_state WHERE id = TRUE",
    );
    res.json({
      enabled: rows[0]?.multi_config_enabled === true,
      activated_at: rows[0]?.activated_at || null,
      href: AUTO_SYNC_MULTI_CONFIG_HREF,
    });
  });

router.post("/api/v1/admin/auto-sync/activation", getApiLimiter(), requireAuth,
  async (req, res) => {
    const admin = await pool.query("SELECT is_admin FROM users WHERE id = $1", [req.user.id]);
    if (!admin.rows[0]?.is_admin) return res.status(403).json({ error: "System admin required" });
    if (req.body?.workers_drained !== true || req.body?.worker_image_verified !== true) {
      return res.status(400).json({ error: "Confirm workers_drained and worker_image_verified" });
    }
    const result = await pool.query(
      `UPDATE auto_sync_feature_state SET multi_config_enabled = TRUE,
         activated_at = COALESCE(activated_at, NOW()),
         activated_by = COALESCE(activated_by, $1)
       WHERE id = TRUE RETURNING multi_config_enabled, activated_at`,
      [req.user.id],
    );
    res.json({ enabled: result.rows[0]?.multi_config_enabled, activated_at: result.rows[0]?.activated_at });
  });

// List auto-sync configs for a workspace
router.get(
  "/api/v1/workspaces/:id/auto-sync",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, provider, connection_key AS name, scan_params, frequency, schedule_time, schedule_tz,
                enabled, last_sync_at, last_sync_status, last_sync_error,
                last_sync_items_count, next_sync_at, created_at, updated_at,
                cleanup_obsolete, scan_version, run_generation, pending_manual_run, metrics_settings
         FROM auto_sync_configs WHERE workspace_id = $1 ORDER BY provider, LOWER(connection_key), id`,
        [req.workspace.id],
      );
      const { extra_labels, ...metricPolicy } = await readSystemMetricPolicy(pool);
      res.json({ metric_label_policy: { extra_labels, system: metricPolicy }, items: result.rows.map((row) => ({
        ...row, last_sync_error: sanitizePublicAutoSyncError(row.last_sync_error),
      })) });
    } catch (e) {
      logger.error("Auto-sync list error", { error: e.message });
      res.status(500).json({ error: "Failed to list auto-sync configs" });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/auto-sync/:configId/runs",
  getApiLimiter(), requireAuth, loadWorkspace, requireWorkspaceMembership,
  async (req, res) => {
    const limit = req.query.limit === undefined ? 25 : Number(req.query.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) return res.status(400).json({ error: "Invalid limit" });
    const cursor = req.query.cursor ? String(req.query.cursor) : null;
    let before = null;
    if (cursor) {
      try {
        const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
        if (!Number.isSafeInteger(parsed.generation) || parsed.generation < 1) throw new Error("invalid");
        before = parsed;
      } catch (_) { return res.status(400).json({ error: "Invalid cursor" }); }
    }
    const config = await pool.query(
      "SELECT 1 FROM auto_sync_configs WHERE id = $1 AND workspace_id = $2",
      [req.params.configId, req.workspace.id],
    );
    if (!config.rowCount) return res.status(404).json({ error: "Auto-sync config not found" });
    const result = await pool.query(
      `SELECT run_id, trigger, generation, scan_version, started_at, finished_at,
              status, settings_snapshot, discovered_count, created_count, updated_count,
              detached_count, deleted_count, error_count, error_text AS error
         FROM auto_sync_runs WHERE config_id_snapshot = $1 AND workspace_id = $2
           AND ($3::bigint IS NULL OR generation < $3)
        ORDER BY generation DESC LIMIT $4`,
      [req.params.configId, req.workspace.id, before?.generation || null, limit + 1],
    );
    const hasMore = result.rows.length > limit;
    const items = result.rows.slice(0, limit);
    const tail = items.at(-1);
    res.json({ items: items.map((row) => ({
      ...row, error: sanitizePublicAutoSyncError(row.error),
    })), next_cursor: hasMore
      ? Buffer.from(JSON.stringify({ generation: Number(tail.generation) })).toString("base64url")
      : null });
  },
);

// Create auto-sync config
router.post(
  "/api/v1/workspaces/:id/auto-sync",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("auto_sync.manage"),
  async (req, res) => {
    try {
      const settingsError = validateAutoSyncSettings(req.body || {});
      if (settingsError) return res.status(400).json({ error: settingsError });
      const {
        provider,
        credentials,
        scan_params,
        frequency,
        schedule_time,
        schedule_tz,
        cleanup_obsolete,
        name,
      } = req.body || {};
      if (!provider || !credentials) {
        return res
          .status(400)
          .json({ error: "provider and credentials are required" });
      }
      const credError = validateAutoSyncCredentials(provider, credentials);
      if (credError) {
        return res.status(400).json({ error: credError });
      }
      // Check provider is allowed
      if (!isCoreAutoSyncProvider(provider)) {
        return res.status(403).json({
          error: `Auto-sync for ${provider} is not available in this edition.`,
          code: "FEATURE_NOT_AVAILABLE",
        });
      }
      // Encrypt credentials
      const credJson =
        typeof credentials === "string"
          ? credentials
          : JSON.stringify(credentials);
      const encrypted = systemSettings.encrypt
        ? systemSettings.encrypt(credJson)
        : require("../services/systemSettings").encrypt(credJson);
      if (!encrypted) {
        return res.status(500).json({ error: "Failed to encrypt credentials" });
      }
      // Compute next_sync_at respecting user-chosen time and timezone
      const effFreq = frequency || "daily";
      const effTime = schedule_time || "09:00";
      const effTz = schedule_tz || "UTC";
      const nextSync = computeNextSyncAt(effFreq, effTime, effTz);
      const normalizedName = normalizeConnectionName(name || provider);
      if (!normalizedName) {
        return res.status(400).json({ error: "Name must contain 1–255 characters" });
      }

      const result = await withDbTransaction(async (client) => {
        await client.query(
          "SELECT pg_advisory_xact_lock(hashtext($1))",
          [`auto-sync:${req.workspace.id}:${provider}`],
        );
        const { rows: existing } = await client.query(
          `SELECT id FROM auto_sync_configs WHERE workspace_id = $1 AND provider = $2 FOR UPDATE`,
          [req.workspace.id, provider],
        );
        if (existing.length > 0 && !(await multiConfigEnabled(client))) {
          const error = new Error(multiConfigDisabledBody().error);
          error.code = "MULTI_CONFIG_DISABLED";
          throw error;
        }
        return client.query(
        `INSERT INTO auto_sync_configs
          (workspace_id, provider, credentials_encrypted, scan_params, frequency, schedule_time, schedule_tz, next_sync_at, created_by, cleanup_obsolete, connection_key, metrics_settings)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id, provider, connection_key AS name, scan_params, frequency, schedule_time, schedule_tz, enabled, next_sync_at, created_at, cleanup_obsolete, metrics_settings`,
        [
          req.workspace.id,
          provider,
          encrypted,
          scan_params || {},
          effFreq,
          effTime,
          effTz,
          nextSync,
          req.user.id,
          resolveCleanupObsoleteFlag(cleanup_obsolete, scan_params),
          normalizedName,
          normalizeMetricSettings(req.body.metrics_settings),
        ],
        );
      });
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "AUTO_SYNC_CREATED",
          targetType: "auto_sync",
          targetId: null,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: {
            config_id: result.rows[0].id,
            provider,
            enabled: result.rows[0].enabled,
            frequency: result.rows[0].frequency,
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed (AUTO_SYNC_CREATED)", {
          error: _err.message,
        });
      }
      res.status(201).json(result.rows[0]);
    } catch (e) {
      if (isMultiConfigActivationError(e)) {
        return res.status(409).json(multiConfigDisabledBody());
      }
      if (e.code === "23505") {
        return res.status(409).json({
          error: "A configuration with this name already exists for this provider",
        });
      }
      logger.error("Auto-sync create error", { error: e.message });
      res.status(500).json({ error: "Failed to create auto-sync config" });
    }
  },
);

// Update auto-sync config
router.put(
  "/api/v1/workspaces/:id/auto-sync/:configId",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("auto_sync.manage"),
  async (req, res) => {
    try {
      const settingsError = validateAutoSyncSettings(req.body || {});
      if (settingsError) return res.status(400).json({ error: settingsError });
      const result = await withDbTransaction(async (client) => {
        const existing = await client.query(
          `SELECT provider, scan_params, enabled, cleanup_obsolete, frequency, schedule_time, schedule_tz, active_run_id, metrics_settings FROM auto_sync_configs WHERE id = $1 AND workspace_id = $2 FOR UPDATE`,
          [req.params.configId, req.workspace.id],
        );
        if (existing.rows.length === 0) {
          return res.status(404).json({ error: "Auto-sync config not found" });
        }
        if (!isCoreAutoSyncProvider(existing.rows[0].provider)) {
          return res.status(403).json({
            error: `Auto-sync for ${existing.rows[0].provider} is not available in this edition.`,
            code: "FEATURE_NOT_AVAILABLE",
          });
        }

        const {
          credentials,
          scan_params,
          frequency,
          schedule_time,
          schedule_tz,
          enabled,
          cleanup_obsolete,
          name,
        } = req.body || {};
        const updates = [];
        const values = [];
        let idx = 1;
        let scanAffecting = false;

        if (credentials !== undefined) {
          const credError = validateAutoSyncCredentials(
            existing.rows[0].provider,
            credentials,
          );
          if (credError) {
            return res.status(400).json({ error: credError });
          }
          const credJson =
            typeof credentials === "string"
              ? credentials
              : JSON.stringify(credentials);
          const encrypted = systemSettings.encrypt
            ? systemSettings.encrypt(credJson)
            : require("../services/systemSettings").encrypt(credJson);
          updates.push(`credentials_encrypted = $${idx++}`);
          values.push(encrypted);
          scanAffecting = true;
        }
        if (scan_params !== undefined) {
          const nextScanParams = preserveIntegrationSelection(scan_params, existing.rows[0].scan_params);
          updates.push(`scan_params = $${idx++}`);
          values.push(nextScanParams);
          scanAffecting = !scanSettingsEqual(nextScanParams, existing.rows[0].scan_params) || scanAffecting;
        }
        if (frequency !== undefined) {
          updates.push(`frequency = $${idx++}`);
          values.push(frequency);
        }
        if (schedule_time !== undefined) {
          updates.push(`schedule_time = $${idx++}`);
          values.push(schedule_time);
        }
        if (schedule_tz !== undefined) {
          updates.push(`schedule_tz = $${idx++}`);
          values.push(schedule_tz);
        }
        if (enabled !== undefined) {
          updates.push(`enabled = $${idx++}`);
          values.push(enabled);
          if (enabled === false) updates.push("consecutive_failures = 0");
          scanAffecting = enabled !== existing.rows[0].enabled || scanAffecting;
        }
        if (cleanup_obsolete !== undefined) {
          updates.push(`cleanup_obsolete = $${idx++}`);
          values.push(cleanup_obsolete === true);
          scanAffecting = (cleanup_obsolete === true) !== existing.rows[0].cleanup_obsolete || scanAffecting;
        } else if (
          scan_params !== undefined &&
          scan_params &&
          typeof scan_params === "object" &&
          typeof scan_params.cleanupObsolete === "boolean"
        ) {
          updates.push(`cleanup_obsolete = $${idx++}`);
          values.push(scan_params.cleanupObsolete === true);
          scanAffecting = (scan_params.cleanupObsolete === true) !== existing.rows[0].cleanup_obsolete || scanAffecting;
        }
        if (name !== undefined) {
          const normalizedName = normalizeConnectionName(name);
          if (!normalizedName) return res.status(400).json({ error: "Name must contain 1–255 characters" });
          updates.push(`connection_key = $${idx++}`);
          values.push(normalizedName);
        }
        if (req.body.metrics_settings !== undefined) {
          updates.push(`metrics_settings = $${idx++}`);
          const policy = await readSystemMetricPolicy(client);
          values.push(assertMetricSettingsEditable(existing.rows[0].metrics_settings, req.body.metrics_settings, policy));
        }
        if (scanAffecting) {
          updates.push("scan_version = scan_version + 1");
          updates.push("active_run_id = NULL");
          updates.push("lease_owner = NULL");
          updates.push("lease_until = NULL");
          if ((enabled ?? existing.rows[0].enabled) === true) {
            updates.push("pending_replacement_run = TRUE");
            updates.push("next_sync_at = NOW()");
          }
        }
        if (!scanAffecting && (frequency !== undefined || schedule_time !== undefined || schedule_tz !== undefined)
            && !existing.rows[0].active_run_id) {
          updates.push(`next_sync_at = CASE WHEN pending_manual_run OR pending_replacement_run THEN NOW() ELSE $${idx++} END`);
          values.push(computeNextSyncAt(frequency ?? existing.rows[0].frequency,
            schedule_time ?? existing.rows[0].schedule_time, schedule_tz ?? existing.rows[0].schedule_tz));
        }
        updates.push(`updated_at = NOW()`);

        if (updates.length <= 1) {
          return res.status(400).json({ error: "No fields to update" });
        }

        values.push(req.params.configId, req.workspace.id);
        if (scanAffecting) {
          await client.query(
            `UPDATE auto_sync_runs SET status = 'superseded', finished_at = NOW()
              WHERE run_id = (SELECT active_run_id FROM auto_sync_configs
                WHERE id = $1 AND workspace_id = $2) AND status = 'running'`,
            [req.params.configId, req.workspace.id],
          );
        }
        const updated = await client.query(
          `UPDATE auto_sync_configs SET ${updates.join(", ")}
           WHERE id = $${idx++} AND workspace_id = $${idx}
           RETURNING id, provider, connection_key AS name, scan_params, frequency, schedule_time, schedule_tz, enabled, next_sync_at, updated_at, cleanup_obsolete, scan_version, metrics_settings`,
          values,
        );
        if (updated.rows.length > 0 && enabled === false) {
          await client.query(
            `UPDATE operational_notifications
                SET resolved_at = NOW(), updated_at = NOW()
              WHERE workspace_id = $1 AND dedupe_key = $2 AND resolved_at IS NULL`,
            [req.workspace.id, `auto_sync_failed:${req.params.configId}`],
          );
        }
        return updated;
      });
      if (res.headersSent) return;
      if (result.rows.length === 0) {
        return res.status(404).json({ error: "Auto-sync config not found" });
      }
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "AUTO_SYNC_UPDATED",
          targetType: "auto_sync_config",
          targetId: req.params.configId,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: {
            config_id: result.rows[0].id,
            frequency: result.rows[0].frequency,
            scan_version: result.rows[0].scan_version,
            provider: result.rows[0].provider,
            enabled: result.rows[0].enabled,
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed (AUTO_SYNC_UPDATED)", {
          error: _err.message,
        });
      }
      res.json(result.rows[0]);
    } catch (e) {
      if (e.code === "AUTO_SYNC_METRICS_MANAGED") return res.status(409).json({ error: e.message, code: e.code });
      if (e.code === "23505" || e.code === "23514") {
        return res.status(409).json({ error: "Configuration name is already in use or invalid" });
      }
      logger.error("Auto-sync update error", { error: e.message });
      res.status(500).json({ error: "Failed to update auto-sync config" });
    }
  },
);

// Delete auto-sync config
router.delete(
  "/api/v1/workspaces/:id/auto-sync/:configId",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("auto_sync.manage"),
  async (req, res) => {
    try {
      const result = await withDbTransaction(async (client) => {
        const config = await client.query(
          `SELECT id, provider, connection_key, active_run_id FROM auto_sync_configs
            WHERE id = $1 AND workspace_id = $2 FOR UPDATE`,
          [req.params.configId, req.workspace.id],
        );
        if (!config.rowCount) return { rows: [] };
        const links = await client.query(
          `SELECT l.token_id FROM auto_sync_token_links l
            JOIN tokens t ON t.id = l.token_id
           WHERE l.config_id = $1 ORDER BY l.token_id FOR UPDATE OF t`,
          [req.params.configId],
        );
        for (const link of links.rows) {
          await client.query(
            `INSERT INTO auto_sync_token_link_events
              (token_id, token_id_snapshot, workspace_id, config_id, config_name, event, reason)
             VALUES ($1,$1,$2,$3,$4,'detached','configuration_deleted')`,
            [link.token_id, req.workspace.id, req.params.configId, config.rows[0].connection_key],
          );
        }
        await client.query(
          `DELETE FROM auto_sync_token_links WHERE config_id = $1`,
          [req.params.configId],
        );
        await client.query(
          `UPDATE tokens SET auto_sync_managed = FALSE
            WHERE id = ANY($1::integer[]) AND auto_sync_managed = TRUE
              AND NOT EXISTS (SELECT 1 FROM auto_sync_token_links l WHERE l.token_id = tokens.id)`,
          [links.rows.map((row) => row.token_id)],
        );
        await client.query(
          `UPDATE auto_sync_runs SET status = 'superseded', finished_at = NOW()
            WHERE run_id = $1 AND status = 'running'`,
          [config.rows[0].active_run_id],
        );
        const deleted = await client.query(
          "DELETE FROM auto_sync_configs WHERE id = $1 AND workspace_id = $2 RETURNING provider",
          [req.params.configId, req.workspace.id],
        );
        if (deleted.rows.length > 0) {
          await client.query(
            `UPDATE operational_notifications
                SET resolved_at = NOW(), updated_at = NOW()
              WHERE workspace_id = $1 AND dedupe_key = $2 AND resolved_at IS NULL`,
            [req.workspace.id, `auto_sync_failed:${req.params.configId}`],
          );
        }
        return deleted;
      });
      if (result.rows.length === 0) {
        return res.status(404).json({ error: "Auto-sync config not found" });
      }
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "AUTO_SYNC_DELETED",
          targetType: "auto_sync",
          targetId: null,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: { provider: result.rows[0].provider, config_id: req.params.configId },
        });
      } catch (_err) {
        logger.warn("Audit write failed (AUTO_SYNC_DELETED)", {
          error: _err.message,
        });
      }
      res.json({ success: true });
    } catch (e) {
      logger.error("Auto-sync delete error", { error: e.message });
      res.status(500).json({ error: "Failed to delete auto-sync config" });
    }
  },
);

// Trigger manual sync now
router.post(
  "/api/v1/workspaces/:id/auto-sync/:configId/run",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("auto_sync.manage"),
  async (req, res) => {
    try {
      const existing = await pool.query(
        `SELECT id, provider, enabled FROM auto_sync_configs WHERE id = $1 AND workspace_id = $2`,
        [req.params.configId, req.workspace.id],
      );
      if (existing.rows.length === 0) {
        return res.status(404).json({ error: "Auto-sync config not found" });
      }
      if (!existing.rows[0].enabled) {
        return res
          .status(404)
          .json({ error: "Auto-sync config not found or disabled" });
      }
      if (!isCoreAutoSyncProvider(existing.rows[0].provider)) {
        return res.status(403).json({
          error: `Auto-sync for ${existing.rows[0].provider} is not available in this edition.`,
          code: "FEATURE_NOT_AVAILABLE",
        });
      }

      // A running job keeps one durable, coalesced follow-up request.
      const result = await pool.query(
        `UPDATE auto_sync_configs SET pending_manual_run = TRUE,
             next_sync_at = CASE WHEN active_run_id IS NULL THEN NOW() ELSE next_sync_at END,
             updated_at = NOW()
         WHERE id = $1 AND workspace_id = $2 AND enabled = TRUE
         RETURNING id, provider, next_sync_at, pending_manual_run`,
        [req.params.configId, req.workspace.id],
      );
      if (result.rows.length === 0) {
        return res
          .status(404)
          .json({ error: "Auto-sync config not found or disabled" });
      }
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "AUTO_SYNC_TRIGGERED",
          targetType: "auto_sync_config",
          targetId: req.params.configId,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: { provider: result.rows[0].provider, config_id: result.rows[0].id },
        });
      } catch (_err) {
        logger.warn("Audit write failed (AUTO_SYNC_TRIGGERED)", {
          error: _err.message,
        });
      }
      res.json({
        success: true,
        message: "Sync queued",
        config: result.rows[0],
      });
    } catch (e) {
      logger.error("Auto-sync run error", { error: e.message });
      res.status(500).json({ error: "Failed to trigger sync" });
    }
  },
);

// Operational notifications for the dashboard bell (auto-sync failures, deferred alerts,
// and persisted operational_notifications rows raised by delivery-worker/auto-sync-worker)
router.get(
  "/api/v1/workspaces/:id/notifications",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    try {
      const role = req.authz?.workspaceRole;
      const isPrivileged = role === "admin" || role === "workspace_manager";

      const items = [];

      if (isPrivileged) {
        const failedSync = await pool.query(
          `SELECT id, provider, last_sync_error, last_sync_at
           FROM auto_sync_configs
           WHERE workspace_id = $1 AND enabled = TRUE AND last_sync_status = 'failed'
           ORDER BY last_sync_at DESC NULLS LAST`,
          [req.workspace.id],
        );
        for (const row of failedSync.rows) {
          const provider = row.provider || "integration";
          const errText = String(row.last_sync_error || "Unknown error").trim();
          items.push({
            id: `auto-sync-failed-${row.id || provider}`,
            kind: "error",
            text: `Auto-sync failed for ${provider}: ${errText}`,
            href: autoSyncNotificationHref(provider, row.id, req.workspace.id),
            provider,
            autoSyncConfigId: row.id,
          });
        }

        const deferred = await pool.query(
          `SELECT COUNT(*)::int AS count
           FROM alert_queue aq
           LEFT JOIN tokens t ON t.id = aq.token_id
           LEFT JOIN certops_agents ca ON ca.id = aq.certops_agent_id
           WHERE COALESCE(t.workspace_id, ca.workspace_id) = $1
             AND aq.status = 'pending'
             AND aq.error_message = 'OUT_OF_WINDOW'`,
          [req.workspace.id],
        );
        const deferredCount = deferred.rows?.[0]?.count || 0;
        if (deferredCount > 0) {
          items.push({
            id: "alerts-out-of-window",
            kind: "info",
            text:
              deferredCount === 1
                ? "1 alert waiting for delivery window"
                : `${deferredCount} alerts waiting for delivery window`,
            href: "/control-center",
            count: deferredCount,
          });
        }
      }

      // Managers see workspace incidents; other members only see incidents
      // about tokens they own. Count all visible unread rows independently of
      // the bounded display list.
      const unreadRes = await pool.query(
        `SELECT COUNT(*)::int AS count
           FROM operational_notifications n
           LEFT JOIN operational_notification_reads r
             ON r.notification_id = n.id AND r.user_id = $2
           LEFT JOIN tokens t ON t.id = n.token_id AND t.workspace_id = n.workspace_id
          WHERE n.workspace_id = $1
            AND n.resolved_at IS NULL
            AND (n.category <> 'delivery' OR n.token_id IS NULL OR t.id IS NOT NULL)
            AND r.notification_id IS NULL
            AND ($3 = TRUE OR (n.category <> 'auto_sync' AND t.user_id = $2))`,
        [req.workspace.id, req.user.id, isPrivileged],
      );
      const opRows = await pool.query(
        `SELECT n.id, n.category, n.type, n.severity, n.title, n.message,
                n.metadata, n.created_at, n.updated_at, n.token_id,
                (r.notification_id IS NOT NULL) AS is_read
           FROM operational_notifications n
           LEFT JOIN operational_notification_reads r
             ON r.notification_id = n.id AND r.user_id = $2
           LEFT JOIN tokens t ON t.id = n.token_id AND t.workspace_id = n.workspace_id
          WHERE n.workspace_id = $1
            AND n.resolved_at IS NULL
            AND (n.category <> 'delivery' OR n.token_id IS NULL OR t.id IS NOT NULL)
            AND ($3 = TRUE OR (n.category <> 'auto_sync' AND t.user_id = $2))
          ORDER BY (r.notification_id IS NULL) DESC,
                   COALESCE(n.updated_at, n.created_at) DESC, n.created_at DESC
          LIMIT 50`,
        [req.workspace.id, req.user.id, isPrivileged],
      );
      // The display list is bounded; deduplication must consider every open
      // incident, including ones older than the first 50 displayed rows.
      const syncIncidents =
        isPrivileged && items.some((item) => item.autoSyncConfigId)
          ? await pool.query(
              `SELECT NULLIF(BTRIM(metadata->>'auto_sync_config_id'), '') AS auto_sync_config_id,
                    metadata->>'provider' AS provider
               FROM operational_notifications
              WHERE workspace_id = $1 AND category = 'auto_sync'
                AND resolved_at IS NULL`,
              [req.workspace.id],
            )
          : { rows: [] };
      const persistedSyncConfigIds = new Set(
        syncIncidents.rows
          .map((row) => row.auto_sync_config_id)
          .filter(Boolean),
      );
      const legacySyncProviders = new Set(
        syncIncidents.rows
          .filter((row) => !row.auto_sync_config_id)
          .map((row) => String(row.provider || "").toLowerCase()),
      );
      for (let index = items.length - 1; index >= 0; index -= 1) {
        const item = items[index];
        if (
          item.id.startsWith("auto-sync-failed-") &&
          (persistedSyncConfigIds.has(item.autoSyncConfigId) ||
            legacySyncProviders.has(String(item.provider || "").toLowerCase()))
        ) {
          items.splice(index, 1);
        }
      }
      for (const row of opRows.rows) {
        const meta = row.metadata || {};
        const isAdcsPreflight = row.category === "certops" && row.type === "adcs_preflight_blocked" &&
          /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(String(meta.issuerId));
        const href =
          row.category === "auto_sync"
            ? autoSyncNotificationHref(
                meta.provider,
                meta.auto_sync_config_id,
                req.workspace.id,
              )
            : isAdcsPreflight
              ? `/certops/renewals?${new URLSearchParams({workspace:req.workspace.id,action:"check-adcs-issuer",issuerId:meta.issuerId})}`
              : "/control-center";
        items.push({
          id: row.id,
          kind:
            row.severity === "critical"
              ? "error"
              : row.severity === "warning"
                ? "warning"
                : "info",
          text: row.title,
          message: row.message,
          href,
          category: row.category,
          type: row.type,
          severity: row.severity,
          isRead: row.is_read === true,
          createdAt: row.created_at,
          persisted: true,
        });
      }

      res.json({ items, unreadCount: unreadRes.rows[0]?.count || 0 });
    } catch (e) {
      logger.error("Workspace notifications error", {
        error: e.message,
        workspaceId: req.workspace.id,
      });
      res.status(500).json({ error: "Failed to load notifications" });
    }
  },
);

// Mark a single persisted operational notification as read for the current user.
router.post(
  "/api/v1/workspaces/:id/notifications/:notificationId/read",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
        req.params.notificationId,
      )
    ) {
      return res.status(400).json({
        error: "Invalid notification id",
        code: "VALIDATION_ERROR",
      });
    }
    try {
      const role = req.authz?.workspaceRole;
      const isPrivileged = role === "admin" || role === "workspace_manager";
      const client = await pool.connect();

      // Same visibility rule as GET /notifications: non-privileged members
      // may only mark notifications for their own tokens as read.
      try {
        await client.query("BEGIN");
        const check = await client.query(
          `SELECT n.id
           FROM operational_notifications n
           LEFT JOIN tokens t ON t.id = n.token_id AND t.workspace_id = n.workspace_id
          WHERE n.id = $1
            AND n.workspace_id = $2
            AND n.resolved_at IS NULL
            AND (n.category <> 'delivery' OR n.token_id IS NULL OR t.id IS NOT NULL)
            AND ($3 = TRUE OR (n.category <> 'auto_sync' AND t.user_id = $4))
          FOR UPDATE OF n`,
          [
            req.params.notificationId,
            req.workspace.id,
            isPrivileged,
            req.user.id,
          ],
        );
        if (check.rows.length === 0) {
          await client.query("ROLLBACK");
          return res.status(404).json({ error: "Notification not found" });
        }
        await client.query(
          `INSERT INTO operational_notification_reads (notification_id, user_id)
         VALUES ($1, $2)
         ON CONFLICT (notification_id, user_id) DO NOTHING`,
          [req.params.notificationId, req.user.id],
        );
        await client.query("COMMIT");
        res.json({ success: true });
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    } catch (e) {
      logger.error("Mark notification read error", { error: e.message });
      res.status(500).json({ error: "Failed to mark notification as read" });
    }
  },
);

// Mark every currently-unresolved operational notification visible to the
// current user (in this workspace) as read.
router.post(
  "/api/v1/workspaces/:id/notifications/read-all",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    try {
      const role = req.authz?.workspaceRole;
      const isPrivileged = role === "admin" || role === "workspace_manager";

      await pool.query(
        `WITH visible AS MATERIALIZED (
         SELECT n.id
           FROM operational_notifications n
           LEFT JOIN tokens t ON t.id = n.token_id AND t.workspace_id = n.workspace_id
          WHERE n.workspace_id = $1
            AND n.resolved_at IS NULL
            AND (n.category <> 'delivery' OR n.token_id IS NULL OR t.id IS NOT NULL)
            AND ($3 = TRUE OR (n.category <> 'auto_sync' AND t.user_id = $2))
          FOR UPDATE OF n
         )
         INSERT INTO operational_notification_reads (notification_id, user_id)
         SELECT id, $2 FROM visible
         ON CONFLICT (notification_id, user_id) DO NOTHING`,
        [req.workspace.id, req.user.id, isPrivileged],
      );
      res.json({ success: true });
    } catch (e) {
      logger.error("Mark all notifications read error", { error: e.message });
      res.status(500).json({ error: "Failed to mark notifications as read" });
    }
  },
);

// ============================================================
// ENDPOINT (SSL) MONITORING ENDPOINTS
// ============================================================

// List endpoint monitors for a workspace
router.get(
  "/api/v1/workspaces/:id/domains",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  async (req, res) => {
    try {
      const result = await pool.query(
        `SELECT id, url, validated, validated_at,
                ssl_issuer, ssl_subject, ssl_valid_from, ssl_valid_to, ssl_serial, ssl_fingerprint,
                token_id, health_check_enabled,
                last_health_check_at, last_health_status, last_health_status_code,
                last_health_error, last_health_response_ms,
                check_interval, alert_after_failures, consecutive_failures,
                created_at, updated_at
         FROM domain_monitors WHERE workspace_id = $1 ORDER BY created_at DESC`,
        [req.workspace.id],
      );
      const items = result.rows.map((row) => {
        const manualCheckBlocked = !isAllowedOutboundUrl(row.url, { proxyMode: "node" });
        return {
          ...row,
          outbound_manual_check_blocked: manualCheckBlocked,
          outbound_policy_blocked: row.health_check_enabled
            ? manualCheckBlocked
            : !isAllowedOutboundUrl(row.url),
        };
      });
      res.json({ items });
    } catch (e) {
      logger.error("Endpoint monitors list error", { error: e.message });
      res.status(500).json({ error: "Failed to list endpoint monitors" });
    }
  },
);

// Discover hostnames for a root domain via passive open-source discovery tools.
router.post(
  "/api/v1/workspaces/:id/domain-checker/lookup",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("domain.manage"),
  getDomainCheckerLookupLimiter(),
  async (req, res) => {
    try {
      const domain = normalizeRootDomain(req.body?.domain);
      if (!domain) {
        return res.status(400).json({
          error: "A valid root domain is required",
          code: "INVALID_DOMAIN",
        });
      }

      logger.info("Domain checker lookup started", {
        domain,
        workspaceId: req.workspace.id,
        userId: req.user.id,
      });
      const subfinderAll = req.body && req.body.subfinder_all === true;
      const result = await lookupDomain(domain, {
        workspaceId: req.workspace.id,
        maxResults: getDomainCheckerDiscoveryMaxResults("oss"),
        subfinderAll,
      });
      logger.info("Domain checker lookup completed", {
        domain,
        workspaceId: req.workspace.id,
        userId: req.user.id,
        results: result.items.length,
        partial: Boolean(result.partial),
        toolsSucceeded: result.meta?.toolsSucceeded ?? null,
        toolsFailed: result.meta?.toolsFailed ?? null,
        truncated: Boolean(result.meta?.truncated),
        durationMs: result.meta?.durationMs ?? null,
        toolErrors: result.toolErrors || [],
      });

      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "DOMAIN_CHECKER_LOOKUP",
          targetType: "domain_checker",
          targetId: null,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: {
            domain,
            source: result.source,
            subfinder_all: subfinderAll,
            results: result.items.length,
            partial: Boolean(result.partial),
            tools_succeeded: result.meta?.toolsSucceeded ?? null,
            tools_failed: result.meta?.toolsFailed ?? null,
            truncated: Boolean(result.meta?.truncated),
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed (DOMAIN_CHECKER_LOOKUP)", {
          error: _err.message,
        });
      }

      res.json({
        ...result,
        toolErrors: publicToolErrors(result.toolErrors),
      });
    } catch (e) {
      const code = e.code || "DOMAIN_CHECKER_LOOKUP_FAILED";
      const status = (() => {
        if (code === "INVALID_DOMAIN") return 400;
        if (code === "DOMAIN_CHECKER_TIMEOUT") return 504;
        if (code === "DOMAIN_CHECKER_BUSY") return 409;
        if (code === "DOMAIN_CHECKER_TOOL_MISSING") return 503;
        if (Number.isFinite(Number(e.status))) return Number(e.status);
        return 502;
      })();
      logger.warn("Domain checker lookup failed", {
        error: e.message,
        code,
        status,
        attempts: e.attempts || null,
        retryAfterSec: e.retryAfterSec || null,
        toolErrors: e.toolErrors || [],
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      if (e.retryAfterSec) {
        res.set("Retry-After", String(e.retryAfterSec));
      }
      const payload = {
        error:
          code === "DOMAIN_CHECKER_TIMEOUT"
            ? "Domain discovery timed out. Please try again later."
            : code === "DOMAIN_CHECKER_BUSY"
              ? "A domain discovery scan is already running for this workspace."
              : code === "DOMAIN_CHECKER_TOOL_MISSING"
                ? "Domain discovery tools are not available in this deployment."
                : "Failed to discover hostnames for this domain",
        code,
        toolErrors: publicToolErrors(e.toolErrors),
      };
      if (e.retryAfterSec) payload.retry_after_seconds = e.retryAfterSec;
      if (e.attempts) payload.attempts = e.attempts;
      res.status(status).json(payload);
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/domain-checker/import",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("domain.manage"),
  async (req, res) => {
    try {
      attachLongRunningDomainImportSocket(req, res);
      const domain = normalizeRootDomain(req.body?.domain);
      const certificates = Array.isArray(req.body?.certificates)
        ? req.body.certificates
        : [];
      const monitorOptions = req.body?.monitorOptions || {};
      const createMonitors = Boolean(monitorOptions.enabled);
      const monitorHealthCheckEnabled =
        monitorOptions.health_check_enabled === true;
      const monitorCheckInterval = [
        "1min",
        "5min",
        "30min",
        "hourly",
        "daily",
      ].includes(String(monitorOptions.check_interval || ""))
        ? String(monitorOptions.check_interval)
        : "hourly";
      const monitorAlertAfterFailures = Math.max(
        1,
        Math.min(
          10,
          Number.parseInt(
            String(monitorOptions.alert_after_failures ?? "2"),
            10,
          ) || 2,
        ),
      );

      if (!domain) {
        return res.status(400).json({
          error: "A valid root domain is required",
          code: "INVALID_DOMAIN",
        });
      }
      if (certificates.length === 0) {
        return res.status(400).json({
          error: "At least one certificate must be selected",
          code: "NO_CERTIFICATES_SELECTED",
        });
      }
      if (containsPrivateKeyMaterial(certificates)) {
        return res.status(422).json({
          error: "Private key material is not accepted in certificate imports",
          code: PRIVATE_KEY_MATERIAL_REJECTED,
        });
      }
      const importMax = getDomainCheckerImportMaxCertificates("oss");
      if (certificates.length > importMax) {
        return res.status(400).json({
          error: `A maximum of ${importMax} certificates can be imported at once`,
          code: "TOO_MANY_CERTIFICATES",
        });
      }

      // Batches of one import share an id, so their results can be read as one.
      const importRun = req.body?.importRun ?? null;
      if (
        importRun !== null &&
        !(
          IMPORT_RUN_ID_PATTERN.test(String(importRun?.id || "")) &&
          Number.isInteger(importRun.total) &&
          importRun.total >= certificates.length &&
          importRun.total <= IMPORT_RUN_MAX_TOTAL
        )
      ) {
        return res.status(400).json({
          error: "importRun needs an id of 16 to 64 letters, digits, - or _, and the total number of hosts in the import",
          code: "INVALID_IMPORT_RUN",
        });
      }

      const tokenOptions = req.body?.tokenOptions || {};
      const importSection = normalizeTokenSectionInput(tokenOptions.section);
      if (importSection && importSection.length > 50) {
        return res.status(400).json({
          error: "At most 50 section labels are allowed",
          code: "INVALID_SECTION",
        });
      }

      let defaultContactGroupId = null;
      try {
        const wsSettings = await pool.query(
          "SELECT default_contact_group_id FROM workspace_settings WHERE workspace_id = $1",
          [req.workspace.id],
        );
        if (wsSettings.rows[0]?.default_contact_group_id) {
          defaultContactGroupId = String(
            wsSettings.rows[0].default_contact_group_id,
          );
        }
      } catch (_err) {
        logger.warn("DB operation failed", { error: _err.message });
      }

      const monitorMembership = interpretBodyContactGroups(monitorOptions);
      let monitorMembershipIds;
      try {
        if (monitorMembership.action === "set") {
          await assertContactGroupIds(
            pool,
            req.workspace.id,
            monitorMembership.ids,
          );
          monitorMembershipIds = monitorMembership.ids;
        } else {
          monitorMembershipIds = [];
        }
      } catch (err) {
        if (err?.code === "VALIDATION_ERROR") {
          return invalidContactGroupResponse(res);
        }
        throw err;
      }

      if (monitorMembership.action === "omit") {
        const perCertificateIds = [];
        for (const certificate of certificates) {
          if (certificate.contact_group_id) {
            perCertificateIds.push(String(certificate.contact_group_id));
          }
        }
        try {
          await assertContactGroupIds(
            pool,
            req.workspace.id,
            perCertificateIds,
          );
        } catch (err) {
          if (err?.code === "VALIDATION_ERROR") {
            return invalidContactGroupResponse(res);
          }
          throw err;
        }
      }

      const imported = [];
      const skipped = [];
      let monitorsCreated = 0;
      let monitorsExisting = 0;
      const blockedMonitorUrls = new Set();
      let skippedDuplicate = 0;
      let skippedInvalid = 0;

      for (const certificate of certificates) {
        const rawDomains = Array.isArray(certificate.domains)
          ? certificate.domains
          : [certificate.name || certificate.commonName || domain];
        const certDomains = Array.from(
          new Set(
            rawDomains
              .map(normalizeHostname)
              .filter(
                (hostname) => hostname && isWithinRootDomain(hostname, domain),
              ),
          ),
        ).sort();

        let expiration = formatDateYmd(
          certificate.expiration ||
            certificate.validTo ||
            certificate.not_after,
        );
        let issuer = certificate.issuer || certificate.issuerName || null;
        let subject =
          certificate.subject || certificate.commonName || certDomains[0];
        let serialNumber =
          certificate.serialNumber || certificate.serial_number || null;
        let tlsFingerprint =
          certificate.fingerprint || certificate.ssl_fingerprint || null;

        let liveCertFetchErr = null;
        if (certDomains.length > 0 && !expiration) {
          try {
            const liveCert = await fetchHostnameCertificate(certDomains[0]);
            expiration = formatDateYmd(liveCert.validTo);
            issuer = issuer || liveCert.issuer;
            subject = subject || liveCert.subject || certDomains[0];
            serialNumber = serialNumber || liveCert.serialNumber;
            tlsFingerprint = tlsFingerprint || liveCert.fingerprint;
          } catch (tlsErr) {
            liveCertFetchErr = tlsErr;
            logger.warn(
              "Domain checker import live certificate lookup failed",
              {
                workspaceId: req.workspace.id,
                userId: req.user.id,
                domain,
                hostname: certDomains[0],
                error: tlsErr.message,
                code: tlsErr.code || null,
              },
            );
          }
        }

        if (certDomains.length === 0 || !expiration) {
          const invalidReason =
            certDomains.length === 0
              ? !expiration
                ? "no_matching_domains_and_missing_expiration"
                : "no_matching_domains"
              : liveCertificateImportSkipDetail(liveCertFetchErr);
          const skipEntry = {
            id: certificate.id || certificate.sourceCertId || null,
            reason: "invalid_certificate",
            detail: invalidReason,
            domains: certDomains,
            rawDomains: Array.isArray(rawDomains) ? rawDomains.slice(0, 5) : [],
            expiration: expiration || null,
          };
          skipped.push(skipEntry);
          skippedInvalid += 1;
          logger.warn("Domain checker import skipped certificate", {
            workspaceId: req.workspace.id,
            userId: req.user.id,
            domain,
            reason: skipEntry.reason,
            detail: skipEntry.detail,
            certificateId: skipEntry.id,
            rawDomains: skipEntry.rawDomains,
          });
          continue;
        }

        const sourceCertId =
          certificate.sourceCertId || certificate.min_cert_id || null;
        const sourceUrl = certificate.sourceUrl || null;
        const sources = Array.isArray(certificate.sources)
          ? certificate.sources.filter(Boolean)
          : [];
        const noteSource = sources.length
          ? `sources: ${sources.join(", ")}`
          : "sources: subfinder";

        let duplicate = null;
        if (sourceCertId) {
          const duplicateBySource = await pool.query(
            `SELECT id FROM tokens
             WHERE workspace_id = $1
               AND type = 'ssl_cert'
               AND notes ILIKE $2
             LIMIT 1`,
            [req.workspace.id, `%domain checker source id: ${sourceCertId}%`],
          );
          duplicate = duplicateBySource.rows[0] || null;
        }
        if (!duplicate) {
          const duplicateByShape = await pool.query(
            `SELECT id FROM tokens
             WHERE workspace_id = $1
               AND type = 'ssl_cert'
               AND expiration = $2
               AND COALESCE(issuer, '') = COALESCE($3, '')
               AND domains && $4::text[]
             LIMIT 1`,
            [req.workspace.id, expiration, issuer, certDomains],
          );
          duplicate = duplicateByShape.rows[0] || null;
        }

        if (duplicate) {
          const skipEntry = {
            id: certificate.id || sourceCertId || null,
            tokenId: duplicate.id,
            reason: "duplicate",
            detail: sourceCertId
              ? "existing_token_for_domain_checker_source_id"
              : "existing_token_for_expiration_issuer_and_domain",
            subject,
            domains: certDomains,
            expiration,
            issuer: issuer || null,
          };
          skipped.push(skipEntry);
          skippedDuplicate += 1;
          logger.warn("Domain checker import skipped certificate", {
            workspaceId: req.workspace.id,
            userId: req.user.id,
            domain,
            reason: skipEntry.reason,
            detail: skipEntry.detail,
            certificateId: skipEntry.id,
            existingTokenId: duplicate.id,
            subject,
            domains: certDomains,
            expiration,
          });
          continue;
        }

        const membershipIds =
          monitorMembership.action === "omit" && certificate.contact_group_id
            ? [String(certificate.contact_group_id)]
            : monitorMembershipIds;
        const resolvedGroupId = canonicalLegacyContactGroupId(membershipIds);
        const tokenResult = await withDbTransaction(async (client) => {
          const inserted = await client.query(
            `INSERT INTO tokens
             (user_id, workspace_id, created_by, name, expiration, type, category,
              issuer, serial_number, subject, domains, location, notes, contact_group_id, imported_at, section)
           VALUES ($1, $2, $3, $4, $5, 'ssl_cert', 'cert',
                   $6, $7, $8, $9, $10, $11, $12, NOW(), $13::text[])
           RETURNING id, name, expiration`,
            [
              req.user.id,
              req.workspace.id,
              req.user.id,
              String(
                certificate.name || certificate.commonName || certDomains[0],
              ).slice(0, 255),
              expiration,
              issuer,
              serialNumber,
              subject,
              certDomains,
              sourceUrl,
              `Imported by domain checker (${noteSource}).${sourceCertId ? ` domain checker source id: ${sourceCertId}.` : ""} Fingerprint: ${tlsFingerprint || "unknown"}. Domains: ${certDomains.join(", ")}`,
              resolvedGroupId,
              importSection,
            ],
          );
          await replaceAssetContactGroups({
            client,
            kind: "token",
            assetId: inserted.rows[0].id,
            workspaceId: req.workspace.id,
            ids: membershipIds,
          });
          return inserted;
        });

        imported.push({
          certificateId: certificate.id || sourceCertId || null,
          tokenId: tokenResult.rows[0].id,
          name: tokenResult.rows[0].name,
          expiration: tokenResult.rows[0].expiration,
        });

        if (createMonitors) {
          for (const certDomain of certDomains) {
            const monitorUrl = `https://${certDomain}`;
            if (blockedMonitorUrls.has(monitorUrl)) continue;
            const existingMonitor = await pool.query(
              `SELECT id, token_id FROM domain_monitors
               WHERE workspace_id = $1 AND url = $2
               LIMIT 1`,
              [req.workspace.id, monitorUrl],
            );
            if (existingMonitor.rows[0]?.id) {
              monitorsExisting += 1;
              await recordCertOpsMonitorObservation({
                workspaceId: req.workspace.id,
                createdBy: req.user.id,
                domainMonitorId: existingMonitor.rows[0].id,
                tokenId:
                  existingMonitor.rows[0].token_id || tokenResult.rows[0].id,
                url: monitorUrl,
                hostname: certDomain,
                source: "domain_checker",
                sourceRef: sourceCertId || certificate.id || certDomain,
                certificate: {
                  issuer,
                  subject,
                  serialNumber,
                  fingerprintSha256: tlsFingerprint,
                  notAfter: expiration,
                },
              });
              continue;
            }
            if (!isAllowedOutboundUrl(monitorUrl, { proxyMode: monitorHealthCheckEnabled ? "node" : "direct" })) {
              blockedMonitorUrls.add(monitorUrl);
              continue;
            }
            let monitorSslValidTo = null;
            try {
              if (expiration) {
                const expStr = String(expiration);
                const d = new Date(
                  expStr.includes("T") ? expStr : `${expStr}T12:00:00.000Z`,
                );
                if (Number.isFinite(d.getTime())) monitorSslValidTo = d;
              }
            } catch (_) {}
            const monitorValidated = Boolean(monitorSslValidTo);
            const monitorValidatedAt = monitorValidated ? new Date() : null;
            const monitorResult = await pool.query(
              `INSERT INTO domain_monitors
                 (workspace_id, url, validated, validated_at,
                  ssl_issuer, ssl_subject, ssl_valid_from, ssl_valid_to, ssl_serial, ssl_fingerprint,
                  token_id, health_check_enabled, check_interval, alert_after_failures, created_by)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
               RETURNING id, token_id`,
              [
                req.workspace.id,
                monitorUrl,
                monitorValidated,
                monitorValidatedAt,
                issuer || null,
                subject || null,
                null,
                monitorSslValidTo,
                serialNumber || null,
                tlsFingerprint || null,
                tokenResult.rows[0].id,
                monitorHealthCheckEnabled,
                monitorCheckInterval,
                monitorAlertAfterFailures,
                req.user.id,
              ],
            );
            await recordCertOpsMonitorObservation({
              workspaceId: req.workspace.id,
              createdBy: req.user.id,
              domainMonitorId: monitorResult.rows[0].id,
              tokenId: tokenResult.rows[0].id,
              url: monitorUrl,
              hostname: certDomain,
              source: "domain_checker",
              sourceRef: sourceCertId || certificate.id || certDomain,
              certificate: {
                issuer,
                subject,
                serialNumber,
                fingerprintSha256: tlsFingerprint,
                notAfter: monitorSslValidTo || expiration,
              },
            });
            monitorsCreated += 1;
          }
        }
      }

      logger.info("Domain checker import completed", {
        workspaceId: req.workspace.id,
        userId: req.user.id,
        domain,
        submitted: certificates.length,
        imported: imported.length,
        skipped: skipped.length,
        skipped_duplicate: skippedDuplicate,
        skipped_invalid: skippedInvalid,
        monitors_created: monitorsCreated,
        monitors_existing: monitorsExisting,
        monitors_blocked: blockedMonitorUrls.size,
        create_monitors: createMonitors,
      });

      try {
        const skippedUnreachable = skipped.filter(
          (s) =>
            s.reason === "invalid_certificate" &&
            DNS_LIVE_CERT_SKIP_DETAILS.has(s.detail),
        ).length;
        const skippedOtherInvalid = Math.max(
          0,
          skippedInvalid - skippedUnreachable,
        );
        const auditMetadata = {
          domain,
          source: "subfinder",
          submitted: certificates.length,
          imported: imported.length,
          skipped: skipped.length,
          skipped_duplicate: skippedDuplicate,
          skipped_invalid: skippedInvalid,
          skipped_unreachable: skippedUnreachable,
          skipped_other_invalid: skippedOtherInvalid,
          create_monitors: createMonitors,
          monitors_created: monitorsCreated,
          monitors_existing: monitorsExisting,
          monitors_blocked: blockedMonitorUrls.size,
          trigger: "manual",
          ...(importRun
            ? { import_id: importRun.id, import_total: importRun.total }
            : {}),
        };
        if (createMonitors) {
          auditMetadata.monitor_check_interval = monitorCheckInterval;
          auditMetadata.monitor_health_check_enabled =
            monitorHealthCheckEnabled;
          auditMetadata.monitor_alert_after_failures =
            monitorAlertAfterFailures;
          auditMetadata.monitor_contact_group_id =
            monitorOptions.contact_group_id || defaultContactGroupId || null;
        }
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "DOMAIN_CHECKER_IMPORT",
          targetType: "domain_checker",
          targetId: null,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: auditMetadata,
        });
      } catch (_err) {
        logger.warn("Audit write failed (DOMAIN_CHECKER_IMPORT)", {
          error: _err.message,
        });
      }

      res.status(201).json({
        imported,
        skipped,
        skippedCounts: {
          duplicate: skippedDuplicate,
          invalid: skippedInvalid,
        },
        monitors: {
          created: monitorsCreated,
          existing: monitorsExisting,
          ...(blockedMonitorUrls.size ? { blocked: blockedMonitorUrls.size } : {}),
        },
      });
    } catch (e) {
      logger.error("Domain checker import failed", {
        error: e.message,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      res.status(500).json({
        error: "Failed to import domain certificates",
        code: "DOMAIN_CHECKER_IMPORT_FAILED",
      });
    }
  },
);

// Add endpoint monitor
router.post(
  "/api/v1/workspaces/:id/domains",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("domain.manage"),
  async (req, res) => {
    try {
      const {
        url,
        health_check_enabled,
        check_interval,
        alert_after_failures,
        section: endpointSectionRaw,
      } = req.body || {};
      if (!url || typeof url !== "string") {
        return res.status(400).json({ error: "url is required" });
      }
      const endpointTokenSection =
        normalizeTokenSectionInput(endpointSectionRaw);
      if (endpointTokenSection && endpointTokenSection.length > 50) {
        return res.status(400).json({
          error: "At most 50 section labels are allowed",
          code: "INVALID_SECTION",
        });
      }
      // Basic URL validation
      let parsedUrl;
      try {
        parsedUrl = new URL(url.startsWith("http") ? url : `https://${url}`);
        if (!/^https?:$/.test(parsedUrl.protocol)) {
          return res.status(400).json({ error: "URL must use http or https" });
        }
      } catch (_) {
        return res.status(400).json({ error: "Invalid URL format" });
      }
      try {
        assertOutboundUrl(parsedUrl, { proxyMode: health_check_enabled !== false ? "node" : "direct" });
      } catch (error) {
        if (error.code !== OUTBOUND_POLICY_DENIED) throw error;
        return res.status(403).json({ error: error.message, code: error.code });
      }
      const normalizedUrl = parsedUrl.toString().replace(/\/+$/, "");

      // Reuse an existing monitor for this URL instead of creating a
      // duplicate domain_monitors row (and, downstream, a duplicate
      // managed_certificates row via recordCertOpsMonitorObservation's
      // source_ref = domainMonitorId keying - two different monitor rows
      // for the same URL each get their own valid source_ref, so the
      // managed_certificates unique constraint never catches this).
      // Mirrors the dedup lookup the bulk domain-checker import path
      // already does above (createMonitors branch, existingMonitor lookup).
      const existingMonitorRes = await pool.query(
        `SELECT id, token_id FROM domain_monitors
         WHERE workspace_id = $1 AND url = $2
         LIMIT 1`,
        [req.workspace.id, normalizedUrl],
      );
      const existingMonitor = existingMonitorRes.rows[0] || null;

      // Try to fetch SSL cert immediately
      let sslData = {};
      try {
        const tls = require("tls");
        const { X509Certificate } = require("crypto");
        const hostname = parsedUrl.hostname;
        const port =
          parsedUrl.port || (parsedUrl.protocol === "https:" ? 443 : 80);

        if (parsedUrl.protocol === "https:") {
          const cert = await new Promise((resolve, reject) => {
            const socket = tls.connect(
              {
                host: hostname,
                port,
                servername: hostname,
                // Probe only: expired or privately-issued certs must still be readable.
                // codeql[js/disabling-certificate-validation]
                rejectUnauthorized: false,
                timeout: 10000,
              },
              () => {
                const peerCert = socket.getPeerCertificate(true);
                socket.destroy();
                resolve(peerCert);
              },
            );
            socket.on("error", reject);
            socket.on("timeout", () => {
              socket.destroy();
              reject(new Error("TLS timeout"));
            });
          });

          if (cert && cert.raw) {
            const x509 = new X509Certificate(cert.raw);
            sslData = {
              ssl_issuer: x509.issuer || cert.issuer?.O || null,
              ssl_subject: x509.subject || cert.subject?.CN || null,
              ssl_valid_from: cert.valid_from
                ? new Date(cert.valid_from)
                : null,
              ssl_valid_to: cert.valid_to ? new Date(cert.valid_to) : null,
              ssl_serial: x509.serialNumber || cert.serialNumber || null,
              ssl_fingerprint: cert.fingerprint256 || cert.fingerprint || null,
              public_certificate_pem:
                typeof x509.toString === "function" ? x509.toString() : null,
            };
          }
        }
      } catch (sslErr) {
        logger.warn("SSL cert fetch failed for endpoint", {
          url: normalizedUrl,
          error: sslErr.message,
        });
      }

      // Validate alert_after_failures (must be >= 1 if provided)
      const parsedAlertAfter =
        alert_after_failures != null
          ? Math.max(1, Math.round(Number(alert_after_failures) || 2))
          : 2;

      // Create endpoint monitor (or update the existing one for this URL)
      let domainRow;
      if (existingMonitor) {
        const updateResult = await pool.query(
          `UPDATE domain_monitors
           SET validated = $1, validated_at = $2, ssl_issuer = $3, ssl_subject = $4,
               ssl_valid_from = $5, ssl_valid_to = $6, ssl_serial = $7, ssl_fingerprint = $8,
               health_check_enabled = $9, check_interval = $10, alert_after_failures = $11,
               check_claimed_until = CASE
                 WHEN check_claim_id IS NULL AND
                   ROW(health_check_enabled, check_interval) IS DISTINCT FROM ROW($9::boolean, $10::text)
                   THEN NULL
                 ELSE check_claimed_until
               END,
               updated_at = NOW()
           WHERE id = $12
           RETURNING *`,
          [
            !!sslData.ssl_valid_to,
            sslData.ssl_valid_to ? new Date() : null,
            sslData.ssl_issuer || null,
            sslData.ssl_subject || null,
            sslData.ssl_valid_from || null,
            sslData.ssl_valid_to || null,
            sslData.ssl_serial || null,
            sslData.ssl_fingerprint || null,
            health_check_enabled !== false,
            check_interval || "hourly",
            parsedAlertAfter,
            existingMonitor.id,
          ],
        );
        domainRow = updateResult.rows[0];
      } else {
        const result = await pool.query(
          `INSERT INTO domain_monitors
            (workspace_id, url, validated, validated_at, ssl_issuer, ssl_subject, ssl_valid_from, ssl_valid_to, ssl_serial, ssl_fingerprint,
             health_check_enabled, check_interval, alert_after_failures, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
           RETURNING *`,
          [
            req.workspace.id,
            normalizedUrl,
            !!sslData.ssl_valid_to,
            sslData.ssl_valid_to ? new Date() : null,
            sslData.ssl_issuer || null,
            sslData.ssl_subject || null,
            sslData.ssl_valid_from || null,
            sslData.ssl_valid_to || null,
            sslData.ssl_serial || null,
            sslData.ssl_fingerprint || null,
            health_check_enabled !== false,
            check_interval || "hourly",
            parsedAlertAfter,
            req.user.id,
          ],
        );
        domainRow = result.rows[0];
      }

      let membershipIds;
      try {
        membershipIds = await membershipIdsForAssetWrite(
          pool,
          req.workspace.id,
          req.body,
        );
      } catch (err) {
        if (err?.code === "VALIDATION_ERROR") {
          return invalidContactGroupResponse(res);
        }
        throw err;
      }
      const resolvedContactGroupId =
        canonicalLegacyContactGroupId(membershipIds);

      // Auto-create token for SSL cert if we got cert data (skip if the
      // existing monitor already has one linked)
      if (sslData.ssl_valid_to && !existingMonitor?.token_id) {
        try {
          const tokenResult = await withDbTransaction(async (client) => {
            const inserted = await client.query(
              `INSERT INTO tokens (user_id, workspace_id, created_by, name, expiration, type, category, issuer, serial_number, subject, domains, location, notes, contact_group_id, section)
             VALUES ($1, $2, $3, $4, $5, 'ssl_cert', 'cert', $6, $7, $8, $9, $10, $11, $12, $13::text[])
             RETURNING id`,
              [
                req.user.id,
                req.workspace.id,
                req.user.id,
                parsedUrl.hostname,
                formatDateYmd(new Date(sslData.ssl_valid_to)),
                sslData.ssl_issuer,
                sslData.ssl_serial,
                sslData.ssl_subject,
                [parsedUrl.hostname],
                normalizedUrl,
                `Auto-created by endpoint monitor. Fingerprint: ${sslData.ssl_fingerprint || "unknown"}`,
                resolvedContactGroupId,
                endpointTokenSection,
              ],
            );
            await replaceAssetContactGroups({
              client,
              kind: "token",
              assetId: inserted.rows[0].id,
              workspaceId: req.workspace.id,
              ids: membershipIds,
            });
            return inserted;
          });
          // Link token to endpoint monitor
          await pool.query(
            "UPDATE domain_monitors SET token_id = $1 WHERE id = $2",
            [tokenResult.rows[0].id, domainRow.id],
          );
          domainRow.token_id = tokenResult.rows[0].id;
        } catch (tokenErr) {
          logger.warn("Failed to auto-create token for endpoint", {
            error: tokenErr.message,
          });
        }
      }

      if (sslData.ssl_valid_to) {
        await recordCertOpsMonitorObservation({
          workspaceId: req.workspace.id,
          createdBy: req.user.id,
          domainMonitorId: domainRow.id,
          tokenId: domainRow.token_id || null,
          url: normalizedUrl,
          hostname: parsedUrl.hostname,
          source: "endpoint_monitor",
          sourceRef: domainRow.id,
          certificate: {
            issuer: sslData.ssl_issuer,
            subject: sslData.ssl_subject,
            serialNumber: sslData.ssl_serial,
            fingerprintSha256: sslData.ssl_fingerprint,
            notBefore: sslData.ssl_valid_from,
            notAfter: sslData.ssl_valid_to,
            certificatePem: sslData.public_certificate_pem,
          },
        });
      }

      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: existingMonitor
            ? "DOMAIN_MONITOR_UPDATED"
            : "DOMAIN_MONITOR_CREATED",
          targetType: "domain_monitor",
          targetId: null,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: {
            ...domainMonitorAuditFields(domainRow),
            ...(existingMonitor
              ? {
                  fields_updated: [
                    "ssl_issuer",
                    "ssl_subject",
                    "ssl_valid_from",
                    "ssl_valid_to",
                    "ssl_serial",
                    "ssl_fingerprint",
                    "health_check_enabled",
                    "check_interval",
                    "alert_after_failures",
                  ],
                }
              : { ssl_detected: !!sslData.ssl_valid_to }),
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed (DOMAIN_MONITOR_CREATED)", {
          error: _err.message,
        });
      }

      res.status(existingMonitor ? 200 : 201).json(domainRow);
    } catch (e) {
      logger.error("Endpoint monitor create error", { error: e.message });
      res.status(500).json({ error: "Failed to create endpoint monitor" });
    }
  },
);

// Update endpoint monitor
router.put(
  "/api/v1/workspaces/:id/domains/:domainId",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("domain.manage"),
  async (req, res) => {
    try {
      const { health_check_enabled, check_interval } = req.body || {};
      const result = await pool.query(
        `UPDATE domain_monitors
         SET health_check_enabled = COALESCE($1, health_check_enabled),
             check_interval = COALESCE($2, check_interval),
             check_claimed_until = CASE
               WHEN check_claim_id IS NULL AND
                 ROW(health_check_enabled, check_interval) IS DISTINCT FROM
                   ROW(COALESCE($1, health_check_enabled), COALESCE($2, check_interval))
                 THEN NULL
               ELSE check_claimed_until
             END,
             updated_at = NOW()
         WHERE id = $3 AND workspace_id = $4
         RETURNING *`,
        [
          health_check_enabled,
          check_interval,
          req.params.domainId,
          req.workspace.id,
        ],
      );
      if (result.rows.length === 0) {
        return res.status(404).json({ error: "Endpoint monitor not found" });
      }
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "DOMAIN_MONITOR_UPDATED",
          targetType: "domain_monitor",
          targetId: req.params.domainId,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: {
            ...domainMonitorAuditFields(result.rows[0]),
            fields_updated: [
              ...(health_check_enabled != null ? ["health_check_enabled"] : []),
              ...(check_interval != null ? ["check_interval"] : []),
            ],
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed (DOMAIN_MONITOR_UPDATED)", {
          error: _err.message,
        });
      }
      res.json(result.rows[0]);
    } catch (e) {
      logger.error("Endpoint monitor update error", { error: e.message });
      res.status(500).json({ error: "Failed to update endpoint monitor" });
    }
  },
);

// Delete endpoint monitor
router.delete(
  "/api/v1/workspaces/:id/domains/:domainId",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("domain.manage"),
  async (req, res) => {
    try {
      const client = await pool.connect();
      let result;
      try {
        await client.query("BEGIN");
        result = await client.query(
          "DELETE FROM domain_monitors WHERE id = $1 AND workspace_id = $2 RETURNING id, url",
          [req.params.domainId, req.workspace.id],
        );
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
      if (result.rows.length === 0) {
        return res.status(404).json({ error: "Endpoint monitor not found" });
      }
      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "DOMAIN_MONITOR_DELETED",
          targetType: "domain_monitor",
          targetId: null,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: domainMonitorAuditFields(result.rows[0]),
        });
      } catch (_err) {
        logger.warn("Audit write failed (DOMAIN_MONITOR_DELETED)", {
          error: _err.message,
        });
      }
      res.json({ success: true });
    } catch (e) {
      logger.error("Endpoint monitor delete error", { error: e.message });
      res.status(500).json({ error: "Failed to delete endpoint monitor" });
    }
  },
);

// Manual health check for an endpoint
router.post(
  "/api/v1/workspaces/:id/domains/:domainId/check",
  getApiLimiter(),
  requireAuth,
  loadWorkspace,
  requireWorkspaceMembership,
  authorize("domain.manage"),
  async (req, res) => {
    try {
      // Fetch the domain
      const domainResult = await pool.query(
        "SELECT * FROM domain_monitors WHERE id = $1 AND workspace_id = $2",
        [req.params.domainId, req.workspace.id],
      );
      if (domainResult.rows.length === 0) {
        return res.status(404).json({ error: "Endpoint monitor not found" });
      }
      const domain = domainResult.rows[0];

      // Perform health check
      const https = require("https");
      const http = require("http");
      const startTime = Date.now();
      let status = "healthy";
      let statusCode = null;
      let errorMsg = null;

      try {
        const parsedUrl = new URL(domain.url);
        assertOutboundUrl(parsedUrl, { proxyMode: "node" });
        const client = parsedUrl.protocol === "https:" ? https : http;
        const result = await new Promise((resolve, reject) => {
          const req = client.get(
            domain.url,
            // Probe only: health of the monitored URL, not a trust decision.
            // codeql[js/disabling-certificate-validation]
            { timeout: 15000, rejectUnauthorized: false },
            (response) => {
              resolve({ statusCode: response.statusCode });
            },
          );
          req.on("error", reject);
          req.on("timeout", () => {
            req.destroy();
            reject(new Error("Request timeout"));
          });
        });
        statusCode = result.statusCode;
        if (statusCode >= 400) {
          status = "unhealthy";
          errorMsg = `HTTP ${statusCode}`;
        }
      } catch (checkErr) {
        if (checkErr.code === OUTBOUND_POLICY_DENIED) {
          return res.status(403).json({ error: checkErr.message, code: checkErr.code });
        }
        status = "error";
        errorMsg = checkErr.message;
      }

      const responseMs = Date.now() - startTime;

      // Update endpoint monitor
      await pool.query(
        `UPDATE domain_monitors
         SET last_health_check_at = NOW(), last_health_status = $1,
             last_health_status_code = $2, last_health_error = $3,
             last_health_response_ms = $4, updated_at = NOW()
         WHERE id = $5`,
        [status, statusCode, errorMsg, responseMs, domain.id],
      );

      try {
        await writeAudit({
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "DOMAIN_MONITOR_HEALTH_CHECK",
          targetType: "domain_monitor",
          targetId: domain.id,
          channel: null,
          workspaceId: req.workspace.id,
          metadata: {
            ...domainMonitorAuditFields(domain),
            status,
            statusCode,
            responseMs,
          },
        });
      } catch (_err) {
        logger.warn("Audit write failed (DOMAIN_MONITOR_HEALTH_CHECK)", {
          error: _err.message,
        });
      }

      res.json({
        status,
        statusCode,
        error: errorMsg,
        responseMs,
        checkedAt: new Date().toISOString(),
      });
    } catch (e) {
      logger.error("Endpoint health check error", { error: e.message });
      res.status(500).json({ error: "Health check failed" });
    }
  },
);

// ============================================================
// END AUTO-SYNC & ENDPOINT MONITORING
// ============================================================

module.exports = router;
