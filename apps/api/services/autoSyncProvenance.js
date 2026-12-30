"use strict";

const { pool } = require("../db/database");
const { claimScanForCleanup, getScan } = require("./integrationScans");
const { buildDimensionFilterSql, isCompleteCleanupScope, isCompleteAutoSyncScope } = require("./importCleanup");
const { validateFilterRules } = require("./importFilterRules");
const { validateManagedIdentityMode } = require("./azureADIntegration");

const { metricSettingsError, recordCreationMetrics } = require("./autoSyncMetricLabels");

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const AUTO_SYNC_MULTI_CONFIG_HREF = "/system-settings#auto-sync-multi-config";

async function multiConfigEnabled(db = pool) {
  const { rows } = await db.query(
    "SELECT multi_config_enabled FROM auto_sync_feature_state WHERE id = TRUE",
  );
  return rows[0]?.multi_config_enabled === true;
}

function isMultiConfigActivationError(error) {
  return (
    error?.code === "MULTI_CONFIG_DISABLED" ||
    (error?.code === "23514" &&
      /operator activation/i.test(String(error.message || "")))
  );
}

function multiConfigDisabledBody() {
  return {
    error: "Multiple configurations require operator activation",
    code: "MULTI_CONFIG_DISABLED",
    href: AUTO_SYNC_MULTI_CONFIG_HREF,
  };
}

function normalizeConnectionName(value) {
  if (typeof value !== "string") return null;
  const name = value.trim().replace(/\s+/gu, " ");
  return name.length >= 1 && name.length <= 255 ? name : null;
}

function validateAutoSyncSettings(body) {
  if (body.frequency !== undefined && !["daily", "weekly", "monthly"].includes(body.frequency)) return "Invalid frequency";
  if (body.schedule_time !== undefined && (typeof body.schedule_time !== "string" || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(body.schedule_time))) return "Invalid schedule time";
  if (body.schedule_tz !== undefined) {
    if (typeof body.schedule_tz !== "string" || body.schedule_tz.length > 100) return "Invalid schedule timezone";
    try { new Intl.DateTimeFormat("en", { timeZone: body.schedule_tz }).format(); }
    catch (_) { return "Invalid schedule timezone"; }
  }
  for (const key of ["enabled", "cleanup_obsolete"]) if (body[key] !== undefined && typeof body[key] !== "boolean") return `Invalid ${key}`;
  if (body.scan_params !== undefined && (!body.scan_params || typeof body.scan_params !== "object" || Array.isArray(body.scan_params))) return "Invalid scan parameters";
  const groups = body.scan_params?.contactGroupIds;
  if (groups !== undefined && (!Array.isArray(groups) || groups.length > 50 || groups.some((id) => typeof id !== "string" || !id || id.length > 255))) return "Invalid contact groups";
  const filterError = validateFilterRules(body.scan_params?.filterRules);
  if (filterError) return filterError;
  try { validateManagedIdentityMode(body.scan_params?.managedIdentityMode); }
  catch (error) { return error.message; }
  if (body.metrics_settings !== undefined) return metricSettingsError(body.metrics_settings);
  return null;
}

function canonicalJson(value) {
  if (Array.isArray(value)) return value.map(canonicalJson);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort()
      .map((key) => [key, canonicalJson(value[key])]));
  }
  return value;
}

function preserveIntegrationSelection(next, previous) {
  const result = { ...next };
  for (const key of ["filterRules", "managedIdentityMode"]) {
    if (!Object.prototype.hasOwnProperty.call(result, key) &&
        Object.prototype.hasOwnProperty.call(previous || {}, key)) {
      result[key] = previous[key];
    }
  }
  return result;
}

// Which groups new assets get does not change what a scan covers, so changing
// it must not restart the running scan or bump the scan version.
function scanSettingsEqual(left, right) {
  const scanOnly = (value) => {
    const { contactGroupIds: _ignored, ...rest } = value || {};
    return rest;
  };
  return JSON.stringify(canonicalJson(scanOnly(left))) ===
    JSON.stringify(canonicalJson(scanOnly(right)));
}

// Public errors are controlled messages, never provider response bodies or item names.
function sanitizePublicAutoSyncError(value) {
  if (value == null) return null;
  const text = String(value);
  const safe = /^(?:Provider request failed \(HTTP \d{3}\)\.|Provider request timed out\.|Auto-sync failed; review provider access and scan settings\.|Scan or import was incomplete; associations were retained\.|Scan found \d+ item\(s\) but none were imported \(all failed validation or were rejected\)\.|\d+ of \d+ scanned item\(s\) failed to import\.|Integration host is not listed in (?:VAULT|AZURE_VAULT|GITHUB|GITLAB)_ADDRESS_ALLOWLIST\.)$/;
  return safe.test(text) ? text : "Auto-sync failed; review provider access and scan settings.";
}

async function assertRunFence(db, context) {
  const { rows } = await db.query(
    `SELECT c.id, c.workspace_id, c.provider, c.connection_key, c.run_generation,
            c.scan_version, c.active_run_id, c.lease_owner, c.lease_until, c.metrics_settings,
            (SELECT auto_sync_metrics FROM system_settings WHERE id = 1) AS system_metric_policy,
            r.run_id, r.status
       FROM auto_sync_configs c
       JOIN auto_sync_runs r ON r.run_id = c.active_run_id
      WHERE c.id = $1 AND c.workspace_id = $2 AND c.provider = $3
        AND c.active_run_id = $4 AND c.run_generation = $5
        AND c.scan_version = $6 AND c.lease_owner = $7
        AND c.lease_until > NOW() AND c.enabled = TRUE
        AND r.status = 'running'
      FOR UPDATE OF c`,
    [
      context.configId,
      context.workspaceId,
      context.provider,
      context.runId,
      context.generation,
      context.scanVersion,
      context.leaseOwner,
    ],
  );
  if (!rows[0]) {
    const error = new Error("Auto-sync run is no longer current");
    error.code = "AUTO_SYNC_RUN_STALE";
    throw error;
  }
  return rows[0];
}

function parseAutoSyncContext(req, workspaceId, provider) {
  const body = req.body?.auto_sync_run;
  if (!body) return null;
  const context = { configId: body.config_id, runId: body.run_id,
    generation: Number(body.generation), scanVersion: Number(body.scan_version),
    leaseOwner: body.lease_owner, workspaceId, provider };
  if (!req.isWorkerCall || !UUID.test(String(context.configId)) ||
      !UUID.test(String(context.runId)) || !UUID.test(String(context.leaseOwner)) ||
      !Number.isSafeInteger(context.generation) || context.generation < 1 ||
      !Number.isSafeInteger(context.scanVersion) || context.scanVersion < 1) {
    const error = new Error("Invalid auto-sync run context");
    error.code = "AUTO_SYNC_RUN_INVALID";
    throw error;
  }
  return context;
}

async function resolveAutoSyncImportContext(req, workspaceId, provider, scanId) {
  const context = parseAutoSyncContext(req, workspaceId, provider);
  if (!context) {
    if (req.isWorkerCall && await multiConfigEnabled()) {
      const error = new Error("Fenced auto-sync run is required");
      error.code = "AUTO_SYNC_RUN_REQUIRED";
      throw error;
    }
    return null;
  }
  if (!UUID.test(String(scanId))) {
    const error = new Error("Invalid auto-sync scan");
    error.code = "AUTO_SYNC_SCAN_INVALID";
    throw error;
  }
  context.scanId = scanId;
  await withFencedImport(context, async (client) => {
    const scan = await getScan({ scanId, workspaceId, provider, client });
    const bound = await client.query(
      "SELECT 1 FROM auto_sync_run_scans WHERE run_id = $1 AND scan_id = $2",
      [context.runId, scanId]);
    if (!scan?.completed_at || !bound.rowCount) {
      const error = new Error("Auto-sync scan is incomplete or does not belong to this run");
      error.code = "AUTO_SYNC_SCAN_INVALID";
      throw error;
    }
    const scopes = scan.cleanup_scope?.subScopes;
    context.scanComplete = Array.isArray(scopes) && scopes.length > 0 && scopes.every(isCompleteAutoSyncScope);
  });
  return context;
}

async function withFencedImport(context, work) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const config = context ? await assertRunFence(client, context) : null;
    const result = await work(client, config);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

async function upsertImportedToken({ context, payload, workspaceId, userId, manual, assignMembership, legacyLocation = null }) {
  const Token = require("../db/models/Token");
  const { applyVaultKvImportDeadline, assertVaultKvImportCompatible, isVaultKvMetadataDeadline, vaultKvMetadataLocation } = require("./vaultKvMetadata");
  return withFencedImport(context, async (client, config) => {
    if (context && !payload.source_object_id) throw new Error("Auto-sync item is not part of its persisted scan");
    // Only a signed-in user or an authenticated worker can adopt an unlinked row.
    // Workspace automation credentials can update only their matched source identity.
    const canAdopt = userId != null || manual === false;
    if (!canAdopt && !payload.source_object_id) throw new Error("Automation imports require a source identity");
    const metadataOnly = payload.source_provider === "vault" && isVaultKvMetadataDeadline(payload.source_dimensions?.kvDeadline);
    if (metadataOnly) payload.location = vaultKvMetadataLocation(payload);
    const keys = [JSON.stringify([workspaceId, "name", payload.name, payload.location])];
    if (legacyLocation) {
      keys.push(JSON.stringify([workspaceId, "entra-location", legacyLocation]));
      keys.push(JSON.stringify([workspaceId, "name", payload.name, legacyLocation]));
    }
    if (payload.source_object_id) keys.push(JSON.stringify([workspaceId, "source",
      payload.source_provider, payload.source_instance, payload.source_owner_key,
      payload.source_kind, payload.source_object_id]));
    for (const key of keys.sort()) {
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [key]);
    }
    let existing = payload.source_object_id ? await Token.findBySourceIdentity({
      workspaceId, sourceProvider: payload.source_provider, sourceInstance: payload.source_instance,
      sourceOwnerKey: payload.source_owner_key, sourceKind: payload.source_kind,
      sourceObjectId: payload.source_object_id,
    }, { client }) : await Token.findByNameLocationAndWorkspace(payload.name, payload.location, workspaceId, { client });
    // A manual row cannot identify which side of a Vault path/field alias owns its notes.
    const ambiguousVault = payload.source_kind === "vault-kv" && /#|%23/.test(payload.source_object_id);
    if (canAdopt && !ambiguousVault && !existing && payload.source_object_id) {
      existing = await Token.findUnattributedByNameLocation(payload.name, payload.location, workspaceId, { client });
    }
    if (canAdopt && !existing && legacyLocation) {
      const legacy = await client.query(
        `SELECT * FROM tokens WHERE workspace_id = $1 AND location = ANY($2::text[])
           AND source_object_id IS NULL ORDER BY id LIMIT 2 FOR UPDATE`,
        [workspaceId, [legacyLocation, payload.location]],
      );
      if (legacy.rows.length > 1) throw new Error("Ambiguous legacy managed-identity inventory; resolve duplicate records before importing");
      existing = legacy.rows[0] || null;
    }
    if (existing && legacyLocation) {
      // Identity reclassification must not overwrite operator-owned metadata.
      for (const key of ["section", "domains", "used_by", "contacts", "notes", "renewal_url", "renewal_date"]) delete payload[key];
    }
    await assertVaultKvImportCompatible(client, workspaceId, payload, existing);
    assignMembership(payload, { isCreate: !existing });
    // Keep metric-only metadata out of permanent inventory provenance.
    const inventoryPayload = { ...payload };
    if (payload.source_dimensions) {
      const { owner_username: _owner, expiration: _expiration, ...dimensions } = payload.source_dimensions;
      inventoryPayload.source_dimensions = dimensions;
    }
    applyVaultKvImportDeadline(inventoryPayload, existing);
    if (existing) {
      // Scan payloads use null for fields the provider does not supply.
      // Omit them from the update so operator edits survive reimports.
      for (const key of ["description", "contacts", "used_by", "cost", "renewal_url", "renewal_date"]) {
        const value = inventoryPayload[key];
        if (value == null || (typeof value === "string" && !value.trim())) delete inventoryPayload[key];
      }
    }
    const token = existing ? await Token.update(existing.id, {
      ...inventoryPayload, ...(manual ? { auto_sync_managed: false } : {}),
    }, { client }) : await Token.create({ ...inventoryPayload, userId, workspaceId,
      created_by: userId, imported_at: new Date() }, { client });
    if (context) await attachObservedToken(context, token.id, !existing, { client });
    if (context && !existing) {
      await recordCreationMetrics(client, context, payload, config?.metrics_settings, config?.system_metric_policy);
      // Commit the historical total with the new inventory row. Updates,
      // retries and adoption do not count; a later worker failure cannot lose
      // an already committed creation. Keep this write last to minimize the
      // time concurrent imports hold the provider counter's row lock.
      await client.query(
        `INSERT INTO auto_sync_provider_stats (provider, items_created_total)
         VALUES ($1, 1)
         ON CONFLICT (provider) DO UPDATE
           SET items_created_total = auto_sync_provider_stats.items_created_total + 1`,
        [context.provider],
      );
    }
    return { token, created: !existing };
  });
}

async function recordAutoSyncImportErrors(context, count) {
  if (!context || count === 0) return;
  await withFencedImport(context, (client) => client.query(
    "UPDATE auto_sync_runs SET import_error_count = import_error_count + $2 WHERE run_id = $1",
    [context.runId, count]));
}

async function attachObservedToken(context, tokenId, created, { client } = {}) {
  if (!client) {
    return withFencedImport(context, (db) =>
      attachObservedToken(context, tokenId, created, { client: db }));
  }
    const config = await assertRunFence(client, context);
    const { rows } = await client.query(
      "SELECT id FROM tokens WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
      [tokenId, context.workspaceId],
    );
    if (!rows[0]) throw new Error("Imported token is unavailable");
    if (created) {
      await client.query(
        "UPDATE tokens SET auto_sync_managed = TRUE WHERE id = $1",
        [tokenId],
      );
    }
    const linked = await client.query(
      `INSERT INTO auto_sync_token_links(config_id, token_id, last_seen_generation)
       VALUES ($1, $2, $3)
       ON CONFLICT (config_id, token_id)
       DO UPDATE SET last_seen_generation = GREATEST(
         auto_sync_token_links.last_seen_generation, EXCLUDED.last_seen_generation)
       RETURNING (xmax = 0) AS attached`,
      [context.configId, tokenId, context.generation],
    );
    if (linked.rows[0]?.attached) {
      await client.query(
        `INSERT INTO auto_sync_token_link_events
          (token_id, token_id_snapshot, workspace_id, config_id, config_name, run_id, event, reason)
         VALUES ($1, $1, $2, $3, $4, $5, 'attached', 'scan_discovery')`,
        [tokenId, context.workspaceId, context.configId, config.connection_key, context.runId],
      );
    }
}

async function reconcileAutoSyncRun(context, scanIds = [context.scanId]) {
  const client = await pool.connect();
  const result = { detached: 0, deleted: 0, complete: false };
  try {
    await client.query("BEGIN");
    const config = await assertRunFence(client, context);
    if (!Array.isArray(scanIds) || scanIds.length === 0 ||
        scanIds.length > 100 || new Set(scanIds).size !== scanIds.length ||
        !scanIds.every((id) => UUID.test(String(id))) ||
        !scanIds.includes(context.scanId)) {
      throw new Error("Invalid auto-sync scan set");
    }
    const bound = await client.query("SELECT scan_id FROM auto_sync_run_scans WHERE run_id = $1", [context.runId]);
    if (bound.rows.length !== scanIds.length || bound.rows.some((row) => !scanIds.includes(row.scan_id))) {
      throw new Error("Cleanup must include every scan belonging to this run");
    }
    const importState = await client.query("SELECT import_error_count FROM auto_sync_runs WHERE run_id = $1", [context.runId]);
    if (Number(importState.rows[0]?.import_error_count) > 0) {
      await client.query("COMMIT");
      return result;
    }
    const scans = [];
    for (const scanId of scanIds) {
      const scan = await getScan({
        scanId, workspaceId: context.workspaceId,
        provider: context.provider, client,
      });
      const scopes = scan?.cleanup_scope?.subScopes;
      if (!scan?.completed_at || !Array.isArray(scopes) || scopes.length === 0 ||
          !scopes.every(isCompleteAutoSyncScope)) {
        await client.query("COMMIT");
        return result;
      }
      // Completeness includes importing every observed item, across every request/batch.
      const missing = await client.query(`SELECT 1 FROM integration_scan_items si
        WHERE si.scan_id = $1 AND NOT EXISTS (
          SELECT 1 FROM tokens t JOIN auto_sync_token_links l ON l.token_id = t.id
          WHERE l.config_id = $2 AND l.last_seen_generation = $3 AND t.workspace_id = $4
            AND t.source_provider = $5 AND t.source_instance = $6 AND t.source_owner_key = $7
            AND t.source_kind = si.source_kind AND t.source_object_id = si.source_object_id) LIMIT 1`,
        [scan.id, context.configId, context.generation, context.workspaceId,
          context.provider, scan.source_instance, scan.source_owner_key]);
      if (missing.rowCount) {
        await client.query("COMMIT");
        return result;
      }
      scans.push({ scan, scopes: scopes.filter(isCompleteCleanupScope) });
    }
    for (const { scan } of scans) {
      const claimed = await claimScanForCleanup({
        scanId: scan.id, workspaceId: context.workspaceId,
        provider: context.provider, client,
      });
      if (!claimed) throw new Error("Auto-sync scan was already consumed");
    }
    result.complete = true;
    for (const { scan, scopes } of scans) {
    for (const scope of scopes) {
      const { sql, params } = buildDimensionFilterSql(scope.dimensions, 10);
      const candidates = await client.query(
        `SELECT t.id, t.auto_sync_managed, t.name, t.location
           FROM auto_sync_token_links l
           JOIN tokens t ON t.id = l.token_id
          WHERE l.config_id = $1 AND l.last_seen_generation < $2
            AND t.workspace_id = $3 AND t.source_provider = $4
            AND t.source_instance = $5 AND t.source_owner_key = $6
            AND t.source_kind = $7
            AND (t.source_observed_at IS NULL OR t.source_observed_at <= $8)
            ${sql}
            AND NOT EXISTS (
              SELECT 1 FROM integration_scan_items si
               WHERE si.scan_id = $9 AND si.source_kind = t.source_kind
                 AND si.source_object_id = t.source_object_id)
          ORDER BY t.id FOR UPDATE OF t`,
        [context.configId, context.generation, context.workspaceId,
          context.provider, scan.source_instance, scan.source_owner_key,
          String(scope.sourceKind), scan.started_at, scan.id, ...params],
      );
      for (const token of candidates.rows) {
        const detached = await client.query(
          "DELETE FROM auto_sync_token_links WHERE config_id = $1 AND token_id = $2 RETURNING token_id",
          [context.configId, token.id],
        );
        if (!detached.rowCount) continue;
        result.detached++;
        await client.query(
          `INSERT INTO auto_sync_token_link_events
            (token_id, token_id_snapshot, workspace_id, config_id, config_name, run_id, event, reason)
           VALUES ($1, $1, $2, $3, $4, $5, 'detached', 'complete_scan_absence')`,
          [token.id, context.workspaceId, context.configId, config.connection_key, context.runId],
        );
        if (token.auto_sync_managed) {
          const stillTracked = await client.query(
            "SELECT 1 FROM auto_sync_token_links WHERE token_id = $1 LIMIT 1",
            [token.id],
          );
          if (stillTracked.rowCount) continue;
          await client.query("DELETE FROM alert_queue WHERE token_id = $1", [token.id]);
          await client.query("DELETE FROM domain_monitors WHERE token_id = $1", [token.id]);
          const deleted = await client.query(
            `DELETE FROM tokens t WHERE t.id = $1 AND t.auto_sync_managed = TRUE
               AND NOT EXISTS (SELECT 1 FROM auto_sync_token_links l WHERE l.token_id = t.id)
             RETURNING t.id`,
            [token.id],
          );
          result.deleted += deleted.rowCount;
        }
      }
    }
    }
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

module.exports = {
  AUTO_SYNC_MULTI_CONFIG_HREF,
  multiConfigEnabled,
  isMultiConfigActivationError,
  multiConfigDisabledBody,
  parseAutoSyncContext,
  normalizeConnectionName,
  validateAutoSyncSettings,
  preserveIntegrationSelection,
  scanSettingsEqual,
  sanitizePublicAutoSyncError,
  assertRunFence,
  resolveAutoSyncImportContext,
  attachObservedToken,
  withFencedImport,
  upsertImportedToken,
  recordAutoSyncImportErrors,
  reconcileAutoSyncRun,
};
