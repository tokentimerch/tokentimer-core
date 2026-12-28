"use strict";

/**
 * Scan persistence: the backend-authoritative record of what an integration
 * scan actually covered, used as the single source of truth for cleanup
 * scope instead of frontend-reconstructed `scannedSources`/`scannedLocations`.
 *
 * Lifecycle:
 *   1. createScan() at the start of a provider scan -> { id, startedAt }.
 *   2. recordScanItems() as items are discovered (metadata only, never
 *      secret material) -- gives import something to bind client-submitted
 *      items against instead of trusting arbitrary client-supplied
 *      provenance. Also bumps source_observed_at on any already-imported
 *      token this scan just rediscovered, so the rediscovery is visible to
 *      the cleanup observation fence immediately, not only after a later
 *      import step runs. Without this, an older/slower concurrent scan's
 *      cleanup could still delete a token that a newer scan just saw but
 *      had not yet re-imported (see importCleanup.js's observation fence).
 *   3. finalizeScan() once the scan is done, with the authoritative
 *      cleanup_scope (per source-kind/dimension completeness).
 *   4. claimScanForCleanup() at cleanup time: a single-use, transactional
 *      claim so a scan can never drive more than one destructive cleanup.
 */

const { pool } = require("../db/database");
const { resolveSourceIdentity } = require("./sourceIdentity");

function snapshotIdentity(value) {
  const text = String(value);
  if (!/^https?:\/\//i.test(text)) return text;
  try {
    const url = new URL(text);
    url.username = ""; url.password = ""; url.search = ""; url.hash = "";
    return url.toString();
  } catch (_) { return "[unavailable]"; }
}

async function createScan({
  workspaceId,
  provider,
  instance,
  ownerKey,
  createdBy = null,
  startedAt = new Date(),
  client = null,
}) {
  const db = client || pool;
  const res = await db.query(
    `INSERT INTO integration_scans (workspace_id, provider, source_instance, source_owner_key, created_by, started_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, started_at`,
    [workspaceId, provider, instance, ownerKey, createdBy, startedAt],
  );
  return { id: res.rows[0].id, startedAt: res.rows[0].started_at };
}

/**
 * Bulk-persist discovered items (metadata only) so import can later bind
 * client-submitted items to a real row here by (scanId, sourceKind,
 * sourceObjectId), rather than trusting whatever provenance the client
 * claims for an arbitrary item object.
 *
 * Also immediately bumps `source_observed_at` on any already-imported token
 * matching this scan's (workspace, provider, instance, owner) scope and one
 * of the discovered (sourceKind, sourceObjectId) pairs. This closes the
 * concurrency gap where rediscovery would otherwise only become visible to
 * the cleanup observation fence once a later, separate import step ran --
 * by then an older/slower concurrent scan's cleanup could already have
 * deleted the token. GREATEST(...) keeps the timestamp monotonic even if
 * an older scan's items are recorded after a newer one's.
 */
async function recordScanItems(
  scanId,
  items,
  { client = null, workspaceId = null, provider = null, instance = null, ownerKey = null, observedAt = null } = {},
) {
  if (!Array.isArray(items) || items.length === 0) return;
  const db = client || pool;
  if (provider === "vault" && workspaceId && instance && ownerKey) {
    const legacyIds = items
      .filter(item => item.sourceKind === "vault-kv" && /#|%23/.test(item.sourceObjectId))
      .map(item => String(item.sourceObjectId).replace(/^[^#]+/, path => path.replaceAll("%23", "#")));
    if (legacyIds.length) {
      // Normalize only old IDs proven by their stored literal path, before
      // advancing the observation fence. An actual field retains its old ID.
      await db.query(
        `WITH legacy AS (
           SELECT id, source_object_id AS old_id,
                  (source_dimensions->>'mount') || (source_dimensions->>'path') AS path
           FROM tokens
           WHERE workspace_id = $1 AND source_provider = 'vault' AND source_kind = 'vault-kv'
             AND source_instance = $2 AND source_owner_key = $3
             AND source_object_id = ANY($4::text[])
           ORDER BY id FOR UPDATE
         )
         UPDATE tokens t
         SET source_object_id = replace(legacy.path, '#', '%23') ||
             substr(legacy.old_id, length(legacy.path) + 1)
         FROM legacy
         WHERE t.id = legacy.id AND t.source_object_id = legacy.old_id
           AND strpos(legacy.path, '#') > 0
           AND (legacy.old_id = legacy.path OR starts_with(legacy.old_id, legacy.path || '#'))`,
        [workspaceId, instance, ownerKey, legacyIds],
      );
    }
  }
  const CHUNK = 500;
  for (let i = 0; i < items.length; i += CHUNK) {
    const chunk = items.slice(i, i + CHUNK);
    const values = [];
    const params = [];
    let p = 1;
    for (const item of chunk) {
      values.push(`($${p++}, $${p++}, $${p++}, $${p++})`);
      const objectId = String(item.sourceObjectId);
      const separator = item.sourceKind === "vault-kv" ? objectId.indexOf("#") : -1;
      const dimensions = separator < 0
        ? item.dimensions || {}
        : { ...item.dimensions, kvField: objectId.slice(separator + 1) };
      params.push(scanId, String(item.sourceKind), objectId, dimensions);
    }
    await db.query(
      `INSERT INTO integration_scan_items (scan_id, source_kind, source_object_id, source_dimensions)
       VALUES ${values.join(", ")}
       ON CONFLICT (scan_id, source_kind, source_object_id) DO NOTHING`,
      params,
    );

    if (workspaceId && provider && instance && ownerKey && observedAt) {
      const kinds = chunk.map((item) => String(item.sourceKind));
      const objectIds = chunk.map((item) => String(item.sourceObjectId));
      await db.query(
        `UPDATE tokens t
         SET source_observed_at = GREATEST(COALESCE(t.source_observed_at, $7), $7)
         FROM UNNEST($4::text[], $5::text[]) AS pair(kind, object_id)
         WHERE t.workspace_id = $1
           AND t.source_provider = $2
           AND t.source_instance = $3
           AND t.source_owner_key = $6
           AND t.source_kind = pair.kind
           AND t.source_object_id = pair.object_id`,
        [workspaceId, provider, instance, kinds, objectIds, ownerKey, observedAt],
      );
    }
  }
}

/**
 * @param {Array<{sourceKind, dimensions, complete, reason}>} subScopes - Per
 *   source-kind/dimension completeness, e.g. one entry per Vault mount, per
 *   AWS region+service, per Azure Key Vault source kind, etc. A subScope
 *   with complete:true and zero discovered items is a legitimate
 *   "obsolete-everything-in-this-scope" result, not a signal to skip it.
 */
async function finalizeScan(scanId, subScopes, { client = null } = {}) {
  const db = client || pool;
  await db.query(
    `UPDATE integration_scans
     SET completed_at = NOW(), cleanup_scope = $2
     WHERE id = $1`,
    [scanId, JSON.stringify({ subScopes: subScopes || [] })],
  );
}

/**
 * Looks up recorded scan items matching the given (sourceKind, objectId)
 * pairs, so import can trust only the dimensions the scan actually
 * observed rather than whatever the client echoes back.
 */
async function lookupScanItems(scanId, pairs, { client = null } = {}) {
  const db = client || pool;
  if (!scanId || !Array.isArray(pairs) || pairs.length === 0) return new Map();
  const kinds = pairs.map((p) => p.sourceKind);
  const objectIds = pairs.map((p) => p.sourceObjectId);
  const res = await db.query(
    `SELECT source_kind, source_object_id, source_dimensions
     FROM integration_scan_items
     WHERE scan_id = $1
       AND (source_kind, source_object_id) IN (
         SELECT * FROM UNNEST($2::text[], $3::text[])
       )`,
    [scanId, kinds, objectIds],
  );
  const map = new Map();
  for (const row of res.rows) {
    map.set(`${row.source_kind}::${row.source_object_id}`, row.source_dimensions);
  }
  return map;
}

// Older scans discarded collisions between a literal path and a field.
// Their missing row cannot be recovered by replaying the old preview.
const ambiguousKvScan = `(provider = 'vault' AND EXISTS (
  SELECT 1 FROM integration_scan_items si
  WHERE si.scan_id = $1 AND si.source_kind = 'vault-kv'
    AND strpos(si.source_object_id, '#') > 0
    AND si.source_dimensions->>'kvField' IS NULL
))`;

/**
 * Atomically claims a scan for a destructive cleanup run. Returns null if
 * the scan does not exist, does not belong to this workspace/provider
 * scope, or has already been consumed by a previous cleanup -- the single
 * UPDATE ... WHERE cleanup_consumed_at IS NULL RETURNING makes replay of
 * the same scan_id for a second cleanup impossible even under concurrency.
 */
async function claimScanForCleanup({ scanId, workspaceId, provider, client }) {
  const db = client || pool;
  const res = await db.query(
    `UPDATE integration_scans
     SET cleanup_consumed_at = NOW()
     WHERE id = $1
       AND workspace_id = $2
       AND provider = $3
       AND completed_at IS NOT NULL
       AND cleanup_consumed_at IS NULL
       AND NOT ${ambiguousKvScan}
     RETURNING id, source_instance, source_owner_key, started_at, cleanup_scope`,
    [scanId, workspaceId, provider],
  );
  return res.rows[0] || null;
}

/**
 * Non-destructive lookup used by import to validate a client-submitted
 * `scan_id` belongs to this workspace/provider and to read back its
 * authoritative started_at (for the observation fence) -- distinct from
 * claimScanForCleanup, which is the one-time destructive claim.
 */
async function getScan({ scanId, workspaceId, provider, client = null }) {
  const db = client || pool;
  if (!scanId) return null;
  const res = await db.query(
    `SELECT id, source_instance, source_owner_key, started_at, completed_at, cleanup_scope, cleanup_consumed_at,
            ${ambiguousKvScan} AS vault_kv_rescan_required
     FROM integration_scans
     WHERE id = $1 AND workspace_id = $2 AND provider = $3`,
    [scanId, workspaceId, provider],
  );
  return res.rows[0] || null;
}

/**
 * End-to-end helper for the common case: resolve this provider's identity
 * from the raw scan context, create the scan row, persist every discovered
 * item (metadata only), and finalize with the caller-computed sub-scopes --
 * one call from a scan route instead of every route re-deriving identity
 * and re-sequencing create/record/finalize by hand.
 *
 * @param {string} provider
 * @param {Object} identityContext - Passed to resolveSourceIdentity(provider, ...).
 * @param {Array<{sourceKind, sourceObjectId, dimensions}>} items - Metadata-only discovered items.
 * @param {Array<{sourceKind, dimensions, complete, reason}>} subScopes - Per-kind/dimension completeness.
 * @returns {Promise<{scanId: string, startedAt: Date, instance: string, ownerKey: string, ownerDisplay: string|null}>}
 */
async function persistScan({ workspaceId, provider, identityContext, items, subScopes,
  createdBy = null, request = null }) {
  const { parseAutoSyncContext, multiConfigEnabled, withFencedImport } = require("./autoSyncProvenance");
  const context = request ? parseAutoSyncContext(request, workspaceId, provider) : null;
  if (!context && request?.isWorkerCall && await multiConfigEnabled()) {
    const error = new Error("Fenced auto-sync run is required");
    error.code = "AUTO_SYNC_RUN_REQUIRED";
    throw error;
  }
  return withFencedImport(context, async (client, config) => {
    const identity = resolveSourceIdentity(provider, identityContext);
    const { effectiveMetricSettings, supportsMetricExpiration, metricExpiration } = require("./autoSyncMetricLabels");
    const settings = context
      ? effectiveMetricSettings(config.metrics_settings, process.env, config.system_metric_policy) : null;
    const captureOwner = provider === "gitlab" && settings?.enabled && settings.labels.includes("owner_username");
    const captureExpiration = settings?.enabled && settings.labels.includes("expiration");
    const scanItems = (items || []).map(item => {
      const { owner_username, expiration, ...dimensions } = item.dimensions || {};
      const expires = captureExpiration && supportsMetricExpiration(provider, item.sourceKind)
        ? metricExpiration(expiration) : "";
      return { ...item, dimensions: { ...dimensions,
        ...(expires ? { expiration: expires } : {}),
        ...(captureOwner && item.sourceKind === "gitlab-pat" && typeof owner_username === "string" &&
          owner_username.length <= 512 && owner_username ? { owner_username } : {}) } };
    });
    const scan = await createScan({ workspaceId, provider, instance: identity.instance,
      ownerKey: identity.ownerKey, createdBy, startedAt: request?.integrationScanStartedAt || new Date(), client });
    if (context) {
      await client.query("INSERT INTO auto_sync_run_scans(run_id, scan_id) VALUES ($1, $2)", [context.runId, scan.id]);
      await client.query(`UPDATE auto_sync_runs SET settings_snapshot = jsonb_set(settings_snapshot,
        '{source_instances}', COALESCE(settings_snapshot->'source_instances', '[]'::jsonb) || $2::jsonb)
        WHERE run_id = $1`, [context.runId, JSON.stringify([{ instance: snapshotIdentity(identity.instance), owner_key: snapshotIdentity(identity.ownerKey) }])]);
    }
    await recordScanItems(scan.id, scanItems, { workspaceId, provider,
      instance: identity.instance, ownerKey: identity.ownerKey, observedAt: scan.startedAt, client });
    await finalizeScan(scan.id, subScopes, { client });
    return { scanId: scan.id, startedAt: scan.startedAt, instance: identity.instance,
      ownerKey: identity.ownerKey, ownerDisplay: identity.ownerDisplay };
  });
}

module.exports = {
  createScan,
  recordScanItems,
  finalizeScan,
  lookupScanItems,
  claimScanForCleanup,
  getScan,
  persistScan,
};
