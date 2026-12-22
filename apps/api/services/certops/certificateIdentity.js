"use strict";


const { pool } = require("../../db/database");
const { Client } = require("pg");
const {
  suppressPendingRetiredCertificateAlerts,
  acquireManagedCertificateImportLock,
  normalizeCertificateStatusFilter,
  normalizeCertificateSourceFilter,
  normalizeCertificateFlagFilter,
  updateCertificateTokenFacts,
  archiveCertificateExpiryAlerts,
} = require("./inventory");

const { resolveListSort } = require("./listSorting");
const { classifyCertificateSecurity, observedRevocationKnownSql, observedRevocationPrioritySql, issuerEvidenceSql } = require("./certificateSecurity");
const { foldWindowsLocations } = require("./windowsLocationProjection");
const {
  failureAlertGaps,
  renewalCoverageSelection,
} = require("./renewalCoverage");

const FINGERPRINT_PATTERN = /^[a-f0-9]{64}$/;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FRESHNESS_SQL = `GREATEST(INTERVAL '15 minutes',
  COALESCE(ci.scan_interval_seconds * INTERVAL '2 seconds', INTERVAL '24 hours'))`;

function fail(code, message, details = undefined) {
  const error = new Error(message);
  error.code = code;
  if (details !== undefined) error.details = details;
  throw error;
}

function normalizeFingerprint(value) {
  const fingerprint = String(value || "")
    .replace(/:/g, "")
    .trim()
    .toLowerCase();
  return FINGERPRINT_PATTERN.test(fingerprint) ? fingerprint : null;
}

/** Free-text inventory search over public certificate and source properties. */
function normalizeCertificateSearchQuery(value) {
  const q = String(value || "")
    .trim()
    .slice(0, 256);
  if (!q) return null;
  // Only compact actual hex input. Dropping letters from a hostname or ID
  // can otherwise turn an unrelated text query into a fingerprint match.
  const hex = /^(?:[a-f0-9]+|[a-f0-9]{2}(?:[:\s-]+[a-f0-9]{2})+)$/i.test(q)
    ? q.replace(/[:\s-]/g, "").toLowerCase()
    : "";
  return { q, fingerprintNeedle: hex.length >= 4 ? hex : null };
}

function reasonFor(value) {
  const reason = typeof value === "string" ? value.trim() : "";
  if (!reason || reason.length > 512 || /[\x00-\x1f\x7f]/.test(reason)) {
    fail(
      "CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID",
      "A reason of 1–512 characters is required",
    );
  }
  return reason;
}

async function inTransaction(db, callback) {
  if (db && (db instanceof Client || typeof db.connect !== "function"))
    return callback(db);
  const client = await (db || pool).connect();
  try {
    await client.query("BEGIN");
    const result = await callback(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

function identityRecord(row) {
  if (!row) return null;
  return {
    id: row.open_period_id ? row.managed_id : row.id,
    identityId: row.id,
    workspaceId: row.workspace_id,
    fingerprintSha256: row.fingerprint_sha256,
    status:
      row.lifecycle_status === "active"
        ? ["revoked", "decommissioned"].includes(row.managed_status)
          ? "discovered"
          : row.managed_status || "discovered"
        : row.lifecycle_status,
    lifecycleStatus: row.lifecycle_status,
    lifecycleReason: row.lifecycle_reason,
    commonName: row.common_name || row.managed_name,
    name: row.common_name || row.managed_name,
    issuer: row.issuer,
    notAfter: row.not_after,
    // Display ownership follows the fingerprint, independently of management.
    // This ID is selected only from a current, same-workspace token association.
    tokenId: row.token_id || null,
    tokenSnapshot: row.token_snapshot || null,
    certificateSnapshot: row.certificate_snapshot || null,
    source: row.open_period_id ? row.source || null : null,
    profileId: row.open_period_id ? row.profile_id || null : null,
    keyMode: row.open_period_id ? row.key_mode || null : null,
    keyReference: row.open_period_id ? row.key_reference || null : null,
    managed: Boolean(row.open_period_id),
    managedCertificateId: row.open_period_id ? row.managed_id : null,
    sources: row.sources || [],
    restartableSources: row.restartable_sources || [],
    locations: row.locations || [],
    sourceCount: Number(row.source_count || 0),
    activeSourceCount: Number(row.active_source_count || 0),
    revocationObservable: Boolean(row.revocation_observable),
    observedRevocation: row.observed_revocation || null,
    securityStatus: classifyCertificateSecurity({
      observedRevocation: row.observed_revocation,
      lifecycleStatus: row.lifecycle_status,
    }),
    locationCount: Number(row.location_count || 0),
    stillObserved: Boolean(row.still_observed),
    visibilityUnknown:
      row.visibility_unknown === undefined
        ? !row.still_observed ||
          (row.locations || []).some(
            (location) => location.presenceState === "unknown",
          )
        : Boolean(row.visibility_unknown),
    lifecycleDisplay:
      row.lifecycle_status === "active"
        ? null
        : `${row.lifecycle_status === "revoked" ? "Revoked" : "Decommissioned"}${row.still_observed ? " · Still observed" : ""}`,
  };
}

async function listCertificateIdentities({
  workspaceId,
  limit = 50,
  offset = 0,
  status,
  source,
  excludeRetired = false,
  includeObservedRetired = false,
  unmanaged,
  identityId,
  // Opt-in: let an id lookup also resolve a provisional (fingerprint-less) certificate.
  includeProvisional = false,
  q,
  restrictedSearch = false,
  expiresBefore = null,
  noRenewalProfile,
  renewalDisabled,
  keyNotAgentDeployable,
  noFailureAlerts,
  // Opt-in: states per row why a renewal failure would alert nobody.
  includeAlertCoverage = false,
  sort,
  direction,
  canReadTopology = false,
  client = pool,
}) {
  const pageSize = Math.max(1, Math.min(100, Number.parseInt(limit, 10) || 50));
  const pageOffset = Math.max(0, Number.parseInt(offset, 10) || 0);
  const normalizedStatus = normalizeCertificateStatusFilter(status);
  const normalizedSource = normalizeCertificateSourceFilter(source);
  const unmanagedOnly = normalizeCertificateFlagFilter(unmanaged, "unmanaged");
  const includeObserved = normalizeCertificateFlagFilter(includeObservedRetired, "includeObservedRetired") === true;
  const search = normalizeCertificateSearchQuery(q);
  const params = [workspaceId];
  const conditions = ["TRUE"];
  // Use the same most-concerning observation ordering as the inventory badge.
  // A remembered revocation remains searchable when the latest check is unavailable.
  const observedRevoked = `EXISTS (
    SELECT 1 FROM (
      SELECT result FROM (
        SELECT observed.public_metadata->'observedRevocation' AS result, observed.observed_at AS captured_at, observed.id
          FROM certificate_instances observed
         WHERE observed.workspace_id = $1 AND candidates.kind = 'identity'
           AND certops_normalize_fingerprint(observed.observed_fingerprint_sha256) = candidates.fingerprint_sha256
           AND observed.source IN ('agent_filesystem','agent_windows')
           AND observed.presence_state IS DISTINCT FROM 'confirmed_absent'
        UNION ALL
        SELECT observed.observed_revocation, observed.captured_at, observed.id
          FROM certops_slot_observations observed
         WHERE observed.workspace_id = $1 AND candidates.kind = 'identity'
           AND observed.fingerprint_sha256 = candidates.fingerprint_sha256
           AND observed.source IN ('agent_filesystem','agent_windows')
           AND NOT EXISTS (SELECT 1 FROM certificate_instances instance
             WHERE instance.workspace_id = observed.workspace_id AND instance.target_id = observed.target_id
               AND instance.source = observed.source AND instance.source_ref = observed.source_ref
               AND certops_normalize_fingerprint(instance.observed_fingerprint_sha256) = observed.fingerprint_sha256
               AND instance.presence_state IS DISTINCT FROM 'confirmed_absent')
        UNION ALL
        SELECT ${issuerEvidenceSql("observed.public_metadata->'observedRevocation'", "candidates.fingerprint_sha256")}, observed.observed_at, observed.id
          FROM certificate_instances observed
         WHERE observed.workspace_id=$1 AND candidates.kind='identity'
           AND observed.source IN ('agent_filesystem','agent_windows')
           AND observed.presence_state IS DISTINCT FROM 'confirmed_absent'
           AND (observed.public_metadata->'observedRevocation'->>'revokedIssuerFingerprintSha256'=candidates.fingerprint_sha256
             OR observed.public_metadata->'observedRevocation'->'lastVerified'->>'revokedIssuerFingerprintSha256'=candidates.fingerprint_sha256)
        UNION ALL
        SELECT ${issuerEvidenceSql("observed.observed_revocation", "candidates.fingerprint_sha256")}, observed.captured_at, observed.id
          FROM certops_slot_observations observed
         WHERE observed.workspace_id=$1 AND candidates.kind='identity'
           AND observed.source IN ('agent_filesystem','agent_windows')
           AND (observed.observed_revocation->>'revokedIssuerFingerprintSha256'=candidates.fingerprint_sha256
             OR observed.observed_revocation->'lastVerified'->>'revokedIssuerFingerprintSha256'=candidates.fingerprint_sha256)
           AND NOT EXISTS (SELECT 1 FROM certificate_instances instance
             WHERE instance.workspace_id=observed.workspace_id AND instance.target_id=observed.target_id
               AND instance.source=observed.source AND instance.source_ref=observed.source_ref
               AND certops_normalize_fingerprint(instance.observed_fingerprint_sha256)=observed.fingerprint_sha256
               AND instance.presence_state IS DISTINCT FROM 'confirmed_absent')
      ) observations ORDER BY ${observedRevocationPrioritySql("result")},
        result->>'validUntil' ASC NULLS FIRST, captured_at DESC NULLS LAST, id LIMIT 1
    ) selected WHERE ${observedRevocationKnownSql("result", "revoked")}
  )`;
  if (identityId) {
    if (!UUID_PATTERN.test(String(identityId)))
      fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate not found");
    params.push(identityId);
    conditions.push(
      includeProvisional
        ? `id = $${params.length}`
        : `kind = 'identity' AND id = $${params.length}`,
    );
  }
  if (normalizedStatus) {
    params.push(normalizedStatus);
    conditions.push(
      normalizedStatus === "active"
        ? `((lifecycle_status = $${params.length} OR (kind = 'provisional' AND managed_status = $${params.length})) AND NOT (${observedRevoked}))`
        : normalizedStatus === "revoked"
          ? `(display_status = $${params.length} OR (${observedRevoked}))`
          : `display_status = $${params.length}`,
    );
  } else if (excludeRetired) {
    // Still being observed does not keep a revoked or decommissioned
    // certificate in the active inventory. The row stays available, with
    // stillObserved set, when retired certificates are included.
    conditions.push(includeObserved
      ? "(display_status NOT IN ('revoked', 'decommissioned') OR still_observed)"
      : "display_status NOT IN ('revoked', 'decommissioned')");
  }
  if (normalizedSource) {
    params.push(normalizedSource);
    conditions.push(`(source = $${params.length} OR (kind = 'identity' AND EXISTS (
      SELECT 1 FROM certops_management_associations a
      JOIN certops_management_periods p ON p.id = a.period_id AND p.workspace_id = a.workspace_id
      WHERE a.identity_id = candidates.id AND a.workspace_id = $1 AND p.source = $${params.length}))
      OR (kind = 'identity' AND EXISTS (
        SELECT 1 FROM certificate_instances observed
        WHERE observed.workspace_id = $1 AND observed.source = $${params.length}
          AND certops_normalize_fingerprint(observed.observed_fingerprint_sha256) = candidates.fingerprint_sha256
      )) OR (kind = 'identity' AND EXISTS (
        SELECT 1 FROM certops_slot_observations observed
        WHERE observed.workspace_id = $1 AND observed.source = $${params.length}
          AND certops_normalize_fingerprint(observed.fingerprint_sha256) = candidates.fingerprint_sha256
      )) OR (kind = 'identity' AND $${params.length} = 'endpoint_monitor' AND EXISTS (
        SELECT 1 FROM certops_unmanaged_observations observed
        WHERE observed.workspace_id = $1 AND observed.domain_monitor_id IS NOT NULL
          AND observed.fingerprint_sha256 = candidates.fingerprint_sha256
      )))`);
  }
  if (unmanagedOnly !== null)
    conditions.push(
      unmanagedOnly ? "open_period_id IS NULL" : includeObserved
        ? "(open_period_id IS NOT NULL OR (still_observed AND lifecycle_status IN ('revoked','decommissioned')))"
        : "open_period_id IS NOT NULL",
    );
  if (expiresBefore instanceof Date && !Number.isNaN(expiresBefore.getTime())) {
    params.push(expiresBefore.toISOString());
    conditions.push(`(not_after IS NOT NULL AND not_after <= $${params.length}::timestamptz)`);
  }
  const coverage = await renewalCoverageSelection({
    db: client,
    workspaceId,
    params,
    filters: Object.fromEntries(
      Object.entries({ noRenewalProfile, renewalDisabled, keyNotAgentDeployable, noFailureAlerts })
        .map(([field, value]) => [field, normalizeCertificateFlagFilter(value, field)]),
    ),
  });
  if (coverage) {
    // A certificate nobody manages, or that is already retired, is not
    // expected to renew, so it is neither covered nor a gap.
    conditions.push(`open_period_id IS NOT NULL AND managed_id IN (${coverage})`);
    if (!normalizedStatus) conditions.push("display_status NOT IN ('revoked', 'decommissioned')");
  }
  if (search) {
    params.push(search.q.toLowerCase());
    const textParam = params.length;
    const hexParam = search.fingerprintNeedle ? params.push(search.fingerprintNeedle) : null;
    // Windows and OpenSSL display byte separators differently. Match serials
    // in both live records and retained snapshots, never in restricted search.
    const propertyMatch = `position($${textParam} in lower(property.value)) > 0` +
      (hexParam ? ` OR (property.key = 'serialNumber' AND
        position($${hexParam} in translate(lower(property.value), ': -', '')) > 0)` : "");
    // Operator connections search only what the operator projection can show:
    // names, issuer and subject alternative names. The full search below also
    // reads certificate bodies, lifecycle reasons, key references and deployed
    // paths, so a match there would reveal fields a connection must not see.
    // Operators see the same value that is displayed, nothing else: a
    // non-displayed label must not be confirmable by searching for it.
    const restrictedTextMatch = `(
      position($${textParam} in lower(COALESCE(common_name, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(display_name, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(issuer, ''))) > 0 OR
      EXISTS (
        SELECT 1 FROM certops_identity_detail_history history
        WHERE kind = 'identity' AND history.workspace_id = $1
          AND history.identity_id = candidates.id
          AND position($${textParam} in lower(COALESCE(history.certificate_details->>'subjectAltNames', ''))) > 0
      )
    )`;
    const fullTextMatch = `(
      position($${textParam} in lower(COALESCE(common_name, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(managed_name, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(display_name, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(issuer, ''))) > 0 OR
      (${canReadTopology === true ? "TRUE" : "FALSE"} AND position($${textParam} in lower(COALESCE(source_ref, ''))) > 0) OR
      position($${textParam} in lower(id::text)) > 0 OR
      position($${textParam} in lower(COALESCE(managed_id::text, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(display_status, ''))) > 0 OR
      position($${textParam} in lower(COALESCE(lifecycle_reason, ''))) > 0 OR
      EXISTS (
        SELECT 1 FROM managed_certificates searchable
        WHERE searchable.workspace_id = $1 AND (
          (kind = 'provisional' AND searchable.id = candidates.id) OR
          -- A source can rotate. Its live fields only describe the current
          -- fingerprint. Older identities retain their own snapshots below.
          (kind = 'identity' AND
            certops_normalize_fingerprint(searchable.fingerprint_sha256) = candidates.fingerprint_sha256 AND EXISTS (
            SELECT 1 FROM certops_management_associations a
            JOIN certops_management_periods p ON p.id = a.period_id AND p.workspace_id = a.workspace_id
            WHERE a.workspace_id = $1 AND a.identity_id = candidates.id
              AND p.managed_certificate_id = searchable.id
          ))
        ) AND EXISTS (
          SELECT 1 FROM jsonb_each_text(certops_public_certificate_details(searchable) || jsonb_build_object(
            'id', searchable.id, 'name', searchable.name, 'tokenId', searchable.token_id,
            'profileId', searchable.profile_id, 'status', searchable.status,
            'source', searchable.source, 'sourceRef', ${canReadTopology === true ? "searchable.source_ref" : "NULL"},
            'keyReference', ${canReadTopology === true ? "searchable.key_reference" : "NULL"},
            'deployedCertPath', ${canReadTopology === true ? "searchable.deployed_cert_path" : "NULL"},
            'certificatePem', searchable.certificate_pem,
            'deployedAgentId', searchable.deployed_agent_id,
            'reconciliationReason', searchable.reconciliation_reason,
            'keyMode', searchable.key_mode, 'createdAt', searchable.created_at,
            'updatedAt', searchable.updated_at
          )) property
          WHERE ${propertyMatch}
        )
      ) OR EXISTS (
        SELECT 1 FROM certops_identity_detail_history history
        WHERE kind = 'identity' AND history.workspace_id = $1 AND history.identity_id = candidates.id
          AND EXISTS (SELECT 1 FROM jsonb_each_text(history.certificate_details) property
            WHERE ${propertyMatch})
      )
    )`;
    const textMatch = restrictedSearch === true ? restrictedTextMatch : fullTextMatch;
    if (hexParam) {
      conditions.push(
        `(${textMatch} OR position($${hexParam} in fingerprint_sha256) > 0)`,
      );
    } else {
      conditions.push(textMatch);
    }
  }
  const orderBy = resolveListSort({
    sort,
    direction,
    allowlist: {
      expiry: "not_after",
      name: "display_name",
      certificate: "display_name",
      status: "display_status",
      source: "source",
      // Place name for the stored custody mode. Scan-only places such as IIS
      // are not columns on this row, so they stay out of the order.
      keyLocality: `CASE
        WHEN open_period_id IS NULL THEN NULL
        WHEN key_mode IN ('agent-local', 'proxy-agent-local') THEN 'Local agent'
        WHEN key_mode = 'os-store-managed' THEN 'OS store'
        WHEN key_mode = 'vault-managed' THEN 'Vault'
        WHEN key_mode = 'hsm-managed' THEN 'HSM'
        WHEN key_mode = 'cert-manager-managed' THEN 'cert-manager'
        WHEN key_mode = 'appliance-managed' THEN 'Appliance'
        ELSE NULL
      END`,
      // 0 groups certificates the renewal badge can show as automatic.
      // Incomplete profile details can still disagree with that badge.
      renewal: `CASE
        WHEN open_period_id IS NULL
          OR profile_id IS NULL
          OR not_after IS NULL
          OR display_status IN ('revoked', 'decommissioned', 'provisioning')
          OR managed_status IN ('revoked', 'decommissioned')
          OR key_mode IS NULL
          OR key_mode NOT IN ('agent-local', 'proxy-agent-local', 'os-store-managed', 'vault-managed')
          THEN 1
        WHEN EXISTS (
          SELECT 1 FROM certificate_profiles cp
          WHERE cp.workspace_id = workspace_id AND cp.id = profile_id
            AND LOWER(COALESCE(cp.status, '')) IN ('disabled', 'archived')
        ) THEN 1
        WHEN key_mode = 'vault-managed' AND NOT EXISTS (
          SELECT 1 FROM certificate_profiles cp
          WHERE cp.workspace_id = workspace_id AND cp.id = profile_id
            AND cp.public_metadata->'renewalProfile'->'publicationDestination' IS NOT NULL
        ) THEN 1
        WHEN NOT EXISTS (
          SELECT 1 FROM certops_management_periods period
          WHERE period.workspace_id = workspace_id
            AND period.managed_certificate_id = managed_id
            AND period.ended_at IS NULL
            AND period.automation_enabled IS TRUE
        ) THEN 1
        ELSE 0
      END`,
      created: "created_at",
    },
    defaultOrderBy: "not_after ASC NULLS LAST, kind ASC, id ASC",
    tieBreaker: "kind ASC, id ASC",
  });
  const presence = `SELECT certops_normalize_fingerprint(observed.observed_fingerprint_sha256) AS fingerprint
    FROM certificate_instances observed WHERE observed.workspace_id = $1
      AND observed.presence_state = 'confirmed_present'
      AND observed.captured_at >= NOW() - GREATEST(INTERVAL '15 minutes',
        COALESCE(observed.scan_interval_seconds * INTERVAL '2 seconds', INTERVAL '24 hours'))
      AND (observed.source NOT IN ('endpoint_monitor', 'domain_checker') OR observed.domain_monitor_id IS NOT NULL)
    UNION SELECT o.fingerprint_sha256 FROM certops_slot_observations o WHERE o.workspace_id = $1
      AND o.captured_at >= NOW() - INTERVAL '24 hours'
    UNION SELECT o.fingerprint_sha256 FROM certops_unmanaged_observations o WHERE o.workspace_id = $1
      AND o.domain_monitor_id IS NOT NULL AND o.captured_at >= NOW() - INTERVAL '24 hours'`;
  // Count and page share one PostgreSQL snapshot, including provisional sources.
  // Later discovery of an issued leaf must not hide its active renewal source.
  const page = await client.query(
    `WITH representatives AS (
    SELECT DISTINCT ON (a.identity_id) a.identity_id, mc.*,
      CASE WHEN p.ended_at IS NULL AND p.current_identity_id = a.identity_id THEN p.id ELSE NULL END AS open_period_id
    FROM certops_management_associations a JOIN certops_management_periods p
      ON p.id = a.period_id AND p.workspace_id = a.workspace_id
    JOIN managed_certificates mc ON mc.id = p.managed_certificate_id AND mc.workspace_id = p.workspace_id
    WHERE a.workspace_id = $1 ${identityId ? "AND a.identity_id = $2" : ""}
    ORDER BY a.identity_id, (p.ended_at IS NULL AND p.current_identity_id = a.identity_id) DESC,
      (p.ended_at IS NULL AND p.current_identity_id = a.identity_id AND mc.profile_id IS NOT NULL) DESC,
      a.associated_at DESC, a.id DESC
  ), detail_tokens AS (
    SELECT h.identity_id, token.id AS token_id
    FROM certops_identity_detail_history h
    JOIN certops_certificate_identities identity ON identity.id = h.identity_id AND identity.workspace_id = h.workspace_id
    JOIN tokens token ON token.id = h.token_id AND token.workspace_id = h.workspace_id
    WHERE h.workspace_id = $1 ${identityId ? "AND h.identity_id = $2" : ""}
      AND certops_token_matches_details(token, h.certificate_details)
      AND EXISTS (SELECT 1 FROM managed_certificates current_source
        WHERE current_source.workspace_id = h.workspace_id AND current_source.token_id = token.id
          AND certops_normalize_fingerprint(current_source.fingerprint_sha256) = identity.fingerprint_sha256)
      AND NOT EXISTS (SELECT 1 FROM managed_certificates other
        WHERE other.workspace_id = h.workspace_id AND other.token_id = token.id
          AND certops_normalize_fingerprint(other.fingerprint_sha256) IS DISTINCT FROM identity.fingerprint_sha256)
  ), present_fingerprints AS (${presence}), candidates AS (
    SELECT ci.id, ci.workspace_id, ci.fingerprint_sha256, ci.lifecycle_status, ci.lifecycle_reason,
      ci.common_name, ci.issuer, ci.not_after, ci.created_at, 'identity'::text AS kind,
      rep.id AS managed_id, rep.name AS managed_name, rep.status AS managed_status,
      rep.source, details.token_id, rep.profile_id, rep.key_mode, rep.key_reference, rep.open_period_id,
      NULL::uuid AS period_id, NULL::timestamptz AS period_started_at, NULL::timestamptz AS period_ended_at, NULL::text AS ended_reason,
      NULL::text AS source_ref, COALESCE(ci.common_name, rep.name) AS display_name,
      CASE WHEN ci.lifecycle_status <> 'active' THEN ci.lifecycle_status
        WHEN rep.status IN ('revoked', 'decommissioned') THEN 'discovered'
        ELSE COALESCE(rep.status, 'discovered') END AS display_status,
      present.fingerprint IS NOT NULL AS still_observed
    FROM certops_certificate_identities ci
    LEFT JOIN representatives rep ON rep.identity_id = ci.id
    LEFT JOIN detail_tokens details ON details.identity_id = ci.id
    LEFT JOIN present_fingerprints present ON present.fingerprint = ci.fingerprint_sha256
    WHERE ci.workspace_id = $1 ${identityId ? "AND ci.id = $2" : ""}
    UNION ALL
    SELECT mc.id, mc.workspace_id, NULL::text, NULL::text, NULL::text,
      mc.common_name, mc.issuer, mc.not_after, mc.created_at, 'provisional',
      mc.id, mc.name, mc.status, mc.source, mc.token_id, mc.profile_id, mc.key_mode, mc.key_reference,
      CASE WHEN p.ended_at IS NULL THEN p.id ELSE NULL END, p.id, p.started_at, p.ended_at, p.ended_reason,
      mc.source_ref, COALESCE(mc.common_name, mc.name), mc.status, FALSE
    FROM managed_certificates mc LEFT JOIN LATERAL (
      SELECT * FROM certops_management_periods period
      WHERE period.workspace_id = mc.workspace_id AND period.managed_certificate_id = mc.id
      ORDER BY period.started_at DESC, period.id DESC LIMIT 1
    ) p ON TRUE WHERE mc.workspace_id = $1 AND certops_normalize_fingerprint(mc.fingerprint_sha256) IS NULL
  ), filtered AS (SELECT * FROM candidates WHERE ${conditions.join(" AND ")}),
  page AS (SELECT * FROM filtered ORDER BY ${orderBy} LIMIT $${params.length + 1} OFFSET $${params.length + 2})
  SELECT (SELECT COUNT(*)::int FROM filtered) AS total,
    COALESCE((SELECT jsonb_agg(page ORDER BY ${orderBy}) FROM page), '[]'::jsonb) AS items`,
    [...params, pageSize, pageOffset],
  );
  const rows = page.rows[0]?.items || [];
  // Full public fields belong on the bounded detail request, not every inventory
  // row. The snapshot is also the fallback if a live token rotates or disappears.
  if (identityId && rows.length) {
    const history = await client.query(
      `SELECT h.token_details, h.certificate_details,
         CASE WHEN token.id IS NOT NULL THEN COALESCE((
           SELECT jsonb_agg(membership.contact_group_id ORDER BY membership.contact_group_id COLLATE "C")
           FROM token_contact_groups membership
           WHERE membership.workspace_id = h.workspace_id AND membership.token_id = token.id
         ), '[]'::jsonb) END AS contact_group_ids
       FROM certops_identity_detail_history h
       LEFT JOIN tokens token ON token.workspace_id = h.workspace_id
         AND token.id = h.token_id AND token.id = $3
         AND certops_token_matches_details(token, h.certificate_details)
         AND EXISTS (SELECT 1 FROM managed_certificates current_source
           JOIN certops_certificate_identities identity ON identity.workspace_id = current_source.workspace_id
             AND identity.fingerprint_sha256 = certops_normalize_fingerprint(current_source.fingerprint_sha256)
           WHERE current_source.workspace_id = h.workspace_id AND current_source.token_id = token.id
             AND identity.id = h.identity_id)
         AND NOT EXISTS (SELECT 1 FROM managed_certificates other
           JOIN certops_certificate_identities identity ON identity.id = h.identity_id AND identity.workspace_id = h.workspace_id
           WHERE other.workspace_id = h.workspace_id AND other.token_id = token.id
             AND certops_normalize_fingerprint(other.fingerprint_sha256) IS DISTINCT FROM identity.fingerprint_sha256)
       WHERE h.workspace_id = $1 AND h.identity_id = $2`,
      [workspaceId, identityId, rows[0].token_id || null],
    );
    rows[0].token_snapshot = history.rows[0]?.token_details || null;
    // Routing belongs to this verified live asset, not to every token sharing a
    // fingerprint. Do not attach current groups to a retained historical snapshot.
    const groupIds = history.rows[0]?.contact_group_ids;
    // The token may have rotated or moved since the inventory page query.
    if (!Array.isArray(groupIds)) rows[0].token_id = null;
    if (rows[0].token_snapshot && Array.isArray(groupIds)) {
      rows[0].token_snapshot = {
        ...rows[0].token_snapshot,
        contact_group_ids: groupIds,
        contact_group_id: groupIds[0] || null,
      };
    }
    rows[0].certificate_snapshot = history.rows[0]?.certificate_details || null;
    // A stopped registration can observe a replacement without having ever
    // managed that fingerprint. Offer a new period without inventing history.
    const restartable = await client.query(
      `SELECT mc.id AS "managedCertificateId", mc.source, mc.source_ref AS "sourceRef"
       FROM managed_certificates mc
       JOIN certops_certificate_identities identity ON identity.workspace_id = mc.workspace_id
         AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
       JOIN LATERAL (SELECT p.* FROM certops_management_periods p
         WHERE p.workspace_id = mc.workspace_id AND p.managed_certificate_id = mc.id
         ORDER BY p.started_at DESC, p.id DESC LIMIT 1) latest ON TRUE
       WHERE mc.workspace_id = $1 AND identity.id = $2 AND identity.lifecycle_status = 'active'
         AND latest.ended_at IS NOT NULL
         AND latest.current_identity_id IS DISTINCT FROM identity.id
         AND latest.ended_reason IS DISTINCT FROM 'endpoint_monitor_deleted'
         AND NOT EXISTS (SELECT 1 FROM certops_management_periods p
           WHERE p.workspace_id = mc.workspace_id AND p.managed_certificate_id = mc.id AND p.ended_at IS NULL)
       ORDER BY mc.id LIMIT 100`,
      [workspaceId, identityId],
    );
    rows[0].restartable_sources = restartable.rows;
  }
  if (rows.some((row) => row.kind === "identity")) {
    const ids = rows
      .filter((row) => row.kind === "identity")
      .map((row) => row.id);
    // Aggregate only public status facts, even for users who cannot view topology.
    // A missing check is more concerning than a good result at another location.
    const revocations = await client.query(
      `WITH observations AS (
         SELECT identity.id AS identity_id, observed.public_metadata->'observedRevocation' AS result,
                observed.observed_at AS captured_at, observed.id
         FROM certops_certificate_identities identity
         JOIN certificate_instances observed ON observed.workspace_id = identity.workspace_id
           AND certops_normalize_fingerprint(observed.observed_fingerprint_sha256) = identity.fingerprint_sha256
         WHERE identity.workspace_id = $2 AND identity.id = ANY($1::uuid[])
           AND observed.source IN ('agent_filesystem', 'agent_windows')
           AND observed.presence_state IS DISTINCT FROM 'confirmed_absent'
         UNION ALL
         SELECT identity.id, observed.observed_revocation, observed.captured_at, observed.id
         FROM certops_certificate_identities identity
         JOIN certops_slot_observations observed ON observed.workspace_id = identity.workspace_id
           AND observed.fingerprint_sha256 = identity.fingerprint_sha256
         WHERE identity.workspace_id = $2 AND identity.id = ANY($1::uuid[])
           AND observed.source IN ('agent_filesystem', 'agent_windows')
           AND NOT EXISTS (SELECT 1 FROM certificate_instances instance
             WHERE instance.workspace_id = observed.workspace_id AND instance.target_id = observed.target_id
               AND instance.source = observed.source AND instance.source_ref = observed.source_ref
               AND certops_normalize_fingerprint(instance.observed_fingerprint_sha256) = observed.fingerprint_sha256
               AND instance.presence_state IS DISTINCT FROM 'confirmed_absent')
         UNION ALL
         SELECT identity.id, ${issuerEvidenceSql("observed.public_metadata->'observedRevocation'", "identity.fingerprint_sha256")}, observed.observed_at, observed.id
         FROM certops_certificate_identities identity
         JOIN certificate_instances observed ON observed.workspace_id=identity.workspace_id
           AND (observed.public_metadata->'observedRevocation'->>'revokedIssuerFingerprintSha256'=identity.fingerprint_sha256
             OR observed.public_metadata->'observedRevocation'->'lastVerified'->>'revokedIssuerFingerprintSha256'=identity.fingerprint_sha256)
         WHERE identity.workspace_id=$2 AND identity.id=ANY($1::uuid[])
           AND observed.source IN ('agent_filesystem','agent_windows') AND observed.presence_state IS DISTINCT FROM 'confirmed_absent'
         UNION ALL
         SELECT identity.id, ${issuerEvidenceSql("observed.observed_revocation", "identity.fingerprint_sha256")}, observed.captured_at, observed.id
         FROM certops_certificate_identities identity
         JOIN certops_slot_observations observed ON observed.workspace_id=identity.workspace_id
           AND (observed.observed_revocation->>'revokedIssuerFingerprintSha256'=identity.fingerprint_sha256
             OR observed.observed_revocation->'lastVerified'->>'revokedIssuerFingerprintSha256'=identity.fingerprint_sha256)
         WHERE identity.workspace_id=$2 AND identity.id=ANY($1::uuid[])
           AND observed.source IN ('agent_filesystem','agent_windows')
           AND NOT EXISTS (SELECT 1 FROM certificate_instances instance
             WHERE instance.workspace_id=observed.workspace_id AND instance.target_id=observed.target_id
               AND instance.source=observed.source AND instance.source_ref=observed.source_ref
               AND certops_normalize_fingerprint(instance.observed_fingerprint_sha256)=observed.fingerprint_sha256
               AND instance.presence_state IS DISTINCT FROM 'confirmed_absent')
       )
       SELECT DISTINCT ON (identity_id) identity_id, result FROM observations
       ORDER BY identity_id, ${observedRevocationPrioritySql("result")},
         result->>'validUntil' ASC NULLS FIRST, captured_at DESC NULLS LAST, id`,
      [ids, workspaceId],
    );
    const revocationMap = new Map(revocations.rows.map((result) => [result.identity_id, result.result]));
    for (const row of rows) {
      row.revocation_observable = revocationMap.has(row.id);
      row.observed_revocation = revocationMap.get(row.id) || null;
    }
    const sources = await client.query(
      `SELECT * FROM (SELECT a.identity_id, p.id AS period_id,
              p.managed_certificate_id, p.ended_at AS period_ended_at,
              p.ended_reason,
              p.current_identity_id, p.renewal_profile_id,
              a.associated_at AS started_at,
              COALESCE(a.superseded_at, p.ended_at) AS ended_at,
              p.source, p.source_ref, target.hostname AS target_hostname,
              CASE WHEN token.workspace_id = a.workspace_id
                AND certops_normalize_fingerprint(mc.fingerprint_sha256) = identity.fingerprint_sha256
                AND certops_token_matches_details(token, certops_public_certificate_details(mc))
                AND NOT EXISTS (SELECT 1 FROM managed_certificates other
                  WHERE other.workspace_id = a.workspace_id AND other.token_id = mc.token_id
                    AND certops_normalize_fingerprint(other.fingerprint_sha256) IS DISTINCT FROM identity.fingerprint_sha256)
                THEN token.id END AS token_id,
              COUNT(*) OVER (PARTITION BY a.identity_id)::int AS total,
              COUNT(*) FILTER (WHERE p.ended_at IS NULL
                AND p.current_identity_id = a.identity_id
                AND a.superseded_at IS NULL)
                OVER (PARTITION BY a.identity_id)::int AS active_total,
              ROW_NUMBER() OVER (PARTITION BY a.identity_id
                ORDER BY a.associated_at DESC, a.id DESC) AS rn
         FROM certops_management_associations a
         JOIN certops_management_periods p ON p.id = a.period_id AND p.workspace_id = a.workspace_id
         LEFT JOIN certificate_targets target ON target.workspace_id = p.workspace_id
           AND target.source = p.source AND target.source_ref = p.source_ref
           AND target.source = 'agent_windows'
         LEFT JOIN managed_certificates mc
           ON mc.id = p.managed_certificate_id AND mc.workspace_id = p.workspace_id
         JOIN certops_certificate_identities identity ON identity.id = a.identity_id AND identity.workspace_id = a.workspace_id
         LEFT JOIN tokens token ON token.id = mc.token_id
        WHERE a.identity_id = ANY($1::uuid[]) AND a.workspace_id = $2) ranked
        WHERE ${identityId ? "TRUE" : "rn <= 20"} ORDER BY started_at DESC`,
      [ids, workspaceId],
    );
    const sourceMap = new Map();
    for (const sourceRow of sources.rows) {
      const group = sourceMap.get(sourceRow.identity_id) || [];
      group.push({
        periodId: sourceRow.period_id,
        managedCertificateId: sourceRow.managed_certificate_id,
        source: sourceRow.source,
        sourceRef: sourceRow.source_ref,
        ...(sourceRow.target_hostname ? { targetHostname: sourceRow.target_hostname } : {}),
        tokenId: sourceRow.token_id,
        startedAt: sourceRow.started_at,
        endedAt: sourceRow.ended_at,
        periodEndedAt: sourceRow.period_ended_at,
        endedReason: sourceRow.ended_reason,
        currentIdentityId: sourceRow.current_identity_id,
        renewalProfileId: sourceRow.renewal_profile_id,
      });
      sourceMap.set(sourceRow.identity_id, group);
    }
    const locations = await client.query(
      `WITH all_locations AS (
         SELECT identity.id AS identity_id, observed.id, observed.source,
                observed.source_ref, observed.location_kind, observed.deployment_reference,
                CASE WHEN (observed.source IN ('endpoint_monitor', 'domain_checker')
                             AND observed.domain_monitor_id IS NULL)
                           OR observed.captured_at IS NULL
                           OR observed.captured_at > NOW()
                           OR observed.captured_at < NOW() - GREATEST(INTERVAL '15 minutes',
                             COALESCE(observed.scan_interval_seconds * INTERVAL '2 seconds',
                               INTERVAL '24 hours'))
                     THEN 'unknown' ELSE observed.presence_state END AS presence_state,
                observed.evidence_kind, observed.captured_at,
                observed.source IN ('endpoint_monitor', 'domain_checker')
                  AND observed.domain_monitor_id IS NULL AS monitoring_ended,
                observed.captured_at BETWEEN NOW() - GREATEST(INTERVAL '15 minutes',
                  COALESCE(observed.scan_interval_seconds * INTERVAL '2 seconds', INTERVAL '24 hours'))
                  AND NOW() AS fresh,
                CASE WHEN observed.source IN ('endpoint_monitor', 'domain_checker')
                  THEN 'endpoint:' || COALESCE(NULLIF(BTRIM(observed.deployment_reference), ''),
                    monitor.url, NULLIF(observed.source_ref, ''), observed.id::text)
                  WHEN observed.source = 'agent_windows' AND observed.location_kind = 'windows_store'
                    AND NULLIF(BTRIM(target.hostname), '') IS NOT NULL
                    AND NULLIF(BTRIM(target.public_metadata->>'agentId'), '') IS NOT NULL
                    AND NULLIF(BTRIM(observed.deployment_reference), '') IS NOT NULL
                  THEN 'windows-store:' || (target.public_metadata->>'agentId') || ':' ||
                    LOWER(target.hostname) || ':' || LOWER(observed.deployment_reference)
                  WHEN observed.source IN ('agent_filesystem', 'agent_windows')
                    AND observed.source_ref IS NOT NULL
                  THEN 'agent:' || observed.source || ':' || COALESCE(observed.target_id::text, observed.source_ref) || ':' ||
                    COALESCE(NULLIF(observed.deployment_reference, ''), observed.id::text)
                  ELSE observed.id::text END AS location_key,
                target.hostname AS target_hostname, target.id AS target_id,
                target.public_metadata->>'agentId' AS target_agent_id,
                target.public_metadata->>'boundAddress' AS target_address,
                target.windows_port AS target_port, target.windows_site AS target_site,
                target.windows_sni_host AS target_sni, target.source_ref AS target_source_ref,
                target.deployment_reference AS target_reference,
                (observed.source = 'agent_windows' AND observed.location_kind IN ('iis_binding','http_sys')) AS authoritative_instance,
                COALESCE(observed.public_metadata->>'iisTopologyProof' = 'v1'
                  AND observed.captured_at = date_trunc('milliseconds', observed.captured_at)
                  AND observed.public_metadata->>'iisTopologyProofObservedAt' =
                    to_char(observed.captured_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), FALSE) AS iis_attribution_verified
           FROM certops_certificate_identities identity
           JOIN certificate_instances observed
             ON observed.workspace_id = identity.workspace_id
            AND certops_normalize_fingerprint(observed.observed_fingerprint_sha256) = identity.fingerprint_sha256
           LEFT JOIN certificate_targets target ON target.id = observed.target_id
             AND target.workspace_id = observed.workspace_id
           LEFT JOIN domain_monitors monitor ON monitor.id = observed.domain_monitor_id
             AND monitor.workspace_id = observed.workspace_id
          WHERE identity.id = ANY($1::uuid[]) AND identity.workspace_id = $2
            AND observed.source <> 'agent_filesystem'
         UNION ALL
         SELECT identity.id, observed.id, 'endpoint_monitor',
                observed.source_ref, 'tls_endpoint', NULL,
                CASE WHEN observed.domain_monitor_id IS NOT NULL
                       AND observed.captured_at BETWEEN NOW() - INTERVAL '24 hours' AND NOW()
                     THEN 'confirmed_present' ELSE 'unknown' END,
                'service_binding', observed.captured_at,
                observed.domain_monitor_id IS NULL,
                observed.captured_at BETWEEN NOW() - INTERVAL '24 hours' AND NOW(),
                'endpoint:' || COALESCE(NULLIF(BTRIM(observed.source_ref), ''), observed.id::text), NULL,
                NULL::uuid, NULL::text, NULL::text, NULL::integer, NULL::text, NULL::text, NULL::text, NULL::text, FALSE, FALSE
           FROM certops_certificate_identities identity
           JOIN certops_unmanaged_observations observed
             ON observed.workspace_id = identity.workspace_id
            AND observed.fingerprint_sha256 = identity.fingerprint_sha256
          WHERE identity.id = ANY($1::uuid[]) AND identity.workspace_id = $2
         UNION ALL
         SELECT identity.id, observed.id, observed.source,
                observed.source_ref, observed.location_kind, observed.location_ref,
                CASE WHEN observed.captured_at BETWEEN NOW() - INTERVAL '24 hours' AND NOW()
                     THEN 'confirmed_present' ELSE 'unknown' END,
                CASE WHEN observed.location_kind IN ('iis_binding', 'http_sys')
                     THEN 'service_binding' ELSE 'stored_copy' END,
                observed.captured_at, FALSE,
                observed.captured_at BETWEEN NOW() - INTERVAL '24 hours' AND NOW(),
                CASE WHEN observed.source = 'agent_windows' AND observed.location_kind = 'windows_store'
                    AND NULLIF(BTRIM(target.hostname), '') IS NOT NULL
                    AND NULLIF(BTRIM(target.public_metadata->>'agentId'), '') IS NOT NULL
                    AND NULLIF(BTRIM(observed.location_ref), '') IS NOT NULL
                  THEN 'windows-store:' || (target.public_metadata->>'agentId') || ':' ||
                    LOWER(target.hostname) || ':' || LOWER(observed.location_ref)
                  WHEN observed.source IN ('agent_filesystem', 'agent_windows')
                    AND observed.source_ref IS NOT NULL
                  THEN 'agent:' || observed.source || ':' || COALESCE(observed.target_id::text, observed.source_ref) || ':' || observed.location_ref
                  ELSE observed.id::text END, target.hostname, target.id,
                target.public_metadata->>'agentId', target.public_metadata->>'boundAddress',
                target.windows_port, target.windows_site, target.windows_sni_host,
                target.source_ref, target.deployment_reference, FALSE, FALSE
           FROM certops_certificate_identities identity
           JOIN certops_slot_observations observed
             ON observed.workspace_id = identity.workspace_id
            AND observed.fingerprint_sha256 = identity.fingerprint_sha256
           LEFT JOIN certificate_targets target ON target.id = observed.target_id
             AND target.workspace_id = observed.workspace_id
          WHERE identity.id = ANY($1::uuid[]) AND identity.workspace_id = $2
         ), reasoned AS (
           SELECT all_locations.*,
             CASE WHEN monitoring_ended THEN 'monitoring_ended'
                  WHEN captured_at > NOW() THEN 'invalid_timestamp'
                  WHEN captured_at IS NULL THEN 'never_observed'
                  WHEN NOT fresh THEN 'stale'
                  WHEN presence_state = 'unknown' THEN 'not_confirmed'
                  ELSE NULL END AS observation_reason
           FROM all_locations
         ), location_observations AS (
           SELECT reasoned.*,
             ROW_NUMBER() OVER location_order AS location_rank,
             COUNT(*) OVER (PARTITION BY identity_id, location_key)::int - 1 AS previous_count,
             JSONB_AGG(JSONB_BUILD_OBJECT(
               'id', id, 'source', source, 'presenceState', presence_state,
               'capturedAt', captured_at, 'monitoringEnded', monitoring_ended,
               'observationReason', observation_reason)) OVER (
                 location_order ROWS BETWEEN 1 FOLLOWING AND 20 FOLLOWING
               ) AS previous_observations
           FROM reasoned
           WINDOW location_order AS (PARTITION BY identity_id, location_key
             ORDER BY monitoring_ended, captured_at DESC NULLS LAST, authoritative_instance DESC, id)
         ), ranked AS (
           SELECT location_observations.*,
             COUNT(*) OVER (PARTITION BY identity_id)::int AS total,
             BOOL_OR(presence_state = 'unknown') OVER (PARTITION BY identity_id) AS visibility_unknown,
             ROW_NUMBER() OVER (PARTITION BY identity_id
               ORDER BY captured_at DESC NULLS LAST, id) AS rn
           FROM location_observations WHERE location_rank = 1
         ) SELECT * FROM ranked WHERE rn <= CASE WHEN total <= 64 THEN 64 ELSE 20 END
           ORDER BY identity_id, rn`,
      [ids, workspaceId],
    );
    const windowsCandidates = locations.rows.filter((location) =>
      Number(location.total) <= 64 && location.source === "agent_windows" &&
      ["http_sys", "iis_binding"].includes(location.location_kind) &&
      location.target_agent_id && location.target_hostname && Number.isInteger(location.target_port),
    );
    let targets = null;
    if (windowsCandidates.length > 1) {
      const targetResult = await client.query(
        `SELECT id, hostname, windows_port, windows_sni_host, location_kind,
                source_ref, deployment_reference, public_metadata->>'agentId' AS agent_id,
                public_metadata->>'boundAddress' AS bound_address
           FROM certificate_targets
          WHERE workspace_id=$1 AND windows_port=ANY($2::integer[])
            AND (LOWER(hostname)=ANY($3::text[]) OR hostname IS NULL OR BTRIM(hostname)='')
            AND location_kind IN ('http_sys','iis_binding')
          LIMIT 4097`,
        [workspaceId, [...new Set(windowsCandidates.map((row) => row.target_port))],
          [...new Set(windowsCandidates.map((row) => row.target_hostname.toLowerCase()))]],
      );
      if (targetResult.rows.length <= 4096) targets = targetResult.rows;
    }
    const groupedLocations = new Map();
    for (const location of locations.rows) {
      const group = groupedLocations.get(location.identity_id) || [];
      group.push(location);
      groupedLocations.set(location.identity_id, group);
    }
    const locationMap = new Map();
    const locationTotals = new Map();
    for (const [identityId, original] of groupedLocations) {
      const folded = targets && Number(original[0].total) <= 64
        ? foldWindowsLocations(original, targets) : original;
      locationTotals.set(identityId, Number(original[0].total) - (original.length - folded.length));
      const group = [];
      for (const location of folded.slice(0, 20)) group.push({
        id: location.id,
        source: location.source,
        sourceRef: location.source_ref,
        ...(location.target_hostname ? { targetHostname: location.target_hostname } : {}),
        locationKind: location.location_kind,
        deploymentReference: location.deployment_reference,
        presenceState: location.presence_state,
        evidenceKind: location.evidence_kind,
        capturedAt: location.captured_at,
        monitoringEnded: Boolean(location.monitoring_ended),
        observationReason: location.observation_reason,
        previousObservationCount: Number(location.previous_count || 0),
        previousObservations: location.previous_observations || [],
      });
      locationMap.set(identityId, group);
    }
    for (const row of rows) {
      row.sources = sourceMap.get(row.id) || [];
      row.source_count = Number(
        sources.rows.find((sourceRow) => sourceRow.identity_id === row.id)
          ?.total || 0,
      );
      row.active_source_count = Number(
        sources.rows.find((sourceRow) => sourceRow.identity_id === row.id)
          ?.active_total || 0,
      );
      row.locations = locationMap.get(row.id) || [];
      const locationSummary = locations.rows.find(
        (location) => location.identity_id === row.id,
      );
      row.location_count = locationTotals.get(row.id) ?? Number(locationSummary?.total || 0);
      row.visibility_unknown = locationSummary?.visibility_unknown ?? true;
    }
  }
  const items = rows.map((row) =>
    row.kind === "identity"
      ? identityRecord(row)
      : {
          id: row.id,
          identityId: null,
          workspaceId: row.workspace_id,
          fingerprintSha256: null,
          securityStatus: classifyCertificateSecurity({ lifecycleStatus: row.managed_status }),
          status: row.managed_status,
          lifecycleStatus: null,
          commonName: row.display_name,
          name: row.display_name,
          notAfter: row.not_after,
          tokenId: row.token_id,
          source: row.source,
          profileId: row.profile_id,
          keyMode: row.key_mode,
          keyReference: row.key_reference,
          managed: Boolean(row.open_period_id),
          managedCertificateId: row.id,
          sourceCount: row.period_id ? 1 : 0,
          activeSourceCount: row.open_period_id ? 1 : 0,
          locationCount: 0,
          locations: [],
          sources: row.period_id
            ? [
                {
                  periodId: row.period_id,
                  managedCertificateId: row.id,
                  source: row.source,
                  sourceRef: row.source_ref,
                  tokenId: row.token_id,
                  startedAt: row.period_started_at,
                  endedAt: row.period_ended_at,
                  periodEndedAt: row.period_ended_at,
                  endedReason: row.ended_reason,
                  currentIdentityId: null,
                },
              ]
            : [],
        },
  );
  if (includeAlertCoverage) {
    const expected = (row) =>
      row.open_period_id && !["revoked", "decommissioned"].includes(row.display_status);
    const gaps = await failureAlertGaps({
      db: client,
      workspaceId,
      certificateIds: rows.filter(expected).map((row) => row.managed_id),
    });
    rows.forEach((row, index) => {
      items[index].failureAlertGap = (expected(row) && gaps.get(String(row.managed_id))) || null;
    });
  }
  return {
    items,
    pagination: {
      limit: pageSize,
      offset: pageOffset,
      total: Number(page.rows[0]?.total || 0),
    },
  };
}

// Jobs that can install material for a retired identity. A continuation counts
// unless its enrollment only frees the key (cancelled, expired or abandoned).
const INSTALL_CAPABLE_JOB_SQL = `(
  cj.operation IN ('renew', 'deploy', 'reload', 'deploy-from-store')
  OR (cj.operation = 'continue-enrollment' AND EXISTS (
    SELECT 1 FROM certificate_enrollments continuation
     WHERE continuation.workspace_id = cj.workspace_id
       AND continuation.id = cj.enrollment_id
       AND continuation.state NOT IN ('cancelled', 'expired', 'abandoned')
  ))
)`;

async function retireCertificateIdentity({
  workspaceId,
  identityId,
  expectedFingerprintSha256,
  status,
  reason,
  acknowledgeUncertainty = false,
  actorUserId = null,
  client = pool,
}) {
  const fingerprint = normalizeFingerprint(expectedFingerprintSha256);
  if (!fingerprint)
    fail(
      "CERTOPS_IDENTITY_PRECONDITION_REQUIRED",
      "The certificate fingerprint is required",
    );
  if (!UUID_PATTERN.test(String(identityId || "")))
    fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate not found");
  if (!["revoked", "decommissioned"].includes(status)) {
    fail(
      "CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID",
      "Invalid certificate retire status",
    );
  }
  const normalizedReason = reasonFor(reason);
  return inTransaction(client, async (tx) => {
    if (status === "revoked") {
      // Validate the immutable precondition before fencing completions. Acquire
      // this fence before any identity/token row lock; completion may already
      // own those rows and must never wait on retirement in the reverse order.
      const proof = await tx.query(
        "SELECT fingerprint_sha256 FROM certops_certificate_identities WHERE workspace_id=$1 AND id=$2",
        [workspaceId, identityId],
      );
      if (!proof.rows[0]) fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate not found");
      if (proof.rows[0].fingerprint_sha256 !== fingerprint) {
        fail("CERTOPS_IDENTITY_PRECONDITION_FAILED", "Certificate fingerprint changed; refresh and retry");
      }
      await tx.query(
        "SELECT pg_advisory_xact_lock(hashtextextended('certops-identity-retirement:' || $1::uuid::text, 0))",
        [identityId],
      );
    }
    const locked = await tx.query(
      `SELECT * FROM certops_certificate_identities
        WHERE workspace_id = $1 AND id = $2 FOR NO KEY UPDATE`,
      [workspaceId, identityId],
    );
    const identity = locked.rows[0];
    if (!identity)
      fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate not found");
    if (identity.fingerprint_sha256 !== fingerprint) {
      fail(
        "CERTOPS_IDENTITY_PRECONDITION_FAILED",
        "Certificate fingerprint changed; refresh and retry",
      );
    }
    if (
      identity.lifecycle_status === "revoked" &&
      status === "decommissioned"
    ) {
      fail(
        "CERTOPS_LIFECYCLE_DOWNGRADE",
        "A revoked certificate cannot be decommissioned",
      );
    }
    const recordWithManagement = async (row) => {
      const representative = await tx.query(
        `SELECT p.id AS open_period_id, mc.id AS managed_id,
        mc.name AS managed_name, mc.status AS managed_status, mc.token_id, mc.source,
        mc.profile_id, mc.key_mode, mc.key_reference FROM certops_management_periods p
        JOIN managed_certificates mc
          ON mc.id = p.managed_certificate_id AND mc.workspace_id = p.workspace_id
        WHERE p.workspace_id = $1 AND p.current_identity_id = $2 AND p.ended_at IS NULL
        ORDER BY p.started_at DESC, p.id DESC LIMIT 1`,
        [workspaceId, identityId],
      );
      return identityRecord({ ...row, ...representative.rows[0] });
    };
    const closeRetiredPeriods = () => tx.query(
      `UPDATE certops_management_periods
          SET ended_at = GREATEST(NOW(), started_at), ended_reason = $3,
              automation_enabled = FALSE
        WHERE workspace_id = $1 AND current_identity_id = $2 AND ended_at IS NULL`,
      [workspaceId, identityId, `certificate_${status}`],
    );
    if (identity.lifecycle_status === status) {
      // Repeated retirement also repairs open periods left by older builds.
      await closeRetiredPeriods();
      return recordWithManagement(identity);
    }

    if (status === "decommissioned") {
      const observations = await tx.query(
        `SELECT ci.id, ci.source_ref, ci.evidence_kind, ci.source,
                CASE WHEN ci.source IN ('endpoint_monitor', 'domain_checker')
                            AND ci.domain_monitor_id IS NULL
                     THEN 'unknown' ELSE ci.presence_state END AS presence_state,
                ci.captured_at,
                ci.captured_at >= NOW() - ${FRESHNESS_SQL}
                  AND (ci.source NOT IN ('endpoint_monitor', 'domain_checker')
                    OR ci.domain_monitor_id IS NOT NULL) AS fresh,
                ci.domain_monitor_id
           FROM certificate_instances ci
          WHERE ci.workspace_id = $1
            AND certops_normalize_fingerprint(ci.observed_fingerprint_sha256) = $2
            AND ci.source <> 'agent_filesystem'
         UNION ALL
         SELECT observed.id, observed.source_ref, 'service_binding',
                'endpoint_monitor',
                CASE WHEN observed.domain_monitor_id IS NULL THEN 'unknown'
                     ELSE 'confirmed_present' END,
                observed.captured_at,
                observed.domain_monitor_id IS NOT NULL
                  AND observed.captured_at >= NOW() - INTERVAL '24 hours',
                observed.domain_monitor_id
           FROM certops_unmanaged_observations observed
          WHERE observed.workspace_id = $1 AND observed.fingerprint_sha256 = $2
         UNION ALL
         SELECT observed.id, observed.source_ref,
                CASE WHEN observed.location_kind IN ('iis_binding', 'http_sys')
                     THEN 'service_binding' ELSE 'stored_copy' END,
                observed.source,
                CASE WHEN observed.captured_at >= NOW() - INTERVAL '24 hours'
                     THEN 'confirmed_present' ELSE 'unknown' END,
                observed.captured_at,
                observed.captured_at >= NOW() - INTERVAL '24 hours',
                NULL::uuid
           FROM certops_slot_observations observed
          WHERE observed.workspace_id = $1 AND observed.fingerprint_sha256 = $2`,
        [workspaceId, fingerprint],
      );
      const present = observations.rows.filter(
        (row) => row.presence_state === "confirmed_present" && row.fresh,
      );
      const serving = present.filter(
        (row) => row.evidence_kind === "service_binding",
      );
      const locationSummary = (rows) =>
        rows
          .slice(0, 5)
          .map((row) => String(row.source_ref || row.id).slice(0, 160))
          .join(", ");
      if (serving.length) {
        // Name the endpoint checkers so the operator can see where the
        // certificate is served and remove the checker instead of guessing.
        const monitorIds = [
          ...new Set(
            serving.map((row) => row.domain_monitor_id).filter(Boolean),
          ),
        ];
        const monitors = monitorIds.length
          ? await tx.query(
              `SELECT id, url FROM domain_monitors
                WHERE workspace_id = $1 AND id = ANY($2::uuid[])`,
              [workspaceId, monitorIds],
            )
          : { rows: [] };
        const urlByMonitor = new Map(
          monitors.rows.map((row) => [row.id, row.url]),
        );
        const locations = serving.slice(0, 50).map((row) => ({
          id: String(row.id),
          source: row.source,
          sourceRef: row.source_ref ? String(row.source_ref).slice(0, 160) : null,
          domainMonitorId: row.domain_monitor_id || null,
          url: row.domain_monitor_id
            ? urlByMonitor.get(row.domain_monitor_id) || null
            : null,
        }));
        const names = serving
          .slice(0, 5)
          .map((row) =>
            String(
              urlByMonitor.get(row.domain_monitor_id) ||
                row.source_ref ||
                row.id,
            ).slice(0, 160),
          )
          .join(", ");
        fail(
          "CERTOPS_CERTIFICATE_STILL_SERVING",
          `Certificate is still serving at ${serving.length} location(s): ${names}`,
          { locations },
        );
      }
      const uncertain =
        !observations.rows.length ||
        observations.rows.some(
          (row) => !row.fresh || row.presence_state === "unknown",
        );
      const storedCopies = present.some(
        (row) => row.evidence_kind !== "service_binding",
      );
      if ((uncertain || storedCopies) && acknowledgeUncertainty !== true) {
        fail(
          "CERTOPS_VISIBILITY_ACK_REQUIRED",
          `Stored copies or uncertain locations require acknowledgment: ${locationSummary(observations.rows) || "no recent observation"}`,
        );
      }
      const running = await tx.query(
        `SELECT cj.id FROM certificate_jobs cj
          JOIN certops_management_periods p
            ON cj.subject_type = 'managed_certificate'
           AND cj.subject_id = p.managed_certificate_id::text
          JOIN certops_management_associations a ON a.period_id = p.id
         WHERE cj.workspace_id = $1 AND a.identity_id = $2
           AND (cj.certificate_identity_id = $2
             OR (cj.certificate_identity_id IS NULL AND a.identity_id = $2))
           AND cj.status IN ('claimed', 'running')
           AND ${INSTALL_CAPABLE_JOB_SQL}

         LIMIT 1`,
        [workspaceId, identityId],
      );
      if (running.rows.length) {
        fail(
          "CERTOPS_MUTATION_RUNNING",
          `Operation ${running.rows[0].id} may install this certificate`,
        );
      }
    }
    // Endpoint ingestion owns token rows before updating its source. Lock the
    // same tokens first; a raw source writer already holding a source is skipped
    // below instead of forming a source/token lock cycle. Identity lifecycle is
    // authoritative; the source cache is refreshed on its next observation.
    const lockedTokens = await tx.query(
      `SELECT t.id FROM tokens t
        WHERE t.workspace_id = $1 AND EXISTS (
          SELECT 1 FROM managed_certificates mc WHERE mc.workspace_id = $1
            AND mc.token_id = t.id
            AND certops_normalize_fingerprint(mc.fingerprint_sha256) = $2)
        ORDER BY t.id FOR NO KEY UPDATE OF t`,
      [workspaceId, fingerprint],
    );
    const tokenIds = lockedTokens.rows.map((row) => row.id);
    const changed = await tx.query(
      `UPDATE certops_certificate_identities SET lifecycle_status = $3,
              lifecycle_reason = $4, retired_at = NOW(), updated_at = NOW()
        WHERE workspace_id = $1 AND id = $2 RETURNING *`,
      [workspaceId, identityId, status, normalizedReason],
    );
    await tx.query(
      `UPDATE managed_certificates SET status = $3, updated_at = NOW()
        WHERE id IN (SELECT mc.id FROM managed_certificates mc
          WHERE mc.workspace_id = $1 AND certops_normalize_fingerprint(mc.fingerprint_sha256) = $2
            AND (mc.token_id IS NULL OR mc.token_id = ANY($4::int[]))
          ORDER BY mc.id FOR NO KEY UPDATE SKIP LOCKED)`,
      [workspaceId, fingerprint, status, tokenIds],
    );
    await tx.query(
      `UPDATE tokens t SET cert_lifecycle_status = projected.lifecycle_status, updated_at = NOW()
        FROM (SELECT mc.token_id, CASE
          WHEN bool_or(i.lifecycle_status = 'active' OR (i.id IS NULL AND mc.status NOT IN ('revoked','decommissioned'))) THEN 'active'
          WHEN bool_or(i.lifecycle_status = 'revoked') THEN 'revoked'
          WHEN bool_or(i.lifecycle_status = 'decommissioned') THEN 'decommissioned'
          ELSE NULL END AS lifecycle_status
          FROM managed_certificates mc LEFT JOIN certops_certificate_identities i
            ON i.workspace_id = mc.workspace_id AND i.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
          WHERE mc.workspace_id = $1 AND mc.token_id = ANY($2::int[]) GROUP BY mc.token_id) projected
        WHERE t.workspace_id = $1 AND t.id = projected.token_id
          AND t.cert_lifecycle_status IS DISTINCT FROM projected.lifecycle_status`,
      [workspaceId, tokenIds],
    );
    const cancelled = await tx.query(
      `WITH eligible AS MATERIALIZED (
        SELECT DISTINCT cj.id FROM certificate_jobs cj
          JOIN certops_management_periods p ON cj.subject_type = 'managed_certificate'
            AND cj.subject_id = p.managed_certificate_id::text
          JOIN certops_management_associations a ON a.period_id = p.id
         WHERE cj.workspace_id = $1 AND a.identity_id = $2
           AND (cj.certificate_identity_id = $2
             OR (cj.certificate_identity_id IS NULL AND a.identity_id = $2))
           AND cj.status IN ('pending_approval', 'approved', 'pending')
           AND cj.operation IN ('renew', 'deploy', 'reload', 'deploy-from-store')

        ), locked AS MATERIALIZED (
          SELECT pending.id FROM certificate_jobs pending
            WHERE pending.id IN (SELECT id FROM eligible) FOR UPDATE SKIP LOCKED
        )
        UPDATE certificate_jobs SET status = 'cancelled', canceled_at = NOW(), updated_at = NOW()
          WHERE id IN (SELECT id FROM locked)`,
      [workspaceId, identityId],
    );
    // Revocation must be recorded promptly even while an executor may still
    // install or restore this fingerprint. Never steal its claim or lease.
    // A result writer already holding the job is skipped here; the database
    // result-transition guard records the conflict when that writer finishes.
    const reconciliation = status === "revoked"
      ? await tx.query(
        `WITH eligible AS MATERIALIZED (
          SELECT cj.id FROM certificate_jobs cj
          WHERE cj.workspace_id = $1
            AND cj.subject_type = 'managed_certificate'
            AND ${INSTALL_CAPABLE_JOB_SQL}
            AND cj.mode IS DISTINCT FROM 'dry_run'
            AND cj.status IN ('claimed', 'running')
            AND (cj.certificate_identity_id = $2 OR
              (cj.certificate_identity_id IS NULL AND EXISTS (
                SELECT 1 FROM certops_management_associations a
                JOIN certops_management_periods p ON p.id = a.period_id AND p.workspace_id = a.workspace_id
                WHERE a.workspace_id = $1 AND a.identity_id = $2
                  AND (p.id = cj.management_period_id OR
                    (cj.management_period_id IS NULL AND p.managed_certificate_id::text = cj.subject_id))
              )))
        ), locked AS MATERIALIZED (
          SELECT j.id FROM certificate_jobs j WHERE j.id IN (SELECT id FROM eligible)
          ORDER BY j.id FOR UPDATE SKIP LOCKED
        )
        UPDATE certificate_jobs SET needs_operator_reconciliation = TRUE,
          reconciliation_reason = COALESCE(reconciliation_reason, 'certificate_retirement_overlapped_execution'),
          updated_at = NOW() WHERE id IN (SELECT id FROM locked) RETURNING id`,
        [workspaceId, identityId],
      )
      : { rowCount: 0 };
    // Historical jobs retain their identity when a source rotates. Clean up
    // only this identity's unsent alerts, including jobs on rotated sources.
    await suppressPendingRetiredCertificateAlerts(tx, {
      workspaceId, identityId, preserveHistory: true,
    });
    const tokens = await tx.query(
      `SELECT DISTINCT token_id FROM managed_certificates
        WHERE workspace_id = $1 AND certops_normalize_fingerprint(fingerprint_sha256) = $2
          AND token_id IS NOT NULL`,
      [workspaceId, fingerprint],
    );
    for (const { token_id: tokenId } of tokens.rows) {
      const sibling = await tx.query(
        `SELECT mc.* FROM managed_certificates mc
          LEFT JOIN certops_certificate_identities identity
            ON identity.workspace_id = mc.workspace_id
           AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
         WHERE mc.workspace_id = $1 AND mc.token_id = $2
           AND identity.id IS DISTINCT FROM $3
           AND (identity.lifecycle_status = 'active'
             OR (identity.id IS NULL AND mc.status NOT IN ('revoked','decommissioned')))
         ORDER BY mc.identity_observed_at DESC NULLS LAST, mc.updated_at DESC, mc.id LIMIT 1`,
        [workspaceId, tokenId, identityId],
      );
      if (sibling.rowCount) {
        const current = sibling.rows[0];
        await updateCertificateTokenFacts({ client: tx, workspaceId, tokenId,
          certificate: { notAfter: current.not_after, issuer: current.issuer,
            subject: current.subject, serialNumber: current.serial_number,
            subjectAltNames: current.subject_alt_names, commonName: current.common_name } });
      }
      await suppressPendingRetiredCertificateAlerts(tx, {
        workspaceId,
        tokenId,
        suppressTokenExpiry: !sibling.rowCount,
        preserveHistory: true,
      });
      if (!sibling.rowCount) {
        const token = await tx.query("SELECT expiration::text FROM tokens WHERE id=$1 AND workspace_id=$2", [tokenId, workspaceId]);
        if (token.rows[0]) await archiveCertificateExpiryAlerts(tx, { workspaceId, tokenId, expiration: token.rows[0].expiration });
      }
    }
    // A source rotated to another current identity keeps its management period.
    await closeRetiredPeriods();
    await tx.query(
      `INSERT INTO audit_events(actor_user_id, subject_user_id, action, target_type,
         target_id, channel, metadata, workspace_id)
       VALUES ($1, $1, 'CERTOPS_CERTIFICATE_RETIRED', 'managed_certificate', NULL, NULL,
         $2::jsonb, $3)`,
      [
        actorUserId,
        JSON.stringify({
          identityId,
          fingerprintSha256: fingerprint,
          status,
          reason: normalizedReason,
          cancelledJobs: cancelled.rowCount,
          reconciliationMarkedJobs: reconciliation.rowCount,
        }),
        workspaceId,
      ],
    );
    return recordWithManagement(changed.rows[0]);
  });
}

// Restore lifecycle only; a new management period requires a separate admission.
async function restoreCertificateIdentity({
  workspaceId, identityId, expectedFingerprintSha256, reason,
  actorUserId, client = pool,
}) {
  if (!Number.isInteger(actorUserId) || actorUserId < 1) {
    fail("CERTOPS_RESTORE_SESSION_REQUIRED", "A signed-in workspace operator is required");
  }
  const fingerprint = normalizeFingerprint(expectedFingerprintSha256);
  if (!fingerprint) fail("CERTOPS_IDENTITY_PRECONDITION_REQUIRED", "The certificate fingerprint is required");
  if (!UUID_PATTERN.test(String(identityId || ""))) fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate not found");
  const normalizedReason = reasonFor(reason);
  return inTransaction(client, async (tx) => {
    await acquireManagedCertificateImportLock(tx, workspaceId);
    const locked = await tx.query(
      `SELECT * FROM certops_certificate_identities WHERE workspace_id=$1 AND id=$2 FOR NO KEY UPDATE`,
      [workspaceId, identityId],
    );
    const identity = locked.rows[0];
    if (!identity) fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate not found");
    if (identity.fingerprint_sha256 !== fingerprint)
      fail("CERTOPS_IDENTITY_PRECONDITION_FAILED", "Certificate fingerprint changed; refresh and retry");
    if (identity.lifecycle_status === "revoked")
      fail("CERTOPS_LIFECYCLE_DOWNGRADE", "A revoked certificate cannot be restored");
    if (identity.lifecycle_status !== "decommissioned")
      fail("CERTOPS_IDENTITY_NOT_DECOMMISSIONED", "Certificate is not decommissioned");

    // Fail rather than wait behind ingestion while holding the identity lock.
    const tokens = await tx.query(
      `SELECT t.id FROM tokens t WHERE t.workspace_id=$1 AND EXISTS
        (SELECT 1 FROM managed_certificates mc WHERE mc.workspace_id=$1 AND mc.token_id=t.id
         AND certops_normalize_fingerprint(mc.fingerprint_sha256)=$2)
       ORDER BY t.id FOR NO KEY UPDATE OF t NOWAIT`, [workspaceId, fingerprint],
    );
    const tokenIds = tokens.rows.map((row) => row.id);
    const sources = await tx.query(
      `SELECT mc.id, mc.token_id FROM managed_certificates mc WHERE mc.workspace_id=$1
        AND certops_normalize_fingerprint(mc.fingerprint_sha256)=$2
       ORDER BY mc.id FOR NO KEY UPDATE NOWAIT`, [workspaceId, fingerprint],
    );
    const lockedTokenIds = new Set(tokenIds);
    if (sources.rows.some(source => source.token_id != null && !lockedTokenIds.has(source.token_id))) {
      fail("CERTOPS_IDENTITY_BUSY", "Certificate inventory changed; refresh and try again");
    }
    const audit = await tx.query(
      `INSERT INTO audit_events(actor_user_id, subject_user_id, action, target_type, target_id, channel, metadata, workspace_id)
       VALUES ($1,$1,'CERTOPS_CERTIFICATE_RESTORED','managed_certificate',NULL,NULL,$2::jsonb,$3) RETURNING id`,
      [actorUserId, JSON.stringify({ identityId: identity.id, fingerprintSha256: fingerprint, actorUserId, reason: normalizedReason }), workspaceId],
    );
    const changed = await tx.query(
      `UPDATE certops_certificate_identities SET lifecycle_status='active', lifecycle_reason=$3,
        retired_at=NULL, restore_audit_event_id=$4, updated_at=NOW()
       WHERE workspace_id=$1 AND id=$2 RETURNING *`,
      [workspaceId, identityId, normalizedReason, audit.rows[0].id],
    );
    await tx.query(
      `UPDATE managed_certificates SET status=CASE WHEN source='agent_issuance' THEN 'active' ELSE 'discovered' END,
        updated_at=NOW() WHERE workspace_id=$1 AND id=ANY($2::uuid[])`,
      [workspaceId, sources.rows.map(source => source.id)],
    );
    await tx.query(
      `UPDATE tokens t SET cert_lifecycle_status=projected.lifecycle_status, updated_at=NOW()
       FROM (SELECT mc.token_id, CASE
        WHEN bool_or(i.lifecycle_status='active' OR (i.id IS NULL AND mc.status NOT IN ('revoked','decommissioned'))) THEN 'active'
        WHEN bool_or(i.lifecycle_status='revoked') THEN 'revoked'
        WHEN bool_or(i.lifecycle_status='decommissioned') THEN 'decommissioned' ELSE NULL END AS lifecycle_status
        FROM managed_certificates mc LEFT JOIN certops_certificate_identities i
          ON i.workspace_id=mc.workspace_id AND i.fingerprint_sha256=certops_normalize_fingerprint(mc.fingerprint_sha256)
        WHERE mc.workspace_id=$1 AND mc.token_id=ANY($2::int[]) GROUP BY mc.token_id) projected
       WHERE t.workspace_id=$1 AND t.id=projected.token_id
        AND t.cert_lifecycle_status IS DISTINCT FROM projected.lifecycle_status`, [workspaceId, tokenIds],
    );
    return identityRecord(changed.rows[0]);
  });
}

// Workspace-scoped on purpose: callers reach this only through a write-role
// route, and nothing here reads another workspace's rows. No key material.
async function loadOpenPeriodSummary(tx, workspaceId, managedCertificateId) {
  const result = await tx.query(
    `SELECT p.id, p.started_at, p.automation_enabled, p.renewal_profile_id,
            mc.source, pr.name AS profile_name
       FROM certops_management_periods p
       JOIN managed_certificates mc
         ON mc.workspace_id = p.workspace_id AND mc.id = p.managed_certificate_id
       LEFT JOIN certificate_profiles pr
         ON pr.workspace_id = p.workspace_id AND pr.id = p.renewal_profile_id
      WHERE p.workspace_id = $1 AND p.managed_certificate_id = $2
        AND p.ended_at IS NULL`,
    [workspaceId, managedCertificateId],
  );
  const row = result.rows[0];
  if (!row) return null;
  return {
    periodId: row.id,
    startedAt: row.started_at,
    managementMode: row.automation_enabled ? "automatic" : "tracking",
    automationEnabled: Boolean(row.automation_enabled),
    renewalProfile: row.renewal_profile_id
      ? { id: row.renewal_profile_id, name: row.profile_name || null }
      : null,
    source: row.source || null,
  };
}

function describeOpenPeriod(open) {
  const since = open.startedAt instanceof Date
    ? open.startedAt.toISOString()
    : String(open.startedAt);
  const how = open.renewalProfile
    ? `automatic renewal with profile "${open.renewalProfile.name || open.renewalProfile.id}"`
    : "tracking without automatic renewal";
  return `already managed since ${since} (${how}), period ${open.periodId}`;
}

// 409 whose body tells the operator which period is open and how to proceed.
function failOpenPeriod(open, { reason, requestedPeriodId = null }) {
  const lead = {
    period_id_required: "This certificate is",
    period_id_stale: `periodId ${requestedPeriodId} is not the current period. The certificate is`,
    already_managed: "This certificate is",
  }[reason];
  const next =
    reason === "already_managed"
      ? "Stop that management period first, or call replace-management with that periodId."
      : "Retry replace-management with that periodId to end it and attach the new configuration, or stop it first.";
  fail(
    "CERTOPS_MANAGEMENT_ALREADY_OPEN",
    `${lead} ${describeOpenPeriod(open)}. ${next}`,
    { reason, currentPeriod: open },
  );
}

// Ends the open period (if any) and starts the replacement in one transaction,
// so a failed start cannot leave the certificate unmanaged.
async function replaceManagingSource({
  workspaceId,
  periodId = null,
  managedCertificateId,
  renewalProfileId,
  automationEnabled,
  actorUserId = null,
  client = pool,
}) {
  return inTransaction(client, async (tx) => {
    if (periodId) {
      // Without this, a period id from another certificate would end that
      // certificate's management while this request attaches a profile here.
      if (!UUID_PATTERN.test(String(periodId)))
        fail("CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND", "Management period not found");
      await acquireManagedCertificateImportLock(tx, workspaceId);
      const owner = await tx.query(
        `SELECT managed_certificate_id FROM certops_management_periods
          WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
        [workspaceId, periodId],
      );
      if (!owner.rows[0])
        fail("CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND", "Management period not found");
      if (
        String(owner.rows[0].managed_certificate_id).toLowerCase() !==
        String(managedCertificateId).toLowerCase()
      ) {
        const open = UUID_PATTERN.test(String(managedCertificateId))
          ? await loadOpenPeriodSummary(tx, workspaceId, managedCertificateId)
          : null;
        fail(
          "CERTOPS_MANAGEMENT_PERIOD_MISMATCH",
          open
            ? `That management period belongs to a different certificate source. This certificate is ${describeOpenPeriod(open)}; retry with that periodId.`
            : "That management period belongs to a different certificate source",
          { reason: "period_id_mismatch", currentPeriod: open },
        );
      }
      // An ended period of this certificate must not pass as the open one.
      const open = await loadOpenPeriodSummary(tx, workspaceId, managedCertificateId);
      if (open && String(open.periodId).toLowerCase() !== String(periodId).toLowerCase())
        failOpenPeriod(open, { reason: "period_id_stale", requestedPeriodId: periodId });
    }
    const stopped = periodId
      ? await stopManagingSource({ workspaceId, periodId, actorUserId, client: tx })
      : null;
    const readded = await readdManagingSource({
      workspaceId,
      managedCertificateId,
      renewalProfileId,
      automationEnabled,
      actorUserId,
      client: tx,
      openPeriodReason: "period_id_required",
    });
    return { stopped, readded };
  });
}

async function stopManagingSource({
  workspaceId,
  periodId,
  actorUserId = null,
  client = pool,
}) {
  if (!UUID_PATTERN.test(String(periodId || "")))
    fail("CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND", "Management period not found");
  return inTransaction(client, async (tx) => {
    await acquireManagedCertificateImportLock(tx, workspaceId);
    const result = await tx.query(
      `SELECT p.*, mc.common_name AS audit_common_name, mc.fingerprint_sha256 AS audit_fingerprint_sha256
         FROM certops_management_periods p
         LEFT JOIN managed_certificates mc ON mc.workspace_id = p.workspace_id AND mc.id = p.managed_certificate_id
        WHERE p.workspace_id = $1 AND p.id = $2 FOR UPDATE OF p`,
      [workspaceId, periodId],
    );
    const period = result.rows[0];
    if (!period)
      fail(
        "CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND",
        "Management period not found",
      );
    const closed =
      !period.ended_at &&
      (await tx.query(
        `UPDATE certops_management_periods
      SET ended_at = GREATEST(NOW(), started_at), ended_reason = 'stopped_by_operator'
      WHERE id = $1 RETURNING ended_at`,
        [periodId],
      ));
    const running = await tx.query(
      `SELECT COUNT(*)::int AS c FROM certificate_jobs
      WHERE workspace_id = $1 AND management_period_id = $2
        AND status IN ('claimed', 'running')`,
      [workspaceId, periodId],
    );
    const runningJobs = Number(running.rows[0]?.c || 0);
    if (period.ended_at)
      return {
        periodId,
        endedAt: period.ended_at,
        runningJobs,
      };
    await tx.query(
      `INSERT INTO audit_events(actor_user_id, subject_user_id, action,
      target_type, target_id, channel, metadata, workspace_id)
      VALUES ($1, $1, 'CERTOPS_MANAGEMENT_STOPPED', 'managed_certificate', NULL, NULL,
        $2::jsonb, $3)`,
      [
        actorUserId,
        JSON.stringify({
          periodId,
          managedCertificateId: period.managed_certificate_id,
          identityId: period.current_identity_id,
          commonName: period.audit_common_name,
          fingerprintSha256: period.audit_fingerprint_sha256,
          renewalProfileId: period.renewal_profile_id,
          automationEnabled: period.automation_enabled,
          runningJobs,
        }),
        workspaceId,
      ],
    );
    return {
      periodId,
      endedAt: closed.rows[0].ended_at,
      runningJobs,
    };
  });
}

async function readdManagingSource({
  workspaceId,
  managedCertificateId,
  renewalProfileId,
  automationEnabled,
  actorUserId = null,
  client = pool,
  openPeriodReason = "already_managed",
  preservePausedProfile = false,
}) {
  if (!UUID_PATTERN.test(String(managedCertificateId || "")))
    fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate source not found");
  if (
    typeof automationEnabled !== "boolean" ||
    renewalProfileId === undefined
  ) {
    fail(
      "CERTOPS_MANAGEMENT_CONFIG_REQUIRED",
      "Select renewal configuration explicitly",
    );
  }
  if (
    renewalProfileId !== null &&
    !UUID_PATTERN.test(String(renewalProfileId))
  ) {
    fail("CERTOPS_MANAGEMENT_CONFIG_INVALID", "Renewal profile not found");
  }
  return inTransaction(client, async (tx) => {
    await acquireManagedCertificateImportLock(tx, workspaceId);
    const mc = await tx.query(
      `SELECT * FROM managed_certificates
      WHERE workspace_id = $1 AND id = $2 FOR UPDATE`,
      [workspaceId, managedCertificateId],
    );
    if (!mc.rows.length)
      fail("CERTOPS_CERTIFICATE_NOT_FOUND", "Certificate source not found");
    if (mc.rows[0].source === "endpoint_monitor") {
      const monitor = await tx.query(
        `SELECT 1 FROM domain_monitors
        WHERE workspace_id = $1 AND id::text = $2`,
        [workspaceId, mc.rows[0].source_ref],
      );
      if (!monitor.rowCount)
        fail(
          "CERTOPS_MANAGEMENT_SOURCE_UNAVAILABLE",
          "Endpoint no longer exists",
        );
    }
    if (automationEnabled && !renewalProfileId) {
      fail(
        "CERTOPS_MANAGEMENT_CONFIG_REQUIRED",
        "Select a renewal profile for automation",
      );
    }
    // A reassociation can carry an already attached profile forward in its paused state.
    if (!automationEnabled && renewalProfileId && !preservePausedProfile) {
      fail(
        "CERTOPS_MANAGEMENT_CONFIG_INVALID",
        "Disable automation with no renewal profile selected",
      );
    }
    const open = await loadOpenPeriodSummary(tx, workspaceId, managedCertificateId);
    if (open) failOpenPeriod(open, { reason: openPeriodReason });
    if (renewalProfileId) {
      const profile = await tx.query(
        `SELECT public_metadata FROM certificate_profiles
        WHERE workspace_id = $1 AND id = $2`,
        [workspaceId, renewalProfileId],
      );
      if (!profile.rowCount)
        fail("CERTOPS_MANAGEMENT_CONFIG_INVALID", "Renewal profile not found");
      const target = profile.rows[0].public_metadata?.renewalProfile?.target;
      if (target?.type === "windows-iis") {
        const source = mc.rows[0];
        const previous = await tx.query(`SELECT cp.public_metadata#>>'{renewalProfile,target,type}' AS target_type
          FROM certops_management_periods p
          LEFT JOIN certificate_profiles cp ON cp.workspace_id=p.workspace_id AND cp.id=p.renewal_profile_id
          WHERE p.workspace_id=$1 AND p.managed_certificate_id=$2
          ORDER BY p.started_at DESC,p.id DESC LIMIT 1`, [workspaceId, managedCertificateId]);
        const issuance = source.public_metadata?.issuance?.target;
        const issuedStore = source.source === "agent_issuance" &&
          issuance?.type === "windows-cert-store" && issuance.store === "My";
        const observedStore = source.source === "agent_windows" &&
          /\/windows_store(?:_v2)?\/LocalMachine\/My\//i.test(source.source_ref || "");
        if (previous.rows[0]?.target_type === "windows-cert-store" || issuedStore || observedStore) {
          fail("CERTOPS_WINDOWS_CONSENT_REFUSED", "Choose a Windows Store renewal profile for this registration. Configure IIS updates separately.");
        }
        await require("./windowsIisConsent").assertIndependentIisTarget({
          client: tx, workspaceId, agentId: mc.rows[0].deployed_agent_id, target,
        });
      } else if (target?.type === "windows-cert-store") {
        await require("./windowsIisConsent").assertStoreRenewalAvailable({
          client: tx, workspaceId, certificate: mc.rows[0],
        });
      }
    }
    const identity = await tx.query(
      `SELECT id, lifecycle_status FROM certops_certificate_identities
      WHERE workspace_id = $1 AND fingerprint_sha256 = $2`,
      [workspaceId, normalizeFingerprint(mc.rows[0].fingerprint_sha256)],
    );
    if (["revoked", "decommissioned"].includes(identity.rows[0]?.lifecycle_status)) {
      fail("CERTOPS_CERTIFICATE_RETIRED", "Observe a fresh replacement certificate before re-adding management");
    }
    await tx.query("SELECT certops_admit_management($1::uuid, $2::uuid)", [
      workspaceId,
      identity.rows[0]?.id || null,
    ]);
    // With no open period, the legacy profile sync trigger cannot override the explicit automation state.
    await tx.query(
      `UPDATE managed_certificates SET profile_id = $3, updated_at = NOW()
      WHERE workspace_id = $1 AND id = $2`,
      [workspaceId, managedCertificateId, renewalProfileId || null],
    );
    const inserted = await tx.query(
      `INSERT INTO certops_management_periods(
      workspace_id, managed_certificate_id, current_identity_id, renewal_profile_id,
      automation_enabled, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [
        workspaceId,
        managedCertificateId,
        identity.rows[0]?.id || null,
        renewalProfileId || null,
        automationEnabled,
        actorUserId,
      ],
    );
    await tx.query(
      `INSERT INTO audit_events(actor_user_id, subject_user_id, action,
      target_type, target_id, channel, metadata, workspace_id)
      VALUES ($1, $1, 'CERTOPS_MANAGEMENT_STARTED', 'managed_certificate', NULL, NULL,
        $2::jsonb, $3)`,
      [
        actorUserId,
        JSON.stringify({
          periodId: inserted.rows[0].id,
          managedCertificateId,
          identityId: inserted.rows[0].current_identity_id,
          commonName: mc.rows[0].common_name,
          fingerprintSha256: mc.rows[0].fingerprint_sha256,
          renewalProfileId: inserted.rows[0].renewal_profile_id,
          automationEnabled: inserted.rows[0].automation_enabled,
        }),
        workspaceId,
      ],
    );
    return {
      periodId: inserted.rows[0].id,
      managedCertificateId,
      startedAt: inserted.rows[0].started_at,
    };
  });
}

module.exports = {
  normalizeFingerprint,
  normalizeCertificateSearchQuery,
  listCertificateIdentities,
  retireCertificateIdentity,
  restoreCertificateIdentity,
  stopManagingSource,
  readdManagingSource,
  replaceManagingSource,
};
