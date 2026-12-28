"use strict";

const ROTATION_DATE_SOURCES = new Set(["updated_time", "custom_metadata.last_rotated_at"]);
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;
const NEVER_EXPIRES = "2099-12-31";

function badScanOption(message) {
  const error = new Error(message);
  error.status = 400;
  error.code = "INVALID_VAULT_SCAN_OPTION";
  return error;
}

function normalizeRotationRules(rules) {
  if (!Array.isArray(rules) || rules.length > 50) {
    throw badScanOption("Supply up to 50 Vault rotation rules.");
  }
  return rules.map((rule, index) => {
    const prefix = typeof rule?.prefix === "string"
      ? rule.prefix.trim().replace(/^vault:/, "").replace(/\/+$/, "") : "";
    if (!prefix || prefix.length > 1024 || prefix.startsWith("/") || prefix.split("/").some(part => !part || part === "." || part === "..") || /[\x00-\x1f\x7f]/u.test(prefix)) {
      throw badScanOption("Rotation rule " + (index + 1) + " needs a valid mount or path prefix.");
    }
    if (!Number.isSafeInteger(rule.months) || rule.months < 1 || rule.months > 120) {
      throw badScanOption("Rotation rule " + (index + 1) + " needs a whole duration from 1 to 120 months.");
    }
    if (!ROTATION_DATE_SOURCES.has(rule.dateSource)) {
      throw badScanOption("Rotation rule " + (index + 1) + " needs a supported date source.");
    }
    return { prefix, months: rule.months, dateSource: rule.dateSource };
  });
}

function normalizeVaultScanInclude(include) {
  const normalized = {
    kv: typeof include?.kv === "boolean" ? include.kv : true,
    pki: typeof include?.pki === "boolean" ? include.pki : true,
  };
  if (include?.kvMetadata === undefined) return normalized;
  const { mode, rules } = include.kvMetadata || {};
  if (include.kv !== false || (mode !== "manual" && mode !== "rotation")) {
    throw badScanOption('KV metadata scanning requires include.kv=false and kvMetadata.mode="manual" or "rotation"');
  }
  return { ...normalized, kvMetadata: mode === "rotation"
    ? { mode, rules: normalizeRotationRules(rules) } : { mode } };
}

function parseRotationDate(value, dateSource, now) {
  if (typeof value !== "string" || (!TIMESTAMP.test(value) &&
      !(dateSource === "custom_metadata.last_rotated_at" && DATE_ONLY.test(value)))) return null;
  const day = value.slice(0, 10);
  const calendar = new Date(day + "T00:00:00Z");
  if (!Number.isFinite(calendar.getTime()) || calendar.toISOString().slice(0, 10) !== day) return null;
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date <= now ? date : null;
}

function vaultRotationDeadline(path, metadata, rules, now = new Date()) {
  const rule = rules.find(({ prefix }) => path === prefix || path.startsWith(prefix + "/"));
  if (!rule) return { reason: "no_rule" };
  // Keep the saved rule identifier. OpenBao can also advance the top-level
  // updated_time on metadata edits that leave the current KV version intact.
  const value = rule.dateSource === "updated_time"
    ? metadata?.versions?.[metadata.current_version]?.created_time
    : metadata?.custom_metadata?.last_rotated_at;
  if (value === undefined || value === null || value === "") return { ...rule, reason: "missing_date" };
  const date = parseRotationDate(value, rule.dateSource, now);
  if (!date) return { ...rule, reason: "invalid_date" };
  const referenceDate = date.toISOString().slice(0, 10);
  const day = date.getUTCDate();
  date.setUTCMonth(date.getUTCMonth() + rule.months + 1, 0);
  date.setUTCDate(Math.min(date.getUTCDate(), day));
  return { ...rule, referenceDate, deadline: date.toISOString().slice(0, 10) };
}

function isVaultKvMetadataDeadline(state) {
  return state === "needed" || state === "rotation_policy";
}

function vaultKvDeadlineDimensions(item) {
  if (item.sourceKind !== "vault-kv" || item.category === "cert") return {};
  if (item.kvDeadline) return {
    kvDeadline: item.kvDeadline,
    ...(item.kvRotation ? { kvRotation: item.kvRotation } : {}),
  };
  return item.expiration ? { kvDeadline: "secret_field" } : {};
}

function encodeVaultMetadataPath(path) {
  return path.split("/").map((segment) => {
    // Keep Vault reads under the selected metadata endpoint when the URL is normalized.
    if (segment === "." || segment === ".." || /[%\\\x00-\x1f\x7f]/u.test(segment)) {
      throw new Error("Invalid Vault KV metadata path");
    }
    return encodeURIComponent(segment);
  }).join("/");
}

// A location such as vault:secret/app#edge can be a literal key or a
// certificate field. Never fall back to name and location in this case.
function vaultKvNeedsIdentity(item) {
  if (item?.sourceKind === "vault-pki" || item?.source === "vault-pki") return false;
  return /#|%23/.test(item?.sourceObjectId) || /#|%23/.test(item?.location) ||
    /#/.test(item?.mount) || /#/.test(item?.path);
}

function vaultKvMetadataLocation(payload) {
  // Metadata IDs never have a field suffix. Use the scan's raw path for
  // operator filters and matching unlinked entries, never a submitted URL.
  const { mount, path } = payload.source_dimensions || {};
  return "vault:" + (mount && path ? mount + path : payload.source_object_id);
}

function vaultImportBindingsAreValid(scan, items, bindings) {
  const metadataScan = scan?.cleanup_scope?.subScopes?.some((scope) => scope.kvMetadataOnly === true);
  return items.every((item, index) => {
    const binding = bindings(index);
    if (vaultKvNeedsIdentity(item)) {
      const dimensions = binding?.source_dimensions;
      if (!scan?.completed_at || !item?.sourceObjectId || binding?.source_kind !== "vault-kv" ||
          binding.source_object_id !== item.sourceObjectId ||
          (item.mount != null && item.mount !== dimensions?.mount) ||
          (item.path != null && item.path !== dimensions?.path) ||
          (dimensions?.kvField != null && item.secret_key != null && item.secret_key !== dimensions.kvField)) {
        return false;
      }
    }
    if (isVaultKvMetadataDeadline(item?.kvDeadline) || isVaultKvMetadataDeadline(binding?.source_dimensions?.kvDeadline)) {
      return !!scan?.completed_at && isVaultKvMetadataDeadline(binding?.source_dimensions?.kvDeadline);
    }
    return !metadataScan || !!binding;
  });
}

function vaultRetainedDeadline(rotationDeadline, existing) {
  if (!existing || existing.category === "cert") return null;
  const manual = existing.source_dimensions?.kvDeadline === "manual";
  const expiration = existing.expiresAt;
  if (!manual && (rotationDeadline || !expiration || expiration === NEVER_EXPIRES)) return null;
  return {
    date: expiration && expiration !== NEVER_EXPIRES ? expiration : null,
    reason: manual ? "manual" : "unavailable",
  };
}

async function annotateVaultRotationPreview(client, workspaceId, scan, items, { allowUnattributedMatch = true } = {}) {
  const candidates = items.filter(item => item.sourceKind === "vault-kv" &&
    (item.kvRotation || item.kvDeadline === "needed" || vaultKvNeedsIdentity(item)));
  if (!candidates.length) return;

  // Use the same identity and legacy fallback as a scan-bound import.
  const { rows } = await client.query(
    `SELECT i.object_id, COALESCE(t.category, legacy.category) AS category,
             COALESCE(t.expiration, legacy.expiration)::text AS "expiresAt",
             COALESCE(t.source_dimensions, legacy.source_dimensions) AS source_dimensions
        FROM UNNEST($4::text[], $5::text[], $6::text[]) AS i(object_id, name, location)
        LEFT JOIN tokens t ON t.workspace_id = $1 AND t.source_provider = 'vault'
          AND t.source_instance = $2 AND t.source_owner_key = $3
          AND t.source_kind = 'vault-kv' AND t.source_object_id = i.object_id
        LEFT JOIN LATERAL (
          SELECT category, expiration, source_dimensions FROM tokens
           WHERE $7::boolean AND workspace_id = $1 AND source_object_id IS NULL
             AND name = i.name AND location = i.location ORDER BY id LIMIT 1
        ) legacy ON t.id IS NULL
       WHERE t.id IS NOT NULL OR legacy.category IS NOT NULL`,
    [workspaceId, scan.instance, scan.ownerKey, candidates.map(item => item.sourceObjectId),
      candidates.map(item => item.name), candidates.map(item => vaultKvNeedsIdentity(item) ? null : item.location), allowUnattributedMatch],
  );
  const existingByObject = new Map(rows.map(row => [row.object_id, row]));
  for (const item of candidates) {
    // The duplicate hint cannot be inferred from the display location when
    // both a literal key and a certificate field share that location.
    if (vaultKvNeedsIdentity(item)) item.alreadyTracked = existingByObject.has(item.sourceObjectId);
    if (!item.kvRotation && item.kvDeadline !== "needed") continue;
    const retained = vaultRetainedDeadline(item.kvRotation?.deadline, existingByObject.get(item.sourceObjectId));
    if (retained) item.kvRetainedDeadline = retained;
  }
}

function vaultManualDateOverridesContent(existing) {
  return existing?.category !== "cert" && existing?.source_dimensions?.kvDeadline === "manual" &&
    existing.source_dimensions.kvManualFromContent !== true;
}

function isOlderObservation(payload, existing) {
  return existing?.source_observed_at && payload.source_observed_at &&
    new Date(payload.source_observed_at) < new Date(existing.source_observed_at);
}

function applyVaultKvImportDeadline(payload, existing) {
  if (payload.source_provider !== "vault" || payload.source_kind !== "vault-kv") return;
  const dimensions = payload.source_dimensions;
  const state = dimensions?.kvDeadline;
  const previous = existing?.source_dimensions?.kvDeadline;
  const metadataOnly = isVaultKvMetadataDeadline(state);
  const preserveDeadline = () => {
    payload.expiration = existing?.expiresAt || NEVER_EXPIRES;
    dimensions.kvDeadline = previous || "existing";
    if (existing?.source_dimensions?.kvManualFromContent === true) dimensions.kvManualFromContent = true;
    const oldRotation = existing?.source_dimensions?.kvRotation;
    if (oldRotation) dimensions.kvRotation = oldRotation;
    else delete dimensions.kvRotation;
  };
  if (metadataOnly) {
    payload.location = vaultKvMetadataLocation(payload);
    payload.category = existing?.category || "key_secret";
    payload.type = existing?.type || "secret";
    payload.notes = existing?.notes ?? null;
  }

  // The existing inventory row is locked by the import. Keep its deadline and
  // provenance when an older scan is submitted after a newer observation.
  if (isOlderObservation(payload, existing)) {
    delete payload.expiration;
    payload.source_dimensions = existing.source_dimensions;
    return;
  }

  if (metadataOnly) {
    const rotationDeadline = state === "rotation_policy" ? dimensions.kvRotation?.deadline : undefined;
    if (vaultRetainedDeadline(rotationDeadline, existing)) {
      preserveDeadline();
    } else if (rotationDeadline) {
      // Use the deadline bound to the completed scan, not the client item.
      payload.expiration = rotationDeadline;
    } else {
      payload.expiration = NEVER_EXPIRES;
      dimensions.kvDeadline = "needed";
    }
    return;
  }
  // Content scans keep their original expiry behavior unless the date is managed by a metadata mode.
  const metadataManaged = isVaultKvMetadataDeadline(previous) || previous === "existing";
  if (vaultManualDateOverridesContent(existing) || (metadataManaged && payload.expiration === NEVER_EXPIRES)) {
    payload.source_dimensions = { ...dimensions };
    payload.source_dimensions.kvDeadline = previous;
    payload.expiration = existing?.expiresAt || NEVER_EXPIRES;
    if (existing.source_dimensions?.kvRotation) payload.source_dimensions.kvRotation = existing.source_dimensions.kvRotation;
  }
}

async function assertVaultKvImportCompatible(client, workspaceId, payload, existing) {
  if (payload.source_provider !== "vault" || payload.source_kind !== "vault-kv") return;
  const dimensions = payload.source_dimensions;
  const metadataOnly = isVaultKvMetadataDeadline(dimensions?.kvDeadline);
  if (metadataOnly && existing?.category === "cert") {
    throw new Error("A certificate already tracks this Vault KV path");
  }
  if (payload.category === "cert" && vaultManualDateOverridesContent(existing)) {
    throw new Error("A manually dated secret already tracks this Vault KV path");
  }
  // Reject the entire item under the inventory lock. Keeping only the date
  // would still mix an old subject or serial number with the new certificate.
  if ((existing?.category === "cert" || payload.category === "cert") && isOlderObservation(payload, existing)) {
    throw new Error("A newer scan has observed this Vault KV certificate. Scan again before importing.");
  }
  if (!metadataOnly) return;
  // Multi-certificate paths use one source identity per field.
  const certificate = await client.query(
    `SELECT 1 FROM tokens
     WHERE workspace_id = $1 AND source_provider = 'vault' AND source_kind = 'vault-kv'
       AND source_instance = $2 AND source_owner_key = $3
       AND source_dimensions->>'mount' = $4 AND source_dimensions->>'path' = $5
       AND category = 'cert' LIMIT 1 FOR UPDATE`,
    [workspaceId, payload.source_instance, payload.source_owner_key, dimensions.mount, dimensions.path],
  );
  if (certificate.rowCount) throw new Error("A certificate already tracks this Vault KV path");
}

module.exports = {
  normalizeVaultScanInclude,
  encodeVaultMetadataPath,
  vaultRotationDeadline,
  isVaultKvMetadataDeadline,
  vaultKvDeadlineDimensions,
  vaultRetainedDeadline,
  annotateVaultRotationPreview,
  vaultKvNeedsIdentity,
  vaultKvMetadataLocation,
  vaultImportBindingsAreValid,
  applyVaultKvImportDeadline,
  assertVaultKvImportCompatible,
};
