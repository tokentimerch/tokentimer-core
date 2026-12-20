"use strict";

function normalizeVaultScanInclude(include) {
  const normalized = {
    kv: typeof include?.kv === "boolean" ? include.kv : true,
    pki: typeof include?.pki === "boolean" ? include.pki : true,
  };
  if (include?.kvMetadata === undefined) return normalized;
  if (include.kv !== false || include.kvMetadata?.mode !== "manual") {
    const error = new Error('KV metadata scanning requires include.kv=false and kvMetadata.mode="manual"');
    error.status = 400;
    throw error;
  }
  return { ...normalized, kvMetadata: { mode: "manual" } };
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

function vaultImportBindingsAreValid(scan, items, bindings) {
  const metadataScan = scan?.cleanup_scope?.subScopes?.some((scope) => scope.kvMetadataOnly === true);
  return items.every((item, index) => {
    const binding = bindings(index);
    if (item?.kvDeadline === "needed" || binding?.source_dimensions?.kvDeadline === "needed") {
      return !!scan?.completed_at && binding?.source_dimensions?.kvDeadline === "needed";
    }
    return !metadataScan || !!binding;
  });
}

function applyVaultKvImportDeadline(payload, existing) {
  if (payload.source_provider !== "vault" || payload.source_kind !== "vault-kv") return;
  const dimensions = payload.source_dimensions;
  const state = dimensions?.kvDeadline;
  const previous = existing?.source_dimensions?.kvDeadline;
  if (state === "needed") {
    payload.location = `vault:${payload.source_object_id}`;
    payload.category = "key_secret";
    payload.type = "secret";
    payload.notes = existing?.notes ?? null;
    payload.expiration = existing?.expiresAt || "2099-12-31";
    dimensions.kvDeadline = previous || (existing?.expiresAt && existing.expiresAt !== "2099-12-31"
      ? "existing" : "needed");
    return;
  }
  if (previous === "manual" || (previous && payload.expiration === "2099-12-31")) {
    payload.expiration = existing.expiresAt || "2099-12-31";
    payload.source_dimensions = { ...dimensions, kvDeadline: previous };
  }
}

async function assertVaultKvImportCompatible(client, workspaceId, payload, existing) {
  if (payload.source_provider !== "vault" || payload.source_kind !== "vault-kv") return;
  const dimensions = payload.source_dimensions;
  const metadataOnly = dimensions?.kvDeadline === "needed";
  if (existing?.category === "cert" && (metadataOnly || payload.category !== "cert")) {
    throw new Error("A certificate already tracks this Vault KV path");
  }
  if (existing?.source_dimensions?.kvDeadline === "manual" && payload.category === "cert") {
    throw new Error("A manually dated secret already tracks this Vault KV path");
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
  vaultImportBindingsAreValid,
  applyVaultKvImportDeadline,
  assertVaultKvImportCompatible,
};
