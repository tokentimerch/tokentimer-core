"use strict";

const { X509Certificate } = require("crypto");
const {
  discoverExpiryFromObject,
  formatDateYmd,
} = require("./integrationUtils");
const { logger } = require("../utils/logger");
const { normalizeVaultScanInclude, encodeVaultMetadataPath, vaultRotationDeadline } = require("./vaultKvMetadata");
const { normalizeVaultKvScanPrefix } = require("./vaultKvScanScope");
const {
  createVaultAuthSession,
  isVaultAuthError,
  vaultRequest,
  maskVaultAddress,
} = require("./vaultAuth");

const VAULT_ASSET_CATEGORIES = Object.freeze(["cert", "key_secret"]);

// Material publication objects contain private keys. Reserve this exact UUID
// namespace before any Vault data request, even with overprivileged scanners.
function isMaterialBundlePath(value) {
  // Check the path Vault/proxies resolve, before handing a raw path to URL.
  // Encoded segments, dot segments and query suffixes must not bypass custody.
  try {
    let decoded = String(value);
    for (let depth = 0; depth < 4; depth++) {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    }
    if (/%[0-9a-f]{2}/i.test(decoded)) return true;
    const pathname = new URL('/' + decoded.replace(/\\/g, '/').replace(/^\/+/, ''),
      'https://vault.invalid').pathname.replace(/\/+/g, '/');
    return /(?:^|\/)bundles\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/|$)/i.test(pathname);
  } catch {
    return true;
  }
}

// KV v2 can still list a deleted key. A generic 404, including one from
// a proxy, is not enough evidence to make the mount eligible for cleanup.
function versionIsDeleted(version) {
  if (typeof version?.destroyed !== "boolean" || typeof version.deletion_time !== "string") {
    throw new Error("Invalid Vault KV metadata response");
  }
  if (!version.deletion_time) return version.destroyed;
  const timestamp = version.deletion_time;
  const when = Date.parse(timestamp);
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(timestamp) ||
      !Number.isFinite(when)) throw new Error("Invalid Vault KV deletion time");
  return version.destroyed || when <= Date.now();
}

function deletedKvVersionResponse(body) {
  try {
    const data = JSON.parse(body)?.data;
    const metadata = data?.metadata;
    return data?.data === null && Number.isSafeInteger(metadata?.version) &&
      metadata.version > 0 && versionIsDeleted(metadata);
  } catch {
    return false;
  }
}

function recordVaultItemReadFailure(err, state) {
  if (isVaultAuthError(err)) throw err;
  state.hasReadErrors = true;
  if (err && err.status === 403) state.permissionDenied = true;
}

function resolveVaultSession({
  session,
  address,
  token,
  roleId,
  secretId,
  authMount,
  namespace,
}) {
  if (session) return session;
  return createVaultAuthSession({
    address,
    token,
    roleId,
    secretId,
    authMount,
    namespace,
  });
}

async function listMounts({
  address,
  token,
  roleId,
  secretId,
  authMount,
  namespace,
  session: existingSession,
}) {
  logger.debug("Listing Vault mounts", {
    address: maskVaultAddress(address),
  });

  const session = resolveVaultSession({
    session: existingSession,
    address,
    token,
    roleId,
    secretId,
    authMount,
    namespace,
  });

  try {
    const data = await vaultRequest({
      session,
      address,
      method: "GET",
      path: "/v1/sys/mounts",
    });
    // Vault wraps the mount table in the `data` field; the duplicated
    // top-level keys are legacy back-compat and not guaranteed on newer
    // versions.
    const mountTable =
      data && typeof data.data === "object" && data.data !== null
        ? data.data
        : data || {};
    const mounts = [];
    for (const [path, meta] of Object.entries(mountTable)) {
      if (!meta || typeof meta !== "object" || !meta.type) continue;
      const type = meta.type;
      mounts.push({ path, type, options: meta.options || {} });
    }
    logger.debug("Vault mounts parsed", { mountCount: mounts.length });
    return mounts;
  } catch (e) {
    logger.error("Failed to list Vault mounts", {
      address: maskVaultAddress(address),
      error: e.message,
      errorCode: e.code,
      errorType: e.name,
      status: e.status,
    });
    throw e;
  }
}

function inferKindFromData(path, data) {
  try {
    const pathLc = String(path || "").toLowerCase();
    const keysLc = Object.keys(data || {}).map((k) => String(k).toLowerCase());
    const has = (k) => keysLc.includes(String(k).toLowerCase());
    const values = Object.values(data || {}).map((v) => String(v || ""));

    // PRIORITY 1: Check actual data content first (more reliable than path names)

    // Check if any value contains PEM certificate (very strong signal)
    const hasPemCert = values.some((v) => isLikelyPemCertificate(v));
    if (hasPemCert) {
      return { category: "cert", type: "ssl_cert" };
    }

    // Check for SSH key content
    if (
      has("ssh_private_key") ||
      has("private_key") ||
      has("ssh_key") ||
      values.some(
        (v) =>
          v.includes("-----BEGIN OPENSSH PRIVATE KEY-----") ||
          v.includes("-----BEGIN RSA PRIVATE KEY-----"),
      )
    ) {
      return { category: "key_secret", type: "ssh_key" };
    }

    // Check for encryption-related keys by data structure
    if (has("key_id") || has("cipher") || has("iv") || has("encryption_key")) {
      return { category: "key_secret", type: "encryption_key" };
    }

    // Check for explicit key names that indicate type
    if (has("api_key") || has("apikey") || has("access_key")) {
      return { category: "key_secret", type: "api_key" };
    }

    if (has("password") || has("passwd")) {
      return { category: "key_secret", type: "password" };
    }

    // PRIORITY 2: Use path as a hint only if data doesn't clearly indicate type
    // Be very conservative - most things should default to "secret"

    // Only classify as specific types if there's strong evidence
    // Multiple keys suggests mixed content - default to secret
    const keyCount = Object.keys(data || {}).length;

    if (keyCount > 3) {
      // Mixed content - could be config with multiple fields
      // Default to secret to avoid wrong classification
      logger.debug(
        "Vault secret has multiple keys, defaulting to secret type",
        { path, keyCount },
      );
      return { category: "key_secret", type: "secret" };
    }

    // Very specific path patterns only (must match exactly)

    // API key paths - very specific
    if (/(\/api-key$|\/apikey$|\/api_key$)/.test(pathLc)) {
      return { category: "key_secret", type: "api_key" };
    }

    // Password paths - very specific
    if (/(\/password$|\/passwd$)/.test(pathLc)) {
      return { category: "key_secret", type: "password" };
    }
  } catch (_) {}
  // Default: treat as generic secret (safest classification)
  return { category: "key_secret", type: "secret" };
}

function parseCertificatePemForDatesAndNames(pem) {
  try {
    const cert = new X509Certificate(pem);
    const notAfter = new Date(cert.validTo);
    // Subject and issuer as Node's newline-delimited RDN string, e.g.
    // "C=US\nO=Example\nCN=example.com" (CN is typically last, not first).
    const subject = cert.subject;
    const issuer = cert.issuer;
    return { notAfter, subject, issuer };
  } catch (_) {
    return null;
  }
}

function isLikelyPemCertificate(text) {
  if (typeof text !== "string") return false;
  return (
    text.includes("-----BEGIN CERTIFICATE-----") &&
    text.includes("-----END CERTIFICATE-----")
  );
}

function isBase64Like(text) {
  if (typeof text !== "string") return false;
  // Strip whitespace and newlines for heuristic
  const s = text.replace(/[\r\n\s]/g, "");
  if (s.length < 40) return false; // too short to be a cert
  // Base64 charset with optional '=' padding
  if (!/^[A-Za-z0-9+/=]+$/.test(s)) return false;
  // Length multiple of 4 is typical but not guaranteed if missing padding; allow near-multiple
  if (s.length % 4 !== 0 && s.length % 4 !== 2) return false;
  return true;
}

function parseCertificateFromUnknown(value) {
  // Try PEM first
  if (isLikelyPemCertificate(value)) {
    return parseCertificatePemForDatesAndNames(value);
  }
  // Then try base64 -> DER or base64 PEM
  if (isBase64Like(value)) {
    try {
      const buf = Buffer.from(value.replace(/[\r\n\s]/g, ""), "base64");
      if (buf && buf.length > 0) {
        try {
          const cert = new X509Certificate(buf);
          return {
            notAfter: new Date(cert.validTo),
            subject: cert.subject,
            issuer: cert.issuer,
          };
        } catch (_) {
          // Maybe it was base64 of PEM text
          try {
            const txt = buf.toString("utf8");
            if (isLikelyPemCertificate(txt)) {
              return parseCertificatePemForDatesAndNames(txt);
            }
          } catch (_) {}
        }
      }
    } catch (_) {}
  }
  return null;
}

function vaultListKeys(response) {
  const keys = response?.data?.keys;
  if (!Array.isArray(keys) || keys.some(key => typeof key !== "string" || !key)) {
    throw new Error("Invalid Vault inventory list response");
  }
  return keys;
}

async function listKvV2KeysRecursive({
  address,
  session,
  mountPath,
  prefix = "",
  limit = 1000,
  metadataOnly = false,
}) {
  // LIST metadata to enumerate keys; recurse into folders.
  //
  // `limit` here caps *key enumeration*, a separate and earlier truncation
  // point than the later per-secret read loop in scanKvV2. If a mount has
  // more keys than `limit`, this walk stops early and returns fewer keys
  // than actually exist -- silently, from the caller's point of view, since
  // a short-but-real key list and a short-because-truncated key list look
  // identical unless this function also reports which one happened. Without
  // `truncated` here, scanKvV2's own truncation check (which only fires when
  // the *read* loop hits `maxItems`) never fires either, because it never
  // sees more keys than the enumeration cap already trimmed away -- so a
  // mount with more secrets than maxItemsPerMount was scanned as `complete:
  // true`, and cleanup could (and in manual testing, did) delete secrets
  // that were never actually looked at.
  const results = [];
  let truncated = false;
  let hasExcludedPaths = false;
  async function walk(pathPrefix) {
    if (isMaterialBundlePath(pathPrefix)) {
      hasExcludedPaths = true;
      return;
    }
    if (results.length >= limit) {
      truncated = true;
      return;
    }
    const listPath = `/v1/${encodeVaultMetadataPath(mountPath)}metadata/${encodeVaultMetadataPath(pathPrefix)}`;
    let data;
    try {
      data = await vaultRequest({
        session,
        address,
        method: "LIST",
        path: listPath,
        redactResponseBody: metadataOnly,
      });
    } catch (e) {
      if (e.vaultConfirmedAbsent === true) return;
      throw e;
    }
    const keys = vaultListKeys(data);
    for (const key of keys) {
      if (results.length >= limit) {
        truncated = true;
        return;
      }
      if (key.endsWith("/")) {
        await walk(`${pathPrefix}${key}`);
      } else {
        if (!isMaterialBundlePath(`${pathPrefix}${key}`))
          results.push(`${pathPrefix}${key}`);
        else hasExcludedPaths = true;
      }
    }
  }
  await walk(prefix);
  return { keys: results, truncated, hasExcludedPaths };
}

async function readKvV2Secret({ address, session, mountPath, secretPath }) {
  if (isMaterialBundlePath(secretPath)) {
    const error = new Error(
      "Material bundles are outside inventory scanner scope",
    );
    error.code = "VAULT_MATERIAL_BUNDLE_SCAN_DENIED";
    throw error;
  }
  const data = await vaultRequest({
    session,
    address,
    method: "GET",
    path: `/v1/${encodeVaultMetadataPath(mountPath)}data/${encodeVaultMetadataPath(secretPath)}`,
  });
  // v2 shape: { data: { data: {...}, metadata: {...} } }
  const payload = data?.data;
  if (!payload?.data || typeof payload.data !== "object" || Array.isArray(payload.data)) {
    throw new Error("Invalid Vault KV read response");
  }
  return { data: payload.data, metadata: payload.metadata || {} };
}

// Node's `X509Certificate.subject`/`.issuer` return a newline-delimited RDN
// string (e.g. "C=US\nO=Example\nCN=example.com"), not the comma-delimited,
// CN-first form some other tooling (like `openssl x509 -subject`) emits, and
// CN is conventionally the *last* RDN rather than the first. Find the RDN
// that starts with "CN=" regardless of its position or the delimiter used.
function extractCommonName(subject) {
  if (typeof subject !== "string" || !subject) return null;
  const cnRdn = subject
    .split(/[\n,]+/)
    .find((part) => /^CN=/i.test(part.trim()));
  if (!cnRdn) return null;
  const value = cnRdn.trim().replace(/^CN=/i, "").trim();
  return value || null;
}

function resolveCertName({ subject, pathName, field, multipleCerts }) {
  // Determine best name: prefer Vault path unless CN is clearly a domain name
  const cn = extractCommonName(subject);

  // Generic/test CNs that should be ignored in favor of path name
  const isGenericCN =
    cn &&
    /^(test|example|localhost|default|cert|certificate|ca|root|intermediate)$/i.test(
      cn,
    );

  // Use CN only if:
  // 1. It's not generic AND
  // 2. It looks like a domain (contains .) OR is meaningful (>8 chars)
  const useCN = cn && !isGenericCN && (cn.includes(".") || cn.length > 8);
  // When a secret holds several certificates, the path name alone cannot
  // distinguish them; append the KV field name.
  const fallbackName = multipleCerts ? `${pathName}/${field}` : pathName;
  return { cn, isGenericCN, name: useCN ? cn : fallbackName };
}

// The first raw # separates a multi-certificate field. Escape only path
// delimiters, leaving ordinary paths and field names unchanged. Vault reads
// and operator filters still use the original mount and path.
function kvPathId(mount, path) {
  return (mount + path).replaceAll("%", "%25").replaceAll("#", "%23");
}

// Builds one scan item per certificate found in the secret's key/value
// pairs, or a single non-cert item when no value parses as a certificate.
function buildKvSecretItems({ mountPath, key, secret }) {
  const pathId = kvPathId(mountPath, key);
  const data = secret.data || {};
  const keyCount = Object.keys(data).length;
  const inferred = inferKindFromData(`${mountPath}${key}`, data);
  const fallbackExpires = discoverExpiryFromObject(data);
  const vaultPath = `${mountPath}${key}`.replace(/\/$/, "");
  const pathName = key.split("/").filter(Boolean).pop() || vaultPath; // Get last segment of path

  const base = {
    source: "vault-kv",
    mount: mountPath,
    path: key,
    created_at: secret.metadata?.created_time || null,
    updated_at: secret.metadata?.updated_time || null,
  };

  // Collect ALL certificate values: a single KV secret frequently stores
  // several certificates under different field names, and each must become
  // its own item (previously only the first one was reported).
  const certs = [];
  for (const [field, v] of Object.entries(data)) {
    if (typeof v !== "string") continue;
    let parsed = null;
    if (isLikelyPemCertificate(v)) {
      parsed = parseCertificatePemForDatesAndNames(v);
    } else if (isBase64Like(v)) {
      parsed = parseCertificateFromUnknown(v);
    }
    if (parsed) {
      certs.push({ field, parsed });
      logger.debug("Vault secret contains certificate", {
        path: `${mountPath}${key}`,
        field,
        hasSubject: !!parsed.subject,
      });
    }
  }

  if (certs.length === 0) {
    // Log classification for debugging
    if (keyCount > 3) {
      logger.debug("Vault secret with multiple keys", {
        path: `${mountPath}${key}`,
        keyCount,
        classifiedAs: `${inferred.category}/${inferred.type}`,
        keys: Object.keys(data).slice(0, 5), // Log first 5 key names
      });
    }
    return [
      {
        ...base,
        name: pathName,
        category: inferred.category,
        type: inferred.type,
        expiration: fallbackExpires ? formatDateYmd(fallbackExpires) : null,
        issuer: null,
        subject: null,
        location: `vault:${mountPath}${key}`,
        // Explicit KV source kind, never inferred from a path-shape regex --
        // a KV secret can legally live at a path shaped like a PKI cert path
        // (e.g. ".../cert/my-secret") without being one.
        sourceKind: "vault-kv",
        sourceObjectId: pathId,
      },
    ];
  }

  const multipleCerts = certs.length > 1;
  return certs.map(({ field, parsed }) => {
    const subject = parsed.subject || null;
    const issuer = parsed.issuer || null;
    const { cn, isGenericCN, name } = resolveCertName({
      subject,
      pathName,
      field,
      multipleCerts,
    });
    const expires = parsed.notAfter || fallbackExpires;

    logger.debug("Vault certificate name resolution", {
      cn,
      isGenericCN,
      pathName,
      selectedName: name,
      path: vaultPath,
      field,
    });

    const sourceObjectId = multipleCerts ? `${pathId}#${field}` : pathId;
    const location = multipleCerts
      ? `vault:${mountPath}${key}#${field}`
      : `vault:${mountPath}${key}`;
    return {
      ...base,
      secret_key: field,
      name,
      category: "cert",
      type: "ssl_cert",
      expiration: expires ? formatDateYmd(expires) : null,
      metric_expiration: formatDateYmd(parsed.notAfter) ? parsed.notAfter.toISOString() : null,
      issuer,
      subject,
      // Single-cert secrets keep the legacy location so tokens imported
      // before per-key scanning still dedupe on (name, location);
      // multi-cert secrets need one location per KV field.
      location,
      // Still vault-kv: a certificate stored as a KV value is a KV object,
      // not a PKI-engine-issued certificate (vault-pki is reserved for
      // /pki mount-issued certs enumerated via scanPki below).
      sourceKind: "vault-kv",
      sourceObjectId,
    };
  });
}

async function readKvV2Metadata({ address, session, mountPath, secretPath }) {
  const { data } = (await vaultRequest({
    address,
    session,
    method: "GET",
    path: `/v1/${encodeVaultMetadataPath(mountPath)}metadata/${encodeVaultMetadataPath(secretPath)}`,
    redactResponseBody: true,
  })) || {};
  if (data?.current_version === 0) return false;
  const version = data?.versions?.[data.current_version];
  if (!Number.isSafeInteger(data?.current_version) || data.current_version < 1) {
    throw new Error("Invalid Vault KV metadata response");
  }
  return versionIsDeleted(version) ? null : data;
}

async function recordKvV2InventoryReadFailure(error, readOptions, readState, allowAbsent = false) {
  if (isVaultAuthError(error)) throw error;
  if (allowAbsent && error.vaultConfirmedAbsent === true) return;
  if (!readOptions.metadataOnly && error.status === 404) {
    if (deletedKvVersionResponse(error.body)) return;
    try {
      const metadata = await readKvV2Metadata(readOptions);
      if (metadata === null || metadata === false) return;
    } catch (metadataError) {
      recordVaultItemReadFailure(metadataError, readState);
      return;
    }
  }
  recordVaultItemReadFailure(error, readState);
}

function buildKvMetadataItem(mount, path, metadata, rotationRules) {
  const sourceObjectId = kvPathId(mount, path);
  const rotation = rotationRules && vaultRotationDeadline(mount + path, metadata, rotationRules);
  return {
    source: "vault-kv",
    mount,
    path,
    name: path.split("/").at(-1),
    category: "key_secret",
    type: "secret",
    expiration: rotation?.deadline ?? null,
    location: `vault:${mount}${path}`,
    sourceKind: "vault-kv",
    sourceObjectId,
    kvDeadline: rotation?.deadline ? "rotation_policy" : "needed",
    ...(rotation ? { kvRotation: rotation } : {}),
  };
}

async function scanKvV2({
  address,
  session,
  mount,
  maxItems = 500,
  pathPrefix: trimmedPrefix = "",
  metadataOnly = false,
  rotationRules,
}) {
  const mountPath = mount.path; // already ends with '/'
  const read = metadataOnly ? readKvV2Metadata : readKvV2Secret;
  if (isMaterialBundlePath(trimmedPrefix)) {
    // Deliberately uninspected is not confirmed empty. In particular, cleanup
    // prefix matching can include legitimate UUID-suffix public siblings.
    return { items: [], truncated: false, hasErrors: false,
      permissionDenied: false, hasExcludedPaths: true };
  }
  const normalizedPrefix = trimmedPrefix.length > 0 ? `${trimmedPrefix}/` : "";
  const { keys, truncated: keyListTruncated, hasExcludedPaths } = await listKvV2KeysRecursive({
    address,
    session,
    mountPath,
    prefix: normalizedPrefix,
    limit: maxItems,
    metadataOnly,
  });
  const readState = { hasReadErrors: false, permissionDenied: false };
  if (trimmedPrefix) {
    // The prefix may point at an exact secret (leaf) rather than a folder.
    // LIST only enumerates folders, so probe the leaf directly; both a
    // secret "a/b" and a folder "a/b/" can legitimately coexist in KV v2.
    const leafOptions = { address, session, mountPath, secretPath: trimmedPrefix, metadataOnly };
    try {
      const leaf = await read(leafOptions);
      if (leaf) keys.unshift(trimmedPrefix);
    } catch (e) {
      // The folder can be empty even if the exact leaf still needs checking.
      await recordKvV2InventoryReadFailure(e, leafOptions, readState, true);
    }
  }
  const items = [];
  // Key enumeration can itself be truncated (see listKvV2KeysRecursive)
  // before the read loop below ever runs; that must carry through even if
  // every enumerated key happens to be readable and under maxItems.
  let truncated = keyListTruncated;
  const BATCH_SIZE = 10;

  for (let i = 0; i < keys.length; i += BATCH_SIZE) {
    if (items.length >= maxItems) {
      truncated = true;
      break;
    }
    const batch = keys.slice(i, i + BATCH_SIZE);

    const batchResults = await Promise.all(
      batch.map(async (key) => {
        if (items.length >= maxItems) return null;
        const readOptions = { address, session, mountPath, secretPath: key, metadataOnly };
        let secret;
        try {
          secret = await read(readOptions);
        } catch (e) {
          await recordKvV2InventoryReadFailure(e, readOptions, readState);
          return null;
        }
        if (metadataOnly) return secret ? [buildKvMetadataItem(mountPath, key, secret, rotationRules)] : [];
        return buildKvSecretItems({ mountPath, key, secret });
      }),
    );

    // Add non-null results to items
    for (const secretItems of batchResults) {
      if (!secretItems) continue;
      for (const item of secretItems) {
        if (items.length < maxItems) {
          items.push(item);
        } else {
          truncated = true;
        }
      }
    }
  }
  return {
    items,
    truncated,
    hasErrors: readState.hasReadErrors,
    permissionDenied: readState.permissionDenied,
    hasExcludedPaths,
  };
}

async function tryListPkiCertSerials({ address, session, mountPath }) {
  try {
    const data = await vaultRequest({
      session,
      address,
      method: "LIST",
      path: `/v1/${mountPath}certs`,
    });
    const keys = vaultListKeys(data);
    return keys;
  } catch (e) {
    if (e.vaultConfirmedAbsent === true) return [];
    throw e;
  }
}

async function readPkiCertBySerial({ address, session, mountPath, serial }) {
  const data = await vaultRequest({
    session,
    address,
    method: "GET",
    path: `/v1/${mountPath}cert/${encodeURIComponent(serial)}`,
  });
  const pem = data?.data?.certificate;
  if (typeof pem !== "string" || !pem.trim()) {
    throw new Error("Invalid Vault PKI certificate read response");
  }
  return pem;
}

async function scanPki({ address, session, mount, maxItems = 500 }) {
  const mountPath = mount.path; // ends with '/'
  const serials = await tryListPkiCertSerials({ address, session, mountPath });
  const items = [];
  const readState = { hasReadErrors: false, permissionDenied: false };
  const BATCH_SIZE = 10;

  for (let i = 0; i < serials.length; i += BATCH_SIZE) {
    if (items.length >= maxItems) break;
    const batch = serials.slice(i, i + BATCH_SIZE);

    const batchResults = await Promise.all(
      batch.map(async (serial) => {
        if (items.length >= maxItems) return null;
        let pem;
        try {
          pem = await readPkiCertBySerial({
            address,
            session,
            mountPath,
            serial,
          });
        } catch (e) {
          // A per-serial read failure means this cert's continued existence
          // is unconfirmed, not confirmed-absent -- the mount's PKI
          // sub-scope must be reported incomplete so cleanup never treats
          // an unreadable cert as "not rediscovered, therefore obsolete".
          // Auth failures abort rather than looking like one unread serial.
          recordVaultItemReadFailure(e, readState);
          return null;
        }
        const parsed = parseCertificatePemForDatesAndNames(pem);
        const notAfter = parsed && parsed.notAfter ? parsed.notAfter : null;
        const expiration = formatDateYmd(notAfter);
        const subject = parsed && parsed.subject ? parsed.subject : null;
        const issuer = parsed && parsed.issuer ? parsed.issuer : null;
        const name = extractCommonName(subject) || `${mountPath}cert/${serial}`;
        return {
          source: "vault-pki",
          mount: mountPath,
          path: `cert/${serial}`,
          name,
          category: "cert",
          type: "ssl_cert",
          expiration,
          metric_expiration: expiration ? notAfter.toISOString() : null,
          issuer,
          subject,
          location: `vault:${mountPath}cert/${serial}`,
          sourceKind: "vault-pki",
          sourceObjectId: `${mountPath}cert/${serial}`,
        };
      }),
    );

    // Add non-null results to items
    for (const item of batchResults) {
      if (item && items.length < maxItems) {
        items.push(item);
      }
    }
  }
  const truncated = serials.length > items.length && !readState.hasReadErrors;
  return {
    items,
    truncated,
    hasErrors: readState.hasReadErrors,
    permissionDenied: readState.permissionDenied,
  };
}

async function scanVault({
  address,
  token,
  roleId,
  secretId,
  authMount,
  namespace,
  include = { kv: true, pki: true },
  mounts: mountFilters = null,
  maxItemsPerMount = 250,
  pathPrefix = "",
  categories = null,
}) {
  include = normalizeVaultScanInclude(include);
  const metadataOnly = Boolean(include.kvMetadata);
  const hasAppRole = Boolean(roleId && secretId);
  if (!address || !(token || hasAppRole)) {
    logger.error("Vault scan missing required parameters", {
      hasAddress: !!address,
      hasToken: Boolean(token),
      hasAppRole,
    });
    throw new Error("address and token or AppRole credentials are required");
  }

  const session = createVaultAuthSession({
    address,
    token,
    roleId,
    secretId,
    authMount,
    namespace,
  });

  // Validate address format
  try {
    new URL(address);
  } catch {
    // URL parser errors retain the raw input, including credentials. Neither
    // log that input nor attach the parser error as a serialized cause.
    logger.error("Invalid Vault address format");
    throw new Error("Invalid Vault address format");
  }

  // Allowlist of asset categories to keep (e.g. only "cert"). Empty/absent
  // means no filtering, matching the "all kinds" default in the UI.
  const categorySet =
    Array.isArray(categories) && categories.length > 0
      ? new Set(categories.map((c) => String(c)))
      : null;
  const hasCategoryFilter = categorySet !== null &&
    VAULT_ASSET_CATEGORIES.some((category) => !categorySet.has(category));
  const keepByCategory = (item) =>
    !categorySet || categorySet.has(String(item.category));

  logger.info("Starting Vault scan", {
    address: maskVaultAddress(address),
    includeKV: include.kv,
    includePKI: include.pki,
    pathPrefix: pathPrefix || "none",
    mountFilters: mountFilters?.length || "none",
    categories: categorySet ? [...categorySet] : "all",
    authMode: session.mode,
  });

  let mounts;
  try {
    mounts = await listMounts({ address, session });
    logger.info("Vault mounts retrieved", {
      totalMounts: mounts.length,
      mountTypes: [...new Set(mounts.map((m) => m.type))],
    });
  } catch (e) {
    logger.error("Failed to list Vault mounts", {
      address: maskVaultAddress(address),
      error: e.message,
      errorCode: e.code,
      status: e.status,
    });
    if (isVaultAuthError(e)) throw e;
    const wrapped = new Error(`Failed to list Vault mounts: ${e.message}`, {
      cause: e,
    });
    if (e.status != null) wrapped.status = e.status;
    if (e.code) wrapped.code = e.code;
    throw wrapped;
  }

  const toScan = mounts.filter((m) => {
    if (
      mountFilters &&
      Array.isArray(mountFilters) &&
      mountFilters.length > 0
    ) {
      const match = mountFilters.some(
        (f) => String(f).toLowerCase() === String(m.path).toLowerCase(),
      );
      if (!match) return false;
    }
    if (m.type === "kv" && (include.kv || metadataOnly)) {
      // Only v2 for metadata listing
      return String(m.options?.version || "1") === "2";
    }
    if (m.type === "pki" && include.pki) return true;
    return false;
  });

  logger.info("Vault mounts to scan", {
    totalMounts: mounts.length,
    mountsToScan: toScan.length,
    kvMounts: toScan.filter((m) => m.type === "kv").length,
    pkiMounts: toScan.filter((m) => m.type === "pki").length,
  });

  const results = [];
  const summary = [];

  for (const m of toScan) {
    if (m.type === "kv") {
      try {
        logger.debug("Scanning Vault KV mount", { mount: m.path });
        const mountPathPrefix = normalizeVaultKvScanPrefix(m.path, pathPrefix);
        const {
          items: rawItems,
          truncated,
          hasErrors,
          permissionDenied,
          hasExcludedPaths,
        } = await scanKvV2({
          address,
          session,
          mount: m,
          maxItems: maxItemsPerMount,
          pathPrefix: mountPathPrefix,
          metadataOnly,
          rotationRules: include.kvMetadata?.rules,
        });
        const items = rawItems.filter(keepByCategory);
        results.push(...items);
        // A complete listing establishes scan coverage. Cleanup also checks
        // whether the persisted inventory includes every observed object.
        const complete = !truncated && !hasErrors && !hasExcludedPaths;
        summary.push({
          mount: m.path,
          type: m.type,
          sourceKind: "vault-kv",
          found: items.length,
          truncated,
          hasErrors,
          permissionDenied: Boolean(permissionDenied),
          complete,
          ...(complete ? { vaultCleanupVerified: true } : {}),
          ...(hasCategoryFilter ? { vaultCleanupExcludedByFilter: true } : {}),
          ...(metadataOnly ? { kvMetadataOnly: true } : {}),
          ...(hasExcludedPaths ? { hasExcludedPaths: true } : {}),
          dimensions: {
            mount: m.path,
            pathPrefix: mountPathPrefix || null,
            vaultPathPrefixMountRelative: true,
            categories: categorySet ? [...categorySet].sort() : null,
          },
        });
        logger.info("Vault KV mount scan completed", {
          mount: m.path,
          itemsFound: items.length,
          truncated,
          hasErrors,
          permissionDenied: Boolean(permissionDenied),
        });
      } catch (e) {
        if (isVaultAuthError(e)) throw e;
        logger.warn("Vault KV mount scan failed", {
          mount: m.path,
          error: e.message,
          status: e.status,
        });
        summary.push({
          mount: m.path,
          type: m.type,
          sourceKind: "vault-kv",
          error: e.message,
          permissionDenied: e.status === 403,
          complete: false,
          ...(metadataOnly ? { kvMetadataOnly: true } : {}),
        });
      }
    } else if (m.type === "pki") {
      try {
        logger.debug("Scanning Vault PKI mount", { mount: m.path });
        const {
          items: rawItems,
          truncated,
          hasErrors,
          permissionDenied,
        } = await scanPki({
          address,
          session,
          mount: m,
          maxItems: maxItemsPerMount,
        });
        const items = rawItems.filter(keepByCategory);
        results.push(...items);
        const complete = !truncated && !hasErrors;
        summary.push({
          mount: m.path,
          type: m.type,
          sourceKind: "vault-pki",
          found: items.length,
          truncated,
          hasErrors,
          permissionDenied: Boolean(permissionDenied),
          complete,
          ...(complete ? { vaultCleanupVerified: true } : {}),
          ...(hasCategoryFilter ? { vaultCleanupExcludedByFilter: true } : {}),
          dimensions: {
            mount: m.path,
            categories: categorySet ? [...categorySet].sort() : null,
          },
        });
        logger.info("Vault PKI mount scan completed", {
          mount: m.path,
          itemsFound: items.length,
          truncated,
          hasErrors,
          permissionDenied: Boolean(permissionDenied),
        });
      } catch (e) {
        if (isVaultAuthError(e)) throw e;
        logger.warn("Vault PKI mount scan failed", {
          mount: m.path,
          error: e.message,
          status: e.status,
        });
        summary.push({
          mount: m.path,
          type: m.type,
          sourceKind: "vault-pki",
          error: e.message,
          permissionDenied: e.status === 403,
          complete: false,
        });
      }
    }
  }

  const kvIdentities = new Set();
  for (const item of results) {
    if (item.sourceKind !== "vault-kv") continue;
    if (kvIdentities.has(item.sourceObjectId)) {
      throw new Error("Vault KV returned duplicate item identities. Check the selected mounts and scan again.");
    }
    kvIdentities.add(item.sourceObjectId);
  }

  logger.info("Vault scan completed", {
    totalItemsFound: results.length,
    mountsScanned: toScan.length,
    address: maskVaultAddress(address),
  });

  return { items: results, summary, mounts, ...(metadataOnly ? { kvMetadata: { mode: include.kvMetadata.mode } } : {}) };
}

module.exports = {
  VAULT_ASSET_CATEGORIES,
  scanVault,
  listMounts,
};

// Test-only exports for unit coverage of parsing helpers
if (process.env.NODE_ENV === "test") {
  module.exports._test = {
    vaultRequest,
    createVaultAuthSession,
    parseCertificateFromUnknown,
    parseCertificatePemForDatesAndNames,
    isBase64Like,
    discoverExpiryFromObject,
    inferKindFromData,
    buildKvSecretItems,
    resolveCertName,
    extractCommonName,
  };
}
