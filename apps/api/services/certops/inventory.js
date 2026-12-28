"use strict";


const { pool } = require("../../db/database");
const {
  CERTOPS_CERTIFICATE_PARSE_FAILED,
  PRIVATE_KEY_MATERIAL_REJECTED,
  parsePublicCertificateMaterial,
} = require("./parser");
const { containsPrivateKeyMaterial, containsGenericSecretMaterial } = require("../../utils/secretMaterial");
const { resolveListSort } = require("./listSorting");
const {
  classifyCertificateSecurity,
  observedRevocationPrioritySql,
  retainObservedRevocationOnUnverifiedGoodSql,
  retainedRevocationWithLatestPolicySql,
} = require("./certificateSecurity");
const { publicObservedRevocation } = require("./observedRevocationDiagnostics");
const {
  CERT_RENEWAL_FAILED_ALERT_PREFIX,
  RETIRED_CERT_UNSENT_ALERT_STATUSES,
  TOKEN_EXPIRY_ALERT_PREFIX,
} = require("../../src/shared/retiredCertificateAlerts");
const {
  loadAssignedGroupIds,
  replaceAssetContactGroups,
} = require("../../src/shared/replaceAssetContactGroups");
const {
  getWebhookNames,
  unionContactIds,
} = require("../../src/shared/contactGroups");

const CERTOPS_CERTIFICATE_NOT_FOUND = "CERTOPS_CERTIFICATE_NOT_FOUND";
const CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID =
  "CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID";
const CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID =
  "CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID";
const CERTOPS_KEY_MODE_INVALID = "CERTOPS_KEY_MODE_INVALID";

const ALLOWED_KEY_MODES = new Set([
  "agent-local",
  "proxy-agent-local",
  "cert-manager-managed",
  "appliance-managed",
  "hsm-managed",
  "vault-managed",
  "os-store-managed",
  "external-unknown",
]);
const CERTOPS_CERTIFICATE_STATUS_INVALID = "CERTOPS_CERTIFICATE_STATUS_INVALID";
const CERTOPS_CERTIFICATE_SOURCE_INVALID = "CERTOPS_CERTIFICATE_SOURCE_INVALID";
const CERTOPS_CERTIFICATE_FILTER_INVALID = "CERTOPS_CERTIFICATE_FILTER_INVALID";

// Mirrors managed_certificates_status_check and managed_certificates_source_check.
// A value outside the constraint can never match a row, so it is rejected rather
// than answered with an empty page that reads like a real result.
const MANAGED_CERTIFICATE_STATUSES = new Set([
  "discovered",
  "provisioning",
  "active",
  "renewing",
  "expiring",
  "expired",
  "revoked",
  "decommissioned",
]);
const MANAGED_CERTIFICATE_SOURCES = new Set([
  "manual",
  "api",
  "import",
  "domain_checker",
  "endpoint_monitor",
  "integration",
  "auto_sync",
  "cert_manager",
  "agent_filesystem",
  "agent_windows",
  "agent_issuance",
]);
const AUTO_RENEW_DISABLED_PROFILE_STATUS_SQL_LIST = "'disabled', 'archived'";
const AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST = "'agent-local', 'proxy-agent-local'";
const CERTOPS_KEY_REFERENCE_INVALID = "CERTOPS_KEY_REFERENCE_INVALID";
const KEY_REFERENCE_MAX_LENGTH = 256;
const RETIRE_REASON_MAX_LENGTH = 512;
const PEM_MARKER_PATTERN = /-----\s*(?:BEGIN|END)\b/i;
const SECRET_ASSIGNMENT_PATTERN =
  /\b(?:password|secret|token|credential|private_key|privatekey|key_material)\s*=/i;
const CONTROL_CHARACTER_PATTERN = /[\u0000-\u001f\u007f]/;
// C2 (zero-custody): keyReference is a material-locality pointer, not free
// text -- it answers which execution plane holds the key, never where to
// open it. A bare credential (GitHub PAT, AWS access key, Slack token, JWT,
// high-entropy password) has none of these scheme prefixes, so allow-listing
// them rejects most bare-credential shapes outright without needing the
// secret detector at all. Every prefix here is evidenced elsewhere in this
// codebase: `file://` and `k8s:` are emitted by the shipped agent/controller
// observation writers (agentObservations.js, controllerProvisioning.js,
// controllerObservations.js); `vault:`, `hsm:`, and `external-unknown:` are
// exercised by tests/integration/certops-inventory.test.js; `pkcs11:` is the
// URI format the import UI documents (ImportCertificateForm.jsx).
const KEY_REFERENCE_ALLOWED_SCHEME_PREFIXES = Object.freeze([
  "file://",
  "k8s:",
  "vault:",
  "hsm:",
  "external-unknown:",
  "pkcs11:",
  // winstore:// names the OS-store custody location an agent_windows
  // observation resolved (LocalMachine/My/<thumbprint> etc), not key
  // material; pairs with keyMode 'os-store-managed' (ADR-0012 decision 9).
  "winstore://",
]);

// RFC 7512 PKCS#11 URI attribute keys. All of them are structural
// identifiers (a token label, a slot number, an object label, a module
// path...) and none of them ever carries the key material itself. This
// allow-list intentionally omits `pin-value`: RFC 7512 defines that query
// attribute as an inline PIN, which is exactly the kind of secret this
// validator must keep rejecting even inside an otherwise well-formed URI.
const PKCS11_URI_SAFE_ATTRIBUTE_KEYS = new Set([
  "token",
  "manufacturer",
  "serial",
  "model",
  "library-manufacturer",
  "library-description",
  "library-version",
  "object",
  "type",
  "id",
  "slot-id",
  "slot-manufacturer",
  "slot-description",
  "module-name",
  "module-path",
  "pin-source",
]);

/**
 * True if `value` is a `pkcs11:` URI built exclusively from RFC 7512
 * attribute keys that never carry secret material. Used to exempt the
 * generic secret-assignment checks from firing on the URI's own structural
 * syntax (its `token=<label>` attribute textually matches a "token
 * assignment," but the label is not a credential).
 * @param {string} value
 * @returns {boolean}
 */
function isSafePkcs11Uri(value) {
  const body = value.slice("pkcs11:".length);
  const [pathPart, queryPart] = body.split("?");
  const segments = [
    ...(pathPart ? pathPart.split(";") : []),
    ...(queryPart ? queryPart.split("&") : []),
  ];
  let sawAttribute = false;
  for (const segment of segments) {
    if (!segment) continue;
    const separatorIndex = segment.indexOf("=");
    if (separatorIndex <= 0) return false;
    const key = segment.slice(0, separatorIndex).toLowerCase();
    if (!PKCS11_URI_SAFE_ATTRIBUTE_KEYS.has(key)) return false;
    sawAttribute = true;
  }
  return sawAttribute;
}
const RETIRE_STATUSES = new Set(["revoked", "decommissioned"]);
const RETIRE_STATUS_SQL_LIST = "'revoked', 'decommissioned'";

function isRetiredCertificateStatus(status) {
  return RETIRE_STATUSES.has(String(status || "").trim().toLowerCase());
}

function dateToIso(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function compactObject(value) {
  return Object.fromEntries(
    Object.entries(value).filter(([_key, item]) => item !== undefined),
  );
}

function chooseCertificateName(certificate, fallbackName) {
  const trimmedFallback =
    typeof fallbackName === "string" ? fallbackName.trim() : "";
  if (trimmedFallback) return trimmedFallback;
  return (
    certificate.commonName ||
    certificate.subjectAltNames?.[0] ||
    certificate.subject ||
    null
  );
}

function formatDateYmd(value) {
  const iso = dateToIso(value);
  return iso ? iso.slice(0, 10) : null;
}

function tokenNameFor(certificate, fallbackName) {
  const name = String(chooseCertificateName(certificate, fallbackName) || "Certificate")
    .trim()
    .slice(0, 255);
  return name.length >= 1 ? name : "Certificate";
}

function certificateDomainsFor(certificate) {
  const domains = [];
  if (Array.isArray(certificate.subjectAltNames)) {
    for (const value of certificate.subjectAltNames) {
      const domain = typeof value === "string" ? value.trim() : "";
      if (domain) domains.push(domain);
    }
  }
  const commonName =
    typeof certificate.commonName === "string" ? certificate.commonName.trim() : "";
  // Discovery may use an organization or fingerprint label when the certificate
  // has no name. That label can be displayed but never identifies a domain.
  if (commonName && certificate.commonNameIsDisplayLabel !== true) domains.push(commonName);
  return Array.from(new Set(domains));
}

function fingerprintSha256For(certificate) {
  return certificate.fingerprintSha256 || certificate.fingerprint256 || null;
}

function normalizeImportFingerprint(value) {
  if (!value) return null;
  const normalized = String(value).replace(/:/g, "").trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(normalized) ? normalized : null;
}

function fingerprintsFromCertificates(certificates) {
  if (!Array.isArray(certificates)) return [];
  return [
    ...new Set(
      certificates
        .map((certificate) =>
          normalizeImportFingerprint(fingerprintSha256For(certificate)),
        )
        .filter(Boolean),
    ),
  ];
}

async function acquireManagedCertificateImportLock(client, workspaceId, { skipLocked = false } = {}) {
  if (skipLocked) {
    const result = await client.query(
      `SELECT pg_try_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text)) AS locked`,
      [workspaceId],
    );
    return result.rows[0].locked;
  }
  await client.query(
    `SELECT pg_advisory_xact_lock(hashtext('certops_managed_cert_quota_' || $1::text))`,
    [workspaceId],
  );
}

async function countActiveManagedCertificatesWithClient(client, workspaceId) {
  const result = await client.query(
    `SELECT (COUNT(DISTINCT current_identity_id) +
             COUNT(*) FILTER (WHERE current_identity_id IS NULL))::int AS c
       FROM certops_management_periods
      WHERE workspace_id = $1 AND ended_at IS NULL`,
    [workspaceId],
  );
  return Number(result.rows[0]?.c || 0);
}

async function countQuotaConsumingNewFingerprints(client, workspaceId, fingerprints) {
  const unique = [...new Set(fingerprints.filter(Boolean))];
  if (unique.length === 0) return 0;

  const result = await client.query(
    `SELECT identity.fingerprint_sha256
       FROM certops_management_periods period
       JOIN certops_certificate_identities identity
         ON identity.id = period.current_identity_id
      WHERE period.workspace_id = $1 AND period.ended_at IS NULL
        AND identity.fingerprint_sha256 = ANY($2::text[])`,
    [workspaceId, unique],
  );
  const managed = new Set(result.rows.map((row) => row.fingerprint_sha256));

  let consuming = 0;
  for (const fingerprint of unique) {
    if (!managed.has(fingerprint)) {
      consuming += 1;
    }
  }
  return consuming;
}

function certOpsTokenNotes(certificate, domains, sourceLabel = "public PEM import") {
  const fingerprint = fingerprintSha256For(certificate) || "unknown";
  const domainText = domains.length ? ` Domains: ${domains.join(", ")}.` : "";
  return `Imported by CertOps ${sourceLabel}. Fingerprint: ${fingerprint}.${domainText}`;
}

function keyReferenceError() {
  const err = new Error("CertOps keyReference must be a non-secret reference");
  err.code = CERTOPS_KEY_REFERENCE_INVALID;
  return err;
}

// sourceRef is documented in the OpenAPI contract as an "opaque non-secret
// source reference" (packages/contracts/openapi/openapi.yaml), but unlike
// keyReference it has no scheme allow-list: it is free text describing where
// an observation came from (an import job id, a monitor URL, a
// cert-manager resource name...), not a material-locality pointer. It still
// gets persisted verbatim and echoed back in API responses, so the same
// content-based private-key and generic-secret checks that guard
// keyReference apply here too, just without the scheme requirement.
const SOURCE_REF_MAX_LENGTH = 512;
const CERTOPS_SOURCE_REF_INVALID = "CERTOPS_SOURCE_REF_INVALID";

function sourceRefError() {
  const err = new Error("CertOps sourceRef must be a non-secret reference");
  err.code = CERTOPS_SOURCE_REF_INVALID;
  return err;
}

function normalizeSourceRef(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw sourceRefError();

  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > SOURCE_REF_MAX_LENGTH) throw sourceRefError();
  if (containsPrivateKeyMaterial(trimmed)) throw sourceRefError();
  if (PEM_MARKER_PATTERN.test(trimmed)) throw sourceRefError();
  if (CONTROL_CHARACTER_PATTERN.test(trimmed)) throw sourceRefError();
  if (SECRET_ASSIGNMENT_PATTERN.test(trimmed)) throw sourceRefError();
  if (containsGenericSecretMaterial(trimmed)) throw sourceRefError();

  return trimmed;
}

function keyReferenceSchemePrefix(value) {
  return (
    KEY_REFERENCE_ALLOWED_SCHEME_PREFIXES.find((prefix) => value.startsWith(prefix)) ||
    null
  );
}

function normalizeKeyReference(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw keyReferenceError();

  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > KEY_REFERENCE_MAX_LENGTH) throw keyReferenceError();
  if (containsPrivateKeyMaterial(trimmed)) throw keyReferenceError();
  if (PEM_MARKER_PATTERN.test(trimmed)) throw keyReferenceError();
  if (CONTROL_CHARACTER_PATTERN.test(trimmed)) throw keyReferenceError();

  const schemePrefix = keyReferenceSchemePrefix(trimmed);
  if (!schemePrefix) throw keyReferenceError();

  // A well-formed `pkcs11:` URI textually contains `token=<label>` (RFC
  // 7512), which otherwise reads exactly like the "secret assignment" shape
  // both checks below exist to catch. Recognizing the URI structurally, and
  // requiring every one of its attributes to come from the safe RFC 7512 set
  // (never `pin-value`), lets a real PKCS#11 reference through without
  // weakening those checks for anything else.
  if (schemePrefix === "pkcs11:" && isSafePkcs11Uri(trimmed)) {
    return trimmed;
  }

  // Scheme-allowlisting and the generic-secret checks are not alternatives;
  // both apply, in that order. A value can be scheme-valid and still carry a
  // credential-shaped payload after the prefix (for example
  // "vault://pki/Authorization: Bearer <token>"), so both the narrow
  // assignment pattern and the full generic-secret detector run against the
  // portion after the scheme, without ever echoing the rejected value back.
  const remainder = trimmed.slice(schemePrefix.length);
  if (SECRET_ASSIGNMENT_PATTERN.test(remainder)) throw keyReferenceError();
  if (containsGenericSecretMaterial(remainder)) throw keyReferenceError();

  return trimmed;
}

function toInventoryRecord(row) {
  if (!row) return null;

  return {
    schemaVersion: 1,
    id: row.id,
    workspaceId: row.workspace_id,
    identityId: row.identity_id || null,
    lifecycleStatus: row.lifecycle_status || null,
    observedRevocation: publicObservedRevocation(row.observed_revocation),
    securityStatus: classifyCertificateSecurity({
      observedRevocation: row.observed_revocation,
      lifecycleStatus: row.lifecycle_status,
    }),
    tokenId: row.token_id,
    profileId: row.profile_id,
    status: row.status,
    source: row.source,
    sourceRef: row.source_ref,
    commonName: row.common_name,
    subjectAltNames: Array.isArray(row.subject_alt_names)
      ? row.subject_alt_names
      : [],
    issuer: row.issuer,
    serialNumber: row.serial_number,
    fingerprintSha256: row.fingerprint_sha256,
    spkiFingerprintSha256: row.spki_fingerprint_sha256,
    certificatePem: row.certificate_pem,
    publicKeyAlgorithm: row.public_key_algorithm,
    publicKeySize: row.public_key_size,
    signatureAlgorithm: row.signature_algorithm,
    notBefore: dateToIso(row.not_before),
    notAfter: dateToIso(row.not_after),
    keyMode: row.key_mode,
    keyReference: row.key_reference,
    // Populated for agent-issuance/agent-filesystem rows only (renewalAdoption.js);
    // used by the renewal-path resolver (renewalPath.js) to determine which
    // agent must be live for THIS certificate's configured renewal path,
    // rather than any agent that has ever merely observed it.
    deployedAgentId: row.deployed_agent_id || null,
    // Manager-only field: the routes that serve this projection to a viewer
    // (the list and single-certificate GET) redact it before responding,
    // since a deployment filesystem path is host reconnaissance, the same
    // reasoning that gates the renewal-profile routes (see routes/certops.js
    // near requireCertOpsWriteRole). Routes already restricted to managers
    // pass it through untouched.
    deployedCertPath: row.deployed_cert_path || null,
    reconciliationReason: row.reconciliation_reason ?? null,
    createdAt: dateToIso(row.created_at),
    updatedAt: dateToIso(row.updated_at),
  };
}

function toInstanceRecord(row) {
  if (!row) return null;

  return {
    id: row.id,
    workspaceId: row.workspace_id,
    managedCertificateId: row.managed_certificate_id,
    targetId: row.target_id,
    domainMonitorId: row.domain_monitor_id,
    tokenId: row.token_id,
    status: row.status,
    source: row.source,
    sourceRef: row.source_ref,
    locationKind: row.location_kind,
    responsibleAgentId: agentIdFromTargetSourceRef(row.source, row.source_ref),
    observedFingerprintSha256: row.observed_fingerprint_sha256,
    observedSerialNumber: row.observed_serial_number,
    observedSubject: row.observed_subject,
    observedIssuer: row.observed_issuer,
    observedNotBefore: dateToIso(row.observed_not_before),
    observedNotAfter: dateToIso(row.observed_not_after),
    deploymentReference: row.deployment_reference,
    observedAt: dateToIso(row.observed_at),
    observedRevocation: publicObservedRevocation(row.public_metadata?.observedRevocation),
    createdAt: dateToIso(row.created_at),
    updatedAt: dateToIso(row.updated_at),
    // Present only when the query joined certificate_targets (both list
    // functions below do). Null rather than omitted when there is genuinely
    // no target row, so the UI can distinguish "not joined" (undefined,
    // shouldn't happen in practice) from "target was deleted" (null).
    target: row.target_name !== undefined
      ? {
        id: row.target_id,
        name: row.target_name,
        targetType: row.target_target_type,
        hostname: row.target_hostname,
        locationKind: row.target_location_kind,
        deploymentReference: row.target_deployment_reference,
      }
      : undefined,
  };
}

function normalizeLimit(value) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return 50;
  return Math.max(1, Math.min(100, parsed));
}

function normalizeOffset(value) {
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return 0;
  return Math.max(0, parsed);
}

function normalizeCertificateStatusFilter(value) {
  if (value === undefined || value === null || value === "") return null;
  const trimmed = String(value).trim();
  if (MANAGED_CERTIFICATE_STATUSES.has(trimmed)) return trimmed;
  throw certOpsValidationError(
    "Invalid certificate status filter",
    CERTOPS_CERTIFICATE_STATUS_INVALID,
  );
}

function normalizeCertificateSourceFilter(value) {
  if (value === undefined || value === null || value === "") return null;
  const trimmed = String(value).trim();
  if (MANAGED_CERTIFICATE_SOURCES.has(trimmed)) return trimmed;
  throw certOpsValidationError(
    "Invalid certificate source filter",
    CERTOPS_CERTIFICATE_SOURCE_INVALID,
  );
}

function normalizeCertificateFlagFilter(value, field) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value === "boolean") return value;
  const trimmed = String(value).trim().toLowerCase();
  if (trimmed === "true" || trimmed === "1") return true;
  if (trimmed === "false" || trimmed === "0") return false;
  throw certOpsValidationError(
    `Invalid certificate filter value for ${field}`,
    CERTOPS_CERTIFICATE_FILTER_INVALID,
  );
}

/**
 * SQL predicate set shared by the page query and its count, so a filtered page
 * can never advertise a total taken over a different population.
 *
 * The three renewal predicates are deliberately separate facts rather than one
 * "will not renew" filter: a certificate whose profile fails validation renews
 * no more than these do, but that case lives in a JavaScript validator over the
 * profile body and has no SQL expression, so a combined filter would claim a
 * completeness it cannot deliver.
 */
function managedCertificateFilterSql(filters = {}) {
  const params = [filters.workspaceId];
  const conditions = ["mc.workspace_id = $1"];

  const status = normalizeCertificateStatusFilter(filters.status);
  if (status) {
    params.push(status);
    conditions.push(`${MANAGED_CERTIFICATE_STATUS_SQL} = $${params.length}`);
  }

  const source = normalizeCertificateSourceFilter(filters.source);
  if (source) {
    params.push(source);
    conditions.push(`mc.source = $${params.length}`);
  }

  const noProfile = normalizeCertificateFlagFilter(
    filters.noRenewalProfile,
    "noRenewalProfile",
  );
  if (noProfile === true) conditions.push("mc.profile_id IS NULL");
  if (noProfile === false) conditions.push("mc.profile_id IS NOT NULL");

  const renewalDisabled = normalizeCertificateFlagFilter(
    filters.renewalDisabled,
    "renewalDisabled",
  );
  if (renewalDisabled === true) {
    conditions.push(
      `cp.status IN (${AUTO_RENEW_DISABLED_PROFILE_STATUS_SQL_LIST})`,
    );
  }
  if (renewalDisabled === false) {
    // COALESCE keeps the complement two-valued: a certificate with no profile
    // has not had renewal switched off, so it belongs on this side of the split
    // rather than being dropped by a NULL comparison.
    conditions.push(
      `COALESCE(cp.status, '') NOT IN (${AUTO_RENEW_DISABLED_PROFILE_STATUS_SQL_LIST})`,
    );
  }

  const keyNotAgentDeployable = normalizeCertificateFlagFilter(
    filters.keyNotAgentDeployable,
    "keyNotAgentDeployable",
  );
  if (keyNotAgentDeployable === true) {
    // A NULL key_mode is not agent-deployable either: nothing has claimed the
    // key, so no agent can renew it.
    conditions.push(
      `COALESCE(mc.key_mode, '') NOT IN (${AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST})`,
    );
  }
  if (keyNotAgentDeployable === false) {
    conditions.push(
      `mc.key_mode IN (${AGENT_DEPLOYABLE_KEY_MODE_SQL_LIST})`,
    );
  }

  // Retired (revoked/decommissioned) certificates are excluded only when a
  // caller opts in: the inventory index that backs the token-detail panel
  // wants every row (a retired certificate's page must still resolve), so the
  // default with no filter at all stays "everything". The Certificates tab
  // is the one caller that passes this explicitly, defaulted to true, since
  // an operator's daily view should not be dominated by dead certificates.
  const excludeRetired = normalizeCertificateFlagFilter(
    filters.excludeRetired,
    "excludeRetired",
  );
  if (excludeRetired === true) {
    conditions.push(`${MANAGED_CERTIFICATE_STATUS_SQL} NOT IN (${RETIRE_STATUS_SQL_LIST})`);
  }

  return { where: conditions.join("\n        AND "), params };
}

function certOpsValidationError(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function privateKeyMaterialError() {
  return certOpsValidationError(
    "Private key material is not accepted in CertOps requests",
    PRIVATE_KEY_MATERIAL_REJECTED,
  );
}

function normalizeRetireStatus(value) {
  if (typeof value !== "string") {
    throw certOpsValidationError(
      "Invalid certificate retire status",
      CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID,
    );
  }

  const trimmed = value.trim();
  if (RETIRE_STATUSES.has(trimmed)) return trimmed;

  throw certOpsValidationError(
    "Invalid certificate retire status",
    CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID,
  );
}

function retireReasonError() {
  return certOpsValidationError(
    "Invalid certificate retire reason",
    CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID,
  );
}

function normalizeRetireReason(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw retireReasonError();

  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > RETIRE_REASON_MAX_LENGTH) throw retireReasonError();
  if (containsPrivateKeyMaterial(trimmed)) throw privateKeyMaterialError();
  if (PEM_MARKER_PATTERN.test(trimmed)) throw retireReasonError();
  if (SECRET_ASSIGNMENT_PATTERN.test(trimmed)) throw retireReasonError();
  if (CONTROL_CHARACTER_PATTERN.test(trimmed)) throw retireReasonError();

  return trimmed;
}

function normalizeKeyMode(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw certOpsValidationError(
      "Invalid CertOps key mode",
      CERTOPS_KEY_MODE_INVALID,
    );
  }

  const trimmed = value.trim();
  if (!trimmed) return null;
  if (ALLOWED_KEY_MODES.has(trimmed)) return trimmed;

  throw certOpsValidationError(
    "Invalid CertOps key mode",
    CERTOPS_KEY_MODE_INVALID,
  );
}

function publicMetadataFor(certificate, options, chainIndex) {
  return compactObject({
    parser: "certops-public-certificate-parser",
    chainIndex,
    subject: certificate.subject || null,
    subjectAltName: certificate.subjectAltName || null,
    fingerprint512: certificate.fingerprint512 || null,
    publicKeyMetadata: certificate.publicKeyMetadata || null,
    signatureAlgorithmOid: certificate.signatureAlgorithmOid || null,
    requestSource: options.source || null,
    controllerObservation:
      options.controllerObservationMetadata &&
      typeof options.controllerObservationMetadata === "object"
        ? options.controllerObservationMetadata
        : null,
    controllerProvisioning:
      options.controllerProvisioningMetadata &&
      typeof options.controllerProvisioningMetadata === "object"
        ? options.controllerProvisioningMetadata
        : null,
  });
}

async function existingManagedCertificateForToken(client, certificate, options) {
  const fingerprintSha256 = fingerprintSha256For(certificate);
  if (!fingerprintSha256) return null;
  const result = await client.query(
    `SELECT id, token_id
       FROM managed_certificates
      WHERE workspace_id = $1
        AND fingerprint_sha256 = $2
      LIMIT 1`,
    [options.workspaceId, fingerprintSha256],
  );
  return result.rows[0] || null;
}

/**
 * Look up an existing managed_certificate row by its stable (source,
 * source_ref) identity rather than fingerprint. Used by discovery sources
 * (e.g. agent filesystem) whose source_ref is stable across a certificate
 * rotation at the same location, so a rotated fingerprint still resolves to
 * the same already-linked token instead of minting a new one each time.
 */
async function findManagedCertificateBySourceRef(client, { workspaceId, source, sourceRef }) {
  if (!sourceRef) return null;
  const result = await client.query(
    `SELECT id, token_id, fingerprint_sha256, subject, subject_alt_names,
            public_metadata #>> '{controllerObservation,targetHost}' AS discovery_observed_host
       FROM managed_certificates
      WHERE workspace_id = $1
        AND source = $2
        AND source_ref = $3
      LIMIT 1`,
    [workspaceId, source, sourceRef],
  );
  return result.rows[0] || null;
}

// Only replace the old generated label on the observed fingerprint.
async function refreshDiscoveryIdentityLabel(client, observation, publicName) {
  await client.query(
    `UPDATE certops_certificate_identities i SET common_name = $4
      WHERE i.id IN (
        SELECT candidate.id FROM certops_certificate_identities candidate
         WHERE candidate.workspace_id = $1 AND candidate.fingerprint_sha256 = $2
           AND candidate.common_name = $3
         FOR NO KEY UPDATE SKIP LOCKED
      )`,
    [observation.workspaceId, observation.fingerprintSha256, observation.targetHost, publicName],
  );
}

async function refreshDiscoveryTokenLabel(client, record, host, sourceLabel) {
  const notePrefix = "Imported by CertOps " + sourceLabel + ". Fingerprint: ";
  const noteSuffix = ". Domains: " + host + ".";
  const generatedNote = "left(t.notes, length($5)) = $5 AND right(t.notes, length($6)) = $6 AND substring(t.notes FROM length($5) + 1 FOR 64) ~ '^[a-f0-9]{64}$' AND length(t.notes) = length($5) + 64 + length($6)";
  await client.query(
    `UPDATE tokens t
        SET name = CASE WHEN t.name = $3::text THEN $4 ELSE t.name END,
            location = CASE WHEN t.location = $3::text THEN NULL ELSE t.location END,
            notes = CASE WHEN (${generatedNote}) THEN $7 ELSE t.notes END,
            domains = CASE WHEN t.domains = ARRAY[$3::text]
                           THEN ARRAY[]::text[] ELSE t.domains END
      WHERE t.workspace_id = $1 AND t.id = $2 AND t.type = 'ssl_cert'
        AND t.user_id IS NULL AND t.created_by IS NULL
        AND (t.name = $3::text OR t.location = $3::text OR (${generatedNote}))
        AND NOT EXISTS (
          SELECT 1 FROM managed_certificates other
           WHERE other.workspace_id = t.workspace_id AND other.token_id = t.id AND other.id <> $8
        )`,
    [record.workspaceId, record.tokenId, host, tokenNameFor(record), notePrefix,
      noteSuffix, certOpsTokenNotes(record, [], sourceLabel), record.id],
  );
}

// Correlation key recorded at issuance (and by filesystem discovery) so a
// later agent_filesystem scan of the same path reuses the issuance row
// instead of minting a parallel identity under a different (source, source_ref).
async function findManagedCertificateByDeployedPath(
  client,
  { workspaceId, deployedAgentId, deployedCertPath },
) {
  const certPath =
    typeof deployedCertPath === "string" ? deployedCertPath.trim() : "";
  if (!workspaceId || !deployedAgentId || !certPath) return null;
  const result = await client.query(
    `SELECT id, token_id
       FROM managed_certificates
      WHERE workspace_id = $1
        AND deployed_agent_id = $2
        AND deployed_cert_path = $3
      LIMIT 1`,
    [workspaceId, deployedAgentId, certPath],
  );
  return result.rows[0] || null;
}

async function existingCertOpsToken(client, certificate, options, domains) {
  const fingerprintSha256 = fingerprintSha256For(certificate);
  if (fingerprintSha256) {
    const byFingerprint = await client.query(
      `SELECT id
         FROM tokens
        WHERE workspace_id = $1
          AND type = 'ssl_cert'
          AND notes ILIKE $2
        ORDER BY imported_at DESC NULLS LAST, created_at DESC, id DESC
        LIMIT 1`,
      [
        options.workspaceId,
        `%Imported by CertOps public PEM import. Fingerprint: ${fingerprintSha256}.%`,
      ],
    );
    if (byFingerprint.rows[0]) return byFingerprint.rows[0];
  }

  const expiration = formatDateYmd(certificate.notAfter || certificate.validTo);
  if (!expiration || domains.length === 0) return null;
  const byShape = await client.query(
    `SELECT id
       FROM tokens
      WHERE workspace_id = $1
        AND type = 'ssl_cert'
        AND expiration = $2
        AND COALESCE(issuer, '') = COALESCE($3, '')
        AND domains && $4::text[]
      ORDER BY imported_at DESC NULLS LAST, created_at DESC, id DESC
      LIMIT 1`,
    [options.workspaceId, expiration, certificate.issuer || null, domains],
  );
  return byShape.rows[0] || null;
}

/**
 * Groups that still have somebody to alert: a contact of the workspace with an
 * address for its channel, or a webhook of the workspace. Alerting switches such
 * as email_alerts_enabled are the operator's choice, so they play no part here.
 */
async function groupsWithRecipient(client, { workspaceId, groups, webhooks }) {
  const contactIds = [
    ...unionContactIds(groups, "email_contact_ids"),
    ...unionContactIds(groups, "whatsapp_contact_ids"),
  ].map((id) => String(id).toLowerCase());
  const contacts =
    contactIds.length > 0
      ? await client.query(
          `SELECT id::text AS id,
                  COALESCE(BTRIM(details->>'email'), '') <> '' AS email,
                  COALESCE(BTRIM(phone_e164), '') <> '' AS whatsapp
             FROM workspace_contacts
            WHERE workspace_id = $1 AND id::text = ANY($2::text[])`,
          [workspaceId, contactIds],
        )
      : { rows: [] };
  const idsWith = (channel) =>
    new Set(contacts.rows.filter((row) => row[channel]).map((row) => row.id));
  const emailIds = idsWith("email");
  const whatsappIds = idsWith("whatsapp");
  const webhookNames = new Set(
    (Array.isArray(webhooks) ? webhooks : [])
      .map((webhook) => String(webhook?.name || "").trim())
      .filter(Boolean),
  );
  const listed = (ids, known) =>
    Array.isArray(ids) && ids.some((id) => known.has(String(id).toLowerCase()));
  return groups.filter(
    (group) =>
      listed(group.email_contact_ids, emailIds) ||
      listed(group.whatsapp_contact_ids, whatsappIds) ||
      getWebhookNames(group).some((name) => webhookNames.has(name)),
  );
}

/**
 * Contact groups a token takes from the agent that first reported its
 * certificate. Membership is read from the database for the authenticated agent
 * row, never from the observation. Groups that were deleted from the workspace,
 * or that have no recipient left, are left out: with one of them the certificate
 * would alert nobody. An empty result means the workspace default.
 *
 * Contact groups are JSONB entries without a foreign key. The share lock makes a
 * concurrent settings change wait for this transaction, so its cleanup of
 * deleted groups also sees the memberships written here.
 */
async function contactGroupIdsFromAgent(client, { workspaceId, agentRowId }) {
  const assignedIds = await loadAssignedGroupIds({
    client,
    kind: "agent",
    assetId: agentRowId,
    workspaceId,
  });
  if (assignedIds.length === 0) return [];

  const settings = await client.query(
    "SELECT contact_groups, webhook_urls FROM workspace_settings WHERE workspace_id = $1 FOR SHARE",
    [workspaceId],
  );
  const groups = settings.rows[0]?.contact_groups;
  const usable = await groupsWithRecipient(client, {
    workspaceId,
    groups: (Array.isArray(groups) ? groups : []).filter(
      (group) => group?.id != null && assignedIds.includes(String(group.id)),
    ),
    webhooks: settings.rows[0]?.webhook_urls,
  });
  const usableIds = new Set(usable.map((group) => String(group.id)));
  return assignedIds.filter((id) => usableIds.has(id));
}

async function ensureManagedCertificateToken(
  client,
  certificate,
  options,
  existingManagedCertificate = null,
) {
  if (!options.forceNewToken && options.tokenId) return options.tokenId;
  // Discovery has already resolved this source inside its workspace. Reusing
  // its linked token allocates nothing; unchanged or stopped-source captures
  // must remain writable while another transaction holds quota admission.
  if (!options.forceNewToken && existingManagedCertificate?.token_id) return existingManagedCertificate.token_id;

  // Allocation must share the inventory admission lock: two concurrent
  // imports otherwise both find no token, insert separate tokens, and only
  // later converge on the same unique managed-certificate row. Reuse the
  // existing workspace lock so CSR, reconciliation and quota paths retain
  // the same lock ordering instead of introducing an inverse lock pair.
  await acquireManagedCertificateImportLock(client, options.workspaceId);

  const existing = options.forceNewToken ? null :
    existingManagedCertificate ||
    (await existingManagedCertificateForToken(client, certificate, options));
  if (existing?.token_id) return existing.token_id;

  const domains = certificateDomainsFor(certificate);
  const existingToken = options.forceNewToken ? null : await existingCertOpsToken(
    client,
    certificate,
    options,
    domains,
  );
  if (existingToken?.id) return existingToken.id;

  const expiration = formatDateYmd(certificate.notAfter || certificate.validTo);
  if (!expiration) {
    throw certOpsValidationError(
      "Certificate expiration is required",
      CERTOPS_CERTIFICATE_PARSE_FAILED,
    );
  }

  const token = await client.query(
    `INSERT INTO tokens
       (user_id, workspace_id, created_by, name, expiration, type, category,
        issuer, serial_number, subject, domains, location, notes, imported_at)
     VALUES ($1, $2, $3, $4, $5, 'ssl_cert', 'cert',
             $6, $7, $8, $9::text[], $10, $11, NOW())
     RETURNING id`,
    [
      options.createdBy || null,
      options.workspaceId,
      options.createdBy || null,
      tokenNameFor(certificate, options.name),
      expiration,
      certificate.issuer || null,
      certificate.serialNumber || null,
      certificate.subject || null,
      domains,
      domains[0] || null,
      certOpsTokenNotes(certificate, domains, options.tokenNotesSourceLabel),
    ],
  );
  const tokenId = token.rows[0].id;
  if (options.workspaceId) {
    // Only a token inserted here takes the agent's groups. Every reuse path
    // above returned earlier and keeps the routing already on the token.
    const contactGroupIds = options.contactGroupsFromAgentRowId
      ? await contactGroupIdsFromAgent(client, {
          workspaceId: options.workspaceId,
          agentRowId: options.contactGroupsFromAgentRowId,
        })
      : [];
    await replaceAssetContactGroups({
      client,
      kind: "token",
      assetId: tokenId,
      workspaceId: options.workspaceId,
      ids: contactGroupIds,
    });
  }
  return tokenId;
}

async function syncAcceptedCertificateToken(client, row, submittedCertificate) {
  const record = toInventoryRecord(row);
  if (record?.tokenId && record.fingerprintSha256 && record.notAfter &&
      !isRetiredCertificateStatus(record.status)) {
    // Use the returned row: observation-ordering triggers may keep the prior
    // material instead of accepting a delayed observation.
    await updateCertificateTokenFacts({
      client,
      workspaceId: record.workspaceId,
      tokenId: record.tokenId,
      certificate: {
        ...record,
        subject: row.subject,
        commonNameIsDisplayLabel: submittedCertificate.commonNameIsDisplayLabel === true &&
          fingerprintSha256For(submittedCertificate) === record.fingerprintSha256,
      },
    });
  }
  return record;
}

async function upsertManagedCertificate(client, certificate, options, chainIndex) {
  const keyReference = normalizeKeyReference(options.keyReference);
  const params = [
    options.workspaceId,
    options.tokenId || null,
    options.status || "discovered",
    options.source || "import",
    normalizeSourceRef(options.sourceRef),
    chooseCertificateName(certificate, options.name),
    certificate.commonName || null,
    certificate.subjectAltNames || [],
    certificate.issuer || null,
    certificate.subject || null,
    certificate.serialNumber || null,
    certificate.certificatePem || null,
    certificate.fingerprintSha256 || certificate.fingerprint256 || null,
    certificate.spkiFingerprintSha256 || null,
    certificate.publicKeyAlgorithm || null,
    certificate.publicKeySize || null,
    certificate.signatureAlgorithm || null,
    certificate.notBefore || certificate.validFrom || null,
    certificate.notAfter || certificate.validTo || null,
    options.keyMode || null,
    keyReference,
    JSON.stringify(publicMetadataFor(certificate, options, chainIndex)),
    options.createdBy || null,
  ];

  const result = await client.query(
    `INSERT INTO managed_certificates (
       workspace_id,
       token_id,
       status,
       source,
       source_ref,
       name,
       common_name,
       subject_alt_names,
       issuer,
       subject,
       serial_number,
       certificate_pem,
       fingerprint_sha256,
       spki_fingerprint_sha256,
       public_key_algorithm,
       public_key_size,
       signature_algorithm,
       not_before,
       not_after,
       key_mode,
       key_reference,
       public_metadata,
       created_by
     )
     VALUES (
       $1, $2, $3, $4, $5, $6, $7, $8::text[], $9, $10, $11, $12,
       $13, $14, $15, $16, $17, $18, $19, $20, $21, $22::jsonb, $23
     )
     ON CONFLICT (workspace_id, fingerprint_sha256)
       WHERE fingerprint_sha256 IS NOT NULL
         AND source NOT IN (
           'endpoint_monitor', 'domain_checker', 'cert_manager',
           'agent_filesystem', 'agent_issuance', 'agent_windows'
         )
     DO UPDATE SET
       token_id = COALESCE(EXCLUDED.token_id, managed_certificates.token_id),
       status = CASE
         WHEN managed_certificates.status IN (${RETIRE_STATUS_SQL_LIST})
         THEN managed_certificates.status
         ELSE EXCLUDED.status
       END,
       -- Import-scoped unique index: conflict only fires for import rows.
       -- Never overwrite monitor provenance if a non-import row somehow matched.
       source = CASE
         WHEN managed_certificates.source_ref IS NOT NULL
           AND managed_certificates.source <> 'import'
         THEN managed_certificates.source
         ELSE EXCLUDED.source
       END,
       source_ref = CASE
         WHEN managed_certificates.source_ref IS NOT NULL
           AND managed_certificates.source <> 'import'
         THEN managed_certificates.source_ref
         ELSE EXCLUDED.source_ref
       END,
       name = COALESCE(EXCLUDED.name, managed_certificates.name),
       common_name = EXCLUDED.common_name,
       subject_alt_names = EXCLUDED.subject_alt_names,
       issuer = EXCLUDED.issuer,
       subject = EXCLUDED.subject,
       serial_number = EXCLUDED.serial_number,
       certificate_pem = EXCLUDED.certificate_pem,
       spki_fingerprint_sha256 = EXCLUDED.spki_fingerprint_sha256,
       public_key_algorithm = EXCLUDED.public_key_algorithm,
       public_key_size = EXCLUDED.public_key_size,
       signature_algorithm = EXCLUDED.signature_algorithm,
       not_before = EXCLUDED.not_before,
       not_after = EXCLUDED.not_after,
       key_mode = COALESCE(EXCLUDED.key_mode, managed_certificates.key_mode),
       key_reference = COALESCE(EXCLUDED.key_reference, managed_certificates.key_reference),
       public_metadata = EXCLUDED.public_metadata,
       created_by = COALESCE(managed_certificates.created_by, EXCLUDED.created_by),
       updated_at = NOW()
     RETURNING *`,
    params,
  );

  return syncAcceptedCertificateToken(client, result.rows[0], certificate);
}

/**
 * Refresh an existing managed_certificate by id without changing its
 * (source, source_ref) identity. Used when a later observer (agent filesystem
 * discovery) finds a row that issuance already created at the same deployed
 * path. First observer keeps the identity; inserting a second row would hit
 * uq_managed_certificates_agent_deployed_path.
 */
async function refreshManagedCertificateById(
  client,
  certificate,
  options,
  chainIndex,
  certificateId,
) {
  const keyReference = normalizeKeyReference(options.keyReference);
  const deployedCertPath =
    typeof options.deployedCertPath === "string" && options.deployedCertPath.trim() !== ""
      ? options.deployedCertPath.trim()
      : null;
  const deployedAgentId = options.deployedAgentId || null;

  const result = await client.query(
    `UPDATE managed_certificates
        SET token_id = COALESCE($3, token_id),
            status = CASE
              WHEN managed_certificates.status IN (${RETIRE_STATUS_SQL_LIST})
              THEN managed_certificates.status
              -- A scan that finds an issued certificate again must not undo
              -- its activation: consumers accept only an active certificate.
              WHEN managed_certificates.source = 'agent_issuance'
                AND managed_certificates.status IN ('active', 'renewing', 'expiring')
                AND $4 = 'discovered'
              THEN managed_certificates.status
              ELSE $4
            END,
            name = COALESCE($5, name),
            common_name = $6,
            subject_alt_names = $7::text[],
            issuer = $8,
            subject = $9,
            serial_number = $10,
            certificate_pem = $11,
            fingerprint_sha256 = $12,
            spki_fingerprint_sha256 = $13,
            public_key_algorithm = $14,
            public_key_size = $15,
            signature_algorithm = $16,
            not_before = $17,
            not_after = $18,
            key_mode = COALESCE($19, key_mode),
            key_reference = COALESCE($20, key_reference),
            public_metadata = public_metadata || $21::jsonb,
            created_by = COALESCE(created_by, $22),
            deployed_cert_path = COALESCE($23, deployed_cert_path),
            deployed_agent_id = COALESCE($24::uuid, deployed_agent_id),
            identity_observed_at = COALESCE($25::timestamptz, clock_timestamp()),
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2
      RETURNING *`,
    [
      options.workspaceId,
      certificateId,
      options.tokenId || null,
      options.status || "discovered",
      chooseCertificateName(certificate, options.name),
      certificate.commonName || null,
      certificate.subjectAltNames || [],
      certificate.issuer || null,
      certificate.subject || null,
      certificate.serialNumber || null,
      certificate.certificatePem || null,
      certificate.fingerprintSha256 || certificate.fingerprint256 || null,
      certificate.spkiFingerprintSha256 || null,
      certificate.publicKeyAlgorithm || null,
      certificate.publicKeySize || null,
      certificate.signatureAlgorithm || null,
      certificate.notBefore || certificate.validFrom || null,
      certificate.notAfter || certificate.validTo || null,
      options.keyMode || null,
      keyReference,
      JSON.stringify(publicMetadataFor(certificate, options, chainIndex)),
      options.createdBy || null,
      deployedCertPath,
      deployedAgentId,
      options.observedAt || null,
    ],
  );
  if (!result.rows[0]) {
    throw certOpsValidationError(
      "Managed certificate not found",
      CERTOPS_CERTIFICATE_NOT_FOUND,
    );
  }
  return syncAcceptedCertificateToken(client, result.rows[0], certificate);
}

/**
 * Upsert a managed certificate keyed by source identity (workspace, source,
 * source_ref). This supports observers whose stable identity must not merge on
 * a shared public certificate fingerprint.
 */
async function upsertManagedCertificateByMonitorSource(
  client,
  certificate,
  options,
  chainIndex,
) {
  const sourceRef = normalizeSourceRef(options.sourceRef);
  if (!sourceRef) {
    throw new Error("sourceRef is required for monitor-source upsert");
  }

  if (options.reuseCertificateId) {
    return refreshManagedCertificateById(
      client,
      certificate,
      options,
      chainIndex,
      options.reuseCertificateId,
    );
  }

  const keyReference = normalizeKeyReference(options.keyReference);
  const deployedCertPath =
    typeof options.deployedCertPath === "string" && options.deployedCertPath.trim() !== ""
      ? options.deployedCertPath.trim()
      : null;
  const deployedAgentId = options.deployedAgentId || null;
  const params = [
    options.workspaceId,
    options.tokenId || null,
    options.status || "discovered",
    options.source || "endpoint_monitor",
    sourceRef,
    chooseCertificateName(certificate, options.name),
    certificate.commonName || null,
    certificate.subjectAltNames || [],
    certificate.issuer || null,
    certificate.subject || null,
    certificate.serialNumber || null,
    certificate.certificatePem || null,
    certificate.fingerprintSha256 || certificate.fingerprint256 || null,
    certificate.spkiFingerprintSha256 || null,
    certificate.publicKeyAlgorithm || null,
    certificate.publicKeySize || null,
    certificate.signatureAlgorithm || null,
    certificate.notBefore || certificate.validFrom || null,
    certificate.notAfter || certificate.validTo || null,
    options.keyMode || null,
    keyReference,
    JSON.stringify(publicMetadataFor(certificate, options, chainIndex)),
    options.createdBy || null,
    deployedCertPath,
    deployedAgentId,
    options.observedAt || null,
  ];

  const result = await client.query(
    `INSERT INTO managed_certificates (
       workspace_id,
       token_id,
       status,
       source,
       source_ref,
       name,
       common_name,
       subject_alt_names,
       issuer,
       subject,
       serial_number,
       certificate_pem,
       fingerprint_sha256,
       spki_fingerprint_sha256,
       public_key_algorithm,
       public_key_size,
       signature_algorithm,
       not_before,
       not_after,
       key_mode,
       key_reference,
       public_metadata,
       created_by,
       deployed_cert_path,
       deployed_agent_id,
       identity_observed_at
     )
     VALUES (
       $1, $2, $3, $4, $5, $6, $7, $8::text[], $9, $10, $11, $12,
       $13, $14, $15, $16, $17, $18, $19, $20, $21, $22::jsonb, $23,
       $24, $25::uuid, COALESCE($26::timestamptz, clock_timestamp())
     )
     ON CONFLICT (workspace_id, source, source_ref)
       WHERE source_ref IS NOT NULL
         AND source IN (
           'endpoint_monitor', 'domain_checker', 'cert_manager',
           'agent_filesystem', 'agent_issuance', 'agent_windows'
         )
     DO UPDATE SET
       token_id = COALESCE(EXCLUDED.token_id, managed_certificates.token_id),
       status = CASE
         WHEN managed_certificates.status IN (${RETIRE_STATUS_SQL_LIST})
         THEN managed_certificates.status
         ELSE EXCLUDED.status
       END,
       name = COALESCE(EXCLUDED.name, managed_certificates.name),
       common_name = EXCLUDED.common_name,
       subject_alt_names = EXCLUDED.subject_alt_names,
       issuer = EXCLUDED.issuer,
       subject = EXCLUDED.subject,
       serial_number = EXCLUDED.serial_number,
       certificate_pem = EXCLUDED.certificate_pem,
       fingerprint_sha256 = EXCLUDED.fingerprint_sha256,
       identity_observed_at = EXCLUDED.identity_observed_at,
       spki_fingerprint_sha256 = EXCLUDED.spki_fingerprint_sha256,
       public_key_algorithm = EXCLUDED.public_key_algorithm,
       public_key_size = EXCLUDED.public_key_size,
       signature_algorithm = EXCLUDED.signature_algorithm,
       not_before = EXCLUDED.not_before,
       not_after = EXCLUDED.not_after,
       key_mode = COALESCE(EXCLUDED.key_mode, managed_certificates.key_mode),
       key_reference = COALESCE(EXCLUDED.key_reference, managed_certificates.key_reference),
       public_metadata = EXCLUDED.public_metadata,
       created_by = COALESCE(managed_certificates.created_by, EXCLUDED.created_by),
       -- A rediscovery at a different path on the same source_ref identity is
       -- a real redeploy; a call that carries no path (endpoint/domain
       -- monitors, which never populate this) must not null out what an
       -- agent-filesystem scan previously recorded.
       deployed_cert_path = COALESCE(EXCLUDED.deployed_cert_path, managed_certificates.deployed_cert_path),
       deployed_agent_id = COALESCE(EXCLUDED.deployed_agent_id, managed_certificates.deployed_agent_id),
       updated_at = NOW()
     RETURNING *`,
    params,
  );

  return syncAcceptedCertificateToken(client, result.rows[0], certificate);
}

// Only these two sources are ever produced by the agent-observation pipeline
// (agentObservations.js); both have their own partial unique index on
// (workspace_id, source, source_ref) (see migrations 28 and 45). The
// conflict predicate below is chosen from this fixed allow-list, never from
// caller-supplied text, so interpolating it into the query string cannot
// become an injection surface.
const AGENT_TARGET_CONFLICT_SOURCES = new Set(["agent_filesystem", "agent_windows"]);

/**
 * Upsert an agent-observed discovery target (host, or host+location-kind for
 * non-filesystem locations) keyed by agent + host [+ location kind].
 * Mirrors cert-manager target upsert identity semantics. Covers both
 * filesystem discovery (source='agent_filesystem', target_type='agent-host',
 * the original B17 shape) and generalized Windows-store/IIS/http.sys
 * discovery (source='agent_windows'); see agentObservations.js for how each
 * locationKind maps to targetType/windowsStore/windowsSite/etc.
 */
async function upsertAgentFilesystemTarget(client, options) {
  const sourceRef = normalizeSourceRef(options.sourceRef);
  if (!sourceRef) {
    throw new Error("sourceRef is required for agent filesystem target upsert");
  }
  const source = AGENT_TARGET_CONFLICT_SOURCES.has(options.source)
    ? options.source
    : "agent_filesystem";
  const targetType = options.targetType || "agent-host";
  const locationKind = options.locationKind || "filesystem";
  // Postgres cannot parameterize a partial index's WHERE predicate, so this
  // conflict target must be a literal per source. Rather than interpolating
  // `source` into the SQL string (a real, if currently allow-listed, string-
  // building pattern this codebase otherwise avoids everywhere else), the two
  // values AGENT_TARGET_CONFLICT_SOURCES can ever produce get their own
  // static query text, selected by a plain `if`. A future third source would
  // fail loudly here (not silently fall through to string interpolation)
  // until a matching branch is added.
  const conflictQuery =
    source === "agent_windows"
      ? `INSERT INTO certificate_targets (
       workspace_id, name, target_type, status, source, source_ref,
       hostname, deployment_reference, location_kind,
       windows_store, windows_site, windows_port, windows_sni_host,
       public_metadata
     ) VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
     ON CONFLICT (workspace_id, source, source_ref)
       WHERE source = 'agent_windows' AND source_ref IS NOT NULL
     DO UPDATE SET
       name = EXCLUDED.name,
       target_type = EXCLUDED.target_type,
       status = 'active',
       hostname = EXCLUDED.hostname,
       deployment_reference = EXCLUDED.deployment_reference,
       location_kind = EXCLUDED.location_kind,
       windows_store = EXCLUDED.windows_store,
       windows_site = EXCLUDED.windows_site,
       windows_port = EXCLUDED.windows_port,
       windows_sni_host = EXCLUDED.windows_sni_host,
       public_metadata = EXCLUDED.public_metadata,
       updated_at = NOW()
     RETURNING *`
      : `INSERT INTO certificate_targets (
       workspace_id, name, target_type, status, source, source_ref,
       hostname, deployment_reference, location_kind,
       windows_store, windows_site, windows_port, windows_sni_host,
       public_metadata
     ) VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
     ON CONFLICT (workspace_id, source, source_ref)
       WHERE source = 'agent_filesystem' AND source_ref IS NOT NULL
     DO UPDATE SET
       name = EXCLUDED.name,
       target_type = EXCLUDED.target_type,
       status = 'active',
       hostname = EXCLUDED.hostname,
       deployment_reference = EXCLUDED.deployment_reference,
       location_kind = EXCLUDED.location_kind,
       windows_store = EXCLUDED.windows_store,
       windows_site = EXCLUDED.windows_site,
       windows_port = EXCLUDED.windows_port,
       windows_sni_host = EXCLUDED.windows_sni_host,
       public_metadata = EXCLUDED.public_metadata,
       updated_at = NOW()
     RETURNING *`;
  const result = await client.query(
    conflictQuery,
    [
      options.workspaceId,
      options.name || options.hostname || sourceRef,
      targetType,
      source,
      sourceRef,
      options.hostname || null,
      options.deploymentReference || null,
      locationKind,
      options.windowsStore || null,
      options.windowsSite || null,
      options.windowsPort || null,
      options.windowsSniHost || null,
      JSON.stringify(options.publicMetadata || {}),
    ],
  );
  return result.rows[0];
}

/**
 * Upsert an agent-observed certificate instance keyed by target + fingerprint.
 * `source`/`locationKind` default to the original filesystem-discovery
 * values for backward compatibility; Windows discovery passes
 * source='agent_windows' and the specific locationKind.
 */
async function upsertAgentFilesystemInstance(client, options) {
  if (!options.fingerprintSha256) return null;
  const source = AGENT_TARGET_CONFLICT_SOURCES.has(options.source)
    ? options.source
    : "agent_filesystem";
  const locationKind = options.locationKind || "filesystem";
  const result = await client.query(
    `INSERT INTO certificate_instances (
       workspace_id, managed_certificate_id, target_id, status, source, source_ref,
       observed_fingerprint_sha256, observed_serial_number, observed_subject,
       observed_issuer, observed_not_before, observed_not_after,
       deployment_reference, observed_at, location_kind, public_metadata
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16::jsonb)
     ON CONFLICT (workspace_id, target_id, managed_certificate_id, observed_fingerprint_sha256)
     DO UPDATE SET
       status = EXCLUDED.status, source = EXCLUDED.source, source_ref = EXCLUDED.source_ref,
       observed_serial_number = EXCLUDED.observed_serial_number,
       observed_subject = EXCLUDED.observed_subject, observed_issuer = EXCLUDED.observed_issuer,
       observed_not_before = EXCLUDED.observed_not_before, observed_not_after = EXCLUDED.observed_not_after,
       deployment_reference = EXCLUDED.deployment_reference, observed_at = EXCLUDED.observed_at,
       location_kind = EXCLUDED.location_kind,
       public_metadata = (EXCLUDED.public_metadata - 'observedRevocation') || CASE
         WHEN NOT (EXCLUDED.public_metadata ? 'observedRevocation')
           THEN CASE WHEN certificate_instances.public_metadata ? 'observedRevocation'
             THEN jsonb_build_object('observedRevocation', certificate_instances.public_metadata->'observedRevocation') ELSE '{}'::jsonb END
         WHEN ${retainObservedRevocationOnUnverifiedGoodSql(
           "certificate_instances.public_metadata->'observedRevocation'",
           "EXCLUDED.public_metadata->'observedRevocation'",
         )}
           THEN jsonb_build_object('observedRevocation', ${retainedRevocationWithLatestPolicySql(
             "certificate_instances.public_metadata->'observedRevocation'",
             "EXCLUDED.public_metadata->'observedRevocation'",
           )})
         WHEN certificate_instances.public_metadata ? 'observedRevocation'
          AND (
            ( certificate_instances.public_metadata->'observedRevocation' ? 'revision' AND EXCLUDED.public_metadata->'observedRevocation' ? 'revision'
              AND (certificate_instances.public_metadata->'observedRevocation'->>'revision')::numeric >= (EXCLUDED.public_metadata->'observedRevocation'->>'revision')::numeric
              AND EXCLUDED.public_metadata->'observedRevocation'->>'verdict' NOT IN ('disabled', 'not_configured', 'invalid_observation') )
            OR ( certificate_instances.public_metadata->'observedRevocation' ? 'revision' AND NOT (EXCLUDED.public_metadata->'observedRevocation' ? 'revision')
              AND EXCLUDED.public_metadata->'observedRevocation'->>'verdict' = 'good' )
            OR ( NOT (certificate_instances.public_metadata->'observedRevocation' ? 'revision') AND NOT (EXCLUDED.public_metadata->'observedRevocation' ? 'revision')
              AND EXCLUDED.public_metadata->'observedRevocation'->>'verdict' NOT IN ('disabled', 'not_configured', 'invalid_observation')
              AND ( ( certificate_instances.public_metadata->'observedRevocation'->>'verdict' IN ('disabled', 'not_configured', 'invalid_observation') AND EXCLUDED.public_metadata->'observedRevocation'->>'verdict' = 'good' )
                OR certificate_instances.public_metadata->'observedRevocation'->>'checkedAt' >= EXCLUDED.public_metadata->'observedRevocation'->>'checkedAt' ) )
          )
           THEN jsonb_build_object('observedRevocation', certificate_instances.public_metadata->'observedRevocation')
         WHEN certificate_instances.public_metadata->'observedRevocation' ? 'revision' AND NOT (EXCLUDED.public_metadata->'observedRevocation' ? 'revision')
          AND EXCLUDED.public_metadata->'observedRevocation'->>'verdict' IN ('revoked', 'issuer_revoked')
           THEN jsonb_build_object('observedRevocation', EXCLUDED.public_metadata->'observedRevocation' || jsonb_build_object('revision', certificate_instances.public_metadata->'observedRevocation'->'revision'))
         WHEN EXCLUDED.public_metadata->'observedRevocation'->>'verdict' IN ('unknown', 'not_configured', 'disabled', 'invalid_observation')
          AND certificate_instances.public_metadata ? 'observedRevocation'
           THEN jsonb_build_object('observedRevocation', (EXCLUDED.public_metadata->'observedRevocation') || CASE
             WHEN certificate_instances.public_metadata->'observedRevocation'->>'verdict' NOT IN ('unknown', 'not_configured', 'disabled', 'invalid_observation')
               THEN jsonb_build_object('lastVerified', (certificate_instances.public_metadata->'observedRevocation') - 'lastVerified')
             WHEN certificate_instances.public_metadata->'observedRevocation' ? 'lastVerified'
               THEN jsonb_build_object('lastVerified', certificate_instances.public_metadata->'observedRevocation'->'lastVerified')
             ELSE '{}'::jsonb END || CASE WHEN certificate_instances.public_metadata->'observedRevocation' ? 'revision' AND (NOT (EXCLUDED.public_metadata->'observedRevocation' ? 'revision') OR (certificate_instances.public_metadata->'observedRevocation'->>'revision')::numeric > (EXCLUDED.public_metadata->'observedRevocation'->>'revision')::numeric) THEN jsonb_build_object('revision', certificate_instances.public_metadata->'observedRevocation'->'revision') ELSE '{}'::jsonb END)
         ELSE jsonb_build_object('observedRevocation', EXCLUDED.public_metadata->'observedRevocation') END,
       updated_at = NOW()
     RETURNING *`,
    [
      options.workspaceId,
      options.managedCertificateId,
      options.targetId,
      options.status || "discovered",
      source,
      normalizeSourceRef(options.sourceRef),
      options.fingerprintSha256,
      options.serialNumber || null,
      options.subject || null,
      options.issuer || null,
      options.notBefore || null,
      options.notAfter || null,
      options.deploymentReference || null,
      options.observedAt || null,
      locationKind,
      JSON.stringify(options.publicMetadata || {}),
    ],
  );
  return result.rows[0] || null;
}

/**
 * Create or update only controller-provisioning-owned fields for a stable
 * cert-manager identity. Planning must never overwrite certificate material
 * or observation metadata that a cert-manager observer has already recorded.
 */
async function upsertManagedCertificateForControllerProvisioning(client, options) {
  const sourceRef = normalizeSourceRef(options.sourceRef);
  if (!sourceRef) {
    throw new Error("sourceRef is required for controller provisioning upsert");
  }
  const result = await client.query(
    `INSERT INTO managed_certificates (
       workspace_id, status, source, source_ref, name, key_mode,
       key_reference, public_metadata
     ) VALUES ($1, 'discovered', 'cert_manager', $2, $3, 'cert-manager-managed', $4, $5::jsonb)
     ON CONFLICT (workspace_id, source, source_ref)
       WHERE source_ref IS NOT NULL
         AND source IN (
           'endpoint_monitor', 'domain_checker', 'cert_manager',
           'agent_filesystem', 'agent_issuance'
         )
     DO UPDATE SET
       name = EXCLUDED.name,
       key_mode = EXCLUDED.key_mode,
       key_reference = EXCLUDED.key_reference,
       public_metadata = jsonb_set(
         COALESCE(managed_certificates.public_metadata, '{}'::jsonb),
         '{controllerProvisioning}',
         EXCLUDED.public_metadata->'controllerProvisioning',
         true
       ),
       updated_at = NOW()
     RETURNING *`,
    [
      options.workspaceId,
      sourceRef,
      options.name || null,
      normalizeKeyReference(options.keyReference),
      JSON.stringify({
        controllerProvisioning: {
          clusterId: options.clusterId,
          namespace: options.namespace,
          certificateName: options.certificateName,
        },
      }),
    ],
  );
  return toInventoryRecord(result.rows[0]);
}

async function importPublicCertificates(options) {
  const certificates = parsePublicCertificateMaterial(options.certificatePem);
  const normalizedOptions = {
    ...options,
    keyMode: normalizeKeyMode(options.keyMode),
  };
  const ownsClient = !options.client;
  const client = options.client || (await pool.connect());

  try {
    if (ownsClient) await client.query("BEGIN");
    if (typeof normalizedOptions.validateImport === "function") {
      await normalizedOptions.validateImport(client, certificates, normalizedOptions);
    }
    const items = [];
    for (let index = 0; index < certificates.length; index += 1) {
      const certificate = certificates[index];
      const existingManagedCertificate = await existingManagedCertificateForToken(
        client,
        certificate,
        normalizedOptions,
      );
      const tokenId = await ensureManagedCertificateToken(
        client,
        certificate,
        normalizedOptions,
        existingManagedCertificate,
      );
      items.push(
        await upsertManagedCertificate(
          client,
          certificate,
          { ...normalizedOptions, tokenId },
          index,
        ),
      );
    }
    if (ownsClient) await client.query("COMMIT");
    return items;
  } catch (err) {
    if (ownsClient) {
      try {
        await client.query("ROLLBACK");
      } catch (_rollbackError) {
        /* Preserve the original error. */
      }
    }
    throw err;
  } finally {
    if (ownsClient) client.release();
  }
}

async function countActiveManagedCertificates({ workspaceId }) {
  return countActiveManagedCertificatesWithClient(pool, workspaceId);
}

const MANAGED_CERTIFICATE_STATUS_SQL = `CASE
  WHEN identity.lifecycle_status IN ('revoked', 'decommissioned') THEN identity.lifecycle_status
  ELSE mc.status END`;

// Select the most concerning current agent location for the same certificate.
// Presence and lifecycle remain independent facts; a newer good observation
// at another location must not hide a revoked, unavailable or stale location.
const OBSERVED_REVOCATION_SQL = `(SELECT ci.public_metadata->'observedRevocation'
  FROM certificate_instances ci
  WHERE ci.workspace_id = mc.workspace_id AND ci.managed_certificate_id = mc.id
    AND ci.observed_fingerprint_sha256 = mc.fingerprint_sha256
    AND ci.source IN ('agent_filesystem', 'agent_windows')
    AND ci.presence_state IS DISTINCT FROM 'confirmed_absent'
  ORDER BY ${observedRevocationPrioritySql("ci.public_metadata->'observedRevocation'")},
    ci.public_metadata->'observedRevocation'->>'validUntil' ASC NULLS FIRST,
    ci.observed_at DESC NULLS LAST, ci.id ASC
  LIMIT 1)`;

const MANAGED_CERTIFICATE_LIST_FROM = `
       FROM managed_certificates mc
       LEFT JOIN certops_certificate_identities identity
         ON identity.workspace_id = mc.workspace_id
        AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
       LEFT JOIN certificate_profiles cp
         ON cp.workspace_id = mc.workspace_id AND cp.id = mc.profile_id`;

const KEY_MODE_SORT = `CASE mc.key_mode
    WHEN 'agent-local' THEN 'Agent-local'
    WHEN 'proxy-agent-local' THEN 'Proxy agent-local'
    WHEN 'cert-manager-managed' THEN 'cert-manager (Kubernetes)'
    WHEN 'appliance-managed' THEN 'Appliance'
    WHEN 'hsm-managed' THEN 'HSM'
    WHEN 'vault-managed' THEN 'Vault'
    WHEN 'os-store-managed' THEN 'OS store'
    WHEN 'external-unknown' THEN 'External (unknown)'
    ELSE COALESCE(mc.key_mode, 'Not recorded')
    END`;

const MANAGED_CERTIFICATE_SORTS = Object.freeze({
  certificate:
    "COALESCE(NULLIF(mc.common_name, ''), NULLIF((mc.subject_alt_names)[1], ''), NULLIF(mc.source_ref, ''), mc.id::text)",
  status: MANAGED_CERTIFICATE_STATUS_SQL,
  expiry: "mc.not_after",
  keyLocality: `CASE
    WHEN mc.key_mode = 'external-unknown' AND NULLIF(mc.key_reference, '') IS NOT NULL
      THEN CASE
        WHEN CHAR_LENGTH(mc.key_reference) > 48
          THEN LEFT(mc.key_reference, 45) || '...'
        ELSE mc.key_reference
      END
    ELSE ${KEY_MODE_SORT}
  END`,
  source: `CASE mc.source
    WHEN 'manual' THEN 'Manual'
    WHEN 'api' THEN 'API'
    WHEN 'import' THEN 'Imported'
    WHEN 'domain_checker' THEN 'Domain checker'
    WHEN 'endpoint_monitor' THEN 'Endpoint monitor'
    WHEN 'integration' THEN 'Integration'
    WHEN 'auto_sync' THEN 'Auto sync'
    WHEN 'cert_manager' THEN 'cert-manager'
    WHEN 'agent_filesystem' THEN 'Agent (filesystem)'
    WHEN 'agent_windows' THEN 'Agent (Windows)'
    WHEN 'agent_issuance' THEN 'Agent (issuance)'
    ELSE COALESCE(mc.source, 'Unknown')
  END`,
});

const VIEWER_CERTIFICATE_SORTS = Object.freeze({
  ...MANAGED_CERTIFICATE_SORTS,
  certificate:
    "COALESCE(NULLIF(mc.common_name, ''), NULLIF((mc.subject_alt_names)[1], ''), mc.id::text)",
  keyLocality: KEY_MODE_SORT,
});

async function listManagedCertificates(options = {}) {
  const db = options.client || pool;
  const normalizedLimit = normalizeLimit(options.limit);
  const normalizedOffset = normalizeOffset(options.offset);
  const { where, params } = managedCertificateFilterSql(options);
  const orderBy = resolveListSort({
    sort: options.sort,
    direction: options.direction,
    allowlist: options.canReadTopology === true ? MANAGED_CERTIFICATE_SORTS : VIEWER_CERTIFICATE_SORTS,
    defaultOrderBy:
      "mc.not_after ASC NULLS LAST, mc.created_at DESC, mc.id ASC",
    tieBreaker: "mc.id ASC",
  });

  const totalResult = await db.query(
    `SELECT COUNT(*)::int AS total${MANAGED_CERTIFICATE_LIST_FROM}
      WHERE ${where}`,
    params,
  );

  const pageParams = [...params, normalizedLimit, normalizedOffset];
  const result = await db.query(
    `SELECT mc.*, identity.id AS identity_id, identity.lifecycle_status, ${OBSERVED_REVOCATION_SQL} AS observed_revocation,
            ${MANAGED_CERTIFICATE_STATUS_SQL} AS status${MANAGED_CERTIFICATE_LIST_FROM}
      WHERE ${where}
      ORDER BY ${orderBy}
      LIMIT $${pageParams.length - 1} OFFSET $${pageParams.length}`,
    pageParams,
  );

  return {
    items: result.rows.map(toInventoryRecord),
    pagination: {
      limit: normalizedLimit,
      offset: normalizedOffset,
      total: Number(totalResult.rows[0]?.total || 0),
    },
  };
}

async function getManagedCertificate({ workspaceId, certId }) {
  const result = await pool.query(
    `SELECT mc.*, identity.id AS identity_id, identity.lifecycle_status, ${OBSERVED_REVOCATION_SQL} AS observed_revocation,
            ${MANAGED_CERTIFICATE_STATUS_SQL} AS status${MANAGED_CERTIFICATE_LIST_FROM}
      WHERE mc.workspace_id = $1
        AND mc.id = $2
      LIMIT 1`,
    [workspaceId, certId],
  );

  return toInventoryRecord(result.rows[0] || null);
}

async function listCertificateInstances({ workspaceId, certId, limit, offset }) {
  const certificate = await getManagedCertificate({ workspaceId, certId });
  if (!certificate) return null;

  const normalizedLimit = normalizeLimit(limit);
  const normalizedOffset = normalizeOffset(offset);
  const result = await pool.query(
    `SELECT ci.*,
            t.name AS target_name,
            t.target_type AS target_target_type,
            t.hostname AS target_hostname,
            t.location_kind AS target_location_kind,
            t.deployment_reference AS target_deployment_reference
       FROM certificate_instances ci
       LEFT JOIN certificate_targets t
         ON t.id = ci.target_id AND t.workspace_id = ci.workspace_id
      WHERE ci.workspace_id = $1
        AND ci.managed_certificate_id = $2
      ORDER BY ci.observed_at DESC NULLS LAST,
               ci.updated_at DESC,
               ci.created_at DESC,
               ci.id ASC
      LIMIT $3 OFFSET $4`,
    [workspaceId, certId, normalizedLimit, normalizedOffset],
  );

  return {
    items: result.rows.map(toInstanceRecord),
    pagination: {
      limit: normalizedLimit,
      offset: normalizedOffset,
    },
  };
}

/**
 * Flat, workspace-wide certificate_instances listing (no certId filter).
 * Distinct from listCertificateInstances, which is scoped to one certificate
 * and 404s when that certificate doesn't exist; this one is a plain
 * inventory browse, used by UI surfaces (e.g. the manual job Subject ID
 * suggestions) that need "any instance in this workspace" rather than
 * "instances of this one certificate".
 */
async function listWorkspaceCertificateInstances({ workspaceId, limit, offset }) {
  const normalizedLimit = normalizeLimit(limit);
  const normalizedOffset = normalizeOffset(offset);
  const result = await pool.query(
    `SELECT ci.*,
            t.name AS target_name,
            t.target_type AS target_target_type,
            t.hostname AS target_hostname,
            t.location_kind AS target_location_kind,
            t.deployment_reference AS target_deployment_reference
       FROM certificate_instances ci
       LEFT JOIN certificate_targets t
         ON t.id = ci.target_id AND t.workspace_id = ci.workspace_id
      WHERE ci.workspace_id = $1
      ORDER BY ci.observed_at DESC NULLS LAST,
               ci.updated_at DESC,
               ci.created_at DESC,
               ci.id ASC
      LIMIT $2 OFFSET $3`,
    [workspaceId, normalizedLimit, normalizedOffset],
  );

  return {
    items: result.rows.map(toInstanceRecord),
    pagination: {
      limit: normalizedLimit,
      offset: normalizedOffset,
    },
  };
}

// Sources whose source_ref embeds the reporting agent's own agentId as its
// first '/'-delimited segment. Neither certificate_targets nor
// certificate_instances has an agent_id foreign key -- source_ref IS the
// identity link, exactly like it is for reconciliation (certSourceRefFor/
// targetSourceRefFor in agentObservations.js build these same strings).
// Splitting on the first '/' is unambiguous: AGENT_ID_PATTERN
// (agentObservations.js) never allows a slash in an agentId.
const AGENT_SOURCED_TARGET_SOURCES = new Set(["agent_filesystem", "agent_windows"]);

function agentIdFromTargetSourceRef(source, sourceRef) {
  if (!AGENT_SOURCED_TARGET_SOURCES.has(source) || typeof sourceRef !== "string") {
    return null;
  }
  const slashIndex = sourceRef.indexOf("/");
  if (slashIndex <= 0) return null;
  return sourceRef.slice(0, slashIndex);
}

function toTargetRecord(row) {
  if (!row) return null;

  return {
    id: row.id,
    workspaceId: row.workspace_id,
    profileId: row.profile_id,
    domainMonitorId: row.domain_monitor_id,
    tokenId: row.token_id,
    name: row.name,
    targetType: row.target_type,
    status: row.status,
    source: row.source,
    sourceRef: row.source_ref,
    locationKind: row.location_kind,
    hostname: row.hostname,
    url: row.url,
    deploymentReference: row.deployment_reference,
    environment: row.environment,
    // Connectivity/liveness for this agentId is intentionally NOT resolved
    // here (inventory.js is workspace/cert-scoped storage, not agent
    // registry-aware); callers (routes) batch-resolve it via
    // agentRegistry.getAgentsByAgentIdStrings and attach it themselves.
    responsibleAgentId: agentIdFromTargetSourceRef(row.source, row.source_ref),
    createdAt: dateToIso(row.created_at),
    updatedAt: dateToIso(row.updated_at),
  };
}

/**
 * Workspace-wide certificate_targets listing (deployment/observation
 * locations: hosts, endpoints, load balancers, etc.). No nesting under a
 * certificate, since a target can outlive or precede any given cert.
 */
async function listCertificateTargets({ workspaceId, limit, offset }) {
  const normalizedLimit = normalizeLimit(limit);
  const normalizedOffset = normalizeOffset(offset);
  const result = await pool.query(
    `SELECT *
       FROM certificate_targets
      WHERE workspace_id = $1
      ORDER BY updated_at DESC, created_at DESC, id ASC
      LIMIT $2 OFFSET $3`,
    [workspaceId, normalizedLimit, normalizedOffset],
  );

  return {
    items: result.rows.map(toTargetRecord),
    pagination: {
      limit: normalizedLimit,
      offset: normalizedOffset,
    },
  };
}

function resolveRetireArgs(clientOrPool, options) {
  if (options === undefined) {
    return { db: pool, options: clientOrPool || {} };
  }
  return { db: clientOrPool || pool, options: options || {} };
}

function unsentRetiredAlertStatusSql() {
  return RETIRED_CERT_UNSENT_ALERT_STATUSES.map((status) => `'${status}'`).join(
    ", ",
  );
}

/**
 * Suppress undelivered alerts that no longer apply after a retire.
 *
 * Renewal-failure rows are keyed to the job's managed-certificate subject, so
 * they are suppressed for this identity even when a live sibling shares the
 * token. Lifecycle callers preserve discarded queue and delivery history;
 * legacy cleanup callers may delete undelivered transport rows. Expiry
 * suppression is token-wide only when no live sibling remains.
 */
async function suppressPendingRetiredCertificateAlerts(
  client,
  {
    tokenId = null,
    certificateId = null,
    identityId = null,
    workspaceId = null,
    suppressTokenExpiry = false,
    preserveHistory = false,
  } = {},
) {
  const unsentSql = unsentRetiredAlertStatusSql();
  let deleted = 0;
  const discardedIds = [];

  if (certificateId || identityId) {
    const renewalParams = [identityId || certificateId];
    let workspaceClause = "";
    if (workspaceId) {
      workspaceClause = "AND cj.workspace_id = $2";
      renewalParams.push(workspaceId);
    }
    const renewal = await client.query(
      `${preserveHistory ? `UPDATE alert_queue aq SET status = 'sent',
            error_message = 'Discarded: certificate revoked or decommissioned',
            next_attempt_at = NULL, delivery_claim_id = NULL, updated_at = NOW()
         FROM` : "DELETE FROM alert_queue aq USING"} certificate_jobs cj
        WHERE aq.alert_key = '${CERT_RENEWAL_FAILED_ALERT_PREFIX}' || cj.id::text
          AND cj.subject_type = 'managed_certificate'
          AND ${identityId ? "cj.certificate_identity_id = $1::uuid" : "cj.subject_id = $1::text"}
          ${workspaceClause}
          AND aq.status IN (${unsentSql}) RETURNING aq.id`,
      renewalParams,
    );
    deleted += renewal.rowCount || 0;
    discardedIds.push(...renewal.rows.map(row => String(row.id)));
  }

  if (suppressTokenExpiry && tokenId) {
    const expiry = await client.query(
      `${preserveHistory ? `UPDATE alert_queue SET status = 'sent',
          error_message = 'Discarded: certificate revoked or decommissioned',
          next_attempt_at = NULL, delivery_claim_id = NULL, updated_at = NOW()` : "DELETE FROM alert_queue"}
        WHERE token_id = $1 AND status IN (${unsentSql})
          AND alert_key LIKE '${TOKEN_EXPIRY_ALERT_PREFIX}%' RETURNING id`,
      [tokenId],
    );
    deleted += expiry.rowCount || 0;
    discardedIds.push(...expiry.rows.map(row => String(row.id)));
  }

  if (discardedIds.length) {
    await client.query(`UPDATE operational_notifications SET resolved_at=NOW(), updated_at=NOW()
      WHERE category='delivery' AND resolved_at IS NULL
        AND metadata->>'alert_queue_id' = ANY($1::text[])
        AND ($2::uuid IS NULL OR workspace_id=$2::uuid)`, [discardedIds, workspaceId]);
  }

  return { deleted };
}

// Compatibility entry point for trusted internal callers. Certificate lifecycle
// and all safety checks are owned by the identity helper. A supplied pg client
// belongs to the caller's transaction; a pool acquires its own transaction.
async function retireManagedCertificate(clientOrPool, options) {
  const resolved = resolveRetireArgs(clientOrPool, options);
  const status = normalizeRetireStatus(resolved.options.status);
  const reason = normalizeRetireReason(resolved.options.reason);
  const { Client } = require("pg");
  const ownsTransaction = !(resolved.db instanceof Client) && typeof resolved.db.connect === "function";
  const client = ownsTransaction ? await resolved.db.connect() : resolved.db;
  if (!client || typeof client.query !== "function") throw new Error("retireManagedCertificate requires a pg client or pool");
  try {
    if (ownsTransaction) await client.query("BEGIN");
    const source = await client.query(`SELECT i.id AS identity_id, i.fingerprint_sha256
      FROM managed_certificates mc LEFT JOIN certops_certificate_identities i
        ON i.workspace_id = mc.workspace_id AND i.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
      WHERE mc.workspace_id = $1 AND mc.id = $2`,
      [resolved.options.workspaceId, resolved.options.certificateId]);
    if (!source.rows.length) throw certOpsValidationError("Certificate not found", CERTOPS_CERTIFICATE_NOT_FOUND);
    // Lazy import avoids the inventory/identity module dependency cycle.
    const { retireCertificateIdentity } = require("./certificateIdentity");
    const result = await retireCertificateIdentity({
      workspaceId: resolved.options.workspaceId, identityId: source.rows[0].identity_id,
      expectedFingerprintSha256: resolved.options.expectedFingerprintSha256 || source.rows[0].fingerprint_sha256,
      status, reason, acknowledgeUncertainty: resolved.options.acknowledgeUncertainty === true,
      actorUserId: resolved.options.actorUserId || resolved.options.createdBy || null,
      client,
    });
    if (ownsTransaction) await client.query("COMMIT");
    return result;
  } catch (error) {
    if (ownsTransaction) await client.query("ROLLBACK");
    throw error;
  } finally { if (ownsTransaction) client.release(); }
}

async function updateCertificateTokenFacts({
  client,
  workspaceId,
  tokenId,
  certificate,
}) {
  const domains = certificateDomainsFor(certificate);
  const expiration = formatDateYmd(certificate.notAfter);

  if (expiration) {
    const previous = await client.query(
      "SELECT expiration::text FROM tokens WHERE id=$1 AND workspace_id=$2 FOR NO KEY UPDATE",
      [tokenId, workspaceId],
    );
    const oldExpiration = previous.rows[0]?.expiration;
    if (oldExpiration && oldExpiration !== expiration) {
      await archiveCertificateExpiryAlerts(client, { workspaceId, tokenId, expiration: oldExpiration });
    }
  }

  await client.query(
    `UPDATE tokens
        SET expiration = COALESCE($3, expiration),
            issuer = COALESCE($4, issuer),
            serial_number = COALESCE($5, serial_number),
            subject = COALESCE($6, subject),
            domains = CASE
              WHEN COALESCE(array_length($7::text[], 1), 0) > 0
                THEN $7::text[]
              ELSE domains
            END,
            updated_at = NOW()
      WHERE id = $1
        AND workspace_id = $2`,
    [
      tokenId,
      workspaceId,
      expiration,
      certificate.issuer || null,
      certificate.serialNumber || null,
      certificate.subject || null,
      domains,
    ],
  );
}

// Keep completed delivery evidence while giving a replacement expiry its own
// threshold windows. Unsent alerts for the previous expiry become discarded.
async function archiveCertificateExpiryAlerts(client, { workspaceId, tokenId, expiration }) {
  const archived = await client.query(
    `UPDATE alert_queue SET
       alert_key = alert_key || ':previous_expiration:' || $2 || ':' || id::text,
       error_message = CASE WHEN status IN (${unsentRetiredAlertStatusSql()})
         THEN 'Discarded: certificate expiry changed' ELSE error_message END,
       next_attempt_at = NULL, delivery_claim_id = NULL,
       status = CASE WHEN status IN (${unsentRetiredAlertStatusSql()}) THEN 'sent' ELSE status END,
       updated_at = NOW()
     WHERE token_id = $1 AND alert_key LIKE 'token_expiry:%'
       AND alert_key NOT LIKE '%:previous_expiration:%'
       AND EXISTS (SELECT 1 FROM tokens WHERE id=$1 AND workspace_id=$3)
     RETURNING id`,
    [tokenId, expiration, workspaceId],
  );
  if (archived.rows.length) {
    await client.query(`UPDATE operational_notifications SET resolved_at=NOW(), updated_at=NOW()
      WHERE workspace_id=$2 AND category='delivery' AND resolved_at IS NULL
        AND metadata->>'alert_queue_id' = ANY($1::text[])`,
      [archived.rows.map(row => String(row.id)), workspaceId]);
  }
}

/**
 * Link a just-verified provisioning certificate into the token-centric
 * inventory, and mirror its facts onto the token exactly as discovery and
 * import do.
 *
 * Called only from reconciliation, once a real notAfter is known. Doing it any
 * earlier is impossible rather than merely undesirable: tokens.expiration is
 * DATE NOT NULL, so a certificate that has not been issued yet has no expiry to
 * store, and inventing one would corrupt the expiry tracking this link exists
 * to enable.
 *
 * Idempotent: an already-linked certificate has its token facts refreshed
 * rather than acquiring a second token.
 */
async function linkReconciledCertificateToken({
  client,
  workspaceId,
  certificateId,
  certificate,
  existingTokenId = null,
  createdBy = null,
  isolateFromEndpoint = false,
}) {
  if (isolateFromEndpoint) await acquireManagedCertificateImportLock(client, workspaceId);
  let tokenId =
    existingTokenId ||
    (await ensureManagedCertificateToken(
      client,
      certificate,
      {
        workspaceId,
        createdBy,
        tokenNotesSourceLabel: "agent issuance",
      },
      null,
    ));

  if (isolateFromEndpoint) {
    // Serialize against concurrent monitor references before deciding whether
    // updating this token would rewrite endpoint expiry and its alert queue.
    await client.query("SELECT id FROM tokens WHERE workspace_id=$1 AND id=$2 FOR UPDATE", [workspaceId, tokenId]);
    const shared = await client.query(
      `SELECT 1 WHERE EXISTS (SELECT 1 FROM domain_monitors WHERE workspace_id=$1 AND token_id=$2)
        OR EXISTS (SELECT 1 FROM certificate_targets WHERE workspace_id=$1 AND token_id=$2)
        OR EXISTS (SELECT 1 FROM certificate_instances WHERE workspace_id=$1 AND token_id=$2)
        OR EXISTS (SELECT 1 FROM managed_certificates WHERE workspace_id=$1 AND token_id=$2 AND id<>$3::uuid)`,
      [workspaceId, tokenId, certificateId],
    );
    if (shared.rows.length) {
      // The endpoint keeps its observed certificate. Preserve operator routing
      // on the replacement without changing the endpoint's assignments.
      const ids = await loadAssignedGroupIds({ client, workspaceId, kind: "token", assetId: tokenId });
      tokenId = await ensureManagedCertificateToken(client, certificate,
        { workspaceId, createdBy, tokenNotesSourceLabel: "agent issuance", forceNewToken: true }, null);
      if (ids.length) {
        await replaceAssetContactGroups({ client, workspaceId, kind: "token", assetId: tokenId, ids });
      }
    }
  }

  await updateCertificateTokenFacts({ client, workspaceId, tokenId, certificate });

  await client.query(
    `UPDATE managed_certificates
        SET token_id = $3,
            updated_at = NOW()
      WHERE workspace_id = $1
        AND id = $2::uuid
        AND token_id IS DISTINCT FROM $3`,
    [workspaceId, certificateId, tokenId],
  );

  return tokenId;
}

module.exports = {
  CERTOPS_CERTIFICATE_FILTER_INVALID,
  CERTOPS_CERTIFICATE_NOT_FOUND,
  CERTOPS_CERTIFICATE_PARSE_FAILED,
  CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID,
  CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID,
  CERTOPS_CERTIFICATE_SOURCE_INVALID,
  CERTOPS_CERTIFICATE_STATUS_INVALID,
  CERTOPS_KEY_MODE_INVALID,
  CERTOPS_KEY_REFERENCE_INVALID,
  CERTOPS_SOURCE_REF_INVALID,
  KEY_REFERENCE_MAX_LENGTH,
  SOURCE_REF_MAX_LENGTH,
  MANAGED_CERTIFICATE_SOURCES,
  MANAGED_CERTIFICATE_STATUSES,
  PRIVATE_KEY_MATERIAL_REJECTED,
  RETIRE_STATUSES,
  RETIRE_STATUS_SQL_LIST,
  acquireManagedCertificateImportLock,
  countActiveManagedCertificates,
  countActiveManagedCertificatesWithClient,
  countQuotaConsumingNewFingerprints,
  ensureManagedCertificateToken,
  findManagedCertificateByDeployedPath,
  findManagedCertificateBySourceRef,
  refreshDiscoveryIdentityLabel,
  refreshDiscoveryTokenLabel,
  fingerprintsFromCertificates,
  getManagedCertificate,
  importPublicCertificates,
  isRetiredCertificateStatus,
  linkReconciledCertificateToken,
  listCertificateInstances,
  listCertificateTargets,
  listManagedCertificates,
  listWorkspaceCertificateInstances,
  managedCertificateFilterSql,
  normalizeKeyMode,
  normalizeCertificateStatusFilter,
  normalizeCertificateSourceFilter,
  normalizeCertificateFlagFilter,
  normalizeKeyReference,
  normalizeSourceRef,
  normalizeLimit,
  normalizeOffset,
  retireManagedCertificate,
  suppressPendingRetiredCertificateAlerts,
  tokenNameFor,
  toInstanceRecord,
  toInventoryRecord,
  updateCertificateTokenFacts,
  archiveCertificateExpiryAlerts,
  toTargetRecord,
  upsertAgentFilesystemInstance,
  upsertAgentFilesystemTarget,
  upsertManagedCertificate,
  upsertManagedCertificateByMonitorSource,
  upsertManagedCertificateForControllerProvisioning,
};
