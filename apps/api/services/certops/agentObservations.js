"use strict";

const { isIP } = require("node:net");
const { createHash } = require("node:crypto");
const { recordStoreOutboxReceipt } = require("./storeOutboxReceipts");

/**
 * Agent certificate discovery, generalized beyond filesystem paths to Windows
 * machine-store, IIS-binding, and http.sys locations.
 *
 * Jobless certificate.observed evidence from a credential-authenticated agent
 * must:
 *   1. advance the agent sequence, prove ownership, and insert evidence rows
 *      in one transaction (safe retry);
 *   2. upsert managed certificate / target / instance inventory rows in that
 *      same transaction so discovered certs become inventory-visible,
 *      regardless of whether the location is a file or an OS-store/IIS/
 *      http.sys binding;
 *   3. never let client metadata override server-owned fields (agentId,
 *      summary/fingerprint attribution, created_by_agent_id).
 */

const { pool } = require("../../db/database");
const { assertCurrentAgentCredential } = require("./agentCredentialFence");
const { assertNoPrivateKeyMaterial } = require("../../utils/secretMaterial");
const { normalizePublicObject } = require("./jobs");
const {
  distinguishedNameAttribute,
  parsePublicCertificateMaterial,
  parseSubjectAltNames,
} = require("./parser");
const { normalizeObservedRevocation } = require("./observedRevocation");
const { withoutRevocationDiagnostics } = require("./observedRevocationDiagnostics");
const { retainObservedRevocationOnUnverifiedGoodSql, retainedRevocationWithLatestPolicySql } = require("./certificateSecurity");
const {
  upsertManagedCertificateByMonitorSource,
  upsertAgentFilesystemTarget,
  upsertAgentFilesystemInstance,
  ensureManagedCertificateToken,
  findManagedCertificateBySourceRef,
  refreshDiscoveryIdentityLabel,
  refreshDiscoveryTokenLabel,
  findManagedCertificateByDeployedPath,
  acquireManagedCertificateImportLock,
} = require("./inventory");
const { createControllerObservationEvidence, createCertificateEvidence } = require("./evidence");
const { recordCsrObservation } = require("./csrWorkflow");
const {
  enforceAgentSequence,
  assertEvidenceClaimOwnership,
} = require("./agentDispatch");
const {
  WINDOWS_IIS_SITE_PATTERN,
  WINDOWS_SNI_HOST_PATTERN,
  WINDOWS_STORE_NAME_PATTERN,
} = require("./renewalProfile");

const CERTOPS_AGENT_OBSERVATION_INVALID = "CERTOPS_AGENT_OBSERVATION_INVALID";
const CERTOPS_AGENT_EVIDENCE_ID_REQUIRED = "CERTOPS_AGENT_EVIDENCE_ID_REQUIRED";
const AGENT_ID_PATTERN = /^[A-Za-z0-9_.:-]+$/;
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const WINDOWS_THUMBPRINT_SHA1_PATTERN = /^[A-Fa-f0-9]{40}$/;
const MAX_PATH = 512;
const MAX_TEXT = 1024;

// The observation contract's locality discriminator. 'filesystem' uses a
// filePath identity. The other three are non-filesystem locations reported by Windows
// discovery; identity for those is `locationSlot`, a stable per-binding string
// the agent computes (e.g. "Default Web Site:443#example.com",
// "LocalMachine/My/example.com")
// that survives a certificate rotation at the same location so a renewal
// refreshes the existing row instead of creating a duplicate.
const LOCATION_KINDS = new Set([
  "filesystem",
  "windows_store",
  "iis_binding",
  "http_sys",
]);

function observationError(
  message,
  code = CERTOPS_AGENT_OBSERVATION_INVALID,
) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function metadataMapFromItem(item) {
  if (!Array.isArray(item?.metadata)) return {};
  const out = {};
  for (const entry of item.metadata) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
    if (typeof entry.name !== "string" || !entry.name.trim()) continue;
    out[entry.name.trim()] = entry.value;
  }
  return out;
}

function requiredId(value, fieldName) {
  if (typeof value !== "string" || !value.trim() || value.length > 128) {
    throw observationError(`${fieldName} is invalid`);
  }
  const trimmed = value.trim();
  if (!AGENT_ID_PATTERN.test(trimmed)) {
    throw observationError(`${fieldName} is invalid`);
  }
  return trimmed;
}

/**
 * Strict boolean-or-absent parse for the Windows discovery `keyPresent`
 * fact, mirroring filesystem discovery's own coLocatedKeyDetected signal.
 * Named `keyPresent`
 * rather than `privateKeyPresent` deliberately: the latter's normalized form
 * contains the substring "privatekey", which both
 * packages/log-scrub/secret-material.js's field-name scan and this repo's
 * own zero-custody test convention treat as a private-key-material smell on
 * ANY field with that name, regardless of its value type. A boolean fact
 * about presence is exactly what the zero-custody rule wants surfaced, so
 * this avoids the name collision instead of trying to carve out an
 * exception in the secret scanner for one field.
 *
 * Absent means "the agent did not report this" (older agent build, or a
 * location kind this doesn't apply to) and is treated as unknown, never as
 * false -- this function returns `null` for that case so the caller can
 * distinguish "observed: no private key here" from "not observed either
 * way." A malformed value (anything other than a real boolean, or the two
 * literal strings kept here only because some client metadata paths
 * flatten values to strings) is rejected rather than silently coerced,
 * matching the port-validation rule: a field that gates a security-relevant
 * claim (keyMode) must fail loudly on nonsense input, not guess.
 */
function optionalBooleanFact(value, fieldName) {
  if (value === undefined || value === null) return null;
  if (typeof value === "boolean") return value;
  if (value === "true") return true;
  if (value === "false") return false;
  throw observationError(`${fieldName} must be a boolean when supplied`);
}

function optionalText(value, fieldName, max = MAX_TEXT) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    throw observationError(`${fieldName} is invalid`);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > max) {
    throw observationError(`${fieldName} is invalid`);
  }
  return trimmed;
}

function optionalPatternText(value, fieldName, max, pattern) {
  const normalized = optionalText(value, fieldName, max);
  if (normalized !== null && !pattern.test(normalized)) {
    throw observationError(`${fieldName} is invalid`);
  }
  return normalized;
}

function optionalSha256(value, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || !SHA256_PATTERN.test(value)) {
    throw observationError(`${fieldName} is invalid`);
  }
  return value;
}

function optionalWindowsThumbprint(value, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  const normalized = typeof value === "string" ? value.trim() : "";
  if (!WINDOWS_THUMBPRINT_SHA1_PATTERN.test(normalized)) {
    throw observationError(
      `${fieldName} must be a 40-character hexadecimal SHA-1 thumbprint when supplied`,
    );
  }
  return normalized.toUpperCase();
}

function optionalWindowsBoundAddress(value, fieldName) {
  const normalized = optionalText(value, fieldName, 255);
  if (normalized === null) return null;
  if (
    normalized === "*" ||
    isIP(normalized) !== 0 ||
    WINDOWS_SNI_HOST_PATTERN.test(normalized)
  ) {
    return normalized;
  }
  throw observationError(`${fieldName} is invalid`);
}

function canonicalObservationIp(value) {
  if (typeof value !== "string" || value.includes("%")) return null;
  if (isIP(value) === 4) return value;
  if (isIP(value) !== 6) return null;
  try { return new URL(`http://[${value}]/`).hostname.slice(1,-1); } catch { return null; }
}

function optionalTimestamp(value, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || Number.isNaN(Date.parse(value))) {
    throw observationError(`${fieldName} is invalid`);
  }
  return new Date(value).toISOString();
}

function optionalStringArray(value, fieldName) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    if (typeof value === "string") {
      const trimmed = value.trim();
      if (trimmed.startsWith("[")) {
        try {
          const parsed = JSON.parse(trimmed);
          if (!Array.isArray(parsed)) {
            throw observationError(`${fieldName} is invalid`);
          }
          return parsed
            .filter((entry) => typeof entry === "string")
            .map((entry) => entry.trim())
            .filter(Boolean)
            .slice(0, 64);
        } catch (error) {
          if (error?.code === CERTOPS_AGENT_OBSERVATION_INVALID) throw error;
          throw observationError(`${fieldName} is invalid`);
        }
      }
      return value
        .split(/[,\n]/)
        .map((part) => part.trim())
        .filter(Boolean)
        .slice(0, 64);
    }
    throw observationError(`${fieldName} is invalid`);
  }
  return value
    .filter((entry) => typeof entry === "string")
    .map((entry) => entry.trim())
    .filter(Boolean)
    .slice(0, 64);
}

function optionalSubjectAltNames(value) {
  // Older agents send Node X509Certificate's typed SAN string; newer ones
  // send bare values. Only parse recognized X.509 prefixes so bare IPv6 and
  // URI values retain their colons, and use the public parser for URI commas.
  const typed =
    /^(?:DNS|IP Address|IP|URI|email|RID|Registered ID|DirName|othername):/i;
  const parseEntry = (entry) =>
    typed.test(entry) ? parseSubjectAltNames(entry) : [entry];
  if (typeof value === "string" && typed.test(value.trim())) {
    return parseSubjectAltNames(value.trim()).slice(0, 64);
  }
  return optionalStringArray(value, "subjectAltNames")
    .flatMap(parseEntry)
    .slice(0, 64);
}

/**
 * Parses an explicitly-supplied Windows binding port. Mirrors the DB-level
 * contract on certificate_targets.windows_port exactly (migration 42:
 * `INTEGER NULL CHECK (windows_port IS NULL OR windows_port BETWEEN 1 AND
 * 65535)`) rather than inventing a second, looser rule here: a port is part
 * of IIS/http.sys binding identity (site/port/optional SNI host/store), so a
 * malformed explicit value must fail loudly, not silently collapse into
 * "no port" and quietly merge with a genuinely portless binding's identity.
 * Absence (undefined/null/empty string) is legitimately null -- an agent
 * that cannot determine a binding's port reports "unknown", not "invalid".
 */
function parseWindowsPort(raw, fieldName) {
  if (raw === undefined || raw === null || raw === "") return null;
  const asNumber =
    typeof raw === "number"
      ? raw
      : typeof raw === "string" && /^-?\d+$/.test(raw.trim())
        ? Number.parseInt(raw.trim(), 10)
        : NaN;
  if (!Number.isSafeInteger(asNumber) || asNumber < 1 || asNumber > 65535) {
    throw observationError(
      `${fieldName} must be an integer between 1 and 65535 when supplied (got ${JSON.stringify(raw)})`,
    );
  }
  return asNumber;
}

/**
 * Windows-specific metadata for the three non-filesystem location kinds.
 * None of these fields ever carry key material: store/site/port/hostname
 * are locality descriptors, exactly like `filePath` is for filesystem
 * discovery. `assertNoPrivateKeyMaterial` still runs over the whole evidence
 * item regardless of kind, so this does not loosen that boundary.
 */
function windowsLocationFieldsFor(locationKind, clientMeta) {
  const storeLocation =
    optionalPatternText(
      clientMeta.storeLocation,
      "storeLocation",
      64,
      /^LocalMachine$/,
    ) || "LocalMachine";
  const storeName =
    optionalPatternText(
      clientMeta.storeName,
      "storeName",
      64,
      WINDOWS_STORE_NAME_PATTERN,
    ) || "My";
  const thumbprint = optionalWindowsThumbprint(
    clientMeta.thumbprint,
    "thumbprint",
  );
  if (locationKind === "windows_store") {
    return {
      storeLocation,
      storeName,
      thumbprint,
    };
  }
  if (locationKind === "iis_binding") {
    return {
      storeLocation,
      storeName,
      siteName: optionalPatternText(
        clientMeta.siteName,
        "siteName",
        256,
        WINDOWS_IIS_SITE_PATTERN,
      ),
      port: parseWindowsPort(clientMeta.port, "port"),
      thumbprint,
      sniHost: optionalPatternText(
        clientMeta.sniHost,
        "sniHost",
        255,
        WINDOWS_SNI_HOST_PATTERN,
      ),
      boundAddress: optionalWindowsBoundAddress(clientMeta.boundAddress, "boundAddress"),
    };
  }
  if (locationKind === "http_sys") {
    return {
      storeLocation,
      storeName,
      port: parseWindowsPort(clientMeta.port, "port"),
      thumbprint,
      boundAddress: optionalWindowsBoundAddress(
        clientMeta.boundAddress,
        "boundAddress",
      ),
    };
  }
  return {};
}

/**
 * Server-derived default deployment reference per location kind, used when
 * the agent does not supply an explicit `locationRef`. Mirrors the URI
 * conventions sketched for this feature (winstore://, iis://, http-sys://).
 */
function defaultLocationRef(locationKind, { targetHost, windowsFields, locationSlot, thumbprint }) {
  if (locationKind === "windows_store") {
    const storePrefix = `${windowsFields.storeLocation}/${windowsFields.storeName}/`;
    const slotSuffix = locationSlot?.startsWith(storePrefix)
      ? locationSlot.slice(storePrefix.length)
      : locationSlot;
    const suffix =
      optionalWindowsThumbprint(thumbprint, "thumbprint") || slotSuffix;
    return `winstore://${windowsFields.storeLocation}/${windowsFields.storeName}${suffix ? `/${suffix}` : ""}`;
  }
  if (locationKind === "iis_binding") {
    if (!windowsFields.siteName) return `iis://${locationSlot}`;
    const port = windowsFields.port ? `:${windowsFields.port}` : "";
    const sniHost = windowsFields.sniHost ? `#${windowsFields.sniHost}` : "";
    const address = windowsFields.boundAddress;
    const explicitAddress = !sniHost && address && address !== "0.0.0.0" && address !== "*"
      ? `@${isIP(address) === 6 ? `[${address}]` : address}` : "";
    return `iis://${windowsFields.siteName}${port}${sniHost}${explicitAddress}`;
  }
  if (locationKind === "http_sys") {
    if (!windowsFields.boundAddress || !windowsFields.port) {
      return `http-sys://${locationSlot}`;
    }
    const address = isIP(windowsFields.boundAddress) === 6
      ? `[${windowsFields.boundAddress}]`
      : windowsFields.boundAddress;
    return `http-sys://${address}:${windowsFields.port}`;
  }
  return `file://${targetHost}`;
}

/**
 * Server-derived keyReference (zero-custody material-locality pointer; see
 * inventory.js's KEY_REFERENCE_ALLOWED_SCHEME_PREFIXES) for a non-filesystem
 * observation. Deliberately NOT the same string as defaultLocationRef/
 * deploymentReference: a binding descriptor like `iis://Default Web
 * Site:8443` or `http-sys://host:port` answers "how was this certificate
 * exposed", which is exactly the free-text shape the allow-list rejects,
 * because it is not one of the pointer schemes that actually names a key
 * custody location. For every Windows-sourced location kind the key -- when
 * present at all -- physically lives in the same machine certificate store
 * the binding merely references, never inside the binding itself, so the
 * custody pointer is always the winstore:// store coordinate regardless of
 * whether this observation came from the store enumeration or an IIS/
 * http.sys binding scan.
 */
function defaultKeyReference(
  locationKind,
  { windowsFields = {}, thumbprint } = {},
) {
  if (locationKind === "filesystem") return null;
  const normalizedThumbprint = optionalWindowsThumbprint(
    thumbprint || windowsFields.thumbprint,
    "thumbprint",
  );
  if (!normalizedThumbprint) return null;
  const storeLocation = windowsFields.storeLocation || "LocalMachine";
  const storeName = windowsFields.storeName || "My";
  return `winstore://${storeLocation}/${storeName}/${normalizedThumbprint}`;
}

/**
 * Structured agent-observation contract generalized beyond the original
 * filesystem-only shape. `locationKind` defaults to
 * 'filesystem' so every existing agent (which never sends this field) keeps
 * behaving exactly as before -- filePath stays required, identity stays
 * `agentId/targetHost/filePath`. A `locationKind` of windows_store/
 * iis_binding/http_sys instead requires `locationSlot`, the agent's own
 * stable identity string for that binding/store entry, and produces a
 * different identity + keyReference/keyMode/deploymentReference shape (see
 * certSourceRefFor/targetSourceRefFor and upsertInventoryForObservation).
 * Client-provided fields are validated first; server-owned fields are
 * applied AFTER spreading client input so they can never be spoofed (B18
 * invariant).
 */
function normalizeAgentFilesystemObservation({
  agent,
  evidenceItem,
  serverObservedAt = new Date().toISOString(),
}) {
  assertNoPrivateKeyMaterial(evidenceItem);
  if (!isPlainObject(evidenceItem)) {
    throw observationError("evidence item is invalid");
  }
  if (evidenceItem.eventType !== "certificate.observed") {
    throw observationError("evidence eventType is invalid");
  }

  const clientMeta = metadataMapFromItem(evidenceItem);
  const evidenceId = requiredId(
    evidenceItem.evidenceId || clientMeta.evidenceId,
    "evidenceId",
  );
  const fingerprintSha256 = optionalSha256(
    evidenceItem.fingerprintSha256 || clientMeta.fingerprintSha256,
    "fingerprintSha256",
  );
  if (!fingerprintSha256) {
    throw observationError("fingerprintSha256 is required for discovery evidence");
  }

  const rawLocationKind =
    typeof clientMeta.locationKind === "string" ? clientMeta.locationKind.trim() : "";
  const locationKind = rawLocationKind && LOCATION_KINDS.has(rawLocationKind)
    ? rawLocationKind
    : "filesystem";
  if (rawLocationKind && !LOCATION_KINDS.has(rawLocationKind)) {
    throw observationError("locationKind is invalid");
  }

  const targetHost = optionalText(
    clientMeta.targetHost ||
      clientMeta.hostname ||
      clientMeta.host ||
      agent.hostname,
    "targetHost",
    255,
  );
  if (!targetHost) {
    throw observationError("targetHost is required for discovery evidence");
  }

  let filePath = null;
  let locationSlot = null;
  let windowsFields = {};
  let keyPresent = null;
  if (locationKind === "filesystem") {
    filePath = optionalText(
      clientMeta.filePath || clientMeta.path || clientMeta.certificatePath,
      "filePath",
      MAX_PATH,
    );
    if (!filePath) {
      throw observationError("filePath is required for filesystem discovery evidence");
    }
  } else {
    locationSlot = optionalText(clientMeta.locationSlot, "locationSlot", MAX_PATH);
    if (!locationSlot) {
      throw observationError(
        `locationSlot is required for ${locationKind} discovery evidence`,
      );
    }
    windowsFields = windowsLocationFieldsFor(locationKind, clientMeta);
    if (locationKind === "iis_binding" && windowsFields.boundAddress) {
      const address = windowsFields.boundAddress;
      if (address.includes("%") || !isIP(address) || windowsFields.sniHost || !windowsFields.siteName || !windowsFields.port) {
        throw observationError("IIS boundAddress requires an IP-keyed binding");
      }
      const prefix = `${windowsFields.siteName}:${windowsFields.port}`;
      const slotAddress = locationSlot.startsWith(`${prefix}@`) ? locationSlot.slice(prefix.length+1) : null;
      if (!(address === "0.0.0.0" && locationSlot === prefix) &&
          !(slotAddress && canonicalObservationIp(slotAddress) === canonicalObservationIp(address))) {
        throw observationError("IIS boundAddress does not match locationSlot");
      }
    }
    // Fact only, never material: whether the location's certificate has an
    // associated private key, exactly as Windows itself reports it
    // (`X509Certificate2.HasPrivateKey`) -- never a key path, export, or
    // blob. Unknown (older agent, or a location the agent genuinely
    // couldn't determine this for) stays null rather than defaulting to
    // either true or false, so keyMode below only ever claims
    // os-store-managed when the agent actually observed a key.
    keyPresent = optionalBooleanFact(clientMeta.keyPresent, "keyPresent");
  }

  const locationRef =
    optionalText(clientMeta.locationRef, "locationRef", MAX_PATH) ||
    defaultLocationRef(locationKind, {
      targetHost,
      windowsFields,
      locationSlot,
      thumbprint: windowsFields.thumbprint,
    });

  const observedAt =
    optionalTimestamp(evidenceItem.observedAt, "observedAt") ||
    serverObservedAt;

  const publicCertificate = {
    fingerprintSha256,
    subject: optionalText(
      clientMeta.subject || clientMeta.observedSubject,
      "subject",
    ),
    issuer: optionalText(
      clientMeta.issuer || clientMeta.observedIssuer,
      "issuer",
    ),
    serialNumber: optionalText(clientMeta.serialNumber, "serialNumber"),
    subjectAltNames: optionalSubjectAltNames(
      clientMeta.subjectAltNames || clientMeta.sans,
    ),
    notBefore: optionalTimestamp(
      clientMeta.notBefore || clientMeta.validFrom,
      "notBefore",
    ),
    notAfter: optionalTimestamp(
      clientMeta.notAfter || clientMeta.validTo,
      "notAfter",
    ),
    certificatePem: optionalText(
      clientMeta.certificatePem,
      "certificatePem",
      65536,
    ),
  };

  if (publicCertificate.certificatePem) {
    const [parsed] = parsePublicCertificateMaterial(publicCertificate.certificatePem);
    if (parsed.fingerprintSha256 !== fingerprintSha256) {
      throw observationError("certificatePem does not match fingerprintSha256");
    }
    // A supplied public certificate is authoritative for its immutable facts.
    // This also keeps older reports with only PEM plus locality complete.
    publicCertificate.subject = parsed.subject;
    publicCertificate.issuer = parsed.issuer;
    publicCertificate.serialNumber = parsed.serialNumber;
    publicCertificate.subjectAltNames = parsed.subjectAltNames;
    publicCertificate.notBefore = parsed.notBefore;
    publicCertificate.notAfter = parsed.notAfter;
  }

  // Security-relevant invariant (B18): server-owned fields MUST be assigned
  // AFTER any client-submitted metadata is assembled so a compromised or
  // buggy agent cannot spoof agentId, summary, fingerprint attribution, or
  // created_by_agent_id.
  const clientSubmitted = {
    evidenceId,
    filePath,
    targetHost,
    locationKind,
    locationSlot,
    locationRef,
    windowsFields,
    keyPresent,
    publicCertificate,
    observedRevocation: normalizeObservedRevocation(clientMeta, serverObservedAt),
    iisTopologyProof: locationKind === "iis_binding" && !windowsFields.sniHost && keyPresent === true &&
      windowsFields.storeLocation === "LocalMachine" && String(windowsFields.storeName || "").toLowerCase() === "my" && windowsFields.thumbprint &&
      canonicalObservationIp(windowsFields.boundAddress) &&
      !["0.0.0.0", "::"].includes(canonicalObservationIp(windowsFields.boundAddress)) &&
      !canonicalObservationIp(windowsFields.boundAddress).startsWith("::ffff:") &&
      typeof evidenceItem.observedAt === "string" && Date.parse(serverObservedAt) - Date.parse(observedAt) >= 0 &&
      Date.parse(serverObservedAt) - Date.parse(observedAt) <= 120000 &&
      clientMeta.iisTopologyProof === "v1" ? "v1" : null,
    summary: optionalText(evidenceItem.summary || clientMeta.summary, "summary"),
    clientMetadata: clientMeta,
    observedAt,
  };

  return {
    ...clientSubmitted,
    schemaVersion: 1,
    source: locationKind === "filesystem" ? "agent_filesystem" : "agent_windows",
    agentId: agent.agentId,
    agentRowId: agent.id,
    workspaceId: agent.workspaceId,
    fingerprintSha256,
    summary: clientSubmitted.summary,
    observedAtServer: serverObservedAt,
  };
}

function certSourceRefFor(observation) {
  if (observation.locationKind === "filesystem") {
    return `${observation.agentId}/${observation.targetHost}/${observation.filePath}`;
  }
  if (observation.locationKind === "windows_store") {
    // A machine store can contain several unrelated certificates with the same
    // subject. A certificate, unlike a binding, has no stable location across
    // renewals; fingerprint identifies the actual store entry for its lifetime.
    const { storeLocation, storeName } = observation.windowsFields;
    const hostHash = createHash("sha256").update(observation.targetHost.toLowerCase()).digest("hex");
    return `${observation.agentId}/host-sha256-${hostHash}/windows_store_v2/${storeLocation}/${storeName}/sha256-${observation.fingerprintSha256}`;
  }
  return `${observation.agentId}/${observation.targetHost}/${observation.locationKind}/${observation.locationSlot}`;
}

function targetSourceRefFor(observation) {
  if (observation.locationKind === "filesystem") {
    return `${observation.agentId}/${observation.targetHost}`;
  }
  if (observation.locationKind === "windows_store") {
    return certSourceRefFor(observation);
  }
  // Store entries and bindings carry distinct topology. Including the stable
  // location slot prevents one IIS site's store/site/port fields from
  // overwriting another site's target row on the same host.
  return `${observation.agentId}/${observation.targetHost}/${observation.locationKind}/${observation.locationSlot}`;
}

/**
 * Extracts the CN attribute from a raw X.509 subject string (e.g.
 * "CN=example.com, O=Example Inc"). Mirrors monitorBridge.js's
 * commonNameFromSubject so a discovered certificate's display name reflects
 * its own subject rather than the discovering host.
 */
function commonNameFromSubject(subject) {
  return distinguishedNameAttribute(subject, "CN");
}

function certificateFor(observation) {
  const publicCertificate = observation.publicCertificate || {};
  const certificateName =
    commonNameFromSubject(publicCertificate.subject) || publicCertificate.subjectAltNames?.[0];
  return {
    certificatePem: publicCertificate.certificatePem || null,
    // The display name also appears on the linked asset. Use certificate facts only.
    commonName:
      certificateName ||
      distinguishedNameAttribute(publicCertificate.subject, "O") ||
      `Certificate ${observation.fingerprintSha256.slice(0, 12)}`,
    commonNameIsDisplayLabel: !certificateName,
    fingerprintSha256: observation.fingerprintSha256,
    issuer: publicCertificate.issuer || null,
    notAfter: publicCertificate.notAfter || null,
    notBefore: publicCertificate.notBefore || null,
    serialNumber: publicCertificate.serialNumber || null,
    subject: publicCertificate.subject || null,
    subjectAltNames: publicCertificate.subjectAltNames || [],
  };
}

async function findExistingEvidenceByClientId(client, observation) {
  const result = await client.query(
    `SELECT id, workspace_id, job_id, evidence_type, subject_type, subject_id,
            metadata, redacted_output, output_truncated, output_sha256,
            output_size_bytes, observed_at, created_by_user_id,
            created_by_api_token_id, created_by_agent_id, client_evidence_id,
            created_at
       FROM certificate_evidence
      WHERE workspace_id = $1
        AND created_by_agent_id = $2
        AND client_evidence_id = $3
      LIMIT 1`,
    [observation.workspaceId, observation.agentRowId, observation.evidenceId],
  );
  return result.rows[0] || null;
}

async function findIssuedStoreCertificates(client, observation, discoveredCertificateId) {
  // Older observations can omit location fields and receive inventory defaults.
  // Correlation requires the agent to report the actual Store and key presence.
  if (observation.locationKind !== "windows_store" || observation.keyPresent !== true ||
      observation.clientMetadata.storeLocation !== "LocalMachine" ||
      String(observation.clientMetadata.storeName || "").toLowerCase() !== "my") return [];

  const { rows } = await client.query(`SELECT mc.id FROM managed_certificates mc
    JOIN certops_management_periods p ON p.workspace_id=mc.workspace_id
      AND p.managed_certificate_id=mc.id AND p.ended_at IS NULL
    WHERE mc.workspace_id=$1 AND mc.deployed_agent_id=$2 AND mc.source='agent_issuance'
      AND mc.status='active' AND mc.key_mode='os-store-managed'
      AND certops_normalize_fingerprint(mc.fingerprint_sha256)=$3
      AND mc.public_metadata#>>'{issuance,target,type}'='windows-cert-store'
      AND mc.public_metadata#>>'{issuance,target,store}'='My'
      AND NOT EXISTS (SELECT 1 FROM certops_management_periods existing
        WHERE existing.workspace_id=$1 AND existing.managed_certificate_id=$4
          AND existing.ended_at IS NULL)
    LIMIT 2`, [observation.workspaceId, observation.agentRowId, observation.fingerprintSha256, discoveredCertificateId]);
  return rows;
}

async function upsertInventoryForObservation(client, observation) {
  const certificate = certificateFor(observation);
  const certSourceRef = certSourceRefFor(observation);
  if (observation.locationKind === "windows_store") {
    await acquireManagedCertificateImportLock(client, observation.workspaceId);
    // Serialize lookup and refresh with claim-verified renewal reconciliation.
    // The lock covers the complete store, not the changing fingerprint.
    const storeRef = certSourceRef.slice(0, certSourceRef.lastIndexOf("/sha256-"));
    await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
      `${observation.workspaceId}/${storeRef}`,
    ]);
  }
  const isFilesystem = observation.locationKind === "filesystem";
  const displayName = certificate.commonName;

  // Filesystem-discovered certificates have no pre-existing "linked token"
  // the way endpoint/domain monitors do (monitorBridge.js's "Token first"
  // rule: it skips the write entirely when no token is already linked).
  // There is no equivalent setup step for an agent host, so this instead
  // mirrors the manual PEM-import path (importPublicCertificates) and
  // auto-creates/reuses an ssl_cert token, keeping the CONTEXT.md invariant
  // that a managed_certificate row is never left without a linked token
  // (otherwise it is invisible in the token-centric dashboard views).
  // Looked up by the stable (source, source_ref) identity first, not
  // fingerprint, since a rotation at the same file path/binding keeps the
  // same source_ref but changes the fingerprint.
  let existingManagedCertificate = await findManagedCertificateBySourceRef(
    client,
    {
      workspaceId: observation.workspaceId,
      source: observation.source,
      sourceRef: certSourceRef,
    },
  );
  // Issuance records the same deployed path under (agent_issuance, idempotency
  // key). A later filesystem scan of that path must reuse that row instead of
  // minting a parallel identity that would collide on the deployed-path unique
  // index. Windows discovery never records a file path, so skip this lookup.
  if (!existingManagedCertificate && isFilesystem) {
    existingManagedCertificate = await findManagedCertificateByDeployedPath(
      client,
      {
        workspaceId: observation.workspaceId,
        deployedAgentId: observation.agentRowId,
        deployedCertPath: observation.filePath,
      },
    );
  }
  const [issuedCertificate, competingIssue] = await findIssuedStoreCertificates(
    client, observation, existingManagedCertificate?.id ?? null,
  );
  if (competingIssue) return retainUnmanagedObservation(client, observation);

  // A verified issue owns its registration. Discovery owns only the observed
  // target and instance and must not rewrite the issue's custody or identity.
  let managedCertificate = issuedCertificate;
  if (!managedCertificate) {
    const tokenNotesSourceLabel = isFilesystem
      ? "agent filesystem discovery"
      : "agent Windows discovery";
    const tokenId = await ensureManagedCertificateToken(
      client,
      certificate,
      {
        workspaceId: observation.workspaceId,
        name: displayName,
        tokenNotesSourceLabel,
        contactGroupsFromAgentRowId: observation.agentRowId,
      },
      existingManagedCertificate,
    );

    managedCertificate = await upsertManagedCertificateByMonitorSource(
      client,
      certificate,
      {
        workspaceId: observation.workspaceId,
        status: "discovered",
        source: observation.source,
        sourceRef: certSourceRef,
        reuseCertificateId: existingManagedCertificate?.id,
        observedAt: observation.observedAt,
        name: displayName,
        // os-store-managed only when the agent actually
        // observed a private key at this location (observation.keyPresent ===
        // true, from the Windows store's own HasPrivateKey fact -- never
        // assumed). TokenTimer's executor creates a certificate directly inside
        // the CNG store, which always has a key by
        // construction; this code instead observes certificates that already
        // existed on the host, where that is not guaranteed (a public-only
        // import, an intermediate cert, or a binding pointing at a store entry
        // this agent cannot read the key state for). Claiming os-store-managed
        // for a location with no confirmed key would misrepresent custody, so
        // an unconfirmed/false observation leaves keyMode null rather than
        // guessing. A confirmed key plus complete IIS topology is deployable by
        // the Windows renew/rebind executor; public-only entries remain
        // observation-only.
        keyMode: isFilesystem
          ? "agent-local"
          : observation.keyPresent === true
            ? "os-store-managed"
            : null,
        keyReference: isFilesystem
          ? `file://${observation.filePath}`
          : defaultKeyReference(observation.locationKind, {
              windowsFields: observation.windowsFields,
            }),
        // Filesystem adoption uses this path directly. Windows adoption uses
        // the store/site/binding descriptor instead, so its certificate path
        // remains null and no file-based key custody is invented.
        deployedCertPath: isFilesystem ? observation.filePath : null,
        deployedAgentId: observation.agentRowId,
        tokenId,
        controllerObservationMetadata: {
          agentId: observation.agentId,
          filePath: observation.filePath,
          locationKind: observation.locationKind,
          locationSlot: observation.locationSlot,
          targetHost: observation.targetHost,
          observedAt: observation.observedAt,
          observedAtServer: observation.observedAtServer,
          source: observation.source,
        },
      },
      0,
    );

    const previous = existingManagedCertificate;
    const host = observation.targetHost;
    if (
      previous?.discovery_observed_host === host &&
      certificate.commonNameIsDisplayLabel && displayName !== host &&
      !previous.subject_alt_names?.length && !commonNameFromSubject(previous.subject) &&
      managedCertificate?.id === previous.id &&
      managedCertificate.tokenId === previous.token_id &&
      managedCertificate.source === observation.source &&
      managedCertificate.fingerprintSha256 === observation.fingerprintSha256 &&
      managedCertificate.commonName === displayName
    ) {
      if (previous.fingerprint_sha256 === observation.fingerprintSha256) {
        await refreshDiscoveryIdentityLabel(client, observation, displayName);
      }
      await refreshDiscoveryTokenLabel(client, managedCertificate, host, tokenNotesSourceLabel);
    }
  }

  const target = await upsertTargetForObservation(client, observation);

  // Agent sequence/credential fencing serializes observations from this
  // source. A delayed or equal-timestamp proof must not certify the capture
  // retained by the instance trigger for a different observation.
  let topologyProof = observation.iisTopologyProof;
  if (topologyProof) {
    const previous = await client.query(`SELECT captured_at FROM certificate_instances
      WHERE workspace_id=$1 AND target_id=$2 AND managed_certificate_id=$3 AND observed_fingerprint_sha256=$4 FOR UPDATE`,
    [observation.workspaceId, target.id, managedCertificate.id, observation.fingerprintSha256]);
    const age = Date.now() - Date.parse(observation.observedAt);
    if (age < 0 || age > 120000 || (previous.rows[0] && (!previous.rows[0].captured_at ||
        Date.parse(observation.observedAt) <= new Date(previous.rows[0].captured_at).getTime()))) topologyProof = null;
  }

  const instance = await upsertAgentFilesystemInstance(client, {
    workspaceId: observation.workspaceId,
    managedCertificateId: managedCertificate.id,
    targetId: target.id,
    status: "discovered",
    source: observation.source,
    sourceRef: certSourceRef,
    locationKind: observation.locationKind,
    fingerprintSha256: observation.fingerprintSha256,
    serialNumber: certificate.serialNumber,
    subject: certificate.subject,
    issuer: certificate.issuer,
    notBefore: certificate.notBefore,
    notAfter: certificate.notAfter,
    deploymentReference: isFilesystem ? `file://${observation.filePath}` : observation.locationRef,
    observedAt: observation.observedAt,
    publicMetadata: {
      agentId: observation.agentId,
      filePath: observation.filePath,
      locationKind: observation.locationKind,
      locationSlot: observation.locationSlot,
      evidenceId: observation.evidenceId,
      observedAtServer: observation.observedAtServer,
      ...(topologyProof ? { iisTopologyProof: topologyProof, iisTopologyProofObservedAt: observation.observedAt } : {}),
      ...(observation.observedRevocation ? { observedRevocation: observation.observedRevocation } : {}),
    },
  });

  if (instance) {
    await recordCsrObservation(client, {
      workspaceId: observation.workspaceId,
      targetId: target.id,
      fingerprintSha256: observation.fingerprintSha256,
      instanceId: instance.id,
    });
  }

  await require("./consumerDiscovery").recordConsumerObservation(client,observation,managedCertificate);
  return { managedCertificate, target, instance };
}

async function upsertTargetForObservation(client, observation) {
  return upsertAgentFilesystemTarget(client, {
    workspaceId: observation.workspaceId,
    source: observation.source,
    sourceRef: targetSourceRefFor(observation),
    targetType: observation.locationKind === "iis_binding" ? "windows-iis" : "agent-host",
    hostname: observation.targetHost,
    name: observation.targetHost,
    locationKind: observation.locationKind,
    deploymentReference: observation.locationRef,
    windowsStore: observation.windowsFields?.storeName || null,
    windowsSite: observation.windowsFields?.siteName || null,
    windowsPort: observation.windowsFields?.port || null,
    windowsSniHost: observation.windowsFields?.sniHost || null,
    publicMetadata: {
      agentId: observation.agentId,
      targetHost: observation.targetHost,
      locationKind: observation.locationKind,
      ...(observation.locationKind === "iis_binding" && observation.windowsFields?.boundAddress
        ? { boundAddress: observation.windowsFields.boundAddress, keyPresent: observation.keyPresent === true } : {}),
      observationOnly:
        observation.locationKind !== "iis_binding" ||
        (observation.windowsFields?.boundAddress && observation.windowsFields.boundAddress !== "0.0.0.0" && observation.windowsFields.boundAddress !== "*") ||
        observation.keyPresent !== true,
    },
  });
}

function managementQuotaExceeded(error) {
  return error?.code === "CERTOPS_MANAGED_CERT_LIMIT" ||
    (error?.code === "P0001" && error?.detail === "CERTOPS_MANAGED_CERT_LIMIT");
}

async function retainUnmanagedObservation(client, observation) {
  const capturedAt = Date.parse(observation.observedAt);
  if (!Number.isFinite(capturedAt) || capturedAt > Date.now() + 5 * 60 * 1000) {
    throw observationError("observedAt is outside the accepted capture window");
  }
  const certificate = certificateFor(observation);
  const result = await client.query(
    `SELECT certops_ensure_certificate_identity($1, $2, $3, $4, $5) AS id`,
    [observation.workspaceId, observation.fingerprintSha256,
      certificate.commonName, certificate.issuer, certificate.notAfter],
  );
  if (certificate.commonNameIsDisplayLabel && certificate.commonName !== observation.targetHost) {
    await refreshDiscoveryIdentityLabel(client, observation, certificate.commonName);
  }
  // These public facts belong to the fingerprint even without enrollment.
  // Never overwrite a retained token or another source's history snapshot.
  await client.query(
    `INSERT INTO certops_identity_detail_history(workspace_id, identity_id, certificate_details, captured_at)
     VALUES ($1, $2, $3::jsonb, $4)
     ON CONFLICT (workspace_id, identity_id) DO NOTHING`,
    [observation.workspaceId, result.rows[0].id, JSON.stringify({
      fingerprintSha256: observation.fingerprintSha256,
      commonName: certificate.commonName, subjectAltNames: certificate.subjectAltNames,
      issuer: certificate.issuer, serialNumber: certificate.serialNumber,
      notBefore: certificate.notBefore, notAfter: certificate.notAfter,
      subject: certificate.subject,
    }), observation.observedAt],
  );
  const target = await upsertTargetForObservation(client, observation);
  await client.query(
    `INSERT INTO certops_slot_observations(
       workspace_id, target_id, fingerprint_sha256, location_ref,
       source, location_kind, source_ref, captured_at, observed_revocation)
     VALUES ($1, $8, $2, $3, $4, $5, $6, $7, $9::jsonb)
     ON CONFLICT (workspace_id, target_id, fingerprint_sha256, location_ref)
     DO UPDATE SET captured_at = GREATEST(certops_slot_observations.captured_at,
                                EXCLUDED.captured_at),
       observed_revocation = CASE
         WHEN EXCLUDED.observed_revocation IS NULL THEN certops_slot_observations.observed_revocation
         WHEN certops_slot_observations.observed_revocation IS NULL THEN EXCLUDED.observed_revocation
         WHEN ${retainObservedRevocationOnUnverifiedGoodSql(
           "certops_slot_observations.observed_revocation",
           "EXCLUDED.observed_revocation",
         )}
           THEN ${retainedRevocationWithLatestPolicySql(
             "certops_slot_observations.observed_revocation",
             "EXCLUDED.observed_revocation",
           )}
         WHEN (
            ( certops_slot_observations.observed_revocation ? 'revision' AND EXCLUDED.observed_revocation ? 'revision'
              AND (certops_slot_observations.observed_revocation->>'revision')::numeric >= (EXCLUDED.observed_revocation->>'revision')::numeric
              AND EXCLUDED.observed_revocation->>'verdict' NOT IN ('disabled', 'not_configured', 'invalid_observation') )
            OR ( certops_slot_observations.observed_revocation ? 'revision' AND NOT (EXCLUDED.observed_revocation ? 'revision')
              AND EXCLUDED.observed_revocation->>'verdict' = 'good' )
            OR ( NOT (certops_slot_observations.observed_revocation ? 'revision') AND NOT (EXCLUDED.observed_revocation ? 'revision')
              AND EXCLUDED.observed_revocation->>'verdict' NOT IN ('disabled', 'not_configured', 'invalid_observation')
              AND ( ( certops_slot_observations.observed_revocation->>'verdict' IN ('disabled', 'not_configured', 'invalid_observation') AND EXCLUDED.observed_revocation->>'verdict' = 'good' )
                OR certops_slot_observations.observed_revocation->>'checkedAt' >= EXCLUDED.observed_revocation->>'checkedAt' ) )
          )
           THEN certops_slot_observations.observed_revocation
         WHEN certops_slot_observations.observed_revocation ? 'revision' AND NOT (EXCLUDED.observed_revocation ? 'revision')
          AND EXCLUDED.observed_revocation->>'verdict' IN ('revoked', 'issuer_revoked')
           THEN EXCLUDED.observed_revocation || jsonb_build_object('revision', certops_slot_observations.observed_revocation->'revision')
         WHEN EXCLUDED.observed_revocation->>'verdict' IN ('unknown', 'not_configured', 'disabled', 'invalid_observation') THEN EXCLUDED.observed_revocation || CASE
           WHEN certops_slot_observations.observed_revocation->>'verdict' NOT IN ('unknown', 'not_configured', 'disabled', 'invalid_observation')
             THEN jsonb_build_object('lastVerified', certops_slot_observations.observed_revocation - 'lastVerified')
           WHEN certops_slot_observations.observed_revocation ? 'lastVerified'
             THEN jsonb_build_object('lastVerified', certops_slot_observations.observed_revocation->'lastVerified')
           ELSE '{}'::jsonb END || CASE WHEN certops_slot_observations.observed_revocation ? 'revision' AND (NOT (EXCLUDED.observed_revocation ? 'revision') OR (certops_slot_observations.observed_revocation->>'revision')::numeric > (EXCLUDED.observed_revocation->>'revision')::numeric) THEN jsonb_build_object('revision', certops_slot_observations.observed_revocation->'revision') ELSE '{}'::jsonb END
         ELSE EXCLUDED.observed_revocation END`,
    [observation.workspaceId, observation.fingerprintSha256,
      observation.locationKind === "filesystem"
        ? `file://${observation.filePath}` : observation.locationRef,
      observation.source, observation.locationKind, certSourceRefFor(observation),
      observation.observedAt, target.id,
      observation.observedRevocation ? JSON.stringify(observation.observedRevocation) : null],
  );
  return { unmanaged: true, certificateIdentityId: result.rows[0].id,
    managedCertificate: null, target, instance: null };
}

async function persistOneObservation(client, observation) {
  const existing = await findExistingEvidenceByClientId(client, observation);
  if (existing) {
    return {
      duplicate: true,
      unmanaged: existing.metadata?.unmanaged === true,
      evidence: existing,
      managedCertificateId:
        existing.metadata?.managedCertificateId ||
        existing.subject_id ||
        null,
    };
  }

  // Admission can fail in PostgreSQL after token/source writes. Roll back only
  // that enrollment, retaining the sequence CAS and authenticated observation.
  // All other failures still abort the complete batch.
  await client.query("SAVEPOINT agent_observation_enrollment");
  let inventory;
  try {
    inventory = await upsertInventoryForObservation(client, observation);
    await client.query("RELEASE SAVEPOINT agent_observation_enrollment");
  } catch (error) {
    await client.query("ROLLBACK TO SAVEPOINT agent_observation_enrollment");
    await client.query("RELEASE SAVEPOINT agent_observation_enrollment");
    if (!managementQuotaExceeded(error)) throw error;
    inventory = await retainUnmanagedObservation(client, observation);
  }

  // Server-owned metadata fields set AFTER client metadata (B18).
  const clientMetadata = {
    ...(observation.clientMetadata && typeof observation.clientMetadata === "object"
      ? observation.clientMetadata
      : {}),
  };
  delete clientMetadata.agentId;
  delete clientMetadata.summary;
  delete clientMetadata.fingerprintSha256;
  delete clientMetadata.created_by_agent_id;
  delete clientMetadata.createdByAgentId;
  // Public certificate material belongs to inventory, not evidence metadata,
  // whose detector intentionally rejects all PEM-bearing fields.
  delete clientMetadata.certificatePem;

  const metadata = {
    ...withoutRevocationDiagnostics(clientMetadata),
    // Security-relevant invariant: server-owned fields win.
    agentId: observation.agentId,
    summary: observation.summary,
    fingerprintSha256: observation.fingerprintSha256,
    filePath: observation.filePath,
    targetHost: observation.targetHost,
    locationKind: observation.locationKind,
    locationSlot: observation.locationSlot,
    evidenceId: observation.evidenceId,
    source: observation.source,
    eventType: "certificate.observed",
    unmanaged: inventory.unmanaged === true,
    certificateIdentityId: inventory.certificateIdentityId || null,
    managedCertificateId: inventory.managedCertificate?.id || null,
    targetId: inventory.target?.id || null,
    certificateInstanceId: inventory.instance?.id || null,
    observedAtServer: observation.observedAtServer,
    // Captured by the controller, never from agent-provided metadata. This
    // orders a delayed positive observation against an IIS absence proof.
    agentSequence: observation.agentSequence ?? null,
    observedWindowsPort: observation.windowsFields?.port ?? null,
    observedWindowsAddress: observation.windowsFields?.boundAddress ?? null,
  };

  const evidence = await createControllerObservationEvidence({
    client,
    workspaceId: observation.workspaceId,
    evidenceType: "certificate.observed",
    subjectType: inventory.unmanaged ? null : "managed_certificate",
    subjectId: inventory.managedCertificate?.id || null,
    observedAt: observation.observedAt,
    createdByAgentId: observation.agentRowId,
    clientEvidenceId: observation.evidenceId,
    metadata,
    serverOwnedMetadata: { agentId: observation.agentId },
  });

  return {
    duplicate: false,
    unmanaged: inventory.unmanaged === true,
    evidence,
    managedCertificateId: inventory.managedCertificate?.id || null,
    targetId: inventory.target?.id || null,
    certificateInstanceId: inventory.instance?.id || null,
  };
}

/**
 * Persist a batch of jobless discovery observations atomically with the
 * agent sequence CAS (B17 + B18).
 */
async function persistAgentDiscoveryEvidenceBatch({
  dbPool = pool,
  agent,
  envelope,
  evidenceItems,
  deps = {},
} = {}) {
  if (!agent?.id || !agent?.workspaceId || !agent?.agentId) {
    throw observationError("Authenticated agent identity is required");
  }
  if (!Array.isArray(evidenceItems) || evidenceItems.length < 1) {
    throw observationError("evidenceItems is invalid");
  }

  const enforceSequence = deps.enforceAgentSequence || enforceAgentSequence;
  const serverObservedAt = new Date().toISOString();
  const observations = evidenceItems.map((item) =>
    normalizeAgentFilesystemObservation({
      agent,
      evidenceItem: item,
      serverObservedAt,
    }),
  );

  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    await (deps.assertCurrentAgentCredential || assertCurrentAgentCredential)({ client, agent });
    await enforceSequence({
      client,
      agentRowId: agent.id,
      envelope,
    });

    const results = [];
    for (const observation of observations) {
      observation.agentSequence = Number.isSafeInteger(envelope.sequence) && envelope.sequence > 0
        ? envelope.sequence : null;
      results.push(await persistOneObservation(client, observation));
    }

    await client.query("COMMIT");
    return {
      ok: true,
      evidenceCount: results.length,
      duplicateCount: results.filter((row) => row.duplicate).length,
      items: results,
    };
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackError) {
      // Preserve the original failure.
    }
    throw error;
  } finally {
    client.release();
  }
}

/**
 * Persist job-bound agent evidence atomically with sequence CAS and claim
 * ownership proof (B18).
 */
async function persistAgentJobEvidenceBatch({
  dbPool = pool,
  agent,
  envelope,
  jobId,
  claimId = null,
  evidenceItems,
  outboxPassId = null,
  deps = {},
} = {}) {
  if (!agent?.id || !agent?.workspaceId || !agent?.agentId) {
    throw observationError("Authenticated agent identity is required");
  }
  if (typeof jobId !== "string" || !jobId.trim()) {
    throw observationError("jobId is required");
  }
  if (!Array.isArray(evidenceItems) || evidenceItems.length < 1) {
    throw observationError("evidenceItems is invalid");
  }

  const enforceSequence = deps.enforceAgentSequence || enforceAgentSequence;
  const assertOwnership =
    deps.assertEvidenceClaimOwnership || assertEvidenceClaimOwnership;
  const persist = deps.createCertificateEvidence || createCertificateEvidence;

  const client = await dbPool.connect();
  try {
    await client.query("BEGIN");
    await (deps.assertCurrentAgentCredential || assertCurrentAgentCredential)({ client, agent });
    await enforceSequence({
      client,
      agentRowId: agent.id,
      envelope,
    });
    const binding = await assertOwnership({
      dbPool: client,
      agent,
      jobId,
      claimId,
      allowTerminalStoreReplay: true,
      ...(outboxPassId ? { includeOutboxScope: true } : {}),
    });
    const receipt = binding.adcsStoreOutboxEvidenceStep &&
      evidenceItems.some(item => item?.eventType === "validation.passed" &&
        metadataMapFromItem(item).step === binding.adcsStoreOutboxEvidenceStep) &&
      evidenceItems.every(item => item &&
        !["adcs.expected-identity", "acme-store-receipt"].includes(metadataMapFromItem(item).step))
      ? { client, agent, jobId, claimId: binding.claimId, attemptCount: binding.attemptCount,
          passId: outboxPassId, kind: "evidence", payload: evidenceItems }
      : null;

    // A committed Store result can be retried after its response is lost.
    // Admit only a byte-identical match to evidence already committed.
    if (binding.terminalReplayOnly === true) {
      const ids = new Set();
      for (const item of evidenceItems) {
        if (!item || typeof item !== "object" || Array.isArray(item)) throw observationError("Invalid replay item");
        const evidenceId = item.evidenceId;
        if (typeof evidenceId !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(evidenceId)) throw observationError("Invalid replay evidenceId");
        if (ids.has(evidenceId)) throw observationError("Duplicate replay item");
        ids.add(evidenceId);
        if (item.metadata != null && !Array.isArray(item.metadata)) throw observationError("Invalid replay metadata");
        const clientMeta = metadataMapFromItem(item);
        const names = new Set();
        for (const field of item.metadata || []) {
          if (!field || typeof field.name !== "string" || !field.name.trim()) throw observationError("Invalid replay metadata");
          const name = field.name.trim();
          // Proof-only agents repeat the inspected fingerprint in metadata.
          // Require exact agreement with the envelope before restoring the server-owned field.
          const redundantProofFingerprint = name === "fingerprintSha256" && binding.adcsProofOnly === true &&
            clientMeta.step === "adcs-proof-only" && typeof item.fingerprintSha256 === "string" &&
            /^[a-f0-9]{64}$/.test(item.fingerprintSha256) && item.fingerprintSha256 === field.value;
          if (names.has(name) || (!redundantProofFingerprint &&
              ["__proto__", "redaction", "agentId", "created_by_agent_id", "createdByAgentId", "summary", "fingerprintSha256", "evidenceId"].includes(name))) {
            throw observationError("Ambiguous replay metadata");
          }
          names.add(name);
        }
        if (["adcs.expected-identity", "acme-store-receipt"].includes(clientMeta.step)) {
          throw observationError("Receipt evidence requires separate witness verification");
        }
        const metadata = normalizePublicObject({
          ...clientMeta,
          summary: item.summary ?? null,
          fingerprintSha256: item.fingerprintSha256 ?? null,
          agentId: agent.agentId,
          evidenceId,
        }, "metadata");
        delete metadata.redaction;
        delete metadata.created_by_agent_id;
        delete metadata.createdByAgentId;
        assertNoPrivateKeyMaterial(metadata);
        assertNoPrivateKeyMaterial(item.eventType);
        const found = await client.query(
          `SELECT id FROM certificate_evidence
            WHERE workspace_id=$1 AND job_id=$2 AND created_by_agent_id=$3 AND client_evidence_id=$4
              AND claim_id=$5 AND attempt_count=$6 AND evidence_type=$7 AND metadata=$8::jsonb
              AND observed_at IS NOT DISTINCT FROM $9::timestamptz
              AND subject_type IS NULL AND subject_id IS NULL AND redacted_output IS NULL
              AND output_truncated=false AND output_sha256 IS NULL AND output_size_bytes IS NULL
              AND created_by_user_id IS NULL AND created_by_api_token_id IS NULL
            FOR SHARE`,
          [agent.workspaceId, jobId, agent.id, evidenceId, binding.claimId, binding.attemptCount,
            item.eventType, JSON.stringify(metadata), item.observedAt ?? null],
        );
        if (found.rows.length !== 1) throw observationError("Terminal evidence replay differs from committed evidence");
      }
      if (receipt) await recordStoreOutboxReceipt({ ...receipt, duplicate: true });
      await client.query("COMMIT");
      return { ok: true, evidenceCount: evidenceItems.length, items: [], duplicate: true };
    }

    const created = [];
    let inserted = 0;
    const expectedIdentityReceipts = [];
    for (const item of evidenceItems) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw observationError("evidence item is invalid");
      }
      const evidenceId =
        typeof item.evidenceId === "string" ? item.evidenceId.trim() : "";
      if (!evidenceId) {
        throw observationError(
          "evidenceId is required",
          CERTOPS_AGENT_EVIDENCE_ID_REQUIRED,
        );
      }

      const clientMeta = metadataMapFromItem(item);
      if (clientMeta.step === "acme-store-receipt") {
        if (item.eventType !== "validation.passed" || !binding?.claimId) {
          throw observationError("ACME store receipt requires a verified claim");
        }
        // Reconstruct authenticated identity from the server context. The
        // receipt and ordinary evidence commit together or neither does.
        const receipt = {
          agentId: String(agent.id), jobId, claimId: String(binding.claimId),
          enrollmentId: clientMeta.enrollmentId, requestSha256: clientMeta.requestSha256,
          containerName: clientMeta.containerName, state: clientMeta.state,
        };
        for (const field of ["csrSha256", "csrSpkiSha256", "leafSpkiSha256", "orderReferenceSha256", "store", "keyPossessionVerified", "machineKey", "nonExportable"]) {
          if (clientMeta[field] !== undefined) receipt[field] = clientMeta[field];
        }
        if (item.fingerprintSha256 !== undefined && item.fingerprintSha256 !== null) receipt.fingerprintSha256 = item.fingerprintSha256;
        await (deps.applyAcmeStoreReceiptTx || require("./acmeStorePersistence").applyAcmeStoreReceiptTx)({
          client, workspaceId: agent.workspaceId, enrollmentId: clientMeta.enrollmentId,
          authenticatedAgentRowId: String(agent.id), claimId: String(binding.claimId),
          receiptId: clientMeta.receiptId, evidence: receipt,
        });
      }
      // Security-relevant invariant (B18): server-owned fields win.
      const metadata = {
        ...clientMeta,
        summary: item.summary ?? null,
        fingerprintSha256: item.fingerprintSha256 ?? null,
        agentId: agent.agentId,
        evidenceId,
      };

      const evidence = await persist({
        client,
        workspaceId: agent.workspaceId,
        jobId,
        evidenceType: item.eventType,
        metadata,
        serverOwnedMetadata: {
          agentId: agent.agentId,
          summary: item.summary ?? null,
          fingerprintSha256: item.fingerprintSha256 ?? null,
          evidenceId,
        },
        observedAt: item.observedAt,
        createdByAgentId: agent.id,
        clientEvidenceId: evidenceId,
        // Server-validated, never agent-supplied: the claim the job is
        // currently on, plus the server's own attempt counter.
        claimId: binding?.claimId || null,
        attemptCount: binding?.attemptCount ?? null,
        ...(receipt ? { onInsert: () => { inserted++; } } : {}),
      });
      if (clientMeta.step === "adcs.expected-identity") {
        if (item.eventType !== "validation.passed" || !evidence?.id) throw observationError("AD CS expected identity requires persisted claim evidence");
        const receipt = await (deps.recordAdcsExpectedIdentityTx || require("./adcsProofRecovery").recordAdcsExpectedIdentityTx)({
          client, agent, jobId, evidenceId: String(evidence.id),
        });
        expectedIdentityReceipts.push(receipt.receiptId);
      }
      if (evidence) created.push(evidence);
    }

    if (receipt && inserted === evidenceItems.length) {
      await recordStoreOutboxReceipt({ ...receipt, duplicate: false });
    }
    await client.query("COMMIT");
    if (expectedIdentityReceipts.length) {
      await client.query("BEGIN");
      for (const receiptId of expectedIdentityReceipts) {
        await (deps.witnessCommittedAdcsIdentityTx || require("./adcsProofRecovery").witnessCommittedAdcsIdentityTx)({
          client, agent, jobId, receiptId,
        });
      }
      await client.query("COMMIT");
    }
    return { ok: true, evidenceCount: created.length, items: created };
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackError) {
      // Preserve the original failure.
    }
    throw error;
  } finally {
    client.release();
  }
}

module.exports = {
  CERTOPS_AGENT_EVIDENCE_ID_REQUIRED,
  CERTOPS_AGENT_OBSERVATION_INVALID,
  LOCATION_KINDS,
  normalizeAgentFilesystemObservation,
  persistAgentDiscoveryEvidenceBatch,
  persistAgentJobEvidenceBatch,
  _test: {
    certificateFor,
    certSourceRefFor,
    metadataMapFromItem,
    normalizeAgentFilesystemObservation,
    targetSourceRefFor,
    defaultLocationRef,
    defaultKeyReference,
    windowsLocationFieldsFor,
  },
};
