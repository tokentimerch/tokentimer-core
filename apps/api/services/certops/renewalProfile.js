"use strict";

/**
 * CertOps renewal profile (schemaVersion 1).
 *
 * Operators store a mutable source profile on
 * certificate_profiles.public_metadata.renewalProfile. Before a renew job is
 * created (scheduler) or approved (approval gate), that source is validated
 * and snapshotted into certificate_jobs.payload.renewalProfile as an
 * immutable execution contract. Approval hashes the full job payload, so a
 * later edit of the live profile cannot change what was approved.
 *
 * Zero-custody: only public/non-secret references (CA URL, account/EAB
 * refs, DNS provider+zone or webroot names, paths, command refs). Never private keys
 * or credential material.
 */

const { HTTP01_CHALLENGE, findHttp01Problem } = require("./acmeChallenge");

const CERTOPS_RENEWAL_PROFILE_INVALID = "CERTOPS_RENEWAL_PROFILE_INVALID";
const CERTOPS_RENEWAL_PROFILE_INCOMPLETE =
  "CERTOPS_RENEWAL_PROFILE_INCOMPLETE";
// Rejects a manual/bulk renewal whose override payload names a field
// outside RENEWAL_MANUAL_OVERRIDE_FIELDS, or gives `reason` a bad value.
const CERTOPS_RENEWAL_OVERRIDE_INVALID = "CERTOPS_RENEWAL_OVERRIDE_INVALID";

// Profile statuses that switch automatic renewal off for every certificate
// linked to the profile. Single source of truth for both the renewal
// scheduler's scan query (which must exclude these certificates from the
// batch entirely, not just skip them in JS) and job creation's own
// defense-in-depth re-check (jobs.js resolveManagedCertificateJobDefaults),
// so an automation-sourced renew job cannot be created for a disabled
// profile through any path other than the sweep, even one that reaches job
// creation directly.
const AUTO_RENEW_DISABLED_PROFILE_STATUSES = Object.freeze([
  "disabled",
  "archived",
]);

const RENEWAL_PROFILE_SCHEMA_VERSION = 1;

const TARGET_TYPES = Object.freeze([
  "domain",
  "endpoint",
  "kubernetes",
  "appliance",
  "load-balancer",
  "external",
  "windows-iis",
  "windows-cert-store",
]);
const TARGET_TYPE_SET = new Set(TARGET_TYPES);

// windows-iis target validation (ADR-0012). Mirrors
// packages/agent/src/deploy/index.js's WINDOWS_* patterns; duplicated
// rather than imported because apps/api and packages/agent are
// independently deployed/versioned surfaces with no shared runtime
// dependency between them.
const WINDOWS_STORE_NAME_PATTERN = /^[A-Za-z0-9 _.-]{1,64}$/;
const WINDOWS_IIS_SITE_PATTERN = /^[A-Za-z0-9 _.:-]{1,256}$/;
const WINDOWS_SNI_HOST_PATTERN =
  /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const WINDOWS_THUMBPRINT_SHA1_PATTERN = /^[A-Fa-f0-9]{40}$/;

const SAN_POLICY_MODES = Object.freeze(["exact", "template", "inherit"]);
const SAN_POLICY_MODE_SET = new Set(SAN_POLICY_MODES);

const KEY_ALGORITHMS = Object.freeze(["rsa", "ecdsa"]);
const KEY_ALGORITHM_SET = new Set(KEY_ALGORITHMS);

const RSA_KEY_SIZES = Object.freeze([2048, 3072, 4096]);
const ECDSA_KEY_SIZES = Object.freeze([256, 384]);

const ACME_KINDS = Object.freeze(["certbot", "acme.sh"]);
const ACME_KIND_SET = new Set(ACME_KINDS);

const COMMAND_REF_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;
const DNS_PROVIDER_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;
const RELOAD_SERVICE_PATTERN = /^[A-Za-z0-9_.:@-]{1,128}$/;
// POSIX, Windows drive, or UNC — same shape as issuance isAbsoluteHostPath
// and the agent isAbsolutePathLike. A profile derived from a Windows file-
// based issue must round-trip; POSIX-only used to decline every such profile.
const ABSOLUTE_HOST_PATH_PATTERN =
  /^(?:\/|[A-Za-z]:[\\/]|\\\\)/;
const OWNER_GROUP_PATTERN = /^[A-Za-z_][A-Za-z0-9_-]{0,31}$/;
const FILE_MODE_STRING_PATTERN = /^0?[0-7]{3}$/;

function profileError(message, code = CERTOPS_RENEWAL_PROFILE_INVALID) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function isNonEmptyString(value, maxLength) {
  return (
    typeof value === "string" &&
    value.trim().length >= 1 &&
    value.trim().length <= maxLength
  );
}

function isValidHttpUrl(value) {
  if (typeof value !== "string" || value.length > 512) return false;
  let parsed;
  try {
    parsed = new URL(value);
  } catch (_error) {
    return false;
  }
  return parsed.protocol === "https:" || parsed.protocol === "http:";
}

function optionalStringOrNull(value, fieldName, maxLength) {
  if (value === undefined || value === null) return null;
  if (!isNonEmptyString(value, maxLength)) {
    throw profileError(`renewalProfile.${fieldName} is invalid`);
  }
  return value.trim();
}

function requireString(value, fieldName, maxLength, pattern = null) {
  if (!isNonEmptyString(value, maxLength)) {
    throw profileError(`renewalProfile.${fieldName} is invalid`);
  }
  const trimmed = value.trim();
  if (pattern && !pattern.test(trimmed)) {
    throw profileError(`renewalProfile.${fieldName} is invalid`);
  }
  return trimmed;
}

function validateKeySize(algorithm, keySize) {
  if (!Number.isInteger(keySize)) {
    throw profileError("renewalProfile.keySize is invalid");
  }
  const allowed = algorithm === "rsa" ? RSA_KEY_SIZES : ECDSA_KEY_SIZES;
  if (!allowed.includes(keySize)) {
    throw profileError(
      `renewalProfile.keySize is invalid for ${algorithm}`,
    );
  }
  return keySize;
}

function parseFileMode(value, fieldName) {
  if (value === undefined || value === null) return null;
  let modeInt;
  if (typeof value === "number" && Number.isInteger(value)) {
    modeInt = value;
  } else if (typeof value === "string" && FILE_MODE_STRING_PATTERN.test(value.trim())) {
    modeInt = Number.parseInt(value.trim(), 8);
  } else {
    throw profileError(`renewalProfile.${fieldName} is invalid`);
  }
  if (modeInt < 0 || modeInt > 0o777) {
    throw profileError(`renewalProfile.${fieldName} is invalid`);
  }
  // Reject world-writable (other-write) modes as unsafe.
  if ((modeInt & 0o002) !== 0) {
    throw profileError(
      `renewalProfile.${fieldName} must not be world-writable`,
    );
  }
  return modeInt;
}

function optionalAbsolutePath(value, fieldName) {
  if (value === undefined || value === null) return null;
  const pathValue = requireString(value, fieldName, 512, ABSOLUTE_HOST_PATH_PATTERN);
  return pathValue;
}

/**
 * Validates the store/binding shape of a windows-iis target (ADR-0012).
 * Unlike the Linux/filesystem TARGET_TYPES, a windows-iis target has no
 * certPath/keyPath/chainPath: its destination is a machine certificate
 * store plus an IIS site binding, so this returns a distinct result shape
 * rather than reusing the certPath-based fields with them left null.
 */
function validateWindowsBinding(value, fieldName) {
  const store = requireString(
    value.store,
    `${fieldName}.store`,
    64,
    WINDOWS_STORE_NAME_PATTERN,
  );

  const binding = value.binding;
  if (!binding || typeof binding !== "object" || Array.isArray(binding)) {
    throw profileError(`renewalProfile.${fieldName}.binding is invalid`);
  }
  if (binding.address != null && (typeof binding.address !== "string" ||
      (binding.address !== "*" && (binding.address.includes("%") || require("node:net").isIP(binding.address) === 0)))) {
    throw profileError(`renewalProfile.${fieldName}.binding.address must be an IP literal or wildcard`);
  }
  const site = requireString(
    binding.site,
    `${fieldName}.binding.site`,
    256,
    WINDOWS_IIS_SITE_PATTERN,
  );
  if (
    !Number.isInteger(binding.port) ||
    binding.port < 1 ||
    binding.port > 65535
  ) {
    throw profileError(`renewalProfile.${fieldName}.binding.port is invalid`);
  }
  const sniHost =
    binding.sniHost === undefined || binding.sniHost === null
      ? null
      : requireString(
          binding.sniHost,
          `${fieldName}.binding.sniHost`,
          255,
          WINDOWS_SNI_HOST_PATTERN,
        );
  if (sniHost && binding.address != null && binding.address !== "*" && binding.address !== "0.0.0.0") {
    throw profileError(`renewalProfile.${fieldName}.binding.address cannot be combined with SNI`);
  }

  const thumbprintSha1 =
    value.thumbprintSha1 === undefined || value.thumbprintSha1 === null
      ? null
      : requireString(
          value.thumbprintSha1,
          `${fieldName}.thumbprintSha1`,
          40,
          WINDOWS_THUMBPRINT_SHA1_PATTERN,
        );

  return {
    store,
    binding: { site, port: binding.port, sniHost, ...(binding.address != null ? { address: binding.address } : {}) },
    thumbprintSha1,
  };
}

function validateTarget(value, fieldName) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw profileError(`renewalProfile.${fieldName} is invalid`);
  }
  if (!TARGET_TYPE_SET.has(value.type)) {
    throw profileError(`renewalProfile.${fieldName}.type is invalid`);
  }
  const reference = requireString(
    value.reference,
    `${fieldName}.reference`,
    512,
  );

  if (value.type === "windows-cert-store") {
    if (value.store !== "My" || Object.keys(value).some(key => !["type", "reference", "store"].includes(key))) {
      throw profileError(`renewalProfile.${fieldName} must identify only the My machine store`);
    }
    return { type: value.type, reference, store: "My" };
  }

  if (value.type === "windows-iis") {
    // No certPath/keyPath/chainPath/reloadService/owner/group/backupDir:
    // those describe a filesystem deploy destination, which a machine
    // certificate store + IIS binding is not. Keeping this branch fully
    // separate (rather than folding store/binding into the shape below
    // alongside always-null path fields) keeps a windows-iis profile from
    // ever looking like a half-filled-in filesystem target.
    const windowsFields = validateWindowsBinding(value, fieldName);
    return { type: value.type, reference, ...windowsFields };
  }

  const certPath =
    value.certPath === undefined || value.certPath === null
      ? null
      : requireString(
          value.certPath,
          `${fieldName}.certPath`,
          512,
          ABSOLUTE_HOST_PATH_PATTERN,
        );
  const result = { type: value.type, reference, certPath };
  if (Object.prototype.hasOwnProperty.call(value, "reloadService")) {
    result.reloadService =
      value.reloadService === undefined || value.reloadService === null
        ? null
        : requireString(
            value.reloadService,
            `${fieldName}.reloadService`,
            128,
            RELOAD_SERVICE_PATTERN,
          );
  }
  if (Object.prototype.hasOwnProperty.call(value, "reloadCommandRefs")) {
    const refs = value.reloadCommandRefs;
    if (refs !== null && refs !== undefined) {
      if (typeof refs !== "object" || Array.isArray(refs)) {
        throw profileError(`renewalProfile.${fieldName}.reloadCommandRefs is invalid`);
      }
      result.reloadCommandRefs = {
        validate: requireString(
          refs.validate,
          `${fieldName}.reloadCommandRefs.validate`,
          128,
          RELOAD_SERVICE_PATTERN,
        ),
        reload: requireString(
          refs.reload,
          `${fieldName}.reloadCommandRefs.reload`,
          128,
          RELOAD_SERVICE_PATTERN,
        ),
      };
    }
  }
  if (Object.prototype.hasOwnProperty.call(value, "keyPath")) {
    result.keyPath = optionalAbsolutePath(value.keyPath, `${fieldName}.keyPath`);
  }
  if (Object.prototype.hasOwnProperty.call(value, "chainPath")) {
    result.chainPath =
      value.chainPath === undefined || value.chainPath === null
        ? null
        : requireString(
            value.chainPath,
            `${fieldName}.chainPath`,
            512,
            ABSOLUTE_HOST_PATH_PATTERN,
          );
  }
  if (Object.prototype.hasOwnProperty.call(value, "certMode")) {
    result.certMode = parseFileMode(value.certMode, `${fieldName}.certMode`);
  }
  if (Object.prototype.hasOwnProperty.call(value, "keyMode")) {
    result.keyMode = parseFileMode(value.keyMode, `${fieldName}.keyMode`);
  }
  if (Object.prototype.hasOwnProperty.call(value, "chainMode")) {
    result.chainMode = parseFileMode(value.chainMode, `${fieldName}.chainMode`);
  }
  if (Object.prototype.hasOwnProperty.call(value, "owner")) {
    result.owner =
      value.owner === undefined || value.owner === null
        ? null
        : requireString(value.owner, `${fieldName}.owner`, 32, OWNER_GROUP_PATTERN);
  }
  if (Object.prototype.hasOwnProperty.call(value, "group")) {
    result.group =
      value.group === undefined || value.group === null
        ? null
        : requireString(value.group, `${fieldName}.group`, 32, OWNER_GROUP_PATTERN);
  }
  if (Object.prototype.hasOwnProperty.call(value, "backupDir")) {
    result.backupDir = optionalAbsolutePath(
      value.backupDir,
      `${fieldName}.backupDir`,
    );
  }
  if (Object.prototype.hasOwnProperty.call(value, "backupRetentionCount")) {
    if (value.backupRetentionCount === undefined || value.backupRetentionCount === null) {
      result.backupRetentionCount = null;
    } else if (
      !Number.isInteger(value.backupRetentionCount) ||
      value.backupRetentionCount < 1 ||
      value.backupRetentionCount > 64
    ) {
      throw profileError(
        `renewalProfile.${fieldName}.backupRetentionCount is invalid`,
      );
    } else {
      result.backupRetentionCount = value.backupRetentionCount;
    }
  }
  return result;
}

function validateHttp01Challenge(raw, sans) {
  const { challenge } = raw;
  if (
    !challenge || typeof challenge !== "object" || Array.isArray(challenge) ||
    challenge.type !== HTTP01_CHALLENGE ||
    Object.keys(challenge).some((key) => !["type", "webrootRef"].includes(key))
  ) {
    throw profileError("renewalProfile.challenge is invalid");
  }
  const targets = Array.isArray(raw.deploymentTargets) ? raw.deploymentTargets : [];
  const problem = findHttp01Problem({
    webrootRef: challenge.webrootRef,
    acmeKind: raw.acme.kind,
    names: sans,
    targetTypes: [raw.target, ...targets].map((target) => target?.type),
    hasDns: raw.dns !== undefined,
    hasPublication: Boolean(raw.publicationDestination),
  });
  if (problem) throw profileError(`renewalProfile.challenge is invalid: ${problem}`);
  return { type: HTTP01_CHALLENGE, webrootRef: challenge.webrootRef };
}

/**
 * Validate and normalize a renewal profile object. Returns a frozen-shape
 * plain object suitable for JSONB persistence (immutable snapshot).
 */
function validateRenewalProfile(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw profileError(
      "renewalProfile is required",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }
  if (raw.schemaVersion !== RENEWAL_PROFILE_SCHEMA_VERSION) {
    throw profileError(
      `renewalProfile.schemaVersion must be ${RENEWAL_PROFILE_SCHEMA_VERSION}`,
    );
  }

  const sanPolicyRaw = raw.sanPolicy;
  if (
    !sanPolicyRaw ||
    typeof sanPolicyRaw !== "object" ||
    Array.isArray(sanPolicyRaw)
  ) {
    throw profileError("renewalProfile.sanPolicy is invalid");
  }
  if (!SAN_POLICY_MODE_SET.has(sanPolicyRaw.mode)) {
    throw profileError("renewalProfile.sanPolicy.mode is invalid");
  }
  if (
    !Array.isArray(sanPolicyRaw.sans) ||
    sanPolicyRaw.sans.length < 1 ||
    sanPolicyRaw.sans.length > 100
  ) {
    throw profileError(
      "renewalProfile.sanPolicy.sans must be a non-empty array",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }
  const sans = sanPolicyRaw.sans.map((san, index) =>
    requireString(san, `sanPolicy.sans[${index}]`, 255),
  );
  if (typeof sanPolicyRaw.allowWildcards !== "boolean") {
    throw profileError("renewalProfile.sanPolicy.allowWildcards is invalid");
  }
  if (
    !sanPolicyRaw.allowWildcards &&
    sans.some((san) => san.includes("*"))
  ) {
    throw profileError(
      "renewalProfile.sanPolicy rejects wildcard SANs when allowWildcards is false",
    );
  }

  if (!KEY_ALGORITHM_SET.has(raw.keyAlgorithm)) {
    throw profileError("renewalProfile.keyAlgorithm is invalid");
  }
  const keySize = validateKeySize(raw.keyAlgorithm, raw.keySize);

  const rotation = raw.keyRotationPolicy;
  if (!rotation || typeof rotation !== "object" || Array.isArray(rotation)) {
    throw profileError("renewalProfile.keyRotationPolicy is invalid");
  }
  if (typeof rotation.rotateOnRenew !== "boolean") {
    throw profileError(
      "renewalProfile.keyRotationPolicy.rotateOnRenew is invalid",
    );
  }

  // A Windows IIS profile always maps to OS-store-managed CNG enrollment.
  // Keep explicit stored intent visible: never silently turn reuse into rotation.
  if (["windows-iis", "windows-cert-store"].includes(raw.target?.type) && rotation.rotateOnRenew === false) {
    throw profileError("WINDOWS_ACME_KEY_REUSE_UNSUPPORTED: Windows store renewal requires keyRotationPolicy.rotateOnRenew=true");
  }

  const preferredChain = optionalStringOrNull(
    raw.preferredChain,
    "preferredChain",
    256,
  );

  const ca = raw.ca;
  if (!ca || typeof ca !== "object" || Array.isArray(ca)) {
    throw profileError("renewalProfile.ca is invalid");
  }
  if (!isValidHttpUrl(ca.endpoint)) {
    throw profileError(
      "renewalProfile.ca.endpoint is invalid",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }
  const accountRef = optionalStringOrNull(ca.accountRef, "ca.accountRef", 128);
  const eabRef = optionalStringOrNull(ca.eabRef, "ca.eabRef", 128);

  const acme = raw.acme;
  if (!acme || typeof acme !== "object" || Array.isArray(acme)) {
    throw profileError("renewalProfile.acme is invalid");
  }
  if (!ACME_KIND_SET.has(acme.kind)) {
    throw profileError("renewalProfile.acme.kind is invalid");
  }
  const commandRef = requireString(
    acme.commandRef,
    "acme.commandRef",
    128,
    COMMAND_REF_PATTERN,
  );

  // DNS-01 is the default. A profile names either a DNS provider and zone or
  // an HTTP-01 challenge, never both.
  let validation;
  if (raw.challenge === undefined) {
    const dns = raw.dns;
    if (!dns || typeof dns !== "object" || Array.isArray(dns)) {
      throw profileError("renewalProfile.dns is invalid");
    }
    const dnsProvider = requireString(
      dns.provider,
      "dns.provider",
      64,
      DNS_PROVIDER_PATTERN,
    );
    const dnsZone = requireString(dns.zone, "dns.zone", 255);
    validation = { dns: { provider: dnsProvider, zone: dnsZone } };
  } else {
    validation = { challenge: validateHttp01Challenge(raw, sans) };
  }

  if (
    !Array.isArray(raw.deploymentTargets) ||
    raw.deploymentTargets.length < (raw.publicationDestination || raw.target?.type === "windows-cert-store" ? 0 : 1) ||
    raw.deploymentTargets.length > 32
  ) {
    throw profileError(
      "renewalProfile.deploymentTargets must contain at least one target",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }
  const deploymentTargets = raw.deploymentTargets.map((target, index) =>
    validateTarget(target, `deploymentTargets[${index}]`),
  );

  const target = validateTarget(raw.target || deploymentTargets[0], "target");
  if (target.type === "windows-cert-store" && (deploymentTargets.length !== 0 || raw.publicationDestination ||
      raw.verification?.requireMatch !== false || raw.verification?.host != null || raw.verification?.port != null)) {
    throw profileError("Machine-store renewal must not configure service deployment or verification");
  }
  if (raw.publicationDestination) {
    require("./materialDistribution").validateDistributionContract("publication", {
      ...raw.publicationDestination, materialVersionId: "00000000-0000-5000-8000-000000000000",
    });
    if (deploymentTargets.length || target.type !== "domain" || target.certPath || raw.verification?.requireMatch) throw profileError("Publication profiles cannot deploy a local target");
  }

  const verification = raw.verification;
  if (
    !verification ||
    typeof verification !== "object" ||
    Array.isArray(verification)
  ) {
    throw profileError("renewalProfile.verification is invalid");
  }
  if (typeof verification.requireMatch !== "boolean") {
    throw profileError("renewalProfile.verification.requireMatch is invalid");
  }
  const verifyHost = optionalStringOrNull(
    verification.host,
    "verification.host",
    255,
  );
  let verifyPort = null;
  if (verification.port !== undefined && verification.port !== null) {
    if (
      !Number.isInteger(verification.port) ||
      verification.port < 1 ||
      verification.port > 65535
    ) {
      throw profileError("renewalProfile.verification.port is invalid");
    }
    verifyPort = verification.port;
  }
  if (verification.requireMatch && !verifyHost) {
    throw profileError(
      "renewalProfile.verification.host is required when requireMatch is true",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }

  return {
    schemaVersion: RENEWAL_PROFILE_SCHEMA_VERSION,
    profileId:
      raw.profileId === undefined || raw.profileId === null
        ? null
        : requireString(String(raw.profileId), "profileId", 128),
    profileName: optionalStringOrNull(raw.profileName, "profileName", 256),
    sanPolicy: {
      mode: sanPolicyRaw.mode,
      sans,
      allowWildcards: sanPolicyRaw.allowWildcards,
    },
    keyAlgorithm: raw.keyAlgorithm,
    keySize,
    keyRotationPolicy: { rotateOnRenew: rotation.rotateOnRenew },
    preferredChain,
    ca: {
      endpoint: ca.endpoint.trim(),
      accountRef,
      eabRef,
    },
    acme: {
      kind: acme.kind,
      commandRef,
    },
    ...validation,
    deploymentTargets,
    target,
    verification: {
      host: verifyHost,
      port: verifyPort,
      requireMatch: verification.requireMatch,
    },
    ...(raw.publicationDestination ? { publicationDestination: { ...raw.publicationDestination } } : {}),
  };
}

/**
 * Resolve SANs for the job snapshot from the profile policy and the
 * managed certificate inventory row.
 */
function resolveSans(sanPolicy, certificate) {
  const mode = sanPolicy?.mode || "inherit";
  if (mode === "exact" || mode === "template") {
    if (Array.isArray(sanPolicy.sans) && sanPolicy.sans.length > 0) {
      return sanPolicy.sans.map((san) => String(san).trim()).filter(Boolean);
    }
  }
  // inherit (default): certificate SANs, falling back to common_name.
  const fromCert = Array.isArray(certificate?.subject_alt_names)
    ? certificate.subject_alt_names
        .map((san) => (typeof san === "string" ? san.trim() : ""))
        .filter(Boolean)
    : [];
  if (fromCert.length > 0) return fromCert;
  if (
    typeof certificate?.common_name === "string" &&
    certificate.common_name.trim()
  ) {
    return [certificate.common_name.trim()];
  }
  return [];
}

function parseProfilePublicMetadata(value) {
  if (value === null || value === undefined) return {};
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? parsed
        : {};
    } catch (_error) {
      return {};
    }
  }
  if (typeof value === "object" && !Array.isArray(value)) return value;
  return {};
}

/**
 * Build an immutable renewal-profile snapshot for a due certificate.
 * Throws CERTOPS_RENEWAL_PROFILE_INCOMPLETE when the live profile cannot
 * produce a complete, agent-executable contract.
 */
function resolveRenewalProfileSnapshot(certificate) {
  if (!certificate?.profile_id) {
    throw profileError(
      "Certificate has no linked renewal profile",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }

  const publicMetadata = parseProfilePublicMetadata(
    certificate.profile_public_metadata,
  );
  const source = publicMetadata.renewalProfile;
  if (!source || typeof source !== "object" || Array.isArray(source)) {
    throw profileError(
      "certificate_profiles.public_metadata.renewalProfile is missing",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }

  const sans = resolveSans(source.sanPolicy, certificate);
  if (sans.length === 0) {
    throw profileError(
      "Resolved SAN list is empty",
      CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
    );
  }

  const candidate = {
    ...source,
    schemaVersion: source.schemaVersion ?? RENEWAL_PROFILE_SCHEMA_VERSION,
    profileId: String(certificate.profile_id),
    profileName:
      typeof certificate.profile_name === "string"
        ? certificate.profile_name
        : source.profileName ?? null,
    sanPolicy: {
      mode: source.sanPolicy?.mode || "inherit",
      sans,
      allowWildcards: source.sanPolicy?.allowWildcards === true,
    },
  };

  // Fill keyRotationPolicy.rotateOnRenew from inventory key_mode when the
  // live profile omits it. Windows CNG enrollment requires a fresh key;
  // an explicitly stored false above is preserved and rejected, never rewritten.
  if (
    !candidate.keyRotationPolicy ||
    typeof candidate.keyRotationPolicy !== "object"
  ) {
    const keyMode = certificate.key_mode || certificate.profile_key_mode;
    candidate.keyRotationPolicy = {
      rotateOnRenew:
        keyMode === "agent-local" || keyMode === "proxy-agent-local" ||
        (keyMode === "os-store-managed" && candidate.target?.type === "windows-iis"),
    };
  }

  return validateRenewalProfile(candidate);
}

/**
 * Map a validated renewal profile snapshot onto the blessed agent execution
 * fields stored alongside it on the job payload.
 */
function executionFieldsFromRenewalProfile(profile) {
  const fields = {
    commandRef: profile.acme.commandRef,
    caEndpoint: profile.ca.endpoint,
    acmeKind: profile.acme.kind,
    keyAlgorithm: profile.keyAlgorithm,
    keySize: profile.keySize,
    keyRotation: profile.keyRotationPolicy.rotateOnRenew,
    ...(profile.challenge
      ? { challengeType: profile.challenge.type, webrootRef: profile.challenge.webrootRef }
      : { dnsProvider: profile.dns.provider, dnsZone: profile.dns.zone }),
    target: {
      type: profile.target.type,
      reference: profile.target.reference,
    },
    sans: [...profile.sanPolicy.sans],
    // Full multi-target list for agent deploy; primary target fields below
    // remain for single-destination backward compatibility.
    deploymentTargets: profile.deploymentTargets.map((t) => ({ ...t })),
  };
  if (profile.publicationDestination) {
    delete fields.deploymentTargets;
    fields.keyMode = "vault-managed";
    if (profile.preferredChain) fields.preferredChain = profile.preferredChain;
    if (profile.ca.accountRef) fields.accountRef = profile.ca.accountRef;
    if (profile.ca.eabRef) fields.eabRef = profile.ca.eabRef;
    return fields;
  }
  if (profile.target.type === "windows-cert-store") {
    fields.keyMode = "os-store-managed";
    fields.target.store = "My";
    delete fields.deploymentTargets;
  } else if (profile.target.type === "windows-iis") {
    // Mirrors issuance.js's WINDOWS_IIS_ISSUANCE_KEY_MODE: the agent's
    // executeJob dispatch (packages/agent/src/index.js) reads job.keyMode
    // directly off the top-level payload to route to the CNG-native
    // executor, and resolveJobDeployTargets' single-target fallback reads
    // job.target.store/binding/thumbprintSha1 -- without these, a
    // windows-iis renew job would fall through to the filesystem path
    // below, which requires a certPath a windows-iis target never has.
    fields.keyMode = "os-store-managed";
    fields.target.store = profile.target.store;
    fields.target.binding = { ...profile.target.binding };
    fields.target.thumbprintSha1 = profile.target.thumbprintSha1;
  } else {
    if (profile.target.certPath) {
      fields.certPath = profile.target.certPath;
    } else {
      const withPath = profile.deploymentTargets.find((t) => t.certPath);
      if (withPath?.certPath) fields.certPath = withPath.certPath;
    }
    if (profile.target.keyPath) {
      fields.keyPath = profile.target.keyPath;
    } else {
      const withKey = profile.deploymentTargets.find((t) => t.keyPath);
      if (withKey?.keyPath) fields.keyPath = withKey.keyPath;
    }
    if (profile.target.chainPath) {
      fields.chainPath = profile.target.chainPath;
    } else {
      const withChain = profile.deploymentTargets.find((t) => t.chainPath);
      if (withChain?.chainPath) fields.chainPath = withChain.chainPath;
    }
  }
  const reload = profile.deploymentTargets.find((t) => t.reloadService);
  if (reload?.reloadService) {
    fields.reloadService = reload.reloadService;
    // The agent refuses a reload job that names no command references.
    if (reload.reloadCommandRefs) {
      fields.reloadCommandRefs = { ...reload.reloadCommandRefs };
    }
  }
  if (profile.verification.host) {
    fields.verifyHost = profile.verification.host;
    if (profile.verification.port != null) {
      fields.verifyPort = profile.verification.port;
    }
  }
  if (profile.preferredChain) {
    fields.preferredChain = profile.preferredChain;
  }
  // Opaque agent-local refs only — never EAB HMAC material (D5 / ADR-0001).
  if (profile.ca.accountRef) {
    fields.accountRef = profile.ca.accountRef;
  }
  if (profile.ca.eabRef) {
    fields.eabRef = profile.ca.eabRef;
  }
  return fields;
}

/**
 * Shared shape for the audit-metadata fields every CertOps audit event
 * touching a deployment target should carry. certPath is the substitute for
 * file-path targets; a windows-iis target has no certPath (ADR-0012
 * decisions 1 and 10: its destination is a machine certificate store + IIS
 * binding, not a file), so these are the substitute for that case. Accepts
 * either a job-payload `target` object ({ type, store, binding }) or
 * undefined/null, and always returns every key so callers can spread the
 * result into `metadata` without conditional logic at each call site.
 */
function windowsIisTargetAuditFields(target) {
  const targetType =
    target && typeof target === "object" && typeof target.type === "string"
      ? target.type
      : null;
  if (targetType !== "windows-iis") {
    return {
      targetType,
      windowsStore: null,
      windowsBindingSite: null,
      windowsBindingPort: null,
      windowsBindingSniHost: null,
    };
  }
  const binding =
    target.binding && typeof target.binding === "object"
      ? target.binding
      : null;
  return {
    targetType,
    windowsStore: typeof target.store === "string" ? target.store : null,
    windowsBindingSite:
      binding && typeof binding.site === "string" ? binding.site : null,
    windowsBindingPort:
      binding && Number.isSafeInteger(binding.port) ? binding.port : null,
    windowsBindingSniHost:
      binding && typeof binding.sniHost === "string"
        ? binding.sniHost
        : null,
  };
}

/**
 * Build a complete renew job payload: immutable profile snapshot + agent
 * execution fields. Used by the scheduler at schedule time.
 */
function buildRenewalJobPayload({ certificate, reason = "expiry-threshold" }) {
  const renewalProfile = resolveRenewalProfileSnapshot(certificate);
  if (renewalProfile.target.type === "windows-cert-store" && !certificate.deployed_agent_id) {
    throw profileError("Machine-store renewal requires the original owning agent", CERTOPS_RENEWAL_PROFILE_INCOMPLETE);
  }
  const executionFields = executionFieldsFromRenewalProfile(renewalProfile);
  if (renewalProfile.publicationDestination) {
    const crypto = require("node:crypto");
    const bytes = crypto.createHash("sha256").update(`renew-material:${certificate.workspace_id}:${certificate.id}:${new Date(certificate.not_after).toISOString()}`).digest().subarray(0, 16);
    bytes[6] = (bytes[6] & 15) | 0x50; bytes[8] = (bytes[8] & 63) | 0x80;
    const hex = bytes.toString("hex");
    executionFields.publication = { ...renewalProfile.publicationDestination,
      materialVersionId: `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}` };
  }
  return {
    certificateId: String(certificate.id),
    notAfter: new Date(certificate.not_after).toISOString(),
    reason,
    renewalProfile,
    ...executionFields,
  };
}

// Every execution field for a manual/bulk renewal is authoritative from the
// certificate's stored profile (buildRenewalJobPayload above); `reason` is
// the one field that function already treats as caller-supplied (the
// scheduler gets "expiry-threshold", a human-triggered renewal may want to
// say why), so it's the only field this allowlist grants. Anything else is
// refused rather than silently dropped or applied.
const RENEWAL_MANUAL_OVERRIDE_FIELDS = Object.freeze(["reason"]);
const RENEWAL_MANUAL_OVERRIDE_FIELD_SET = new Set(
  RENEWAL_MANUAL_OVERRIDE_FIELDS,
);
const MAX_RENEWAL_OVERRIDE_REASON_LENGTH = 256;

function overrideError(message) {
  return profileError(message, CERTOPS_RENEWAL_OVERRIDE_INVALID);
}

/**
 * Validates a manual/bulk renewal request's override object against
 * RENEWAL_MANUAL_OVERRIDE_FIELDS, returning normalized values (today, just
 * `reason`). Any key outside the allowlist fails the whole request.
 */
function validateRenewalManualOverrides(overrides) {
  if (overrides === undefined || overrides === null) return {};
  if (typeof overrides !== "object" || Array.isArray(overrides)) {
    throw overrideError("renewal override payload must be an object");
  }
  const unknownField = Object.keys(overrides).find(
    (key) => !RENEWAL_MANUAL_OVERRIDE_FIELD_SET.has(key),
  );
  if (unknownField) {
    throw overrideError(
      `'${unknownField}' cannot be overridden on this renew job; only ` +
        `${RENEWAL_MANUAL_OVERRIDE_FIELDS.join(", ")} may be overridden ` +
        "here, every other execution field is resolved from the " +
        "certificate's stored renewal profile",
    );
  }
  const normalized = {};
  if (
    Object.prototype.hasOwnProperty.call(overrides, "reason") &&
    overrides.reason !== undefined &&
    overrides.reason !== null
  ) {
    try {
      normalized.reason = requireString(
        overrides.reason,
        "reason",
        MAX_RENEWAL_OVERRIDE_REASON_LENGTH,
      );
    } catch (error) {
      throw overrideError(error?.message || "reason is invalid");
    }
  }
  return normalized;
}

/**
 * The canonical materializer for a manual/bulk renewal of an already-
 * profiled certificate. Resolves the full payload from the certificate's
 * stored profile via buildRenewalJobPayload first, then layers the
 * caller's allowlisted overrides on top - an override can never reach
 * resolveRenewalProfileSnapshot or validateRenewalProfile.
 */
function buildManualRenewalJobPayload({
  certificate,
  defaultReason,
  overrides,
} = {}) {
  const normalizedOverrides = validateRenewalManualOverrides(overrides);
  const reason =
    normalizedOverrides.reason !== undefined
      ? normalizedOverrides.reason
      : defaultReason;
  return reason === undefined
    ? buildRenewalJobPayload({ certificate })
    : buildRenewalJobPayload({ certificate, reason });
}

module.exports = {
  ACME_KINDS,
  AUTO_RENEW_DISABLED_PROFILE_STATUSES,
  CERTOPS_RENEWAL_OVERRIDE_INVALID,
  CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
  CERTOPS_RENEWAL_PROFILE_INVALID,
  KEY_ALGORITHMS,
  MAX_RENEWAL_OVERRIDE_REASON_LENGTH,
  RENEWAL_MANUAL_OVERRIDE_FIELDS,
  RENEWAL_PROFILE_SCHEMA_VERSION,
  SAN_POLICY_MODES,
  TARGET_TYPES,
  WINDOWS_IIS_SITE_PATTERN,
  WINDOWS_SNI_HOST_PATTERN,
  WINDOWS_STORE_NAME_PATTERN,
  buildManualRenewalJobPayload,
  buildRenewalJobPayload,
  executionFieldsFromRenewalProfile,
  resolveRenewalProfileSnapshot,
  resolveSans,
  validateRenewalManualOverrides,
  validateRenewalProfile,
  windowsIisTargetAuditFields,
};
