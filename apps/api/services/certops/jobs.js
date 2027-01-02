"use strict";

const crypto = require("node:crypto");
const { pool } = require("../../db/database");
const { SOLO_CONFIRMATION } = require("./jobApprovalAuthority");
const {
  CERTOPS_HTTP01_PLATFORM_UNSUPPORTED,
  HTTP01_CHALLENGE,
  cannotServeHttp01,
  findHttp01Problem,
  usesHttp01,
} = require("./acmeChallenge");
const {
  assertNoUnredactedGenericSecretMaterial,
  containsPrivateKeyMaterial,
  fieldNameLooksGenericSecret,
  fieldNameLooksPrivateKeyMaterial,
} = require("../../utils/secretMaterial");
const {
  CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
  CERTOPS_RENEWAL_PROFILE_INVALID,
  AUTO_RENEW_DISABLED_PROFILE_STATUSES,
  buildManualRenewalJobPayload,
  validateRenewalManualOverrides,
  validateRenewalProfile,
} = require("./renewalProfile");
const {
  CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED,
  assertRenewalPerCaCapacityAvailable,
} = require("./renewalCapacity");
const {
  resolveAgentJobRoutingRequirements,
} = require("./agentJobEligibility");
const {
  attachJobPendingReasons,
  markAdcsJob,
} = require("./jobPendingReason");
const { attachUserDisplayNames } = require("./userDisplayNames");
const { attachJobSubjectNames } = require("./jobSubjectNames");
const { normalizeCertificateSearchQuery } = require("./certificateIdentity");

const CERTOPS_JOB_INVALID = "CERTOPS_JOB_INVALID";
const CERTOPS_RENEWAL_ALREADY_IN_PROGRESS = "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS";
const CERTOPS_JOB_NOT_FOUND = "CERTOPS_JOB_NOT_FOUND";
const CERTOPS_JOB_OPERATION_INVALID = "CERTOPS_JOB_OPERATION_INVALID";
const CERTOPS_JOB_SOURCE_INVALID = "CERTOPS_JOB_SOURCE_INVALID";
const CERTOPS_JOB_STATUS_INVALID = "CERTOPS_JOB_STATUS_INVALID";
const CERTOPS_JOB_STATUS_TRANSITION_INVALID =
  "CERTOPS_JOB_STATUS_TRANSITION_INVALID";
const CERTOPS_JOB_IDEMPOTENCY_CONFLICT =
  "CERTOPS_JOB_IDEMPOTENCY_CONFLICT";
const CERTOPS_JOB_LOG_EVENT_TYPE_INVALID =
  "CERTOPS_JOB_LOG_EVENT_TYPE_INVALID";
const CERTOPS_JOB_METADATA_INVALID = "CERTOPS_JOB_METADATA_INVALID";
const CERTOPS_JOB_WORKSPACE_REQUIRED = "CERTOPS_JOB_WORKSPACE_REQUIRED";
const CERTOPS_JOB_EXECUTION_FIELD_INVALID =
  "CERTOPS_JOB_EXECUTION_FIELD_INVALID";
const CERTOPS_JOB_EXECUTION_FIELD_REQUIRED =
  "CERTOPS_JOB_EXECUTION_FIELD_REQUIRED";
const CERTOPS_JOB_MODE_INVALID = "CERTOPS_JOB_MODE_INVALID";
const CERTOPS_JOB_MODE_TERMINAL_INVALID =
  "CERTOPS_JOB_MODE_TERMINAL_INVALID";
const CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE =
  "CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE";
const CERTOPS_CERTIFICATE_NOT_RENEWABLE = "CERTOPS_CERTIFICATE_NOT_RENEWABLE";
const CERTOPS_RENEWAL_AUTO_RENEW_DISABLED = "CERTOPS_RENEWAL_AUTO_RENEW_DISABLED";
const PRIVATE_KEY_MATERIAL_REJECTED = "PRIVATE_KEY_MATERIAL_REJECTED";

// Job execution mode. Persisted on certificate_jobs.mode and included in the
// signed dispatch payload. Required at creation; immutable afterwards.
// "dry_run" must NEVER terminate as "succeeded"; use "dry_run_complete".
// See COORDINATION-B4.md at the worktree root.
const JOB_MODES = Object.freeze(["real", "dry_run"]);
const JOB_MODE_SET = new Set(JOB_MODES);
const DEFAULT_JOB_MODE = "real";

const JOB_STATUSES = Object.freeze([
  "pending_approval",
  "approved",
  "rejected",
  "pending",
  "claimed",
  "running",
  "succeeded",
  "failed",
  "blocked",
  "cancelled",
  // Terminal outcome for mode === "dry_run" only. Never use "succeeded" for
  // dry-run jobs (no keygen/renew/deploy/reload/verify actually ran).
  "dry_run_complete",
  // Terminal outcome when a lease was renewed (a side effect may have
  // occurred) but the agent never reported a result. Requires manual
  // operator reconciliation instead of a silent retry or success/failure.
  "orphaned_unknown_effect",
  // Terminal for this job while its enrollment waits on the issuer
  // (ADR-0014). A later continue-enrollment job picks up the enrollment.
  "awaiting_issuer",
]);
const JOB_STATUS_SET = new Set(JOB_STATUSES);

const LOG_STATUSES = JOB_STATUSES;
const LOG_STATUS_SET = new Set(LOG_STATUSES);

const TERMINAL_JOB_STATUSES = new Set([
  "rejected",
  "succeeded",
  "failed",
  "blocked",
  "cancelled",
  "dry_run_complete",
  "orphaned_unknown_effect",
  "awaiting_issuer",
]);
const ACTIVE_JOB_STATUSES = new Set(
  JOB_STATUSES.filter((status) => !TERMINAL_JOB_STATUSES.has(status)),
);
const ACTIVE_JOB_STATUS_ORDER = Object.freeze([
  "pending_approval",
  "approved",
  "pending",
  "claimed",
  "running",
]);
const ACTIVE_JOB_STATUS_RANK = new Map(
  ACTIVE_JOB_STATUS_ORDER.map((status, index) => [status, index]),
);
// A fresh job (pending) or a claimed one can reach a terminal outcome from a
// single executor event, not just via an intermediate "running" event. The
// documented minimal executor flow (docs/certops/executor-api.md, section 6)
// posts exactly one job.completed event against a job that has never been
// reported as started; requiring job.accepted/job.started first would break
// that flow for executors that do not report intermediate progress.
const JOB_STATUS_TRANSITIONS = Object.freeze({
  pending_approval: new Set(["approved", "rejected", "cancelled"]),
  approved: new Set(["pending", "rejected", "cancelled"]),
  pending: new Set([
    "claimed",
    "running",
    "succeeded",
    "failed",
    "rejected",
    "blocked",
    "cancelled",
    "dry_run_complete",
    "awaiting_issuer",
  ]),
  claimed: new Set([
    "running",
    "succeeded",
    "failed",
    "rejected",
    "blocked",
    "cancelled",
    "dry_run_complete",
    "orphaned_unknown_effect",
    "awaiting_issuer",
  ]),
  running: new Set([
    "succeeded",
    "failed",
    "rejected",
    "blocked",
    "cancelled",
    "dry_run_complete",
    "orphaned_unknown_effect",
    "awaiting_issuer",
  ]),
  rejected: new Set(),
  succeeded: new Set(),
  failed: new Set(),
  blocked: new Set(),
  cancelled: new Set(),
  dry_run_complete: new Set(),
  orphaned_unknown_effect: new Set(),
  awaiting_issuer: new Set(),
});

// "issue" requests a brand-new certificate that TokenTimer does not track
// yet. It is a control-plane-only operation: the agent never sees it, because
// signed dispatch translates it to the wire-level action "renew" (identical
// execution). See docs/adr/0008-certops-upfront-issuance.md.
// "protocol_smoke" is a diagnostic-only operation (ADR-0012 decisions 2 and
// 7): it never touches certificate material, is only ever assigned to an
// agent whose server-assigned agent_kind is 'diagnostic' (see
// agentDispatch.js claimJobs), and can only be created by the dedicated
// diagnostic-bootstrap service (createCertificateJob refuses it below), so
// it is excluded from certificate quotas, per-CA limits, approval flows,
// and renewal alerts by construction rather than by an operation-name
// exclusion list scattered across those subsystems.
//
// "distribute-trust"/"revoke-trust" (ADR-0012 decisions 4-6 and 14) install
// or remove a root/intermediate CA in a machine trust store. A trust anchor
// has no private key and no renewal, so these two operations are a distinct
// family from every certificate operation above: TRUST_ANCHOR_OPERATIONS
// below is the routing key every trust-exclusion guard in this file (and in
// renewalScheduler.js / renewalProfileDerivation.js) checks against, rather
// than each guard re-deriving "is this a trust op" ad hoc.
const JOB_OPERATIONS = Object.freeze([
  "issue",
  "renew",
  "deploy",
  "deploy-from-store",
  "cleanup-from-store",
  "reconcile-from-store",
  "reload",
  "revoke",
  "revoke-from-issuer",
  // Read-only status check of an issuer revocation request.
  "verify-issuer-revocation",
  "noop",
  "protocol_smoke",
  "distribute-trust",
  "revoke-trust",
  // ADR-0014: continuation of an enrollment after awaiting_issuer. Created
  // only by the enrollment scheduler (allowEnrollmentContinuation), never
  // through the general createCertificateJob path.
  "continue-enrollment",
  // Read-only AD CS issuer validation. Created only by the issuer service.
  "adcs-preflight",
  "adcs-installation-proof",
]);
const JOB_OPERATION_SET = new Set(JOB_OPERATIONS);

const TRUST_ANCHOR_OPERATIONS = Object.freeze([
  "distribute-trust",
  "revoke-trust",
]);
const TRUST_ANCHOR_OPERATION_SET = new Set(TRUST_ANCHOR_OPERATIONS);

/**
 * True when operation is one of the trust-anchor operations. The single
 * predicate every by-construction exclusion guard (renewal scheduler,
 * ADR-0010 derivation, the automation-source guard below) calls, so the
 * definition of "trust operation" cannot drift between call sites.
 */
function isTrustAnchorOperation(operation) {
  return TRUST_ANCHOR_OPERATION_SET.has(operation);
}

const JOB_SOURCES = Object.freeze([
  "api",
  "executor",
  "system",
  "automation",
  "domain-monitor",
  "endpoint-monitor",
  "control-plane",
  "external",
  // This provenance is assigned only by the human provision-intent service.
  // It distinguishes narrow controller commands from generic deploy jobs.
  "controller_provisioning",
]);
const JOB_SOURCE_SET = new Set(JOB_SOURCES);

// Immutable at insert: agent claim path only sees 'agent'; controller
// provisioning delivery only sees 'controller'.
const JOB_EXECUTOR_KINDS = Object.freeze(["agent", "controller"]);
const JOB_EXECUTOR_KIND_SET = new Set(JOB_EXECUTOR_KINDS);
const CONTROLLER_PROVISIONING_JOB_SOURCE = "controller_provisioning";

const SUBJECT_TYPES = Object.freeze([
  "managed_certificate",
  "certificate_instance",
  "certificate_target",
  "token",
  "domain",
  "endpoint",
  "external",
  // A trust anchor (root/intermediate CA distributed to machine trust
  // stores, ADR-0012 decision 6) has no private key and no
  // managed_certificates row, so it is a subject in its own right rather
  // than a certificate.
  "trust_anchor",
]);
const SUBJECT_TYPE_SET = new Set(SUBJECT_TYPES);

const JOB_LOG_EVENT_TYPES = Object.freeze([
  "job.created",
  "job.accepted",
  "job.started",
  "job.progress",
  "job.completed",
  "job.failed",
  "job.rejected",
  "job.cancelled",
  "job.status_updated",
  "evidence.attached",
  // Approval gate lifecycle (kept in sync with the migration-25 CHECK
  // constraint on certificate_job_log.event_type).
  "approval.granted",
  "approval.rejected",
  "approval.invalidated",
]);
const JOB_LOG_EVENT_TYPE_SET = new Set(JOB_LOG_EVENT_TYPES);

// Derive origin from the workspace-scoped request, even after revocation.
// Keep machine jobs unattributed to a human and never return creator or token IDs.
const AUTOMATION_REQUEST_CREATORS = `
  ARRAY(
    SELECT t.created_by
      FROM operator_action_requests r
      JOIN workspace_automation_tokens t
        ON t.workspace_id = r.workspace_id AND t.id = r.automation_token_id
     WHERE r.workspace_id = certificate_jobs.workspace_id AND r.job_id = certificate_jobs.id
       AND r.automation_token_id IS NOT NULL
  ) AS automation_request_creators`;

function automationRequestOrigin(row, viewerUserId) {
  if (!row.automation_request_creators?.length) return {};
  return {
    requestedViaAutomationToken: true,
    isAutomationTokenCreator: viewerUserId != null && row.automation_request_creators.some(
      id => id != null && String(id) === String(viewerUserId),
    ),
  };
}

const SAFE_JOB_SELECT_FIELDS = `
  id,
  workspace_id,
  operation,
  status,
  mode,
  source,
  executor_kind,
  requested_by_user_id,
  requested_by_api_token_id,
  requested_by_connection_id,
  idempotency_key,
  creation_request_hash,
  subject_type,
  subject_id,
  certificate_identity_id,
  payload,
  result_metadata,
  error_code,
  error_message,
  claimed_by_agent_id,
  claimed_by_controller_cluster_id,
  claim_id,
  lease_expires_at,
  lease_renewed_at,
  attempt_count,
  max_attempts,
  next_attempt_at,
  scheduled_for,
  assigned_agent_id,
  required_target_selector,
  required_dns_provider,
  required_command_profile,
  approved_by_user_id,
  approval_authority,
  approved_at,
  approved_payload_hash,
  approved_canonical_intent_hash,
  needs_operator_reconciliation,
  reconciliation_reason,
  created_at,
  updated_at,
  queued_at,
  started_at,
  completed_at,
  canceled_at,
  enrollment_id
`;

const SAFE_JOB_LOG_SELECT_FIELDS = `
  id,
  workspace_id,
  job_id,
  event_type,
  status,
  message,
  metadata,
  created_by_user_id,
  created_by_api_token_id,
  created_at
`;

const MAX_SCAN_DEPTH = 12;
const MAX_TEXT_LENGTH = 1024;
const MAX_SHORT_TEXT_LENGTH = 128;

const FORBIDDEN_KEY_BEARING_FIELD_FRAGMENTS = Object.freeze(["pem"]);

function serviceError(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function privateMaterialError() {
  return serviceError(
    "Private key or secret material is not accepted in CertOps job metadata",
    PRIVATE_KEY_MATERIAL_REJECTED,
  );
}

function metadataError(message = "Invalid CertOps public metadata") {
  return serviceError(message, CERTOPS_JOB_METADATA_INVALID);
}

function dateToIso(value) {
  if (!value) return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function parseJsonb(value) {
  if (value === null || value === undefined) return {};
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch (_error) {
      return {};
    }
  }
  return value;
}

function normalizeWorkspaceId(value) {
  const workspaceId = typeof value === "string" ? value.trim() : "";
  if (!workspaceId) {
    throw serviceError(
      "Workspace is required for CertOps jobs",
      CERTOPS_JOB_WORKSPACE_REQUIRED,
    );
  }
  return workspaceId;
}

function normalizeRequiredId(value, code = CERTOPS_JOB_INVALID) {
  const id = typeof value === "string" ? value.trim() : "";
  if (!id) throw serviceError("CertOps identifier is required", code);
  return id;
}

function normalizeOptionalShortText(value, fieldName) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > MAX_SHORT_TEXT_LENGTH) {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  assertSafePublicValue(trimmed);
  return trimmed;
}

function normalizeRequesterIdentity(value, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
    }
    return String(value);
  }
  if (typeof value !== "string") {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_SHORT_TEXT_LENGTH) {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  assertSafePublicValue(trimmed);
  return trimmed;
}

function normalizeOptionalPublicText(value, fieldName, maxLength = MAX_TEXT_LENGTH) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > maxLength) {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  assertSafePublicValue(trimmed);
  return trimmed;
}

function normalizeOptionalDate(value, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_JOB_INVALID);
  }
  assertSafePublicValue(date.toISOString());
  return date;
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

const JOB_CREATED_SINCE_INTERVALS = Object.freeze({
  "24h": "24 hours",
  "7d": "7 days",
  "30d": "30 days",
});

function normalizeJobCreatedSince(value) {
  if (value === undefined || value === null || value === "") return null;
  return JOB_CREATED_SINCE_INTERVALS[String(value)] || null;
}

function normalizeJobSearchQuery(value) {
  const q = String(value || "")
    .trim()
    .slice(0, 128);
  if (!q) return null;
  const { fingerprintNeedle } = normalizeCertificateSearchQuery(q);
  return { q, fingerprintNeedle };
}

/** Escape `\`, `%`, and `_` so ILIKE treats the query as a literal substring. */
function escapeIlikePattern(value) {
  return String(value).replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_");
}

function normalizedFieldName(value) {
  return String(value || "")
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

function fieldNameLooksForbidden(fieldName) {
  const normalized = normalizedFieldName(fieldName);
  return (
    fieldNameLooksPrivateKeyMaterial(fieldName) ||
    fieldNameLooksGenericSecret(fieldName) ||
    FORBIDDEN_KEY_BEARING_FIELD_FRAGMENTS.some((fragment) =>
      normalized.includes(fragment),
    )
  );
}

function assertSafePublicValue(value, depth = 0, seen = new WeakSet()) {
  if (depth > MAX_SCAN_DEPTH) throw privateMaterialError();
  if (containsPrivateKeyMaterial(value)) throw privateMaterialError();

  if (value === null || value === undefined) return;

  if (typeof value === "string") {
    // Direct persistence callers receive a strict public-metadata boundary.
    // Executor ingestion redacts first; all other callers must supply content
    // that is already redacted rather than persisting raw generic secrets.
    assertNoUnredactedGenericSecretMaterial(value);
    return;
  }

  if (
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return;
  }

  if (
    typeof value === "bigint" ||
    typeof value === "function" ||
    typeof value === "symbol" ||
    Buffer.isBuffer(value)
  ) {
    throw metadataError();
  }

  if (Array.isArray(value)) {
    for (const item of value) {
      assertSafePublicValue(item, depth + 1, seen);
    }
    return;
  }

  if (typeof value === "object") {
    if (seen.has(value)) throw privateMaterialError();
    seen.add(value);
    for (const [key, item] of Object.entries(value)) {
      if (fieldNameLooksForbidden(key)) throw privateMaterialError();
      assertSafePublicValue(item, depth + 1, seen);
    }
    seen.delete(value);
    return;
  }

  throw metadataError();
}

function cloneJsonValue(value, depth = 0) {
  if (depth > MAX_SCAN_DEPTH) throw privateMaterialError();
  if (value === null) return null;
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => cloneJsonValue(item, depth + 1));
  }
  if (value && typeof value === "object" && !Buffer.isBuffer(value)) {
    const result = {};
    for (const [key, item] of Object.entries(value)) {
      if (item === undefined) continue;
      result[key] = cloneJsonValue(item, depth + 1);
    }
    return result;
  }
  throw metadataError();
}

function normalizePublicObject(value, fieldName) {
  if (value === undefined || value === null) return {};
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw metadataError(`${fieldName} must be a public metadata object`);
  }
  assertSafePublicValue(value);
  return cloneJsonValue(value);
}

function normalizeEnum(value, allowedSet, code, fieldName, fallback = null) {
  const raw = value === undefined || value === null ? fallback : value;
  if (typeof raw !== "string") {
    throw serviceError(`${fieldName} is invalid`, code);
  }
  const trimmed = raw.trim();
  if (!allowedSet.has(trimmed)) {
    throw serviceError(`${fieldName} is invalid`, code);
  }
  return trimmed;
}

// --- Execution-field validation (job-payload.schema.json bounds) ---
//
// The stored certificate_jobs payload may carry the execution fields the
// agent consumes for renew/deploy/reload (blessed execution fields). This
// validator mirrors the schema constraints so a malformed field is rejected
// at creation instead of at dispatch. certificatePem is deliberately NOT in
// this list: the persistence boundary (fieldNameLooksForbidden's "pem" ban)
// rejects it, because certificate PEM is attached only at signed dispatch
// time and never stored in the payload column.

const ACME_KINDS = Object.freeze(["certbot", "acme.sh"]);
const ACME_KIND_SET = new Set(ACME_KINDS);
const COMMAND_REF_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;
const RELOAD_SERVICE_PATTERN = /^[A-Za-z0-9_.:@-]{1,128}$/;
const DNS_PROVIDER_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;
// Mirrors job-payload.schema.json's top-level keyMode enum: the non-secret
// custody signal the agent's dispatch check reads directly off the job (e.g.
// executeJob's `job.keyMode === "os-store-managed"` gate for the windows-iis
// CNG-native executor, packages/agent/src/index.js). Distinct from the
// per-deploymentTargets-entry keyMode (a POSIX file-permission octal, see
// job-payload.schema.json's deploymentTargets items) despite the shared name.
const JOB_KEY_MODES = Object.freeze([
  "agent-local",
  "proxy-agent-local",
  "cert-manager-managed",
  "appliance-managed",
  "hsm-managed",
  "vault-managed",
  "os-store-managed",
  "external-unknown",
]);
const JOB_KEY_MODE_SET = new Set(JOB_KEY_MODES);

function executionFieldError(fieldName, reason) {
  const detail = reason ? `: ${reason}` : "";
  return serviceError(
    `CertOps job payload field ${fieldName} is invalid${detail}`,
    CERTOPS_JOB_EXECUTION_FIELD_INVALID,
  );
}

const EXECUTION_FIELD_VALIDATORS = Object.freeze({
  commandRef(value) {
    if (typeof value !== "string" || !COMMAND_REF_PATTERN.test(value)) {
      throw executionFieldError(
        "commandRef",
        "use 1-128 chars from A-Z a-z 0-9 _ . : -",
      );
    }
  },
  caEndpoint(value) {
    if (typeof value !== "string" || value.length > 512) {
      throw executionFieldError(
        "caEndpoint",
        "must be an http(s) URL of at most 512 characters",
      );
    }
    let parsed;
    try {
      parsed = new URL(value);
    } catch (_error) {
      throw executionFieldError(
        "caEndpoint",
        "must be a valid http(s) URL",
      );
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw executionFieldError(
        "caEndpoint",
        "must use http: or https:",
      );
    }
  },
  acmeKind(value) {
    if (typeof value !== "string" || !ACME_KIND_SET.has(value)) {
      throw executionFieldError(
        "acmeKind",
        `must be one of: ${ACME_KINDS.join(", ")}`,
      );
    }
  },
  keyRotation(value) {
    if (typeof value !== "boolean") {
      throw executionFieldError("keyRotation", "must be true or false");
    }
  },
  certPath(value) {
    if (typeof value !== "string" || value.length < 1 || value.length > 512) {
      throw executionFieldError(
        "certPath",
        "must be a non-empty path of at most 512 characters",
      );
    }
  },
  reloadService(value) {
    if (typeof value !== "string" || !RELOAD_SERVICE_PATTERN.test(value)) {
      throw executionFieldError(
        "reloadService",
        "use 1-128 chars from A-Z a-z 0-9 _ . : @ -",
      );
    }
  },
  verifyHost(value) {
    if (typeof value !== "string" || value.length < 1 || value.length > 255) {
      throw executionFieldError(
        "verifyHost",
        "must be a non-empty hostname of at most 255 characters",
      );
    }
  },
  verifyPort(value) {
    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      throw executionFieldError(
        "verifyPort",
        "must be an integer between 1 and 65535",
      );
    }
  },
  dnsZone(value) {
    if (typeof value !== "string" || value.length < 1 || value.length > 255) {
      throw executionFieldError(
        "dnsZone",
        "must be a non-empty zone name of at most 255 characters",
      );
    }
  },
  dnsProvider(value) {
    if (typeof value !== "string" || !DNS_PROVIDER_PATTERN.test(value)) {
      throw executionFieldError(
        "dnsProvider",
        "use 1-64 chars from A-Z a-z 0-9 _ . : -",
      );
    }
  },
  challengeType(value) {
    if (value !== HTTP01_CHALLENGE) {
      throw executionFieldError(
        "challengeType",
        "must be http-01; omit it for DNS-01",
      );
    }
  },
  webrootRef(value) {
    if (typeof value !== "string") {
      throw executionFieldError("webrootRef", "must be a string");
    }
  },
  keyMode(value) {
    if (typeof value !== "string" || !JOB_KEY_MODE_SET.has(value)) {
      throw executionFieldError(
        "keyMode",
        `must be one of: ${JOB_KEY_MODES.join(", ")}`,
      );
    }
  },
});

const EXECUTION_FIELD_NAMES = Object.freeze(
  Object.keys(EXECUTION_FIELD_VALIDATORS),
);

// Which execution fields make sense on which operation. Execution fields on
// operations that never execute them (noop/revoke) indicate a caller bug and
// are rejected rather than silently dispatched to the agent.
const EXECUTION_FIELDS_BY_OPERATION = Object.freeze({
  // An issue job runs the exact same agent pipeline as a renew (ACME order,
  // deploy, optional reload, verify), so it accepts the same execution fields.
  issue: new Set([
    "commandRef",
    "caEndpoint",
    "acmeKind",
    "keyRotation",
    "certPath",
    "reloadService",
    "verifyHost",
    "verifyPort",
    "dnsZone",
    "dnsProvider",
    "challengeType",
    "webrootRef",
    "keyMode",
  ]),
  renew: new Set([
    "commandRef",
    "caEndpoint",
    "acmeKind",
    "keyRotation",
    "certPath",
    "reloadService",
    "verifyHost",
    "verifyPort",
    "dnsZone",
    "dnsProvider",
    "challengeType",
    "webrootRef",
    "keyMode",
  ]),
  deploy: new Set([
    "certPath",
    "reloadService",
    "verifyHost",
    "verifyPort",
  ]),
  reload: new Set(["reloadService", "verifyHost", "verifyPort"]),
  revoke: new Set(),
  "revoke-from-issuer": new Set(),
  "verify-issuer-revocation": new Set(),
  // AD CS continuation carries the same Windows key custody marker as the
  // original renew. The scheduler copies that payload forward.
  "continue-enrollment": new Set(["keyMode"]),
  "adcs-installation-proof": new Set(["keyMode"]),
  noop: new Set(),
  // Adds nothing certificate-shaped (packages/contracts/certops/
  // protocol-smoke-payload.schema.json): a smoke job can never be mistaken
  // for, or grown into, a certificate job.
  protocol_smoke: new Set(),
  // A trust job carries no certificate execution fields at all (ADR-0012
  // decision 4): its own typed fields (trustAnchorId, anchorType, pem,
  // fingerprintSha256) live in trust-job-payload.schema.json, a sibling
  // contract, not in this certificate-shaped execution-field vocabulary.
  "distribute-trust": new Set(),
  "revoke-trust": new Set(),
});

// Fields an operation cannot function without. Only `issue` is covered today:
// it is the one operation with no renewalProfile to fall back on (only
// renew jobs get one, via validateRenewalProfileOnPayload / dispatch-time
// merge), so every field the agent needs to actually run
// the ACME order must be present on the payload at creation time. DNS-01, the
// default, needs the zone and provider; HTTP-01 needs a webroot instead
// (validateAcmeChallenge). Without
// this, validateExecutionFields only validated fields that were present,
// so an issue request missing commandRef/caEndpoint/dnsZone/dnsProvider was
// accepted, a provisioning certificate row and job were created, and the
// gap surfaced only later on the execution plane -- potentially after a
// real, rate-limited ACME order had already been placed.
//
// certPath and keyMode are mutually exclusive rather than both-required: a
// windows-iis target has no filesystem deploy path (issuance.js's
// normalizeWindowsIssuanceTarget refuses one), it identifies its deploy
// destination via target.store/target.binding instead, and the agent's
// executeJob dispatch reads job.keyMode === "os-store-managed" to route to
// the CNG-native executor (packages/agent/src/index.js). Every other target
// type deploys to a filesystem path and has no keyMode on the payload today.
const REQUIRED_EXECUTION_FIELDS_BY_OPERATION = Object.freeze({
  issue: new Set(["commandRef", "caEndpoint", "dnsZone", "dnsProvider"]),
});

function requiredExecutionFieldsForOperation(payload, operation) {
  const base = REQUIRED_EXECUTION_FIELDS_BY_OPERATION[operation];
  if (!base) return base;
  if (operation !== "issue") return base;
  const required = new Set(base);
  if (usesHttp01(payload)) {
    required.delete("dnsZone");
    required.delete("dnsProvider");
  }
  if (payload?.publication) return required;
  required.add(["windows-iis", "windows-cert-store"].includes(payload?.target?.type) ? "keyMode" : "certPath");
  return required;
}

// An incomplete or unknown challenge is refused, never run as DNS-01.
function validateAcmeChallenge(payload) {
  if (payload.challengeType === undefined && payload.webrootRef === undefined) return;
  if (!usesHttp01(payload)) {
    throw executionFieldError(
      "challengeType",
      "webrootRef requires challengeType http-01; omit both fields for DNS-01",
    );
  }
  const targets = Array.isArray(payload.deploymentTargets) ? payload.deploymentTargets : [];
  const problem = findHttp01Problem({
    webrootRef: payload.webrootRef,
    acmeKind: payload.acmeKind,
    names: [payload.target?.reference, ...(Array.isArray(payload.sans) ? payload.sans : [])],
    targetTypes: [payload.target, ...targets].map((target) => target?.type),
    hasDns: payload.dnsProvider !== undefined || payload.dnsZone !== undefined,
    hasPublication: payload.publication != null || payload.publicationDestination != null,
  });
  if (problem) throw executionFieldError("challengeType", problem);
}

// Multi-destination deployment is a real agent capability, but only through a
// renewalProfile.deploymentTargets array on a renew job. An `issue` payload has
// no profile: its renewal configuration is DERIVED from the payload after the
// certificate exists, and the derivation reads deploymentTargets[0] and nothing
// else. So an issue request carrying several targets was accepted, deployed to
// all of them, and then produced a renewal profile describing only the first,
// meaning every later renewal quietly stopped maintaining the rest. Refuse the
// shape instead: failing the request is recoverable, a certificate that renews
// on one host out of three is not, and it fails silently months later.
const MAX_ISSUE_DEPLOYMENT_TARGETS = 1;

function validateIssueDeploymentTargets(payload, operation) {
  if (operation !== "issue") return;
  const targets = payload?.deploymentTargets;
  if (targets === null || targets === undefined) return;
  if (!Array.isArray(targets)) {
    throw serviceError(
      "CertOps job payload field deploymentTargets must be an array",
      CERTOPS_JOB_EXECUTION_FIELD_INVALID,
    );
  }
  if (targets.length > MAX_ISSUE_DEPLOYMENT_TARGETS) {
    throw serviceError(
      "CertOps issue jobs accept at most one deploymentTargets entry, because " +
        "the renewal profile derived from the issuance describes a single " +
        "target; issue once per destination, or renew with an explicit " +
        "multi-target renewalProfile",
      CERTOPS_JOB_EXECUTION_FIELD_INVALID,
    );
  }
}

// The issuer kind and enrollment snapshot are attached at signed dispatch
// from the control plane's issuer and enrollment records (ADR-0014). Signed
// dispatch spreads the stored payload, so a client-supplied value would be
// signed as if the control plane had resolved it. Refused even when null.
const DISPATCH_ATTACHED_FIELD_NAMES = Object.freeze(["issuerKind", "enrollment", "acmeStoreEnrollment", "adcsProof", "certbotAccountEvidence"]);

function validateExecutionFields(payload, operation, { adcsEnrollmentIssue = false } = {}) {
  for (const fieldName of DISPATCH_ATTACHED_FIELD_NAMES) {
    if (!Object.prototype.hasOwnProperty.call(payload, fieldName)) continue;
    throw serviceError(
      `CertOps job payload field ${fieldName} is set by the control plane ` +
        "and cannot be supplied on a job request",
      CERTOPS_JOB_EXECUTION_FIELD_INVALID,
    );
  }
  if(payload.materialReconciliation || operation==="reconcile-from-store"){
    if(operation!=="reconcile-from-store" || !payload.materialReconciliation || payload.publication || payload.materialDeployment || payload.materialCleanup || payload.distributionRollout || payload.keyMode!=="vault-managed" || ["certPath","keyPath","chainPath","deploymentTargets","reloadService","reloadCommandRefs","verifyHost","verifyPort"].some(field=>payload[field]!=null))throw executionFieldError("materialReconciliation");
    require("./materialDistribution").validateDistributionContract("materialReconciliation",payload.materialReconciliation);
  }
  if(payload.materialCleanup || operation==="cleanup-from-store"){
    if(operation!=="cleanup-from-store" || payload.publication || payload.materialDeployment || payload.distributionRollout ||
      payload.keyMode!=="vault-managed" || ["certPath","keyPath","chainPath","deploymentTargets","reloadService","reloadCommandRefs","verifyHost","verifyPort"].some(field=>payload[field]!=null))throw executionFieldError("materialCleanup");
    require("./materialDistribution").validateDistributionContract("materialCleanup",payload.materialCleanup);
  }
  if (payload.publication || payload.materialDeployment || operation === "deploy-from-store") {
    const { validateDistributionContract } = require("./materialDistribution");
    if (payload.publication) {
      if (!["issue", "renew"].includes(operation) || payload.materialDeployment) throw executionFieldError("publication");
      validateDistributionContract("publication", payload.publication);
    } else {
      if (operation !== "deploy-from-store") throw executionFieldError("materialDeployment");
      validateDistributionContract("materialDeployment", payload.materialDeployment);
    }
    if (payload.keyMode !== "vault-managed" || ["certPath", "keyPath", "chainPath", "deploymentTargets", "reloadService", "reloadCommandRefs", "verifyHost", "verifyPort"].some((field) => payload[field] != null)) throw executionFieldError("publication");
  }
  const allowedForOperation =
    ["deploy-from-store","cleanup-from-store","reconcile-from-store"].includes(operation) ? new Set(["keyMode"]) : EXECUTION_FIELDS_BY_OPERATION[operation] || new Set();
  for (const fieldName of EXECUTION_FIELD_NAMES) {
    if (!Object.prototype.hasOwnProperty.call(payload, fieldName)) continue;
    const value = payload[fieldName];
    if (value === null || value === undefined) continue;
    if (!allowedForOperation.has(fieldName)) {
      throw serviceError(
        `CertOps job payload field ${fieldName} is not valid for the ` +
          `${operation} operation`,
        CERTOPS_JOB_EXECUTION_FIELD_INVALID,
      );
    }
    EXECUTION_FIELD_VALIDATORS[fieldName](value);
  }

  validateIssueDeploymentTargets(payload, operation);
  validateAcmeChallenge(payload);

  if (adcsEnrollmentIssue) {
    for (const fieldName of EXECUTION_FIELD_NAMES) {
      if (fieldName !== "keyMode" && payload[fieldName] != null) {
        throw serviceError("AD CS issuance cannot carry ACME execution fields", CERTOPS_JOB_EXECUTION_FIELD_INVALID);
      }
    }
    if (payload.keyMode !== "os-store-managed") {
      throw serviceError("AD CS issuance requires machine-store custody", CERTOPS_JOB_EXECUTION_FIELD_INVALID);
    }
    return;
  }
  const requiredForOperation = requiredExecutionFieldsForOperation(
    payload,
    operation,
  );
  if (!requiredForOperation) return;
  for (const fieldName of requiredForOperation) {
    const present =
      Object.prototype.hasOwnProperty.call(payload, fieldName) &&
      payload[fieldName] !== null &&
      payload[fieldName] !== undefined;
    if (!present) {
      throw serviceError(
        `CertOps job payload field ${fieldName} is required for the ` +
          `${operation} operation`,
        CERTOPS_JOB_EXECUTION_FIELD_REQUIRED,
      );
    }
  }
}

/**
 * Renew jobs carry an immutable renewalProfile snapshot so approval and
 * dispatch bind against a complete execution contract. Automation-created
 * renew jobs (scheduler) always require it. Manual/API renew jobs may omit
 * it at create time but approveJob will refuse to approve without one.
 */
function validateRenewalProfileOnPayload(
  payload,
  operation,
  { required = false, adcsStoreEnrollment = false } = {},
) {
  if (operation !== "renew") {
    if (
      payload &&
      Object.prototype.hasOwnProperty.call(payload, "renewalProfile")
    ) {
      throw serviceError(
        "renewalProfile is only valid on renew jobs",
        CERTOPS_RENEWAL_PROFILE_INVALID,
      );
    }
    return null;
  }
  const hasProfile =
    payload &&
    Object.prototype.hasOwnProperty.call(payload, "renewalProfile");
  // AD CS renewals bind the CA and template on the enrollment snapshot.
  // They do not carry the ACME renewalProfile contract.
  if (
    !hasProfile &&
    payload?.keyMode === "os-store-managed" &&
    (payload?.target?.type === "windows-iis" ||
      (adcsStoreEnrollment && payload?.target?.type === "windows-cert-store"))
  ) {
    return null;
  }
  if (!hasProfile && !required) return null;
  try {
    return validateRenewalProfile(payload?.renewalProfile);
  } catch (error) {
    if (
      error?.code === CERTOPS_RENEWAL_PROFILE_INVALID ||
      error?.code === CERTOPS_RENEWAL_PROFILE_INCOMPLETE
    ) {
      throw error;
    }
    throw serviceError(
      error?.message || "renewalProfile is invalid",
      CERTOPS_RENEWAL_PROFILE_INVALID,
    );
  }
}

function normalizeJobMode(value) {
  // Omitted mode defaults to "real". Dry-run is never an ambient default:
  // callers must pass mode: "dry_run" explicitly at creation time.
  if (value === undefined || value === null || value === "") {
    return DEFAULT_JOB_MODE;
  }
  return normalizeEnum(value, JOB_MODE_SET, CERTOPS_JOB_MODE_INVALID, "mode");
}

function assertModeAllowsTerminalStatus(mode, status) {
  if (mode === "dry_run" && status === "succeeded") {
    throw serviceError(
      'dry_run jobs must terminate as dry_run_complete, never succeeded',
      CERTOPS_JOB_MODE_TERMINAL_INVALID,
    );
  }
  if (mode === "real" && status === "dry_run_complete") {
    throw serviceError(
      "dry_run_complete is only valid for dry_run jobs",
      CERTOPS_JOB_MODE_TERMINAL_INVALID,
    );
  }
}

function normalizeOptionalEnum(value, allowedSet, code, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  return normalizeEnum(value, allowedSet, code, fieldName);
}

function assertJobStatusTransition(fromStatus, toStatus) {
  if (fromStatus === toStatus) return;
  if (JOB_STATUS_TRANSITIONS[fromStatus]?.has(toStatus)) return;
  throw serviceError(
    "CertOps job status transition is invalid",
    CERTOPS_JOB_STATUS_TRANSITION_INVALID,
  );
}

function isTerminalJobStatus(status) {
  return TERMINAL_JOB_STATUSES.has(status);
}

function jobStatusTransitionDecision(fromStatus, toStatus) {
  if (fromStatus === toStatus) {
    return {
      applied: false,
      ignored: true,
      ignoredReason: isTerminalJobStatus(fromStatus)
        ? "terminal_replay"
        : "active_replay",
    };
  }

  if (isTerminalJobStatus(fromStatus)) {
    return {
      applied: false,
      ignored: true,
      ignoredReason: "terminal_regression",
    };
  }

  if (JOB_STATUS_TRANSITIONS[fromStatus]?.has(toStatus)) {
    return { applied: true, ignored: false, ignoredReason: null };
  }

  // Executor delivery is at-least-once and can be out of order. A stale
  // active lifecycle event must remain observable in the job log without
  // rolling the persisted state backward or aborting the event transaction.
  if (
    ACTIVE_JOB_STATUSES.has(toStatus) &&
    ACTIVE_JOB_STATUS_RANK.get(toStatus) < ACTIVE_JOB_STATUS_RANK.get(fromStatus)
  ) {
    return {
      applied: false,
      ignored: true,
      ignoredReason: "active_regression",
    };
  }

  assertJobStatusTransition(fromStatus, toStatus);
  return { applied: true, ignored: false, ignoredReason: null };
}

function withStatusTransitionOutcome(job, decision) {
  return {
    ...job,
    statusTransitionApplied: decision.applied,
    statusTransitionIgnored: !decision.applied,
    statusTransitionIgnoredReason: decision.ignoredReason,
  };
}

function initialLifecycleTimestamps(options, status) {
  const now = new Date();
  const queuedAt =
    options.queuedAt ||
    (ACTIVE_JOB_STATUSES.has(status) ? now : null);
  const startedAt =
    options.startedAt ||
    (status === "running" ? now : null);
  const completedAt =
    options.completedAt ||
    ([
      "succeeded",
      "failed",
      "blocked",
      "dry_run_complete",
      "orphaned_unknown_effect",
      "awaiting_issuer",
    ].includes(status)
      ? now
      : null);
  // The database column retains the American spelling for compatibility. The
  // public job state and service option use the canonical "cancelled".
  const cancelledAt =
    options.cancelledAt ||
    (status === "cancelled" ? now : null);

  return { queuedAt, startedAt, completedAt, cancelledAt };
}

function normalizeExplicitLifecycleTimestamps(options) {
  return {
    queuedAt: normalizeOptionalDate(options.queuedAt, "queuedAt"),
    startedAt: normalizeOptionalDate(options.startedAt, "startedAt"),
    completedAt: normalizeOptionalDate(options.completedAt, "completedAt"),
    cancelledAt: normalizeOptionalDate(options.cancelledAt, "cancelledAt"),
  };
}

// renew/deploy/reload/revoke always act on something that must already
// exist (a certificate, domain, endpoint, etc.), so a subject reference is
// mandatory, though its type may be "managed_certificate" (agent-executable,
// dashboard-linked) or a free-text type like "domain"/"endpoint"/"external"
// (an audit-trail job for something an external executor already handles,
// not yet adopted as a managed certificate). "issue" forbids a subject
// (issuance.js: it creates the certificate identity itself). "noop" is a
// pure heartbeat/connectivity check with nothing to reference.
// distribute-trust/revoke-trust always act on an existing certops_trust_
// anchors row (ADR-0012 decision 6), referenced the same way every other
// subject-bearing operation is: subject_type = 'trust_anchor',
// subject_id = the anchor's id.
const SUBJECT_REQUIRED_OPERATIONS = new Set([
  "renew",
  "deploy",
  "deploy-from-store",
  "cleanup-from-store",
  "reconcile-from-store",
  "reload",
  "revoke",
  "distribute-trust",
  "revoke-trust",
]);

function normalizeSubject(options, operation) {
  const subjectType = normalizeOptionalEnum(
    options.subjectType,
    SUBJECT_TYPE_SET,
    CERTOPS_JOB_INVALID,
    "subjectType",
  );
  const subjectId = normalizeOptionalShortText(options.subjectId, "subjectId");
  if (!subjectType && subjectId) {
    throw serviceError("subjectType is required with subjectId", CERTOPS_JOB_INVALID);
  }
  if (subjectType && !subjectId) {
    throw serviceError("subjectId is required with subjectType", CERTOPS_JOB_INVALID);
  }
  if (!subjectType && SUBJECT_REQUIRED_OPERATIONS.has(operation)) {
    throw serviceError(
      `subjectType and subjectId are required for the ${operation} operation`,
      CERTOPS_JOB_INVALID,
    );
  }
  // A trust_anchor subject only ever makes sense under a trust-anchor
  // operation, and vice versa: this is the by-construction half of keeping
  // trust jobs and certificate jobs from ever crossing over, matching the
  // exclusion enforced in the renewal scheduler and ADR-0010 derivation
  // (see isTrustAnchorOperation).
  if (isTrustAnchorOperation(operation) && subjectType !== "trust_anchor") {
    throw serviceError(
      `subjectType must be trust_anchor for the ${operation} operation`,
      CERTOPS_JOB_INVALID,
    );
  }
  if (!isTrustAnchorOperation(operation) && subjectType === "trust_anchor") {
    throw serviceError(
      "subjectType trust_anchor is only valid for distribute-trust/revoke-trust jobs",
      CERTOPS_JOB_INVALID,
    );
  }
  return { subjectType, subjectId };
}

/**
 * Resolve the immutable executor lane and the optional routing selectors
 * for a new job. Controller provisioning source always forces the controller
 * lane; any other source defaults to agent unless the caller overrides.
 */
function resolveExecutorKindAndRouting(options, source, payload, autoAssignedAgentId = null) {
  const inferredKind =
    source === CONTROLLER_PROVISIONING_JOB_SOURCE ? "controller" : "agent";
  const executorKind = normalizeEnum(
    options.executorKind,
    JOB_EXECUTOR_KIND_SET,
    CERTOPS_JOB_INVALID,
    "executorKind",
    inferredKind,
  );
  if (
    source === CONTROLLER_PROVISIONING_JOB_SOURCE &&
    executorKind !== "controller"
  ) {
    throw serviceError(
      "controller_provisioning jobs must use executor_kind=controller",
      CERTOPS_JOB_INVALID,
    );
  }
  if (
    source !== CONTROLLER_PROVISIONING_JOB_SOURCE &&
    executorKind === "controller"
  ) {
    throw serviceError(
      "executor_kind=controller is reserved for controller_provisioning jobs",
      CERTOPS_JOB_INVALID,
    );
  }

  // The webroot and deployment paths are local to the recorded agent.
  // A manual pin may confirm that agent, never move the renewal to another host.
  const httpRenewal = options.operation === "renew" && usesHttp01(payload);
  if (httpRenewal) {
    const pins = [options.assignedAgentId, payload.assignedAgentId]
      .map(value => normalizeOptionalShortText(value, "assignedAgentId"));
    if (!autoAssignedAgentId || pins.some(id => id && id.toLowerCase() !== autoAssignedAgentId)) {
      throw serviceError(
        "HTTP-01 renewal requires the agent that serves this certificate's webroot. Check the recorded deployment agent.",
        CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE,
      );
    }
  }

  // Derive the same raw requirements consumed by dispatch and renewal-path
  // health, then apply this write path's validation and normalization.
  const rawRouting = resolveAgentJobRoutingRequirements({
    operation: options.operation,
    executorKind,
    assignedAgentId: httpRenewal
      ? autoAssignedAgentId
      : options.assignedAgentId ?? payload.assignedAgentId ?? autoAssignedAgentId,
    requiredTargetSelector: options.requiredTargetSelector,
    requiredDnsProvider: options.requiredDnsProvider,
    requiredCommandProfile: options.requiredCommandProfile,
    payload,
  });

  const assignedAgentId =
    normalizeOptionalShortText(
      rawRouting.assignedAgentId,
      "assignedAgentId",
    ) || null;

  const requiredTargetSelector =
    normalizeOptionalPublicText(
      rawRouting.requiredTargetSelector,
      "requiredTargetSelector",
      512,
    ) || null;

  const requiredDnsProvider =
    normalizeOptionalShortText(
      rawRouting.requiredDnsProvider,
      "requiredDnsProvider",
    ) || null;
  if (
    requiredDnsProvider &&
    !DNS_PROVIDER_PATTERN.test(requiredDnsProvider)
  ) {
    throw executionFieldError(
      "dnsProvider",
      "use 1-64 chars from A-Z a-z 0-9 _ . : -",
    );
  }

  const requiredCommandProfile =
    normalizeOptionalShortText(
      rawRouting.requiredCommandProfile,
      "requiredCommandProfile",
    ) || null;
  if (
    requiredCommandProfile &&
    !COMMAND_REF_PATTERN.test(requiredCommandProfile)
  ) {
    throw executionFieldError(
      "commandRef",
      "use 1-128 chars from A-Z a-z 0-9 _ . : -",
    );
  }

  return {
    executorKind,
    assignedAgentId,
    requiredTargetSelector,
    requiredDnsProvider,
    requiredCommandProfile,
  };
}

const AGENT_MUTATING_OPERATIONS = new Set([
  "renew",
  "continue-enrollment",
  "deploy",
  "reload",
  "revoke",
]);
// os-store-managed (ADR-0012 decision 9) is a CNG-native or PFX-imported key
// held in the OS certificate store rather than on the agent filesystem.
// Custody-wise, the agent (not an external appliance, HSM, or vault) is the
// thing that would rotate it, which is why it is tempting to list it here
// alongside agent-local and proxy-agent-local. It IS included as of the
// windows-iis executor landing in packages/agent/src/index.js
// (executeWindowsIisRenewJob / runWindowsIisDeployTail): a renew job whose
// target.type is windows-iis now has a real execution path (CNG CSR ->
// ACME order -> certreq -accept -> netsh http add sslcert -> TLS-verify ->
// retention-ledger row), so os-store-managed is no longer dispatchable to a
// path that cannot execute it. This predicate still means "a job for this
// key mode can actually be executed", not merely "the agent owns this
// key" -- the executor exists specifically (and only) for target.type
// windows-iis; a job with keyMode os-store-managed and any other target
// type is rejected by resolveJobDeployTargets/executeJob's preflight in
// the agent itself, not by this set.
const AGENT_DEPLOYABLE_KEY_MODES = new Set([
  "agent-local",
  "proxy-agent-local",
  "os-store-managed",
]);

/**
 * Can an agent actually deploy to this certificate's key?
 *
 * The single source of truth for that question. Job creation refuses a
 * renew/deploy/reload/revoke against anything else, and the renewal scheduler
 * counts the refusal as skipped_not_agent_deployable, so any other view that
 * predicts whether a certificate will renew has to ask the same question here
 * rather than restate the key-mode list. A second copy of this list is a second
 * place for the answer to drift, and the drift is silent: a view that says a
 * certificate is covered while the scheduler refuses it is worse than no view.
 *
 * A NULL key_mode means the certificate was only ever observed (an endpoint or
 * domain monitor), so there is no key anywhere for an agent to rotate.
 *
 * @param {{ key_mode?: string|null }|string|null} certificateOrKeyMode
 * @returns {boolean}
 */
function isAgentDeployableKeyMode(certificateOrKeyMode) {
  const keyMode =
    certificateOrKeyMode && typeof certificateOrKeyMode === "object"
      ? certificateOrKeyMode.key_mode
      : certificateOrKeyMode;
  return AGENT_DEPLOYABLE_KEY_MODES.has(keyMode);
}

// Renewal custody is broader than direct file/store deployment. This is a
// projection only: publication job creation still validates the live group,
// management period, profile revision and pinned issuer in materialDistribution.
function isAgentRenewableKeyMode(certificateOrKeyMode) {
  const mode = typeof certificateOrKeyMode === "object" && certificateOrKeyMode
    ? certificateOrKeyMode.key_mode : certificateOrKeyMode;
  if (isAgentDeployableKeyMode(mode)) return true;
  if (mode !== "vault-managed" || !certificateOrKeyMode || typeof certificateOrKeyMode !== "object") return false;
  try {
    return Boolean(require("./renewalProfile").resolveRenewalProfileSnapshot(certificateOrKeyMode).publicationDestination);
  } catch {
    return false;
  }
}
const SUBJECT_ID_UUID_PATTERN =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * Resolve certificate-ownership defaults for renew/deploy/reload/revoke jobs
 * against a managed_certificate subject, and reject the ones that have no
 * agent-manageable key custody at all. Two related problems this closes:
 *
 * 1. Without the key_mode check, a renew job could be created for a
 *    certificate that was only ever observed (e.g. via an endpoint/domain
 *    monitor: key_mode NULL, no agent target). Nothing can ever deploy to
 *    it, so whichever agent later claims it fails immediately, surfacing as
 *    a false cert_renewal_failed alert instead of a clear creation-time
 *    error.
 * 2. Without the auto-assign, a job with no requiredTargetSelector/
 *    assignedAgentId is claimable by *any* online agent that declares
 *    support for the operation (see agentDispatch.js claimJobs'
 *    "assigned_agent_id IS NULL OR ..." matcher) -- including one with zero
 *    relationship to the certificate. For a certificate discovered by a
 *    specific agent (source = agent_filesystem), that agent's id is already
 *    stored in public_metadata.controllerObservation.agentId; defaulting
 *    assignedAgentId from it pins the job to that exact agent instead of
 *    relying on every fleet agent's self-declared target-selector policy to
 *    avoid overlap (which does not scale safely to hundreds of agents).
 *
 * Skipped entirely for subject ids that are not a real managed_certificates
 * UUID: free-text subjects and most job-lifecycle test fixtures are not
 * DB-backed rows here, so there is nothing to look up.
 *
 * "issue" is deliberately NOT in AGENT_MUTATING_OPERATIONS. Its subject row
 * was created moments earlier by this same request (status 'provisioning',
 * source 'agent_issuance'), so there is no prior discovery agent to inherit
 * and the key_mode check would only be re-reading the value the issuance
 * service just wrote. Issue jobs use open-claim routing, matched on the
 * declared command profile and DNS provider like an unassigned renew.
 */
async function resolveManagedCertificateJobDefaults({
  db,
  workspaceId,
  source,
  operation,
  subjectType,
  subjectId,
  payload,
  assignedAgentId,
}) {
  if(payload?.materialCleanup)return require("./materialCleanup").resolveCleanupDefaults({client:db,workspaceId,operation,subjectId,payload,assignedAgentId});
  if (payload?.publication || payload?.materialDeployment) {
    return require("./materialDistribution").resolveDistributionJobDefaults({ client: db,
      workspaceId, operation, subjectId, payload, assignedAgentId });
  }
  if (source === CONTROLLER_PROVISIONING_JOB_SOURCE) {
    return { autoAssignedAgentId: null };
  }
  if (!AGENT_MUTATING_OPERATIONS.has(operation)) {
    return { autoAssignedAgentId: null };
  }
  if (subjectType !== "managed_certificate" || !subjectId) {
    return { autoAssignedAgentId: null };
  }
  if (!SUBJECT_ID_UUID_PATTERN.test(subjectId)) {
    return { autoAssignedAgentId: null };
  }

  const result = await db.query(
    `SELECT mc.key_mode,
            mc.status,
            CASE WHEN $3::boolean THEN (
              SELECT identity.lifecycle_status
                FROM certops_certificate_identities identity
               WHERE identity.workspace_id = mc.workspace_id
                 AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
               FOR SHARE
            ) END AS identity_lifecycle_status,
            mc.source,
            mc.source_ref,
            mc.reconciliation_reason,
            CASE WHEN $3::boolean THEN (
              SELECT status FROM certops_agents
               WHERE workspace_id = mc.workspace_id AND id = mc.deployed_agent_id
            ) END AS deployment_agent_status,
            CASE WHEN $3::boolean THEN (
              SELECT platform FROM certops_agents
               WHERE workspace_id = mc.workspace_id AND id = mc.deployed_agent_id
            ) END AS deployment_agent_platform,
            mc.deployed_agent_id,
            mc.public_metadata->'controllerObservation'->>'agentId'
              AS discovery_agent_id,
            cp.status AS profile_status,
            cp.issuer_id AS profile_issuer_id
       FROM managed_certificates mc
       LEFT JOIN certificate_profiles cp
         ON cp.workspace_id = mc.workspace_id AND cp.id = mc.profile_id
      WHERE mc.workspace_id = $1
        AND mc.id = $2::uuid
      LIMIT 1`,
    [workspaceId, subjectId, operation === "renew"],
  );
  const row = result.rows[0];
  if (!row) return { autoAssignedAgentId: null };

  if (operation === "renew" && row.source === "agent_windows" &&
      (String(row.source_ref || "").includes("/windows_store/") ||
       row.reconciliation_reason === "windows_store_identity_conflict")) {
    throw serviceError("Verify the Windows store certificate and associate its renewal profile with the correct current entry before renewing", CERTOPS_CERTIFICATE_NOT_RENEWABLE);
  }

  // A scan result is only a hint. Serialize final renewal admission against
  // retirement on the authoritative identity, not its deliberately skippable
  // source cache. Scheduler and AD CS enrollment callers retain this SHARE lock
  // through their job/enrollment transaction; later retirement cancels queued
  // jobs. Do not lock the source row: retirement intentionally skips busy caches.
  if (operation === "renew" &&
      ["revoked", "decommissioned"].includes(row.identity_lifecycle_status)) {
    // Keep the immutable lifecycle refusal ahead of custody/profile checks,
    // even while the source status cache is stale or locked by observation.
    throw serviceError("Certificate lifecycle blocks this operation", "CERTOPS_CERTIFICATE_RETIRED");
  }
  if (operation === "renew" &&
      ["revoked", "decommissioned"].includes(row.status)) {
    throw serviceError("Retired certificates cannot be renewed", CERTOPS_CERTIFICATE_NOT_RENEWABLE);
  }

  if (!isAgentDeployableKeyMode(row)) {
    throw serviceError(
      "This certificate has no agent-manageable key custody (it was only " +
        "observed, e.g. via an endpoint or domain monitor) and cannot be " +
        `assigned an agent-executed ${operation} job`,
      CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE,
    );
  }

  // The renewal scheduler's own scan query already excludes certificates
  // whose linked profile is 'disabled'/'archived' (renewalScheduler.js,
  // AUTO_RENEW_DISABLED_PROFILE_STATUSES) - but that guarantee lives in the
  // sweep's SQL, not here, so any *other* code path that creates an
  // automation-sourced renew job directly (an alternate scheduler entry, a
  // future batch job) would not be stopped by it. Re-checked here rather
  // than left to the caller so the guarantee holds regardless of how job
  // creation is reached. Scoped to source === "automation" only: a manager
  // manually renewing (or bulk-renewing) a certificate whose profile has
  // auto-renew switched off is the documented, intended way to still renew
  // it yourself (see "Switching automatic renewal off" in automation.mdx) -
  // only the *scheduler's automatic* pickup is supposed to skip it.
  if (
    source === "automation" &&
    operation === "renew" &&
    AUTO_RENEW_DISABLED_PROFILE_STATUSES.includes(row.profile_status)
  ) {
    throw serviceError(
      "This certificate's renewal profile has automatic renewal switched " +
        `off (status: ${row.profile_status}); an automation-sourced renew ` +
        "job cannot be created for it",
      CERTOPS_RENEWAL_AUTO_RENEW_DISABLED,
    );
  }

  // The webroot belongs to one host, so an HTTP-01 renewal stays with the
  // agent that installed the certificate.
  if (operation === "renew" && usesHttp01(payload)) {
    if (row.deployment_agent_status === "retired") {
      const error = serviceError(
        "The HTTP-01 agent has been retired. Discover the certificate file on the replacement host and set up renewal on the new record.",
        CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE,
      );
      error.agentRetired = true;
      throw error;
    }
    if (source !== "automation" && cannotServeHttp01(row.deployment_agent_platform)) {
      throw serviceError(
        "HTTP-01 needs a Linux agent, and the agent that installed this certificate does not run on Linux. Use DNS-01 for this certificate.",
        CERTOPS_HTTP01_PLATFORM_UNSUPPORTED,
      );
    }
    return { autoAssignedAgentId: row.deployed_agent_id || null };
  }

  // The ACME store creator binds renewals to the original agent. Include
  // that same routing in a preview, including certificates issued by an agent.
  if (source === "api" && operation === "renew" && payload?.target?.type === "windows-cert-store" &&
      row.profile_status && !row.profile_issuer_id && row.deployed_agent_id) {
    return { autoAssignedAgentId: row.deployed_agent_id };
  }

  // Windows store/IIS observations already persist the reporting agent's row
  // id. The store and binding are host-local, so every later scheduler job
  // must stay pinned to that same executor just like filesystem discovery.
  if (row.source === "agent_windows" && row.deployed_agent_id) {
    return { autoAssignedAgentId: row.deployed_agent_id };
  }
  if (row.source !== "agent_filesystem" || !row.discovery_agent_id) {
    return { autoAssignedAgentId: null };
  }
  const agentResult = await db.query(
    `SELECT id FROM certops_agents WHERE workspace_id = $1 AND agent_id = $2 LIMIT 1`,
    [workspaceId, row.discovery_agent_id],
  );
  return { autoAssignedAgentId: agentResult.rows[0]?.id || null };
}

const CERTOPS_CERTIFICATE_NOT_FOUND = "CERTOPS_CERTIFICATE_NOT_FOUND";
const CERTOPS_ADCS_RENEWAL_NOT_MANUAL = "CERTOPS_ADCS_RENEWAL_NOT_MANUAL";

// buildRenewalJobPayload requires a reason; "manual" distinguishes this
// path in the job log/audit trail from the scheduler's "expiry-threshold".
const MANUAL_RENEWAL_DEFAULT_REASON = "manual";

/**
 * Loads the managed_certificates + certificate_profiles row shape
 * resolveRenewalProfileSnapshot needs, for exactly one certificate. Selects
 * the same columns renewalScheduler.js's findCertificatesDueForRenewal
 * selects, so a manual/bulk renewal resolves the profile snapshot the same
 * way the scheduler would for the same certificate.
 */
async function loadManagedCertificateForRenewal({ db, workspaceId, certificateId }) {
  if (!SUBJECT_ID_UUID_PATTERN.test(String(certificateId || ""))) return null;
  const result = await db.query(
    `SELECT mc.id, mc.workspace_id,
            mc.status,
            ci.lifecycle_status AS identity_lifecycle_status,
            mc.common_name,
            mc.subject_alt_names,
            mc.not_after,
            mc.key_mode,
            mc.deployed_agent_id,
            mc.profile_id,
            cp.name AS profile_name,
            cp.key_mode AS profile_key_mode,
            cp.issuer_id AS profile_issuer_id,
            cp.public_metadata AS profile_public_metadata
       FROM managed_certificates mc
       LEFT JOIN certificate_profiles cp
         ON cp.workspace_id = mc.workspace_id AND cp.id = mc.profile_id
       LEFT JOIN certops_certificate_identities ci
         ON ci.workspace_id = mc.workspace_id
        AND ci.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
      WHERE mc.workspace_id = $1
        AND mc.id = $2::uuid
      LIMIT 1`,
    [workspaceId, certificateId],
  );
  return result.rows[0] || null;
}

/**
 * Single materializer for a manual/bulk renew payload: reads the certificate
 * with its linked profile and resolves the stored renewal profile into the
 * same payload the scheduler would build. Read-only. Shared by the real
 * creation path and its dry-run preflight so the two cannot drift.
 */
async function materializeManualRenewalPayload({
  db,
  workspaceId,
  certificateId,
  overrides,
  loadCertificate = loadManagedCertificateForRenewal,
}) {
  const certificate = await loadCertificate({
    db,
    workspaceId,
    certificateId,
  });
  if (!certificate) {
    throw serviceError("Certificate not found", CERTOPS_CERTIFICATE_NOT_FOUND);
  }
  // Identity lifecycle is authoritative: retirement intentionally skips a
  // source-cache row held by a concurrent writer. A stale cache must not revive
  // that identity, even before observation refreshes the source's status.
  // Check before profile materialization for consistent manual/bulk refusal.
  if ([certificate.status, certificate.identity_lifecycle_status].some(
    status => ["revoked", "decommissioned"].includes(status),
  )) {
    throw serviceError(
      "Retired certificates cannot be renewed",
      CERTOPS_CERTIFICATE_NOT_RENEWABLE,
    );
  }
  if (certificate.profile_issuer_id) {
    throw serviceError(
      "This certificate uses an AD CS renewal profile. Create manual job " +
        "cannot renew it. Open Renewals. The renewal sweep creates the " +
        "enrollment from that profile.",
      CERTOPS_ADCS_RENEWAL_NOT_MANUAL,
    );
  }
  return buildManualRenewalJobPayload({
    certificate,
    defaultReason: MANUAL_RENEWAL_DEFAULT_REASON,
    overrides,
  });
}

/**
 * jobCreator swapped in (by routes/certops.js) for a renew job whose
 * subject is an existing managed certificate, for both single manual and
 * bulk creation. Materializes the payload the same way the scheduler does
 * (buildManualRenewalJobPayload), so a manual/bulk renewal can never
 * diverge from an automatic one. options.payload may only carry the fields
 * RENEWAL_MANUAL_OVERRIDE_FIELDS names; anything else is rejected
 * (CERTOPS_RENEWAL_OVERRIDE_INVALID). A missing/incomplete stored renewal
 * profile also fails here, before any row is inserted.
 */
function manualRenewalJobCreator({
  certificateId,
  createJob = createCertificateJob,
  loadCertificate = loadManagedCertificateForRenewal,
} = {}) {
  return async function manualRenewalJobCreator(options) {
    const { client, workspaceId } = options;
    const overrides = validateRenewalManualOverrides(options.payload);
    const idempotencyKey = normalizeOptionalShortText(options.idempotencyKey, "idempotencyKey");
    let existing = null;
    if (idempotencyKey) {
      // Serialize lookup/materialization with same-key manual renewals. The
      // workspace side-effect gate already owns this transaction's client.
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [
        JSON.stringify(["manual-renew", workspaceId, idempotencyKey]),
      ]);
      existing = await getJobByIdempotencyKey(client, workspaceId, idempotencyKey);
    }
    const assignedAgentId = normalizeOptionalShortText(options.assignedAgentId, "assignedAgentId");
    if (existing && (existing.operation !== "renew" ||
      existing.subjectType !== "managed_certificate" || existing.subjectId !== certificateId ||
      assignedAgentId && assignedAgentId !== existing.assignedAgentId)) {
      throw serviceError("Idempotency key was already used with a different CertOps job request",
        CERTOPS_JOB_IDEMPOTENCY_CONFLICT);
    }
    // Expiry, profile and derived routing can change after execution. Reuse
    // the original public execution snapshot for replay, but reapply caller
    // input so createJob still compares reason, actor, mode and approval to
    // the immutable creation hash. It also retains all current safety gates.
    const payload = existing
      ? { ...existing.payload, reason: overrides.reason || MANUAL_RENEWAL_DEFAULT_REASON }
      : await materializeManualRenewalPayload({
          db: client, workspaceId, certificateId, overrides, loadCertificate,
        });

    if (payload.target?.type === "windows-cert-store") {
      const source = (await client.query(`SELECT mc.deployed_agent_id,cp.issuer_id FROM managed_certificates mc
        JOIN certificate_profiles cp ON cp.workspace_id=mc.workspace_id AND cp.id=mc.profile_id
        WHERE mc.workspace_id=$1 AND mc.id=$2::uuid`, [workspaceId, certificateId])).rows[0];
      if (source && !source.issuer_id) {
        // Renewals reuse the preview reason. Replays of an older request
        // without an override must retain its Windows store default.
        const reason = !overrides.reason && existing?.payload?.reason === "manual-renewal"
          ? existing.payload.reason
          : payload.reason;
        return require("./acmeStoreIssuance").createAcmeStoreRenewalTx({ ...options, client,
          operation: "renew", subjectType: "managed_certificate", subjectId: certificateId,
          assignedAgentId: existing?.assignedAgentId || assignedAgentId || source.deployed_agent_id,
          payload: { reason }, transactionOwned: true, returnOutcome: true });
      }
    }

    // Distinct manual requests need distinct immutable versions even if the
    // source expiry has not changed (e.g. rejection followed by correction).
    // A replay of the same idempotency key must still produce the same intent.
    if (payload.publication && !existing) {
      const bytes = require("node:crypto").createHash("sha256")
        .update(JSON.stringify(["manual-renew-material", workspaceId, certificateId,
          idempotencyKey || require("node:crypto").randomUUID()]))
        .digest().subarray(0, 16);
      bytes[6] = (bytes[6] & 15) | 0x50;
      bytes[8] = (bytes[8] & 63) | 0x80;
      const hex = bytes.toString("hex");
      payload.publication.materialVersionId = `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
    }

    return createJob({
      ...options,
      ...(existing ? { assignedAgentId: existing.assignedAgentId } : {}),
      operation: "renew",
      subjectType: "managed_certificate",
      subjectId: certificateId,
      payload,
    });
  };
}

/**
 * Read-only twin of manualRenewalJobCreator's materialization step: resolves
 * the certificate's stored renewal profile, builds the renew payload from it
 * and runs the same payload validation createCertificateJob runs. Writes
 * nothing, takes no lock and reserves no per-CA capacity, so a bulk dry run
 * can reject the certificates a real run would reject (notably
 * CERTOPS_RENEWAL_PROFILE_INCOMPLETE / CERTOPS_RENEWAL_PROFILE_INVALID)
 * without side effects. Returns the payload the real run would insert.
 */
async function preflightManualRenewalJob({
  client,
  workspaceId,
  certificateId,
  payload,
  loadCertificate = loadManagedCertificateForRenewal,
} = {}) {
  const materialized = await materializeManualRenewalPayload({
    db: client || pool,
    workspaceId,
    certificateId,
    overrides: payload,
    loadCertificate,
  });
  return validateJobPayloadForOperation(materialized, "renew");
}

async function preflightManualRenewalRouting({ client, workspaceId, certificateId, payload }) {
  const { autoAssignedAgentId } = await resolveManagedCertificateJobDefaults({
    db: client, workspaceId, source: "api", operation: "renew",
    subjectType: "managed_certificate", subjectId: certificateId, payload, assignedAgentId: payload.assignedAgentId,
  });
  return resolveExecutorKindAndRouting({ operation: "renew" }, "api", payload, autoAssignedAgentId);
}

function jobFromRow(row, viewerUserId = null) {
  if (!row) return null;
  const job = {
    id: row.id,
    workspaceId: row.workspace_id,
    operation: row.operation,
    status: row.status,
    // Rows created before migration 26 have NULL mode; treat as real.
    mode: row.mode || DEFAULT_JOB_MODE,
    source: row.source,
    executorKind: row.executor_kind ?? "agent",
    requestedByUserId: row.requested_by_user_id,
    requestedByApiTokenId: row.requested_by_api_token_id,
    requestedByConnectionId: row.requested_by_connection_id ?? null,
    ...automationRequestOrigin(row, viewerUserId),
    idempotencyKey: row.idempotency_key,
    creationRequestHash: row.creation_request_hash,
    subjectType: row.subject_type,
    subjectId: row.subject_id,
    certificateIdentityId: row.certificate_identity_id ?? null,
    payload: parseJsonb(row.payload),
    resultMetadata: parseJsonb(row.result_metadata),
    errorCode: row.error_code,
    errorMessage: row.error_message,
    claimedByAgentId: row.claimed_by_agent_id ?? null,
    claimedByControllerClusterId:
      row.claimed_by_controller_cluster_id ?? null,
    claimId: row.claim_id ?? null,
    leaseExpiresAt: dateToIso(row.lease_expires_at),
    leaseRenewedAt: dateToIso(row.lease_renewed_at),
    attemptCount: row.attempt_count ?? 0,
    maxAttempts: row.max_attempts ?? 3,
    nextAttemptAt: dateToIso(row.next_attempt_at),
    scheduledFor: dateToIso(row.scheduled_for),
    assignedAgentId: row.assigned_agent_id ?? null,
    requiredTargetSelector: row.required_target_selector ?? null,
    requiredDnsProvider: row.required_dns_provider ?? null,
    requiredCommandProfile: row.required_command_profile ?? null,
    approvedByUserId: row.approved_by_user_id ?? null,
    ...(row.approval_authority ? { approvalAuthority: row.approval_authority } : {}),
    approvedAt: dateToIso(row.approved_at),
    approvedPayloadHash: row.approved_payload_hash ?? null,
    approvedCanonicalIntentHash: row.approved_canonical_intent_hash ?? null,
    needsOperatorReconciliation: Boolean(row.needs_operator_reconciliation),
    reconciliationReason: row.reconciliation_reason ?? null,
    createdAt: dateToIso(row.created_at),
    updatedAt: dateToIso(row.updated_at),
    queuedAt: dateToIso(row.queued_at),
    startedAt: dateToIso(row.started_at),
    completedAt: dateToIso(row.completed_at),
    cancelledAt: dateToIso(row.canceled_at),
  };
  // Optional same-object AD CS mark; attachJobPendingReasons also loads
  // enrollment_id by job id so clones still evaluate the AD CS gate.
  if (row.enrollment_id) markAdcsJob(job);
  return job;
}

function canonicalizeJson(value) {
  if (Array.isArray(value)) return value.map(canonicalizeJson);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, canonicalizeJson(value[key])]),
  );
}

function legacyJobCreationIdentity(value) {
  return JSON.stringify(
    canonicalizeJson({
      operation: value.operation,
      source: value.source,
      mode: value.mode || DEFAULT_JOB_MODE,
      requestedByUserId: normalizeRequesterIdentity(
        value.requestedByUserId,
        "requestedByUserId",
      ),
      requestedByApiTokenId: normalizeRequesterIdentity(
        value.requestedByApiTokenId,
        "requestedByApiTokenId",
      ),
      subjectType: value.subjectType || null,
      subjectId: value.subjectId || null,
      payload: value.payload || {},
    }),
  );
}

function jobCreationRequestFingerprint(value) {
  // Hash only normalized public creation inputs. This immutable record is
  // intentionally separate from a job's mutable lifecycle state so an exact
  // replay remains valid after executor transitions.
  const canonicalRequest = canonicalizeJson({
    operation: value.operation,
    status: value.status,
    mode: value.mode || DEFAULT_JOB_MODE,
    source: value.source,
    requestedByUserId: value.requestedByUserId ?? null,
    requestedByApiTokenId: value.requestedByApiTokenId ?? null,
    subjectType: value.subjectType ?? null,
    subjectId: value.subjectId ?? null,
    payload: value.payload ?? {},
    resultMetadata: value.resultMetadata ?? {},
    errorCode: value.errorCode ?? null,
    errorMessage: value.errorMessage ?? null,
    queuedAt: value.queuedAt ?? null,
    startedAt: value.startedAt ?? null,
    completedAt: value.completedAt ?? null,
    cancelledAt: value.cancelledAt ?? null,
  });
  // Canonical request digest for idempotency, not a password KDF.
  // codeql[js/insufficient-password-hash]
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(canonicalRequest), "utf8")
    .digest("hex");
}

function jobLogFromRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    workspaceId: row.workspace_id,
    jobId: row.job_id,
    eventType: row.event_type,
    status: row.status,
    message: row.message,
    metadata: parseJsonb(row.metadata),
    createdByUserId: row.created_by_user_id,
    createdByApiTokenId: row.created_by_api_token_id,
    createdAt: dateToIso(row.created_at),
  };
}

async function getJobById(db, workspaceId, jobId, viewerUserId) {
  const result = await db.query(
    `SELECT ${SAFE_JOB_SELECT_FIELDS}, ${AUTOMATION_REQUEST_CREATORS}
       FROM certificate_jobs
      WHERE workspace_id = $1
        AND id = $2
      LIMIT 1`,
    [workspaceId, jobId],
  );
  return jobFromRow(result.rows[0] || null, viewerUserId);
}

async function getJobByIdempotencyKey(db, workspaceId, idempotencyKey) {
  const result = await db.query(
    `SELECT ${SAFE_JOB_SELECT_FIELDS}
       FROM certificate_jobs
      WHERE workspace_id = $1
        AND idempotency_key = $2
      LIMIT 1`,
    [workspaceId, idempotencyKey],
  );
  return jobFromRow(result.rows[0] || null);
}

async function ensureJobExists(db, workspaceId, jobId) {
  const result = await db.query(
    `SELECT id
       FROM certificate_jobs
      WHERE workspace_id = $1
        AND id = $2
      LIMIT 1`,
    [workspaceId, jobId],
  );
  if (!result.rows[0]) {
    throw serviceError("Certificate job not found", CERTOPS_JOB_NOT_FOUND);
  }
}

/**
 * Authoritative read of workspaces.certops_require_approval_always.
 * DB true always wins; an explicit caller hint of true is OR'd for
 * transitional callers/tests that already resolved the column under a lock.
 * An explicit false cannot override a true DB value.
 */
async function resolveWorkspaceRequiresApprovalAlways(
  db,
  workspaceId,
  explicitOption,
) {
  const result = await db.query(
    `SELECT certops_require_approval_always
       FROM workspaces
      WHERE id = $1`,
    [workspaceId],
  );
  const fromDb = result.rows[0]?.certops_require_approval_always === true;
  return fromDb || explicitOption === true;
}

async function assertDeployFromStoreIdentityAllowsMutation({ db, workspaceId, subjectId }) {
  const lifecycle = await db.query(
    `SELECT identity.lifecycle_status
       FROM managed_certificates mc
       LEFT JOIN certops_certificate_identities identity
         ON identity.workspace_id = mc.workspace_id
        AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
      WHERE mc.workspace_id = $1 AND mc.id = $2::uuid`,
    [workspaceId, subjectId],
  );
  if (["revoked", "decommissioned"].includes(lifecycle.rows[0]?.lifecycle_status)) {
    throw serviceError("Certificate lifecycle blocks this operation", "CERTOPS_CERTIFICATE_RETIRED");
  }
}

async function createCertificateJob(options) {
  if ((options.payload?.publication || options.payload?.materialDeployment || options.payload?.materialReconciliation || options.payload?.distributionRollout || options.payload?.distributionPolicyApproval) && !options.client) {
    throw serviceError("Material distribution requires a transaction-owned client", "CERTOPS_PUBLICATION_TRANSACTION_REQUIRED");
  }
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const operation = normalizeEnum(
    options.operation || options.jobType,
    JOB_OPERATION_SET,
    CERTOPS_JOB_OPERATION_INVALID,
    "operation",
  );
  if (operation === "renew" && !options.client) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      const result = await createCertificateJob({ ...options, client });
      await client.query("COMMIT");
      return result;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }
  if(operation==="reconcile-from-store" && options.allowMaterialReconciliation!==true) throw serviceError("Material reconciliation can only be requested through its dedicated service",CERTOPS_JOB_OPERATION_INVALID);
  if (operation === "revoke-from-issuer" &&
      (options.allowIssuerRevocation !== true || !options.client || !options.requestedByUserId ||
       options.requestedByApiTokenId || options.requestedByConnectionId || !options.assignedAgentId ||
       options.source !== "api" || options.mode !== "real" || options.subjectType !== "managed_certificate")) {
    throw serviceError("Issuer revocation requires a confirmed workspace session and an exact issuance receipt", CERTOPS_JOB_OPERATION_INVALID);
  }
  const issuerRevocationCheck = operation === "verify-issuer-revocation";
  if (issuerRevocationCheck &&
      (options.allowIssuerRevocationCheck !== true || !options.client || !options.assignedAgentId ||
       options.source !== "control-plane" || options.mode !== "real" || options.subjectType !== "external" ||
       !SUBJECT_ID_UUID_PATTERN.test(options.subjectId || "") || Object.keys(options.payload || {}).length > 0)) {
    throw serviceError("Issuer revocation checks are created only for an existing revocation request", CERTOPS_JOB_OPERATION_INVALID);
  }
  if (operation !== "revoke-from-issuer" && options.payload &&
      Object.keys(options.payload).some(key => key.startsWith("issuerRevocation"))) {
    throw serviceError("Issuer revocation fields require the dedicated request", CERTOPS_JOB_OPERATION_INVALID);
  }
  if (options.payload?.certbotAccount !== undefined &&
      (options.allowCertbotAccount !== true || operation !== "issue" || !options.client)) {
    throw serviceError("Certbot account evidence requires the dedicated issuance service", CERTOPS_JOB_OPERATION_INVALID);
  }
  // protocol_smoke is diagnostic-only and must never enter through the
  // general-purpose job-creation path: allowing it here would let a
  // protocol_smoke job pick up an approval gate, a per-CA cap check, a
  // renewal-profile requirement, or a managed-certificate default the way
  // any other operation can, defeating the exclusion this operation exists
  // to have by construction. Only the diagnostic-bootstrap service
  // (services/certops/diagnosticBootstrap.js) creates these jobs, via its
  // own dedicated insert, and passes this flag explicitly.
  if (operation === "protocol_smoke" && options.allowDiagnosticOperation !== true) {
    throw serviceError(
      "protocol_smoke jobs can only be created by the CertOps diagnostic-bootstrap service",
      CERTOPS_JOB_OPERATION_INVALID,
    );
  }
  // continue-enrollment is enrollment-lifecycle only (ADR-0014): the general
  // createCertificateJob path must not invent continuations without a durable
  // enrollment row and snapshot. The enrollment scheduler will pass
  // allowEnrollmentContinuation when that surface lands.
  if (
    operation === "continue-enrollment" &&
    options.allowEnrollmentContinuation !== true
  ) {
    throw serviceError(
      "continue-enrollment jobs can only be created by the CertOps enrollment scheduler",
      CERTOPS_JOB_OPERATION_INVALID,
    );
  }
  if (operation === "adcs-installation-proof" && options.allowAdcsProofOnly !== true) {
    throw serviceError("AD CS installation proof jobs can only be created from a bound receipt", CERTOPS_JOB_OPERATION_INVALID);
  }
  if (operation === "adcs-preflight" && options.allowIssuerPreflight !== true) {
    throw serviceError(
      "adcs-preflight jobs can only be created by the CertOps issuer service",
      CERTOPS_JOB_OPERATION_INVALID,
    );
  }
  // protocol_smoke is always dispatched dry-run (ADR-0012 decision 7): this
  // is what makes assertModeAllowsTerminalStatus below reject a later
  // "succeeded" report for this job, the same guard that already stops any
  // other dry_run job from terminating that way. A caller cannot opt a
  // smoke job into mode: "real" and reach a code path that never runs a
  // real ACME order or filesystem write anyway.
  if (
    operation === "protocol_smoke" &&
    options.mode !== undefined &&
    options.mode !== null &&
    options.mode !== "dry_run"
  ) {
    throw serviceError(
      "protocol_smoke jobs must use mode: dry_run",
      CERTOPS_JOB_MODE_INVALID,
    );
  }
  if (operation === "protocol_smoke") {
    options = { ...options, mode: "dry_run" };
  }
  // Per-job approval gate: a job that requires human approval starts at
  // pending_approval and only reaches the claimable 'pending' status through
  // services/certops/jobApprovals.approveJob. The flag only chooses the
  // default initial status; an explicit conflicting status is rejected so a
  // caller cannot both request a gate and bypass it.
  const perJobRequiresApproval = options.requiresApproval === true || operation==="cleanup-from-store" || operation==="reconcile-from-store";
  // Workspace-wide override (certops_require_approval_always) is read here,
  // not trusted from the caller alone: omitting workspaceRequiresApprovalAlways
  // must not bypass a policy that is on. Callers that already hold the
  // workspace lock may still pass the column value as a hint; an explicit
  // true is OR'd in, but an explicit false cannot override a true DB value.
  // protocol_smoke is exempt by the same by-construction exclusion as every
  // other approval-flow concept. An issuer revocation check is exempt because
  // it only reads public status for a request that was already authorized.
  const workspaceForcesApproval =
    operation !== "protocol_smoke" && !issuerRevocationCheck &&
    (await resolveWorkspaceRequiresApprovalAlways(
      db,
      workspaceId,
      options.workspaceRequiresApprovalAlways,
    ));
  const requiresApproval = perJobRequiresApproval || workspaceForcesApproval;
  if (
    perJobRequiresApproval &&
    options.status !== undefined &&
    options.status !== null &&
    options.status !== "pending_approval"
  ) {
    throw serviceError(
      "A CertOps job that requires approval must start at pending_approval",
      CERTOPS_JOB_STATUS_INVALID,
    );
  }
  let status = normalizeEnum(
    workspaceForcesApproval ? "pending_approval" : options.status,
    JOB_STATUS_SET,
    CERTOPS_JOB_STATUS_INVALID,
    "status",
    requiresApproval ? "pending_approval" : "pending",
  );
  if (status === "awaiting_issuer" && !options.enrollmentId) {
    throw serviceError(
      "awaiting_issuer requires a bound enrollment",
      CERTOPS_JOB_STATUS_INVALID,
    );
  }
  const mode = normalizeJobMode(options.mode);
  const source = normalizeEnum(
    options.source,
    JOB_SOURCE_SET,
    CERTOPS_JOB_SOURCE_INVALID,
    "source",
    "api",
  );
  // Trust-anchor operations are excluded from the unattended renewal
  // scheduler BY CONSTRUCTION, not by convention: "automation" is the one
  // source value the scheduler (and only the scheduler) uses, so refusing
  // that combination here makes "the scheduler can never create a trust
  // job" a property of job creation itself, holding even if a future change
  // to the scheduler tried to parameterize its hardcoded operation: "renew".
  // Distributing or revoking a CA trust anchor is always an explicit human
  // or API-token decision.
  if (source === "automation" && isTrustAnchorOperation(operation)) {
    throw serviceError(
      "Trust-anchor operations cannot be created by automation; " +
        "distribute-trust and revoke-trust require an explicit human or " +
        "API request",
      CERTOPS_JOB_OPERATION_INVALID,
    );
  }
  const { subjectType, subjectId } = normalizeSubject(options, operation);
  const requestedByUserId = normalizeRequesterIdentity(
    options.requestedByUserId,
    "requestedByUserId",
  );
  const requestedByApiTokenId = normalizeRequesterIdentity(
    options.requestedByApiTokenId,
    "requestedByApiTokenId",
  );
  const idempotencyKey = normalizeOptionalShortText(
    options.idempotencyKey,
    "idempotencyKey",
  );
  const payload = normalizePublicObject(options.payload, "payload");
  // Persist mode on the payload as well so signed dispatch (which spreads
  // certificate_jobs.payload) always carries the immutable mode contract
  // even when a caller forgets to select the column. The row column remains
  // the source of truth and is never updated after insert.
  payload.mode = mode;
  if (operation === "adcs-installation-proof") {
    if (!options.client || options.transactionOwned !== true || options.returnOutcome !== true ||
        !options.enrollmentId || !options.assignedAgentId || !options.adcsProofIntentId ||
        subjectType !== "managed_certificate" || mode !== "real" || payload.target?.type !== "windows-cert-store" ||
        Object.keys(payload).some(key => !["schemaVersion", "certificateId", "target", "keyMode", "mode"].includes(key))) {
      throw serviceError("AD CS proof requires a transaction and a bound receipt", CERTOPS_JOB_INVALID);
    }
    const intent = await db.query(`SELECT i.id FROM certops_adcs_proof_recovery_intents i
      JOIN certops_adcs_expected_identity_receipts r ON r.workspace_id=i.workspace_id AND r.id=i.receipt_id AND r.committed_seen_at IS NOT NULL
      JOIN certificate_enrollments e ON e.workspace_id=i.workspace_id AND e.id=i.enrollment_id
      WHERE i.workspace_id=$1 AND i.id=$2::uuid AND i.enrollment_id=$3::uuid AND i.agent_id=$4::uuid
        AND e.certificate_id::text=$5 AND e.deploy_target=$6::jsonb AND i.state='transport_unavailable' AND i.proof_job_id IS NULL`,
      [workspaceId, options.adcsProofIntentId, options.enrollmentId, options.assignedAgentId, subjectId, JSON.stringify(payload.target)]);
    if (!intent.rows[0]) throw serviceError("AD CS proof intent is not available", CERTOPS_JOB_INVALID);
  }
  let adcsStoreEnrollment = false;
  const acmeStoreRecovery = options.acmeStoreRecoveryEnrollmentId != null;
  if (acmeStoreRecovery) {
    if (!options.client || options.transactionOwned !== true || options.returnOutcome !== true ||
        (typeof options.client.connect === "function" && typeof options.client.idleCount === "number") ||
        options.allowEnrollmentContinuation !== true || operation !== "continue-enrollment" || mode !== "real" ||
        subjectType !== "managed_certificate" || !options.assignedAgentId || options.enrollmentId ||
        payload.target?.type !== "windows-cert-store") {
      throw serviceError("ACME recovery requires a transaction and its original owner", CERTOPS_JOB_INVALID);
    }
    const original = await db.query(`SELECT j.payload FROM certops_acme_store_enrollments e
      JOIN certificate_jobs j ON j.workspace_id=e.workspace_id AND j.id=e.original_job_id
      WHERE e.workspace_id=$1::uuid AND e.id=$2::uuid AND e.certificate_id=$3::uuid AND e.agent_id=$4::uuid FOR UPDATE OF e`,
    [workspaceId, options.acmeStoreRecoveryEnrollmentId, subjectId, options.assignedAgentId]);
    const prior = original.rows[0]?.payload;
    const fields = ["target", "sans", "caEndpoint", "commandRef", "dnsProvider", "dnsZone", "keyAlgorithm", "keySize", "acmeKind", "preferredChain", "eabRef", "accountRef", "keyRotation"];
    if (!prior || fields.some(field => JSON.stringify(canonicalizeJson(prior[field] ?? null)) !== JSON.stringify(canonicalizeJson(payload[field] ?? null)))) {
      throw serviceError("ACME recovery must retain the original signed request", CERTOPS_JOB_INVALID);
    }
  }
  const acmeStoreBinding = typeof options.createAcmeStoreBinding === "function";
  if (acmeStoreBinding && (!options.client || options.transactionOwned !== true || options.returnOutcome !== true ||
      (typeof options.client.connect === "function" && typeof options.client.idleCount === "number") ||
      !["issue", "renew"].includes(operation) || subjectType !== "managed_certificate" ||
      mode !== "real" || !["pending", "pending_approval"].includes(status) ||
      !options.assignedAgentId || options.enrollmentId || payload.target?.type !== "windows-cert-store")) {
    throw serviceError("ACME store job requires an internal transaction and explicit owner binding", CERTOPS_JOB_INVALID);
  }
  if (["issue", "renew"].includes(operation) && payload.target?.type === "windows-cert-store" && !options.enrollmentId && !acmeStoreBinding) {
    throw serviceError("machine-store enrollment requires its persisted owner binding", CERTOPS_JOB_INVALID);
  }
  if (options.enrollmentId && ["issue", "renew"].includes(operation) &&
      payload.target?.type === "windows-cert-store") {
    // This exemption is available only for a persisted enrollment created
    // inside the same transaction. Client payloads cannot assert issuerKind.
    const bound = await db.query(
      `SELECT e.id
         FROM certificate_enrollments e
         JOIN certificate_issuers i ON i.workspace_id=e.workspace_id AND i.id=e.issuer_id
         JOIN managed_certificates mc ON mc.workspace_id=e.workspace_id AND mc.id=e.certificate_id
        WHERE e.workspace_id=$1 AND e.id=$2::uuid AND e.certificate_id::text=$3
          AND e.agent_id=$4::uuid AND mc.deployed_agent_id=e.agent_id
          AND i.kind='adcs' AND e.deploy_target=$5::jsonb AND e.state='requested'
          AND (($6='issue' AND mc.status='provisioning')
            OR ($6='renew' AND mc.status<>'provisioning'))`,
      [workspaceId, options.enrollmentId, subjectId, options.assignedAgentId,
        JSON.stringify(payload.target), operation],
    );
    if (subjectType !== "managed_certificate" || bound.rows.length !== 1) {
      throw serviceError("AD CS job does not match its persisted enrollment", CERTOPS_JOB_INVALID);
    }
    adcsStoreEnrollment = true;
  }
  validateExecutionFields(payload, acmeStoreRecovery ? "issue" : operation, { adcsEnrollmentIssue: adcsStoreEnrollment && operation === "issue" });
  validateRenewalProfileOnPayload(payload, operation, {
    required:
      source === "automation" || options.requireRenewalProfile === true,
    adcsStoreEnrollment,
  });
  assertModeAllowsTerminalStatus(mode, status);
  // Retirement is immutable. Refuse a store deployment before distribution
  // resolution so a revoked identity cannot be admitted as a version mismatch.
  if (
    operation === "deploy-from-store" &&
    subjectType === "managed_certificate" &&
    SUBJECT_ID_UUID_PATTERN.test(subjectId || "")
  ) {
    await assertDeployFromStoreIdentityAllowsMutation({ db, workspaceId, subjectId });
  }
  const { autoAssignedAgentId, rolloutApprovalAuthority } = await resolveManagedCertificateJobDefaults({
    db,
    workspaceId,
    source,
    operation,
    subjectType,
    subjectId,
    payload,
    assignedAgentId: options.assignedAgentId || payload.assignedAgentId,
  });
  // The locked material resolver verifies the exact version, rollout and
  // destination before returning the recorded human confirmation of this
  // parent rollout. Each child claim repeats those checks against the same
  // parent. No independent or automatic-policy approval grants this path.
  if (workspaceForcesApproval && !perJobRequiresApproval && source === "control-plane" &&
      operation === "deploy-from-store" && payload.materialDeployment &&
      rolloutApprovalAuthority === SOLO_CONFIRMATION) {
    status = "pending";
  }
  const {
    executorKind,
    assignedAgentId,
    requiredTargetSelector,
    requiredDnsProvider,
    requiredCommandProfile,
  } = resolveExecutorKindAndRouting({ ...options, operation }, source, payload, autoAssignedAgentId);
  if (["renew", "issue", "continue-enrollment"].includes(operation) && payload.target?.type === "windows-iis") {
    await require("./windowsIisConsent").assertIndependentIisTarget({ client:db,workspaceId,
      agentId:assignedAgentId,target:payload.target,recovery:operation === "continue-enrollment" });
  }
  if (usesHttp01(payload) && !assignedAgentId) {
    throw serviceError(
      "HTTP-01 runs on the host that serves the webroot, so the job must be assigned to that agent",
      operation === "renew" ? CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE : CERTOPS_JOB_INVALID,
    );
  }
  if (options.expectedRenewalRouting && (
    executorKind !== options.expectedRenewalRouting.executorKind ||
    assignedAgentId !== options.expectedRenewalRouting.assignedAgentId ||
    requiredTargetSelector !== options.expectedRenewalRouting.requiredTargetSelector ||
    requiredDnsProvider !== options.expectedRenewalRouting.requiredDnsProvider ||
    requiredCommandProfile !== options.expectedRenewalRouting.requiredCommandProfile
  )) {
    throw serviceError("The renewal routing changed; preview again", "OPERATOR_INTENT_STALE");
  }
  const resultMetadata = normalizePublicObject(
    options.resultMetadata,
    "resultMetadata",
  );
  const errorCode = normalizeOptionalShortText(options.errorCode, "errorCode");
  const errorMessage = normalizeOptionalPublicText(
    options.errorMessage,
    "errorMessage",
  );
  const explicitLifecycleTimestamps = normalizeExplicitLifecycleTimestamps(options);
  const { queuedAt, startedAt, completedAt, cancelledAt } =
    initialLifecycleTimestamps(explicitLifecycleTimestamps, status);
  const creationRequestHash = jobCreationRequestFingerprint({
    operation,
    status,
    mode,
    source,
    executorKind,
    requestedByUserId,
    requestedByApiTokenId,
    subjectType,
    subjectId,
    payload,
    resultMetadata,
    errorCode,
    errorMessage,
    assignedAgentId,
    requiredTargetSelector,
    requiredDnsProvider,
    requiredCommandProfile,
    queuedAt: dateToIso(explicitLifecycleTimestamps.queuedAt),
    startedAt: dateToIso(explicitLifecycleTimestamps.startedAt),
    completedAt: dateToIso(explicitLifecycleTimestamps.completedAt),
    cancelledAt: dateToIso(explicitLifecycleTimestamps.cancelledAt),
  });
  async function assertAcmeStoreBinding(job) {
    if (!acmeStoreBinding) return;
    const match = await db.query(`SELECT id FROM certops_acme_store_enrollments
      WHERE workspace_id=$1::uuid AND original_job_id=$2::uuid
        AND certificate_id=$3::uuid AND agent_id=$4::uuid`, [workspaceId, job.id, subjectId, assignedAgentId]);
    if (match.rows.length !== 1) throw serviceError("ACME store job is missing its durable owner binding", CERTOPS_JOB_INVALID);
  }

  const queuesUnapprovedRenewal = operation === "renew" && subjectType === "managed_certificate" &&
    mode === "real" && status === "pending";
  if (queuesUnapprovedRenewal) {
    await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", [
      JSON.stringify(["certops-renew", workspaceId, subjectId.toLowerCase()]),
    ]);
  }

  // Idempotent replays must not be rejected by the per-CA cap: a retry of an
  // already-created renew job is not a new capacity reservation.
  if (idempotencyKey) {
    const existingBeforeInsert = await getJobByIdempotencyKey(
      db,
      workspaceId,
      idempotencyKey,
    );
    if (existingBeforeInsert) {
      const isMatchingReplay = existingBeforeInsert.creationRequestHash
        ? existingBeforeInsert.creationRequestHash === creationRequestHash
        : legacyJobCreationIdentity(existingBeforeInsert) ===
          legacyJobCreationIdentity({
            operation,
            source,
            mode,
            requestedByUserId,
            requestedByApiTokenId,
            subjectType,
            subjectId,
            payload,
          });
      if (isMatchingReplay) {
        await assertAcmeStoreBinding(existingBeforeInsert);
        return options.returnOutcome === true
          ? { job: existingBeforeInsert, created: false }
          : existingBeforeInsert;
      }
      throw serviceError(
        "Idempotency key was already used with a different CertOps job request",
        CERTOPS_JOB_IDEMPOTENCY_CONFLICT,
      );
    }
  }

  if (subjectType === "managed_certificate" && SUBJECT_ID_UUID_PATTERN.test(subjectId || "") &&
      ["renew", "deploy", "reload"].includes(operation)) {
    const lifecycle = await db.query(
      `SELECT identity.lifecycle_status, identity.fingerprint_sha256,
              certops_is_initial_provisioning(mc.workspace_id,mc.id,$3,$4,$5) AS initial_provisioning
         FROM managed_certificates mc
         LEFT JOIN certops_certificate_identities identity
           ON identity.workspace_id = mc.workspace_id
          AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
        WHERE mc.workspace_id = $1 AND mc.id = $2::uuid`,
      [workspaceId, subjectId, operation, executorKind, source],
    );
    const identity = lifecycle.rows[0];
    if (identity?.lifecycle_status === null && identity.initial_provisioning !== true) {
      throw serviceError("An observed certificate fingerprint is required before this operation", CERTOPS_JOB_INVALID);
    }
    if (["revoked", "decommissioned"].includes(identity?.lifecycle_status)) {
      throw serviceError("Certificate lifecycle blocks this operation", "CERTOPS_CERTIFICATE_RETIRED");
    }
  }

  if (queuesUnapprovedRenewal) {
    const active = await findActiveJobForSubject({
      client: db, workspaceId, subjectType, subjectId, operation: "renew", realOnly: true,
    });
    if (active) {
      const error = serviceError(
        "A renewal is already in progress for this certificate",
        CERTOPS_RENEWAL_ALREADY_IN_PROGRESS,
      );
      error.jobId = active.id;
      throw error;
    }
  }

  // Authoritative per-(workspace, CA) capacity. Scheduler pre-filters are
  // best-effort; bulk/manual paths share this transactional gate. issue and
  // renew share the bucket: both place a real ACME order.
  if (operation === "renew" || operation === "issue") {
    await assertRenewalPerCaCapacityAvailable({
      client: db,
      workspaceId,
      payload,
      terminalStatuses: [...TERMINAL_JOB_STATUSES],
      env: options.env || process.env,
      perCaCap: options.perCaCap,
      capacityBucket: options.capacityBucket || null,
    });
  }

  // Set only by the operator request path, and it must be a UUID.
  let connectionIdForInsert = null;
  if (options.requestedByConnectionId !== undefined && options.requestedByConnectionId !== null) {
    if (!SUBJECT_ID_UUID_PATTERN.test(String(options.requestedByConnectionId))) {
      throw serviceError("requestedByConnectionId must be a UUID", CERTOPS_JOB_INVALID);
    }
    connectionIdForInsert = String(options.requestedByConnectionId);
  }

  try {
    const result = await db.query(
      `INSERT INTO certificate_jobs (
         workspace_id,
         operation,
         status,
         mode,
         source,
         executor_kind,
         requested_by_user_id,
         requested_by_api_token_id,
         idempotency_key,
         subject_type,
         subject_id,
         payload,
         result_metadata,
         error_code,
         error_message,
         assigned_agent_id,
         required_target_selector,
         required_dns_provider,
         required_command_profile,
         queued_at,
         started_at,
         completed_at,
        canceled_at,
        creation_request_hash,
        enrollment_id,
        requested_by_connection_id
       )
       VALUES (
         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
         $12::jsonb, $13::jsonb, $14, $15, $16, $17, $18, $19,
         $20, $21, $22, $23, $24, $25, $26
       )
       ON CONFLICT (workspace_id, idempotency_key)
         WHERE idempotency_key IS NOT NULL
       DO NOTHING
       RETURNING ${SAFE_JOB_SELECT_FIELDS}`,
      [
        workspaceId,
        operation,
        status,
        mode,
        source,
        executorKind,
        requestedByUserId,
        requestedByApiTokenId,
        idempotencyKey,
        subjectType,
        subjectId,
        JSON.stringify(payload),
        JSON.stringify(resultMetadata),
        errorCode,
        errorMessage,
        assignedAgentId,
        requiredTargetSelector,
        requiredDnsProvider,
        requiredCommandProfile,
        queuedAt,
        startedAt,
        completedAt,
        cancelledAt,
        creationRequestHash,
        options.enrollmentId || null,
        connectionIdForInsert,
      ],
    );

    const job = jobFromRow(result.rows[0]);
    if (job) {
      if (acmeStoreBinding) {
        await options.createAcmeStoreBinding({ client: db, job });
        await assertAcmeStoreBinding(job);
      }
      if (payload.publication) {
        await require("./materialDistribution").allocateMaterialVersion({ client: db, workspaceId,
          groupId: payload.publication.groupId, job: { ...result.rows[0], payload } });
      }
      if (options.enrollmentId) {
        job.enrollmentId = options.enrollmentId;
      }
      return options.returnOutcome === true ? { job, created: true } : job;
    }

    // ON CONFLICT DO NOTHING keeps the transaction usable for an idempotent
    // replay, which is essential when the caller also persists an audit in the
    // same transaction.
    if (idempotencyKey) {
      const existing = await getJobByIdempotencyKey(
        db,
        workspaceId,
        idempotencyKey,
      );
      if (existing) {
        // Rows created before migration 20 have no immutable request hash.
        // Their original lifecycle inputs cannot be reconstructed from mutable
        // state, so replay falls back to the historic immutable-subset check
        // and deliberately leaves the legacy NULL value untouched.
        const isMatchingReplay = existing.creationRequestHash
          ? existing.creationRequestHash === creationRequestHash
          : legacyJobCreationIdentity(existing) ===
            legacyJobCreationIdentity({
              operation,
              source,
              mode,
              requestedByUserId,
              requestedByApiTokenId,
              subjectType,
              subjectId,
              payload,
            });
        if (isMatchingReplay) {
          await assertAcmeStoreBinding(existing);
          return options.returnOutcome === true
            ? { job: existing, created: false }
            : existing;
        }
        throw serviceError(
          "Idempotency key was already used with a different CertOps job request",
          CERTOPS_JOB_IDEMPOTENCY_CONFLICT,
        );
      }
    }

    throw serviceError("Certificate job insert did not return a job", CERTOPS_JOB_INVALID);
  } catch (error) {
    if (
      idempotencyKey &&
      error?.code === "23505" &&
      String(error.constraint || "").includes(
        "uq_certificate_jobs_workspace_idempotency_key",
      )
    ) {
      const existing = await getJobByIdempotencyKey(
        db,
        workspaceId,
        idempotencyKey,
      );
      if (existing) {
        const isMatchingReplay = existing.creationRequestHash
          ? existing.creationRequestHash === creationRequestHash
          : legacyJobCreationIdentity(existing) ===
            legacyJobCreationIdentity({
              operation,
              source,
              mode,
              requestedByUserId,
              requestedByApiTokenId,
              subjectType,
              subjectId,
              payload,
            });
        if (isMatchingReplay) {
          await assertAcmeStoreBinding(existing);
          return options.returnOutcome === true
            ? { job: existing, created: false }
            : existing;
        }
        throw serviceError(
          "Idempotency key was already used with a different CertOps job request",
          CERTOPS_JOB_IDEMPOTENCY_CONFLICT,
        );
      }
    }
    throw error;
  }
}

async function getCertificateJobById(options) {
  const db = options.client || pool;
  const job = await getJobById(
    db,
    normalizeWorkspaceId(options.workspaceId),
    normalizeRequiredId(options.jobId),
    options.viewerUserId,
  );
  if (!job) return null;
  const [withPending] = await attachJobPendingReasons({
    db,
    workspaceId: job.workspaceId,
    jobs: [job],
    env: options.env,
  });
  const [decorated] = await attachUserDisplayNames({
    db,
    records: [withPending],
    idKey: "approvedByUserId",
    nameKey: "approvedByDisplayName",
  });
  const [named] = await attachJobSubjectNames({
    db,
    workspaceId: job.workspaceId,
    jobs: [decorated],
  });
  return named;
}

/**
 * Runs the exact payload normalization and per-operation execution-field
 * validation that createCertificateJob applies, without touching the
 * database. Dry-run preflight uses this so a dry run rejects the same
 * payloads the real run would.
 */
function validateJobPayloadForOperation(payload, operation) {
  const normalizedOperation = normalizeEnum(
    operation,
    JOB_OPERATION_SET,
    CERTOPS_JOB_OPERATION_INVALID,
    "operation",
  );
  const normalizedPayload = normalizePublicObject(payload, "payload");
  validateExecutionFields(normalizedPayload, normalizedOperation);
  // Preflight validates a profile when one is supplied; incomplete profiles
  // are rejected the same way a real create would reject them.
  validateRenewalProfileOnPayload(normalizedPayload, normalizedOperation, {
    required: false,
  });
  return normalizedPayload;
}

/**
 * Returns the newest non-terminal job for a subject (optionally scoped to
 * one operation), or null. Lets preflight surface an in-flight renewal that
 * a new job would race against.
 */
async function findActiveJobForSubject(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const { subjectType, subjectId } = normalizeSubject(options);
  const params = [workspaceId, subjectType, subjectId, [...ACTIVE_JOB_STATUSES]];
  const conditions = [
    "workspace_id = $1",
    "subject_type = $2",
    subjectType === "managed_certificate" ? "lower(subject_id) = lower($3)" : "subject_id = $3",
    "status = ANY($4)",
  ];

  if (options.operation !== undefined && options.operation !== null && options.operation !== "") {
    const operation = normalizeEnum(
      options.operation,
      JOB_OPERATION_SET,
      CERTOPS_JOB_OPERATION_INVALID,
      "operation",
    );
    params.push(operation);
    conditions.push(`operation = $${params.length}`);
  }
  if (options.realOnly) conditions.push("COALESCE(mode, 'real') = 'real'");
  if (options.ignoreExpiredOperatorApprovals) {
    conditions.push(`NOT (status = 'pending_approval' AND EXISTS (
      SELECT 1 FROM operator_action_requests r
       WHERE r.workspace_id = certificate_jobs.workspace_id AND r.job_id = certificate_jobs.id
         AND r.state_override IS NULL AND r.approval_expires_at <= NOW()
    ))`);
  }

  const result = await db.query(
    `SELECT ${SAFE_JOB_SELECT_FIELDS}
       FROM certificate_jobs
      WHERE ${conditions.join(" AND ")}
      ORDER BY created_at DESC, id ASC
      LIMIT 1`,
    params,
  );

  return result.rows[0] ? jobFromRow(result.rows[0]) : null;
}

async function listCertificateJobs(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const limit = normalizeLimit(options.limit);
  const offset = normalizeOffset(options.offset);
  const params = [workspaceId];
  const conditions = ["workspace_id = $1"];

  if (options.status !== undefined && options.status !== null && options.status !== "") {
    const status = normalizeEnum(
      options.status,
      JOB_STATUS_SET,
      CERTOPS_JOB_STATUS_INVALID,
      "status",
    );
    if (status === "approved") {
      // Approval immediately moves a job to claimable pending. Keep the
      // approved queue filter useful without treating unreviewed pending work
      // or already-running/terminal work as part of that queue.
      conditions.push("(status = 'approved' OR (status = 'pending' AND approved_at IS NOT NULL))");
    } else {
      params.push(status);
      conditions.push(`status = $${params.length}`);
    }
  }

  if (options.operation !== undefined && options.operation !== null && options.operation !== "") {
    const operation = normalizeEnum(
      options.operation,
      JOB_OPERATION_SET,
      CERTOPS_JOB_OPERATION_INVALID,
      "operation",
    );
    params.push(operation);
    conditions.push(`operation = $${params.length}`);
  }

  if (options.source !== undefined && options.source !== null && options.source !== "") {
    const source = normalizeEnum(
      options.source,
      JOB_SOURCE_SET,
      CERTOPS_JOB_SOURCE_INVALID,
      "source",
    );
    params.push(source);
    conditions.push(`source = $${params.length}`);
  }

  if (options.subjectType !== undefined && options.subjectType !== null && options.subjectType !== "") {
    const subjectType = normalizeEnum(
      options.subjectType,
      SUBJECT_TYPE_SET,
      CERTOPS_JOB_INVALID,
      "subjectType",
    );
    params.push(subjectType);
    conditions.push(`subject_type = $${params.length}`);
  }

  if (options.subjectId !== undefined && options.subjectId !== null && options.subjectId !== "") {
    const subjectId = normalizeOptionalShortText(options.subjectId, "subjectId");
    params.push(subjectId);
    conditions.push(`subject_id = $${params.length}`);
  }

  if (options.certificateIdentityId) {
    params.push(options.certificateIdentityId);
    const identity = `$${params.length}`;
    conditions.push(`(certificate_identity_id = ${identity}::uuid OR
      EXISTS (SELECT 1 FROM certops_issuance_job_identities issued
               WHERE issued.workspace_id = certificate_jobs.workspace_id
                 AND issued.job_id = certificate_jobs.id AND issued.identity_id = ${identity}::uuid) OR
      (subject_type IS DISTINCT FROM 'managed_certificate' AND subject_id = ${identity}::uuid::text) OR
      (subject_type = 'managed_certificate' AND operation = 'issue' AND certificate_identity_id IS NULL
       AND subject_id = ${identity}::uuid::text AND EXISTS (
         SELECT 1 FROM managed_certificates mc WHERE mc.workspace_id = certificate_jobs.workspace_id
           AND mc.id = ${identity}::uuid
           AND certops_is_initial_provisioning(mc.workspace_id, mc.id, 'renew', 'agent', 'api')
       )))`);
  }

  const createdSince = normalizeJobCreatedSince(options.createdSince);
  if (createdSince) {
    params.push(createdSince);
    conditions.push(`created_at >= NOW() - ($${params.length})::interval`);
  }

  const search = normalizeJobSearchQuery(options.q);
  if (search) {
    const canReadTopology = options.canReadTopology === true ? "TRUE" : "FALSE";
    params.push(escapeIlikePattern(search.q));
    const idx = params.length;
    let fingerprintIdx = null;
    if (search.fingerprintNeedle) {
      params.push(search.fingerprintNeedle);
      fingerprintIdx = params.length;
    }
    const mcFingerprintMatch =
      fingerprintIdx === null
        ? ""
        : `
             OR (
               mc.fingerprint_sha256 IS NOT NULL AND
               position($${fingerprintIdx} in mc.fingerprint_sha256) > 0
             )`;
    const taFingerprintMatch =
      fingerprintIdx === null
        ? ""
        : `
             OR (
               ta.fingerprint_sha256 IS NOT NULL AND
               position($${fingerprintIdx} in ta.fingerprint_sha256) > 0
             )`;
    // ESCAPE '\' keeps %, _, and \ literal (Certificates search is substring-literal).
    conditions.push(`(
      id::text ILIKE '%' || $${idx} || '%' ESCAPE '\\'
      OR subject_id ILIKE '%' || $${idx} || '%' ESCAPE '\\'
      OR operation ILIKE '%' || $${idx} || '%' ESCAPE '\\'
      OR source ILIKE '%' || $${idx} || '%' ESCAPE '\\'
      OR EXISTS (
        SELECT 1 FROM managed_certificates mc
         WHERE mc.workspace_id = certificate_jobs.workspace_id
           AND mc.id::text = certificate_jobs.subject_id
           AND (
             COALESCE(mc.common_name, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\'
             OR (${canReadTopology} AND COALESCE(mc.source_ref, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\')${mcFingerprintMatch}
           )
      )
      OR (${canReadTopology} AND EXISTS (
        SELECT 1 FROM certops_agents a
         WHERE a.workspace_id = certificate_jobs.workspace_id
           AND a.id IN (certificate_jobs.claimed_by_agent_id, certificate_jobs.assigned_agent_id)
           AND (
             COALESCE(a.name, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\'
             OR COALESCE(a.hostname, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\'
             OR COALESCE(a.agent_id, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\'
           )
      ))
      OR EXISTS (
        SELECT 1 FROM certops_trust_anchors ta
         WHERE ta.workspace_id = certificate_jobs.workspace_id
           AND ta.id::text = certificate_jobs.subject_id
           AND (
             COALESCE(ta.name, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\'
             OR COALESCE(ta.subject_common_name, '') ILIKE '%' || $${idx} || '%' ESCAPE '\\'${taFingerprintMatch}
           )
      )
    )`);
  }

  // Counted over the filter predicate the page itself uses, before LIMIT and
  // OFFSET are appended. A total taken over a wider predicate would advertise
  // pages that hold none of the rows the caller asked for.
  const totalResult = await db.query(
    `SELECT COUNT(*)::int AS total
       FROM certificate_jobs
      WHERE ${conditions.join(" AND ")}`,
    params,
  );

  params.push(limit, offset);
  const result = await db.query(
    `SELECT ${SAFE_JOB_SELECT_FIELDS}, ${AUTOMATION_REQUEST_CREATORS}
       FROM certificate_jobs
      WHERE ${conditions.join(" AND ")}
      ORDER BY created_at DESC, id ASC
      LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params,
  );

  const withPending = await attachJobPendingReasons({
    db,
    workspaceId,
    jobs: result.rows.map(row => jobFromRow(row, options.viewerUserId)),
    env: options.env,
  });
  const withApprovers = await attachUserDisplayNames({
    db,
    records: withPending,
    idKey: "approvedByUserId",
    nameKey: "approvedByDisplayName",
  });
  const items = await attachJobSubjectNames({
    db,
    workspaceId,
    jobs: withApprovers,
  });

  return {
    items,
    pagination: {
      limit,
      offset,
      total: Number(totalResult.rows[0]?.total || 0),
    },
  };
}

async function updateCertificateJobStatus(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId);
  const status = normalizeEnum(
    options.status,
    JOB_STATUS_SET,
    CERTOPS_JOB_STATUS_INVALID,
    "status",
  );
  if (status === "awaiting_issuer") {
    if (!options.enrollmentId) {
      throw serviceError(
        "awaiting_issuer requires a bound enrollment",
        CERTOPS_JOB_STATUS_INVALID,
      );
    }
    const bound = await db.query(
      `SELECT enrollment_id
         FROM certificate_jobs
        WHERE workspace_id = $1
          AND id = $2
        LIMIT 1`,
      [workspaceId, jobId],
    );
    if (bound.rows[0]?.enrollment_id !== options.enrollmentId) {
      throw serviceError(
        "awaiting_issuer requires a bound enrollment",
        CERTOPS_JOB_STATUS_INVALID,
      );
    }
  }
  const hasResultMetadata = Object.prototype.hasOwnProperty.call(
    options,
    "resultMetadata",
  );
  const resultMetadata = hasResultMetadata
    ? normalizePublicObject(options.resultMetadata, "resultMetadata")
    : {};
  const hasErrorCode = Object.prototype.hasOwnProperty.call(
    options,
    "errorCode",
  );
  const hasErrorMessage = Object.prototype.hasOwnProperty.call(
    options,
    "errorMessage",
  );
  const errorCode = hasErrorCode
    ? normalizeOptionalShortText(options.errorCode, "errorCode")
    : null;
  const errorMessage = hasErrorMessage
    ? normalizeOptionalPublicText(options.errorMessage, "errorMessage")
    : null;

  // Compare-and-swap on the current state makes every transition atomic. It
  // prevents concurrent writers from overwriting a terminal state without
  // requiring a transaction-capable client in the unit-test service harness.
  let current = await getJobById(db, workspaceId, jobId);
  if (!current) {
    throw serviceError("Certificate job not found", CERTOPS_JOB_NOT_FOUND);
  }

  for (let attempt = 0; attempt < 2; attempt += 1) {
    assertModeAllowsTerminalStatus(current.mode, status);
    const decision = jobStatusTransitionDecision(current.status, status);
    if (!decision.applied) {
      return withStatusTransitionOutcome(current, decision);
    }

    const result = await db.query(
      `UPDATE certificate_jobs
          SET status = $3,
              result_metadata = CASE WHEN $4 THEN $5::jsonb ELSE result_metadata END,
              error_code = CASE WHEN $6 THEN $7 ELSE error_code END,
              error_message = CASE WHEN $8 THEN $9 ELSE error_message END,
              updated_at = NOW(),
              queued_at = CASE
                WHEN $3 IN ('pending_approval', 'approved', 'pending', 'claimed', 'running')
                  THEN COALESCE(queued_at, NOW())
                ELSE queued_at
              END,
              started_at = CASE
                WHEN $3 = 'running' THEN COALESCE(started_at, NOW())
                ELSE started_at
              END,
              completed_at = CASE
                WHEN $3 IN (
                  'succeeded',
                  'failed',
                  'blocked',
                  'dry_run_complete',
                  'orphaned_unknown_effect',
                  'awaiting_issuer'
                )
                  THEN COALESCE(completed_at, NOW())
                ELSE completed_at
              END,
              -- Keep the legacy column name only as storage compatibility for
              -- the canonical British-spelled cancelled job state.
              canceled_at = CASE
                WHEN $3 = 'cancelled' THEN COALESCE(canceled_at, NOW())
                ELSE canceled_at
              END
        WHERE workspace_id = $1
          AND id = $2
          AND status = $10
        RETURNING ${SAFE_JOB_SELECT_FIELDS}`,
      [
        workspaceId,
        jobId,
        status,
        hasResultMetadata,
        JSON.stringify(resultMetadata),
        hasErrorCode,
        errorCode,
        hasErrorMessage,
        errorMessage,
        current.status,
      ],
    );

    if (result.rows[0]) {
      return withStatusTransitionOutcome(jobFromRow(result.rows[0]), decision);
    }

    current = await getJobById(db, workspaceId, jobId);
    if (!current) {
      throw serviceError("Certificate job not found", CERTOPS_JOB_NOT_FOUND);
    }
  }

  throw serviceError(
    "CertOps job status transition is invalid",
    CERTOPS_JOB_STATUS_TRANSITION_INVALID,
  );
}

async function appendCertificateJobLog(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId);
  await ensureJobExists(db, workspaceId, jobId);

  const eventType = normalizeEnum(
    options.eventType,
    JOB_LOG_EVENT_TYPE_SET,
    CERTOPS_JOB_LOG_EVENT_TYPE_INVALID,
    "eventType",
  );
  const status = normalizeOptionalEnum(
    options.status,
    LOG_STATUS_SET,
    CERTOPS_JOB_STATUS_INVALID,
    "status",
  );
  const message = normalizeOptionalPublicText(options.message, "message");
  const metadata = normalizePublicObject(options.metadata, "metadata");

  const result = await db.query(
    `INSERT INTO certificate_job_log (
       workspace_id,
       job_id,
       event_type,
       status,
       message,
       metadata,
       created_by_user_id,
       created_by_api_token_id
     )
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)
     RETURNING ${SAFE_JOB_LOG_SELECT_FIELDS}`,
    [
      workspaceId,
      jobId,
      eventType,
      status,
      message,
      JSON.stringify(metadata),
      options.createdByUserId || null,
      options.createdByApiTokenId || null,
    ],
  );

  return jobLogFromRow(result.rows[0]);
}

async function listCertificateJobLog(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId);
  await ensureJobExists(db, workspaceId, jobId);

  const limit = normalizeLimit(options.limit);
  const offset = normalizeOffset(options.offset);
  const result = await db.query(
    `SELECT ${SAFE_JOB_LOG_SELECT_FIELDS}
       FROM certificate_job_log
      WHERE workspace_id = $1
        AND job_id = $2
      ORDER BY created_at DESC, id ASC
      LIMIT $3 OFFSET $4`,
    [workspaceId, jobId, limit, offset],
  );

  const items = await attachUserDisplayNames({
    db,
    records: result.rows.map(jobLogFromRow),
    idKey: "createdByUserId",
    nameKey: "createdByDisplayName",
  });

  return {
    items,
    pagination: { limit, offset },
  };
}

module.exports = {
  CERTOPS_RENEWAL_ALREADY_IN_PROGRESS,
  AUTOMATION_REQUEST_CREATORS,
  automationRequestOrigin,
  CERTOPS_JOB_INVALID,
  CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE,
  CERTOPS_CERTIFICATE_NOT_FOUND,
  CERTOPS_ADCS_RENEWAL_NOT_MANUAL,
  CERTOPS_RENEWAL_AUTO_RENEW_DISABLED,
  CERTOPS_JOB_IDEMPOTENCY_CONFLICT,
  CERTOPS_JOB_LOG_EVENT_TYPE_INVALID,
  CERTOPS_JOB_METADATA_INVALID,
  CERTOPS_JOB_NOT_FOUND,
  CERTOPS_JOB_OPERATION_INVALID,
  CERTOPS_JOB_SOURCE_INVALID,
  CERTOPS_JOB_STATUS_INVALID,
  CERTOPS_JOB_STATUS_TRANSITION_INVALID,
  CERTOPS_JOB_WORKSPACE_REQUIRED,
  CERTOPS_JOB_EXECUTION_FIELD_INVALID,
  CERTOPS_JOB_EXECUTION_FIELD_REQUIRED,
  CERTOPS_JOB_MODE_INVALID,
  CERTOPS_JOB_MODE_TERMINAL_INVALID,
  CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED,
  CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
  CERTOPS_RENEWAL_PROFILE_INVALID,
  DEFAULT_JOB_MODE,
  MANUAL_RENEWAL_DEFAULT_REASON,
  JOB_LOG_EVENT_TYPES,
  JOB_MODES,
  JOB_OPERATIONS,
  JOB_EXECUTOR_KINDS,
  JOB_SOURCES,
  JOB_STATUSES,
  JOB_STATUS_TRANSITIONS,
  TERMINAL_JOB_STATUSES,
  LOG_STATUSES,
  PRIVATE_KEY_MATERIAL_REJECTED,
  SUBJECT_TYPES,
  TRUST_ANCHOR_OPERATIONS,
  appendCertificateJobLog,
  assertModeAllowsTerminalStatus,
  assertSafePublicValue,
  createCertificateJob,
  dateToIso,
  fieldNameLooksForbidden,
  findActiveJobForSubject,
  getCertificateJobById,
  isAgentDeployableKeyMode,
  isAgentRenewableKeyMode,
  isTerminalJobStatus,
  isTrustAnchorOperation,
  jobCreationRequestFingerprint,
  jobFromRow,
  jobLogFromRow,
  listCertificateJobLog,
  listCertificateJobs,
  loadManagedCertificateForRenewal,
  manualRenewalJobCreator,
  normalizeJobMode,
  normalizeLimit,
  normalizeOffset,
  normalizePublicObject,
  normalizeRequiredId,
  normalizeWorkspaceId,
  preflightManualRenewalJob,
  preflightManualRenewalRouting,
  serviceError,
  updateCertificateJobStatus,
  validateJobPayloadForOperation,
  validateRenewalProfileOnPayload,
  _test: {
    assertSafePublicValue,
    escapeIlikePattern,
    fieldNameLooksForbidden,
    normalizeJobSearchQuery,
    normalizePublicObject,
    parseJsonb,
    validateExecutionFields,
    EXECUTION_FIELDS_BY_OPERATION,
  },
};
