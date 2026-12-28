"use strict";

const router = require("express").Router();

const { pool } = require("../db/database");
const { listRenewalAlertTimeline } = require("../services/certops/renewalAlertTimeline");
const {
  getApiLimiter,
  getDiagnosticBootstrapLimiter,
} = require("../middleware/rateLimit");
const {
  PRIVATE_KEY_MATERIAL_REJECTED,
  rejectKeyMaterial,
} = require("../middleware/reject-key-material");
const {
  CERTOPS_DISABLED,
  NOT_FOUND_RESPONSE,
  requireCertOpsEnabled,
} = require("../middleware/require-certops-enabled");
const {
  requireWorkspaceCertOpsActive,
} = require("../middleware/require-workspace-certops-active");
const { authorize, can, hasAtLeastRole } = require("../services/rbac");
const {
  readAgentFleetLog,
  readAgentJobLog,
} = require("../services/certops/agentJobLogs");
const viewer = require("../services/certops/viewerVisibility");
const {
  CERTOPS_LIST_SORT_INVALID,
} = require("../services/certops/listSorting");
const {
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
  getManagedCertificate,
  importPublicCertificates,
  listCertificateInstances,
  listCertificateTargets,
  listManagedCertificates,
  listWorkspaceCertificateInstances,
} = require("../services/certops/inventory");
const {
  listCertificateIdentities,
  normalizeFingerprint,
  retireCertificateIdentity,
  restoreCertificateIdentity,
  stopManagingSource,
  readdManagingSource,
  replaceManagingSource,
} = require("../services/certops/certificateIdentity");
const { listRevocationOrigins } = require("../services/certops/revocationOrigins");
const { CERTOPS_CERTIFICATE_TOO_LARGE } = require("../services/certops/parser");
const {
  acknowledgeCsrNames,
  cancelCsrWorkflow,
  confirmCsrInstallation,
  createCsrWorkflow,
  getCsrWorkflow,
  importSignedCertificate,
  listCsrWorkflows,
} = require("../services/certops/csrWorkflow");
const {
  CERTOPS_API_TOKEN_INVALID,
  CERTOPS_API_TOKEN_NAME_INVALID,
  CERTOPS_API_TOKEN_SCOPE_INVALID,
  CERTOPS_API_TOKEN_CONTROLLER_CLUSTER_INVALID,
  createApiToken,
  listApiTokens,
  revokeApiTokenWithResult,
} = require("../services/certops/apiTokens");
const {
  CERTOPS_AGENT_BOOTSTRAP_TOKEN_EXPIRY_INVALID,
  CERTOPS_AGENT_ALERTS_ENABLED_INVALID,
  CERTOPS_AGENT_BOOTSTRAP_TOKEN_INVALID,
  CERTOPS_AGENT_BOOTSTRAP_TOKEN_NAME_INVALID,
  bootstrapTokenHttpMetadata,
  createBootstrapToken,
  getBootstrapTokenById,
  listBootstrapTokens,
  revokeBootstrapToken,
} = require("../services/certops/agentCredentials");
const {
  CERTOPS_AGENT_INVALID,
  CERTOPS_AGENT_RETIRE_REASON_INVALID,
  countActivelyLeasedJobs,
  getAgentById,
  getAgentsByAgentIdStrings,
  listAgents,
  normalizeRequiredRetireReason,
  retireAgent,
  updateAgentAlertSettings,
} = require("../services/certops/agentRegistry");
const {
  interpretContactGroupWrite,
  canonicalLegacyContactGroupId,
  normalizeAssignedGroupIds,
} = require("../src/shared/contactGroups");
const { assertContactGroupIds } = require("../src/shared/assertContactGroupIds");
const {
  countCertificatesDependentPerAgent,
  resolveRenewalPathsForCertificateIds,
} = require("../services/certops/renewalPathHealth");
const {
  CERTOPS_DIAGNOSTIC_BOOTSTRAP_ALREADY_CONSUMED,
  CERTOPS_DIAGNOSTIC_BOOTSTRAP_REQUEST_ID_INVALID,
  createDiagnosticBootstrap,
} = require("../services/certops/diagnosticBootstrap");
const {
  CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE,
  CERTOPS_RENEWAL_AUTO_RENEW_DISABLED,
  CERTOPS_JOB_EXECUTION_FIELD_INVALID,
  CERTOPS_JOB_EXECUTION_FIELD_REQUIRED,
  CERTOPS_JOB_IDEMPOTENCY_CONFLICT,
  CERTOPS_JOB_INVALID,
  CERTOPS_JOB_LOG_EVENT_TYPE_INVALID,
  CERTOPS_JOB_METADATA_INVALID,
  CERTOPS_JOB_NOT_FOUND,
  CERTOPS_JOB_OPERATION_INVALID,
  CERTOPS_JOB_MODE_INVALID,
  CERTOPS_JOB_SOURCE_INVALID,
  CERTOPS_JOB_STATUS_INVALID,
  CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED,
  findActiveJobForSubject,
  getCertificateJobById,
  isAgentRenewableKeyMode,
  isTrustAnchorOperation,
  listCertificateJobLog,
  listCertificateJobs,
  CERTOPS_ADCS_RENEWAL_NOT_MANUAL,
  manualRenewalJobCreator,
  preflightManualRenewalJob,
} = require("../services/certops/jobs");
const {
  AUTO_RENEW_DISABLED_PROFILE_STATUSES,
  NON_RENEWABLE_CERTIFICATE_STATUSES,
  RENEWAL_JOB_TERMINAL_STATUSES,
  countInFlightRenewalJobsByCaEndpoint,
  loadCertificateRenewalRows,
} = require("../services/certops/renewalScheduler");
const {
  resolveCertificateRenewalThresholdDays,
  resolveRenewalThresholdPolicy,
} = require("../services/certops/renewalThreshold");
const { resolveRenewalPerCaCap } = require("../services/certops/renewalCapacity");
const {
  CERTOPS_RENEWAL_OVERRIDE_INVALID,
  CERTOPS_RENEWAL_PROFILE_INCOMPLETE,
  CERTOPS_RENEWAL_PROFILE_INVALID,
  resolveRenewalProfileSnapshot,
  validateRenewalManualOverrides,
} = require("../services/certops/renewalProfile");
const {
  CERTOPS_PROFILE_ISSUER_INCOMPATIBLE,
  validateAdcsRenewalProfile,
} = require("../services/certops/adcsRenewalRules");
const {
  CERTOPS_PROFILE_FIELD_IMMUTABLE,
  CERTOPS_PROFILE_INVALID,
  CERTOPS_PROFILE_NOT_FOUND,
  CERTOPS_PROFILE_NO_CHANGES,
  createAdcsRenewalProfile,
  getRenewalProfile,
  listRenewalProfiles,
  listUpcomingRenewals,
  resolveDeferredRenewalReason,
  updateRenewalProfile,
} = require("../services/certops/renewalProfileAdmin");
const {
  CERTOPS_EVIDENCE_INVALID,
  CERTOPS_EVIDENCE_TYPE_INVALID,
  listCertificateEvidence,
} = require("../services/certops/evidence");
const {
  CERTOPS_WORKSPACE_NOT_FOUND,
  CERTOPS_WORKSPACE_PAUSED,
  CERTOPS_WORKSPACE_PAUSE_REASON_INVALID,
  CERTOPS_WORKSPACE_PAUSE_STATE_INVALID,
  CERTOPS_WORKSPACE_APPROVAL_POLICY_STATE_INVALID,
  createManualCertificateJob,
  getWorkspaceCertOpsPauseState,
  setWorkspaceCertOpsSettings,
} = require("../services/certops/workspaceKillSwitch");
const {
  CERTOPS_TRUST_ANCHOR_INVALID,
  CERTOPS_TRUST_ANCHOR_NOT_ACTIVE,
  CERTOPS_TRUST_ANCHOR_NOT_FOUND,
  CERTOPS_TRUST_ANCHOR_PEM_INVALID,
  CERTOPS_TRUST_ANCHOR_TYPE_IMMUTABLE,
  CERTOPS_TRUST_INSTALLATION_NOT_FOUND,
  CERTOPS_TRUST_JOB_IDEMPOTENCY_KEY_REQUIRED,
  CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT,
  CERTOPS_TRUST_JOB_OPERATION_INVALID,
  CERTOPS_TRUST_RESULT_INVALID,
  CERTOPS_TRUST_RESULT_MISMATCH,
  CERTOPS_TRUST_RESULT_STALE_GENERATION,
  CERTOPS_TARGET_AGENT_INVALID,
  CERTOPS_TARGET_AGENT_NOT_FOUND,
  CERTOPS_TARGET_AGENT_INELIGIBLE,
  createTrustAnchor,
  listTrustAnchors,
  listInstallationsForAnchor,
  manualTrustJobCreator,
  retireTrustAnchor,
} = require("../services/certops/trustAnchors");
const {
  CERTOPS_CERTIFICATE_NOT_PROFILED,
  CERTOPS_RENEWAL_SETUP_ALREADY_CONFIGURED,
  CERTOPS_RENEWAL_SETUP_MULTI_LOCATION,
  CERTOPS_RENEWAL_SETUP_NO_DEPLOYED_PATH,
  CERTOPS_RENEWAL_SETUP_NO_COMMON_NAME,
  CERTOPS_RENEWAL_SETUP_WINDOWS_TOPOLOGY_INCOMPLETE,
  detachRenewalProfile,
  loadRenewalSetupIntents,
  loadResumablePreflights,
  projectRenewalPreflight,
  projectRenewalSetupState,
  renewalSetupJobCreator,
  retryRenewalSetupIntent,
} = require("../services/certops/renewalAdoption");
const {
  CERTOPS_OUTBOX_EVENT_NOT_FOUND,
  CERTOPS_OUTBOX_EVENT_NOT_RETRYABLE,
} = require("../services/certops/outbox");
const {
  CERTOPS_CONTROLLER_PROVISIONING_INVALID,
  CERTOPS_CONTROLLER_PROVISIONING_TERMINAL_IDENTITY,
  createControllerProvisionIntent,
} = require("../services/certops/controllerProvisioning");
const {
  createCertificateIssuanceJob,
} = require("../services/certops/issuance");
const {
  CERTOPS_APPROVAL_APPROVER_REQUIRED,
  CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
  CERTOPS_APPROVAL_REQUEST_STALE,
  CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE,
  CERTOPS_APPROVAL_REASON_INVALID,
  CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN,
  CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE,
  approveJob,
  requestApprovalReview,
  rejectJob,
} = require("../services/certops/jobApprovals");
const { getJobApprovalMode, isSoloConfirmationEligible } = require("../services/certops/jobApprovalAuthority");
const {
  CERTOPS_JOB_CANCELLATION_FORBIDDEN,
  CERTOPS_JOB_CANCELLATION_UNAVAILABLE,
  CERTOPS_JOB_CANCELLATION_UNSUPPORTED,
  canCancelCertOpsJob,
  cancelCertificateJob,
} = require("../services/certops/jobCancellation");
const { writeAudit } = require("../services/audit");
const { logger } = require("../utils/logger");
const Token = require("../db/models/Token");

const CERTOPS_API_TOKEN_NOT_FOUND = "CERTOPS_API_TOKEN_NOT_FOUND";
const CERTOPS_AGENT_BOOTSTRAP_TOKEN_NOT_FOUND =
  "CERTOPS_AGENT_BOOTSTRAP_TOKEN_NOT_FOUND";
const CERTOPS_AGENT_NOT_FOUND = "CERTOPS_AGENT_NOT_FOUND";
const CERTOPS_AGENT_RETIRE_BLOCKED = "CERTOPS_AGENT_RETIRE_BLOCKED";
const CERTOPS_CERTIFICATE_NOT_RENEWABLE = "CERTOPS_CERTIFICATE_NOT_RENEWABLE";

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function requireCertOpsWriteRole(req, res, next) {
  if (req.isWorkerCall) return next();

  if (!hasAtLeastRole(req.authz?.workspaceRole, "workspace_manager")) {
    return res.status(403).json({
      error: "Forbidden: insufficient role",
      code: "INSUFFICIENT_ROLE",
    });
  }

  return next();
}

/**
 * Strips `claimId` from a job-detail projection before it reaches anyone
 * below admin/owner.
 *
 * claimId is the lease token an agent must reprove on every renew/report
 * call before it can act on a host (see the agent claim/renew/report
 * routes and lease_renewed_at handling in services/certops/jobs.js) - closer
 * to a credential than to ordinary job metadata like status or timestamps.
 * The job-detail read route is intentionally not manager-gated (any
 * workspace member can follow a job's timeline), so this keeps the same
 * viewer-can-read / value-can-be-sensitive split that
 * services/certops/viewerVisibility.js uses for locations, but at the
 * stricter admin threshold: unlike a filesystem path, this value is
 * reusable proof of lease ownership for as long as the lease is open, so a
 * manager who can create jobs still isn't the right audience for it.
 */
function canViewClaimId(req) {
  return req.isWorkerCall || hasAtLeastRole(req.authz?.workspaceRole, "admin");
}

function redactJobMetadataClaimIds(req, metadata) {
  if (!metadata || canViewClaimId(req)) return metadata;
  const { deploymentDestinationDispatch: dispatch, deploymentDestinationValidation: validation,
    deploymentDestinationObservation: observation, deploymentDestinationExecution: execution } = metadata;
  if (!metadata.claimId && !dispatch?.operation?.ownerClaimId && !validation?.claimId &&
      !observation?.claimId && !execution?.claimId) {
    return metadata;
  }
  const projected = { ...metadata };
  if (projected.claimId) projected.claimId = undefined;
  if (validation?.claimId) projected.deploymentDestinationValidation = { ...validation, claimId: undefined };
  if (observation?.claimId) projected.deploymentDestinationObservation = { ...observation, claimId: undefined };
  if (execution?.claimId) projected.deploymentDestinationExecution = { ...execution, claimId: undefined };
  if (dispatch?.operation?.ownerClaimId) {
    projected.deploymentDestinationDispatch = {
      ...dispatch,
      operation: { ...dispatch.operation, ownerClaimId: undefined },
    };
  }
  return projected;
}

function redactClaimIdForNonAdmins(req, jobDetailProjection) {
  if (!jobDetailProjection || canViewClaimId(req)) return jobDetailProjection;
  const { deploymentDestinationExecution: execution, deploymentDestinationObservation: observation } =
    jobDetailProjection.payload ?? {};
  const resultMetadata = redactJobMetadataClaimIds(req, jobDetailProjection.resultMetadata);
  if (!jobDetailProjection.claimId && !execution?.validationClaimId && !observation?.ownerClaimId &&
      resultMetadata === jobDetailProjection.resultMetadata) return jobDetailProjection;
  const projected = { ...jobDetailProjection };
  if (projected.claimId) projected.claimId = undefined;
  if (resultMetadata !== projected.resultMetadata) projected.resultMetadata = resultMetadata;
  if (execution?.validationClaimId) {
    projected.payload = { ...projected.payload,
      deploymentDestinationExecution: { ...execution, validationClaimId: undefined } };
  }
  if (observation?.ownerClaimId) {
    projected.payload = { ...projected.payload,
      deploymentDestinationObservation: { ...observation, ownerClaimId: undefined } };
  }
  return projected;
}

function requireCertOpsTokenManager(req, res, next) {
  if (req.isWorkerCall || !req.user?.id) {
    return res.status(403).json({
      error: "Forbidden: session user required",
      code: "INSUFFICIENT_ROLE",
    });
  }

  if (!hasAtLeastRole(req.authz?.workspaceRole, "workspace_manager")) {
    return res.status(403).json({
      error: "Forbidden: insufficient role",
      code: "INSUFFICIENT_ROLE",
    });
  }

  return next();
}

// The workspace kill switch is an attributable human-admin incident control.
// Shared workspace middleware intentionally grants internal workers an
// effective admin role for unrelated machine work, so this route-local guard
// must reject them rather than trusting that derived role.
function requireCertOpsSessionUser(req, res, next) {
  if (req.isWorkerCall || !req.user?.id) {
    return res.status(403).json({
      error: "Forbidden: session user required",
      code: "INSUFFICIENT_ROLE",
    });
  }
  return next();
}

function soloConfirmationFromSession(req) {
  return req.body?.soloConfirm === true && Boolean(req.user?.id) &&
    !req.isWorkerCall && !req.apiToken && !req.operator;
}

function certificatePemFromBody(body) {
  if (typeof body === "string") return body;
  if (!body || typeof body !== "object") return null;

  for (const field of ["certificatePem", "pem", "certificate", "chainPem"]) {
    if (typeof body[field] === "string") return body[field];
  }

  if (
    Array.isArray(body.certificates) &&
    body.certificates.every((item) => typeof item === "string")
  ) {
    return body.certificates.join("\n");
  }

  return null;
}

function optionalTrimmedString(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed || null;
}

function writeOptionsFromRequest(req, source) {
  return {
    workspaceId: req.workspace.id,
    certificatePem: certificatePemFromBody(req.body),
    source,
    sourceRef: optionalTrimmedString(req.body?.sourceRef),
    name: optionalTrimmedString(req.body?.name),
    keyMode: optionalTrimmedString(req.body?.keyMode),
    keyReference: optionalTrimmedString(req.body?.keyReference),
    createdBy: req.user?.id || null,
  };
}

function hasBodyField(body, key) {
  return Object.prototype.hasOwnProperty.call(body || {}, key);
}

async function attachAgentContactGroupIds(client, workspaceId, agents) {
  const list = (Array.isArray(agents) ? agents : [agents]).filter(Boolean);
  for (const agent of list) {
    agent.contactGroupIds = [];
  }
  const ids = list.map((agent) => agent.id).filter(Boolean);
  if (ids.length === 0) return agents;

  const result = await (client || pool).query(
    `SELECT agent_id, contact_group_id
       FROM certops_agent_contact_groups
      WHERE workspace_id = $1 AND agent_id = ANY($2::uuid[])`,
    [workspaceId, ids],
  );
  const grouped = new Map();
  for (const row of result.rows || []) {
    const agentId = String(row.agent_id);
    if (!grouped.has(agentId)) grouped.set(agentId, []);
    grouped.get(agentId).push(row.contact_group_id);
  }
  for (const agent of list) {
    agent.contactGroupIds = normalizeAssignedGroupIds(
      grouped.get(String(agent.id)) || [],
    );
    agent.contactGroupId = canonicalLegacyContactGroupId(agent.contactGroupIds);
  }
  return agents;
}

// The path identifiers are UUIDs, and a database error detail never reaches the client.
function issuerRevocationHandler(message, action) {
  return async (req, res) => {
    const { certId, jobId = certId } = req.params;
    if (!UUID_PATTERN.test(certId) || !UUID_PATTERN.test(jobId)) {
      return res.status(404).json({ error: "Certificate not found", code: "CERTOPS_CERTIFICATE_NOT_FOUND" });
    }
    try {
      return await action(req, res, { workspaceId: req.workspace.id, registrationId: certId.toLowerCase() });
    } catch (error) {
      if (error.code === CERTOPS_WORKSPACE_PAUSED || error.code === CERTOPS_DISABLED) {
        return res.status(error.code === CERTOPS_WORKSPACE_PAUSED ? 409 : 404).json({
          error: error.message, code: error.code,
        });
      }
      if (error.code === "23505" && error.constraint === "uq_certops_issuer_revocation_leaf") {
        return res.status(409).json({ error: "An issuer revocation request already exists for this certificate.", code: "CERTOPS_ISSUER_REVOCATION_EXISTS" });
      }
      if (error.code === "CERTOPS_JOB_IDEMPOTENCY_CONFLICT") {
        return res.status(409).json({ error: "The request ID was used for a different job.", code: error.code });
      }
      if (error.statusCode && /^(CERTOPS_ISSUER_REVOCATION_|CERTOPS_CERTIFICATE_NOT_FOUND$|INSUFFICIENT_ROLE$)/.test(error.code || "")) {
        return res.status(error.statusCode).json({ error: error.message, code: error.code });
      }
      logger.error(message, { code: error.code || null, workspaceId: req.workspace?.id });
      return res.status(500).json({ error: message, code: "INTERNAL_ERROR" });
    }
  };
}

function handleCertOpsError(res, err) {
  if (err?.code === "CERTOPS_ACME_STORE_INVALID") {
    return res.status(400).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_ACME_STORE_ORDER_UNCERTAIN") {
    return res.status(409).json({ error: err.message, code: err.code });
  }
  if (err?.statusCode && /^CERTOPS_ISSUER_REVOCATION_/.test(err.code || "")) {
    return res.status(err.statusCode).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_WINDOWS_CONSENT_REFUSED") return res.status(409).json({ error:err.message,code:err.code });
  if (err?.statusCode && /^CERTOPS_(MATERIAL|DISTRIBUTION|PUBLICATION)_/.test(err.code || "")) {
    return res.status(err.statusCode).json({ error: err.code, code: err.code });
  }
  if (err?.detail === "CERTOPS_MANAGED_CERT_LIMIT") {
    return res.status(409).json({ error: "Managed certificate quota exceeded", code: "CERTOPS_MANAGED_CERT_LIMIT" });
  }
  if (err?.code === CERTOPS_CERTIFICATE_STATUS_INVALID || err?.code === CERTOPS_CERTIFICATE_SOURCE_INVALID ||
      err?.code === CERTOPS_CERTIFICATE_FILTER_INVALID) {
    return res.status(400).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_IDENTITY_PRECONDITION_REQUIRED") {
    return res.status(428).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_IDENTITY_PRECONDITION_FAILED") {
    return res.status(412).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_CERTIFICATE_STILL_SERVING") {
    return res.status(409).json({
      error: err.message,
      code: err.code,
      locations: Array.isArray(err.details?.locations) ? err.details.locations : [],
    });
  }
  if (err?.code === "CERTOPS_MANAGEMENT_ALREADY_OPEN" ||
      err?.code === "CERTOPS_MANAGEMENT_PERIOD_MISMATCH") {
    // Machine-readable context so a client can retry with the open period.
    // Always workspace-scoped by the service; never key material.
    return res.status(409).json({
      error: err.message,
      code: err.code,
      reason: err.details?.reason,
      currentPeriod: err.details?.currentPeriod ?? null,
    });
  }
  if (err?.code === CERTOPS_CERTIFICATE_NOT_RENEWABLE ||
      err?.code === "CERTOPS_CERTIFICATE_PATH_IN_USE" ||
      err?.code === "CERTOPS_CERTIFICATE_RETIRED" ||
      err?.code === "CERTOPS_MUTATION_RUNNING" ||
      err?.code === "CERTOPS_LIFECYCLE_DOWNGRADE") {
    return res.status(409).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_VISIBILITY_ACK_REQUIRED") {
    return res.status(428).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_MANAGEMENT_SOURCE_UNAVAILABLE") {
    return res.status(409).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_MANAGEMENT_PERIOD_NOT_FOUND") {
    return res.status(404).json({ error: err.message, code: err.code });
  }
  if (err?.code === "CERTOPS_MANAGEMENT_CONFIG_REQUIRED" ||
      err?.code === "CERTOPS_MANAGEMENT_CONFIG_INVALID") {
    return res.status(400).json({ error: err.message, code: err.code });
  }
  if (err?.code === CERTOPS_LIST_SORT_INVALID) {
    return res.status(400).json({
      error: err.message,
      code: CERTOPS_LIST_SORT_INVALID,
    });
  }

  if (err?.code === CERTOPS_DISABLED) {
    return res.status(404).json(NOT_FOUND_RESPONSE);
  }

  if (err?.code === CERTOPS_PROFILE_NOT_FOUND) {
    return res.status(404).json({
      error: "Renewal profile not found",
      code: CERTOPS_PROFILE_NOT_FOUND,
    });
  }

  // 422 rather than 400: the request is well-formed, it asks for a change the
  // profile contract does not permit. The offending field names are returned so
  // the caller is never left guessing which one was refused.
  if (err?.code === CERTOPS_PROFILE_FIELD_IMMUTABLE) {
    return res.status(422).json({
      error: err.message,
      code: CERTOPS_PROFILE_FIELD_IMMUTABLE,
      fields: err.details?.fields || [],
    });
  }

  if (err?.code === CERTOPS_PROFILE_INVALID) {
    return res.status(422).json({
      error: err.message,
      code: CERTOPS_PROFILE_INVALID,
      fields: err.details?.fields || [],
    });
  }

  if (err?.code === "CERTOPS_PROFILE_ISSUER_INCOMPATIBLE") {
    return res.status(422).json({
      error: err.message,
      code: "CERTOPS_PROFILE_ISSUER_INCOMPATIBLE",
    });
  }

  if (err?.code === CERTOPS_PROFILE_NO_CHANGES) {
    return res.status(400).json({
      error: err.message,
      code: CERTOPS_PROFILE_NO_CHANGES,
    });
  }

  if (err?.code === PRIVATE_KEY_MATERIAL_REJECTED) {
    return res.status(422).json({
      error: "Private key material is not accepted in CertOps requests",
      code: PRIVATE_KEY_MATERIAL_REJECTED,
    });
  }

  if (err?.code === CERTOPS_CERTIFICATE_PARSE_FAILED) {
    return res.status(400).json({
      error: "Certificate input could not be parsed",
      code: CERTOPS_CERTIFICATE_PARSE_FAILED,
    });
  }

  if (err?.code === CERTOPS_CERTIFICATE_NOT_FOUND) {
    return res.status(404).json({
      error: "Certificate not found",
      code: CERTOPS_CERTIFICATE_NOT_FOUND,
    });
  }

  if (err?.code === CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID) {
    return res.status(400).json({
      error: "Invalid certificate retire status",
      code: CERTOPS_CERTIFICATE_RETIRE_STATUS_INVALID,
    });
  }

  if (err?.code === CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID) {
    return res.status(400).json({
      error: "Invalid certificate retire reason",
      code: CERTOPS_CERTIFICATE_RETIRE_REASON_INVALID,
    });
  }

  if (err?.code === CERTOPS_KEY_MODE_INVALID) {
    return res.status(400).json({
      error: "Invalid CertOps key mode",
      code: CERTOPS_KEY_MODE_INVALID,
    });
  }

  if (err?.code === CERTOPS_KEY_REFERENCE_INVALID) {
    return res.status(400).json({
      error: "keyReference must be a non-secret reference",
      code: CERTOPS_KEY_REFERENCE_INVALID,
    });
  }

  if (err?.code === CERTOPS_SOURCE_REF_INVALID) {
    return res.status(400).json({
      error: "sourceRef must be a non-secret reference",
      code: CERTOPS_SOURCE_REF_INVALID,
    });
  }

  if (err?.code === CERTOPS_API_TOKEN_NOT_FOUND) {
    return res.status(404).json({
      error: "CertOps API token not found",
      code: CERTOPS_API_TOKEN_NOT_FOUND,
    });
  }

  if (
    err?.code === CERTOPS_API_TOKEN_INVALID ||
    err?.code === CERTOPS_API_TOKEN_NAME_INVALID ||
    err?.code === CERTOPS_API_TOKEN_SCOPE_INVALID ||
    err?.code === CERTOPS_API_TOKEN_CONTROLLER_CLUSTER_INVALID
  ) {
    return res.status(400).json({
      error: "CertOps API token request is invalid",
      code: err.code,
    });
  }

  if (
    err?.code === CERTOPS_AGENT_BOOTSTRAP_TOKEN_INVALID ||
    err?.code === CERTOPS_AGENT_BOOTSTRAP_TOKEN_NAME_INVALID ||
    err?.code === CERTOPS_AGENT_BOOTSTRAP_TOKEN_EXPIRY_INVALID ||
    err?.code === CERTOPS_AGENT_ALERTS_ENABLED_INVALID ||
    err?.code === "CERTOPS_AGENT_CONTACT_GROUP_INVALID"
  ) {
    return res.status(err.statusCode || 400).json({
      error: err.code === "CERTOPS_AGENT_CONTACT_GROUP_INVALID"
        ? err.message
        : "CertOps agent bootstrap token request is invalid",
      code: err.code,
    });
  }

  if (
    err?.code === CERTOPS_AGENT_INVALID ||
    err?.code === CERTOPS_AGENT_RETIRE_REASON_INVALID
  ) {
    return res.status(400).json({
      error: "CertOps agent request is invalid",
      code: err.code,
    });
  }

  if (err?.code === CERTOPS_AGENT_NOT_FOUND) {
    return res.status(404).json({
      error: "CertOps agent not found",
      code: CERTOPS_AGENT_NOT_FOUND,
    });
  }

  if (err?.code === CERTOPS_DIAGNOSTIC_BOOTSTRAP_REQUEST_ID_INVALID) {
    return res.status(400).json({
      error: "requestId is required and must be at most 128 characters",
      code: CERTOPS_DIAGNOSTIC_BOOTSTRAP_REQUEST_ID_INVALID,
    });
  }

  // Deliberately not a 409/replay body: a retried bootstrap must never
  // resemble a state the caller can recover from by retrying again, and it
  // must never suggest the original {agentId, credential, job} might still
  // be recoverable from the server (see ADR-0012 decision 7 and the
  // diagnosticBootstrap.js module comment).
  if (err?.code === CERTOPS_DIAGNOSTIC_BOOTSTRAP_ALREADY_CONSUMED) {
    return res.status(409).json({
      error: "This diagnostic bootstrap request was already consumed",
      code: CERTOPS_DIAGNOSTIC_BOOTSTRAP_ALREADY_CONSUMED,
    });
  }

  if (err?.code === CERTOPS_JOB_NOT_FOUND) {
    return res.status(404).json({
      error: "Certificate job not found",
      code: CERTOPS_JOB_NOT_FOUND,
    });
  }

  if (err?.code === CERTOPS_WORKSPACE_PAUSED) {
    return res.status(409).json({
      error: "CertOps is paused for this workspace",
      code: CERTOPS_WORKSPACE_PAUSED,
    });
  }

  if (err?.code === CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN) {
    return res.status(403).json({
      error: "The user who requested a CertOps job cannot approve it",
      code: CERTOPS_APPROVAL_SELF_APPROVAL_FORBIDDEN,
    });
  }

  if (err?.code === CERTOPS_SOLO_CONFIRMATION_UNAVAILABLE) {
    return res.status(403).json({ error: err.message, code: err.code });
  }

  if (err?.code === CERTOPS_APPROVAL_REQUEST_STALE || err?.code === "CERTOPS_APPROVAL_REVIEW_REQUIRED") {
    return res.status(409).json({
      error: err.message,
      code: err.code,
    });
  }

  if (err?.code === CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL) {
    return res.status(409).json({
      error: "Certificate job is not awaiting approval",
      code: CERTOPS_APPROVAL_JOB_NOT_PENDING_APPROVAL,
    });
  }

  if (err?.code === "CERTOPS_DESTINATION_VALIDATION_UNAVAILABLE") {
    return res.status(409).json({ error: err.message, code: err.code });
  }
  if (err?.code === CERTOPS_APPROVAL_STORE_ENROLLMENT_UNAVAILABLE) {
    return res.status(409).json({ error: err.message, code: err.code });
  }

  if (
    err?.code === CERTOPS_APPROVAL_APPROVER_REQUIRED ||
    err?.code === CERTOPS_APPROVAL_REASON_INVALID
  ) {
    return res.status(400).json({
      error: "CertOps approval request is invalid",
      code: err.code,
    });
  }

  const certOpsJobBadRequestCodes = new Set([
    CERTOPS_JOB_INVALID,
    CERTOPS_JOB_OPERATION_INVALID,
    CERTOPS_JOB_MODE_INVALID,
    CERTOPS_JOB_SOURCE_INVALID,
    CERTOPS_JOB_STATUS_INVALID,
    CERTOPS_JOB_LOG_EVENT_TYPE_INVALID,
    CERTOPS_JOB_METADATA_INVALID,
    CERTOPS_JOB_EXECUTION_FIELD_INVALID,
    CERTOPS_JOB_EXECUTION_FIELD_REQUIRED,
    CERTOPS_EVIDENCE_INVALID,
    CERTOPS_EVIDENCE_TYPE_INVALID,
  ]);
  // err.message already names the field and reason; surface it so operators
  // see what to fix instead of a generic "request is invalid".
  if (certOpsJobBadRequestCodes.has(err?.code)) {
    return res.status(400).json({
      error: err.message || "CertOps job request is invalid",
      code: err.code,
    });
  }

  // Trust-anchor CRUD/job creation errors (services/certops/trustAnchors.js).
  // err.message already names the specific field/reason, so it's surfaced
  // verbatim rather than replaced with a generic string.
  if (err?.code === CERTOPS_TRUST_ANCHOR_NOT_FOUND) {
    return res.status(404).json({
      error: err.message || "Trust anchor not found",
      code: CERTOPS_TRUST_ANCHOR_NOT_FOUND,
    });
  }
  if (err?.code === CERTOPS_TRUST_INSTALLATION_NOT_FOUND) {
    return res.status(404).json({
      error: err.message || "Trust anchor installation not found",
      code: CERTOPS_TRUST_INSTALLATION_NOT_FOUND,
    });
  }
  if (
    err?.code === CERTOPS_TRUST_ANCHOR_INVALID ||
    err?.code === CERTOPS_TRUST_ANCHOR_PEM_INVALID ||
    err?.code === CERTOPS_TRUST_JOB_IDEMPOTENCY_KEY_REQUIRED ||
    err?.code === CERTOPS_TRUST_JOB_OPERATION_INVALID
  ) {
    return res.status(400).json({
      error: err.message || "Trust anchor request is invalid",
      code: err.code,
    });
  }
  // 409, not 400: well-formed request, but distribute-trust was requested
  // against an anchor that isn't currently active.
  if (err?.code === CERTOPS_TRUST_ANCHOR_NOT_ACTIVE) {
    return res.status(409).json({
      error: err.message || "Trust anchor is not active",
      code: CERTOPS_TRUST_ANCHOR_NOT_ACTIVE,
    });
  }
  // 409: well-formed request, but the caller tried to change anchor_type
  // while a live (non-removed) installation still depends on the current
  // value (see createTrustAnchor's anchor_type-immutability check).
  if (err?.code === CERTOPS_TRUST_ANCHOR_TYPE_IMMUTABLE) {
    return res.status(409).json({
      error: err.message || "Trust anchor type cannot be changed while installations are live",
      code: CERTOPS_TRUST_ANCHOR_TYPE_IMMUTABLE,
    });
  }
  // 409: mirrors CERTOPS_JOB_IDEMPOTENCY_CONFLICT below, for the
  // no-job reference-release idempotency ledger (see
  // certops_trust_reference_release_idempotency in trustAnchors.js).
  if (err?.code === CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT) {
    return res.status(409).json({
      error:
        "Idempotency key was already used with a different CertOps trust-reference-release request",
      code: CERTOPS_TRUST_JOB_IDEMPOTENCY_CONFLICT,
    });
  }
  // Target-agent validation for distribute-trust/revoke-trust
  // (trustAnchors.js's assertTargetAgentRegistered): malformed id is a 400,
  // well-formed-but-unregistered is a 404, mirroring the anchor-lookup
  // split just above.
  if (err?.code === CERTOPS_TARGET_AGENT_INVALID) {
    return res.status(400).json({
      error: err.message || "agentId is invalid",
      code: CERTOPS_TARGET_AGENT_INVALID,
    });
  }
  if (err?.code === CERTOPS_TARGET_AGENT_NOT_FOUND) {
    return res.status(404).json({
      error: err.message || "Target agent not found",
      code: CERTOPS_TARGET_AGENT_NOT_FOUND,
    });
  }
  // 409: the agent can never claim this job (retired or version-blocked),
  // same convention as CERTOPS_TRUST_ANCHOR_NOT_ACTIVE below.
  if (err?.code === CERTOPS_TARGET_AGENT_INELIGIBLE) {
    return res.status(409).json({
      error: err.message || "Target agent cannot currently claim this job",
      code: CERTOPS_TARGET_AGENT_INELIGIBLE,
    });
  }
  // Result-ingestion codes (agentDispatch.ingestResult) mapped here too for
  // a consistent response shape across callers.
  if (err?.code === CERTOPS_TRUST_RESULT_INVALID) {
    return res.status(400).json({
      error: err.message || "Trust job result is invalid",
      code: CERTOPS_TRUST_RESULT_INVALID,
    });
  }
  if (
    err?.code === CERTOPS_TRUST_RESULT_MISMATCH ||
    err?.code === CERTOPS_TRUST_RESULT_STALE_GENERATION
  ) {
    return res.status(409).json({
      error: err.message || "Trust job result does not match the job",
      code: err.code,
    });
  }

  if (err?.code === CERTOPS_ADCS_RENEWAL_NOT_MANUAL) {
    return res.status(409).json({
      error: err.message,
      code: CERTOPS_ADCS_RENEWAL_NOT_MANUAL,
    });
  }

  if (
    err?.code === CERTOPS_RENEWAL_PROFILE_INVALID ||
    err?.code === CERTOPS_RENEWAL_PROFILE_INCOMPLETE
  ) {
    return res.status(400).json({
      error: "Certificate renewal profile is missing or invalid",
      code: err.code,
    });
  }

  // Names exactly which field was rejected and why, so it's surfaced
  // verbatim (see validateRenewalManualOverrides in renewalProfile.js).
  if (err?.code === CERTOPS_RENEWAL_OVERRIDE_INVALID) {
    return res.status(400).json({
      error: err.message || "Renewal override is invalid",
      code: CERTOPS_RENEWAL_OVERRIDE_INVALID,
    });
  }

  if (err?.code === CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE) {
    return res.status(409).json({
      error: err.message,
      code: CERTOPS_CERTIFICATE_NOT_AGENT_DEPLOYABLE,
    });
  }

  if (err?.code === CERTOPS_RENEWAL_AUTO_RENEW_DISABLED) {
    return res.status(409).json({
      error: err.message,
      code: CERTOPS_RENEWAL_AUTO_RENEW_DISABLED,
    });
  }

  if (
    err?.code === CERTOPS_RENEWAL_SETUP_ALREADY_CONFIGURED ||
    err?.code === CERTOPS_RENEWAL_SETUP_MULTI_LOCATION
  ) {
    return res.status(409).json({
      error: err.message,
      code: err.code,
    });
  }

  if (
    err?.code === CERTOPS_RENEWAL_SETUP_NO_DEPLOYED_PATH ||
    err?.code === CERTOPS_RENEWAL_SETUP_NO_COMMON_NAME ||
    err?.code === CERTOPS_RENEWAL_SETUP_WINDOWS_TOPOLOGY_INCOMPLETE
  ) {
    return res.status(422).json({
      error: err.message,
      code: err.code,
    });
  }

  if (err?.code === "CERTOPS_CERTIFICATE_CHANGED") {
    return res.status(409).json({ error: "Certificate changed. Reload its details.", code: err.code });
  }

  if (err?.code === CERTOPS_CERTIFICATE_NOT_PROFILED) {
    return res.status(422).json({
      error: err.message,
      code: CERTOPS_CERTIFICATE_NOT_PROFILED,
    });
  }

  if (err?.code === CERTOPS_OUTBOX_EVENT_NOT_FOUND) {
    return res.status(404).json({
      error: "Outbox event not found",
      code: CERTOPS_OUTBOX_EVENT_NOT_FOUND,
    });
  }

  if (err?.code === CERTOPS_OUTBOX_EVENT_NOT_RETRYABLE) {
    return res.status(422).json({
      error: err.message,
      code: CERTOPS_OUTBOX_EVENT_NOT_RETRYABLE,
    });
  }

  if (err?.code === CERTOPS_CERTIFICATE_TOO_LARGE) {
    return res.status(400).json({
      error: "Certificate input exceeds the public certificate size limit",
      code: CERTOPS_CERTIFICATE_TOO_LARGE,
    });
  }

  if (err?.code === CERTOPS_JOB_IDEMPOTENCY_CONFLICT) {
    return res.status(409).json({
      error: "Idempotency key was already used with a different CertOps job request",
      code: CERTOPS_JOB_IDEMPOTENCY_CONFLICT,
    });
  }

  if (err?.code === "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS") {
    return res.status(409).json({
      error: err.message, code: err.code, jobId: err.jobId,
    });
  }
  if (err?.code === CERTOPS_RENEWAL_PER_CA_CAP_EXCEEDED || err?.code === "CERTOPS_ENROLLMENT_OPEN") {
    return res.status(409).json({
      error: err.message || "Per-CA renewal capacity exceeded",
      code: err.code,
    });
  }

  if (
    err?.code === CERTOPS_WORKSPACE_PAUSE_STATE_INVALID ||
    err?.code === CERTOPS_WORKSPACE_PAUSE_REASON_INVALID
  ) {
    return res.status(400).json({
      error: "CertOps workspace pause request is invalid",
      code: err.code,
    });
  }

  if (err?.code === CERTOPS_WORKSPACE_APPROVAL_POLICY_STATE_INVALID) {
    return res.status(400).json({
      error: "CertOps workspace approval policy request is invalid",
      code: err.code,
    });
  }

  if (err?.code === CERTOPS_WORKSPACE_NOT_FOUND) {
    return res.status(404).json({
      error: "Workspace not found",
      code: "WORKSPACE_NOT_FOUND",
    });
  }

  return null;
}

function jobIdFromParams(req, res) {
  const jobId = String(req.params.jobId || "");
  if (!UUID_PATTERN.test(jobId)) {
    res.status(400).json({
      error: "CertOps job identifier is invalid",
      code: CERTOPS_JOB_INVALID,
    });
    return null;
  }
  return jobId;
}

function tokenIdFromParams(req, res) {
  const tokenId = String(req.params.tokenId || "");
  if (!UUID_PATTERN.test(tokenId)) {
    res.status(400).json({
      error: "CertOps API token identifier is invalid",
      code: CERTOPS_API_TOKEN_INVALID,
    });
    return null;
  }
  return tokenId;
}

function bootstrapTokenIdFromParams(req, res) {
  const tokenId = String(req.params.tokenId || "");
  if (!UUID_PATTERN.test(tokenId)) {
    res.status(400).json({
      error: "CertOps agent bootstrap token identifier is invalid",
      code: CERTOPS_AGENT_BOOTSTRAP_TOKEN_INVALID,
    });
    return null;
  }
  return tokenId;
}

function agentIdFromParams(req, res) {
  const agentId = String(req.params.agentId || "");
  if (!UUID_PATTERN.test(agentId)) {
    res.status(400).json({
      error: "CertOps agent identifier is invalid",
      code: CERTOPS_AGENT_INVALID,
    });
    return null;
  }
  return agentId;
}

function jobListOptionsFromRequest(req) {
  return {
    workspaceId: req.workspace.id,
    canReadTopology: viewer.canReadTopology(req),
    viewerUserId: req.user?.id,
    limit: req.query.limit,
    offset: req.query.offset,
    status: req.query.status,
    subjectType: req.query.subjectType,
    subjectId: req.query.subjectId,
    operation: req.query.operation,
    source: req.query.source,
    q: req.query.q,
    createdSince: req.query.createdSince,
  };
}

function jobCreateOptionsFromRequest(req) {
  return {
    workspaceId: req.workspace.id,
    operation: req.body?.operation,
    mode: req.body?.mode,
    subjectType: req.body?.subjectType,
    subjectId: req.body?.subjectId,
    payload: req.body?.payload,
    idempotencyKey: req.body?.idempotencyKey,
    // A manual pin must respect host-bound targets such as an HTTP-01 webroot.
    assignedAgentId: req.body?.assignedAgentId,
    // Per-job approval gate: an explicitly requested boolean true makes
    // the job start at pending_approval; anything else defaults to false.
    requiresApproval: req.body?.requiresApproval === true,
    ...(soloConfirmationFromSession(req) ? { soloConfirm: true } : {}),
    // Manual jobs are always created through this session-authenticated
    // route: source is always "api" (the same value the certificate-import
    // route uses for session-initiated writes), never taken from the
    // request body, so a caller cannot spoof an executor- or system-sourced
    // job through the manual-create surface.
    source: "api",
    requestedByUserId: req.user?.id || null,
  };
}

function createManualCertificateJobHandler({
  manualJobCreator = createManualCertificateJob,
} = {}) {
  return async function createManualCertificateJobHandler(req, res) {
    try {
      // Trust-anchor operations change what every certificate on a host is
      // trusted against, not just one certificate's lifecycle (ADR-0012
      // decisions 4-6), so they require certops.trust_anchor.manage (admin)
      // rather than the workspace_manager level ordinary job creation
      // (requireCertOpsWriteRole, above this handler in the route chain)
      // uses. Checked here, not as a static route-level authorize(), because
      // this one route handles every operation and only two of them need the
      // higher bar.
      if (
        isTrustAnchorOperation(req.body?.operation) &&
        !can(req.authz?.workspaceRole, "certops.trust_anchor.manage")
      ) {
        return res.status(403).json({
          error: "Forbidden: insufficient role",
          code: "INSUFFICIENT_ROLE",
        });
      }

      // An issue job creates the certificate identity before the job that
      // references it, so it swaps in a different creator. A renew job
      // swaps in one too: it materializes the payload from the
      // certificate's stored renewal profile instead of trusting the
      // request payload, so a manual renew can't diverge from an automatic
      // one (see manualRenewalJobCreator in jobs.js for the override
      // allowlist). A trust-anchor operation swaps in a third creator for
      // the same reason: trustAnchors.createTrustJob is the only path
      // allowed to create that job, since its installation-row state
      // machine must advance in the same transaction as the job insert.
      // Everything else (workspace lock, kill switch, audit row) is shared.
      // An edition middleware may install a server-side creator on the request
      // to add transactional admission. It is never read from the request body
      // and applies only to issue, preserving the existing route's guards.
      const jobCreator =
        req.body?.operation === "issue"
          ? (typeof req.certopsIssueJobCreator === "function"
              ? req.certopsIssueJobCreator
              : createCertificateIssuanceJob)
          : req.body?.operation === "renew"
            ? manualRenewalJobCreator({ certificateId: req.body?.subjectId })
            : isTrustAnchorOperation(req.body?.operation)
              ? manualTrustJobCreator({
                  trustAnchorId: req.body?.subjectId,
                  agentId: req.body?.agentId,
                  owner: req.body?.owner,
                })
              : undefined;
      const { job, skippedOsMutation, installation } = await manualJobCreator({
        ...jobCreateOptionsFromRequest(req),
        ...(jobCreator ? { jobCreator } : {}),
        actorUserId: req.user?.id || null,
        subjectUserId: req.user?.id || null,
      });
      // revoke-trust for an owner whose reference isn't the last live one
      // creates no job (the OS store must not be touched while another
      // owner still references the same fingerprint).
      if (skippedOsMutation) {
        return res.status(200).json({ ownershipReleased: true, installation });
      }
      return res
        .status(201)
        .json({ job: redactClaimIdForNonAdmins(req, jobDetail(job, req.authz?.workspaceRole)) });
    } catch (err) {
      if (
        req.body?.operation === "issue" &&
        typeof req.certopsIssueJobCreator === "function" &&
        typeof req.certopsIssueAdmissionErrorHandler === "function"
      ) {
        const handled = req.certopsIssueAdmissionErrorHandler(err, res);
        if (handled) return handled;
      }
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps manual job creation failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to create CertOps job",
        code: "INTERNAL_ERROR",
      });
    }
  };
}

const BULK_RENEW_MAX_CERTIFICATES = 100;
const BULK_RENEW_ALLOWED_BODY_FIELDS = Object.freeze([
  "certificateIds",
  "dryRun",
  "idempotencyKey",
  "requiresApproval",
  "soloConfirm",
  "payload",
]);
// Per-item keys are "bulk-renew:<client key>:<certificate uuid>". Bound the
// client part so the composed key stays under the service's 128-char
// short-text limit with room to spare.
const BULK_RENEW_IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;

function bulkRenewItemIdempotencyKey(idempotencyKey, certificateId) {
  // No auto-derived fallback: the jobs table's (workspace_id,
  // idempotency_key) uniqueness has no time component, so a key derived from
  // the certificate id alone would make that certificate renewable exactly
  // once, forever. Retry safety is opt-in instead, via a caller-supplied key.
  if (idempotencyKey) {
    return `bulk-renew:${idempotencyKey}:${certificateId}`;
  }
  return null;
}

/**
 * Validates the whole bulk-renew request shape. Shape problems (missing or
 * oversized id list, non-UUID or duplicate ids, wrong field types, unknown
 * fields) fail the entire request with 400; per-certificate problems are
 * reported in the response envelope instead.
 */
function parseBulkRenewRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: "Request body must be a JSON object" };
  }

  const unknownField = Object.keys(body).find(
    (key) => !BULK_RENEW_ALLOWED_BODY_FIELDS.includes(key),
  );
  if (unknownField) {
    return { error: `Unknown field: ${unknownField}` };
  }

  const { certificateIds } = body;
  if (!Array.isArray(certificateIds) || certificateIds.length < 1) {
    return { error: "certificateIds must be a non-empty array" };
  }
  if (certificateIds.length > BULK_RENEW_MAX_CERTIFICATES) {
    return {
      error: `certificateIds accepts at most ${BULK_RENEW_MAX_CERTIFICATES} ids per request`,
    };
  }

  const normalized = [];
  const seen = new Set();
  for (const value of certificateIds) {
    if (typeof value !== "string" || !UUID_PATTERN.test(value.trim())) {
      return { error: "certificateIds must contain only UUID strings" };
    }
    const id = value.trim().toLowerCase();
    if (seen.has(id)) {
      return { error: "certificateIds must not contain duplicates" };
    }
    seen.add(id);
    normalized.push(id);
  }

  if (body.dryRun !== undefined && typeof body.dryRun !== "boolean") {
    return { error: "dryRun must be a boolean" };
  }
  if (body.idempotencyKey !== undefined) {
    if (
      typeof body.idempotencyKey !== "string" ||
      !BULK_RENEW_IDEMPOTENCY_KEY_PATTERN.test(body.idempotencyKey)
    ) {
      return {
        error:
          "idempotencyKey must be 1-64 characters of letters, digits, '.', '_' or '-'",
      };
    }
  }
  if (
    body.requiresApproval !== undefined &&
    typeof body.requiresApproval !== "boolean"
  ) {
    return { error: "requiresApproval must be a boolean" };
  }
  if (body.soloConfirm !== undefined && typeof body.soloConfirm !== "boolean") {
    return { error: "soloConfirm must be a boolean" };
  }
  if (
    body.payload !== undefined &&
    (body.payload === null ||
      typeof body.payload !== "object" ||
      Array.isArray(body.payload))
  ) {
    return { error: "payload must be an object" };
  }

  return {
    certificateIds: normalized,
    dryRun: body.dryRun === true,
    idempotencyKey: body.idempotencyKey || null,
    requiresApproval: body.requiresApproval === true,
    payload: body.payload || {},
  };
}

/**
 * Bulk renewal with a partial-failure envelope. Each certificate id goes
 * through the same manual-creation service path as POST /jobs (kill switch,
 * approval gate, payload validation), so per-certificate behavior matches a
 * single renew job exactly. Item failures never abort the batch; the
 * response is always 200 with per-item outcomes, except whole-request shape
 * problems (400) and the disabled-rollout 404.
 *
 * An optional request-level idempotencyKey makes retries safe: each item is
 * created with a derived "bulk-renew:<key>:<certificateId>" job key, so a
 * replayed batch returns the already-created jobs (marked replayed: true)
 * instead of enqueueing duplicates. Omitting the key leaves items without
 * one, so a replayed POST enqueues fresh jobs.
 *
 * Dry run preflights each certificate without writing: existence, renewable
 * inventory status, resolution of that certificate's stored renewal profile
 * into the payload the real run would insert (so an incomplete or invalid
 * profile fails the item here rather than at real-run time), and whether a
 * non-terminal renew job is already in flight (reported as activeJobId so
 * callers can spot double-renewals before committing). Capacity is not
 * checked: a dry run must not reserve per-CA capacity.
 */
function bulkRenewCertificatesHandler({
  manualJobCreator = createManualCertificateJob,
  certificateLoader = getManagedCertificate,
  activeJobFinder = findActiveJobForSubject,
  renewalPreflight = preflightManualRenewalJob,
} = {}) {
  return async function bulkRenewCertificatesHandler(req, res) {
    const parsed = parseBulkRenewRequest(req.body);
    if (parsed.error) {
      return res.status(400).json({
        error: parsed.error,
        code: CERTOPS_JOB_INVALID,
      });
    }

    // The payload is a whole-request field shared as an override on top of
    // each certificate's stored renewal profile; validate it once up front
    // rather than surfacing N identical item errors.
    try {
      validateRenewalManualOverrides(parsed.payload);
    } catch (err) {
      if (typeof err?.code === "string" && err.code) {
        return res.status(400).json({
          error: err.message || "payload is invalid",
          code: err.code,
        });
      }
      throw err;
    }

    const results = [];
    let succeeded = 0;

    for (const certificateId of parsed.certificateIds) {
      try {
        const certificate = await certificateLoader({
          workspaceId: req.workspace.id,
          certId: certificateId,
        });
        if (!certificate) {
          results.push({
            certificateId,
            ok: false,
            errorCode: CERTOPS_CERTIFICATE_NOT_FOUND,
            message: "Certificate not found",
          });
          continue;
        }

        if (NON_RENEWABLE_CERTIFICATE_STATUSES.includes(certificate.status)) {
          results.push({
            certificateId,
            ok: false,
            errorCode: CERTOPS_CERTIFICATE_NOT_RENEWABLE,
            message: `Certificate status '${certificate.status}' is not renewable`,
          });
          continue;
        }

        if (parsed.dryRun) {
          await renewalPreflight({
            workspaceId: req.workspace.id,
            certificateId,
            payload: parsed.payload,
          });
          const activeJob = await activeJobFinder({
            workspaceId: req.workspace.id,
            subjectType: "managed_certificate",
            subjectId: certificateId,
            operation: "renew",
          });
          succeeded += 1;
          results.push({
            certificateId,
            ok: true,
            ...(activeJob ? { activeJobId: activeJob.id } : {}),
          });
          continue;
        }

        const { job, created } = await manualJobCreator({
          workspaceId: req.workspace.id,
          operation: "renew",
          subjectType: "managed_certificate",
          subjectId: certificateId,
          payload: parsed.payload,
          jobCreator: manualRenewalJobCreator({ certificateId }),
          requiresApproval: parsed.requiresApproval,
          ...(soloConfirmationFromSession(req) ? { soloConfirm: true } : {}),
          idempotencyKey: bulkRenewItemIdempotencyKey(
            parsed.idempotencyKey,
            certificateId,
          ),
          // Same session-write source posture as single manual job creation.
          source: "api",
          requestedByUserId: req.user?.id || null,
          actorUserId: req.user?.id || null,
          subjectUserId: req.user?.id || null,
        });
        succeeded += 1;
        results.push({
          certificateId,
          ok: true,
          jobId: job.id,
          ...(created === false ? { replayed: true } : {}),
        });
      } catch (err) {
        // A disabled rollout is a whole-surface condition, not a
        // per-certificate one: keep the same 404 posture as the middleware.
        if (err?.code === CERTOPS_DISABLED) {
          return res.status(404).json(NOT_FOUND_RESPONSE);
        }
        if (typeof err?.code === "string" && err.code) {
          results.push({
            certificateId,
            ok: false,
            errorCode: err.code,
            message: err.message || "CertOps job creation failed",
            ...(err.code === "CERTOPS_RENEWAL_ALREADY_IN_PROGRESS" && err.jobId ? { jobId: err.jobId } : {}),
          });
          continue;
        }
        logger.error("CertOps bulk renew item failed", {
          error: err?.message,
          workspaceId: req.workspace?.id,
          certificateId,
          userId: req.user?.id,
        });
        results.push({
          certificateId,
          ok: false,
          errorCode: "INTERNAL_ERROR",
          message: "Failed to create CertOps job",
        });
      }
    }

    return res.status(200).json({
      summary: {
        requested: parsed.certificateIds.length,
        succeeded,
        failed: parsed.certificateIds.length - succeeded,
      },
      ...(parsed.dryRun ? { dryRun: true } : {}),
      results,
    });
  };
}

function jobApprovalDecisionHandler(decision, {
  approver = approveJob,
  rejecter = rejectJob,
} = {}) {
  const decide = decision === "approve" ? approver : rejecter;
  return async function jobApprovalDecisionHandler(req, res) {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;

    try {
      const result = await decide({
        workspaceId: req.workspace.id,
        jobId,
        approverUserId: req.user?.id || null,
        reason: req.body?.reason,
        ...(req.body?.reviewHash !== undefined ? { reviewHash: req.body.reviewHash } : {}),
        ...(decision === "approve" && soloConfirmationFromSession(req)
          ? { soloConfirm: true, soloReviewHash: req.body.soloReviewHash } : {}),
      });

      // Audit is written inside the approval transaction (jobApprovals.js).
      return res.json(result);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps job approval decision failed", {
        error: err.message,
        code: err.code || null,
        decision,
        workspaceId: req.workspace?.id,
        jobId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to record CertOps approval decision",
        code: "INTERNAL_ERROR",
      });
    }
  };
}

function controllerProvisioningIdempotencyKey(req) {
  const value = typeof req.get === "function"
    ? req.get("Idempotency-Key")
    : req.headers?.["idempotency-key"];
  return typeof value === "string" ? value : null;
}

function createControllerProvisionIntentHandler({
  provisionIntentCreator = createControllerProvisionIntent,
} = {}) {
  return async function createControllerProvisionIntentHandler(req, res) {
    try {
      const result = await provisionIntentCreator({
        request: req.body,
        workspaceId: req.workspace.id,
        idempotencyKey: controllerProvisioningIdempotencyKey(req),
        actorUserId: req.user?.id || null,
      });
      return res.status(result.duplicate ? 200 : 201).json({
        job: redactClaimIdForNonAdmins(req, jobDetail(result.job, req.authz?.workspaceRole)),
        managedCertificateId: result.managedCertificateId,
        targetId: result.targetId,
        duplicate: Boolean(result.duplicate),
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;
      if (err?.code === CERTOPS_CONTROLLER_PROVISIONING_TERMINAL_IDENTITY) {
        return res.status(409).json({
          error: "Provisioning cannot reactivate a terminal managed certificate",
          code: err.code,
        });
      }
      if (err?.code === CERTOPS_CONTROLLER_PROVISIONING_INVALID) {
        return res.status(400).json({
          error: "CertOps provision request is invalid",
          code: err.code,
        });
      }
      logger.error("CertOps controller provision intent creation failed", {
        code: err?.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to create CertOps provision intent",
        code: "CERTOPS_CONTROLLER_PROVISIONING_CREATE_FAILED",
      });
    }
  };
}

function workspacePauseStateResponse(state) {
  return {
    workspaceId: state.workspaceId,
    certOpsPaused: state.certOpsPaused,
    certOpsEnabled: state.certOpsEnabled,
    certOpsActive: state.certOpsActive,
    certOpsRequireApprovalAlways: state.certOpsRequireApprovalAlways === true,
    jobApprovalMode: state.certOpsRequireApprovalAlways === false ? getJobApprovalMode() : "independent",
    ...(typeof state.changed === "boolean" ? { changed: state.changed } : {}),
  };
}

function jobSummary(job) {
  return {
    id: job.id,
    workspaceId: job.workspaceId,
    operation: job.operation,
    mode: job.mode,
    executorKind: job.executorKind,
    status: job.status,
    source: job.source,
    subjectType: job.subjectType,
    subjectId: job.subjectId,
    createdAt: job.createdAt,
    updatedAt: job.updatedAt,
    queuedAt: job.queuedAt,
    startedAt: job.startedAt,
    completedAt: job.completedAt,
    cancelledAt: job.cancelledAt,
    requestedByUserId: job.requestedByUserId,
    requestedByConnectionId: job.requestedByConnectionId ?? null,
    ...(job.requestedViaAutomationToken ? {
      requestedViaAutomationToken: true,
      isAutomationTokenCreator: job.isAutomationTokenCreator,
    } : {}),
    requestedByApiTokenId: job.requestedByApiTokenId,
    approvedByUserId: job.approvedByUserId,
    approvedByDisplayName: job.approvedByDisplayName ?? null,
    ...(job.approvalAuthority ? { approvalAuthority: job.approvalAuthority } : {}),
    soloConfirmationEligible: isSoloConfirmationEligible(job),
    approvedAt: job.approvedAt,
    assignedAgentId: job.assignedAgentId ?? null,
    claimedByAgentId: job.claimedByAgentId ?? null,
    needsOperatorReconciliation: job.needsOperatorReconciliation === true,
    reconciliationReason: job.reconciliationReason ?? null,
    errorMessage: job.errorMessage ?? null,
    pendingReason: job.pendingReason ?? null,
  };
}

function jobDetail(job, workspaceRole) {
  return {
    ...jobSummary(job),
    canCancel: canCancelCertOpsJob(job, {
      canManageTrustAnchors: can(workspaceRole, "certops.trust_anchor.manage"),
    }),
    payload: job.payload || {},
    resultMetadata: job.resultMetadata || {},
    errorCode: job.errorCode,
    errorMessage: job.errorMessage,
    // Claim/lease/attempt metadata: already computed by the service layer
    // (mapJobRow in services/certops/jobs.js) but previously dropped at this
    // projection boundary, so a human reviewing the job timeline had no
    // visibility into which agent held the job, how long its lease was valid
    // for, or which attempt this was. There is no per-attempt signing-key id
    // anywhere in the schema or agent protocol (pinned_signing_key_id lives
    // on certops_agents, not on a job/attempt), so that piece isn't included
    // here - it would need new schema, not just a projection fix. The
    // job-detail route below best-effort-resolves the claiming agent's
    // current pinned key as the closest honest proxy.
    claimId: job.claimId,
    claimedByAgentId: job.claimedByAgentId,
    claimedByControllerClusterId: job.claimedByControllerClusterId,
    leaseExpiresAt: job.leaseExpiresAt,
    leaseRenewedAt: job.leaseRenewedAt,
    attemptCount: job.attemptCount,
    maxAttempts: job.maxAttempts,
  };
}

function jobLogEntry(req, entry) {
  return {
    id: entry.id,
    workspaceId: entry.workspaceId,
    jobId: entry.jobId,
    eventType: entry.eventType,
    status: entry.status,
    message: entry.message,
    metadata: redactJobMetadataClaimIds(req, entry.metadata) || {},
    createdByUserId: entry.createdByUserId,
    createdByDisplayName: entry.createdByDisplayName ?? null,
    createdByApiTokenId: entry.createdByApiTokenId,
    createdAt: entry.createdAt,
  };
}

function evidenceItem(item) {
  return {
    id: item.id,
    workspaceId: item.workspaceId,
    jobId: item.jobId,
    evidenceType: item.evidenceType,
    subjectType: item.subjectType,
    subjectId: item.subjectId,
    metadata: item.metadata || {},
    observedAt: item.observedAt,
    createdByUserId: item.createdByUserId,
    createdByApiTokenId: item.createdByApiTokenId,
    createdAt: item.createdAt,
  };
}

function observationHistoryItem(item, includeTopology) {
  const metadata = item.metadata || {};
  const allowed = [
    "fingerprintSha256",
    "observedRevocationVerdict",
    "observedRevocationState",
    "observedRevocationReason",
    "observedRevocationCheckedAt",
    "observedRevocationValidUntil",
  ];
  if (includeTopology) {
    allowed.push("observedRevocationDetail", "agentId", "source", "targetHost", "locationSlot", "filePath");
  }
  return {
    id: item.id,
    observedAt: item.observedAt,
    createdAt: item.createdAt,
    metadata: Object.fromEntries(
      allowed.filter((key) => metadata[key] != null).map((key) => [key, metadata[key]]),
    ),
  };
}

function apiTokenMetadata(token) {
  return {
    id: token.id,
    workspaceId: token.workspaceId,
    name: token.name,
    tokenPrefix: token.tokenPrefix,
    scopes: Array.isArray(token.scopes) ? [...token.scopes] : [],
    // A controller token is unusable without this: the executor that claims a
    // provisioning job authenticates with a token bound to the same
    // clusterId, so a token list that omitted it could not show which
    // cluster (if any) a token is bound to.
    controllerClusterId: token.controllerClusterId ?? null,
    status: token.status,
    expiresAt: token.expiresAt,
    lastUsedAt: token.lastUsedAt,
    revokedAt: token.revokedAt,
    revokedByUserId: token.revokedBy ?? null,
    createdByUserId: token.createdBy ?? null,
    createdAt: token.createdAt,
    updatedAt: token.updatedAt,
  };
}

function apiTokenAuditMetadata(token, { includeRevocation = false } = {}) {
  const metadata = {
    api_token_id: token.id,
    token_prefix: token.tokenPrefix,
    name: token.name,
    scopes: Array.isArray(token.scopes) ? [...token.scopes] : [],
    status: token.status,
  };

  if (includeRevocation) {
    metadata.revoked_at = token.revokedAt;
  } else {
    metadata.expires_at = token.expiresAt;
  }

  return metadata;
}

async function withCertOpsTransaction(work) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const result = await work(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (_rollbackError) {
      // Preserve the original mutation or audit error for the safe route handler.
    }
    throw error;
  } finally {
    client.release();
  }
}

// Alias kept for callers that still name the helper after API-token routes.
const withCertOpsTokenTransaction = withCertOpsTransaction;

async function recordApiTokenAudit({
  client,
  req,
  action,
  token,
  includeRevocation,
}) {
  const actorUserId = req.user.id;
  await writeAudit({
    client,
    actorUserId,
    subjectUserId: actorUserId,
    action,
    targetType: "certops_api_token",
    targetId: null,
    workspaceId: req.workspace.id,
    metadata: apiTokenAuditMetadata(token, { includeRevocation }),
  });
}

function bootstrapTokenAuditMetadata(token, { includeRevocation = false } = {}) {
  const metadata = {
    bootstrap_token_id: token.id,
    token_prefix: token.tokenPrefix,
    name: token.name,
    status: token.status,
  };

  if (includeRevocation) {
    metadata.revoked_at = token.revokedAt;
  } else {
    metadata.expires_at = token.expiresAt;
  }

  return metadata;
}

async function recordBootstrapTokenAudit({
  client,
  req,
  action,
  token,
  includeRevocation,
}) {
  const actorUserId = req.user.id;
  await writeAudit({
    client,
    actorUserId,
    subjectUserId: actorUserId,
    action,
    targetType: "certops_agent_bootstrap_token",
    targetId: null,
    workspaceId: req.workspace.id,
    metadata: bootstrapTokenAuditMetadata(token, { includeRevocation }),
  });
}

async function recordAgentRetiredAudit({
  client,
  req,
  agent,
  force,
  reason,
  leasedJobs,
  fenced = null,
}) {
  const actorUserId = req.user.id;
  await writeAudit({
    client,
    actorUserId,
    subjectUserId: actorUserId,
    action: "CERTOPS_AGENT_RETIRED",
    targetType: "certops_agent",
    targetId: null,
    workspaceId: req.workspace.id,
    metadata: {
      agentId: agent.agentId,
      force,
      reason,
      leasedJobs,
      ...(fenced
        ? {
            cancelledJobIds: fenced.cancelledJobIds || [],
            orphanedJobIds: fenced.orphanedJobIds || [],
          }
        : {}),
    },
  });
}

async function recordInventoryAudit(req, source, certificates, client = null) {
  const actorUserId = req.user?.id || null;
  await writeAudit({
    client,
    actorUserId,
    subjectUserId: actorUserId,
    action:
      source === "api"
        ? "CERTOPS_CERTIFICATE_REGISTERED"
        : "CERTOPS_CERTIFICATE_IMPORTED",
    targetType: "managed_certificate",
    targetId: null,
    workspaceId: req.workspace.id,
    metadata: {
      source,
      count: certificates.length,
      certificate_ids: certificates.map((certificate) => certificate.id),
      fingerprints_sha256: certificates.map(
        (certificate) => certificate.fingerprintSha256,
      ),
    },
  });
}

router.get(
  "/api/v1/workspaces/:id/certops/tokens",
  getApiLimiter(),
  requireCertOpsEnabled,
  // Token metadata enumeration is manager-only, same as create/revoke:
  // viewers must not see machine-token names, prefixes, or scopes.
  requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const tokens = await listApiTokens({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
      });
      return res.json({
        items: tokens.items.map(apiTokenMetadata),
        pagination: tokens.pagination,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps API token list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list CertOps API tokens",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/tokens",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsTokenManager,
  // Minting a machine token is new capability granted to a workspace, not
  // a read or a recovery action, so it uses the same workspace-active gate
  // as manual job creation. Without this, a paused workspace (the operator
  // believes it is frozen from new work) could still mint a live, usable
  // credential server-side even though the dashboard's create button is
  // already disabled while paused - the UI's own intent was never enforced
  // here.
  requireWorkspaceCertOpsActive,
  async (req, res) => {
    try {
      // Reject already-expired expiry up front: the service layer also
      // accepts past dates for internal test fixtures that seed expired
      // tokens directly, so the future-only rule belongs on this
      // user-facing create path instead of createApiToken() itself.
      if (req.body?.expiresAt) {
        const requestedExpiry = new Date(req.body.expiresAt);
        if (
          !Number.isNaN(requestedExpiry.getTime()) &&
          requestedExpiry.getTime() <= Date.now()
        ) {
          return res.status(400).json({
            error: "API token expiry must be in the future",
            code: CERTOPS_API_TOKEN_INVALID,
          });
        }
      }

      const created = await withCertOpsTokenTransaction(async (client) => {
        const tokenResult = await createApiToken({
          client,
          workspaceId: req.workspace.id,
          name: req.body?.name,
          scopes: req.body?.scopes,
          controllerClusterId: req.body?.controllerClusterId,
          expiresAt: req.body?.expiresAt,
          createdBy: req.user.id,
        });
        await recordApiTokenAudit({
          client,
          req,
          action: "CERTOPS_API_TOKEN_CREATED",
          token: tokenResult.token,
          includeRevocation: false,
        });
        return tokenResult;
      });

      return res.status(201).json({
        token: apiTokenMetadata(created.token),
        plaintextToken: created.plaintextToken,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps API token create failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to create CertOps API token",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/tokens/:tokenId/revoke",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsTokenManager,
  async (req, res) => {
    const tokenId = tokenIdFromParams(req, res);
    if (!tokenId) return null;

    try {
      const revoked = await withCertOpsTokenTransaction(async (client) => {
        const result = await revokeApiTokenWithResult({
          client,
          workspaceId: req.workspace.id,
          tokenId,
          revokedBy: req.user.id,
        });
        if (result.token && result.revokedNow) {
          await recordApiTokenAudit({
            client,
            req,
            action: "CERTOPS_API_TOKEN_REVOKED",
            token: result.token,
            includeRevocation: true,
          });
          // The user may have opted in to monitor this machine token's
          // expiration in TokenTimer when it was created; a revoked token
          // is dead, so keep TokenTimer from tracking (and alerting on) a
          // credential that no longer works.
          const deletedMonitoringToken = await Token.deleteByCertOpsApiTokenId(
            tokenId,
            { client },
          );
          if (deletedMonitoringToken) {
            await writeAudit({
              client,
              actorUserId: req.user.id,
              subjectUserId: req.user.id,
              action: "TOKEN_DELETED",
              targetType: "token",
              targetId: deletedMonitoringToken.id,
              channel: null,
              workspaceId: req.workspace.id,
              metadata: {
                name: deletedMonitoringToken.name,
                reason: "certops_api_token_revoked",
              },
            });
          }
        }
        return result;
      });

      if (!revoked.token) {
        return res.status(404).json({
          error: "CertOps API token not found",
          code: CERTOPS_API_TOKEN_NOT_FOUND,
        });
      }

      return res.json({ token: apiTokenMetadata(revoked.token) });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps API token revoke failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        tokenId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to revoke CertOps API token",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/agent-bootstrap-tokens",
  getApiLimiter(),
  requireCertOpsEnabled,
  // Bootstrap-token metadata enumeration is manager-only, same as
  // create/revoke: viewers must not see agent onboarding token names,
  // prefixes, or expiry windows.
  requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const tokens = await listBootstrapTokens({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
      });
      return res.json({
        items: tokens.items.map(bootstrapTokenHttpMetadata),
        pagination: tokens.pagination,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps agent bootstrap token list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list CertOps agent bootstrap tokens",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/agent-bootstrap-tokens",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsTokenManager,
  // Same posture as API token creation immediately above (see that route's
  // comment): minting a bootstrap credential is new capability, not a read
  // or a recovery action, so it is blocked while the workspace is paused.
  // Found alongside the token-create gap this route mirrors; both were
  // missing the workspace-active gate for the same reason.
  requireWorkspaceCertOpsActive,
  async (req, res) => {
    try {
      const created = await withCertOpsTokenTransaction(async (client) => {
        // Validate membership belongs to the workspace up front (same
        // check as tokens.js), so a bad id fails the create instead of
        // silently resolving to "no group" at send time much later.
        let membership;
        try {
          membership = interpretContactGroupWrite({
            contactGroupIds: req.body?.contactGroupIds,
            contactGroupId: req.body?.contactGroupId,
            hasPlural: hasBodyField(req.body, "contactGroupIds"),
            hasSingular: hasBodyField(req.body, "contactGroupId"),
            pluralFieldName: "contactGroupIds",
            singularFieldName: "contactGroupId",
          });
        } catch (err) {
          if (err?.code === "VALIDATION_ERROR") {
            const error = new Error(err.message);
            error.code = "CERTOPS_AGENT_CONTACT_GROUP_INVALID";
            error.statusCode = 400;
            throw error;
          }
          throw err;
        }
        const contactGroupIds =
          membership.action === "set" ? membership.ids : [];
        if (contactGroupIds.length > 0) {
          try {
            await assertContactGroupIds(
              client,
              req.workspace.id,
              contactGroupIds,
            );
          } catch (err) {
            if (err?.code === "VALIDATION_ERROR") {
              const error = new Error("Invalid contactGroupId for workspace");
              error.code = "CERTOPS_AGENT_CONTACT_GROUP_INVALID";
              error.statusCode = 400;
              throw error;
            }
            throw err;
          }
        }

        // createBootstrapToken enforces required future expiry and the
        // max-TTL window, so this route relies on service-layer validation.
        const tokenResult = await createBootstrapToken({
          client,
          workspaceId: req.workspace.id,
          name: req.body?.name,
          expiresAt: req.body?.expiresAt,
          createdBy: req.user.id,
          downtimeAlertsEnabled: req.body?.downtimeAlertsEnabled,
          contactGroupIds,
        });
        await recordBootstrapTokenAudit({
          client,
          req,
          action: "CERTOPS_AGENT_BOOTSTRAP_TOKEN_CREATED",
          token: tokenResult.token,
          includeRevocation: false,
        });
        return tokenResult;
      });

      // The raw ttboot_ token is returned exactly once; only the hash is
      // persisted, so it can never be shown again.
      return res.status(201).json({
        token: bootstrapTokenHttpMetadata(created.token),
        plaintextToken: created.plaintextToken,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps agent bootstrap token create failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to create CertOps agent bootstrap token",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/agent-bootstrap-tokens/:tokenId/revoke",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsTokenManager,
  async (req, res) => {
    const tokenId = bootstrapTokenIdFromParams(req, res);
    if (!tokenId) return null;

    try {
      const revoked = await withCertOpsTokenTransaction(async (client) => {
        const before = await getBootstrapTokenById({
          client,
          workspaceId: req.workspace.id,
          tokenId,
        });
        const token = await revokeBootstrapToken({
          client,
          workspaceId: req.workspace.id,
          tokenId,
          revokedBy: req.user.id,
        });
        const revokedNow =
          Boolean(token) &&
          token.status === "revoked" &&
          before?.status !== "revoked";
        if (token && revokedNow) {
          await recordBootstrapTokenAudit({
            client,
            req,
            action: "CERTOPS_AGENT_BOOTSTRAP_TOKEN_REVOKED",
            token,
            includeRevocation: true,
          });
        }
        return token;
      });

      if (!revoked) {
        return res.status(404).json({
          error: "CertOps agent bootstrap token not found",
          code: CERTOPS_AGENT_BOOTSTRAP_TOKEN_NOT_FOUND,
        });
      }

      return res.json({ token: bootstrapTokenHttpMetadata(revoked) });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps agent bootstrap token revoke failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        tokenId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to revoke CertOps agent bootstrap token",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/agents/diagnostic-bootstrap",
  getDiagnosticBootstrapLimiter(),
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  authorize("certops.agents.diagnose"),
  async (req, res) => {
    try {
      const result = await createDiagnosticBootstrap({
        workspaceId: req.workspace.id,
        requestId: req.body?.requestId,
        requestedByUserId: req.user.id,
        env: process.env,
      });
      return res.status(201).json(result);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps diagnostic agent bootstrap failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to bootstrap CertOps diagnostic agent",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/agents",
  getApiLimiter(),
  requireCertOpsEnabled,
  // Agent fleet metadata (hostnames, versions, liveness) is manager-only,
  // matching the authorization posture of the token routes.
  requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const agents = await listAgents({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
        sort: req.query.sort,
        direction: req.query.direction,
      });
      await attachAgentContactGroupIds(pool, req.workspace.id, agents.items);
      let impactCounts = new Map();
      try {
        impactCounts = await countCertificatesDependentPerAgent({
          workspaceId: req.workspace.id,
        });
      } catch (impactErr) {
        // Impact counts are an enrichment, not core fleet data; a failure
        // here (e.g. a workspace with malformed profile metadata) must not
        // take down the whole agent list.
        logger.warn("CertOps agent renewal-impact count failed", {
          error: impactErr.message,
          workspaceId: req.workspace?.id,
        });
      }
      const items = agents.items.map((agent) => ({
        ...agent,
        dependentAutoRenewCertificateCount: impactCounts.get(String(agent.id)) || 0,
      }));
      return res.json({
        items,
        pagination: agents.pagination,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps agent list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list CertOps agents",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/agents/:agentId/retire",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsTokenManager,
  async (req, res) => {
    const agentId = agentIdFromParams(req, res);
    if (!agentId) return null;

    const force = req.body?.force === true;

    try {
      // Force requires an attributable justification before any DB work.
      const reason = force
        ? normalizeRequiredRetireReason(req.body?.reason)
        : null;

      const outcome = await withCertOpsTransaction(async (client) => {
        // Claims and credential changes lock the agent before any job row.
        // Hold that lock through the lease check and retirement transaction.
        const existing = await getAgentById({
          client,
          workspaceId: req.workspace.id,
          agentId,
          forUpdate: true,
        });
        if (!existing) return { notFound: true };

        // Idempotent: an already-retired agent returns its current state
        // without a duplicate audit event.
        if (existing.status === "retired") {
          return { agent: existing, retiredNow: false };
        }

        const leasedJobs = await countActivelyLeasedJobs({
          client,
          agentId,
        });
        if (leasedJobs > 0 && !force) {
          return { blocked: true, leasedJobs };
        }

        // Force-retire immediately fences in-flight leases (H12): claimed
        // jobs are cancelled; running jobs become orphaned_unknown_effect
        // for operator reconciliation rather than waiting for the reaper.
        const result = await retireAgent({
          client,
          workspaceId: req.workspace.id,
          agentId,
          retiredBy: req.user.id,
          reason,
          force,
        });
        if (result.agent && result.retiredNow) {
          await recordAgentRetiredAudit({
            client,
            req,
            agent: result.agent,
            force,
            reason,
            leasedJobs,
            fenced: result.fenced || null,
          });
        }
        return result;
      });

      if (outcome.blocked) {
        return res.status(409).json({
          error: "CertOps agent has actively leased jobs",
          code: CERTOPS_AGENT_RETIRE_BLOCKED,
          dependencies: { leasedJobs: outcome.leasedJobs },
        });
      }

      if (outcome.notFound || !outcome.agent) {
        return res.status(404).json({
          error: "CertOps agent not found",
          code: CERTOPS_AGENT_NOT_FOUND,
        });
      }

      return res.json({
        agent: outcome.agent,
        ...(outcome.fenced
          ? {
              fenced: {
                cancelledJobIds: outcome.fenced.cancelledJobIds || [],
                orphanedJobIds: outcome.fenced.orphanedJobIds || [],
              },
            }
          : {}),
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps agent retire failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        agentId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to retire CertOps agent",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.patch(
  "/api/v1/workspaces/:id/certops/agents/:agentId/alert-settings",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsTokenManager,
  async (req, res) => {
    const agentId = agentIdFromParams(req, res);
    if (!agentId) return null;

    if (
      req.body?.downtimeAlertsEnabled === undefined &&
      !hasBodyField(req.body, "contactGroupId") &&
      !hasBodyField(req.body, "contactGroupIds")
    ) {
      return res.status(400).json({
        error:
          "At least one of downtimeAlertsEnabled, contactGroupId, or contactGroupIds is required",
        code: "CERTOPS_AGENT_ALERT_SETTINGS_EMPTY",
      });
    }

    try {
      const outcome = await withCertOpsTransaction(async (client) => {
        const existing = await getAgentById({
          client,
          workspaceId: req.workspace.id,
          agentId,
        });
        if (!existing) return { notFound: true };

        let membership;
        try {
          membership = interpretContactGroupWrite({
            contactGroupIds: req.body?.contactGroupIds,
            contactGroupId: req.body?.contactGroupId,
            hasPlural: hasBodyField(req.body, "contactGroupIds"),
            hasSingular: hasBodyField(req.body, "contactGroupId"),
            pluralFieldName: "contactGroupIds",
            singularFieldName: "contactGroupId",
          });
        } catch (err) {
          if (err?.code === "VALIDATION_ERROR") {
            return { invalidContactGroup: true };
          }
          throw err;
        }

        if (membership.action === "set") {
          try {
            await assertContactGroupIds(
              client,
              req.workspace.id,
              membership.ids,
            );
          } catch (err) {
            if (err?.code === "VALIDATION_ERROR") {
              return { invalidContactGroup: true };
            }
            throw err;
          }
        }

        const updateOptions = {
          client,
          workspaceId: req.workspace.id,
          agentId,
          downtimeAlertsEnabled: req.body?.downtimeAlertsEnabled,
        };
        if (membership.action === "set") {
          updateOptions.contactGroupIds = membership.ids;
        }

        const agent = await updateAgentAlertSettings(updateOptions);
        if (!agent) return { notFound: true };
        await attachAgentContactGroupIds(client, req.workspace.id, [agent]);

        await writeAudit({
          client,
          actorUserId: req.user.id,
          subjectUserId: req.user.id,
          action: "CERTOPS_AGENT_ALERT_SETTINGS_UPDATED",
          targetType: "certops_agent",
          targetId: null,
          workspaceId: req.workspace.id,
          metadata: {
            agentId: agent.agentId,
            downtimeAlertsEnabled: agent.downtimeAlertsEnabled,
            contactGroupId: agent.contactGroupId,
            contactGroupIds: agent.contactGroupIds,
          },
        });

        return { agent };
      });

      if (outcome.notFound) {
        return res.status(404).json({
          error: "CertOps agent not found",
          code: CERTOPS_AGENT_NOT_FOUND,
        });
      }
      if (outcome.invalidContactGroup) {
        return res.status(400).json({
          error: "Invalid contactGroupId for workspace",
          code: "CERTOPS_AGENT_CONTACT_GROUP_INVALID",
        });
      }

      return res.json({ agent: outcome.agent });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps agent alert settings update failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        agentId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to update CertOps agent alert settings",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/jobs",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    try {
      const result = await listCertificateJobs(jobListOptionsFromRequest(req));
      return res.json({
        items: viewer.forRole(req, result.items.map(jobSummary), viewer.jobForViewer),
        pagination: result.pagination,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps job list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list CertOps jobs",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

// The kill-switch setting is intentionally small and workspace-local. It stays
// available while rollout is disabled so incident controls can be inspected or
// staged; its response composes the independent global and workspace state.
router.get(
  "/api/v1/workspaces/:id/certops/settings",
  getApiLimiter(),
  requireCertOpsSessionUser,
  async (req, res) => {
    try {
      const state = await getWorkspaceCertOpsPauseState({
        workspaceId: req.workspace.id,
      });
      return res.json(workspacePauseStateResponse(state));
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps workspace settings fetch failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to fetch CertOps workspace settings",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.put(
  "/api/v1/workspaces/:id/certops/settings",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsSessionUser,
  authorize("certops.kill_switch.manage"),
  async (req, res) => {
    try {
      const hasPauseField = req.body?.certOpsPaused !== undefined;
      const hasApprovalField =
        req.body?.certOpsRequireApprovalAlways !== undefined;
      if (!hasPauseField && !hasApprovalField) {
        return res.status(400).json({
          error:
            "certOpsPaused or certOpsRequireApprovalAlways is required",
          code: CERTOPS_WORKSPACE_PAUSE_STATE_INVALID,
        });
      }

      // Both fields (when present) are written in one transaction so a
      // failure partway through never leaves one setting applied and the
      // other not; see setWorkspaceCertOpsSettings.
      const state = await setWorkspaceCertOpsSettings({
        workspaceId: req.workspace.id,
        certOpsPaused: hasPauseField ? req.body.certOpsPaused : undefined,
        requireApprovalAlways: hasApprovalField
          ? req.body.certOpsRequireApprovalAlways
          : undefined,
        reason: req.body?.reason,
        actorUserId: req.user?.id || null,
        subjectUserId: req.user?.id || null,
      });
      return res.json(workspacePauseStateResponse(state));
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps workspace settings update failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to update CertOps workspace settings",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation",
  getApiLimiter(),
  requireCertOpsEnabled,
  issuerRevocationHandler("Failed to load the issuer revocation status", async (req, res, target) => {
    res.set("Cache-Control", "no-store");
    const view = await require("../services/certops/issuerRevocationRead").readIssuerRevocation({
      ...target, viewerUserId: req.user?.id ?? null,
    });
    return res.json(viewer.forRole(req, view, viewer.issuerRevocationForViewer));
  }),
);

router.post(
  "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  requireWorkspaceCertOpsActive,
  issuerRevocationHandler("Failed to request issuer revocation", async (req, res, target) => {
    const { job, created } = await require("../services/certops/issuerRevocationJobs").requestIssuerRevocation({
      ...target, userId: req.user.id, body: req.body,
    });
    return res.status(created ? 201 : 200).json({
      job: redactClaimIdForNonAdmins(req, jobDetail(job, req.authz?.workspaceRole)),
    });
  }),
);

router.post(
  "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation/:jobId/confirm",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  requireWorkspaceCertOpsActive,
  issuerRevocationHandler("Failed to confirm the issuer revocation", async (req, res, target) => {
    const job = await require("../services/certops/issuerRevocationJobs").confirmIssuerRevocationAgain({
      ...target, jobId: req.params.jobId, userId: req.user.id, body: req.body,
    });
    return res.json({ job: redactClaimIdForNonAdmins(req, jobDetail(job, req.authz?.workspaceRole)) });
  }),
);

// Reads the public OCSP or CRL status through the issuing agent. It never
// contacts the ACME API and never sends the revocation request again.
router.post(
  "/api/v1/workspaces/:id/certops/certificates/:certId/issuer-revocation/:jobId/check",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  requireWorkspaceCertOpsActive,
  issuerRevocationHandler("Failed to check the issuer revocation status", async (req, res, target) => {
    const { job } = await require("../services/certops/issuerRevocationVerification").requestStatusCheck({
      ...target, jobId: req.params.jobId, userId: req.user.id,
    });
    return res.status(202).json({ job: redactClaimIdForNonAdmins(req, jobDetail(job, req.authz?.workspaceRole)) });
  }),
);

router.post(
  "/api/v1/workspaces/:id/certops/jobs",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  // Manual job creation is a write action that mutates workspace state
  // (queues an executor job), so it uses the same manager-only gate as
  // token issuance/revocation rather than the read-only jobs-list route.
  requireCertOpsWriteRole,
  // Keep this after key-material rejection, rollout, and role checks. It
  // blocks only new work; reads and existing machine event/evidence ingestion
  // remain available while a workspace is paused.
  requireWorkspaceCertOpsActive,
  (req, res, next) => {
    // An edition may attach admission middleware to the request before this
    // router. Run it only after the shared security and workspace gates.
    if (req.body?.operation !== "issue" ||
        typeof req.certopsIssueAdmissionGuard !== "function") return next();
    return Promise.resolve(req.certopsIssueAdmissionGuard(req, res, next)).catch(next);
  },
  createManualCertificateJobHandler(),
);

// Bulk renewal shares the exact middleware posture of single manual job
// creation: each certificate id is queued through the same manual-creation
// service path, and per-certificate outcomes are reported in a
// partial-failure envelope instead of aborting the batch.
router.post(
  "/api/v1/workspaces/:id/certops/jobs/bulk-renew",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  requireWorkspaceCertOpsActive,
  bulkRenewCertificatesHandler(),
);

// Trust-anchor CRUD (ADR-0012 decisions 6/20). Every route here is gated by
// certops.trust_anchor.manage (admin), above the workspace_manager bar the
// rest of this file's write routes use, since a trust anchor changes what
// every certificate on a host is trusted against. "retire" (not "revoke")
// is the anchor-level verb here; see trustAnchors.js's TERMINOLOGY comment.
function trustAnchorIdFromParams(req, res) {
  const anchorId = String(req.params.anchorId || "");
  if (!UUID_PATTERN.test(anchorId)) {
    res.status(400).json({
      error: "Trust anchor identifier is invalid",
      code: CERTOPS_TRUST_ANCHOR_INVALID,
    });
    return null;
  }
  return anchorId;
}

router.get(
  "/api/v1/workspaces/:id/certops/trust-anchors",
  getApiLimiter(),
  requireCertOpsEnabled,
  authorize("certops.trust_anchor.manage"),
  async (req, res) => {
    try {
      const anchors = await listTrustAnchors({
        workspaceId: req.workspace.id,
        status: req.query.status,
      });
      return res.json({ items: anchors });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps trust anchor list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list trust anchors",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/trust-anchors",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  authorize("certops.trust_anchor.manage"),
  requireWorkspaceCertOpsActive,
  async (req, res) => {
    try {
      const anchor = await withCertOpsTransaction((client) =>
        createTrustAnchor({
          client,
          workspaceId: req.workspace.id,
          name: req.body?.name,
          anchorType: req.body?.anchorType,
          pem: req.body?.pem,
          source: "api",
          publicMetadata: req.body?.metadata,
          createdByUserId: req.user?.id || null,
        }),
      );
      return res.status(201).json({ trustAnchor: anchor });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps trust anchor creation failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to create trust anchor",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/trust-anchors/:anchorId/retire",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  authorize("certops.trust_anchor.manage"),
  requireWorkspaceCertOpsActive,
  async (req, res) => {
    const anchorId = trustAnchorIdFromParams(req, res);
    if (!anchorId) return null;

    try {
      const result = await retireTrustAnchor({
        workspaceId: req.workspace.id,
        anchorId,
        reason: req.body?.reason,
        retiredByUserId: req.user?.id || null,
      });
      return res.json({
        trustAnchor: result.anchor,
        retiredNow: result.retiredNow,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps trust anchor retire failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        anchorId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to retire trust anchor",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

// Read-only: intentionally omits requireWorkspaceCertOpsActive (unlike the
// two mutating trust-anchor routes above) so an operator diagnosing a
// frozen/deactivated workspace can still see where a trust anchor landed.
router.get(
  "/api/v1/workspaces/:id/certops/trust-anchors/:anchorId/installations",
  getApiLimiter(),
  requireCertOpsEnabled,
  authorize("certops.trust_anchor.manage"),
  async (req, res) => {
    const anchorId = trustAnchorIdFromParams(req, res);
    if (!anchorId) return null;

    try {
      const items = await listInstallationsForAnchor({
        workspaceId: req.workspace.id,
        trustAnchorId: anchorId,
      });
      return res.json({ items });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps trust anchor installations list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        anchorId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list trust anchor installations",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/provision-intents",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  requireWorkspaceCertOpsActive,
  createControllerProvisionIntentHandler(),
);

// Approval gates. Approval/rejection is an attributable human decision:
// internal worker credentials are rejected (requireCertOpsSessionUser) and
// the decision needs the same manager role as manual job creation. The
// workspace pause gate is intentionally absent: deciding an approval while
// paused is safe because the agent claim path is itself blocked by the
// kill switch, and a rejection is exactly the kind of action an operator
// may need during an incident.
router.get(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/approval-review",
  getApiLimiter(), requireCertOpsEnabled, requireCertOpsSessionUser, requireCertOpsWriteRole,
  async (req, res) => {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;
    try { res.set("Cache-Control", "no-store"); return res.json(await requestApprovalReview({ workspaceId: req.workspace.id, jobId, viewerUserId: req.user?.id })); }
    catch (error) {
      const handled = handleCertOpsError(res, error);
      if (handled) return handled;
      logger.error("CertOps approval review failed", { code: error.code, workspaceId: req.workspace?.id, jobId });
      return res.status(500).json({ error: "Failed to load approval review", code: "INTERNAL_ERROR" });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/approve",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  jobApprovalDecisionHandler("approve"),
);

router.post(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/reject",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  jobApprovalDecisionHandler("reject"),
);

router.post(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/cancel",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  async (req, res) => {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;
    try {
      const result = await withCertOpsTransaction((client) => cancelCertificateJob({
        client, workspaceId: req.workspace.id, jobId, actorUserId: req.user.id,
        canManageTrustAnchors: can(req.authz?.workspaceRole, "certops.trust_anchor.manage"),
      }));
      return res.json(result);
    } catch (error) {
      if (error?.code === CERTOPS_JOB_CANCELLATION_FORBIDDEN) {
        return res.status(403).json({ error: error.message, code: error.code });
      }
      if (error?.code === CERTOPS_JOB_CANCELLATION_UNAVAILABLE ||
          error?.code === CERTOPS_JOB_CANCELLATION_UNSUPPORTED) {
        return res.status(409).json({ error: error.message, code: error.code });
      }
      const handled = handleCertOpsError(res, error);
      if (handled) return handled;
      logger.error("CertOps job cancellation failed", {
        code: error?.code || null, workspaceId: req.workspace.id, jobId,
      });
      return res.status(500).json({ error: "Failed to cancel CertOps job", code: "INTERNAL_ERROR" });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/log",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;

    try {
      const result = await listCertificateJobLog({
        workspaceId: req.workspace.id,
        jobId,
        limit: req.query.limit,
        offset: req.query.offset,
      });
      return res.json({
        items: viewer.forRole(req, result.items.map((entry) => jobLogEntry(req, entry)), viewer.jobLogEntryForViewer),
        pagination: result.pagination,
        alertItems: await listRenewalAlertTimeline({ client: pool, workspaceId: req.workspace.id, jobId }),
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps job log list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        jobId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list CertOps job log",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

// Viewers get stream status only. Line text needs certops.agent_logs.read.
function createAgentJobLogReadHandler({ agentJobLogReader = readAgentJobLog } = {}) {
  return async function agentJobLogReadHandler(req, res) {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;
    const includeText = can(req.authz?.workspaceRole, "certops.agent_logs.read");
    try {
      const result = await agentJobLogReader({
        workspaceId: req.workspace.id,
        jobId,
        cursor: req.query.cursor,
        limit: req.query.limit,
        includeText,
      });
      return res.json({
        ...result,
        items: includeText ? result.items.map((item) => redactClaimIdForNonAdmins(req, item)) : [],
        streams: (result.streams || []).map((stream) => redactClaimIdForNonAdmins(req, stream)),
        nextCursor: includeText ? result.nextCursor : null,
        hasMore: includeText ? Boolean(result.hasMore) : false,
        linesVisible: includeText,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;
      logger.error("CertOps agent log read failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        jobId,
      });
      return res.status(500).json({
        error: "Failed to read agent log",
        code: "INTERNAL_ERROR",
      });
    }
  };
}

router.get(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/agent-log",
  getApiLimiter(),
  requireCertOpsEnabled,
  createAgentJobLogReadHandler(),
);

router.get(
  "/api/v1/workspaces/:id/certops/agents/:agentId/agent-log",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    const agentId = agentIdFromParams(req, res);
    if (!agentId) return null;
    try {
      const result = await readAgentFleetLog({
        workspaceId: req.workspace.id,
        agentId,
        limit: req.query.limit,
      });
      return res.json({
        ...result,
        items: result.items.map((item) => redactClaimIdForNonAdmins(req, item)),
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;
      logger.error("CertOps agent fleet log read failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        agentId,
      });
      return res.status(500).json({
        error: "Failed to read agent log",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/jobs/:jobId/evidence",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;

    try {
      const result = await listCertificateEvidence({
        workspaceId: req.workspace.id,
        jobId,
        limit: req.query.limit,
        offset: req.query.offset,
      });
      return res.json({
        items: viewer.forRole(req, result.items.map(evidenceItem), viewer.evidenceForViewer),
        pagination: result.pagination,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps job evidence list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        jobId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list CertOps job evidence",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/jobs/:jobId",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    const jobId = jobIdFromParams(req, res);
    if (!jobId) return null;

    try {
      const job = await getCertificateJobById({
        workspaceId: req.workspace.id,
        viewerUserId: req.user?.id,
        jobId,
      });

      if (!job) {
        return res.status(404).json({
          error: "Certificate job not found",
          code: CERTOPS_JOB_NOT_FOUND,
        });
      }

      // There is no per-attempt signing-key id anywhere in the schema, so
      // the closest honest proxy for "which signing key backed this
      // dispatch" is the claiming agent's own currently-pinned key. Best
      // effort only: a lookup failure must not fail the job-detail response.
      let claimedByAgentSigningKeyId = null;
      if (job.claimedByAgentId) {
        try {
          const claimingAgent = await getAgentById({
            workspaceId: req.workspace.id,
            agentId: job.claimedByAgentId,
          });
          claimedByAgentSigningKeyId =
            claimingAgent?.pinnedSigningKeyId ?? null;
        } catch (lookupErr) {
          logger.warn("CertOps job-detail signing-key lookup failed", {
            error: lookupErr.message,
            workspaceId: req.workspace?.id,
            jobId,
          });
        }
      }

      return res.json({
        job: redactClaimIdForNonAdmins(req, viewer.forRole(req, {
          ...jobDetail(job, req.authz?.workspaceRole),
          claimedByAgentSigningKeyId,
        }, viewer.jobForViewer)),
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps job detail failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        jobId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to load CertOps job",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

async function retireCertificateHandler(req, res) {
  if (!UUID_PATTERN.test(String(req.params.certId || ""))) {
    return res.status(404).json({
      error: "Certificate not found",
      code: CERTOPS_CERTIFICATE_NOT_FOUND,
    });
  }

  try {
    const fingerprint = normalizeFingerprint(req.body?.expectedFingerprintSha256);
    if (!fingerprint) {
      return res.status(428).json({ error: "Certificate fingerprint precondition required",
        code: "CERTOPS_IDENTITY_PRECONDITION_REQUIRED" });
    }
    const linked = await pool.query(
      `SELECT identity.id, identity.fingerprint_sha256 FROM managed_certificates mc
       LEFT JOIN certops_certificate_identities identity
         ON identity.workspace_id = mc.workspace_id
        AND identity.fingerprint_sha256 = certops_normalize_fingerprint(mc.fingerprint_sha256)
       WHERE mc.workspace_id = $1 AND mc.id = $2`,
      [req.workspace.id, req.params.certId],
    );
    if (!linked.rowCount) {
      return res.status(404).json({ error: "Certificate not found", code: CERTOPS_CERTIFICATE_NOT_FOUND });
    }
    if (linked.rows[0].fingerprint_sha256 !== fingerprint) {
      return res.status(412).json({ error: "Certificate identity changed; refresh and retry",
        code: "CERTOPS_IDENTITY_PRECONDITION_FAILED" });
    }
    const certificate = await retireCertificateIdentity({
      workspaceId: req.workspace.id,
      identityId: linked.rows[0].id,
      expectedFingerprintSha256: fingerprint,
      status: req.body?.status,
      reason: req.body?.reason,
      acknowledgeUncertainty: req.body?.acknowledgeUncertainty === true,
      actorUserId: req.user?.id || null,
    });

    return res.json({ certificate });
  } catch (err) {
    const handled = handleCertOpsError(res, err);
    if (handled) return handled;

    logger.error("CertOps certificate retire failed", {
      error: err.message,
      code: err.code || null,
      workspaceId: req.workspace?.id,
      certId: req.params?.certId,
      userId: req.user?.id,
    });
    return res.status(500).json({
      error: "Failed to retire certificate",
      code: "INTERNAL_ERROR",
    });
  }
}

async function importCertificatesHandler(req, res, source, statusCode) {
  try {
    const options = writeOptionsFromRequest(req, source);
    if (!options.certificatePem) {
      return res.status(400).json({
        error: "certificatePem is required",
        code: "CERTOPS_CERTIFICATE_PEM_REQUIRED",
      });
    }

    const certificates = await withCertOpsTransaction(async (client) => {
      const imported = await importPublicCertificates({
        ...options,
        client,
      });
      await recordInventoryAudit(req, source, imported, client);
      return imported;
    });
    return res.status(statusCode).json({
      items: certificates,
      count: certificates.length,
    });
  } catch (err) {
    const handled = handleCertOpsError(res, err);
    if (handled) return handled;

    logger.error("CertOps certificate import failed", {
      error: err.message,
      code: err.code || null,
      workspaceId: req.workspace?.id,
      userId: req.user?.id,
    });
    return res.status(500).json({
      error: "Failed to import certificate",
      code: "INTERNAL_ERROR",
    });
  }
}

/**
 * Renewal-automation state exposed with every inventory row.
 *
 * The renewal scheduler only creates automatic renew jobs for certificates
 * with agent-deployable key custody AND a linked certificate_profiles row
 * whose public_metadata.renewalProfile resolves to a complete, executable
 * contract; everything else is counted as skippedIncompleteProfile and never
 * renews. Without this projection an `active` certificate that will silently
 * expire looked identical to one that renews itself, so the decision is
 * derived here from the scheduler's own inputs instead of being guessed by
 * the client.
 */
const CERTOPS_RENEWAL_STATE_AUTO = "auto";
const CERTOPS_RENEWAL_STATE_DISABLED = "disabled";
const CERTOPS_RENEWAL_STATE_NOT_CONFIGURED = "not-configured";
const CERTOPS_RENEWAL_STATE_NOT_ELIGIBLE = "not-eligible";
const CERTOPS_RENEWAL_STATE_NOT_APPLICABLE = "not-applicable";

// Lifecycle states where renewal is moot rather than missing: the scheduler
// refuses NON_RENEWABLE_CERTIFICATE_STATUSES outright, and a provisioning
// certificate has no issued lifetime to renew yet.
const RENEWAL_MOOT_CERTIFICATE_STATUSES = new Set([
  ...NON_RENEWABLE_CERTIFICATE_STATUSES,
  "provisioning",
]);

const MS_PER_DAY = 24 * 60 * 60 * 1000;

function renewalWindowStart(notAfter, renewBeforeDays) {
  if (!notAfter) return null;
  const expiry = new Date(notAfter);
  if (Number.isNaN(expiry.getTime())) return null;
  return new Date(
    expiry.getTime() - renewBeforeDays * MS_PER_DAY,
  ).toISOString();
}

/**
 * Derives the renewal state for one managed_certificates row joined with its
 * certificate_profiles row (same column names the scheduler selects).
 *
 * Profile completeness uses the scheduler's validator for the issuer kind:
 * native AD CS profiles do not contain ACME account or DNS-provider settings.
 * The badge must not report those valid profiles as incomplete. `renewsFrom`
 * is when the sweep starts picking the certificate up (not_after minus the effective lead
 * time), not a promise of the exact renewal moment.
 *
 * `workspacePaused` answers a different question than `state`: `state` also
 * considers the management registration, while `workspacePaused` asks whether
 * the workspace's scheduler can act now. A paused workspace still derives `auto`
 * here (the profile itself is not disabled), but with `workspacePaused: true`
 * so the badge can say so instead of promising a renewal that will not run
 * until the workspace is resumed.
 */
function deriveCertificateRenewalState(
  row,
  { env = process.env, workspacePaused = false } = {},
) {
  const keyMode = row?.key_mode || null;
  const base = {
    schemaVersion: 1,
    keyMode,
    profileId: row?.profile_id ? String(row.profile_id) : null,
    profileName:
      typeof row?.profile_name === "string" ? row.profile_name : null,
    renewBeforeDays: null,
    renewsFrom: null,
    workspacePaused: workspacePaused === true,
  };

  const status = String(row?.status || "").toLowerCase();
  if (RENEWAL_MOOT_CERTIFICATE_STATUSES.has(status)) {
    return {
      ...base,
      state: CERTOPS_RENEWAL_STATE_NOT_APPLICABLE,
      detail: `Automatic renewal does not apply while this certificate is ${status}.`,
    };
  }

  if (keyMode === "vault-managed" && !row?.profile_id) {
    return { ...base, state: CERTOPS_RENEWAL_STATE_NOT_CONFIGURED,
      detail: row?.key_reference
        ? "The Vault publication renewal profile is missing. Repair it from the successful publication record."
        : "Certificate distribution is not configured in this workspace. Configure a distribution source before enabling renewal." };
  }
  if (!isAgentRenewableKeyMode(row)) {
    return {
      ...base,
      state: CERTOPS_RENEWAL_STATE_NOT_ELIGIBLE,
      detail:
        "TokenTimer does not hold this certificate's key, so it is monitored only and cannot be renewed by an agent.",
    };
  }

  const renewBeforeDays = resolveCertificateRenewalThresholdDays(row, env);

  // The scheduler also requires an active management period with automation
  // enabled. A complete profile alone must not promise a scheduled renewal.
  if (row?.management_automation_enabled === false && row?.profile_id) {
    return {
      ...base,
      state: CERTOPS_RENEWAL_STATE_DISABLED,
      renewBeforeDays,
      detail: "Automatic renewal is switched off for this certificate's management registration.",
    };
  }

  // Deliberate operator intent, so it is reported before profile completeness:
  // a switched-off certificate is not misconfigured and telling the operator to
  // go fix its profile would be wrong. Mirrors
  // AUTO_RENEW_DISABLED_PROFILE_STATUSES in the scheduler, which excludes these
  // rows from the scan entirely.
  const profileStatus = String(row?.profile_status || "").toLowerCase();
  if (
    row?.profile_id &&
    AUTO_RENEW_DISABLED_PROFILE_STATUSES.includes(profileStatus)
  ) {
    return {
      ...base,
      state: CERTOPS_RENEWAL_STATE_DISABLED,
      renewBeforeDays,
      detail: `Automatic renewal is switched off for this certificate because its renewal profile is ${profileStatus}. It will expire unless it is renewed manually or the profile is re-enabled.`,
    };
  }

  let incompleteReason = null;
  try {
    if (row?.profile_issuer_kind === "adcs" && row?.profile_issuer_id) {
      validateAdcsRenewalProfile(row.profile_public_metadata?.renewalProfile);
    } else {
      resolveRenewalProfileSnapshot(row);
    }
  } catch (error) {
    if (
      error?.code !== CERTOPS_RENEWAL_PROFILE_INCOMPLETE &&
      error?.code !== CERTOPS_RENEWAL_PROFILE_INVALID &&
      error?.code !== CERTOPS_PROFILE_INVALID &&
      error?.code !== CERTOPS_PROFILE_ISSUER_INCOMPATIBLE
    ) {
      throw error;
    }
    incompleteReason = error.message || "renewal profile is incomplete";
  }

  if (incompleteReason) {
    return {
      ...base,
      state: CERTOPS_RENEWAL_STATE_NOT_CONFIGURED,
      renewBeforeDays,
      detail: `This certificate will not renew automatically: ${incompleteReason}.`,
    };
  }

  const renewsFrom = row?.renews_from
    ? new Date(row.renews_from).toISOString()
    : renewalWindowStart(row?.not_after, renewBeforeDays);
  if (!renewsFrom) {
    // The scheduler only scans rows with a not_after, so a complete profile
    // still never produces a job without a recorded expiry.
    return {
      ...base,
      state: CERTOPS_RENEWAL_STATE_NOT_CONFIGURED,
      renewBeforeDays,
      detail:
        "This certificate will not renew automatically: no expiry date is recorded, so no renewal window can be computed.",
    };
  }

  return {
    ...base,
    state: CERTOPS_RENEWAL_STATE_AUTO,
    renewBeforeDays,
    renewsFrom,
    detail: renewBeforeDays < 1
      ? `Renewal is attempted automatically from ${Number((renewBeforeDays * 24).toFixed(2))} hours before expiry.`
      : `Renewal is attempted automatically from ${renewBeforeDays} days before expiry.`,
  };
}

/**
 * Snake_case view of an inventory record, used when the renewal join returned
 * no row for it (retired between the two reads). It carries no profile
 * metadata, so the fallback can only ever resolve to a non-auto state: the UI
 * degrades to "not configured", never to a false "auto".
 */
function renewalRowFromInventoryRecord(certificate) {
  return {
    id: certificate?.id,
    status: certificate?.status,
    key_mode: certificate?.keyMode,
    key_reference: certificate?.keyReference,
    not_before: certificate?.notBefore,
    not_after: certificate?.notAfter,
    common_name: certificate?.commonName,
    subject_alt_names: certificate?.subjectAltNames,
    profile_id: certificate?.profileId,
  };
}

/**
 * Observed Locations UI needs a connectivity fact per row ("Reachable" /
 * "Agent offline" / no responsible agent) that is deliberately NOT the same
 * axis as certificate_instances.status (that answers "is the certificate
 * still present there", per an actual scan -- see inventory.js#toInstanceRecord
 * and the product note that agent connectivity must never overload it).
 * `responsibleAgentId` is already derived server-side from source/sourceRef
 * (inventory.js); this only attaches the live liveness read for that agent,
 * reusing the exact same 10-minute threshold as the fleet table and the
 * down/recovery alert trigger (agentLiveness.js via agentRegistry.js).
 */
async function withInstanceAgentConnectivity({ workspaceId, items }) {
  const list = Array.isArray(items) ? items : [];
  const agentIds = list
    .map((item) => item?.responsibleAgentId)
    .filter((value) => typeof value === "string" && value);
  if (agentIds.length === 0) {
    return list.map((item) => ({ ...item, agent: null }));
  }
  let agentsByAgentId = new Map();
  try {
    agentsByAgentId = await getAgentsByAgentIdStrings({
      workspaceId,
      agentIds,
    });
  } catch (err) {
    // Connectivity is an enrichment on top of the persisted location row;
    // a lookup failure must still render the location itself.
    logger.warn("CertOps instance agent-connectivity lookup failed", {
      error: err.message,
      workspaceId,
    });
  }
  return list.map((item) => {
    const agent = item?.responsibleAgentId
      ? agentsByAgentId.get(item.responsibleAgentId) || null
      : null;
    return {
      ...item,
      agent: agent
        ? {
            agentId: agent.agentId,
            name: agent.name,
            hostname: agent.hostname,
            platform: agent.platform,
            livenessState: agent.livenessState,
            lastSeenAt: agent.lastSeenAt,
          }
        : null,
    };
  });
}

async function withRenewalState({
  db = pool,
  env = process.env,
  workspaceId,
  certificates,
  // Off for lists: resumability is a per-certificate action offered on the
  // detail page, and the query behind it is an anti-join over the job table
  // that a paged list has no use for.
  includePreflight = false,
}) {
  const items = Array.isArray(certificates) ? certificates : [];
  const certificateIds = items
    .map((certificate) => certificate?.id)
    .filter(Boolean)
    .map(String);
  if (certificateIds.length === 0) return items;

  const [renewalLoad, setupIntentsById, preflightsById, workspaceRow, renewalPathById] =
    await Promise.all([
      loadCertificateRenewalRows({ db, env, workspaceId, certificateIds }),
      loadRenewalSetupIntents({ db, workspaceId, certificateIds }),
      includePreflight
        ? loadResumablePreflights({ db, workspaceId, certificateIds })
        : Promise.resolve(new Map()),
      // Answers "will this workspace's scheduler act right now", a different
      // question from the per-profile state above (a paused workspace still
      // reported `auto` because the profile itself is genuinely switched
      // on). Read directly rather than through
      // getWorkspaceCertOpsPauseState/isCertOpsEnabled to avoid a
      // second, redundant check of the global rollout flag this route is
      // already gated on by requireCertOpsEnabled - advisory display only,
      // never a gate, so a stale or failed read just falls back to "not
      // paused" rather than failing the request.
      db
        .query(`SELECT certops_paused FROM workspaces WHERE id = $1`, [
          workspaceId,
        ])
        .catch(() => null),
      // Renewal-path health (Healthy/Degraded/Renewal path unavailable/
      // Unknown) is a distinct axis from the lifecycle `renewal` state
      // above; a failure here must not take down certificate list/detail
      // rendering, so fall back to an empty projection per certificate.
      resolveRenewalPathsForCertificateIds({
        db,
        workspaceId,
        certificateIds,
        env,
      }).catch(() => new Map()),
    ]);
  const rows = renewalLoad?.rows || [];
  const rowsById = new Map(rows.map((row) => [String(row.id), row]));
  const workspacePaused = workspaceRow?.rows?.[0]?.certops_paused === true;
  let scheduleFactsById = null;
  if (renewalLoad?.scheduleFacts && rows.length > 0) {
    try {
      const perCaCap = resolveRenewalPerCaCap(env);
      const inFlightByCa = await countInFlightRenewalJobsByCaEndpoint({
        db,
        terminalStatuses: RENEWAL_JOB_TERMINAL_STATUSES,
        workspaceId,
      });
      const now = Date.now();
      scheduleFactsById = new Map(
        rows.map((row) => [
          String(row.id),
          {
            deferredReason: resolveDeferredRenewalReason(row, {
              workspaceId,
              inFlightByCa,
              perCaCap,
              now,
            }),
            lastRenewJobStatus: row.last_renew_job_status || null,
          },
        ]),
      );
    } catch (err) {
      // The job status is already on the row. Only the capacity lookup failed,
      // so keep the attempt and leave deferredReason off rather than claiming
      // the CA has room.
      logger.warn("CertOps renewal schedule enrichment failed", {
        error: err.message,
        workspaceId,
      });
      scheduleFactsById = new Map(
        rows.map((row) => [
          String(row.id),
          { lastRenewJobStatus: row.last_renew_job_status || null },
        ]),
      );
    }
  }

  return items.map((certificate) => {
    const scheduleFacts = scheduleFactsById?.get(String(certificate.id));
    const renewal = deriveCertificateRenewalState(
      rowsById.get(String(certificate.id)) ||
        renewalRowFromInventoryRecord(certificate),
      { env, workspacePaused },
    );
    return {
      ...certificate,
      renewal: scheduleFacts
        ? {
            ...renewal,
            ...("deferredReason" in scheduleFacts
              ? { deferredReason: scheduleFacts.deferredReason }
              : {}),
            lastRenewJobStatus: scheduleFacts.lastRenewJobStatus,
          }
        : renewal,
      renewalSetup: projectRenewalSetupState(
        setupIntentsById.get(String(certificate.id)) || null,
      ),
      ...(renewalPathById.get(String(certificate.id)) || {
        renewalPathState: null,
        renewalPathReason: null,
        renewalPathSummary: null,
        dependencies: [],
      }),
      ...(includePreflight
        ? {
            renewalPreflight: projectRenewalPreflight(
              preflightsById.get(String(certificate.id)) || null,
            ),
          }
        : {}),
    };
  });
}

router.get(
  "/api/v1/workspaces/:id/certops/certificate-identities",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    try {
      const result = await listCertificateIdentities({
        workspaceId: req.workspace.id,
        limit: req.query.limit, offset: req.query.offset,
        status: req.query.status, source: req.query.source,
        excludeRetired: req.query.excludeRetired === "true",
        includeObservedRetired: req.query.includeObservedRetired,
        unmanaged: req.query.unmanaged,
        q: req.query.q,
        canReadTopology: viewer.canReadTopology(req),
        sort: req.query.sort, direction: req.query.direction,
      });
      const enriched = await withRenewalState({
        workspaceId: req.workspace.id, certificates: result.items,
      });
      return res.json({ ...result,
        items: viewer.forRole(req, enriched, viewer.identityForViewer) });
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to list certificate identities", code: "INTERNAL_ERROR" });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/certificate-identities/:identityId",
  getApiLimiter(), requireCertOpsEnabled,
  async (req, res) => {
    try {
      const result = await listCertificateIdentities({
        workspaceId: req.workspace.id, identityId: req.params.identityId, limit: 1,
      });
      if (!result.items.length) return res.status(404).json({
        error: "Certificate not found", code: CERTOPS_CERTIFICATE_NOT_FOUND });
      const enriched = await withRenewalState({
        workspaceId: req.workspace.id, certificates: result.items,
      });
      return res.json({ certificate: viewer.forRole(req, enriched[0], viewer.identityForViewer) });
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to load certificate identity", code: "INTERNAL_ERROR" });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/revocation-origins",
  getApiLimiter(),
  requireCertOpsEnabled,
  // Responder addresses describe internal PKI, so this follows the agent list
  // and stays manager-only.
  requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const fingerprint = req.query.fingerprintSha256;
      if (fingerprint !== undefined && !/^[a-f0-9]{64}$/.test(String(fingerprint))) {
        return res.status(400).json({ error: "Invalid certificate fingerprint", code: "VALIDATION_ERROR" });
      }
      return res.json(await listRevocationOrigins({ workspaceId: req.workspace.id, fingerprintSha256: fingerprint }));
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to list revocation origins", code: "INTERNAL_ERROR" });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/certificate-identities/:identityId/windows-renewal",
  getApiLimiter(), requireCertOpsEnabled, requireCertOpsWriteRole, async (req,res) => {
    try {
      if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(req.params.identityId)) return res.status(400).json({ error:"Invalid certificate identity" });
      return res.json(await require("../services/certops/windowsIisConsent").listWindowsRenewal({ workspaceId:req.workspace.id,identityId:req.params.identityId }));
    } catch (_err) { return res.status(500).json({ error:"Failed to load Windows renewal",code:"INTERNAL_ERROR" }); }
  });

router.put(
  "/api/v1/workspaces/:id/certops/management-periods/:periodId/iis-consumers/:targetId",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole, async (req,res) => {
    try {
      if (!req.body || Object.keys(req.body).some(key => key !== "enabled")) return res.status(400).json({ error:"Invalid IIS update setting" });
      return res.json(await require("../services/certops/windowsIisConsent").setWindowsIisConsumer({ workspaceId:req.workspace.id,
        periodId:req.params.periodId,targetId:req.params.targetId,enabled:req.body.enabled,actorUserId:req.user?.id }));
    } catch (err) { return err.code === "CERTOPS_WINDOWS_CONSENT_REFUSED" ? res.status(409).json({ error:err.message,code:err.code }) :
      res.status(500).json({ error:"Failed to update IIS consent",code:"INTERNAL_ERROR" }); }
  });

router.post(
  "/api/v1/workspaces/:id/certops/certificate-identities/:identityId/retire",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const certificate = await retireCertificateIdentity({
        workspaceId: req.workspace.id, identityId: req.params.identityId,
        expectedFingerprintSha256: req.body?.expectedFingerprintSha256,
        status: req.body?.status, reason: req.body?.reason,
        acknowledgeUncertainty: req.body?.acknowledgeUncertainty === true,
        actorUserId: req.user?.id || null,
      });
      return res.json({ certificate });
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to change certificate lifecycle", code: "INTERNAL_ERROR" });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/certificate-identities/:identityId/restore",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    if (req.isWorkerCall || !Number.isInteger(req.user?.id)) {
      return res.status(403).json({ error: "A signed-in workspace operator is required", code: "CERTOPS_RESTORE_SESSION_REQUIRED" });
    }
    if (!req.body || typeof req.body !== "object" || Array.isArray(req.body) ||
        Object.keys(req.body).some((key) => !["expectedFingerprintSha256", "reason"].includes(key))) {
      return res.status(400).json({ error: "Invalid restore request" });
    }
    try {
      const certificate = await restoreCertificateIdentity({
        workspaceId: req.workspace.id, identityId: req.params.identityId,
        expectedFingerprintSha256: req.body.expectedFingerprintSha256,
        reason: req.body.reason, actorUserId: req.user.id,
      });
      return res.json({ certificate });
    } catch (err) {
      if (["CERTOPS_IDENTITY_NOT_DECOMMISSIONED", "CERTOPS_IDENTITY_BUSY", "55P03"].includes(err?.code)) {
        return res.status(409).json({
          error: "Certificate lifecycle or inventory changed. Refresh and try again.",
          code: err.code === "55P03" ? "CERTOPS_IDENTITY_BUSY" : err.code,
        });
      }
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to restore certificate lifecycle", code: "INTERNAL_ERROR" });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/management-periods/:periodId/stop",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    try {
      return res.json(await stopManagingSource({
        workspaceId: req.workspace.id, periodId: req.params.periodId,
        actorUserId: req.user?.id || null,
      }));
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to stop managing source", code: "INTERNAL_ERROR" });
    }
  },
);

// One request for "end the current period and attach this profile", so the
// wizard never leaves a certificate unmanaged between two calls.
router.get(
  "/api/v1/workspaces/:id/certops/sources/:managedCertificateId/reassociate-windows-store/candidates",
  getApiLimiter(), requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const items = await require("../services/certops/windowsStoreReassociation").listIisReassociationCandidates({
        workspaceId: req.workspace.id, legacyId: req.params.managedCertificateId,
      });
      return res.json({ items });
    } catch (err) {
      if (err?.code === "CERTOPS_WINDOWS_REASSOCIATION_REFUSED") return res.status(400).json({ error: err.message, code: err.code });
      return handleCertOpsError(res, err) || res.status(500).json({ error: "Failed to find IIS targets", code: "INTERNAL_ERROR" });
    }
  },
);
router.post(
  "/api/v1/workspaces/:id/certops/sources/:managedCertificateId/reassociate-windows-store",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    const allowed = new Set(["currentId", "legacyPeriodId", "currentPeriodId", "agentId", "expectedFingerprintSha256", "expectedDnsName", "expectedAddress"]);
    if (!req.body || Object.keys(req.body).some((key) => !allowed.has(key))) {
      return res.status(400).json({ error: "Invalid reassociation request" });
    }
    try {
      const reassociation = require("../services/certops/windowsStoreReassociation");
      reassociation.rejectExplicitIpReassociation(req.body.expectedAddress);
      const result = await reassociation.reassociateWindowsStore({
        workspaceId: req.workspace.id, legacyId: req.params.managedCertificateId,
        ...req.body, actorUserId: req.user?.id,
      });
      return res.status(201).json(result);
    } catch (err) {
      if (err?.code === "CERTOPS_WINDOWS_REASSOCIATION_REFUSED") return res.status(409).json({ error: err.message, code: err.code });
      return handleCertOpsError(res, err) || res.status(500).json({ error: "Failed to reassociate Windows Store renewal", code: "INTERNAL_ERROR" });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/sources/:managedCertificateId/replace-management",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    try {
      return res.status(201).json(await replaceManagingSource({
        workspaceId: req.workspace.id,
        managedCertificateId: req.params.managedCertificateId,
        periodId: req.body?.periodId || null,
        renewalProfileId: req.body?.renewalProfileId,
        automationEnabled: req.body?.automationEnabled,
        actorUserId: req.user?.id || null,
      }));
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to replace management", code: "INTERNAL_ERROR" });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/sources/:managedCertificateId/readd",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole,
  async (req, res) => {
    try {
      return res.status(201).json(await readdManagingSource({
        workspaceId: req.workspace.id,
        managedCertificateId: req.params.managedCertificateId,
        renewalProfileId: req.body?.renewalProfileId,
        automationEnabled: req.body?.automationEnabled,
        actorUserId: req.user?.id || null,
      }));
    } catch (err) {
      return handleCertOpsError(res, err) || res.status(500).json({
        error: "Failed to re-add source", code: "INTERNAL_ERROR" });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/certificates",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    try {
      const result = await listManagedCertificates({
        workspaceId: req.workspace.id,
        canReadTopology: viewer.canReadTopology(req),
        limit: req.query.limit,
        offset: req.query.offset,
        status: req.query.status,
        source: req.query.source,
        // Three separate renewal facts rather than one "will not auto-renew"
        // switch: a certificate whose profile fails validation also never
        // renews, and that verdict comes from a JavaScript validator over the
        // profile body with no SQL equivalent. A combined filter would promise
        // a complete answer and stop an operator looking further.
        noRenewalProfile: req.query.noRenewalProfile,
        renewalDisabled: req.query.renewalDisabled,
        keyNotAgentDeployable: req.query.keyNotAgentDeployable,
        excludeRetired: req.query.excludeRetired,
        sort: req.query.sort,
        direction: req.query.direction,
      });
      return res.json({
        ...result,
        items: viewer.forRole(
          req,
          await withRenewalState({
            workspaceId: req.workspace.id,
            certificates: result.items,
          }),
          viewer.certificateForViewer,
        ),
      });
    } catch (err) {
      if (
        err?.code === CERTOPS_CERTIFICATE_STATUS_INVALID ||
        err?.code === CERTOPS_CERTIFICATE_SOURCE_INVALID ||
        err?.code === CERTOPS_CERTIFICATE_FILTER_INVALID ||
        err?.code === CERTOPS_LIST_SORT_INVALID
      ) {
        return res.status(400).json({ error: err.message, code: err.code });
      }

      logger.error("CertOps certificate list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list certificates",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/certificates",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  (req, res) => importCertificatesHandler(req, res, "api", 201),
);

// Renewal-profile administration. Reads are manager-gated, matching the
// agent and machine-token routes rather than the certificates inventory: a
// profile body carries deployment topology (certPath, keyPath, reloadService,
// deployment owner/group, ACME command refs, CA account refs, DNS zone), which
// is host reconnaissance rather than expiry metadata. A viewer who can see the
// certificate inventory has no reason to learn where its key sits on disk or
// which privileged unit reloads it. The dashboard route guard for /certops/* is
// manager-scoped too, so this keeps the API and the UI enforcing the same line
// instead of relying on the client to hide the surface.
//
// Profile mutations are manager-or-owner gated via
// authorize("certops.renewal_profile.manage") because a profile edit changes
// what a host-privileged agent executes at the next renewal; see
// services/certops/renewalProfileAdmin.js for the editable-field boundary.
router.get(
  "/api/v1/workspaces/:id/certops/profiles",
  getApiLimiter(),
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const result = await listRenewalProfiles({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
        sort: req.query.sort,
        direction: req.query.direction,
      });
      return res.json(result);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps renewal profile list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list renewal profiles",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/renewals/upcoming",
  getApiLimiter(),
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  async (req, res) => {
    try {
      const result = await listUpcomingRenewals({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
        sort: req.query.sort,
        direction: req.query.direction,
        ...resolveRenewalThresholdPolicy(process.env),
      });
      return res.json(result);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps upcoming renewals list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list upcoming renewals",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/profiles",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  authorize("certops.renewal_profile.manage"),
  async (req, res) => {
    try {
      const profile = await createAdcsRenewalProfile({
        workspaceId: req.workspace.id,
        body: req.body,
        actorUserId: req.user?.id || null,
      });
      return res.status(201).json(profile);
    } catch (err) {
      if (err?.code === "CERTOPS_PROFILE_ISSUER_NOT_FOUND") {
        return res.status(404).json({ error: err.message, code: err.code });
      }
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;
      logger.error("CertOps renewal profile create failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to create renewal profile",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/profiles/:profileId",
  getApiLimiter(),
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.profileId || ""))) {
      return res.status(404).json({
        error: "Renewal profile not found",
        code: CERTOPS_PROFILE_NOT_FOUND,
      });
    }
    try {
      const profile = await getRenewalProfile({
        workspaceId: req.workspace.id,
        profileId: req.params.profileId,
      });
      return res.json(profile);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps renewal profile fetch failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to fetch renewal profile",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.patch(
  "/api/v1/workspaces/:id/certops/profiles/:profileId",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  // A session user specifically: a profile edit is an attributable human
  // decision, so internal worker credentials must not reach it.
  requireCertOpsSessionUser,
  authorize("certops.renewal_profile.manage"),
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.profileId || ""))) {
      return res.status(404).json({
        error: "Renewal profile not found",
        code: CERTOPS_PROFILE_NOT_FOUND,
      });
    }
    try {
      const profile = await updateRenewalProfile({
        workspaceId: req.workspace.id,
        profileId: req.params.profileId,
        autoRenewEnabled: req.body?.autoRenewEnabled,
        renewBeforeDays: req.body?.renewBeforeDays,
        renewalProfile: req.body?.renewalProfile,
        description: req.body?.description,
        issuerId: req.body?.issuerId,
        actorUserId: req.user?.id || null,
      });
      return res.json(profile);
    } catch (err) {
      // Mapped here rather than in handleCertOpsError: these two codes already
      // have an established 400 meaning on the job-creation routes ("this
      // certificate's stored profile is unusable"), and on this route they mean
      // something different ("the patch you sent would produce an unusable
      // profile"). Keeping the mapping local avoids changing the existing
      // contract for every other caller.
      if (err?.code === "CERTOPS_PROFILE_ISSUER_NOT_FOUND") {
        return res.status(404).json({ error: err.message, code: err.code });
      }
      if (
        err?.code === CERTOPS_RENEWAL_PROFILE_INVALID ||
        err?.code === CERTOPS_RENEWAL_PROFILE_INCOMPLETE
      ) {
        return res.status(422).json({
          error: err.message,
          code: err.code,
        });
      }

      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps renewal profile update failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to update renewal profile",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

const OBSERVATION_HISTORY_STATUSES = [
  "good",
  "revoked",
  "issuer_revoked",
  "unknown",
  "not_configured",
  "disabled",
  "invalid_observation",
  "unavailable",
];

function normalizeObservationHistoryTimestamp(value) {
  if (value === undefined) return undefined;
  if (typeof value !== "string") return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(?:Z|[+-](\d{2}):(\d{2}))$/.exec(value);
  if (!match) return null;
  const [year, month, day, hour, minute, second, zoneHour, zoneMinute] = match.slice(1).map(Number);
  const days = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const timestamp = Date.parse(value);
  if (
    year < 100 || month < 1 || month > 12 || day < 1 || day > days ||
    hour > 23 || minute > 59 || second > 59 || zoneHour > 23 || zoneMinute > 59 ||
    !Number.isFinite(timestamp)
  ) {
    return null;
  }
  // Use UTC bounds so PostgreSQL does not need to parse the supplied offset.
  const utc = new Date(timestamp).toISOString();
  return utc.length === 24 ? utc : null;
}

function createObservationHistoryHandler({
  certificateReader = getManagedCertificate,
  evidenceReader = listCertificateEvidence,
} = {}) {
  return async (req, res) => {
    const { certId } = req.params;
    if (!UUID_PATTERN.test(String(certId || ""))) {
      return res.status(404).json({
        error: "Certificate not found",
        code: "CERTOPS_CERTIFICATE_NOT_FOUND",
      });
    }
    try {
      const certificate = await certificateReader({ workspaceId: req.workspace.id, certId });
      if (!certificate) {
        return res.status(404).json({
          error: "Certificate not found",
          code: "CERTOPS_CERTIFICATE_NOT_FOUND",
        });
      }
      const query = req.query;
      if (
        query.fingerprint &&
        String(query.fingerprint).toLowerCase() !== String(certificate.fingerprintSha256 || "").toLowerCase()
      ) {
        return res.status(409).json({
          error: "Certificate changed. Reload its details.",
          code: "CERTOPS_CERTIFICATE_CHANGED",
        });
      }
      const includeTopology =
        req.isWorkerCall || hasAtLeastRole(req.authz?.workspaceRole, "workspace_manager");
      if (query.location !== undefined && !includeTopology) {
        return res.status(403).json({
          error: "Insufficient permissions for observation filter",
          code: "FORBIDDEN",
        });
      }
      if (!includeTopology && (query.sortBy === "source" || query.sortBy === "location")) {
        return res.status(403).json({
          error: "Insufficient permissions for observation sort",
          code: "FORBIDDEN",
        });
      }
      const since = normalizeObservationHistoryTimestamp(query.since);
      const until = normalizeObservationHistoryTimestamp(query.until);
      if (
        (query.revocationStatus !== undefined && !OBSERVATION_HISTORY_STATUSES.includes(query.revocationStatus)) ||
        (query.location !== undefined &&
          (typeof query.location !== "string" || !query.location.trim() || query.location.length > 256)) ||
        since === null || until === null || (since && until && since > until)
      ) {
        return res.status(400).json({
          error: "Invalid observation history query",
          code: CERTOPS_EVIDENCE_INVALID,
        });
      }
      const result = await evidenceReader({
        workspaceId: req.workspace.id,
        subjectType: "managed_certificate",
        subjectId: certId,
        observationsOnly: true,
        currentCertificateFingerprintOnly: true,
        expectedFingerprint: certificate.fingerprintSha256,
        limit: query.limit,
        offset: query.offset,
        sortBy: query.sortBy,
        sortDirection: query.sortDirection,
        revocationStatus: query.revocationStatus,
        location: query.location?.trim(),
        since,
        until,
      });
      return res.json({
        items: result.items.map((item) => observationHistoryItem(item, includeTopology)),
        pagination: result.pagination,
      });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;
      logger.error("CertOps certificate observations list failed", {
        code: err.code || null,
        workspaceId: req.workspace?.id,
      });
      return res.status(500).json({
        error: "Failed to list certificate observations",
        code: "INTERNAL_ERROR",
      });
    }
  };
}

router.get(
  "/api/v1/workspaces/:id/certops/certificates/:certId/observations",
  getApiLimiter(),
  requireCertOpsEnabled,
  createObservationHistoryHandler(),
);

router.get(
  "/api/v1/workspaces/:id/certops/certificates/:certId/instances",
  getApiLimiter(),
  requireCertOpsEnabled,
  // Path id plus pagination; no secrets in the query string.
  // codeql[js/sensitive-get-query]
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.certId || ""))) {
      return res.status(404).json({
        error: "Certificate not found",
        code: "CERTOPS_CERTIFICATE_NOT_FOUND",
      });
    }

    try {
      const result = await listCertificateInstances({
        workspaceId: req.workspace.id,
        certId: req.params.certId,
        // Pagination only.
        // codeql[js/sensitive-get-query]
        limit: req.query.limit,
        // codeql[js/sensitive-get-query]
        offset: req.query.offset,
      });

      if (!result) {
        return res.status(404).json({
          error: "Certificate not found",
          code: "CERTOPS_CERTIFICATE_NOT_FOUND",
        });
      }

      return res.json({
        ...result,
        items: viewer.forRole(req, await withInstanceAgentConnectivity({
          workspaceId: req.workspace.id,
          items: result.items,
        }), viewer.instanceForViewer),
      });
    } catch (err) {
      logger.error("CertOps certificate instances list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        certId: req.params?.certId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list certificate instances",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/certificates/:certId/retire",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  retireCertificateHandler,
);

router.get(
  "/api/v1/workspaces/:id/certops/instances",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    try {
      const result = await listWorkspaceCertificateInstances({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
      });
      return res.json({
        ...result,
        items: viewer.forRole(req, await withInstanceAgentConnectivity({
          workspaceId: req.workspace.id,
          items: result.items,
        }), viewer.instanceForViewer),
      });
    } catch (err) {
      logger.error("CertOps certificate instances list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list certificate instances",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/targets",
  getApiLimiter(),
  requireCertOpsEnabled,
  async (req, res) => {
    try {
      const result = await listCertificateTargets({
        workspaceId: req.workspace.id,
        limit: req.query.limit,
        offset: req.query.offset,
      });
      return res.json({
        ...result,
        items: viewer.forRole(req, result.items, viewer.targetForViewer),
      });
    } catch (err) {
      logger.error("CertOps certificate targets list failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to list certificate targets",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.get(
  "/api/v1/workspaces/:id/certops/certificates/:certId",
  getApiLimiter(),
  requireCertOpsEnabled,
  // Certificate id is a path parameter, not a secret query string.
  // codeql[js/sensitive-get-query]
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.certId || ""))) {
      return res.status(404).json({
        error: "Certificate not found",
        code: "CERTOPS_CERTIFICATE_NOT_FOUND",
      });
    }

    try {
      const certificate = await getManagedCertificate({
        workspaceId: req.workspace.id,
        certId: req.params.certId,
      });

      if (!certificate) {
        return res.status(404).json({
          error: "Certificate not found",
          code: "CERTOPS_CERTIFICATE_NOT_FOUND",
        });
      }

      const [enriched] = await withRenewalState({
        workspaceId: req.workspace.id,
        certificates: [certificate],
        includePreflight: true,
      });
      return res.json({
        certificate: viewer.forRole(req, enriched || certificate, viewer.certificateForViewer),
      });
    } catch (err) {
      logger.error("CertOps certificate detail failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        certId: req.params?.certId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to load certificate",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/certificates/:certId/renewal-setup",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  // Same posture as manual job creation: this creates a renew job (and, on a
  // real run, an adoption intent), so it needs the write role and the
  // workspace-active gate. A session user specifically, because arming
  // automatic renewal is an attributable human decision and the audit row
  // names an actor: the role check alone would let internal worker
  // credentials through.
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  requireWorkspaceCertOpsActive,
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.certId || ""))) {
      return res.status(404).json({
        error: "Certificate not found",
        code: "CERTOPS_CERTIFICATE_NOT_FOUND",
      });
    }
    try {
      const dryRun = req.body?.dryRun === true;
      const { job } = await createManualCertificateJob({
        workspaceId: req.workspace.id,
        jobCreator: renewalSetupJobCreator({
          certificateId: req.params.certId,
        }),
        // A resumable dry_run job rather than a payload checkbox. The
        // jobCreator only enqueues the adoption intent for a real run, so a
        // preflight arms nothing even when the job itself succeeds.
        ...(dryRun ? { mode: "dry_run" } : {}),
        payload: req.body?.payload,
        assignedAgentId: req.body?.assignedAgentId,
        idempotencyKey: req.body?.idempotencyKey,
        requiresApproval: req.body?.requiresApproval === true,
        ...(soloConfirmationFromSession(req) ? { soloConfirm: true } : {}),
        requestedByUserId: req.user?.id || null,
        actorUserId: req.user?.id || null,
        subjectUserId: req.user?.id || null,
      });
      return res
        .status(201)
        .json({ job: redactClaimIdForNonAdmins(req, jobDetail(job, req.authz?.workspaceRole)) });
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps renewal setup failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        certId: req.params?.certId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to set up automatic renewal",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/renewal-setup-intents/:outboxId/retry",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  // Session-user, like approve/reject: this decides the fate of a parked
  // outbox row, not agent-claimed work, so the workspace-active gate is
  // deliberately absent, matching the approval routes' reasoning.
  requireCertOpsSessionUser,
  requireCertOpsWriteRole,
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.outboxId || ""))) {
      return res.status(404).json({
        error: "Outbox event not found",
        code: CERTOPS_OUTBOX_EVENT_NOT_FOUND,
      });
    }
    try {
      const result = await retryRenewalSetupIntent({
        workspaceId: req.workspace.id,
        outboxId: req.params.outboxId,
      });
      return res.json(result);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps renewal setup retry failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        outboxId: req.params?.outboxId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to retry automatic renewal setup",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

// Detach: unlink the certificate from its renewal profile without deleting the
// profile row, since one profile can cover several certificates. Same gate as
// the profile PATCH (session user, certops.renewal_profile.manage): both change
// what an agent will run on a host, and neither is agent-claimed work, so the
// workspace-active gate that blocks new job creation does not apply here.
router.delete(
  "/api/v1/workspaces/:id/certops/certificates/:certId/profile",
  getApiLimiter(),
  requireCertOpsEnabled,
  requireCertOpsSessionUser,
  authorize("certops.renewal_profile.manage"),
  async (req, res) => {
    if (!UUID_PATTERN.test(String(req.params.certId || ""))) {
      return res.status(404).json({
        error: "Certificate not found",
        code: "CERTOPS_CERTIFICATE_NOT_FOUND",
      });
    }
    try {
      const result = await detachRenewalProfile({
        workspaceId: req.workspace.id,
        certificateId: req.params.certId,
        actorUserId: req.user?.id || null,
      });
      return res.json(result);
    } catch (err) {
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;

      logger.error("CertOps renewal profile detach failed", {
        error: err.message,
        code: err.code || null,
        workspaceId: req.workspace?.id,
        certId: req.params?.certId,
        userId: req.user?.id,
      });
      return res.status(500).json({
        error: "Failed to detach renewal profile",
        code: "INTERNAL_ERROR",
      });
    }
  },
);

router.post(
  "/api/v1/workspaces/:id/certops/imports",
  getApiLimiter(),
  rejectKeyMaterial,
  requireCertOpsEnabled,
  requireCertOpsWriteRole,
  (req, res) => importCertificatesHandler(req, res, "import", 202),
);

function csrRoute(work) {
  return async (req, res) => {
    try {
      const result = await work(req);
      return res.status(result?.statusCode || 200).json(result?.body ?? result);
    } catch (err) {
      if (err?.status && err?.code) {
        return res.status(err.status).json({ error: err.message, code: err.code });
      }
      if (err?.statusCode && /^CERTOPS_(MATERIAL|DISTRIBUTION|BINDING|ROLLOUT|DEPLOYMENT|PUBLICATION|CONSUMER|LIFECYCLE|RETIREMENT|RECONCILIATION)_/.test(err.code || "")) {
        return res.status(err.statusCode).json({ error:err.code,code:err.code });
      }
      const handled = handleCertOpsError(res, err);
      if (handled) return handled;
      logger.error("CertOps CSR workflow failed", {
        code: err.code || null,
        error_name: err.name || null,
        workspaceId: req.workspace?.id,
        userId: req.user?.id,
      });
      return res.status(500).json({ error: "CSR workflow failed", code: "INTERNAL_ERROR" });
    }
  };
}

const csrReadGuards = [getApiLimiter(), requireCertOpsEnabled, requireCertOpsWriteRole];
const csrWriteGuards = [getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsWriteRole];

router.get(
  "/api/v1/workspaces/:id/certops/csrs",
  ...csrReadGuards,
  csrRoute((req) => listCsrWorkflows({ workspaceId: req.workspace.id, limit: req.query.limit, offset: req.query.offset })),
);
router.post(
  "/api/v1/workspaces/:id/certops/csrs",
  ...csrWriteGuards,
  csrRoute(async (req) => ({ statusCode: 201, body: await createCsrWorkflow({
    workspaceId: req.workspace.id,
    actorUserId: req.user?.id,
    csrPem: req.body?.csrPem,
    targetId: req.body?.targetId,
    target: req.body?.target,
    existingCertificateId: req.body?.existingCertificateId,
  }) })),
);
router.get(
  "/api/v1/workspaces/:id/certops/csrs/:csrId",
  ...csrReadGuards,
  csrRoute((req) => getCsrWorkflow({ workspaceId: req.workspace.id, workflowId: req.params.csrId })),
);
router.post(
  "/api/v1/workspaces/:id/certops/csrs/:csrId/signed-certificate",
  ...csrWriteGuards,
  csrRoute((req) => importSignedCertificate({
    workspaceId: req.workspace.id, workflowId: req.params.csrId,
    actorUserId: req.user?.id, certificatePem: req.body?.certificatePem,
  })),
);
router.post(
  "/api/v1/workspaces/:id/certops/csrs/:csrId/acknowledge-names",
  ...csrWriteGuards,
  csrRoute((req) => acknowledgeCsrNames({
    workspaceId: req.workspace.id, workflowId: req.params.csrId, actorUserId: req.user?.id,
  })),
);
router.post(
  "/api/v1/workspaces/:id/certops/csrs/:csrId/confirm-installation",
  ...csrWriteGuards,
  csrRoute((req) => confirmCsrInstallation({
    workspaceId: req.workspace.id, workflowId: req.params.csrId, actorUserId: req.user?.id,
  })),
);
router.post(
  "/api/v1/workspaces/:id/certops/csrs/:csrId/cancel",
  ...csrWriteGuards,
  csrRoute((req) => cancelCsrWorkflow({
    workspaceId: req.workspace.id, workflowId: req.params.csrId, actorUserId: req.user?.id,
  })),
);

const distribution = require("../services/certops/distributionOperations");
const materialDistribution = require("../services/certops/materialDistribution");
router.post("/api/v1/workspaces/:id/certops/certificates/:certId/renewal-profile/repair",
  getApiLimiter(), rejectKeyMaterial, requireCertOpsEnabled, requireCertOpsSessionUser,
  authorize("certops.renewal_profile.manage"), requireWorkspaceCertOpsActive,
  csrRoute((req) => {
    if (req.body && (typeof req.body !== "object" || Array.isArray(req.body) || Object.keys(req.body).length)) {
      return { statusCode: 422, body: { error: "Repair accepts no execution settings", code: "CERTOPS_PUBLICATION_REPAIR_INPUT_INVALID" } };
    }
    if (!UUID_PATTERN.test(String(req.params.certId || ""))) {
      return { statusCode: 404, body: { error: "Certificate not found", code: "CERTOPS_CERTIFICATE_NOT_FOUND" } };
    }
    return require("../services/certops/publicationRenewalRepair").repairPublicationRenewalProfile({
      workspaceId: req.workspace.id, certificateId: req.params.certId, actorUserId: req.user.id,
    });
  }));
// Distribution authorization is an attributable human decision. Internal
// workers expand approved intents through the outbox, never these mutations.
const distributionWriteGuards = [...csrWriteGuards, requireCertOpsSessionUser];
router.get("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/policy", ...csrReadGuards,
  csrRoute(async req=>{
    const groupId=materialDistribution.normalizeDistributionId(req.params.groupId);
    const group=(await pool.query(`SELECT id FROM certops_distribution_groups WHERE workspace_id=$1 AND id=$2`,[req.workspace.id,groupId])).rows[0];
    if(!group) return {statusCode:404,body:{code:"CERTOPS_DISTRIBUTION_NOT_FOUND",error:"Distribution group not found"}};
    const lifecycle=require("../services/certops/distributionLifecycle");
    return {policy:await lifecycle.loadPolicy(pool,req.workspace.id,groupId),defaults:lifecycle.DEFAULT_POLICY};
  }));
router.get("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/management", ...csrReadGuards,
  csrRoute(req=>require("../services/certops/distributionAdministration").overview({workspaceId:req.workspace.id,groupId:req.params.groupId})));
router.get("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/preflight", ...csrReadGuards,
  csrRoute(req=>require("../services/certops/distributionAdministration").preflight({workspaceId:req.workspace.id,groupId:req.params.groupId,materialVersionId:req.query.materialVersionId})));
router.get("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/retention", ...csrReadGuards,
  csrRoute(req=>require("../services/certops/distributionAdministration").retentionPreview({workspaceId:req.workspace.id,groupId:req.params.groupId})));
router.post("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/cleanups", ...distributionWriteGuards,
  authorize("certops.distribution.cleanup"),requireWorkspaceCertOpsActive,
  csrRoute(req=>{const { soloConfirm: _soloConfirm, ...cleanupRequest } = req.body || {};
    materialDistribution.validateDistributionContract("cleanupRequest",cleanupRequest);
    return require("../services/certops/materialCleanup").requestCleanup({workspaceId:req.workspace.id,groupId:req.params.groupId,
      materialVersionId:cleanupRequest.materialVersionId,expectedRevision:cleanupRequest.expectedRevision,
      reauthorize:cleanupRequest.reauthorize===true,actorUserId:req.user.id,soloConfirm:soloConfirmationFromSession(req)});}));
router.put("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/policy", ...distributionWriteGuards,requireWorkspaceCertOpsActive,
  csrRoute(req=>require("../services/certops/distributionLifecycle").putPolicy({workspaceId:req.workspace.id,groupId:req.params.groupId,
    policy:req.body?.policy,expectedRevision:req.body?.expectedRevision,actorUserId:req.user.id,
    soloConfirm:soloConfirmationFromSession(req),expectedBindings:req.body?.expectedBindings})));
router.put("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/consumers/:bindingId/activation-policy", ...distributionWriteGuards,requireWorkspaceCertOpsActive,
  csrRoute(req=>require("../services/certops/distributionMaintenance").putConsumerPolicy({workspaceId:req.workspace.id,groupId:req.params.groupId,
    bindingId:req.params.bindingId,policy:req.body?.policy,expectedAuthorizationRevision:req.body?.expectedAuthorizationRevision,actorUserId:req.user.id})));
router.post("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/consumers/:bindingId/emergency", ...distributionWriteGuards,
  authorize("certops.distribution.emergency"),requireWorkspaceCertOpsActive,
  csrRoute(req=>require("../services/certops/distributionMaintenance").putConsumerPolicy({workspaceId:req.workspace.id,groupId:req.params.groupId,
    bindingId:req.params.bindingId,policy:req.body?.policy,expectedAuthorizationRevision:req.body?.expectedAuthorizationRevision,actorUserId:req.user.id,emergency:true})));
router.post("/api/v1/workspaces/:id/certops/distribution-jobs/:jobId/retry", ...distributionWriteGuards,
  requireWorkspaceCertOpsActive,
  csrRoute((req) => distribution.retryDistributionJob({ workspaceId:req.workspace.id,jobId:req.params.jobId,actorUserId:req.user?.id })));
router.post("/api/v1/workspaces/:id/certops/distribution-jobs/:jobId/reconciliation", ...distributionWriteGuards,
  requireWorkspaceCertOpsActive,
  csrRoute(async req=>({job:await require("../services/certops/materialReconciliation").requestReconciliation({workspaceId:req.workspace.id,
    jobId:req.params.jobId,actorUserId:req.user?.id,soloConfirm:soloConfirmationFromSession(req)})})));
router.get("/api/v1/workspaces/:id/certops/distribution-groups", ...csrReadGuards,
  csrRoute((req) => require("../services/certops/distributionRead").listDistributionGroups({ client:pool,workspaceId:req.workspace.id,query:req.query })));
router.get("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/consumers", ...csrReadGuards,
  csrRoute(async (req) => {
    const evaluated_at = new Date().toISOString();
    return { evaluated_at, consumers: await materialDistribution.consumerMatrix({ client:pool,workspaceId:req.workspace.id,groupId:req.params.groupId }) };
  }));
router.get("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/versions", ...csrReadGuards,
  csrRoute(async (req) => ({ versions: (await pool.query(`SELECT id,workspace_id,group_id,management_period_id,
    publishing_job_id,profile_revision,state,certificate_identity_id,
    COALESCE(to_jsonb(provider_version_ref),to_jsonb(provider_version)) AS provider_version,
    fingerprint_sha256,valid_to,published_at,created_at,allocation_released_at,allocation_release_reason
    FROM certops_material_versions WHERE workspace_id=$1 AND group_id=$2 ORDER BY created_at DESC LIMIT 1000`,[req.workspace.id,materialDistribution.normalizeDistributionId(req.params.groupId)])).rows })));
router.put("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/consumers/:bindingId", ...distributionWriteGuards,
  requireWorkspaceCertOpsActive,
  csrRoute((req) => distribution.putBinding({ workspaceId:req.workspace.id,groupId:req.params.groupId,
    bindingId:req.params.bindingId,binding:req.body,actorUserId:req.user?.id })));
router.post("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/rollouts", ...distributionWriteGuards,
  requireWorkspaceCertOpsActive,
  csrRoute(async (req) => ({ statusCode:201,body:await distribution.requestRollout({ workspaceId:req.workspace.id,
    groupId:req.params.groupId,materialVersionId:req.body?.materialVersionId,maxParallel:req.body?.maxParallel,verificationOnly:req.body?.verificationOnly,requiresApproval:req.body?.requiresApproval,
    actorUserId:req.user?.id,idempotencyKey:req.get("Idempotency-Key"),
    soloConfirm:soloConfirmationFromSession(req),expectedBindings:req.body?.expectedBindings }) })));
router.post("/api/v1/workspaces/:id/certops/distribution-groups/:groupId/rollouts/:rolloutId/state", ...distributionWriteGuards,
  (req, res, next) => req.body?.state === "deploying" ? requireWorkspaceCertOpsActive(req, res, next) : next(),
  csrRoute((req) => distribution.setRolloutState({ workspaceId:req.workspace.id,groupId:req.params.groupId,
    rolloutId:req.params.rolloutId,state:req.body?.state,actorUserId:req.user?.id })));

module.exports = router;
module.exports._test = {
  createObservationHistoryHandler,
  createManualCertificateJobHandler,
  createAgentJobLogReadHandler,
  bulkRenewCertificatesHandler,
  bulkRenewItemIdempotencyKey,
  createControllerProvisionIntentHandler,
  deriveCertificateRenewalState,
  parseBulkRenewRequest,
  requireCertOpsSessionUser,
  handleCertOpsError,
  withRenewalState,
  withInstanceAgentConnectivity,
  loadRenewalSetupIntents,
  projectRenewalSetupState,
  apiTokenMetadata,
  jobSummary,
  jobDetail,
  redactClaimIdForNonAdmins,
  jobLogEntry,
};
