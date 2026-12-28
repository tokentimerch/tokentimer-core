"use strict";

/**
 * TokenTimer Agent - execution-plane entry.
 *
 * Structural scope note (.github/maintainers/certops/CONTEXT.md): this package is the
 * execution plane, the only component that touches private keys. It holds
 * keys on the host it runs on; TokenTimer's control plane never receives or
 * stores them. Every module here must stay safe to run against an untrusted
 * or compromised control plane (agent-local policy wins, ADR-0002).
 *
 * Bootstrap scope (current): this file wires the landed modules together
 * into a runnable outbound-only process:
 *   - config: config.json + secure credential storage (src/config)
 *   - policy: agent-local allowlist engine, default-deny (src/policy)
 *   - protocol: register/heartbeat/claim/result/evidence client (src/protocol)
 *   - evidence: schema-safe evidence construction + final key-material scan
 *     (src/evidence)
 *   - discovery: observe-only filesystem certificate inventory, reported as
 *     certificate.observed evidence (src/discovery)
 *
 * signed-job dispatch (current, opt-in via config.execution.enabled):
 * jobs claimed from the control plane run through the full trust chain
 * before any execution: Ed25519 signature verification against the pinned
 * signing key (src/signing) -> replay-cache check (src/replay) -> clock
 * window check with drift compensation (src/clock) -> agent-local policy
 * (src/policy) -> replay consume -> execute. Execution modules: src/keys,
 * src/acme, src/deploy, src/reload, src/verify.
 *
 * When execution is NOT enabled (config.execution absent or enabled:false),
 * the agent runs observe-only: register, heartbeat, and filesystem discovery
 * remain fully active, but the agent advertises zero executable/mutating
 * actions and never polls the claim endpoint. Claiming production jobs while
 * unable to execute them previously stranded leases (blocked reports lacked
 * claimId/nonce). handleClaimedJob still treats an unexpected claim as
 * "blocked"/"rejected" defense-in-depth if one ever arrives.
 *
 * Known base-payload deviations (job-payload.schema.json / signed-job contract;
 * documented for the control-plane backend contract):
 *   - No sans / domains list => the CSR CN and ACME -d domain(s) come from
 *     job.target.reference as a single-name fallback. When job.sans (or
 *     renewalProfile.sanPolicy.sans) is present, the agent uses the full
 *     approved SAN list for CSR + ACME + post-issuance validation.
 *   - No keyAlgorithm/keySize => renew uses the keys module default (ec-p256).
 *     When both are present they map onto generateKeyPairToFile algorithm ids
 *     (rsa-NNNN / ec-pNNN); unrecognized combinations fail the job (no silent remap).
 *   - No keyRotation flag => renew reuses an existing key at
 *     <keysDir>/<certificateId>.key.pem and generates one only when absent;
 *     keyRotated reports whether a new key was generated. A truthy
 *     job.keyRotation (forward-compatible) forces regeneration.
 *   - No certPath / deploymentTargets => job.certPath is honored when present;
 *     otherwise target.reference is used as the deploy destination when it is
 *     an absolute path. When job.deploymentTargets is a non-empty array, the
 *     agent deploys (reload/verify) once per target; any target failure fails
 *     the job (all-or-nothing), with per-target evidence. Neither present =>
 *     renew deploys nowhere it can name, so the job fails with a clear message.
 *   - No preferredChain / eabRef / accountRef => ACME uses CA defaults and no
 *     External Account Binding. When eabRef (or accountRef) is set, the agent
 *     resolves {eabKid,eabHmacKey} from local config.acmeAccounts only.
 *   - "deploy" jobs need certificatePem from the control plane; the base
 *     payload has no such field, so deploy without it reports "blocked"
 *     (awaiting the deploy job-type contract).
 *   - "revoke" execution is out of scope for this agent build => always "blocked".
 *   - Wildcard policy (sanPolicy.allowWildcards) is enforced at profile
 *     validation on the control plane; the agent does not re-check it unless
 *     the nested renewalProfile happens to carry allowWildcards (best-effort).
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const tls = require("node:tls");
const crypto = require("node:crypto");

const {
  resolveConfigDir,
  loadAgentConfig,
  writeSigningKeyPin,
  readSigningKeyPin,
  readCredential,
  persistRegistration,
  recoverPendingRegistration,
  ensureRegistrationId,
  clearRegistrationId,
  readCaBundle,
  createSequenceAllocator,
  deleteBootstrapEnvFile,
  listConfiguredDnsProviderIds,
  resolveAcmeAccountCredentials,
  DEFAULT_REQUIRE_SIGNED_AGENT_ID,
} = require("./config");
const { loadPolicyConfig, createPolicyEngine } = require("./policy");
const { isWindows, clearWindowsServiceBootstrapToken } = require("./platform");
const { filterQualifiedCapabilities, filterRuntimeQualifiedCapabilities } = require("./capabilities");
const {
  createProtocolClient,
  createCaAwareFetch,
  startPollLoop,
  validateRegistrationResponse,
  readClaimLogStream,
} = require("./protocol");
const {
  createJobLogSession,
  withJobConsole,
  mirrorToJobConsole,
  closeInBackground,
  drainJobLogSessions,
} = require("./job-log-stream");
const {
  buildPolicyRejectionEvidence,
  buildEvidenceItem,
  buildEvidenceBody,
  assertEvidencePayloadSafe,
} = require("./evidence");
const { discoverCertificates } = require("./discovery");
const { collectWindowsDiscoveryObservations } = require("./discovery/windows");
const { readStableAbsenceSnapshot, provesWildcardAbsent } = require("./discovery/iis-absence-proof");
const { enrichObservedItems, createScanChecker } = require("./revocation/observation");
const {
  validateClaimedJob,
  hasReportableJobId,
} = require("./claimed-job");
const { defaultAgentLogger } = require("./logging");
const { createStoreAcceptanceSource } = require("./store-acceptance-source");
const { verifyJobEnvelope, checkJobTimeWindow, checkAgentIdBinding, AGENT_ID_BINDING_CAPABILITY, AGENT_ID_BINDING_REJECTION_REASONS } = require("./signing");
const { createReplayCache } = require("./replay");
const { createClockOffsetEstimator } = require("./clock");
const { checkNtpSynced } = require("./ntp");
const { generateKeyPairToFile, discardStagedKey, generateCsr } = require("./keys");
const { ADMISSION_DENIED, createOperationAdmission, guardNativeExec, takeAdmissionBinding } = require("./observation-admission");
const OBSERVED_STORE_ACTIONS = new Set(["noop", "adcs-preflight", "adcs-installation-proof", "renew", "continue-enrollment"]);
const {
  resolveJobIssuerKind,
  assertIssuanceOutcome,
  createAcmeIssuer,
  webrootRefusal,
} = require("./issuers");
const { HTTP01_CAPABILITY, findChallengeProblem, hasUsableWebroot, selectWebroot } = require("./acme/http01-job");
const { createAdcsWindowsIisExecutors } = require("./adcs-windows-iis");
const { executeAdcsPreflight } = require("./issuers/adcs-preflight");
const {
  deployCertificate,
  deployCertificateAndKey,
  resolveAgentCustodyKey,
  restoreCustodyKey,
  discardDeployBackups,
  removeDeployedArtifacts,
  getDeployMetrics,
} = require("./deploy");
const { durabilityMetadataEntries } = require("./platform/durability.js");
const {
  markSideEffectReached,
  recordWindowsCngContainer,
  markWindowsCngContainerReconciled,
  scanUnresolvedJournalEntries,
  hasUnresolvedJournalForJob,
  clearJournalOnTerminal,
  formatUnresolvedJournalReport,
} = require("./job-journal");
const { reloadService } = require("./reload");
const {
  resolveCheckSite,
  verifyDeployedCertificate,
  computeCertificateFingerprint,
  describeDeployedCertificate,
  validateCertificateForDeploy,
  splitCertificatePems,
} = require("./verify");
const {
  enqueueOutboxEntry,
  transmitOutboxEntry,
  acknowledgeOutboxEntry,
  drainOutbox,
  pruneStaleOutboxEntries,
  pruneDeadLetterEntries,
  shouldRunPrunePass,
  notePrunePassFailed,
  createEvidenceBuffer,
} = require("./outbox");
const {
  generateCsrViaCng,
  acceptCertificateViaCng,
  mirrorAcceptedCertificateToStore,
  computeSha1ThumbprintFromPem,
  CERTREQ_ACCEPT_DEFAULT_STORE,
  acquireStoreLock,
  acquireEnrollmentLock,
  removePendingRequestEntries,
  removeAbandonedKeyContainer,
  removeCertificateAndKeyContainer,
  isAgentOwnedContainerName,
  buildContainerName,
  recordIssuedContainer,
  markIssuedContainerAccepted,
  readIssuedContainerRecord,
  removeIssuedContainerRecord,
} = require("./windows-cert-store");
const { deployIisBinding, resolveVerificationTarget, queryCurrentBinding } = require("./windows-iis");
const {
  createLedgerRow,
  readLedgerRow,
  resolveBoundReplacement,
  sweepLedger,
  normalizeThumbprint: normalizeRetentionThumbprint,
} = require("./windows-retention");
const { listMachineStoreCertificates, listHttpSysBindings, canonicalIisAddress } = require("./windows-discovery");
const { inspectMachineKeySurvivors } = require("./windows-key-survivors");
const {
  resolveTrustStorePrerequisites,
  distributeTrust,
  revokeTrust,
  trustStoreCommandRefForFamily,
  freshUpdateCommandArgvForRevoke,
} = require("./trust-store");

const { version: AGENT_VERSION } = require("../package.json");

/**
 * Maps a claimed job payload (packages/contracts/certops/job-payload.
 * schema.json shape) onto the policy engine's jobDescriptor vocabulary.
 *
 * The claimed-job validator checks the full frozen public job shape first.
 * Action-specific policy dimensions are required in public metadata and are
 * never silently omitted. Signed-dispatch execution fields are additionally
 * verified by the signing/replay/clock modules before any execution.
 *
 * @param {object} job claimed job payload
 * @returns {object} policy jobDescriptor
 */
function buildJobPolicyDescriptor(job) {
  return validateClaimedJob(job).policyDescriptor;
}

/**
 * Policy descriptor mapping for the signed-dispatch path. Signed jobs carry
 * execution fields (issuedAt/expiresAt/nonce/signature/commandRef/...) that
 * the frozen bootstrap job shape does not allow; their full field validation
 * happens inside verifyJobEnvelope (verifyJobSignature's findSignedFieldProblem
 * for v1, or the v2 envelope checks for v2) BEFORE this mapping runs, so only
 * the policy-dimension projection is done here.
 *
 * @param {object} job signature-verified claimed job payload
 * @returns {object} policy jobDescriptor
 */
const { withPublicationSession, executePinnedDeployment, reconcilePinnedDeployment, resolveBindingPolicy } = require("./material-store/lifecycle");
const { readProtectedFile, resolveStore, UUID: MATERIAL_UUID } = require("./material-store");
const {
  VALIDATE_DEPLOYMENT_DESTINATION,
  EXECUTE_DEPLOYMENT_DESTINATION,
  OBSERVE_DEPLOYMENT_DESTINATION,
  isDeploymentDestinationAction,
} = require("../vendor/contracts/deployment-destination.cjs");
const {
  isDeploymentDestinationValidationJob,
  isDeploymentDestinationExecutionJob,
  isDeploymentDestinationObservationJob,
  observeDeploymentDestination,
  preflightDeploymentDestinationExecution,
  registerDeploymentDestinations,
  validateDeploymentDestination,
} = require("./deployment-destinations");

function buildSignedJobPolicyDescriptor(job) {
  const descriptor = {};
  if (isDeploymentDestinationAction(job?.action)) {
    descriptor.targetSelector = job.action === OBSERVE_DEPLOYMENT_DESTINATION
      ? job.deploymentDestinationObservation?.destinationRef
      : job.deploymentDestination?.destinationRef;
  }
  if (job?.target?.reference !== undefined) {
    descriptor.targetSelector = job.target.reference;
  }
  for (const field of ["commandRef", "path", "caEndpoint", "dnsZone", "dnsProvider"]) {
    if (job?.[field] !== undefined) descriptor[field] = job[field];
  }
  // Any custody-shaped intent on a job maps onto the engine's single
  // unconditional key-export rejection flag. No job payload field is
  // expected to carry this today (the schema forbids custody fields), but
  // if a compromised control plane smuggled one in, this is the belt to
  // the schema's suspenders.
  if (
    job?.requestsKeyExport === true ||
    job?.exportPrivateKey === true ||
    job?.keyExport === true
  ) {
    descriptor.requestsKeyExport = true;
  }
  return descriptor;
}

function emitLog(log, message, details) {
  mirrorToJobConsole("error", message, details);
  if (typeof log === "function") {
    log(message, details);
    return;
  }
  defaultAgentLogger.error(message, details);
}

/**
 * Non-error progress logging for job claim/step-start/finish points.
 * Deliberately independent of the `log` callback threaded through the rest
 * of this file (which is wired for error/rejection reporting, including in
 * tests that assert on its calls): this always goes to defaultAgentLogger's
 * info sink (stdout by default), so enabling progress visibility can never
 * change error-path behavior or test expectations.
 *
 * @param {string} message
 * @param {object} [details]
 */
function emitInfo(message, details) {
  defaultAgentLogger.info(message, details);
  mirrorToJobConsole("info", message, details);
}

/**
 * One console line for the end of a claim. The shell shows the message
 * only, so status, enrollment state, and the error have to live in the text.
 */
function formatExecutionFinishLine(jobId, outcome) {
  const status =
    outcome && typeof outcome.status === "string" && outcome.status.length > 0
      ? outcome.status
      : "unknown";
  const parts = [`job ${jobId}: execution finished with status ${status}`];
  if (typeof outcome?.rejectionReason === "string" && outcome.rejectionReason.length > 0) {
    parts.push(`reason=${outcome.rejectionReason}`);
  }
  const enrollment = outcome?.enrollmentResult;
  if (enrollment && typeof enrollment.state === "string" && enrollment.state.length > 0) {
    parts.push(`enrollment=${enrollment.state}`);
  }
  if (enrollment && Number.isInteger(enrollment.requestId)) {
    parts.push(`requestId=${enrollment.requestId}`);
  }
  if (enrollment && typeof enrollment.caHresult === "string" && enrollment.caHresult.length > 0) {
    parts.push(`hresult=${enrollment.caHresult}`);
  }
  const preflight = outcome?.preflightResult;
  if (preflight?.templateCheck && typeof preflight.templateCheck.verdict === "string") {
    parts.push(`template=${preflight.templateCheck.verdict}`);
  }
  if (preflight?.caCheck && typeof preflight.caCheck.verdict === "string") {
    parts.push(`ca=${preflight.caCheck.verdict}`);
  }
  let line = parts.join(" ");
  const quiet = status === "succeeded" || status === "dry_run_complete";
  const detail =
    !quiet && typeof outcome?.errorMessage === "string"
      ? outcome.errorMessage.replace(/\s+/g, " ").trim()
      : "";
  if (detail) line = `${line}: ${detail}`;
  return line.length > 900 ? `${line.slice(0, 897)}...` : line;
}

function localAttemptId(jobId) {
  return `local-${jobId}-${Date.now()}`;
}

/**
 * Bound applied to errorMessage strings reported through reportResult so a
 * failing step can never flood the control plane (and pre-redacted module
 * excerpts stay small). The evidence module separately enforces its own
 * summary bounds.
 */
const EXECUTION_ERROR_MESSAGE_MAX_CHARS = 512;

/** ACME adapter kinds executeJob accepts from a job payload. */
const SUPPORTED_ACME_KINDS = ["certbot", "acme.sh"];

/** Scratch directory (under the agent state dir) for CNG certreq INF/CSR
 * artifacts (../windows-cert-store) and IIS-bind accept-certificate temp
 * files. Never holds private key material -- the CNG key never leaves the
 * store -- only public CSR/certificate bytes, briefly. */
const WINDOWS_CERT_STORE_WORK_DIR_NAME = "windows-cert-store-work";

/** Ledger directory (under the agent state dir) for ../windows-retention's
 * superseded-certificate rows, per decision 18. */
const WINDOWS_RETENTION_LEDGER_DIR_NAME = "windows-retention";

function isNonEmptyStringValue(value) {
  return typeof value === "string" && value.length > 0;
}

function isAdcsWindowsTarget(job) {
  return job?.keyMode === "os-store-managed" && ["windows-iis", "windows-cert-store"].includes(job?.target?.type);
}

function isStoreOnlyQualified(job, { windows = isWindows(), filter = filterRuntimeQualifiedCapabilities } = {}) {
  if (!windows || !["adcs", "acme"].includes(job?.issuerKind)) return false;
  const capability = `windows-store-only-${job.issuerKind}-v1`;
  return filter([capability]).includes(capability);
}

/**
 * Actions this agent build can actually execute (executeJob): "revoke" is
 * deliberately absent (always blocked in this build). distribute-trust/
 * revoke-trust are always included here (unlike the manifest-gated
 * capability strings above): the trust-store executor resolves per-host
 * prerequisites and rejects with already_absent/failureCategory at execute
 * time on unsupported hosts, so gating the claim itself would otherwise
 * leave every real host permanently unable to claim these jobs.
 */
const EXECUTABLE_JOB_ACTIONS = Object.freeze([
  "noop",
  "renew",
  "continue-enrollment",
  "deploy",
  "deploy-from-store",
  "reconcile-from-store",
  "cleanup-from-store",
  "reload",
  "distribute-trust",
  "revoke-trust",
  "adcs-preflight",
]);

/**
 * Named behaviours this agent build supports, declared at registration and
 * re-declared on every heartbeat (`heartbeatBody` now also
 * admits `declaredCapabilities`, see ADR-0002's addendum). Re-declaration on
 * heartbeat means an in-place binary upgrade advertises a newly-supported
 * capability without re-enrollment, which previously cost the agent its
 * identity and signing-key pin.
 *
 * This build's "verify" step already reports validation.passed evidence carrying
 * fingerprintSha256 and validTo for every ACME run (see runRenewal's verify tail
 * below), which is exactly what issuance reconciliation requires to promote a
 * provisioning certificate, so it is safe to declare unconditionally here rather
 * than gating it on execution.enabled: an observe-only agent never claims work
 * regardless (resolveClaimSupportedActions returns []), so the declaration
 * is inert until execution is actually turned on.
 *
 * windows-cert-store-v1 and iis-binding-v1 are platform-gated in addition to
 * the manifest gate below: this same cross-platform build binary runs on
 * both Linux and Windows, and a Linux process can never execute
 * certreq.exe/certutil.exe/netsh.exe, so those two strings are only ever
 * CANDIDATES when isWindows() is true for the running process. This is
 * evaluated once at module load (the platform of a running process does not
 * change), unlike the manifest gate immediately below, which additionally
 * requires real-host evidence per build before either string reaches
 * AGENT_DECLARED_CAPABILITIES even on a Windows host.
 */
/**
 * Whether this host's trust-store executor prerequisites resolve (see
 * ./trust-store's resolveTrustStorePrerequisites): Windows always;
 * Debian/RHEL-family Linux only if the trust-store directory/update-command
 * actually resolve. Evaluated once at module load (the host's filesystem/
 * PATH doesn't change mid-process).
 */
const AGENT_TRUST_STORE_PREREQUISITES = resolveTrustStorePrerequisites();

const ADCS_ENROLL_CAPABILITY = "adcs-enroll-v1";
const WINDOWS_OPENBAO_PUBLICATION_CAPABILITY = "windows-openbao-publication-v1";
const WINDOWS_OPENBAO_PUBLICATION_CAPABILITIES = [
  "material-store-openbao-kv2-v1",
  "certificate-publication-v1",
  WINDOWS_OPENBAO_PUBLICATION_CAPABILITY,
];
const WINDOWS_OPENBAO_PUBLICATION_QUALIFIED = isWindows() &&
  filterQualifiedCapabilities(WINDOWS_OPENBAO_PUBLICATION_CAPABILITIES).length === WINDOWS_OPENBAO_PUBLICATION_CAPABILITIES.length;
const WINDOWS_MATERIAL_STORE_CONNECTOR = "windows-material-store-only-v1";
const QUALIFIED_WINDOWS_MATERIAL_CONNECTORS = isWindows()
  ? filterRuntimeQualifiedCapabilities(["windows-material-iis-v1", WINDOWS_MATERIAL_STORE_CONNECTOR])
  : [];

function windowsMaterialRequirements(intent) {
  if (!isWindows()) return [];
  return intent?.connector === WINDOWS_MATERIAL_STORE_CONNECTOR
    ? [WINDOWS_MATERIAL_STORE_CONNECTOR, "windows-cert-store-v1"]
    : ["windows-material-iis-v1", "windows-cert-store-v1", "iis-binding-v1"];
}

const AGENT_CANDIDATE_CAPABILITIES = Object.freeze(
  isWindows()
    ? [
        "evidence-claim-binding-v1",
        "job-log-stream-v1",
        "windows-cert-store-v1",
        "iis-binding-v1",
        "iis-explicit-ip-v1",
        "trust-anchor-deploy-v1",
        ADCS_ENROLL_CAPABILITY,
        "windows-store-only-adcs-v1",
        "windows-store-only-acme-v1",
        "windows-store-iis-consumers-v1",
        "adcs-store-proof-only-v1",
      ]
    : AGENT_TRUST_STORE_PREREQUISITES.candidate
      ? ["evidence-claim-binding-v1", "job-log-stream-v1", "trust-anchor-deploy-v1", ...(process.platform === "linux" ? ["certbot-account-evidence-v1", "issuer-acme-revocation-v1", HTTP01_CAPABILITY] : [])]
      : ["evidence-claim-binding-v1", "job-log-stream-v1", ...(process.platform === "linux" ? ["certbot-account-evidence-v1", "issuer-acme-revocation-v1", HTTP01_CAPABILITY] : [])],
);

/**
 * Capabilities this build actually advertises, after the build-time
 * qualified-capabilities manifest gate (ADR-0012 decision 14; see
 * ./capabilities). evidence-claim-binding-v1 is not one of the
 * manifest-gated strings, so today this is identical to
 * AGENT_CANDIDATE_CAPABILITIES; the filter exists so that when a future
 * change adds windows-cert-store-v1, iis-binding-v1, or
 * trust-anchor-deploy-v1 to the candidate list, they pass through this
 * same gate rather than a new one being invented at that point.
 */
const AGENT_DECLARED_CAPABILITIES = filterRuntimeQualifiedCapabilities(
  [...AGENT_CANDIDATE_CAPABILITIES, ...(process.platform === "linux" ||
    QUALIFIED_WINDOWS_MATERIAL_CONNECTORS.length > 0 ? [
    "material-store-vault-kv2-v1", "material-store-openbao-kv2-v1", "material-store-azure-key-vault-v1",
    "deploy-from-store-v1",
    ...(process.platform === "linux" ? ["certificate-publication-v1"] : QUALIFIED_WINDOWS_MATERIAL_CONNECTORS),
    "maintenance-calendar-v1",
    ...(process.platform === "linux" ? ["material-consumer-staging-v1", "material-cleanup-vault-kv2-v1", "material-cleanup-openbao-kv2-v1"] : []),
  ] : []), ...(WINDOWS_OPENBAO_PUBLICATION_QUALIFIED ? [
    ...WINDOWS_OPENBAO_PUBLICATION_CAPABILITIES.filter((capability) =>
      QUALIFIED_WINDOWS_MATERIAL_CONNECTORS.length === 0 || capability !== "material-store-openbao-kv2-v1"),
  ] : [])],
);

const JOB_LOG_STREAM_CAPABILITY = "job-log-stream-v1";

function agentLogStreamEnabled(env = process.env) {
  return env.TT_AGENT_LOG_STREAM !== "off";
}

/**
 * ADR-0012 decision 3, step 4: agent-id-binding-v1 is advertised only from
 * the effective runtime value of requireSignedAgentId (already resolved
 * from env/config.json against the compiled-in default), never from the
 * compiled-in default directly. The flag now defaults to true but an
 * operator can override it back to false for a temporary rollback and must
 * see advertising stop/resume accordingly, with no rebuild either way. When
 * effective value is false, absence of agentId is still tolerated by the
 * compatibility decoder (see checkAgentIdBinding), so advertising then
 * would overclaim.
 *
 * job-log-stream-v1 follows the same rule for TT_AGENT_LOG_STREAM=off: the
 * agent must not advertise a stream it will refuse to open, or the control
 * plane opens a pending stream that later looks abandoned.
 *
 * acme-http01-webroot-v1 also needs a webroot that this host allows.
 */
function resolveDeclaredCapabilities(requireSignedAgentId, env = process.env, { webrootConfigured = false } = {}) {
  const base = AGENT_DECLARED_CAPABILITIES.filter(
    (capability) =>
      (capability !== JOB_LOG_STREAM_CAPABILITY || agentLogStreamEnabled(env)) &&
      (capability !== HTTP01_CAPABILITY || webrootConfigured),
  );
  return requireSignedAgentId
    ? Object.freeze([...base, AGENT_ID_BINDING_CAPABILITY])
    : Object.freeze([...base]);
}

/**
 * Claim scope in observe-only mode (execution disabled): empty. An
 * observe-only agent must never advertise mutating/executable actions and
 * must never poll claim; an empty list is the wire-level expression of
 * "no executable actions" if a claim call is ever made in error.
 */
const OBSERVE_ONLY_CLAIM_ACTIONS = Object.freeze([]);

/**
 * Actions advertised on claim polls. Observe-only agents return [].
 *
 * @param {object|null|undefined} executionContext
 * @returns {readonly string[]}
 */
function resolveClaimSupportedActions(executionContext) {
  if (executionContext !== null && executionContext !== undefined && executionContext.enabled === true) {
    const { deploymentDestinationRegistry: destinations } = executionContext;
    const canExecuteDestination = destinations?.hasWriters &&
      executionContext.execution?.dryRun === false &&
      destinations.hasProtectedState(executionContext.deploymentDestinationStateDir);
    const qualifiedActions = [];
    if (AGENT_DECLARED_CAPABILITIES.includes("adcs-store-proof-only-v1")) {
      qualifiedActions.push("adcs-installation-proof");
    }
    if (process.platform === "linux" && AGENT_DECLARED_CAPABILITIES.includes("issuer-acme-revocation-v1")) {
      qualifiedActions.push("revoke-from-issuer", "verify-issuer-revocation");
    }
    if (destinations?.hasValidators) qualifiedActions.push(VALIDATE_DEPLOYMENT_DESTINATION);
    if (canExecuteDestination) qualifiedActions.push(EXECUTE_DEPLOYMENT_DESTINATION);
    if (destinations?.hasObservers) qualifiedActions.push(OBSERVE_DEPLOYMENT_DESTINATION);
    return qualifiedActions.length ? Object.freeze([...EXECUTABLE_JOB_ACTIONS, ...qualifiedActions]) : EXECUTABLE_JOB_ACTIONS;
  }
  return OBSERVE_ONLY_CLAIM_ACTIONS;
}

/**
 * Whether this process should poll the jobs/claim endpoint. Observe-only
 * agents must not claim: discovery and heartbeat stay independent.
 *
 * @param {object|null|undefined} executionContext
 * @returns {boolean}
 */
function shouldPollForJobs(executionContext) {
  return executionContext !== null && executionContext !== undefined && executionContext.enabled === true;
}

/**
 * Exit code used when the control plane retires this agent. Paired with
 * RestartPreventExitStatus in scripts/tokentimer-agent.service so systemd
 * (Restart=on-failure/always) does not respawn a decommissioned agent into
 * a heartbeat 410 loop (ADR-0002 clean retirement).
 */
const AGENT_RETIRED_EXIT_CODE = 86;

/**
 * Resolves the authoritative job mode from a signed dispatch payload.
 * Per COORDINATION-B4: prefer top-level `job.mode`, then `job.payload.mode`,
 * default `"real"` when BOTH are omitted (dry-run is never an ambient
 * default for a job that never specified a mode at all).
 *
 * Fails CLOSED, not open, on a present-but-unrecognized value: only the
 * exact strings "real" and "dry_run" are ever treated as "real". Any other
 * non-empty string (a typo, a future mode this build predates, or a
 * malformed/tampered value) resolves to "dry_run" -- the no-side-effect
 * mode -- rather than silently defaulting to "real" and running live
 * ACME/DNS/deploy operations against a value nobody asked for. The agent
 * has no independent schema validation of the raw job body before this
 * runs, so this function is the last line of defense against exactly that
 * failure mode.
 *
 * @param {object} job
 * @returns {"real"|"dry_run"}
 */
function resolveJobMode(job) {
  const topLevel = job?.mode;
  const nested = job?.payload?.mode;
  const raw =
    typeof topLevel === "string" && topLevel.length > 0
      ? topLevel
      : typeof nested === "string" && nested.length > 0
        ? nested
        : null;
  if (raw === null) return "real";
  return raw === "real" ? "real" : "dry_run";
}

/**
 * Default assumed lease TTL when the control plane omits leaseExpiresAt
 * (mirrors apps/api/services/certops/leaseTiming.DEFAULT_JOB_LEASE_SECONDS).
 */
const DEFAULT_JOB_LEASE_MS = 900 * 1000;
/** Max consecutive transient renew failures before abort (subsequent renews). */
const MAX_LEASE_TRANSIENT_RETRIES = 3;
/** Base backoff between transient renew retries (ms). */
const LEASE_TRANSIENT_BACKOFF_MS = 200;
/**
 * Periodic lease heartbeat interval while a side-effecting stage runs.
 * ACME DEFAULT_TIMEOUT_MS is 10 minutes; default lease TTL is 15 minutes.
 * Stage-boundary renews alone are not enough if a single ACME/DNS stage
 * approaches the TTL with no mid-stage renew, hence a lightweight timer.
 */
const LEASE_HEARTBEAT_INTERVAL_MS = 60 * 1000;

/**
 * Max retries for a live verify probe that connects fine
 * but reports the *previous* certificate's fingerprint. `maybeReloadForJob`
 * returns as soon as `systemctl reload`/equivalent exits, which only
 * guarantees the reload was requested, not that every worker/connection has
 * cut over to the new certificate. On some services (multi-worker nginx
 * with long-lived keepalive connections, blue/green LBs, etc.) a probe run
 * immediately after reload can land on a worker that has not yet rotated,
 * observed empirically at ~9ms post-reload while ~1500ms post-reload was
 * reliably safe. Retrying only this specific outcome absorbs that gap
 * without masking a genuinely wrong deploy.
 */
const MAX_VERIFY_TRANSIENT_RETRIES = 4;
/**
 * Fixed backoff schedule between transient verify-mismatch retries (ms).
 * Cumulative worst case is 2500ms, comfortably past the ~1500ms
 * empirically-safe mark with margin for slower reload paths.
 */
const VERIFY_TRANSIENT_RETRY_DELAYS_MS = [250, 500, 750, 1000];

/**
 * Mutable lease session shared across accept + execute for one job attempt.
 * @returns {{ lastConfirmedExpiresAtMs: number|null, consecutiveTransientFailures: number, abort: object|null }}
 */
function createLeaseState() {
  return {
    lastConfirmedExpiresAtMs: null,
    consecutiveTransientFailures: 0,
    abort: null,
  };
}

function sleepMs(ms) {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/**
 * Retries `probeImpl` (defaults to the real
 * `verifyDeployedCertificate`) when, and only when, the probe connected
 * successfully and got back an actual certificate whose fingerprint simply
 * does not match yet. That specific shape (`actualFingerprintSha256` is a
 * non-null string different from the expected one) is the signature of the
 * reload-cutover race: the endpoint is reachable and serving *some*
 * certificate, it just has not rotated to the new one on every path yet.
 *
 * Every other failure shape -- connect failures, handshake timeouts, no
 * certificate presented at all (`actualFingerprintSha256 === null`) -- is
 * NOT retried. Those are not known to self-heal on a short timer and
 * retrying them would only extend a genuinely broken deploy's failure
 * latency by several seconds for no benefit.
 *
 * Authorization/policy rejections never reach this function at all: the
 * `checkVerifyHost` gate at the call site runs first and returns its own
 * fail-fast outcome before `probeImpl` is ever invoked.
 *
 * @param {object} probeOptions forwarded verbatim to `probeImpl`.
 * @param {object} [opts]
 * @param {Function} [opts.probeImpl] injection point for tests; defaults to
 *   `verifyDeployedCertificate`.
 * @param {number} [opts.maxRetries] defaults to MAX_VERIFY_TRANSIENT_RETRIES.
 * @param {number[]} [opts.retryDelaysMs] defaults to
 *   VERIFY_TRANSIENT_RETRY_DELAYS_MS.
 * @param {Function} [opts.sleep] injection point for tests; defaults to
 *   sleepMs.
 * @returns {Promise<ReturnType<typeof verifyDeployedCertificate>>}
 */
async function verifyDeployedCertificateWithRetry(
  probeOptions,
  {
    probeImpl = verifyDeployedCertificate,
    maxRetries = MAX_VERIFY_TRANSIENT_RETRIES,
    retryDelaysMs = VERIFY_TRANSIENT_RETRY_DELAYS_MS,
    sleep = sleepMs,
  } = {},
) {
  let result;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    result = await probeImpl(probeOptions);
    if (result.verified === true) return result;

    const isTransientMismatch =
      typeof result.actualFingerprintSha256 === "string" &&
      result.actualFingerprintSha256.length > 0;
    if (!isTransientMismatch || attempt === maxRetries) return result;

    const delay = retryDelaysMs[attempt] ?? retryDelaysMs[retryDelaysMs.length - 1];
    await sleep(delay);
  }
  return result;
}

function extractLeaseExpiresAtMs(response, nowMs) {
  if (response && typeof response.leaseExpiresAt === "string") {
    const parsed = Date.parse(response.leaseExpiresAt);
    if (Number.isFinite(parsed)) return parsed;
  }
  return nowMs + DEFAULT_JOB_LEASE_MS;
}

/**
 * B6 lease renew with fail-closed semantics.
 *
 * - `required: true`: a first confirmation still fails closed on any error.
 *   After a prior confirmation, a bounded HTTP 429 Retry-After may be retried
 *   before the confirmed expiry; execution never proceeds without a fresh success.
 * - Subsequent renews (`required: false`): 409/410/ownership loss abort
 *   immediately with no retry. Transient network/5xx may retry a bounded
 *   number of times only while the next attempt is still before the last
 *   confirmed lease expiry (grace deadline). Never sleeps past that deadline.
 *
 * Soft-continue on first confirmation is intentionally removed.
 *
 * @param {object} params
 * @param {object|null|undefined} params.leaseClient protocol client with renewLease
 * @param {string} params.jobId
 * @param {string|null} params.claimId
 * @param {(msg: string) => void} [params.log]
 * @param {object} [params.leaseState] from createLeaseState()
 * @param {boolean} [params.required] require successful confirmation before proceeding
 * @param {() => number} [params.now]
 * @param {(ms: number) => Promise<void>} [params.sleep] retry timer
 * @returns {Promise<{ ok: true, skipped?: boolean, softFailure?: boolean, response?: object }|{ ok: false, retired: boolean, abort: { status: "blocked", errorMessage: string, retired?: boolean } }>}
 */
async function renewJobLeaseOrAbort({
  leaseClient,
  jobId,
  claimId,
  log = console.error,
  leaseState = null,
  required = false,
  now = () => Date.now(),
  sleep = sleepMs,
} = {}) {
  if (!leaseClient || typeof leaseClient.renewLease !== "function") {
    if (required) {
      return {
        ok: false,
        retired: false,
        abort: {
          status: "blocked",
          errorMessage: boundErrorMessage(
            "lease renew aborted: lease client unavailable for mandatory confirmation",
          ),
        },
      };
    }
    return { ok: true, skipped: true };
  }
  if (typeof claimId !== "string" || claimId.length === 0) {
    // Observe-only / unsigned paths may lack a claim id; nothing to renew.
    // Mandatory confirmation applies only when a claimId is present to renew.
    return { ok: true, skipped: true };
  }

  let mandatoryRateLimitRetries = 0;
  while (true) {
    let response;
    try {
      response = await leaseClient.renewLease({ jobId, claimId });
    } catch (err) {
      // A 429 is an explicit temporary refusal, not permission to proceed.
      // Retry only with a previously confirmed live lease and require a fresh
      // successful confirmation before returning to the side-effecting caller.
      const deadline = leaseState?.lastConfirmedExpiresAtMs;
      const retryAfter = err?.retryAfterMs;
      const delay = Number.isFinite(retryAfter) ? Math.max(200, retryAfter) : null;
      if (required && err?.status === 429 && delay !== null && delay <= 60_000 &&
          Number.isFinite(deadline) && !leaseState.abort && now() + delay < deadline &&
          mandatoryRateLimitRetries < MAX_LEASE_TRANSIENT_RETRIES) {
        mandatoryRateLimitRetries += 1;
        await sleep(delay);
        if (leaseState.abort) return { ok: false, retired: leaseState.abort.retired === true, abort: leaseState.abort };
        if (now() < deadline) continue;
      }
      if (required) {
        emitLog(
          log,
          `mandatory lease confirmation for job ${jobId} failed: ${err.message}`,
        );
        const abort = {
          status: "blocked",
          errorMessage: boundErrorMessage(
            `lease renew aborted: mandatory confirmation failed (${err.message})`,
          ),
        };
        if (leaseState) leaseState.abort = abort;
        return { ok: false, retired: false, abort };
      }

      const nowMs = now();
      const graceDeadline =
        leaseState && Number.isFinite(leaseState.lastConfirmedExpiresAtMs)
          ? leaseState.lastConfirmedExpiresAtMs
          : null;
      if (graceDeadline === null || nowMs >= graceDeadline) {
        emitLog(
          log,
          `lease renew for job ${jobId} failed at/after confirmed expiry: ${err.message}`,
        );
        const abort = {
          status: "blocked",
          errorMessage: boundErrorMessage(
            `lease renew aborted: transient failure at or past confirmed lease expiry (${err.message})`,
          ),
        };
        if (leaseState) leaseState.abort = abort;
        return { ok: false, retired: false, abort };
      }

      const failures =
        leaseState && typeof leaseState.consecutiveTransientFailures === "number"
          ? leaseState.consecutiveTransientFailures + 1
          : 1;
      if (leaseState) leaseState.consecutiveTransientFailures = failures;

      if (failures > MAX_LEASE_TRANSIENT_RETRIES) {
        const abort = {
          status: "blocked",
          errorMessage: boundErrorMessage(
            `lease renew aborted: exceeded ${MAX_LEASE_TRANSIENT_RETRIES} consecutive transient failures (${err.message})`,
          ),
        };
        if (leaseState) leaseState.abort = abort;
        return { ok: false, retired: false, abort };
      }

      const backoff = LEASE_TRANSIENT_BACKOFF_MS * 2 ** (failures - 1);
      if (nowMs + backoff >= graceDeadline) {
        const abort = {
          status: "blocked",
          errorMessage: boundErrorMessage(
            `lease renew aborted: next retry would exceed confirmed lease expiry (${err.message})`,
          ),
        };
        if (leaseState) leaseState.abort = abort;
        return { ok: false, retired: false, abort };
      }

      emitLog(
        log,
        `lease renew for job ${jobId} transient failure ` +
          `${failures}/${MAX_LEASE_TRANSIENT_RETRIES} (retrying before expiry): ${err.message}`,
      );
      const beforeSleep = now();
      await sleepMs(backoff);
      // Guard against frozen-clock loops (tests injecting a constant now()).
      if (now() <= beforeSleep && failures >= MAX_LEASE_TRANSIENT_RETRIES) {
        const abort = {
          status: "blocked",
          errorMessage: boundErrorMessage(
            `lease renew aborted: exceeded ${MAX_LEASE_TRANSIENT_RETRIES} consecutive transient failures (${err.message})`,
          ),
        };
        if (leaseState) leaseState.abort = abort;
        return { ok: false, retired: false, abort };
      }
      continue;
    }

    if (
      response &&
      response.ok === false &&
      (response.status === 409 || response.status === 410)
    ) {
      const codeSuffix =
        typeof response.code === "string" && response.code.length > 0
          ? ` (${response.code})`
          : "";
      const retired = response.status === 410;
      const abort = {
        status: "blocked",
        errorMessage: boundErrorMessage(
          retired
            ? `lease renew aborted: agent is retired (HTTP 410)${codeSuffix}`
            : `lease renew aborted: claim ownership lost or lease conflict (HTTP 409)${codeSuffix}`,
        ),
        ...(retired ? { retired: true } : {}),
      };
      if (leaseState) leaseState.abort = abort;
      return { ok: false, retired, abort };
    }

    const nowMs = now();
    if (leaseState) {
      leaseState.lastConfirmedExpiresAtMs = extractLeaseExpiresAtMs(
        response,
        nowMs,
      );
      leaseState.consecutiveTransientFailures = 0;
      leaseState.abort = null;
    }
    return { ok: true, response };
  }
}

/**
 * Starts a lightweight periodic lease renew while execution is active.
 * Cleared via stopPeriodicLeaseRenewal — never leave timers leaked.
 *
 * @param {object} leaseOpts renewJobLeaseOrAbort params (incl. leaseState)
 * @param {{ intervalMs?: number, onAbort?: (abort: object) => void }} [options]
 * @returns {{ stop: () => void, getAbort: () => object|null }}
 */
function startExecutionLeaseRenewal(leaseOpts, options = {}) {
  const controller = new AbortController();
  const heartbeat = startPeriodicLeaseRenewal(leaseOpts, {...options, onAbort: abort => controller.abort(abort)});
  return {...heartbeat, signal: controller.signal};
}

function startPeriodicLeaseRenewal(leaseOpts, { intervalMs = LEASE_HEARTBEAT_INTERVAL_MS, onAbort } = {}) {
  let stopped = false;
  let inFlight = null;
  let lastAbort = null;

  const timer = setInterval(() => {
    if (stopped) return;
    if (inFlight) return;
    inFlight = renewJobLeaseOrAbort({
      ...leaseOpts,
      required: false,
    })
      .then((result) => {
        if (result && result.ok === false) {
          lastAbort = result.abort;
          if (typeof onAbort === "function") onAbort(result.abort);
        } else if (result && result.ok === true) {
          // A successful renew means ownership/liveness is confirmed as of
          // now; a PRIOR transient abort must not survive it. Without this,
          // one recovered heartbeat blip would permanently reclassify a
          // later genuine success as "blocked" (see getAbort()) and the
          // job-journal cleanup for terminal "blocked" outcomes would then
          // erase the durable record of side effects that actually
          // executed.
          lastAbort = null;
        }
      })
      .catch((err) => {
        emitLog(
          leaseOpts.log || console.error,
          `periodic lease renew error: ${err.message}`,
        );
      })
      .finally(() => {
        inFlight = null;
      });
  }, intervalMs);
  if (typeof timer.unref === "function") timer.unref();

  return {
    stop() {
      stopped = true;
      clearInterval(timer);
    },
    getAbort() {
      return lastAbort || (leaseOpts.leaseState && leaseOpts.leaseState.abort) || null;
    },
  };
}

function stopPeriodicLeaseRenewal(handle) {
  if (handle && typeof handle.stop === "function") handle.stop();
}

/**
 * Resolves the agent state directory from execution context (parent of keysDir).
 * @param {object|null|undefined} executionContext
 * @returns {string|null}
 */
function resolveAgentStateDir(executionContext) {
  const keysDir = executionContext?.execution?.keysDir;
  if (typeof keysDir === "string" && keysDir.length > 0) {
    return path.dirname(keysDir);
  }
  const outboxDir = executionContext?.outboxDir || executionContext?.execution?.outboxDir;
  if (typeof outboxDir === "string" && outboxDir.length > 0) {
    return path.dirname(outboxDir);
  }
  return null;
}

/**
 * H3: adopt a pending signing-key rotation advertised on a heartbeat
 * response. The only runtime path (besides initial registration) that
 * passes allowRepin: true — the pending key MUST come from
 * heartbeat.signingKeyRotation, never from arbitrary job data.
 *
 * @param {object} params
 * @param {object|null|undefined} params.rotation heartbeat.signingKeyRotation
 * @param {string} params.configDir
 * @param {object|null|undefined} params.executionContext
 * @param {(msg: string) => void} [params.log]
 * @returns {{ adopted: boolean, reason?: string }}
 */
function adoptSigningKeyRotation({
  rotation,
  configDir,
  executionContext,
  log = console.error,
}) {
  if (rotation === null || rotation === undefined) {
    return { adopted: false, reason: "absent" };
  }
  if (typeof rotation !== "object" || Array.isArray(rotation)) {
    return { adopted: false, reason: "malformed" };
  }
  const pendingSigningKeyId = rotation.pendingSigningKeyId;
  const pendingPublicKeyPem = rotation.pendingPublicKeyPem;
  if (
    typeof pendingSigningKeyId !== "string" ||
    pendingSigningKeyId.length === 0 ||
    typeof pendingPublicKeyPem !== "string" ||
    pendingPublicKeyPem.length === 0
  ) {
    return { adopted: false, reason: "incomplete" };
  }
  const currentId = executionContext?.pinnedSigningKey?.signingKeyId ?? null;
  if (currentId === pendingSigningKeyId) {
    return { adopted: false, reason: "already_pinned" };
  }
  try {
    // Controlled rotation adoption IS the explicit re-pin flow the pin
    // writer guards for (alongside first-run registration).
    writeSigningKeyPin(
      configDir,
      {
        signingKeyId: pendingSigningKeyId,
        signingPublicKeyPem: pendingPublicKeyPem,
      },
      { allowRepin: true },
    );
  } catch (err) {
    emitLog(
      log,
      `refusing signing-key rotation adoption: ${err.message}`,
    );
    return { adopted: false, reason: "invalid_pem" };
  }
  if (executionContext) {
    executionContext.pinnedSigningKey = {
      signingKeyId: pendingSigningKeyId,
      publicKeyPem: pendingPublicKeyPem,
    };
  }
  emitLog(
    log,
    `adopted signing key rotation to ${pendingSigningKeyId}`,
  );
  return { adopted: true };
}

/**
 * POSIX-or-Windows absolute path check (same rationale as the acme
 * module's isAbsolutePathLike: agents primarily target POSIX hosts but
 * tests run on Windows too).
 *
 * @param {unknown} candidate
 * @returns {boolean}
 */
function isAbsolutePathLike(candidate) {
  return (
    typeof candidate === "string" &&
    (/^\//.test(candidate) ||
      /^[A-Za-z]:[\\/]/.test(candidate) ||
      /^\\\\/.test(candidate))
  );
}

/**
 * Structural check mirroring job-payload.schema.json's certificateId
 * pattern/length (1-128 chars, `^[A-Za-z0-9_.:-]+$`). The signature on a
 * signed job only proves the control plane's key produced these exact
 * bytes -- it says nothing about whether the CONTENT is well-formed. Every
 * real usage of job.certificateId builds a filesystem path under keysDir
 * (`${certificateId}.key.pem`) via plain string interpolation with no
 * further containment check downstream, so this is the one place that
 * stands between an untrusted/compromised control plane naming a
 * certificateId like "../../../etc/cron.d/x" and the agent writing (or
 * reading, for the deploy-side lookup) outside keysDir entirely (ADR-0002:
 * agent-local policy/validation wins even against a compromised server).
 *
 * @param {unknown} candidate
 * @returns {boolean}
 */
function isValidCertificateId(candidate) {
  return (
    typeof candidate === "string" &&
    candidate.length > 0 &&
    candidate.length <= 128 &&
    /^[A-Za-z0-9_.:-]+$/.test(candidate)
  );
}

/**
 * Error text for a custody key that cannot be used and has no staging key to
 * fall back on. A quarantine marker means a promotion outcome is unknown; no
 * marker means the key simply no longer matches the deployed certificate.
 * Both end the same way: drop the key and the next renewal issues a new one.
 *
 * @param {string} keyPath live custody key path for the certificate
 * @returns {string}
 */
function custodyUnavailableMessage(keyPath) {
  const marker = `${keyPath}.custody-quarantine`;
  if (fs.existsSync(marker)) {
    return (
      "agent custody key is quarantined after a failed promotion and no rotation staging key remains. " +
      `Recovery: delete ${keyPath} and ${marker}; the next renewal issues a new key.`
    );
  }
  return (
    "agent custody key does not match the deployed certificate and no rotation staging key remains. " +
    `Recovery: delete ${keyPath} (or restore the key that matches the deployed certificate there); ` +
    "the next renewal issues a new key."
  );
}

/**
 * @param {unknown} message
 * @returns {string} message bounded to EXECUTION_ERROR_MESSAGE_MAX_CHARS
 */
function boundErrorMessage(message) {
  return String(message).slice(0, EXECUTION_ERROR_MESSAGE_MAX_CHARS);
}

/** Evidence metadata values cap at 512 chars (evidence/index.js
 * METADATA_VALUE_MAX_LENGTH); acme adapter excerpts cap at 1024, so they
 * must be re-truncated here or buildEvidenceItem throws and the real ACME
 * failure is lost behind a generic evidence-write error instead of reported. */
const EVIDENCE_METADATA_VALUE_MAX_CHARS = 512;

/**
 * @param {string} value
 * @returns {string|null}
 */
function boundMetadataExcerpt(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  return value.slice(0, EVIDENCE_METADATA_VALUE_MAX_CHARS);
}

/**
 * @param {object} job
 * @returns {string|null} job.preferredChain, else the nested renewal profile's
 */
function resolveJobPreferredChain(job) {
  if (typeof job.preferredChain === "string" && job.preferredChain.length > 0) {
    return job.preferredChain;
  }
  const fromProfile = job?.renewalProfile?.preferredChain;
  return typeof fromProfile === "string" && fromProfile.length > 0 ? fromProfile : null;
}

/**
 * Job result for an issuer outcome other than issued. Renewal jobs cannot
 * wait on a CA or reconcile an uncertain submission yet, so pending,
 * not_submitted and uncertain fail rather than being read as anything else.
 *
 * @param {object} issuance outcome checked by assertIssuanceOutcome
 * @returns {{ status: string, rejectionReason?: string, errorMessage: string }}
 */
function resultForUnissuedOutcome(issuance) {
  if (issuance.outcome === "refused") {
    return {
      status: "rejected",
      rejectionReason: issuance.rejectionReason,
      errorMessage: boundErrorMessage(issuance.detail),
    };
  }
  if (issuance.outcome === "failed" || issuance.outcome === "denied") {
    return { status: "failed", errorMessage: boundErrorMessage(issuance.detail) };
  }
  const detail = typeof issuance.detail === "string" ? `: ${issuance.detail}` : "";
  return {
    status: "failed",
    errorMessage: boundErrorMessage(
      `issuer returned ${issuance.outcome}, which renewal jobs do not handle yet${detail}`,
    ),
  };
}

async function reportIssuanceEvidence(client, jobId, issuance) {
  if (Array.isArray(issuance.evidence) && issuance.evidence.length > 0) {
    await reportStepEvidence(client, jobId, issuance.evidence);
  }
}

/**
 * Resolves the deploy destination for a job. base-payload deviation
 * (documented in the module docblock): the payload has no certPath field,
 * so an explicit job.certPath wins, then target.reference when it is an
 * absolute path, else null (the caller fails the job with a clear message).
 *
 * @param {object} job
 * @returns {string|null}
 */
function resolveJobCertPath(job) {
  if (isAbsolutePathLike(job?.certPath)) return job.certPath;
  if (isAbsolutePathLike(job?.target?.reference)) return job.target.reference;
  return null;
}

function readDeployedCertificatePem(deployTargets) {
  const targets = Array.isArray(deployTargets) ? deployTargets : [];
  for (const target of targets) {
    if (typeof target.certPath !== "string" || target.certPath.length === 0) continue;
    try {
      const pem = fs.readFileSync(target.certPath, "utf8");
      if (typeof pem === "string" && pem.includes("BEGIN CERTIFICATE")) return pem;
    } catch (err) {
      if (!err || err.code !== "ENOENT") return { unreadable: true };
    }
  }
  return null;
}

/**
 * Profile/job keyAlgorithm+keySize -> keys.generateKeyPairToFile algorithm id.
 * Returns null when both fields are absent (caller keeps the module default).
 * Returns { error } for an unrecognized / unmapped combination (fail closed;
 * never silently pick a different algorithm than the approved profile).
 *
 * @param {object} job
 * @returns {{ algorithm: string }|{ error: string }|null}
 */
function mapJobKeyAlgorithm(job) {
  const algorithm = job?.keyAlgorithm ?? job?.renewalProfile?.keyAlgorithm;
  const keySize = job?.keySize ?? job?.renewalProfile?.keySize;
  if (algorithm === undefined && keySize === undefined) return null;
  if (algorithm === undefined || keySize === undefined) {
    return {
      error:
        "renew job carries only one of keyAlgorithm/keySize; both are required together",
    };
  }
  const map = {
    "ecdsa:256": "ec-p256",
    "ecdsa:384": "ec-p384",
    "rsa:2048": "rsa-2048",
    "rsa:3072": "rsa-3072",
    "rsa:4096": "rsa-4096",
  };
  const mapped = map[`${algorithm}:${keySize}`];
  if (!mapped) {
    return {
      error:
        `unsupported keyAlgorithm/keySize combination: ${JSON.stringify(algorithm)}/${JSON.stringify(keySize)} ` +
        "(allowed: ecdsa 256|384, rsa 2048|3072|4096)",
    };
  }
  return { algorithm: mapped };
}

/**
 * Resolves the approved SAN list for renew. Prefers flattened job.sans
 * (scheduler execution fields), then nested renewalProfile.sanPolicy.sans.
 * Absent => null (caller falls back to single CN). Present but empty/malformed
 * => { error } so the job fails cleanly instead of trusting a buggy payload.
 *
 * @param {object} job
 * @returns {{ sans: string[] }|{ error: string }|null}
 */
function resolveJobSans(job) {
  const fromFlat = job?.sans;
  const fromProfile = job?.renewalProfile?.sanPolicy?.sans;
  const raw = Array.isArray(fromFlat)
    ? fromFlat
    : Array.isArray(fromProfile)
      ? fromProfile
      : null;
  if (raw === null) return null;
  if (raw.length === 0) {
    return { error: "renew job.sans is present but empty" };
  }
  const sans = [];
  for (let i = 0; i < raw.length; i += 1) {
    const entry = raw[i];
    if (typeof entry !== "string" || entry.trim().length === 0) {
      return {
        error: `renew job.sans[${i}] must be a non-empty string`,
      };
    }
    sans.push(entry.trim());
  }

  // Best-effort wildcard gate when the nested profile carries allowWildcards.
  const allowWildcards = job?.renewalProfile?.sanPolicy?.allowWildcards;
  if (
    allowWildcards === false &&
    sans.some((san) => san.includes("*"))
  ) {
    return {
      error:
        "renew job SAN list includes a wildcard but renewalProfile.sanPolicy.allowWildcards is false",
    };
  }
  return { sans };
}

/**
 * Splits a fullchain-style PEM into leaf + remaining chain blocks.
 * @param {string} pem
 * @returns {{ leafPem: string, chainPem: string|null }}
 */
function splitLeafAndChainPem(pem) {
  const blocks = splitCertificatePems(pem);
  if (blocks.length === 0) {
    return { leafPem: pem, chainPem: null };
  }
  if (blocks.length === 1) {
    return { leafPem: blocks[0], chainPem: null };
  }
  return {
    leafPem: blocks[0],
    chainPem: `${blocks.slice(1).join("\n")}\n`,
  };
}

/**
 * Resolves deploy destinations for a job. Non-empty job.deploymentTargets
 * wins; otherwise a single destination from resolveJobCertPath.
 *
 * Per-target fields (keyPath, chainPath, modes, owner/group, backupDir) are
 * preserved when present. Job-level keyPath/chainPath act as fallbacks.
 *
 * @param {object} job
 * @returns {{ targets: Array<object> }|{ error: string }}
 */
function resolveJobDeployTargets(job) {
  const jobKeyPath = isAbsolutePathLike(job?.keyPath) ? job.keyPath : null;
  const jobChainPath = isAbsolutePathLike(job?.chainPath) ? job.chainPath : null;

  function pickTargetFields(item, fallbackCertPath) {
    const resolvedType = typeof item?.type === "string" ? item.type : job?.target?.type ?? "endpoint";
    // windows-iis has no filesystem certPath/keyPath/chainPath/reload service
    // and no owner/group/backupDir (deploy/index.js's validateWindowsIisTarget
    // never validates those fields for it either): its destination is a
    // machine cert store + IIS binding (store/binding/thumbprintSha1),
    // carried through unchanged instead of run through the path-fallback
    // logic below, which would either wrongly require a certPath or wrongly
    // apply a job-level keyPath/chainPath meant for a filesystem target.
    if (resolvedType === "windows-iis") {
      return {
        type: "windows-iis",
        reference: typeof item?.reference === "string" && item.reference.length > 0 ? item.reference : null,
        certPath: null,
        keyPath: null,
        chainPath: null,
        reloadService: null,
        certMode: null,
        keyMode: null,
        chainMode: null,
        owner: null,
        group: null,
        backupDir: null,
        backupRetentionCount: null,
        store: item?.store ?? null,
        binding: item?.binding ?? null,
        thumbprintSha1: item?.thumbprintSha1 ?? null,
      };
    }
    const certPath = isAbsolutePathLike(item?.certPath)
      ? item.certPath
      : fallbackCertPath;
    const keyPath = isAbsolutePathLike(item?.keyPath)
      ? item.keyPath
      : jobKeyPath;
    const chainPath = isAbsolutePathLike(item?.chainPath)
      ? item.chainPath
      : jobChainPath;
    return {
      type: resolvedType,
      reference:
        typeof item?.reference === "string" && item.reference.length > 0
          ? item.reference
          : certPath,
      certPath,
      keyPath,
      chainPath,
      reloadService:
        typeof item?.reloadService === "string" && item.reloadService.length > 0
          ? item.reloadService
          : typeof job.reloadService === "string" && job.reloadService.length > 0
            ? job.reloadService
            : null,
      certMode: item?.certMode ?? null,
      keyMode: item?.keyMode ?? null,
      chainMode: item?.chainMode ?? null,
      owner: item?.owner ?? null,
      group: item?.group ?? null,
      backupDir: isAbsolutePathLike(item?.backupDir) ? item.backupDir : null,
      backupRetentionCount:
        Number.isInteger(item?.backupRetentionCount) ? item.backupRetentionCount : null,
    };
  }

  if (Array.isArray(job?.deploymentTargets) && job.deploymentTargets.length > 0) {
    const targets = [];
    for (let i = 0; i < job.deploymentTargets.length; i += 1) {
      const item = job.deploymentTargets[i];
      if (!item || typeof item !== "object" || Array.isArray(item)) {

        return { error: `job.deploymentTargets[${i}] must be an object` };
      }
      // windows-iis carries no filesystem certPath at all (its destination
      // is store/binding); pickTargetFields' windows-iis branch below
      // ignores the fallbackCertPath argument entirely, so this loop must
      // not reject the target for lacking one.
      if (item.type === "windows-iis") {
        targets.push(pickTargetFields(item, null));
        continue;
      }
      const fallbackCert = isAbsolutePathLike(item.reference) ? item.reference : null;
      const certPath = isAbsolutePathLike(item.certPath)
        ? item.certPath
        : fallbackCert;
      if (certPath === null) {
        return {
          error:
            `job.deploymentTargets[${i}] names no deploy destination ` +
            "(need absolute certPath or absolute reference)",
        };
      }
      targets.push(pickTargetFields(item, certPath));
    }
    return { targets };
  }

  if (job?.target?.type === "windows-iis") {
    return {
      targets: [
        pickTargetFields(
          {
            type: "windows-iis",
            reference: job?.target?.reference,
            store: job?.target?.store,
            binding: job?.target?.binding,
            thumbprintSha1: job?.target?.thumbprintSha1,
          },
          null,
        ),
      ],
    };
  }

  const certPath = resolveJobCertPath(job);
  if (certPath === null) {
    return {
      error:
        "job names no deploy destination: neither job.certPath, " +
        "job.deploymentTargets, nor an absolute-path target.reference is present",
    };
  }
  return {
    targets: [
      pickTargetFields(
        {
          type: job?.target?.type,
          reference: job?.target?.reference,
          certPath,
          keyPath: jobKeyPath,
          chainPath: jobChainPath,
          reloadService: job.reloadService,
        },
        certPath,
      ),
    ],
  };
}

/**
 * Opaque EAB/account ref from flattened job fields or nested renewalProfile.ca.
 * @param {object} job
 * @returns {string|null}
 */
function resolveJobEabAccountRef(job) {
  if (typeof job?.eabRef === "string" && job.eabRef.trim().length > 0) {
    return job.eabRef.trim();
  }
  if (typeof job?.accountRef === "string" && job.accountRef.trim().length > 0) {
    return job.accountRef.trim();
  }
  const ca = job?.renewalProfile?.ca;
  if (typeof ca?.eabRef === "string" && ca.eabRef.trim().length > 0) {
    return ca.eabRef.trim();
  }
  if (typeof ca?.accountRef === "string" && ca.accountRef.trim().length > 0) {
    return ca.accountRef.trim();
  }
  return null;
}

/**
 * Persists a terminal job outcome (+ evidence) to the durable outbox, then
 * attempts transmission. Transmission failures leave the entry on disk for
 * retry and never rewrite a persisted success as a failure.
 *
 * @param {object} params
 * @param {string} params.outboxDir
 * @param {object} params.client live protocol client (network)
 * @param {object} params.result reportResult payload
 * @param {object[]} [params.evidence] reportEvidence bodies, in order
 * @param {"adcs-store"} [params.outboxCorrelationScope]
 * @param {(msg: string, details?: *) => void} [params.log]
 * @returns {Promise<{ status: string, rejectionReason: string|null }>}
 */
async function persistAndTransmitOutcome({
  outboxDir,
  client,
  result,
  evidence = [],
  outboxCorrelationScope,
  log = null,
}) {
  const entry = enqueueOutboxEntry(outboxDir, { result, evidence, outboxCorrelationScope });
  try {
    await transmitOutboxEntry(entry, client, { onTransmissionStart: logAdcsStoreOutboxPass });
    acknowledgeOutboxEntry(outboxDir, entry.id);
  } catch (err) {
    emitLog(
      log,
      `failed to transmit outbox entry for job ${result.jobId}; ` +
        "persisted outcome retained for retry (execution result unchanged)",
      err,
    );
  }
  return {
    status: result.status,
    rejectionReason: result.rejectionReason ?? null,
  };
}

function logAdcsStoreOutboxPass({ jobId, attemptId, outboxPassId }) {
  defaultAgentLogger.info("adcs-store-outbox-pass-started-v1", {
    jobId, attemptId, outboxPassId, workerPid: process.pid,
  });
}

/**
 * Reports a trust-layer or policy rejection uniformly: policy.checked
 * evidence built from the { allowed:false, rejectionReason, detail } shape
 * (shared by signing/replay/clock/policy modules), then a "rejected"
 * result. Evidence is deep-scanned for key material before every persist.
 *
 * @param {object} params
 * @param {object} params.client
 * @param {string} params.jobId
 * @param {string} params.attemptId
 * @param {{ rejectionReason: string, detail: string }} params.verdict
 * @param {(msg: string) => void} params.log
 * @param {string} params.outboxDir
 * @returns {Promise<{ status: "rejected", rejectionReason: string }>}
 */
async function reportJobRejection({
  client,
  jobId,
  attemptId,
  claimId = null,
  nonce = null,
  verdict,
  log,
  outboxDir,
}) {
  emitLog(
    log,
    `job ${jobId} rejected: ${verdict.rejectionReason}`,
  );
  const evidenceBody = buildPolicyRejectionEvidence({
    rejectionReason: verdict.rejectionReason,
    detail: verdict.detail,
    jobId,
    claimId,
  });
  assertEvidencePayloadSafe(evidenceBody);
  return await persistAndTransmitOutcome({
    outboxDir,
    client,
    result: {
      jobId,
      attemptId,
      claimId,
      nonce,
      status: "rejected",
      rejectionReason: verdict.rejectionReason,
    },
    evidence: [evidenceBody],
    log,
  });
}

/**
 * Wraps a protocol client so every reportEvidence call made through it for
 * this job attempt is automatically bound to claimId (evidence-claim-binding-v1).
 *
 * executeJob's action branches (renew/deploy/reload/dry-run) each receive
 * `client` as a plain parameter and pass it, unmodified, deep into their own
 * helper functions, which is where the many per-step reportStepEvidence calls
 * actually happen. Rather than threading claimId through every one of those
 * intermediate signatures, this wraps `client` once, at the single point
 * where claimId is known, so every reportStepEvidence(client, jobId, items)
 * call anywhere in the execution tree reports claim-bound evidence for free.
 *
 * Only reportEvidence is overridden; every other client method (reportResult,
 * renewLease, etc.) is passed through unchanged.
 *
 * @param {object} client protocol client from createProtocolClient
 * @param {string|null} claimId
 * @returns {object} client, or a claim-bound wrapper when claimId is set
 */
function bindEvidenceClientToClaim(client, claimId) {
  if (typeof claimId !== "string" || claimId.length === 0) return client;
  return {
    ...client,
    reportEvidence: (body) => client.reportEvidence({ ...body, claimId }),
  };
}

/**
 * Builds + safety-scans + reports one evidence body of pre-built items.
 *
 * @param {object} client
 * @param {string} jobId
 * @param {object[]} items evidence items (buildEvidenceItem inputs)
 * @param {string|null} [claimId] binds this evidence to the claim/attempt
 *   that produced it (evidence-claim-binding-v1); omitted for jobless or
 *   unclaimed (bootstrap/observe-only) evidence
 * @returns {Promise<void>}
 */
async function reportStepEvidence(client, jobId, items, claimId = null) {
  const body = buildEvidenceBody({ jobId, evidenceItems: items, claimId });
  assertEvidencePayloadSafe(body);
  await client.reportEvidence(body);
}

function completedJobLeaseLossOutcome(job, outcome, heartbeatAbort) {
  if (outcome?.status === "succeeded" && job?.action === EXECUTE_DEPLOYMENT_DESTINATION &&
      outcome.deploymentDestinationExecutionReceipt?.outcome?.state === "confirmed") {
    return { status: "orphaned_unknown_effect", errorMessage: "destination_execution_unknown_effect" };
  }
  // A finished revocation keeps its known result, because the CA may already
  // have been reached. Without a known result, the effect is unknown.
  if (job?.action === "revoke-from-issuer") {
    return outcome?.issuerRevocationResult ? outcome : {
      status: "orphaned_unknown_effect",
      issuerRevocationResult: { outcome: "outcome_unknown" },
      errorMessage: "Issuer revocation outcome is unknown after lease loss; reconciliation is required",
    };
  }
  if (job?.action === "verify-issuer-revocation") {
    return { status: "failed", errorMessage: "issuer revocation check lost its lease; no request was sent" };
  }
  if (outcome?.status === "succeeded" && job?.target?.type === "windows-cert-store" &&
      ["renew", "continue-enrollment"].includes(job?.action)) {
    return { status: "orphaned_unknown_effect", keyRotated: null,
      errorMessage: "Machine store installation requires reconciliation after lease loss (needsOperatorReconciliation=true; reconciliationReason=store_installation_uncertain)" };
  }
  return heartbeatAbort;
}

/**
 * Handles a single claimed job.
 *
 * ADR-0012 decision 2: "There is no observe-only carve-out from this
 * order." Verification (steps 1-14 of the one normative order) runs
 * UNCONDITIONALLY and IDENTICALLY regardless of executionEnabled; the
 * fields a report is built from are never read from the raw wire object
 * (`job`) in either branch. `executionEnabled` matters only at step 15
 * ("act"): execute the verified job, or report a policy
 * rejection/`blocked` from the verified job's own fields instead.
 *
 * This function itself reads no identifier off `job` at all (not
 * `job.jobId`, not `job.attemptId`, not `job.claimId`): it hands the RAW,
 * unverified job straight to handleSignedJob, which performs signature
 * verification FIRST and derives jobId/attemptId from the verified payload
 * only after a verdict is available (ADR-0012 decision 16 -- the fix for
 * the previously-misattributed unsafe read that lived here). The one
 * documented exception, reporting "blocked" when no signing key is pinned
 * at all, is handled inside handleSignedJob itself (see its doc comment);
 * that path never proves or disproves a signature, so it is not part of
 * the verification order this function must not short-circuit.
 *
 * A signature-verdict failure (which includes a job missing its
 * signed-dispatch fields) is terminal and SILENT in both branches: no
 * result and no evidence are submitted, because claimId/nonce would have
 * to come from the payload the verdict just declared untrustworthy. Below
 * the gate, execution-enabled mode runs the job; observe-only mode reports
 * a policy rejection (or "blocked" if policy allows but execution is not
 * configured) built from the now-verified payload's own fields.
 *
 * Never throws for per-job failures; errors are reported through the
 * protocol client and logged.
 *
 * Exported for direct unit testing.
 *
 * @param {object} params
 * @param {object} params.job claimed job payload (RAW, unverified; v1 flat
 *   signed job object or v2 { envelopeVersion: 2, payloadB64, ... }
 *   envelope -- either way, no field of it is read here)
 * @param {object} params.policyEngine from createPolicyEngine
 * @param {object} params.client from createProtocolClient
 * @param {object|null} [params.executionContext] from
 *   buildExecutionContext; null or { enabled: false } means "observe-only":
 *   verification still runs, only the post-verdict action differs
 * @param {string} params.boundAgentId this agent's own registered agentId
 *   (ADR-0012 decision 3, gate step 11)
 * @param {boolean} [params.requireSignedAgentId] effective runtime value of
 *   CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID as resolved by loadAgentConfig.
 *   Falls back to config's DEFAULT_REQUIRE_SIGNED_AGENT_ID rather than to a
 *   literal here, so omitting it can never be more permissive than what a
 *   real agent resolves, and the default cannot drift out of sync.
 * @param {(msg: string) => void} [params.log]
 * @returns {Promise<{ status: string, rejectionReason: string|null }>}
 */
async function handleClaimedJob({
  job,
  policyEngine,
  client,
  executionContext = null,
  boundAgentId,
  shutdownSignal,
  requireSignedAgentId = DEFAULT_REQUIRE_SIGNED_AGENT_ID,
  log = null,
}) {
  const executionEnabled =
    executionContext !== null && executionContext.enabled === true;

  return handleSignedJob({
    job,
    policyEngine,
    client,
    executionContext,
    executionEnabled,
    boundAgentId,
    shutdownSignal,
    requireSignedAgentId,
    log,
  });
}

/**
 * jobId placeholder used ONLY for the no-pinned-key "blocked" report, and
 * only when the raw wire object carries no usable outer jobId at all (a v2
 * envelope never does -- ADR-0012 decision 1 -- and a v1 job's jobId can
 * always be missing/malformed too). A fixed, LOCAL-ONLY string, never
 * derived from wire content, so it is not attacker-influenced content:
 * agent-protocol.schema.json's resultBody.jobId requires a non-empty
 * `^[A-Za-z0-9_.:-]+$` string, so "no jobId available" cannot itself be
 * represented on the wire and needs a stand-in that obviously is one.
 */
const UNVERIFIED_JOB_ID_PLACEHOLDER = "unverified-no-pinned-key";

/**
 * Best-effort identifiers read from the RAW, UNVERIFIED job/envelope, for
 * the no-pinned-key "blocked" report ONLY (ADR-0012 decision 2's one
 * documented exception to "verify before reading"). Reading `claimed`
 * directly is safe here, and ONLY here, because no signature has proven
 * the payload false: no verdict will ever be computed while no key is
 * pinned, so these values are merely echoed back to the authority that
 * issued them, and the server's own nonce ledger (bound to
 * (jobId, workspaceId, agentRowId)) decides whether the report binds. A
 * fabricated value therefore cannot cause a false state transition; it
 * simply fails to consume and the submission is refused.
 *
 * For a v2 envelope, claimId/nonce/jobId are always absent here (those
 * fields live inside the unverified payloadB64); that is a strictly more
 * conservative outcome than v1's, not a regression.
 *
 * @param {object} claimed raw, unverified claimed job/envelope
 * @returns {{ jobId: string|null, claimId: string|null, nonce: string|null }}
 */
function rawBestEffortIdentity(claimed) {
  return {
    jobId: hasReportableJobId(claimed?.jobId) ? claimed.jobId : null,
    claimId:
      typeof claimed?.claimId === "string" && claimed.claimId.length > 0
        ? claimed.claimId
        : null,
    nonce:
      typeof claimed?.nonce === "string" && claimed.nonce.length > 0
        ? claimed.nonce
        : null,
  };
}

/**
 * Derives the identifiers every post-gate report is built from, from the
 * VERIFIED job object ONLY (ADR-0012 decision 2 trusted-identity gate /
 * decision 16's fix). NEVER call this with the raw, pre-verification job.
 *
 * @param {object} verifiedJob job returned by an "allowed" verifyJobEnvelope verdict
 * @returns {{ jobId: string|null, claimId: string|null, nonce: string|null, attemptId: string }}
 */
function verifiedJobIdentity(verifiedJob) {
  const jobId = hasReportableJobId(verifiedJob?.jobId) ? verifiedJob.jobId : null;
  const claimId =
    typeof verifiedJob?.claimId === "string" && verifiedJob.claimId.length > 0
      ? verifiedJob.claimId
      : null;
  const nonce =
    typeof verifiedJob?.nonce === "string" && verifiedJob.nonce.length > 0
      ? verifiedJob.nonce
      : null;
  // Signed dispatch assigns attemptId server-side (mirroring claimId);
  // prefer it, then claimId itself, then a local fallback so result
  // reporting stays schema-valid and idempotency-debuggable.
  const attemptId =
    typeof verifiedJob?.attemptId === "string" && verifiedJob.attemptId.length > 0
      ? verifiedJob.attemptId
      : claimId || localAttemptId(jobId || UNVERIFIED_JOB_ID_PLACEHOLDER);
  return { jobId, claimId, nonce, attemptId };
}

/**
 * Runs ADR-0012 decision 2's one normative verification order (steps
 * 1-14) against a RAW, unverified claimed job/envelope, given whatever
 * pinned signing key context is available. Shared by handleSignedJob
 * (execution-enabled) and handleObserveOnlyJob (observe-only) so neither
 * branch implements its own copy of the verify-then-derive-identity
 * boundary -- "there is no observe-only carve-out from this order"
 * (decision 2), closing the finding recorded against handleClaimedJob in
 * decision 16.
 *
 * Callers must not read ANY field from `job` themselves. Every trustworthy
 * field is on the returned `job` after a "verified" outcome.
 *
 * @param {object} params
 * @param {object} params.job raw, unverified claimed job/envelope
 * @param {{signingKeyId: string, publicKeyPem: string}|null} params.pinnedSigningKey
 * @param {string} params.boundAgentId this agent's own registered agentId
 *   (ADR-0012 decision 3, gate step 11)
 * @param {boolean} params.requireSignedAgentId effective runtime value of
 *   CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID (never the compiled-in default)
 * @returns {
 *   { outcome: "no_pinned_key" } |
 *   { outcome: "rejected", rejectionReason: string, detail: string } |
 *   { outcome: "verified", job: object }
 * }
 */
function verifyClaimedJobEnvelope({
  job,
  pinnedSigningKey,
  boundAgentId,
  requireSignedAgentId,
}) {
  // No pinned key => integrity of ANY job cannot be established in either
  // direction. This sits ABOVE the gate (ADR-0012 decision 2): it is a
  // local agent-side precondition failure ("this agent cannot execute or
  // verify anything yet"), not a verdict about the job itself, which is
  // why the caller may still report it (using ONLY rawBestEffortIdentity,
  // never anything derived here).
  if (!pinnedSigningKey) {
    return { outcome: "no_pinned_key" };
  }

  // Signature/envelope verification, strictly first, over the job exactly
  // as received (ADR-0012 decision 1: dual-format dispatch). No field of
  // `job` is read before this returns allowed. For a v1 job this verifies
  // the canonical-JSON signature over the object itself; for a v2 envelope
  // this verifies the Ed25519 signature over payloadB64's raw decoded
  // bytes BEFORE ever parsing them as JSON, then returns the
  // decoded-and-parsed job.
  const verdict = verifyJobEnvelope({
    claimed: job,
    publicKeyPem: pinnedSigningKey.publicKeyPem,
    pinnedSigningKeyId: pinnedSigningKey.signingKeyId,
  });
  if (!verdict.allowed) {
    return {
      outcome: "rejected",
      rejectionReason: verdict.rejectionReason,
      detail: verdict.detail,
    };
  }

  // ADR-0012 decision 3, gate step 11: agentId binding, still ABOVE the
  // report boundary -- same "no result on failure" rule as the signature
  // verdict above, because a mismatch or (flag-gated) absence is exactly
  // as untrustworthy as a bad signature for the purpose of building a
  // report. checkAgentIdBinding never reads anything from `job` except
  // agentId, and only from the now-verified job object.
  const bindingVerdict = checkAgentIdBinding({
    job: verdict.job,
    boundAgentId,
    requireSignedAgentId,
  });
  if (!bindingVerdict.allowed) {
    return {
      outcome: "rejected",
      rejectionReason: bindingVerdict.rejectionReason,
      detail: bindingVerdict.detail,
    };
  }

  return { outcome: "verified", job: verdict.job };
}

/**
 * Trust chain for a claimed job, execution-enabled OR observe-only alike.
 * Order per ADR-0003 and ADR-0012 decision 2 (the one normative
 * verification order): signature verify -> trusted-identity extraction ->
 * replay check -> clock window check -> policy -> replay consume ->
 * execute. The replay nonce is consumed only after every gate passed, so a
 * rejected job does not burn its nonce, but it IS consumed before
 * execution starts, so a crash mid-execution can never allow a replay.
 *
 * TRUSTED-IDENTITY GATE (ADR-0012 decision 2 / decision 16): jobId,
 * claimId and nonce are read only AFTER verifyClaimedJobEnvelope has
 * returned a "verified" outcome, and ONLY from its returned job -- never
 * from `claimedJob` (the raw wire object) or from a caller-supplied
 * jobId/attemptId, because those would be exactly the previously-shipped
 * unsafe read this decision closes. Nothing above that gate may construct
 * a result of any kind, because in a signature-failure mode the very
 * fields a report would be built from are what an attacker controls. A
 * signature failure therefore fails locally and lets the lease expire
 * rather than submitting a rejected result; there is no unsigned claim
 * handle in the claim response to bind such a report to. Integrity-failure
 * telemetry would require a separate opaque handle, which is a protocol
 * addition and deliberately out of scope here.
 *
 * `executionEnabled` affects nothing above the gate; it only selects step
 * 15 ("act") below it: execute the verified job (via the outbox-backed
 * reporting path), or delegate to handleObserveOnlyJob for the exact same
 * post-gate reporting a legitimate observe-only agent needs (policy
 * rejection or "blocked"), using direct client calls since observe-only
 * mode has no outbox.
 *
 * @param {object} params
 * @param {object} params.job RAW, unverified claimed job payload (v1 flat
 *   signed job object or v2 envelope) -- no field of it is read here
 *   before a verdict exists
 * @param {object} params.policyEngine
 * @param {object} params.client
 * @param {object|null} params.executionContext
 * @param {boolean} params.executionEnabled
 * @param {string} params.boundAgentId this agent's own registered agentId
 *   (ADR-0012 decision 3, gate step 11)
 * @param {boolean} [params.requireSignedAgentId] effective runtime value of
 *   CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID as resolved by loadAgentConfig;
 *   same fail-closed fallback as handleClaimedJob's
 * @param {(msg: string, details?: *) => void} [params.log]
 * @returns {Promise<{ status: string, rejectionReason: string|null }>}
 */
async function handleSignedJob({
  job: claimedJob,
  policyEngine,
  client,
  executionContext,
  executionEnabled,
  boundAgentId,
  shutdownSignal,
  requireSignedAgentId = DEFAULT_REQUIRE_SIGNED_AGENT_ID,
  log,
}) {
  const pinnedSigningKey = executionEnabled
    ? executionContext.pinnedSigningKey
    : (executionContext?.pinnedSigningKey ?? null);

  const verifyResult = verifyClaimedJobEnvelope({
    job: claimedJob,
    pinnedSigningKey,
    boundAgentId,
    requireSignedAgentId,
  });

  if (verifyResult.outcome === "no_pinned_key") {
    const raw = rawBestEffortIdentity(claimedJob);
    const jobId = raw.jobId || UNVERIFIED_JOB_ID_PLACEHOLDER;
    const attemptId = raw.claimId || localAttemptId(jobId);
    const blockedResult = {
      jobId,
      attemptId,
      claimId: raw.claimId,
      nonce: raw.nonce,
      status: "blocked",
      errorMessage:
        (executionEnabled
          ? "execution is enabled but no control-plane signing key is pinned "
          : "no control-plane signing key is pinned ") +
        "yet (the register response did not carry one); unsigned or " +
        "unverifiable jobs are never executed",
    };
    if (!executionEnabled) {
      await client.reportResult(blockedResult);
      return { status: "blocked", rejectionReason: null };
    }
    const { execution, outboxDir } = executionContext;
    const resolvedOutboxDir = outboxDir || execution.outboxDir;
    if (typeof resolvedOutboxDir !== "string" || resolvedOutboxDir.length === 0) {
      throw new Error(
        "tokentimer-agent: execution outboxDir is required when execution is enabled",
      );
    }
    return persistAndTransmitOutcome({
      outboxDir: resolvedOutboxDir,
      client,
      result: blockedResult,
      log,
    });
  }

  if (verifyResult.outcome === "rejected") {
    // Deliberately no result and no evidence: see the trusted-identity
    // gate note above. Fail locally and let the lease expire. No jobId is
    // available to log here (that is the entire point -- nothing on the
    // wire object is trusted yet), so the message stays job-agnostic.
    //
    // Mismatch observability (ADR-0012 decision 3, gate step 11): an
    // agentId MISMATCH gets its own stable, distinct log line, never the
    // generic "failed signature verification" one below. That generic
    // message is actively wrong for a mismatch -- the signature verified
    // fine; the check AFTER it rejected the job for being signed for a
    // different agent, which is exactly the misdelivery-or-control-plane-
    // bug signal this gate exists to surface. checkAgentIdBinding already
    // incremented the paired agentIdBindingMetrics.mismatches counter (see
    // packages/agent/src/signing/index.js); this is the log-side half of
    // the same observability improvement, so an operator can notice a
    // recurring mismatch at scale (grep/alert on the stable message and
    // rejectionReason code below) without needing evidence or a result,
    // neither of which exists for a rejection above the trusted-identity
    // gate.
    if (verifyResult.rejectionReason === AGENT_ID_BINDING_REJECTION_REASONS.AGENT_ID_MISMATCH) {
      emitLog(
        log,
        "agent-id binding gate rejected a claimed job for " +
          "an agentId mismatch; submitting no result and letting the lease " +
          "expire. The job's signature verified but it was signed for a " +
          "different agent than this one -- investigate if this recurs.",
        { rejectionReason: verifyResult.rejectionReason, boundAgentId },
      );
    } else {
      emitLog(
        log,
        "claimed job failed signature verification; " +
          "submitting no result and letting the lease expire " +
          `(${verifyResult.rejectionReason})`,
      );
    }
    return {
      status: "failed",
      rejectionReason: verifyResult.rejectionReason,
    };
  }

  // TRUSTED-IDENTITY GATE PASSED. Only now are jobId, the server-assigned
  // claim id, and the single-use dispatch nonce read -- and only from the
  // VERIFIED job -- so every result built below is bound to identifiers
  // that carry a verified signature (ADR-0003 / ADR-0012 decision 16).
  const job = verifyResult.job;
  const { jobId, claimId, nonce, attemptId } = verifiedJobIdentity(job);
  if (!jobId) {
    // The signature verified, but the authenticated payload itself has no
    // usable jobId (a control-plane contract violation, not an attack --
    // decision 3 requires jobId in the shared signed payload, so this is
    // defense in depth). reportResult requires a non-empty jobId, so there
    // is nothing safe to report with; fail locally like a verdict failure.
    emitLog(
      log,
      "verified job carries no reportable jobId; " +
        "submitting no result and letting the lease expire",
    );
    return { status: "failed", rejectionReason: "job_integrity_failed" };
  }

  if (!executionEnabled) {
    return handleObserveOnlyJob({ job, jobId, claimId, nonce, attemptId, policyEngine, client, log });
  }

  const { replayCache, clockEstimator, execution, outboxDir } = executionContext;
  const resolvedOutboxDir = outboxDir || execution.outboxDir;
  if (typeof resolvedOutboxDir !== "string" || resolvedOutboxDir.length === 0) {
    throw new Error(
      "tokentimer-agent: execution outboxDir is required when execution is enabled",
    );
  }

  const rejectionArgs = {
    client,
    jobId,
    attemptId,
    claimId,
    nonce,
    log,
    outboxDir: resolvedOutboxDir,
  };

  // 3. Replay check (no consume yet).
  const replayVerdict = replayCache.check({
    nonce: job.nonce,
    jobId,
    expiresAt: job.expiresAt,
  });
  if (!replayVerdict.allowed) {
    return reportJobRejection({ ...rejectionArgs, verdict: replayVerdict });
  }

  // 4. Clock window with drift compensation.
  const windowVerdict = checkJobTimeWindow({
    job,
    nowMs: Date.now(),
    clockOffsetMs: clockEstimator.getOffsetMs(),
    toleranceMs: execution.clockDriftToleranceMs,
  });
  if (!windowVerdict.allowed) {
    return reportJobRejection({ ...rejectionArgs, verdict: windowVerdict });
  }

  const invalidDestinationValidation =
    job.action === VALIDATE_DEPLOYMENT_DESTINATION && !isDeploymentDestinationValidationJob(job);
  const invalidDestinationExecution =
    job.action === EXECUTE_DEPLOYMENT_DESTINATION && !isDeploymentDestinationExecutionJob(job);
  const invalidDestinationObservation =
    job.action === OBSERVE_DEPLOYMENT_DESTINATION && !isDeploymentDestinationObservationJob(job);
  if (invalidDestinationValidation || invalidDestinationExecution || invalidDestinationObservation) {
    const errorMessage = invalidDestinationObservation ? "destination_observation_scope_invalid"
      : invalidDestinationExecution ? "destination_execution_scope_invalid" : "destination_validation_scope_invalid";
    return persistAndTransmitOutcome({
      outboxDir: resolvedOutboxDir,
      client,
      result: {
        jobId, attemptId, claimId, nonce, status: "blocked",
        errorMessage,
      },
      log,
    });
  }

  // 5. Agent-local policy (default deny; ADR-0002 local policy wins).
  const policyVerdict = policyEngine.evaluateJob(buildSignedJobPolicyDescriptor(job));
  if (!policyVerdict.allowed) {
    return reportJobRejection({ ...rejectionArgs, verdict: policyVerdict });
  }

  // 6. Consume the nonce before executing (see function doc comment).
  const consumeVerdict = replayCache.consume({
    nonce: job.nonce,
    jobId,
    expiresAt: job.expiresAt,
  });
  if (!consumeVerdict.allowed) {
    return reportJobRejection({ ...rejectionArgs, verdict: consumeVerdict });
  }

  // 5b. Refuse auto re-execution when unresolved local side-effect journal
  // exists for this jobId (crash-safety; operator reconciliation required).
  const stateDir = resolveAgentStateDir(executionContext);
  const materialRecoveryOnly = stateDir && hasUnresolvedJournalForJob(stateDir, jobId);
  const cleanupJournalEntries = materialRecoveryOnly && job.action === "cleanup-from-store" && job.materialCleanup
    ? scanUnresolvedJournalEntries(stateDir).filter((entry) => entry.jobId === jobId)
    : [];
  const cleanupRecovery = cleanupJournalEntries.length > 0 &&
    cleanupJournalEntries.every((entry) => entry.stage === "material_cleanup_soft_delete");
  if (materialRecoveryOnly && !job.publication && !job.materialDeployment && !cleanupRecovery) {
    const msg =
      `unresolved local side-effect journal exists for job ${jobId}; ` +
      `refusing automatic re-execution pending operator reconciliation`;
    emitLog(log, msg);
    return persistAndTransmitOutcome({
      outboxDir: resolvedOutboxDir,
      client,
      result: {
        jobId,
        attemptId,
        claimId,
        nonce,
        status: "orphaned_unknown_effect",
        errorMessage: boundErrorMessage(
          `${msg} (needsOperatorReconciliation=true)`,
        ),
      },
      log,
    });
  }

  // 6. B6: first lease renew after accept transitions claimed→running.
  // Mandatory fail-closed confirmation: any failure (including network)
  // aborts before execution. 409/410 abort as a reported "blocked" result.
  const leaseState = createLeaseState();
  const acceptLease = await renewJobLeaseOrAbort({
    leaseClient: client,
    jobId,
    claimId,
    log,
    leaseState,
    required: true,
  });
  if (acceptLease && acceptLease.ok === false) {
    const blocked = await persistAndTransmitOutcome({
      outboxDir: resolvedOutboxDir,
      client,
      result: {
        jobId,
        attemptId,
        claimId,
        nonce,
        status: job.action === "verify-issuer-revocation" ? "failed" : acceptLease.abort.status,
        errorMessage: acceptLease.abort.errorMessage,
        ...(job.action === "revoke-from-issuer" ? { issuerRevocationResult: { outcome: "refused" } } : {}),
      },
      log,
    });
    return {
      ...blocked,
      retired: acceptLease.retired === true,
    };
  }

  // 7. Execute. Step evidence is buffered locally; the terminal outcome and
  // evidence are persisted to the durable outbox BEFORE any network
  // transmission so a reportResult failure cannot reclassify a real-world
  // success as "failed". Periodic lease heartbeat covers long ACME/DNS
  // stages that can approach the 15-minute lease TTL without stage-boundary
  // renews.
  const logOffer = readClaimLogStream(claimedJob);
  const jobLogSession = logOffer?.enabled === true && agentLogStreamEnabled()
    ? createJobLogSession({
      post: (request) => client.postJobLogs(request),
      jobId,
      claimId,
      maxBatchBytes: logOffer.maxBatchBytes,
    })
    : null;
  // One try/finally so evidence-assert / transmit throws still send final:true
  // and clear the session from the claims map.
  try {
    withJobConsole(jobLogSession, () => emitInfo(
      `job ${jobId}: passed signature/replay/clock/policy verification, starting execution ` +
        `(action=${job?.action || "unknown"}, mode=${resolveJobMode(job)})`,
    ));
    const evidenceBuffer = createEvidenceBuffer();
    const leaseOpts = {
      leaseClient: client,
      jobId,
      claimId,
      log,
      leaseState,
    };
    const leaseHeartbeat = startExecutionLeaseRenewal(leaseOpts);
    const observationInterrupted = () => ({
      status: "orphaned_unknown_effect",
      preserveObservedJournal: true,
      retryableInterrupt: true,
      errorMessage: "Required observation lost; reconcile the durable enrollment before retrying",
    });
    const executionSignals = [leaseHeartbeat.signal];
    if (executionContext.observedAdmission) executionSignals.push(executionContext.observedAdmission);
    if (isDeploymentDestinationAction(job.action) && shutdownSignal) executionSignals.push(shutdownSignal);
    let outcome;
    try {
      outcome = await withJobConsole(jobLogSession, () => executeJob({
        job,
        jobId,
        attemptId,
        claimId,
        policyEngine,
        client: evidenceBuffer,
        leaseClient: client,
        leaseState,
        executionContext: materialRecoveryOnly ? { ...executionContext, materialRecoveryOnly: true } : executionContext,
        signal: executionSignals.length === 1 ? leaseHeartbeat.signal : AbortSignal.any(executionSignals),
        log,
        jobLog: jobLogSession?.logger,
      }));
      if (executionContext.observedAdmission?.aborted && outcome?.status !== "awaiting_issuer" && !outcome?.issuerRevocationResult) {
        outcome = observationInterrupted();
      }
      const heartbeatAbort = leaseHeartbeat.getAbort();
      // Lease loss after a "clean" terminal must not be reported as success.
      // awaiting_issuer is intentionally omitted: the CA request and RequestId
      // journal already exist, so that status stays more accurate than orphaned.
      if (
        heartbeatAbort &&
        outcome &&
        (outcome.status === "succeeded" || outcome.status === "dry_run_complete")
      ) {
        // A completed store installation may already have changed the host.
        // Losing the lease after it finished must leave an operator recovery
        // path even if the server accepts this result before its lease expires.
        outcome = completedJobLeaseLossOutcome(job, outcome, heartbeatAbort);
      }
    } catch (err) {
      emitLog(log, `job ${jobId} execution error: ${err.message}`, {
        name: err?.name,
        code: err?.code,
      });
      outcome = executionContext.observedAdmission &&
        (err?.code === ADMISSION_DENIED || executionContext.observedAdmission.aborted)
        ? observationInterrupted()
        : { status: "failed", errorMessage: boundErrorMessage(`job execution failed: ${err.message}`) };
    } finally {
      stopPeriodicLeaseRenewal(leaseHeartbeat);
    }
    const finishDetails =
      outcome?.status === "failed"
        ? {
            errorMessage: outcome?.errorMessage,
            failureCategory: outcome?.trustResult?.failureCategory,
          }
        : undefined;
    withJobConsole(jobLogSession, () => emitInfo(
      formatExecutionFinishLine(jobId, outcome),
      finishDetails,
    ));

    const evidenceBodies = evidenceBuffer.takeEvidence();
    for (const body of evidenceBodies) {
      assertEvidencePayloadSafe(body);
    }

    const outboxCorrelationScope =
      job.issuerKind === "adcs" &&
      job.keyMode === "os-store-managed" &&
      job.target?.type === "windows-cert-store" &&
      job.target.store === "My" &&
      outcome.status === "succeeded" &&
      ((["renew", "continue-enrollment"].includes(job.action) && outcome.enrollmentResult?.state === "installed") ||
        (job.action === "adcs-installation-proof" && outcome.enrollmentResult == null)) &&
      evidenceBodies.length > 0
        ? "adcs-store"
        : undefined;
    const transmitted = await persistAndTransmitOutcome({
      outboxDir: resolvedOutboxDir,
      client,
      result: {
        jobId,
        attemptId,
        claimId,
        nonce,
        status: outcome.status,
        rejectionReason: outcome.rejectionReason ?? null,
        keyRotated: outcome.keyRotated ?? null,
        errorMessage: outcome.errorMessage ?? null,
        clockOffsetMs: clockEstimator.getOffsetMs(),
        // Only trust-anchor jobs produce this; omitted (not null) for every
        // other job family so their result bodies stay byte-identical.
        ...(outcome.trustResult ? { trustResult: outcome.trustResult } : {}),
        ...(outcome.fileAcmeIssuanceReceipt ? { fileAcmeIssuanceReceipt: outcome.fileAcmeIssuanceReceipt } : {}),
        ...(outcome.issuerRevocationResult ? { issuerRevocationResult: outcome.issuerRevocationResult } : {}),
        ...(outcome.issuerRevocationStatus ? { issuerRevocationStatus: outcome.issuerRevocationStatus } : {}),
        ...(outcome.publicationReceipt ? { publicationReceipt: outcome.publicationReceipt,
          publicationCertificatePem: outcome.publicationCertificatePem } : {}),
        ...(outcome.deploymentReceipt ? { deploymentReceipt: outcome.deploymentReceipt } : {}),
        ...(outcome.cleanupReceipt?{cleanupReceipt:outcome.cleanupReceipt}:{}),
        ...(outcome.reconciliationReceipt?{reconciliationReceipt:outcome.reconciliationReceipt}:{}),
        ...(outcome.deploymentDestinationValidation
          ? { deploymentDestinationValidation: outcome.deploymentDestinationValidation }
          : {}),
        ...(outcome.deploymentDestinationObservationReceipt
          ? { deploymentDestinationObservationReceipt: outcome.deploymentDestinationObservationReceipt }
          : {}),
        ...(outcome.deploymentDestinationExecutionReceipt
          ? { deploymentDestinationExecutionReceipt: outcome.deploymentDestinationExecutionReceipt }
          : {}),
        // ADR-0014: awaiting_issuer (and other AD CS outcomes) carry enrollment
        // state; required by agent-protocol when status is awaiting_issuer.
        ...(outcome.enrollmentResult
          ? { enrollmentResult: outcome.enrollmentResult }
          : {}),
        ...(outcome.preflightResult
          ? { preflightResult: outcome.preflightResult }
          : {}),
      },
      evidence: evidenceBodies,
      outboxCorrelationScope,
      log,
    });

    const destinationRecoveryPending = job.action === EXECUTE_DEPLOYMENT_DESTINATION &&
      outcome?.status !== "succeeded";
    if (stateDir && outcome && typeof outcome.status === "string" && !destinationRecoveryPending &&
        !outcome.preserveObservedJournal && !executionContext.observedAdmission?.aborted) {
      try {
        clearJournalOnTerminal({
          stateDir,
          jobId,
          attemptId,
          status: outcome.status,
        });
        if (cleanupRecovery && outcome.status === "succeeded" && outcome.cleanupReceipt) {
          for (const entry of cleanupJournalEntries) {
            clearJournalOnTerminal({ stateDir, jobId, attemptId: entry.attemptId, status: outcome.status });
          }
        }
      } catch (err) {
        emitLog(
          log,
          `could not clear job journal for ${jobId}: ${err.message}`,
        );
      }
    }

    return {
      ...transmitted,
      retired: outcome.retired === true,
    };
  } finally {
    // Not awaited: a slow or unreachable log endpoint must not hold the
    // claim loop. runAgent drains briefly on shutdown.
    closeInBackground(jobLogSession);
  }
}

/**
 * Post-gate action for observe-only mode (executionContext null or
 * `enabled: false`): report a policy rejection, or "blocked" when policy
 * allows the job but execution is not configured on this agent. Always
 * called AFTER handleSignedJob's trusted-identity gate has passed, so
 * `jobId`/`claimId`/`nonce` here are already verified-payload values, not
 * raw wire content (ADR-0012 decision 2's closure of the observe-only
 * carve-out finding against decision 16).
 *
 * Mirrors byte-for-byte what the previous observe-only branch reported for
 * a legitimately-validated job; only the verification-gating around it
 * changed (this function is never reached on a signature-verdict failure).
 *
 * @param {object} params
 * @param {object} params.job VERIFIED job payload
 * @param {string} params.jobId verified jobId
 * @param {string|null} params.claimId verified claimId
 * @param {string|null} params.nonce verified nonce
 * @param {string} params.attemptId
 * @param {object} params.policyEngine
 * @param {object} params.client
 * @param {(msg: string, details?: *) => void} [params.log]
 * @returns {Promise<{ status: string, rejectionReason: string|null }>}
 */
async function handleObserveOnlyJob({
  job,
  jobId,
  claimId,
  nonce,
  attemptId,
  policyEngine,
  client,
  log,
}) {
  try {
    const policyDescriptor = buildSignedJobPolicyDescriptor(job);
    const verdict = policyEngine.evaluateJob(policyDescriptor);
    if (!verdict.allowed) {
      emitLog(log, `job ${jobId} rejected by agent-local policy`, {
        rejectionReason: verdict.rejectionReason,
      });
      const evidenceBody = buildPolicyRejectionEvidence({
        rejectionReason: verdict.rejectionReason,
        detail: verdict.detail,
        jobId,
        claimId,
      });
      assertEvidencePayloadSafe(evidenceBody);
      await client.reportEvidence(evidenceBody);
      await client.reportResult({
        jobId,
        attemptId,
        claimId,
        nonce,
        status: "rejected",
        rejectionReason: verdict.rejectionReason,
      });
      return { status: "rejected", rejectionReason: verdict.rejectionReason };
    }

    // Execution is not configured on this agent: report "blocked" rather
    // than silently dropping so the control plane sees an explicit
    // terminal state.
    await client.reportResult({
      jobId,
      attemptId,
      claimId,
      nonce,
      status: "blocked",
      errorMessage: "agent execution is not enabled on this agent",
    });
    return { status: "blocked", rejectionReason: null };
  } catch (err) {
    emitLog(log, `failed while handling claimed job ${jobId}`, err);
    return { status: "failed", rejectionReason: null };
  }
}

/**
 * Executes a fully verified + policy-approved job. Never reports the
 * terminal result itself (handleSignedJob does); it DOES report per-step
 * evidence. Returns the fields for reportResult.
 *
 * Job mode (COORDINATION-B4) is AUTHORITATIVE:
 *   - mode "dry_run" → preflight/plan only, status "dry_run_complete"
 *   - mode "real" (or absent) → real side effects, status "succeeded" on ok
 *
 * Local `execution.dryRun` is a safety refusal knob only: when true, a
 * mode:"real" job is blocked with an explicit reason (never silently
 * downgraded to a plan-only "succeeded" report). It cannot turn a real
 * job into a no-op while still reporting success.
 *
 * Exported for direct unit testing.
 *
 * @param {object} params
 * @param {object} params.job verified job payload
 * @param {string} params.jobId
 * @param {string|null} [params.claimId]
 * @param {object} params.policyEngine
 * @param {object} params.client evidence-reporting client
 * @param {object} [params.leaseClient] protocol client for B6 lease renew
 * @param {object} params.executionContext from buildExecutionContext
 * @param {(msg: string) => void} [params.log]
 * @param {object|null} [params.trustStoreSeams] TEST-ONLY: forwarded to
 *   executeTrustJob's trustStoreSeams param when action is distribute-trust/
 *   revoke-trust, letting tests inject fake exec/fs/spawn implementations
 *   into ../trust-store. Always null/omitted in production.
 * @returns {Promise<{ status: string, rejectionReason?: string|null, keyRotated?: boolean|null, errorMessage?: string|null }>}
 */
function stepForAction(action) {
  if (action === "renew") return "acme";
  if (action === "deploy" || action === EXECUTE_DEPLOYMENT_DESTINATION) return "deploy";
  if (action === "reload") return "reload";
  if (action === "distribute-trust" || action === "revoke-trust") return "trust";
  return "other";
}

async function executeJob({
  job,
  signal = null,
  jobId,
  attemptId = null,
  claimId = null,
  policyEngine,
  client,
  leaseClient = null,
  leaseState = null,
  executionContext,
  log = console.error,
  trustStoreSeams = null,
  jobLog = null,
}) {
  const { execution } = executionContext;
  const action = job.action;
  const challengeProblem = findChallengeProblem(job, {
    qualified: AGENT_DECLARED_CAPABILITIES.includes(HTTP01_CAPABILITY),
  });
  if (challengeProblem) return { status: "blocked", errorMessage: challengeProblem };
  if (job.certbotAccount && !AGENT_DECLARED_CAPABILITIES.includes("certbot-account-evidence-v1")) {
    return { status: "blocked", errorMessage: "certbot account evidence is not qualified in this build" };
  }
  if (job.certbotAccount && (action !== "renew" || (job.issuerKind || "acme") !== "acme" || (job.acmeKind || "certbot") !== "certbot" || job.keyMode === "os-store-managed")) {
    return { status: "blocked", errorMessage: "certbot account requires Linux file ACME renewal" };
  }
  if (executionContext.observedAdmission &&
      (!OBSERVED_STORE_ACTIONS.has(action) ||
        (action !== "noop" && action !== "adcs-preflight" && job?.target?.type !== "windows-cert-store"))) {
    return { status: "blocked", errorMessage: "Observed qualification accepts only AD CS Store jobs and read-only preflight" };
  }
  const iisAddress = job?.target?.type === "windows-iis" ? job.target.binding?.address : null;
  if (iisAddress != null && iisAddress !== "*" && iisAddress !== "0.0.0.0") {
    if (typeof iisAddress !== "string" || iisAddress.includes("%") || require("node:net").isIP(iisAddress) === 0 || job.target.binding?.sniHost) {
      return { status: "blocked", errorMessage: "Explicit IIS address must be an IP literal without an SNI selector" };
    }
    if (!filterQualifiedCapabilities(["iis-explicit-ip-v1"]).length) {
      return { status: "blocked", errorMessage: "Explicit-IP IIS execution is not qualified on this agent" };
    }
  }
  // Only a build with an embedded qualification for this issuer can execute
  // store-only. Both issuers remain independently qualified.
  if (job?.target?.type === "windows-cert-store" && !isStoreOnlyQualified(job)) {
    return {
      status: "blocked",
      errorMessage: "Windows store-only installation is not qualified in this agent build",
    };
  }
  const observedAt = new Date().toISOString();
  const jobMode = resolveJobMode(job);
  const leaseOpts = { leaseClient, jobId, claimId, log, leaseState };
  const stateDir = resolveAgentStateDir(executionContext);
  const journalCtx =
    stateDir && typeof attemptId === "string" && attemptId.length > 0
      ? { stateDir, jobId, attemptId, claimId }
      : null;

  function markMutation(stage) {
    if (!journalCtx) return;
    markSideEffectReached({ ...journalCtx, stage });
  }

  // Bind every reportEvidence call made through `client` for the rest of this
  // job attempt to claimId, so the evidence-claim-binding-v1 capability
  // declared at registration is actually honored end to end (see
  // bindEvidenceClientToClaim above for why this is done once, here, rather
  // than threading claimId through every downstream execute*Job helper).
  const claimBoundClient = bindEvidenceClientToClaim(client, claimId);

  if (jobLog) {
    jobLog.step(stepForAction(action));
    jobLog.info(`Starting ${action || "job"}`);
  }

  if (action === "noop") {
    await reportStepEvidence(claimBoundClient, jobId, [
      buildEvidenceItem({
        eventType: "validation.passed",
        observedAt,
        summary: `Noop job ${jobId} executed: signature, replay, clock window, and policy gates all passed; no side effects requested.`,
        metadata: [{ name: "action", value: "noop" }],
      }),
    ]);
    // Dry-run noop still reports dry_run_complete (no real effects).
    if (jobMode === "dry_run") {
      return { status: "dry_run_complete", keyRotated: null };
    }
    return { status: "succeeded", keyRotated: null };
  }

  if (isDeploymentDestinationAction(action)) {
    const destinationJob = {
      job, jobId, claimId, attemptId, signal,
      registry: executionContext.deploymentDestinationRegistry,
      stateDir: executionContext.deploymentDestinationStateDir,
      clockOffsetMs: executionContext.clockEstimator?.getOffsetMs(),
      checkLease: async () => {
        const gate = await renewJobLeaseOrAbort({ ...leaseOpts, required: true });
        if (!gate.ok) throw new Error("destination_job_lease_unavailable");
        return Date.parse(gate.response?.leaseExpiresAt);
      },
    };
    if (action === VALIDATE_DEPLOYMENT_DESTINATION) return validateDeploymentDestination(destinationJob);
    if (action === OBSERVE_DEPLOYMENT_DESTINATION) return observeDeploymentDestination(destinationJob);
    return preflightDeploymentDestinationExecution({
      ...destinationJob, dryRun: execution.dryRun,
      markMutation: journalCtx ? markMutation : undefined,
    });
  }

  if (action === "adcs-preflight") {
    return executeAdcsPreflight({
      job,
      jobId,
      rules: executionContext.adcsEnrollmentRules,
      probe: executionContext.adcsPreflightImpl,
      execFileImpl: executionContext.windowsExecFileImpl,
      info: emitInfo,
      stateDir,
    });
  }

  if (action === "revoke") {
    // Revocation execution is out of scope for this agent build.
    return {
      status: "blocked",
      errorMessage:
        "revoke jobs are not executable by this agent version (revocation " +
        "execution is not supported yet)",
    };
  }

  if (action === "revoke-from-issuer") {
    if (process.platform !== "linux" || !AGENT_DECLARED_CAPABILITIES.includes("issuer-acme-revocation-v1")) {
      return { status: "blocked", errorMessage: "issuer revocation is not qualified in this build", issuerRevocationResult: { outcome: "refused" } };
    }
    const snapshot = job.payload?.issuerRevocation;
    if (jobMode !== "real" || execution.dryRun !== false || !claimId || job.claimId !== claimId || job.jobId !== jobId || !snapshot || snapshot.workspaceId !== job.workspaceId || snapshot.agentId !== job.agentId || !stateDir) {
      return { status: "blocked", errorMessage: "issuer revocation execution prerequisites unavailable", issuerRevocationResult: { outcome: "refused" } };
    }
    const assertClaim = async () => {
      if (signal?.aborted) throw new Error("claim unavailable");
      const gate = await renewJobLeaseOrAbort({ ...leaseOpts, required: true });
      if (!gate || gate.ok === false || signal?.aborted) throw new Error("claim unavailable");
    };
    const { executeIssuerRevocation, reportIssuerRevocation } = require("./revocation/issuer-execution");
    const result = await executeIssuerRevocation({ snapshot, jobId, claimId, stateDir, mappings: executionContext.issuerRevocationMappings, observedRevocation: executionContext.observedRevocation, policyEngine, assertClaim, signal });
    return reportIssuerRevocation(result);
  }

  if (action === "verify-issuer-revocation") {
    // Read-only: no account, journal or helper. Any failure leaves no status.
    if (process.platform !== "linux" || !AGENT_DECLARED_CAPABILITIES.includes("issuer-acme-revocation-v1")) {
      return { status: "failed", errorMessage: "issuer revocation check is not qualified in this build" };
    }
    if (!claimId || job.claimId !== claimId || job.jobId !== jobId) {
      return { status: "failed", errorMessage: "issuer revocation check prerequisites unavailable" };
    }
    const { verifyIssuerRevocation } = require("./revocation/issuer-verification");
    try {
      return await verifyIssuerRevocation({
        identity: { workspaceId: job.workspaceId, agentId: job.agentId },
        check: job.payload?.issuerRevocationCheck,
        observedRevocation: executionContext.observedRevocation,
      });
    } catch (_) {
      return { status: "failed", errorMessage: "issuer revocation check could not run" };
    }
  }

  if (action === "deploy" && typeof job.certificatePem !== "string") {
    // Base-payload deviation: deploy needs certificate bytes from the control
    // plane and the base payload has no such field (awaiting the deploy
    // job-type contract).
    return {
      status: "blocked",
      errorMessage:
        "deploy job carries no certificatePem field; the job payload " +
        "does not define one yet (awaiting the deploy job contract), so " +
        "there is nothing to deploy",
    };
  }

  if (action === "distribute-trust" || action === "revoke-trust") {
    // Mirrors the renew/deploy/reload ordering below: signed job.mode wins;
    // local execution.dryRun only refuses a real job outright.
    // executeTrustJob's own jobMode==="dry_run" branch already returns
    // dry_run_complete with no mutation attempted.
    if (jobMode !== "dry_run" && execution.dryRun === true) {
      return {
        status: "blocked",
        errorMessage:
          "refusing mode:\"real\" job because local execution.dryRun is true; " +
          "set execution.dryRun to false to perform real side effects, or ask " +
          "the control plane for a mode:\"dry_run\" job",
      };
    }
    return executeTrustJob({
      job,
      jobId,
      action,
      jobMode,
      policyEngine,
      client: claimBoundClient,
      log,
      leaseOpts,
      executionContext,
      onBeforeMutation: markMutation,
      trustStoreSeams,
    });
  }

  if (action === "reconcile-from-store") {
    if (execution.dryRun === true) return {status:"blocked",errorMessage:"material_local_dry_run_required"};
    const scope=job.materialReconciliation;
    if (!scope || !scope.originalJobId || !scope.intent || !claimId || jobMode!=="real")
      return {status:"blocked",errorMessage:"material_reconciliation_scope_invalid"};
    const {providerOf,providerCapability}=require("../vendor/contracts/material-provider.cjs");
    const required=[providerCapability(providerOf(scope.intent)),"deploy-from-store-v1",
      ...windowsMaterialRequirements(scope.intent)];
    if(scope.intent.activationPolicy?.independentStaging===true || scope.intent.preparationOnly===true)required.push("material-consumer-staging-v1");
    if(required.some(capability=>!AGENT_DECLARED_CAPABILITIES.includes(capability)))return {status:"blocked",errorMessage:"material_capability_unqualified"};
    if(!["linux","win32"].includes(process.platform))return {status:"blocked",errorMessage:"material_platform_unqualified"};
    const checkLease=async()=>{const gate=await renewJobLeaseOrAbort({...leaseOpts,required:true});if(gate?.ok===false)throw Object.assign(new Error("material_lease_unavailable"),{code:"material_lease_unavailable"});};
    try{
      const observed=await reconcilePinnedDeployment({job:{...job,materialDeployment:scope.intent},bindings:executionContext.materialBindings,
        stores:executionContext.materialStores,stateDir,policyEngine,checkLease,originalJobId:scope.originalJobId});
      return {status:"succeeded",reconciliationReceipt:{schemaVersion:1,workspaceId:job.workspaceId,
        originalJobId:scope.originalJobId,groupId:scope.intent.groupId,
        bindingId:observed.bindingId,materialVersionId:scope.intent.materialVersionId,generation:observed.generation,
        fingerprintSha256:observed.fingerprintSha256,
        proofKind:observed.installed === false ? "absent" : scope.intent.preparationOnly === true ? "staged" : "deployed",
        observedAt:new Date().toISOString()}};
    }catch(error){return {status:"blocked",errorMessage:/^material_[a-z_]+$/.test(error.code||"")?error.code:"material_reconciliation_failed"};}
  }

  if (job.publication || action === "deploy-from-store" || action==="cleanup-from-store") {
    // Same rule as AD CS: advertisement filtering is not enough. A signed job
    // that reaches this process must still stop when the release manifest has
    // not qualified material distribution.
    const requiredMaterialCapabilities = [];
    const { providerOf, providerCapability } = require("../vendor/contracts/material-provider.cjs");
    const materialProvider = providerOf(job.publication || job.materialDeployment || job.materialCleanup);
    const materialProviderCapability = providerCapability(materialProvider);
    const windowsPublication = isWindows() && Boolean(job.publication);
    if (job.publication) {
      requiredMaterialCapabilities.push(
        materialProviderCapability,
        "certificate-publication-v1",
        ...(windowsPublication ? [WINDOWS_OPENBAO_PUBLICATION_CAPABILITY] : []),
      );
    }
    if (action === "deploy-from-store") {
      requiredMaterialCapabilities.push(
        materialProviderCapability,
        "deploy-from-store-v1",
        ...windowsMaterialRequirements(job.materialDeployment),
      );
      if (job.materialDeployment?.activationPolicy?.independentStaging === true || job.materialDeployment?.preparationOnly === true)
        requiredMaterialCapabilities.push("material-consumer-staging-v1");
    }
    if(action==="cleanup-from-store")requiredMaterialCapabilities.push(materialProviderCapability,
      require("../vendor/contracts/material-cleanup.cjs").cleanupCapability(providerOf(job.materialCleanup)) || "material-cleanup-unsupported");
    const missingMaterialCapability = requiredMaterialCapabilities.find(
      (capability) => !AGENT_DECLARED_CAPABILITIES.includes(capability),
    );
    if (missingMaterialCapability) {
      return {
        status: "blocked",
        errorMessage: `this build has not qualified ${missingMaterialCapability}; material distribution jobs are refused`,
      };
    }
    if (jobMode !== "dry_run" && (typeof claimId !== "string" || claimId.length === 0)) return {status:"blocked",errorMessage:"material_claim_required"};
    if (process.platform !== "linux" && !windowsPublication && !(isWindows() && action === "deploy-from-store")) return { status: "blocked", errorMessage: "material_platform_unqualified" };
    // Windows publication uses exportable PEM from the ACME domain lane.
    // Require a controller certificate UUID before building an NTFS key path.
    if (windowsPublication && (materialProvider !== "openbao-kv2" || action !== "renew" ||
        job.target?.type !== "domain" || job.keyMode !== "vault-managed" ||
        resolveJobIssuerKind(job).kind !== "acme" || job.acmeKind !== "acme.sh" ||
        typeof job.certificateId !== "string" || !MATERIAL_UUID.test(job.certificateId))) {
      return { status: "blocked", errorMessage: "material_windows_policy_denied" };
    }
    if (jobMode !== "dry_run" && execution.dryRun === true) return { status: "blocked", errorMessage: "material_local_dry_run_required" };
    const stateDir = resolveAgentStateDir(executionContext);
    const checkLease = async () => {
      const gate = await renewJobLeaseOrAbort({ ...leaseOpts, required: true });
      if (gate?.ok === false) { const error = new Error("material_lease_unavailable"); error.code = "material_lease_unavailable"; throw error; }
    };
    try {
      // Dry-run and real execution share the same platform/target preflight.
      if (job.materialDeployment) resolveBindingPolicy(job,executionContext.materialBindings,policyEngine);
      if (jobMode === "dry_run") {
        resolveStore(executionContext.materialStores, { ...(job.publication || job.materialDeployment || job.materialCleanup), workspaceId: job.workspaceId });
        if (job.materialDeployment) resolveBindingPolicy(job,executionContext.materialBindings,policyEngine);
        return { status: "dry_run_complete", keyRotated: null };
      }
      if (action === "cleanup-from-store") return await require("./material-store/cleanup").executeMaterialCleanup({
        job, stores: executionContext.materialStores, stateDir, checkLease, onBeforeMutation: markMutation,
        recoveryOnly: executionContext.materialRecoveryOnly === true,
      });
      if (action === "deploy-from-store") return await executePinnedDeployment({
        job, stores: executionContext.materialStores, bindings: executionContext.materialBindings,
        stateDir, policyEngine, checkLease, recoveryOnly: executionContext.materialRecoveryOnly === true,
        onBeforeMutation: markMutation, signal,
        reload: async (reloadService, reloadCommandRefs) => {
          if (!reloadService) return false;
          const outcome = await maybeReloadForJob({ job: { ...job, reloadService, reloadCommandRefs }, jobId,
            policyEngine, client: claimBoundClient, log, leaseOpts, onBeforeMutation: markMutation });
          return outcome === null || outcome.status === "succeeded";
        },
      });
      if (action !== "renew") return { status: "blocked", errorMessage: "material_publication_action_invalid" };
      return await withPublicationSession({ job, stores: executionContext.materialStores, stateDir, keysDir: execution.keysDir }, async (session) => {
        const recovered = await session.recover(checkLease);
        if (recovered) return recovered;
        if (executionContext.materialRecoveryOnly) { const error = new Error("material_issuance_uncertain"); error.code = "material_issuance_uncertain"; throw error; }
        await checkLease();
        session.start();
        return executeRenewJob({ job, jobId, policyEngine, client: claimBoundClient,
          executionContext, log, leaseOpts, signal, onBeforeMutation: markMutation, publication: session });
      });
    } catch (error) {
      // These failures are raised by local configuration admission, before
      // fetching material or creating a side-effect marker. Do not invent an
      // uncertain installation. A recovery-only attempt still preserves its
      // earlier unresolved execution fence.
      if (executionContext.materialRecoveryOnly !== true && [
        "material_binding_policy_denied", "material_destination_denied",
        "material_platform_unqualified", "material_windows_policy_denied", "material_probe_config_invalid",
        "material_intent_invalid", "material_scope_denied", "material_store_config_invalid",
        "material_activation_policy_denied", "material_maintenance_window_closed",
        "material_staging_policy_denied", "material_activation_authorization_expired",
      ].includes(error.code)) {
        return { status: "blocked", errorMessage: error.code };
      }
      return { status: "orphaned_unknown_effect", errorMessage:
        /^material_[a-z_]+$/.test(error.code || "") ? error.code : "material_execution_failed" };
    }
  }

  if (
    action !== "renew" &&
    action !== "continue-enrollment" &&
    action !== "adcs-installation-proof" &&
    action !== "deploy" &&
    action !== "reload"
  ) {
    return {
      status: "blocked",
      errorMessage: `unsupported job action "${String(action)}"`,
    };
  }

  let resolvedIssuerKind = null;
  if (action === "renew" || action === "continue-enrollment" || action === "adcs-installation-proof") {
    resolvedIssuerKind = resolveJobIssuerKind(job);
    if (executionContext.observedAdmission && resolvedIssuerKind.kind !== "adcs") {
      return { status: "blocked", errorMessage: "Observed qualification requires an AD CS issuer" };
    }
    if (resolvedIssuerKind.error) {
      return { status: "blocked", errorMessage: boundErrorMessage(resolvedIssuerKind.error) };
    }
    // Refused here, not only by the claim filter: a job that reaches the
    // agent anyway must not run AD CS on a build that has not qualified it.
    if (
      resolvedIssuerKind.kind === "adcs" &&
      !AGENT_DECLARED_CAPABILITIES.includes(ADCS_ENROLL_CAPABILITY)
    ) {
      return {
        status: "blocked",
        errorMessage: `this build has not qualified ${ADCS_ENROLL_CAPABILITY}; AD CS jobs are refused`,
      };
    }
  }

  // Windows CNG enrollment creates a fresh non-exportable key. Refuse an
  // explicit reuse request before planning or any lock/native/CA mutation;
  // a dry run must not advertise a plan the real executor cannot honor.
  if (action === "renew" && resolvedIssuerKind.kind === "acme" &&
      job.keyMode === "os-store-managed" && job?.target?.type === "windows-iis" &&
      job.keyRotation === false) {
    return {
      status: "blocked",
      keyRotated: null,
      errorMessage: "WINDOWS_ACME_KEY_REUSE_UNSUPPORTED: Windows CNG renewal requires a fresh key; set keyRotation to true",
    };
  }

  // B4: signed job.mode wins. Local execution.dryRun may only refuse a
  // real job outright — never silently swap in the dry-run code path.
  if (jobMode === "dry_run") {
    return executeDryRunPlan({
      job,
      jobId,
      action,
      client: claimBoundClient,
      policyEngine,
      executionContext,
      observedAt,
    });
  }

  if (execution.dryRun === true) {
    return {
      status: "blocked",
      errorMessage:
        "refusing mode:\"real\" job because local execution.dryRun is true; " +
        "set execution.dryRun to false to perform real side effects, or ask " +
        "the control plane for a mode:\"dry_run\" job",
    };
  }

  if (action === "adcs-installation-proof") {
    if (resolvedIssuerKind.kind !== "adcs" || !AGENT_DECLARED_CAPABILITIES.includes("adcs-store-proof-only-v1")) {
      return { status: "blocked", errorMessage: "AD CS installation proof is not qualified in this agent build" };
    }
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
    return require("./adcs-proof-only").executeAdcsProofOnly({ job, jobId, claimId, client: claimBoundClient,
      stateDir, execFileImpl: executionContext.windowsExecFileImpl, signal, reportEvidence: reportStepEvidence });
  }

  if (action === "continue-enrollment") {
    if (resolvedIssuerKind.kind === "acme" && job.keyMode === "os-store-managed" && job?.target?.type === "windows-cert-store") {
      return executeWindowsIisRenewJob({ job, signal, jobId, policyEngine, client: claimBoundClient,
        receiptClient: leaseClient ? bindEvidenceClientToClaim(leaseClient, claimId) : null,
        executionContext, log, leaseOpts, onBeforeMutation: markMutation, journalCtx, recoveryOnly: true });
    }
    if (resolvedIssuerKind.kind !== "adcs") {
      return {
        status: "blocked",
        errorMessage: "continue-enrollment requires issuerKind adcs",
      };
    }
    return getAdcsWindowsIisExecutors().executeWindowsIisContinueEnrollmentJob({
      job,
      jobId,
      client: claimBoundClient,
      executionContext: { ...executionContext, jobAbortSignal: signal, adcsExpectedIdentityClient: leaseClient ? bindEvidenceClientToClaim(leaseClient, claimId) : null },
      log,
      leaseOpts,
      onBeforeMutation: markMutation,
    });
  }

  if (action === "renew") {
    // AD CS must never fall through to the ACME file-based renew path.
    if (resolvedIssuerKind.kind === "adcs") {
      if (isAdcsWindowsTarget(job)) {
        return getAdcsWindowsIisExecutors().executeWindowsIisAdcsRenewJob({
          job,
          jobId,
          client: claimBoundClient,
          executionContext: { ...executionContext, jobAbortSignal: signal, adcsExpectedIdentityClient: leaseClient ? bindEvidenceClientToClaim(leaseClient, claimId) : null },
          log,
          leaseOpts,
          onBeforeMutation: markMutation,
          journalCtx,
        });
      }
      return {
        status: "blocked",
        errorMessage: boundErrorMessage(
          "AD CS renew requires keyMode os-store-managed and a Windows certificate target",
        ),
      };
    }
    // ADR-0012 decisions 9/13: a renew job whose custody is
    // os-store-managed against a windows-iis target takes the CNG-native
    // path (key generated inside the CNG store, IIS/http.sys rebind,
    // retention-ledger bookkeeping) instead of the file-based
    // key/CSR/deploy path every other keyMode uses. keyMode gating here is
    // defense in depth: apps/api/services/certops/jobs.js's
    // AGENT_DEPLOYABLE_KEY_MODES is the control-plane's own gate on
    // dispatching such a job at all.
    if (job.keyMode === "os-store-managed" && ["windows-iis", "windows-cert-store"].includes(job?.target?.type)) {
      return executeWindowsIisRenewJob({
        job,
      signal,
        jobId,
        policyEngine,
        client: claimBoundClient,
        receiptClient: leaseClient ? bindEvidenceClientToClaim(leaseClient, claimId) : null,
        executionContext,
        log,
        leaseOpts,
        onBeforeMutation: markMutation,
        journalCtx,
      });
    }
    return executeRenewJob({
      job,
      signal,
      jobId,
      policyEngine,
      client: claimBoundClient,
      executionContext,
      log,
      leaseOpts,
      onBeforeMutation: markMutation,
    });
  }
  if (action === "deploy") {
    return executeDeployJob({
      job,
      jobId,
      policyEngine,
      client: claimBoundClient,
      executionContext,
      log,
      leaseOpts,
      onBeforeMutation: markMutation,
    });
  }
  return executeReloadJob({
    job,
    jobId,
    policyEngine,
    client: claimBoundClient,
    log,
    leaseOpts,
    onBeforeMutation: markMutation,
  });
}

/**
 * Dry-run preflight/plan (job.mode === "dry_run"): validate the steps that
 * WOULD run (CA endpoint, command ref, deploy path, etc.) without any
 * mutation (no key generation, ACME order, DNS mutation, deploy write, or
 * reload). Returns dry_run_complete — never succeeded (COORDINATION-B4).
 *
 * @param {object} params
 * @returns {Promise<{ status: "dry_run_complete"|"rejected"|"failed"|"blocked", keyRotated: null, errorMessage: null|string, rejectionReason?: string }>}
 */
async function executeDryRunPlan({
  job,
  jobId,
  action,
  client,
  policyEngine,
  executionContext,
  observedAt,
}) {
  const plannedSteps = {
    renew: [
      "keys: reuse or generate the certificate key under the configured keysDir",
      "csr: build a CSR with CN from target.reference",
      "acme: run the allowlisted ACME command against job.caEndpoint",
      "deploy: atomically install the renewed certificate at the resolved certPath",
      "reload: validate-then-reload the target service when the job requests it",
      "verify: fingerprint the deployed certificate",
    ],
    deploy: [
      "deploy: atomically install the job-supplied certificate at the resolved certPath",
      "reload: validate-then-reload the target service when the job requests it",
      "verify: fingerprint the deployed certificate",
    ],
    reload: [
      "reload: validate-then-reload the target service via allowlisted command profiles",
    ],
    "continue-enrollment": [
      "enrollment: verify the local RequestId journal matches the signed enrollment snapshot",
      "adcs: retrieve the pending certificate from the CA (certreq -retrieve)",
      "adcs: accept the certificate into the CNG store (certreq -accept)",
      "deploy: bind the issued certificate to the windows-iis site",
      "verify: fingerprint the deployed certificate",
    ],
  }[action];

  if (!Array.isArray(plannedSteps)) {
    return {
      status: "blocked",
      keyRotated: null,
      errorMessage: boundErrorMessage(
        `dry-run is not implemented for action ${JSON.stringify(action)}`,
      ),
    };
  }

  const preflightIssues = [];

  if (action === "continue-enrollment") {
    if (job?.keyMode !== "os-store-managed" || job?.target?.type !== "windows-iis") {
      preflightIssues.push(
        "continue-enrollment requires keyMode os-store-managed and a windows-iis target",
      );
    } else if (
      !isNonEmptyStringValue(job?.target?.store) ||
      job?.target?.binding === null ||
      typeof job?.target?.binding !== "object" ||
      !isNonEmptyStringValue(job?.target?.binding?.site) ||
      !Number.isInteger(job?.target?.binding?.port)
    ) {
      preflightIssues.push(
        "windows-iis target requires target.store and target.binding.{site,port}",
      );
    }
    if (job?.enrollment === null || typeof job?.enrollment !== "object") {
      preflightIssues.push("continue-enrollment job carries no enrollment snapshot");
    } else {
      if (!isNonEmptyStringValue(job.enrollment.snapshotB64)) {
        preflightIssues.push("enrollment.snapshotB64 is missing");
      }
      if (!isNonEmptyStringValue(job.enrollment.snapshotSha256)) {
        preflightIssues.push("enrollment.snapshotSha256 is missing");
      }
    }
  }

  if (action === "renew" || action === "deploy") {
    if (job?.target?.type === "windows-iis") {
      if (
        !isNonEmptyStringValue(job?.target?.store) ||
        job?.target?.binding === null ||
        typeof job?.target?.binding !== "object" ||
        !isNonEmptyStringValue(job?.target?.binding?.site) ||
        !Number.isInteger(job?.target?.binding?.port)
      ) {
        preflightIssues.push(
          "windows-iis target requires target.store and target.binding.{site,port}",
        );
      }
    } else {
      const certPath = resolveJobCertPath(job);
      if (certPath === null) {
        preflightIssues.push(
          "no deploy destination (neither job.certPath nor an absolute-path target.reference)",
        );
      } else {
        const pathVerdict = policyEngine.checkPath(certPath);
        if (!pathVerdict.allowed) {
          return {
            status: "rejected",
            rejectionReason: pathVerdict.rejectionReason,
            keyRotated: null,
            errorMessage: boundErrorMessage(pathVerdict.detail),
          };
        }
      }
    }
  }

  if (action === "renew") {
    if (typeof job?.target?.reference !== "string" || job.target.reference.length === 0) {
      preflightIssues.push("renew job has no target.reference for the certificate CN");
    }
    if (typeof job.commandRef !== "string" || job.commandRef.length === 0) {
      preflightIssues.push("renew job carries no commandRef");
    } else {
      const commandVerdict = policyEngine.checkCommandRef(job.commandRef);
      if (!commandVerdict.allowed) {
        return {
          status: "rejected",
          rejectionReason: commandVerdict.rejectionReason,
          keyRotated: null,
          errorMessage: boundErrorMessage(commandVerdict.detail),
        };
      }
    }
    if (typeof job.caEndpoint !== "string" || job.caEndpoint.length === 0) {
      preflightIssues.push("renew job carries no caEndpoint");
    } else {
      const caVerdict = policyEngine.checkCaEndpoint(job.caEndpoint);
      if (!caVerdict.allowed) {
        return {
          status: "rejected",
          rejectionReason: caVerdict.rejectionReason,
          keyRotated: null,
          errorMessage: boundErrorMessage(caVerdict.detail),
        };
      }
    }
    if (typeof job.dnsProvider === "string" && job.dnsProvider.length > 0) {
      const dnsVerdict = policyEngine.checkDnsProvider(job.dnsProvider);
      if (!dnsVerdict.allowed) {
        return {
          status: "rejected",
          rejectionReason: dnsVerdict.rejectionReason,
          keyRotated: null,
          errorMessage: boundErrorMessage(dnsVerdict.detail),
        };
      }
    }
    if (typeof job.dnsZone === "string" && job.dnsZone.length > 0) {
      const zoneVerdict = policyEngine.checkDnsZone(job.dnsZone);
      if (!zoneVerdict.allowed) {
        return {
          status: "rejected",
          rejectionReason: zoneVerdict.rejectionReason,
          keyRotated: null,
          errorMessage: boundErrorMessage(zoneVerdict.detail),
        };
      }
    }
    if (job.challengeType !== undefined && preflightIssues.length === 0) {
      const sansResolved = resolveJobSans(job);
      const http01 = sansResolved?.error
        ? { ok: false, detail: sansResolved.error }
        : selectWebroot({
            job,
            domains: sansResolved?.sans ?? [job.target.reference],
            acmeKind: SUPPORTED_ACME_KINDS.includes(job.acmeKind) ? job.acmeKind : "certbot",
            policyEngine,
            executionContext,
          });
      if (http01 && !http01.ok) return { ...resultForUnissuedOutcome(webrootRefusal(http01, jobId)), keyRotated: null };
    }
  }

  if (action === "reload" || (action !== "reload" && typeof job.reloadService === "string" && job.reloadService.length > 0)) {
    const refs = job.reloadCommandRefs;
    if (refs && typeof refs === "object") {
      for (const refName of ["validate", "reload"]) {
        if (typeof refs[refName] === "string" && refs[refName].length > 0) {
          const verdict = policyEngine.checkCommandRef(refs[refName]);
          if (!verdict.allowed) {
            return {
              status: "rejected",
              rejectionReason: verdict.rejectionReason,
              keyRotated: null,
              errorMessage: boundErrorMessage(verdict.detail),
            };
          }
        }
      }
    } else if (action === "reload") {
      preflightIssues.push("reload job carries no reloadCommandRefs");
    }
  }

  if (preflightIssues.length > 0) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: boundErrorMessage(
        `dry-run preflight failed: ${preflightIssues.join("; ")}`,
      ),
    };
  }

  const items = plannedSteps.map((description, index) =>
    buildEvidenceItem({
      eventType: "policy.checked",
      observedAt,
      summary: `Dry run plan for ${action} job ${jobId}, step ${index + 1}/${plannedSteps.length}: ${description}. No side effects were performed.`,
      metadata: [
        { name: "dryRun", value: true },
        { name: "jobMode", value: "dry_run" },
        { name: "action", value: action },
        { name: "planStep", value: index + 1 },
      ],
    }),
  );
  await reportStepEvidence(client, jobId, items);
  return { status: "dry_run_complete", keyRotated: null, errorMessage: null };
}

/**
 * discardStagedKey is best-effort by design (see its docblock: throwing on the
 * failure paths that call it is what orphaned keys in the first place). That
 * makes an unremovable staging file silent, which is the opposite problem. This
 * wrapper is the single place that turns a residual private key into an operator
 * -visible warning, naming the path so it can be removed by hand. It never
 * throws, so it is safe in catch blocks and after a failed tail.
 *
 * @param {object} input
 * @returns {void}
 */
function discardStagedKeyReportingResidue({ keyPath, stagedKeyPath, log, jobId }) {
  const outcome = discardStagedKey({ keyPath, stagedKeyPath });
  if (outcome && outcome.residualPath && log && typeof log.warn === "function") {
    log.warn(
      `job ${jobId}: staged private key could not be removed and remains on disk ` +
        `at ${outcome.residualPath}; delete it manually (${outcome.error})`,
    );
  }
}

/**
 * Full renew chain: keys -> csr -> acme -> deploy -> reload (optional) ->
 * verify. Honors flattened renewal-profile execution fields when present
 * (sans, keyAlgorithm/keySize, preferredChain, eabRef/accountRef,
 * deploymentTargets); falls back to single-CN / default key / single
 * certPath for base payloads (see module docblock).
 *
 * @param {object} params
 * @returns {Promise<object>} reportResult fields
 */
async function executeRenewJob({
  job,
  signal = null,
  jobId,
  policyEngine,
  client,
  executionContext,
  log,
  leaseOpts = null,
  onBeforeMutation = null,
  publication = null,
}) {
  const { execution } = executionContext;
  const commonName = job?.target?.reference;
  if (typeof commonName !== "string" || commonName.length === 0) {
    return {
      status: "failed",
      errorMessage: "renew job has no target.reference to use as the certificate CN",
    };
  }

  // Structural gate on certificateId BEFORE it is ever interpolated into a
  // keysDir filesystem path (see isValidCertificateId doc comment): the
  // Ed25519 signature proves provenance of the bytes, not that the content
  // matches job-payload.schema.json's certificateId pattern/length.
  if (!isValidCertificateId(job.certificateId)) {
    return {
      status: "failed",
      errorMessage: boundErrorMessage(
        `renew job has a missing or malformed certificateId (expected 1-128 chars ` +
          `matching ^[A-Za-z0-9_.:-]+$, got ${JSON.stringify(job.certificateId)})`,
      ),
    };
  }

  const sansResolved = resolveJobSans(job);
  if (sansResolved && sansResolved.error) {
    return { status: "failed", errorMessage: sansResolved.error };
  }
  const domains =
    sansResolved && Array.isArray(sansResolved.sans)
      ? sansResolved.sans
      : [commonName];
  // CN is the first SAN by convention; prefer target.reference when it is
  // already in the approved SAN list so inventory CN and SAN stay aligned.
  const csrCommonName = domains.includes(commonName) ? commonName : domains[0];

  const deployTargetsResolved = publication ? { targets: [] } : resolveJobDeployTargets(job);
  if (deployTargetsResolved.error) {
    return { status: "failed", errorMessage: deployTargetsResolved.error };
  }
  const deployTargets = deployTargetsResolved.targets;

  // Fail-fast policy preflight, BEFORE any mutation (keygen/ACME order/
  // lease renew): mirrors executeDryRunPlan's dnsProvider/dnsZone/path
  // checks so a policy-disallowed job never burns an ACME rate-limit slot
  // or generates a key it can never deploy. buildSignedJobPolicyDescriptor
  // already gated job.dnsZone/dnsProvider/target.reference once at claim
  // time (handleSignedJob step 4) against the SAME policy engine; this is
  // deliberate defense-in-depth re-verification at the point closest to
  // the actual mutating steps, and also extends coverage to every
  // deployTargets[] destination (claim-time only sees target.reference).
  for (const deployTarget of deployTargets) {
    if (typeof deployTarget.certPath === "string" && deployTarget.certPath.length > 0) {
      const pathVerdict = policyEngine.checkPath(deployTarget.certPath);
      if (!pathVerdict.allowed) {
        return {
          status: "rejected",
          rejectionReason: pathVerdict.rejectionReason,
          errorMessage: boundErrorMessage(pathVerdict.detail),
        };
      }
    }
  }
  if (typeof job.dnsProvider === "string" && job.dnsProvider.length > 0) {
    const dnsVerdict = policyEngine.checkDnsProvider(job.dnsProvider);
    if (!dnsVerdict.allowed) {
      return {
        status: "rejected",
        rejectionReason: dnsVerdict.rejectionReason,
        errorMessage: boundErrorMessage(dnsVerdict.detail),
      };
    }
  }
  if (typeof job.dnsZone === "string" && job.dnsZone.length > 0) {
    const zoneVerdict = policyEngine.checkDnsZone(job.dnsZone);
    if (!zoneVerdict.allowed) {
      return {
        status: "rejected",
        rejectionReason: zoneVerdict.rejectionReason,
        errorMessage: boundErrorMessage(zoneVerdict.detail),
      };
    }
  }

  const acmeKind = SUPPORTED_ACME_KINDS.includes(job.acmeKind) ? job.acmeKind : "certbot";
  const http01 = selectWebroot({ job, domains, acmeKind, policyEngine, executionContext });
  if (http01 && !http01.ok) {
    const refusal = webrootRefusal(http01, jobId);
    await reportIssuanceEvidence(client, jobId, refusal);
    return resultForUnissuedOutcome(refusal);
  }

  if (typeof job.commandRef !== "string" || job.commandRef.length === 0) {
    return {
      status: "failed",
      errorMessage: "renew job carries no commandRef naming an allowlisted ACME command",
    };
  }
  const commandVerdict = policyEngine.checkCommandRef(job.commandRef);
  if (!commandVerdict.allowed) {
    return {
      status: "rejected",
      rejectionReason: commandVerdict.rejectionReason,
      errorMessage: boundErrorMessage(commandVerdict.detail),
    };
  }

  if (typeof job.caEndpoint !== "string" || job.caEndpoint.length === 0) {
    return {
      status: "failed",
      errorMessage: "renew job carries no caEndpoint",
    };
  }

  const keyAlgMapped = mapJobKeyAlgorithm(job);
  if (keyAlgMapped && keyAlgMapped.error) {
    return { status: "failed", errorMessage: keyAlgMapped.error };
  }

  let eabCredentials = null;
  const eabAccountRef = resolveJobEabAccountRef(job);
  if (eabAccountRef !== null) {
    try {
      eabCredentials = resolveAcmeAccountCredentials(eabAccountRef, {
        acmeAccounts: executionContext.acmeAccounts,
      });
    } catch (err) {
      return {
        status: "failed",
        errorMessage: boundErrorMessage(
          `renew job requires ACME account/EAB credentials for ref ${JSON.stringify(eabAccountRef)} ` +
            `but they are not available locally: ${err.message}`,
        ),
      };
    }
  }

  let certbotAccount = null;
  if (job.certbotAccount) {
    try {
      certbotAccount = require("./issuers/certbot-account").resolveAccount({ job, mappings: executionContext.issuerRevocationMappings, stateDir: path.dirname(execution.keysDir), policyEngine });
    } catch (_) {
      return { status: "blocked", errorMessage: "certbot account policy unavailable" };
    }
  } else if (AGENT_DECLARED_CAPABILITIES.includes("certbot-account-evidence-v1")) {
    certbotAccount = require("./issuers/certbot-account").mappedAccount({
      job, mappings: executionContext.issuerRevocationMappings, stateDir: path.dirname(execution.keysDir), policyEngine,
      onUnusable: () => emitLog(log, `job ${jobId}: no usable Certbot account is mapped to this certificate; renewal continues without account evidence`),
    });
  }
  const issuer = createAcmeIssuer({
    acmeKind,
    signal,
    argv: commandVerdict.argv,
    caEndpoint: job.caEndpoint,
    preferredChain: resolveJobPreferredChain(job),
    certbotAccountId: certbotAccount?.accountId,
    eabCredentials,
    http01: http01 && { webroot: http01.webroot, protectedPaths: http01.protectedPaths },
    // ACME account/state nests under the agent config/state dir. keysDir
    // defaults to <configDir>/keys, so its parent is that state dir.
    stateDir: path.dirname(execution.keysDir),
    scratchDir: execution.keysDir,
    jobId,
    checkCaEndpoint: (endpoint) => policyEngine.checkCaEndpoint(endpoint),
    execFileImpl: executionContext.acmeExecFileImpl,
    info: emitInfo,
  });

  // Step 1: keys. Reuse-if-exists unless job.keyRotation is truthy
  // (forward-compatible field, absent from the base schema). Rotation
  // stages the new key alongside the live path and never overwrites it
  // until deployCertificateAndKey promotes the matched pair.
  {
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
  }
  if (typeof onBeforeMutation === "function") onBeforeMutation("keygen");
  emitInfo(`job ${jobId}: generating/reusing private key for CN ${csrCommonName}`);
  fs.mkdirSync(execution.keysDir, { recursive: true });
  const keyPath = path.join(execution.keysDir, `${job.certificateId}.key.pem`);
  const deployedCertificatePem = readDeployedCertificatePem(deployTargets);
  if (deployedCertificatePem && deployedCertificatePem.unreadable) {
    return {
      status: "failed",
      errorMessage: boundErrorMessage(
        "deployed certificate could not be read to verify the agent custody key",
      ),
      keyRotated: false,
    };
  }
  const custodyChoice = resolveAgentCustodyKey(
    execution.keysDir,
    job.certificateId,
    fs,
    deployedCertificatePem ? { certificatePem: deployedCertificatePem } : {},
  );
  if (custodyChoice.quarantined && !custodyChoice.path) {
    return {
      status: "failed",
      errorMessage: boundErrorMessage(custodyUnavailableMessage(keyPath)),
      keyRotated: false,
    };
  }
  const forceRotation = job.keyRotation === true;
  let keyExisted = fs.existsSync(keyPath) && !custodyChoice.quarantined;
  let keyRotated = forceRotation || !keyExisted;
  let stagedKeyPath = keyPath;
  let generatedRotationPath = null;
  if (custodyChoice.quarantined && custodyChoice.path) {
    stagedKeyPath = custodyChoice.path;
    keyRotated = true;
  } else if (keyRotated) {
    const generateOpts = {
      keyPath,
      overwrite: forceRotation,
    };
    if (keyAlgMapped && keyAlgMapped.algorithm) {
      generateOpts.algorithm = keyAlgMapped.algorithm;
    }
    const generated = generateKeyPairToFile(generateOpts);
    stagedKeyPath = generated.stagedKeyPath;
    if (stagedKeyPath !== keyPath) generatedRotationPath = stagedKeyPath;
  }

  // Step 2: CSR, always signed with the key that will be deployed (staged on
  // rotation). The issuer writes it to a job-scoped 0600 file under keysDir
  // and removes it, along with any staged chain, whatever the outcome.
  const { csrPem } = generateCsr({
    keyPath: stagedKeyPath,
    subject: { commonName: csrCommonName },
    altNames: domains,
  });

  let certificatePem;
  try {
    // Step 3: issuance.
    {
      const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
      if (leaseGate && leaseGate.ok === false) {
        discardStagedKeyReportingResidue({ keyPath, stagedKeyPath, log, jobId });
        return leaseGate.abort;
      }
    }
    if (typeof onBeforeMutation === "function") onBeforeMutation(issuer.step);
    const issuance = assertIssuanceOutcome(await issuer.submit({ csrPem, domains }));
    await reportIssuanceEvidence(client, jobId, issuance);
    if (issuance.outcome !== "issued") {
      discardStagedKeyReportingResidue({ keyPath, stagedKeyPath, log, jobId });
      const result = resultForUnissuedOutcome(issuance);
      return result.status === "rejected" ? result : { ...result, keyRotated };
    }
    // Steps 4-6 are shared with the deploy action (possibly multi-target).
    certificatePem = issuance.certificatePem;
    if (publication) publication.stage(certificatePem, readProtectedFile(stagedKeyPath),
      computeCertificateFingerprint(certificatePem), keyRotated, generatedRotationPath);
  } catch (err) {
    // Every *returned* failure above discards the staged key explicitly, but a
    // thrown one would skip it. An exception here (issuer crash, unreadable
    // staging dir, lease transport error) would leave a 0600 private key in
    // keysDir forever, since nothing else knows the path. The key is worthless
    // without the certificate that was never issued, but a private key that
    // outlives its job is residue on the one boundary this agent exists to
    // keep clean, so it goes before the error propagates.
    discardStagedKeyReportingResidue({ keyPath, stagedKeyPath, log, jobId });
    throw err;
  }

  if (publication) {
    const checkLease = async () => {
      const gate = await renewJobLeaseOrAbort({ ...leaseOpts, required: true });
      if (gate?.ok === false) { const error = new Error("material_lease_unavailable"); error.code = "material_lease_unavailable"; throw error; }
    };
    const published = await publication.recover(checkLease);
    if (custodyChoice.quarantined && stagedKeyPath !== keyPath) fs.rmSync(stagedKeyPath, { force: true });
    return published;
  }

  let tail;
  try {
    tail = await runDeployReloadVerifyForTargets({
      job,
      jobId,
      policyEngine,
      client,
      certificatePem,
      deployTargets,
      keyPath,
      stagedKeyPath,
      keyRotated,
      requestedSans: domains,
      log,
      leaseOpts,
      onBeforeMutation,
    });
  } catch (err) {
    // Same reasoning as above, for the deploy tail. A multi-target run retains
    // the staging file until the last destination, so a throw part-way through
    // is precisely the case that leaves it behind. Discard is a no-op once the
    // key has been promoted, because promotion consumes the staging file.
    discardStagedKeyReportingResidue({ keyPath, stagedKeyPath, log, jobId });
    throw err;
  }
  if (tail.status !== "succeeded") {
    discardStagedKeyReportingResidue({ keyPath, stagedKeyPath, log, jobId });
  }
  const fileAcmeIssuanceReceipt = tail.status === "succeeded" && certbotAccount
    ? require("./issuers/certbot-account").receiptFor({ account: certbotAccount, certificatePem, operationId: jobId })
    : null;
  if (tail.status === "succeeded" && certbotAccount && !fileAcmeIssuanceReceipt) {
    emitLog(log, `job ${jobId}: Certbot account evidence unavailable after issuance`);
  }
  return { ...tail, keyRotated, ...(fileAcmeIssuanceReceipt ? { fileAcmeIssuanceReceipt } : {}) };
}

/**
 * Steps 4-6 of the CNG-native windows-iis renewal path: complete CNG
 * enrollment (`certreq -accept`), rebind IIS/http.sys and verify with a
 * real TLS handshake, then persist a retention-ledger row for the
 * certificate the binding previously pointed at, all under the per-store
 * mutex (decision 13: "the per-target mutex covers the store as well as
 * the binding, since two jobs racing on the same machine store is as
 * damaging as two racing on one binding").
 *
 * Rollback: deployIisBinding already restores outgoingThumbprint on its
 * own BIND_FAILED/VERIFY_FAILED paths (see ../windows-iis's own doc
 * comment); this function does not attempt a second, redundant rollback
 * on top of that, and never creates a ledger row for a deploy that did
 * not report ok:true (a ledger row records a cutover that happened, not
 * an attempt).
 *
 * @param {object} params
 * @param {object} params.target the single resolved windows-iis deploy target.
 * @param {string} params.stateDir agent state dir (mutex lock file location).
 * @param {string} params.cngWorkDir CNG accept scratch dir.
 * @param {string|null} [params.containerName] the CNG key container
 *   generateCsrViaCng created for this job, if known. Used ONLY to free an
 *   orphaned container on a bare `certreq -accept` failure (see the
 *   accept-failure branch below); never touched on any success path or on
 *   a later addstore/repairstore/delstore-stage failure, since by then the
 *   container is legitimately bound to an enrolled certificate.
 * @returns {Promise<{status: string, keyRotated: null, errorMessage?: string, rejectionReason?: string}>}
 */
// Lazy so createAdcsWindowsIisExecutors can close over runWindowsIisDeployTail
// (defined below) without a temporal dead zone at module load.
let adcsWindowsIisExecutors = null;
function getAdcsWindowsIisExecutors() {
  if (!adcsWindowsIisExecutors) {
    adcsWindowsIisExecutors = createAdcsWindowsIisExecutors({
      resolveAgentStateDir,
      renewJobLeaseOrAbort,
      reportIssuanceEvidence,
      reportStepEvidence,
      reportAdcsExpectedIdentity,
      logStoreAcceptance: (observation) => defaultAgentLogger.info("adcs-store-acceptance-verified-v1", {
        ...observation, workerPid: process.pid,
      }),
      runWindowsIisDeployTail,
      finalizeWindowsIisDeployBookkeeping,
      emitInfo,
      emitLog,
      recordWindowsCngContainer,
      isValidCertificateId,
    });
  }
  return adcsWindowsIisExecutors;
}

/**
 * Idempotent post-cutover evidence + retention ledger. Safe to re-run after a
 * crash that completed IIS TLS verify but not bookkeeping.
 */
async function finalizeWindowsIisDeployBookkeeping({
  jobId,
  client,
  certificatePem,
  target,
  stateDir,
  log,
  boundThumbprint,
  outgoingThumbprint = null,
  skippedMutation = false,
  precedenceWarning = undefined,
  windowsExecFileImpl,
}) {
  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: "deployment.updated",
      observedAt: new Date().toISOString(),
      summary: skippedMutation === true
        ? `IIS binding deploy skipped for job ${jobId}: binding already pointed at this certificate (idempotent); TLS handshake re-verified.`
        : `IIS binding deploy succeeded for job ${jobId}: certificate rebound and TLS-verified.`,
      metadata: [
        { name: "step", value: "iis-bind" },
        { name: "idempotentSkip", value: skippedMutation === true },
        { name: "boundThumbprint", value: boundThumbprint },
        ...(precedenceWarning
          ? [{ name: "precedenceWarning", value: precedenceWarning }]
          : []),
      ],
    }),
  ]);

  const deployedFacts = describeDeployedCertificate(certificatePem);
  const verifyFingerprint = computeCertificateFingerprint(certificatePem);
  const verifyMetadata = [{ name: "step", value: "verify" }];
  if (deployedFacts) {
    for (const [name, value] of [
      ["serialNumber", deployedFacts.serialNumber],
      ["validFrom", deployedFacts.validFrom],
      ["validTo", deployedFacts.validTo],
      ["subject", deployedFacts.subject],
      ["issuer", deployedFacts.issuer],
      [
        "subjectAltNames",
        deployedFacts.dnsSans.length > 0 ? deployedFacts.dnsSans.join(",") : null,
      ],
    ]) {
      if (value !== null) verifyMetadata.push({ name, value });
    }
  }
  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: "validation.passed",
      observedAt: new Date().toISOString(),
      fingerprintSha256: verifyFingerprint,
      summary: `Verified deployed certificate fingerprint for job ${jobId} against the live IIS endpoint.`,
      metadata: verifyMetadata,
    }),
  ]);

  if (
    isNonEmptyStringValue(outgoingThumbprint) &&
    outgoingThumbprint !== boundThumbprint
  ) {
    try {
      await recordSupersededWindowsCertificate({
        jobId,
        stateDir,
        store: target.store,
        oldThumbprint: outgoingThumbprint,
        replacementThumbprint: boundThumbprint,
        log,
        ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
      });
    } catch (err) {
      emitLog(
        log,
        `job ${jobId}: failed to record retention-ledger row for ` +
          `superseded thumbprint ${outgoingThumbprint}; predecessor material ` +
          `remains in the store (safe failure mode): ${err.message}`,
      );
    }
  }
}

/**
 * True only when no store entry references this container or leaf thumbprint.
 * List failures and any association → retain the key (fail closed).
 */
async function cngKeyAbsentFromStoresAfterAcceptFailure({
  containerName,
  expectedThumbprint,
  targetStore,
  execFileImpl,
  listMachineStoreCertificatesImpl = listMachineStoreCertificates,
}) {
  const stores = new Set([CERTREQ_ACCEPT_DEFAULT_STORE, targetStore].filter(Boolean));
  for (const store of stores) {
    let listed;
    try {
      listed = await listMachineStoreCertificatesImpl({
        store,
        ...(execFileImpl ? { execFileImpl } : {}),
      });
    } catch {
      return false;
    }
    if (!listed || listed.ok !== true) return false;
    for (const cert of listed.certificates || []) {
      const thumb = String(cert.thumbprint || "").toUpperCase();
      if (
        typeof expectedThumbprint === "string" &&
        expectedThumbprint.length > 0 &&
        thumb === expectedThumbprint
      ) {
        return false;
      }
      if (
        typeof containerName === "string" &&
        containerName.length > 0 &&
        typeof cert.keyContainer === "string" &&
        cert.keyContainer === containerName
      ) {
        return false;
      }
    }
  }
  return true;
}

/**
 * Complete CNG accept (+ optional mirror) then IIS bind/verify.
 *
 * `startAtStep` lets AD CS install recovery skip steps that inspection
 * already proved complete. Never pass "accept" when the leaf may already
 * be in the store: a bare certreq -accept failure deletes the CNG key.
 *
 * @param {"accept"|"mirror"|"bind"|"verify"} [startAtStep="accept"]
 * @param {(step: string, meta?: object) => void|Promise<void>} [onInstallStep]
 * @param {boolean} [retainKeyOnAcceptFailure=false] AD CS: never delete the
 *   enrollment CNG key on bare accept failure (retry needs the same key).
 * @param {boolean} [requireStoreAbsenceBeforeKeyDelete] deprecated alias for
 *   retainKeyOnAcceptFailure (treated as retain when true).
 * @param {string|null} [journaledPredecessorThumbprint] AD CS: pre-cutover
 *   thumbprint from the enrollment journal. Used for retention bookkeeping
 *   on verify-only / unbound resume when the live binding is already the
 *   new cert or null.
 */
function buildWindowsStoreProofEvidence({ storeEnrollmentId, storeDestinationSha256, facts, fingerprintSha256 }) {
  const metadata = [
    { name: "step", value: "store-verify" }, { name: "store", value: "LocalMachine\\My" },
    { name: "enrollmentId", value: storeEnrollmentId }, { name: "destinationType", value: "windows-cert-store" },
    { name: "destinationSha256", value: storeDestinationSha256 }, { name: "serialNumber", value: facts.serialNumber },
    { name: "validFrom", value: facts.validFrom }, { name: "validTo", value: facts.validTo },
    { name: "subject", value: facts.subject }, { name: "issuer", value: facts.issuer },
    { name: "keyPossessionVerified", value: true }, { name: "machineKey", value: true }, { name: "nonExportable", value: true },
    ...(facts.dnsSans.length ? [{ name: "subjectAltNames", value: facts.dnsSans.join(",") }] : []),
  ].filter((entry) => entry.value !== null && entry.value !== undefined);
  return buildEvidenceItem({ eventType: "validation.passed", observedAt: new Date().toISOString(), fingerprintSha256,
    summary: "Verified certificate and protected key in the Windows machine store.", metadata });
}

async function reportAdcsExpectedIdentity({ client, jobId, claimId, enrollmentId, destinationSha256, csrSpkiSha256, certificatePem }) {
  if (!client || typeof client.reportEvidence !== "function" || typeof claimId !== "string" || !claimId ||
      !/^[a-f0-9]{64}$/.test(destinationSha256 || "") || !/^[a-f0-9]{64}$/.test(csrSpkiSha256 || "")) {
    throw new Error("AD CS expected identity requires an active claim and receipt transport");
  }
  const leaf = new crypto.X509Certificate(certificatePem);
  const leafSpkiSha256 = crypto.createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("hex");
  if (leafSpkiSha256 !== csrSpkiSha256) throw new Error("AD CS issued leaf does not match the recorded CSR");
  const fingerprintSha256 = crypto.createHash("sha256").update(leaf.raw).digest("hex");
  const item = buildEvidenceItem({ eventType: "validation.passed", observedAt: new Date().toISOString(), fingerprintSha256,
    summary: "Validated AD CS issued leaf identity before installation.", metadata: [
      { name: "step", value: "adcs.expected-identity" }, { name: "enrollmentId", value: enrollmentId },
      { name: "destinationSha256", value: destinationSha256 }, { name: "csrSpkiSha256", value: csrSpkiSha256 },
      { name: "leafSpkiSha256", value: leafSpkiSha256 },
    ] });
  const body = buildEvidenceBody({ jobId, evidenceItems: [item], claimId });
  body.evidenceItems[0].evidenceId = crypto.createHash("sha256").update(`adcs-expected:${enrollmentId}:${claimId}:${fingerprintSha256}`).digest("hex");
  assertEvidencePayloadSafe(body);
  await client.reportEvidence(body);
}

async function reportAcmeStoreReceipt(receiptClient, jobId, receipt, claimId) {
  const item = require("./issuers/acme-store-journal").buildAcmeStoreReceiptEvidence(receipt, claimId);
  const body = buildEvidenceBody({ jobId, evidenceItems: [item], claimId });
  // Preserve the claim-specific id after revalidating the evidence item.
  body.evidenceItems[0].evidenceId = item.evidenceId;
  assertEvidencePayloadSafe(body);
  await receiptClient.reportEvidence(body);
}

async function runWindowsStoreConsumerTail({ snapshot, certificatePem, jobId, client, stateDir,
  leaseOpts, onBeforeMutation, signal, windowsExecFileImpl, windowsConnectImpl }) {
  if (!snapshot?.iisConsumers?.length) return { status: "succeeded", keyRotated: null };
  if (!filterRuntimeQualifiedCapabilities(["windows-store-iis-consumers-v1"]).length) {
    return { status: "orphaned_unknown_effect", keyRotated: null, retryableInterrupt: true,
      errorMessage: "Store installation is verified; this build is not qualified for dependent IIS updates." };
  }
  try {
    // Authorization uses the live claim transport. Outcomes remain buffered as evidence.
    const result = await require("./windows-iis/store-consumer-tail").runStoreConsumerTail({
      snapshot, certificatePem, jobId, claimId: leaseOpts?.claimId, client: leaseOpts?.leaseClient, signal,
      acquireLock: () => acquireWindowsStoreLocksWithWait(stateDir, "My"),
      execFileImpl: windowsExecFileImpl, connectImpl: windowsConnectImpl,
      ensureLease: async () => {
        const gate = await renewJobLeaseOrAbort(leaseOpts || {});
        if (gate?.ok === false) throw new Error("Store consumer claim lease is unavailable");
      },
      onBeforeMutation,
      reportOutcome: async (outcome) => reportStepEvidence(client, jobId, [buildEvidenceItem({
        eventType: outcome.ok ? "deployment.updated" : "validation.failed",
        observedAt: new Date().toISOString(),
        summary: outcome.ok ? "Dependent IIS binding updated and verified." : "Store certificate renewed; dependent IIS binding requires attention.",
        metadata: [ { name: "step", value: "windows-store-iis-consumer" },
          { name: "consumerId", value: outcome.id }, { name: "updated", value: outcome.ok },
          { name: "code", value: outcome.code || "VERIFIED" } ],
      })], leaseOpts?.claimId),
    });
    if (!result.allAttempted) throw new Error("Store consumer updates were interrupted");
    return { status: "succeeded", keyRotated: null,
      ...(result.outcomes.some((item) => !item.ok) ? { errorMessage: "Store renewal succeeded; some IIS bindings require attention. See job evidence." } : {}) };
  } catch (error) {
    return { status: "orphaned_unknown_effect", keyRotated: null, retryableInterrupt: true,
      errorMessage: boundErrorMessage(`Store installation is verified; IIS updates require reconciliation: ${error.message}`) };
  }
}

async function runWindowsIisDeployTail({
  jobId,
  client,
  certificatePem,
  target,
  stateDir,
  cngWorkDir,
  log,
  containerName = null,
  leaseOpts = null,
  onBeforeMutation = null,
  onInstallStep = null,
  onStoreAcceptanceVerified,
  storeAcceptanceContext,
  beforeStoreReceiptWrite,
  startAtStep = "accept",
  retainKeyOnAcceptFailure = false,
  requireStoreAbsenceBeforeKeyDelete = false,
  storeValidated = false,
  storeRecovery = false,
  storeEnrollmentId = null,
  storeDestinationSha256 = null,
  storeConsumerSnapshot = null,
  signal,
  journaledPredecessorThumbprint = null,
  windowsExecFileImpl,
  windowsConnectImpl,
  windowsKeySurvivorHelperPath,
}) {
  const requestedAddress = target?.type === "windows-iis" ? target.binding?.address : null;
  if (requestedAddress != null && requestedAddress !== "*" && requestedAddress !== "0.0.0.0") {
    if (typeof requestedAddress !== "string" || requestedAddress.includes("%") || require("node:net").isIP(requestedAddress) === 0 || target.binding?.sniHost) {
      return { status: "blocked", errorMessage: "Explicit IIS address must be an IP literal without an SNI selector" };
    }
    if (!filterQualifiedCapabilities(["iis-explicit-ip-v1"]).length) {
      return { status: "blocked", errorMessage: "Explicit-IP IIS execution is not qualified on this agent" };
    }
  }
  if (target?.type === "windows-cert-store") {
    if (!storeEnrollmentId || !/^[a-f0-9]{64}$/.test(storeDestinationSha256 || "")) {
      return { status: "failed", errorMessage: "store enrollment identity is missing" };
    }
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return { ...leaseGate.abort, status: "orphaned_unknown_effect", retryableInterrupt: true,
      errorMessage: "AD CS installation requires reconciliation after lease loss (needsOperatorReconciliation=true; reconciliationReason=store_installation_uncertain)" };
    const { installStoreOnlyCertificate } = require("./windows-cert-store/store-only");
    const beforeReceiptWrite = beforeStoreReceiptWrite && storeAcceptanceContext
      ? (checkpointSignal, evidence) => beforeStoreReceiptWrite(checkpointSignal, evidence && {
        ...storeAcceptanceContext, ...evidence, jobId, claimId: leaseOpts?.claimId, enrollmentId: storeEnrollmentId, containerName,
      }) : beforeStoreReceiptWrite;
    const installed = await installStoreOnlyCertificate({
      certificatePem, containerName, stateDir, workDir: cngWorkDir,
      mode: storeRecovery ? "recovery" : "initial", certificateValidated: storeValidated,
      onAcceptanceVerified: onStoreAcceptanceVerified,
      beforeReceiptWriteImpl: beforeReceiptWrite,
      onBeforeMutation, onInstallStep, execFileImpl: windowsExecFileImpl, signal,
    });
    if (installed.status !== "succeeded") {
      if (installed.retryableInterrupt === true) return { ...installed, status: "orphaned_unknown_effect",
        errorMessage: `${installed.errorMessage || "Machine store installation requires reconciliation"} (needsOperatorReconciliation=true; reconciliationReason=store_installation_uncertain)` };
      return installed;
    }
    const proof = installed.storeProof;
    const facts = describeDeployedCertificate(certificatePem);
    if (!facts) return { status: "orphaned_unknown_effect", retryableInterrupt: true, errorMessage: "Cannot describe verified store certificate (needsOperatorReconciliation=true; reconciliationReason=store_installation_uncertain)" };
    const evidenceLease = await renewJobLeaseOrAbort(leaseOpts || {});
    if (evidenceLease && evidenceLease.ok === false) return { ...evidenceLease.abort, status: "orphaned_unknown_effect", retryableInterrupt: true, errorMessage: "Store proof requires reconciliation after lease loss (needsOperatorReconciliation=true; reconciliationReason=store_installation_uncertain)" };
    if (typeof onBeforeMutation === "function") onBeforeMutation("report-store-proof");
    await reportStepEvidence(client, jobId, [buildWindowsStoreProofEvidence({ storeEnrollmentId, storeDestinationSha256,
      facts, fingerprintSha256: proof.fingerprintSha256 })], leaseOpts?.claimId);
    return runWindowsStoreConsumerTail({ snapshot: storeConsumerSnapshot, certificatePem, jobId, client,
      stateDir, leaseOpts, onBeforeMutation, signal, windowsExecFileImpl, windowsConnectImpl });
  }
  const retainKeyOnAcceptFailureEffective =
    retainKeyOnAcceptFailure === true || requireStoreAbsenceBeforeKeyDelete === true;
  {
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
  }
  if (typeof onBeforeMutation === "function") onBeforeMutation("deploy");

  const stepOrder = { accept: 0, mirror: 1, bind: 2, verify: 3 };
  const resumeFrom =
    typeof startAtStep === "string" && Object.hasOwn(stepOrder, startAtStep) ? startAtStep : "accept";
  const shouldRun = (step) => stepOrder[resumeFrom] <= stepOrder[step];

  let storeLock;
  try {
    // Locks BOTH the default `My` store and `target.store` (deduplicated
    // when they are the same) -- see acquireWindowsStoreLocks' own doc
    // comment for why `target.store` alone is not the actual mutation
    // scope for a non-default-store job.
    storeLock = await acquireWindowsStoreLocksWithWait(stateDir, target.store);
  } catch (err) {
    return {
      status: "failed",
      keyRotated: null,
      // Lease/lock aborts must not become durable install_failed terminals.
      retryableInterrupt: true,
      errorMessage: boundErrorMessage(`could not acquire windows-iis store lock: ${err.message}`),
    };
  }

  try {
    return await storeLock.run(async (signal) => {
    let acceptedThumbprint = computeSha1ThumbprintFromPem(certificatePem);

    if (shouldRun("accept")) {
      if (typeof onInstallStep === "function") await onInstallStep("accept");
      storeLock.assertHeld();
      emitInfo(`job ${jobId}: completing CNG enrollment (certreq -accept) into store ${target.store}`);
      const acceptResult = await acceptCertificateViaCng({
        certificatePem,
        workDir: cngWorkDir,
        store: target.store,
        signal,
        ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
      });
      storeLock.assertHeld();
      if (!acceptResult.ok) {
        // Bare-accept failure (no `stage`): ACME may delete an orphaned CNG
        // key. Durable AD CS enrollments that already journaled an issued
        // leaf must retain the enrollment-owned key for retry — store
        // absence alone does not prove accept had no side effects, and
        // deleting the key makes continuation impossible.
        if (acceptResult.stage === undefined && isNonEmptyStringValue(containerName)) {
          if (retainKeyOnAcceptFailureEffective) {
            emitLog(
              log,
              `job ${jobId}: retaining CNG key container ${containerName} after ` +
                `certreq -accept failure so AD CS install recovery can retry against the journaled leaf`,
            );
          } else {
            try {
              const cleanup = await removeAbandonedKeyContainer({
                containerName,
                signal,
                assertHeld: () => storeLock.assertHeld(),
                ...(windowsKeySurvivorHelperPath ? { keySurvivorHelperPath: windowsKeySurvivorHelperPath } : {}),
                ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
              });
              if (cleanup.ok !== true) {
                emitLog(
                  log,
                  `job ${jobId}: CNG key cleanup deferred for ${containerName} after ` +
                    `certreq -accept failure (${cleanup.reason || "native_delete_failed"}); ` +
                    `the key and ownership receipt remain for reconciliation.`,
                );
              } else {
                removeIssuedContainerRecord({ stateDir, containerName });
              }
            } catch (err) {
              emitLog(
                log,
                `job ${jobId}: failed to delete abandoned CNG key container ` +
                  `${containerName} after certreq -accept failure: ${err.message}`,
              );
            }
          }
        }
        await reportStepEvidence(client, jobId, [
          buildEvidenceItem({
            eventType: "validation.failed",
            observedAt: new Date().toISOString(),
            summary: `CNG certificate acceptance failed for job ${jobId} (exit code ${acceptResult.exitCode}).`,
            metadata: [
              { name: "step", value: "cng-accept" },
              { name: "exitCode", value: acceptResult.exitCode },
              { name: "stderrExcerpt", value: boundMetadataExcerpt(acceptResult.stderrExcerpt) },
            ],
          }),
        ]);
        return {
          status: "failed",
          keyRotated: null,
          errorMessage: boundErrorMessage(
            `CNG certificate acceptance failed (exit code ${acceptResult.exitCode}): ${acceptResult.stderrExcerpt}`,
          ),
        };
      }
      acceptedThumbprint = acceptResult.thumbprint;
      emitInfo(`job ${jobId}: CNG enrollment complete, thumbprint ${acceptedThumbprint}`);
    } else if (shouldRun("mirror") && target.store !== CERTREQ_ACCEPT_DEFAULT_STORE) {
      // Accept already proven by inspection; finish non-default-store mirror only.
      if (typeof onInstallStep === "function") await onInstallStep("mirror");
      storeLock.assertHeld();
      emitInfo(
        `job ${jobId}: mirroring accepted certificate into store ${target.store} (recovery resume)`,
      );
      const crypto = require("node:crypto");
      fs.mkdirSync(cngWorkDir, { recursive: true });
      const certPath = path.join(
        cngWorkDir,
        `mirror-resume-${crypto.randomBytes(4).toString("hex")}.cer`,
      );
      fs.writeFileSync(certPath, certificatePem, { encoding: "utf8", flag: "wx" });
      try {
        const mirrored = await mirrorAcceptedCertificateToStore({
          certPath,
          thumbprint: acceptedThumbprint,
          targetStore: target.store,
          signal,
          ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
        });
        storeLock.assertHeld();
        if (!mirrored.ok) {
          await reportStepEvidence(client, jobId, [
            buildEvidenceItem({
              eventType: "validation.failed",
              observedAt: new Date().toISOString(),
              summary: `CNG certificate mirror failed for job ${jobId} at stage ${mirrored.stage}.`,
              metadata: [
                { name: "step", value: "cng-mirror" },
                { name: "stage", value: mirrored.stage },
                { name: "exitCode", value: mirrored.exitCode },
                { name: "stderrExcerpt", value: boundMetadataExcerpt(mirrored.stderrExcerpt) },
              ],
            }),
          ]);
          return {
            status: "failed",
            keyRotated: null,
            errorMessage: boundErrorMessage(
              mirrored.reason === "aborted"
                ? `CNG certificate mirror aborted at ${mirrored.stage}: store lock lost`
                : `CNG certificate mirror failed at ${mirrored.stage} (exit code ${mirrored.exitCode}): ${mirrored.stderrExcerpt}`,
            ),
          };
        }
      } finally {
        try {
          fs.unlinkSync(certPath);
        } catch {
          // best-effort; public certificate bytes only
        }
      }
    }

    // Bind the ownership record to the actual accepted certificate's
    // thumbprint, not merely
    // "this agent created the container" -- see windows-cert-store's
    // markIssuedContainerAccepted doc comment and ADR-0012 decision 18.
    // Best-effort/non-fatal for the same reason recordIssuedContainer's
    // own initial write is: a failure here only makes a future retention
    // decision for this container more conservative (treats it as
    // `preexisting` instead of `tokentimer_installed`), never unsafe.
    if (isNonEmptyStringValue(containerName)) {
      try {
        markIssuedContainerAccepted({
          stateDir,
          containerName,
          acceptedThumbprint,
          store: target.store,
        });
      } catch (err) {
        emitLog(
          log,
          `job ${jobId}: failed to record CNG container ${containerName} ` +
            `acceptance provenance (non-fatal, continuing): ${err.message}`,
        );
      }
    }

    // Legacy jobs omit the address and continue to use the wildcard listener.
    const binding = {
      address: requestedAddress || "*",
      port: target.binding.port,
      ...(target.binding.sniHost ? { sniHost: target.binding.sniHost } : {}),
      store: target.store,
      site: target.binding.site,
    };

    // Journal predecessor identity before cutover so install-complete recovery
    // can finish retention bookkeeping after a crash. On verify-only resume the
    // current binding is already the new cert — do not overwrite a saved
    // pre-cutover predecessor with that value.
    if (typeof onInstallStep === "function") {
      if (shouldRun("bind")) {
        let predecessorThumbprint = null;
        const currentBinding = await queryCurrentBinding({
          binding,
          signal,
          ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
        });
        storeLock.assertHeld();
        if (currentBinding.ok) {
          predecessorThumbprint = currentBinding.thumbprint;
        }
        await onInstallStep("bind", { predecessorThumbprint });
      } else {
        await onInstallStep("verify", {});
      }
      storeLock.assertHeld();
    }
    emitInfo(`job ${jobId}: deploying IIS binding at ${binding.address}:${binding.port}`);
    const deployResult = await deployIisBinding({
      binding,
      certificatePem,
      reassociationGuard: target.iisReassociationGuard,
      signal,
      ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
      ...(windowsConnectImpl ? { connectImpl: windowsConnectImpl } : {}),
    });
    storeLock.assertHeld();

    if (deployResult.ok !== true) {
      if (deployResult.code === "ABORTED") {
        storeLock.assertHeld();
      }
      await reportStepEvidence(client, jobId, [
        buildEvidenceItem({
          eventType: "validation.failed",
          observedAt: new Date().toISOString(),
          summary: `IIS binding deploy failed for job ${jobId} (${deployResult.code}), rolledBack=${deployResult.rolledBack === true}.`,
          metadata: [
            { name: "step", value: "iis-bind" },
            { name: "code", value: String(deployResult.code) },
            { name: "rolledBack", value: deployResult.rolledBack === true },
          ],
        }),
      ]);
      return {
        status: deployResult.code === "REASSOCIATION_CONFLICT_AFTER_MUTATION" ? "orphaned_unknown_effect" : "failed",
        keyRotated: null,
        ...(deployResult.code === "REASSOCIATION_CONFLICT_AFTER_MUTATION" ? { retryableInterrupt:true } : {}),
        ...(deployResult.code === "ABORTED" ? { retryableInterrupt: true } : {}),
        errorMessage: boundErrorMessage(
          `IIS binding deploy failed (${deployResult.code}): ${deployResult.detail} ` +
            `(rolledBack: ${deployResult.rolledBack === true})`,
        ),
      };
    }

    emitInfo(`job ${jobId}: IIS binding deploy succeeded, verified at ${JSON.stringify(deployResult.verifiedAt)}`);
    if (deployResult.precedenceWarning) {
      emitInfo(`job ${jobId}: WARNING: ${deployResult.precedenceWarning}`);
    }
    // Verify-only / post-delete resumes see live outgoing as the new cert or
    // null. Prefer a journalled pre-cutover predecessor so retention still
    // records the superseded identity after recovery.
    const journaledPredecessor =
      typeof journaledPredecessorThumbprint === "string" &&
      journaledPredecessorThumbprint.length > 0
        ? journaledPredecessorThumbprint
        : null;
    const liveOutgoing =
      typeof deployResult.outgoingThumbprint === "string" &&
      deployResult.outgoingThumbprint.length > 0
        ? deployResult.outgoingThumbprint
        : null;
    const boundThumb =
      typeof deployResult.boundThumbprint === "string" && deployResult.boundThumbprint.length > 0
        ? deployResult.boundThumbprint
        : null;
    const liveIsNewOrMissing =
      !liveOutgoing ||
      (boundThumb &&
        String(liveOutgoing).toUpperCase() === String(boundThumb).toUpperCase());
    const outgoingForBookkeeping =
      journaledPredecessor && liveIsNewOrMissing ? journaledPredecessor : liveOutgoing;
    await finalizeWindowsIisDeployBookkeeping({
      jobId,
      client,
      certificatePem,
      target,
      stateDir,
      log,
      boundThumbprint: deployResult.boundThumbprint,
      outgoingThumbprint: outgoingForBookkeeping,
      skippedMutation: deployResult.skippedMutation === true,
      precedenceWarning: deployResult.precedenceWarning,
      windowsExecFileImpl,
    });
    storeLock.assertHeld();

    return { status: "succeeded", keyRotated: null };
    });
  } catch (err) {
    if (err && err.code === "STORE_LOCK_LOST") {
      return {
        status: "failed",
        keyRotated: null,
        retryableInterrupt: true,
        errorMessage: boundErrorMessage(
          `windows-iis store lock lost mid-install: ${err.message}`,
        ),
      };
    }
    throw err;
  } finally {
    storeLock.release();
  }
}

/**
 * Persists a ../windows-retention ledger row for the certificate an IIS
 * bind just superseded (decision 18: "written in the same operation that
 * completes cutover verification"). `cngKeyContainerId` and `oldNotAfter`
 * are looked up from the live machine store rather than threaded through
 * from the job, since the predecessor's own container/validity are facts
 * about ITS certificate object, not this job's.
 *
 * Ownership is decided by THREE independent signals, ALL required, not
 * merely container PRESENCE: any non-exportable CNG certificate (one an
 * operator or a different tool enrolled directly on this host, not just
 * one this agent installed) also reports a key container in the store
 * listing, so presence alone is not evidence this agent may
 * delete it; a container name matching this agent's own naming convention
 * alone is a closed-alphabet pattern match, not proof this agent process
 * actually created that exact container; and even a genuine
 * recordIssuedContainer record only proves this agent created the
 * CONTAINER, not that this agent's certificate is what is CURRENTLY
 * enrolled to it. An operator who later enrolled a different certificate
 * into an agent-created container
 * -- e.g. one reconcileOrphanedWindowsCngContainers found "enrolled" and
 * therefore left alone -- could otherwise inherit tokentimer_installed
 * provenance for that unrelated certificate). The three signals:
 *   1. isAgentOwnedContainerName -- the container name matches this
 *      agent's own buildContainerName convention.
 *   2. A recordIssuedContainer record exists for that exact container,
 *      proving THIS agent's own process actually issued it, independent
 *      of its name.
 *   3. That record's status has been upgraded to "enrolled_by_agent" (by
 *      ../windows-cert-store's markIssuedContainerAccepted, called right
 *      after a successful certreq -accept) AND its acceptedThumbprint
 *      matches the predecessor certificate's OWN thumbprint -- proving
 *      this agent's ACME-issued certificate, specifically, is what is
 *      currently enrolled to that container, not merely that the
 *      container itself has agent provenance.
 * All three must hold for ownershipProvenance to be "tokentimer_installed";
 * any one missing keeps the certificate "preexisting" (permanently
 * ineligible for automated cleanup per ../windows-retention's
 * evaluateEligibility), matching decision 18's "never delete material
 * this agent cannot prove it installed" -- now with a signal tied to the
 * actual certificate, not only its container.
 *
 * A predecessor whose store entry cannot be found (already removed by a
 * prior sweep), one with no key container at all (e.g. an operator-
 * imported PFX cert), or one whose key container does not satisfy ALL
 * THREE ownership signals above, is recorded with ownershipProvenance
 * "preexisting" and a placeholder container id, which
 * ../windows-retention's evaluateEligibility's ownership check then keeps
 * permanently ineligible for automated cleanup -- never deleting material
 * this agent cannot prove it installed.
 *
 * @param {object} params
 * @returns {Promise<void>}
 */
async function recordSupersededWindowsCertificate({
  jobId,
  stateDir,
  store,
  oldThumbprint,
  replacementThumbprint,
  log,
  execFileImpl,
}) {
  const ledgerDir = path.join(stateDir, WINDOWS_RETENTION_LEDGER_DIR_NAME);
  const normalizedOld = normalizeRetentionThumbprint(oldThumbprint);

  // Idempotent: a retried/duplicate-dispatched job that already recorded
  // this exact supersession must not throw ROW_ALREADY_EXISTS.
  const existing = readLedgerRow(ledgerDir, normalizedOld);
  if (existing !== null) {
    emitLog(
      log,
      `job ${jobId}: retention-ledger row for ${normalizedOld} already exists, skipping (idempotent)`,
    );
    return;
  }

  const storeResult = await listMachineStoreCertificates({
    store,
    ...(execFileImpl ? { execFileImpl } : {}),
  });
  const predecessor =
    storeResult.ok === true
      ? storeResult.certificates.find((cert) => cert.thumbprint === normalizedOld)
      : null;

  const issuedRecord =
    predecessor && isAgentOwnedContainerName(predecessor.keyContainer)
      ? readIssuedContainerRecord({ stateDir, containerName: predecessor.keyContainer })
      : null;

  const provenConfidently =
    predecessor !== null &&
    predecessor !== undefined &&
    isAgentOwnedContainerName(predecessor.keyContainer) &&
    issuedRecord !== null &&
    issuedRecord.status === "enrolled_by_agent" &&
    isNonEmptyStringValue(issuedRecord.acceptedThumbprint) &&
    issuedRecord.acceptedThumbprint.toUpperCase() === normalizedOld;

  const ownershipProvenance = provenConfidently ? "tokentimer_installed" : "preexisting";
  const cngKeyContainerId = provenConfidently
    ? predecessor.keyContainer
    : buildContainerName(`unknown-${normalizedOld.slice(0, 16)}`);
  const oldNotAfter =
    predecessor && isIsoParseable(predecessor.notAfter)
      ? new Date(predecessor.notAfter).toISOString()
      : new Date().toISOString();

  createLedgerRow({
    ledgerDir,
    oldThumbprint: normalizedOld,
    replacementThumbprint: normalizeRetentionThumbprint(replacementThumbprint),
    cngKeyContainerId,
    verifiedCutoverAt: new Date().toISOString(),
    oldNotAfter,
    ownershipProvenance,
    store,
    jobOrRollbackJournalRefs: [{ ref: jobId, active: false }],
  });
}

function isIsoParseable(value) {
  return typeof value === "string" && value.length > 0 && Number.isFinite(Date.parse(value));
}

/**
 * Parses one ../windows-discovery `listHttpSysBindings` entry's `ipPort`
 * string (an `IP:port` or `Hostname:port` literal, per that module's own
 * `keyedBy` field) into the `{ address, port }` shape ../windows-iis's
 * `resolveVerificationTarget` expects. Splits on the LAST colon so a
 * bracketed IPv6 literal (`[::1]:443`) is not mis-split on one of its own
 * embedded colons.
 * @param {string} ipPort
 * @returns {{ address: string, port: number }|null} null if unparseable.
 */
function splitIpPortLiteral(ipPort) {
  if (!isNonEmptyStringValue(ipPort)) return null;
  const lastColon = ipPort.lastIndexOf(":");
  if (lastColon <= 0 || lastColon === ipPort.length - 1) return null;
  const address = ipPort.slice(0, lastColon);
  const port = Number(ipPort.slice(lastColon + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  return { address, port };
}

/**
 * Resolves the real TCP host/port/SNI a retention sweep should re-probe
 * for one ../windows-discovery binding entry, reusing ../windows-iis's own
 * `resolveVerificationTarget` (the exact same wildcard-to-loopback mapping
 * decision 13's own bind-time verification step uses) rather than
 * inventing a second address-resolution policy for the sweep.
 * @param {{ ipPort: string, keyedBy: "ipport"|"hostnameport" }} binding
 * @returns {{ host: string, port: number, servername: string|undefined }|null}
 */
function resolveSweepVerificationTarget(binding) {
  const parsed = splitIpPortLiteral(binding.ipPort);
  if (parsed === null) return null;
  const isHostnameKeyed = binding.keyedBy === "hostnameport";
  const target = resolveVerificationTarget({
    address: isHostnameKeyed ? "*" : parsed.address,
    ...(isHostnameKeyed ? { sniHost: parsed.address } : {}),
  });
  return { host: target.host, port: parsed.port, servername: target.servername };
}

/**
 * Opens a real TLS handshake against `host:port` (optionally with SNI) and
 * returns the sha1(DER) thumbprint of whatever certificate is presented --
 * the same identifier space every thumbprint in this module and
 * ../windows-retention's ledger already lives in -- or null on any
 * connect/handshake failure or timeout. Deliberately does not validate the
 * chain (`rejectUnauthorized: false`): like ../verify's own fingerprint-
 * pinned verification, the thumbprint COMPARISON the caller makes against
 * a known-expected value is the actual verification here, not anything
 * TLS's own trust store would decide.
 * @param {object} input
 * @param {string} input.host
 * @param {number} input.port
 * @param {string} [input.servername]
 * @param {Function} [input.connectImpl] defaults to tls.connect.
 * @param {number} [input.timeoutMs]
 * @returns {Promise<string|null>} uppercase 40-hex-char thumbprint, or null.
 */
function probeTlsSha1Thumbprint({ host, port, servername, connectImpl = tls.connect, timeoutMs = 5000, signal }) {
  return new Promise((resolve) => {
    let settled = false;
    let timer = null;
    let socket = null;
    const onAbort = () => settle(null);

    function settle(value) {
      if (settled) return;
      settled = true;
      if (timer !== null) clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      if (socket) {
        try {
          socket.destroy();
        } catch {
          // best-effort teardown
        }
      }
      resolve(value);
    }

    if (signal?.aborted) { settle(null); return; }
    signal?.addEventListener("abort", onAbort, { once: true });
    timer = setTimeout(() => settle(null), timeoutMs);

    try {
      socket = connectImpl({
        host,
        port,
        ...(servername !== undefined ? { servername } : {}),
        // Fingerprint pin after connect; chain validation is intentionally skipped.
        // codeql[js/disabling-certificate-validation]
        rejectUnauthorized: false,
      });
    } catch {
      settle(null);
      return;
    }

    socket.on("secureConnect", () => {
      try {
        const peerCert = socket.getPeerCertificate();
        // Node's fingerprint is SHA-1 of the DER, the same identifier
        // Windows store / netsh sslcert uses. Read it from TLS rather
        // than hashing peerCert.raw again.
        const thumbprint = String(peerCert?.fingerprint || "")
          .replace(/:/g, "")
          .toUpperCase();
        if (!/^[0-9A-F]{40}$/.test(thumbprint)) {
          settle(null);
          return;
        }
        settle(thumbprint);
      } catch {
        settle(null);
      }
    });
    socket.on("error", () => settle(null));
  });
}

/**
 * Runs one pass of the ADR-0012 decision 18 retention sweep over every row
 * in this agent's superseded-certificate ledger (../windows-retention),
 * re-gathering the live facts evaluateEligibility needs from this host --
 * this is the periodic caller ../windows-retention's own doc comment
 * flags as the one piece it deliberately does not own -- and performing
 * the actual store/key-container deletion for whatever comes back
 * eligible.
 *
 * Fail-safe posture: when a fact-gathering step itself cannot complete
 * (http.sys or the store cannot be queried), this treats the corresponding
 * eligibility condition as NOT satisfied (still bound / shared / failed
 * handshake) rather than as "unknown, assume fine" -- decision 18's own
 * "a still-bound predecessor is the safe failure mode" principle applied
 * to the sweep's own fact-gathering, not just to the six conditions
 * themselves.
 *
 * @param {object} input
 * @param {string} input.stateDir agent state dir (ledger + store-mutex location).
 * @param {number} input.retentionHours validated `windows.supersededRetentionHours`.
 * @param {object} [input.log]
 * @param {Function} [input.execFileImpl] injection point for certutil.exe/netsh.exe.
 * @param {Function} [input.connectImpl] injection point for the replacement handshake probe.
 * @param {string} [input.keySurvivorHelperPath] explicit helper override for embedded runs/tests.
 * @param {AbortSignal} [input.signal] agent shutdown signal.
 * @returns {Promise<{removed: string[], deferred: object[], deferredCountByReason: Record<string, number>}|null>}
 *   null when shutdown has begun or there is no ledger directory yet.
 */
async function runWindowsRetentionSweep({ stateDir, retentionHours, log, execFileImpl, connectImpl, keySurvivorHelperPath, signal: shutdownSignal }) {
  const ledgerDir = path.join(stateDir, WINDOWS_RETENTION_LEDGER_DIR_NAME);
  if (shutdownSignal?.aborted || !fs.existsSync(ledgerDir)) return null;

  async function gatherContext(row, { signal, assertHeld }) {
    const store = row.store || "My";

    const bindingsResult = await listHttpSysBindings({
      signal,
      ...(execFileImpl ? { execFileImpl } : {}),
    });
    assertHeld();
    const bindingStillReferencesOldThumbprint =
      bindingsResult.ok !== true
        ? true
        : bindingsResult.bindings.some(
            (binding) =>
              isNonEmptyStringValue(binding.thumbprint) &&
              normalizeRetentionThumbprint(binding.thumbprint) === row.oldThumbprint,
          );

    // A machine KSP key can remain referenced by another logical store,
    // including an identical certificate mirrored outside the predecessor store.
    // Crypt32 metadata enumeration excludes only this exact store/thumbprint;
    // incomplete inventories keep the predecessor and key intact.
    const survivorResult = await inspectMachineKeySurvivors({
      containerName: row.cngKeyContainerId,
      store,
      thumbprint: row.oldThumbprint,
      signal,
      ...(keySurvivorHelperPath ? { helperPath: keySurvivorHelperPath } : {}),
      ...(execFileImpl ? { execFileImpl } : {}),
    });
    assertHeld();
    const keyContainerSharedWithSurvivor =
      survivorResult.ok !== true || survivorResult.shared !== false;

    let replacementPassesHandshakeNow = false;
    if (bindingsResult.ok === true) {
      const replacementThumbprint = resolveBoundReplacement({
        ledgerDir,
        row,
        isBound: (thumbprint, storeName) => bindingsResult.bindings.some(binding =>
          isNonEmptyStringValue(binding.thumbprint) &&
          normalizeRetentionThumbprint(binding.thumbprint) === thumbprint &&
          (binding.storeName || "My").toUpperCase() === storeName),
      });
      const replacementBinding = bindingsResult.bindings.find(
        (binding) =>
          replacementThumbprint !== null &&
          isNonEmptyStringValue(binding.thumbprint) &&
          normalizeRetentionThumbprint(binding.thumbprint) === replacementThumbprint &&
          (binding.storeName || "My").toUpperCase() === store.toUpperCase(),
      );
      const target = replacementBinding ? resolveSweepVerificationTarget(replacementBinding) : null;
      if (target !== null) {
        const observedThumbprint = await probeTlsSha1Thumbprint({
          host: target.host,
          port: target.port,
          servername: target.servername,
          signal,
          ...(connectImpl ? { connectImpl } : {}),
        });
        assertHeld();
        replacementPassesHandshakeNow = observedThumbprint === replacementThumbprint;
      }
    }

    return { bindingStillReferencesOldThumbprint, keyContainerSharedWithSurvivor, replacementPassesHandshakeNow };
  }

  async function performCleanup(row, { signal, assertHeld }) {
    const store = row.store || "My";
    assertHeld();
    const result = await removeCertificateAndKeyContainer({
      thumbprint: row.oldThumbprint,
      store,
      containerName: row.cngKeyContainerId,
      signal,
      assertHeld,
      ...(execFileImpl ? { execFileImpl } : {}),
    });
    assertHeld();
    if (result.ok !== true) {
      if (result.reason === "aborted") {
        throw Object.assign(
          new Error(`removeCertificateAndKeyContainer aborted at stage ${result.stage}: store lock lost`),
          { code: "STORE_LOCK_LOST" },
        );
      }
      throw new Error(
        `removeCertificateAndKeyContainer failed at stage ${result.stage} (exit code ${result.exitCode}): ` + result.stderrExcerpt,
      );
    }
  }

  const summary = await sweepLedger({
    ledgerDir, retentionHours, gatherContext, performCleanup,
    afterRemoved: (row) => removeIssuedContainerRecord({ stateDir, containerName: row.cngKeyContainerId }),
    signal: shutdownSignal,
    withRowLock: async (row, work) => {
      // Agent acceptance/mirroring always takes My before its target store.
      // Share that lock scope so a concurrent cutover cannot introduce another
      // machine-key reference between inventory and irreversible deletion.
      if (shutdownSignal?.aborted) return;
      const storeLock = acquireWindowsStoreLocks(stateDir, row.store || "My");
      try {
        await storeLock.run((lockSignal) => work({
          signal: shutdownSignal ? AbortSignal.any([shutdownSignal, lockSignal]) : lockSignal,
          assertHeld: () => {
            storeLock.assertHeld();
            shutdownSignal?.throwIfAborted();
          },
        }));
      } catch (error) {
        if (!shutdownSignal?.aborted || error !== shutdownSignal.reason) throw error;
      } finally {
        storeLock.release();
      }
    },
  });
  emitLog(
    log,
    `windows-retention sweep: removed=${summary.removed.length} ` +
      `deferred=${summary.deferred.length}`,
  );
  return summary;
}

/**
 * Acquires the store-scoped mutex (../windows-cert-store's acquireStoreLock)
 * for every store a windows-iis mutation against `targetStore` actually
 * touches, not merely `targetStore` itself: `certreq -accept` always
 * populates the default `My` store first regardless of the requested target
 * store, with a non-default target store (e.g. `WebHosting`) reached only
 * by a SEPARATE mirror step afterward (`certutil -addstore`/`-repairstore`/
 * `-delstore My`, see acceptCertificateViaCng's own doc comment). A caller
 * that locked only `targetStore` would leave `My` itself unprotected during
 * that window, letting an unrelated `My`-targeted job's own concurrent
 * `certreq -accept` (or this same job's later `-delstore My`) race it.
 * Normal execution
 * must match that same locking scope, not only the crash-reconciliation
 * path.
 *
 * Deduplicated (the common `store: "My"` case acquires one lock, not two)
 * and always acquired in the SAME deterministic order ("My" first, see the
 * `Set` iteration order below) every call site uses, so this function and
 * reconcileOrphanedWindowsCngContainers can never deadlock against each
 * other by acquiring the same two locks in opposite order.
 *
 * @param {string} stateDir
 * @param {string} targetStore
 * @returns {{ release: () => void, assertHeld: () => void }} `release`
 *   releases every lock this call acquired, in any order. Throws (without
 *   leaking any lock already acquired in this call) if any store in the
 *   set cannot be locked. `assertHeld` throws if any lock worker exited
 *   unexpectedly.
 */
/** After multi-store lock loss, wait this long for cooperative cancel before release. */
const WINDOWS_STORE_LOCKS_ABORT_DRAIN_MS = 5_000;

/**
 * Job-path acquire: the background retention sweep (and a sibling job) only
 * holds a store lock for a short slice, so poll briefly instead of failing the
 * job outright. Still fails closed once the budget is spent. Only
 * STORE_LOCKED is retried; any other error surfaces immediately.
 * Budget: TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS (default 20000, 0 disables).
 */
async function acquireWindowsStoreLocksWithWait(stateDir, targetStore) {
  const parsed = Number.parseInt(process.env.TOKENTIMER_AGENT_STORE_LOCK_WAIT_MS ?? "", 10);
  const budgetMs = Number.isFinite(parsed) && parsed >= 0 ? parsed : 20_000;
  const deadline = Date.now() + budgetMs;
  for (;;) {
    try {
      return acquireWindowsStoreLocks(stateDir, targetStore);
    } catch (err) {
      if (err?.code !== "STORE_LOCKED" || Date.now() >= deadline) throw err;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
  }
}

function acquireWindowsStoreLocks(stateDir, targetStore) {
  const storeNames = [...new Set(["My", targetStore])];
  const locks = [];
  try {
    for (const storeName of storeNames) {
      locks.push(acquireStoreLock(stateDir, storeName));
    }
  } catch (err) {
    for (const lock of locks) lock.release();
    throw err;
  }
  return {
    assertHeld() {
      for (const lock of locks) lock.assertHeld();
    },
    /**
     * Race `work` against loss of any store lock. Matches single-lock
     * `run`: abort cooperative work first, wait a bounded drain for
     * subprocess exit, then release surviving locks. Do not release a
     * still-held store before canceling its protected work.
     * @template T
     * @param {((signal: AbortSignal) => Promise<T>)|(() => Promise<T>)} work
     * @returns {Promise<T>}
     */
    async run(work) {
      if (locks.length === 1) {
        return locks[0].run(work);
      }
      this.assertHeld();
      let settled = false;
      const ac = new AbortController();
      const lossWatch = new Promise((resolve) => {
        const timer = setInterval(() => {
          if (settled) {
            clearInterval(timer);
            return;
          }
          try {
            this.assertHeld();
          } catch (err) {
            clearInterval(timer);
            // Abort first; keep surviving IPC listens so cooperative cancel
            // can drain subprocesses before a successor acquires those stores.
            // A lock whose worker already died has already dropped its listen
            // (fail-open for that store; real-host qualification).
            try {
              ac.abort(err);
            } catch {
              // ignore
            }
            resolve(err);
          }
        }, 50);
        if (typeof timer.unref === "function") timer.unref();
      });
      const workPromise = Promise.resolve().then(() => {
        if (typeof work === "function" && work.length >= 1) {
          return work(ac.signal);
        }
        return work();
      });
      try {
        const outcome = await Promise.race([
          workPromise.then(
            (value) => ({ type: "ok", value }),
            (err) => ({ type: "work-err", err }),
          ),
          lossWatch.then((err) => ({ type: "lost", err })),
        ]);
        if (outcome.type === "ok") {
          return outcome.value;
        }
        if (outcome.type === "work-err") {
          throw outcome.err;
        }
        try {
          await Promise.race([
            workPromise.then(
              () => undefined,
              () => undefined,
            ),
            new Promise((r) => setTimeout(r, WINDOWS_STORE_LOCKS_ABORT_DRAIN_MS)),
          ]);
        } finally {
          for (const lock of locks) {
            try {
              lock.release();
            } catch {
              // best-effort
            }
          }
        }
        throw outcome.err;
      } finally {
        settled = true;
      }
    },
    /** Exposed for crash-boundary tests: underlying per-store lock handles. */
    _locksForTests: locks,
    release() {
      for (const lock of locks) lock.release();
    },
  };
}

/**
 * Startup crash-reconciliation for CNG key containers a windows-iis renewal
 * attempt created (../windows-cert-store's generateCsrViaCng) but that
 * never reached cutover before the agent process died: unlike a superseded
 * certificate (../windows-retention's ledger, which governs material that
 * WAS successfully enrolled and bound at least once), a container journaled
 * here by recordWindowsCngContainer but never enrolled to ANY certificate in
 * EITHER the default `My` store or its recorded target store (see below for
 * why both) is inert, unbound, and safe to free autonomously -- there is no
 * certificate, no binding, no rollback value it protects.
 *
 * This is the autonomous half of crash recovery job-journal's own doc
 * comment describes: scanUnresolvedJournalEntries (called separately, at
 * every startup, unconditionally) still reports the underlying job-attempt
 * OUTCOME as requiring operator reconciliation (this function does nothing
 * to resolve that, and does not call clearJournalOnTerminal); this function
 * only ever frees the one piece of dead-weight state that is unambiguously
 * safe to clean up on its own -- an orphaned, never-enrolled CNG container
 * -- and records that it did so via markWindowsCngContainerReconciled, so a
 * future restart does not repeat the same certutil call against a
 * container that may have already been freed (or since become legitimately
 * used by a different, later attempt this sweep has no visibility into, in
 * which case the store lookup below simply finds it non-orphaned and skips
 * it every time, indefinitely).
 *
 * Checks BOTH the default `My` store AND the job's recorded target store
 * (which may be the same store, e.g. the common `My`-only case) before
 * concluding a container is orphaned. Checking only the target store is
 * unsafe for a non-default-store
 * job: recordWindowsCngContainer's `store` field is the job's FINAL target
 * (e.g. "WebHosting"), written at keygen time, well before certreq -accept
 * ever runs; but `certreq -accept` itself only ever populates the default
 * `My` store (see acceptCertificateViaCng's own doc comment), with a
 * SEPARATE, LATER mirroring step (`certutil -addstore`/`-repairstore`/
 * `-delstore`) moving the certificate into the target store afterward. A
 * hard crash between those two steps leaves a certificate genuinely using
 * this key container sitting only in `My`; querying only "WebHosting"
 * would find nothing there and incorrectly conclude "orphan", deleting a
 * private key a real, enrolled certificate depends on. Querying both
 * stores (deduplicated when they are the same) closes that window: the
 * container is treated as orphaned -- and only then freed -- if and only
 * if NEITHER store reports a certificate referencing it.
 *
 * Fails closed on a store-query error: if either store's lookup cannot be
 * completed, this entry is skipped (deferred to the next startup) rather
 * than treated as "not enrolled there", since a query failure is not
 * evidence of absence and this function must never delete a key it could
 * not positively rule out as still in use.
 *
 * Every entry this function inspects and every cleanup attempt it makes is
 * independently logged; a failure to free one container defers it to the
 * next startup rather than throwing, matching this package's "a blocked
 * cleanup is the safe failure mode" convention elsewhere (../windows-retention's
 * sweepLedger, this same file's runWindowsRetentionSweep).
 *
 * @param {object} input
 * @param {string} input.stateDir agent state dir (journal + store-mutex location).
 * @param {object} [input.log]
 * @param {Function} [input.execFileImpl] injection point for certutil.exe.
 * @param {string} [input.keySurvivorHelperPath] explicit helper override for embedded runs/tests.
 * @param {AbortSignal} [input.signal] startup shutdown signal.
 * @returns {Promise<{ freed: string[], skipped: { containerName: string, reason: string }[] }>}
 */
async function reconcileOrphanedWindowsCngContainers({ stateDir, log, execFileImpl, keySurvivorHelperPath, signal: shutdownSignal }) {
  const freed = [];
  const skipped = [];

  let entries;
  try {
    entries = scanUnresolvedJournalEntries(stateDir);
  } catch (err) {
    emitLog(
      log,
      `windows-cng-container reconciliation: journal scan failed: ${err.message}`,
    );
    return { freed, skipped };
  }

  // AD CS open-enrollment protection: fail closed. An unreadable or
  // inconsistent adcs-enrollments tree must never look like an empty set.
  let protectedEnrollmentContainers = null;
  let protectedEnrollmentScanFailed = false;
  let looksLikeEnrollmentContainerName = (name) =>
    /enr-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(name);
  let enrollmentIdFromContainerName = () => null;
  let isEnrollmentContainerProtected = () => ({
    protected: true,
    reason: "AD CS enrollment journal helpers unavailable; deferred",
  });
  try {
    const adcsJournal = require("./issuers/adcs-enrollment-journal");
    looksLikeEnrollmentContainerName = adcsJournal.looksLikeEnrollmentContainerName;
    enrollmentIdFromContainerName = adcsJournal.enrollmentIdFromContainerName;
    isEnrollmentContainerProtected = adcsJournal.isEnrollmentContainerProtected;
    const protectedScan = adcsJournal.listProtectedEnrollmentContainers(stateDir);
    if (protectedScan.ok !== true) {
      protectedEnrollmentScanFailed = true;
      emitLog(
        log,
        `windows-cng-container reconciliation: AD CS enrollment journal scan failed; ` +
          `deferring deletes for enrollment-shaped containers: ${protectedScan.error}`,
      );
    } else {
      protectedEnrollmentContainers = protectedScan.containers;
    }
  } catch (err) {
    protectedEnrollmentScanFailed = true;
    emitLog(
      log,
      `windows-cng-container reconciliation: AD CS enrollment journal scan threw; ` +
        `deferring deletes for enrollment-shaped containers: ${err.message}`,
    );
  }

  async function attemptOrphanContainerDelete(entry, containerName, targetStore) {
    if (shutdownSignal?.aborted) return;
    // Deduplicated: the common case (store: "My", or no store recorded at
    // all) checks the same store only once. Must match
    // acquireWindowsStoreLocks' own store set exactly, since the lock
    // acquired below covers the default acceptance and recorded target stores.
    // These local probes are fast positive checks only; global absence is
    // independently required before freeing a key.
    const storesToCheck = [...new Set(["My", targetStore])];

    let storeLocks;
    try {
      storeLocks = acquireWindowsStoreLocks(stateDir, targetStore);
    } catch (err) {
      // A concurrent enrollment/binding operation legitimately holds one
      // of these stores' mutexes right now; retry on a future startup
      // rather than waiting here, since this sweep must never block agent
      // startup.
      skipped.push({ containerName, reason: `store locked: ${err.message}` });
      return;
    }

    try {
      await storeLocks.run(async (lockSignal) => {
        const signal = shutdownSignal ? AbortSignal.any([shutdownSignal, lockSignal]) : lockSignal;
        let enrolled = false;
        let queryFailure = null;
        for (const storeName of storesToCheck) {
          if (signal.aborted) return;
          storeLocks.assertHeld();
          const storeResult = await listMachineStoreCertificates({
            store: storeName,
            signal,
            ...(execFileImpl ? { execFileImpl } : {}),
          });
          storeLocks.assertHeld();
          if (signal.aborted) return;
          if (storeResult.ok !== true) {
            queryFailure = `store ${storeName} query failed: ${storeResult.stderrExcerpt}`;
            break;
          }
          if (storeResult.certificates.some((cert) => cert.keyContainer === containerName)) {
            enrolled = true;
            break;
          }
        }

        // A certreq-generated REQUEST placeholder itself references the key.
        // Remove only exact owned pending requests while holding the same locks,
        // then require global absence before reaching the destructive primitive.
        if (!queryFailure && !enrolled) {
          const pending = await removePendingRequestEntries({
            containerName, signal, assertHeld: () => storeLocks.assertHeld(),
            ...(execFileImpl ? { execFileImpl } : {}),
          });
          storeLocks.assertHeld();
          if (signal.aborted) return;
          if (pending.aborted) queryFailure = "pending request cleanup aborted";
        }

        // Absence in My/target is not global absence: an operator may have
        // adopted this key in any other LocalMachine store since the crash.
        if (!queryFailure && !enrolled) {
          const survivors = await inspectMachineKeySurvivors({
            containerName, signal,
            ...(keySurvivorHelperPath ? { helperPath: keySurvivorHelperPath } : {}),
            ...(execFileImpl ? { execFileImpl } : {}),
          });
          storeLocks.assertHeld();
          if (signal.aborted) return;
          if (survivors.ok !== true) queryFailure = "global machine-store inventory unavailable";
          else enrolled = survivors.shared === true;
        }

        if (queryFailure) {
          // Fail closed: a store lookup that could not be completed is NOT
          // evidence the container is unused there, so this entry must be
          // deferred rather than treated as safe to delete.
          skipped.push({ containerName, reason: queryFailure });
          return;
        }

        if (enrolled) {
          // A later attempt (or an operator) legitimately enrolled a
          // certificate to this container -- in any machine store, including "My" (e.g. certreq
          // -accept succeeded but a crash interrupted the later mirror step
          // into targetStore) or in targetStore itself -- since the journal
          // entry was written; never free a container backing a real
          // certificate.
          try {
            markWindowsCngContainerReconciled({
              stateDir,
              jobId: entry.jobId,
              attemptId: entry.attemptId,
            });
          } catch {
            // Best-effort; the container itself is safe either way, and an
            // un-marked entry is simply re-checked (and again found
            // enrolled, hence still skipped) on the next startup.
          }
          skipped.push({ containerName, reason: "enrolled" });
          return;
        }

        storeLocks.assertHeld();
        const cleanup = await removeAbandonedKeyContainer({
          containerName,
          ...(execFileImpl ? { execFileImpl } : {}),
          signal,
          assertHeld: () => storeLocks.assertHeld(),
          ...(keySurvivorHelperPath ? { keySurvivorHelperPath } : {}),
        });
        storeLocks.assertHeld();
        if (signal.aborted) return;
        if (cleanup.ok !== true) {
          if (cleanup.reason === "key_container_referenced") {
            try { markWindowsCngContainerReconciled({stateDir,jobId:entry.jobId,attemptId:entry.attemptId}); } catch { /* Preserve the key even if receipt update fails. */ }
            skipped.push({containerName,reason:"enrolled"});
            return;
          }
          skipped.push({
            containerName,
            reason:
              cleanup.reason === "aborted"
                ? "store lock lost during delkey"
                : cleanup.reason === "key_reference_probe_failed"
                  ? "global machine-store inventory unavailable during deletion"
                  : `delkey failed (exit code ${cleanup.exitCode}): ${cleanup.stderrExcerpt}`,
          });
          return;
        }
        try {
          markWindowsCngContainerReconciled({
            stateDir,
            jobId: entry.jobId,
            attemptId: entry.attemptId,
          });
        } catch {
          // Best-effort; the container is already freed regardless.
        }
        removeIssuedContainerRecord({ stateDir, containerName });
        freed.push(containerName);
      });
    } catch (err) {
      if (err && (err.code === "STORE_LOCK_LOST" || err.code === "LOCK_LOST")) {
        skipped.push({
          containerName,
          reason: `store lock lost: ${err.message}`,
        });
        return;
      }
      throw err;
    } finally {
      storeLocks.release();
    }
  }

  for (const entry of entries) {
    if (shutdownSignal?.aborted) break;
    const containerName = entry.windowsCngContainerName;
    if (!isNonEmptyStringValue(containerName)) continue;
    if (isNonEmptyStringValue(entry.windowsCngContainerReconciledAt)) continue;

    if (protectedEnrollmentScanFailed && looksLikeEnrollmentContainerName(containerName)) {
      skipped.push({
        containerName,
        reason: "adcs enrollment journal scan failed; deferred",
      });
      continue;
    }
    if (protectedEnrollmentContainers && protectedEnrollmentContainers.has(containerName)) {
      skipped.push({
        containerName,
        reason: "open AD CS enrollment journal protects this container",
      });
      continue;
    }

    const targetStore = isNonEmptyStringValue(entry.windowsCngStore) ? entry.windowsCngStore : "My";

    // Enrollment-shaped containers: recheck protection under the enrollment
    // lock immediately before store checks/deletion (enrollment → store order).
    if (looksLikeEnrollmentContainerName(containerName)) {
      const enrollmentId = enrollmentIdFromContainerName(containerName);
      if (!enrollmentId) {
        skipped.push({
          containerName,
          reason: "enrollment-shaped container name could not be parsed; deferred",
        });
        continue;
      }
      let enrollmentLock;
      try {
        enrollmentLock = acquireEnrollmentLock(stateDir, enrollmentId);
      } catch (err) {
        skipped.push({
          containerName,
          reason: `enrollment locked: ${err.message}`,
        });
        continue;
      }
      try {
        await enrollmentLock.run(async () => {
          enrollmentLock.assertHeld();
          const recheck = isEnrollmentContainerProtected(stateDir, enrollmentId, containerName);
          if (recheck.protected) {
            skipped.push({
              containerName,
              reason: recheck.reason || "open AD CS enrollment journal protects this container",
            });
            return;
          }
          if (require("./issuers/acme-store-journal").isAcmeStoreContainerProtected({ stateDir, jobId: entry.jobId, containerName })) {
            skipped.push({ containerName, reason: "open ACME enrollment journal protects this container" });
            return;
          }
          await attemptOrphanContainerDelete(entry, containerName, targetStore);
          enrollmentLock.assertHeld();
        });
      } catch (err) {
        if (err && (err.code === "ENROLLMENT_LOCK_LOST" || err.code === "LOCK_LOST")) {
          skipped.push({
            containerName,
            reason: `enrollment lock lost: ${err.message}`,
          });
        } else {
          throw err;
        }
      } finally {
        enrollmentLock.release();
      }
      continue;
    }

    await attemptOrphanContainerDelete(entry, containerName, targetStore);
  }

  if (freed.length > 0 || skipped.length > 0) {
    emitLog(
      log,
      `windows-cng-container reconciliation: freed=${freed.length} ` +
        `skipped=${skipped.length}${skipped.length > 0 ? ` (${skipped.map((s) => s.reason).join("; ")})` : ""}`,
    );
  }
  return { freed, skipped };
}

/**
 * Executes a "renew" job whose custody is `os-store-managed` against a
 * `windows-iis` target (ADR-0012 decisions 9 and 13): the
 * CNG-native counterpart to executeRenewJob's file-based key/deploy path.
 *
 * Steps 1-2 (key + CSR) use ../windows-cert-store's generateCsrViaCng
 * instead of keys/generateKeyPairToFile + generateCsr: the private key is
 * generated directly inside the CNG machine key store and never exists as
 * a file. Step 3 (ACME order) is otherwise IDENTICAL to executeRenewJob's:
 * the CNG-generated CSR is written to the same job-scoped csrPath the ACME
 * adapter already expects, so the adapter itself has no CNG-specific
 * branch at all. Steps 4-6 (runWindowsIisDeployTail) replace
 * deployCertificate/deployCertificateAndKey with ../windows-cert-store's
 * acceptCertificateViaCng (completes CNG enrollment) and ../windows-iis's
 * deployIisBinding (rebind + verify + rollback), then persist a
 * ../windows-retention ledger row for whatever certificate the binding
 * previously pointed at.
 *
 * Single-target only: a windows-iis job resolving to more than one deploy
 * target is rejected rather than partially handled, since decision 13's
 * per-store/binding mutex model is defined for one target at a time.
 *
 * @returns {Promise<{status: string, keyRotated: null, errorMessage?: string|null, rejectionReason?: string}>}
 */
async function executeWindowsIisRenewJob({
  job,
  signal = null,
  jobId,
  policyEngine,
  client,
  receiptClient = null,
  executionContext,
  log,
  leaseOpts = null,
  onBeforeMutation = null,
  journalCtx = null,
  recoveryOnly = false,
}) {
  const { execution } = executionContext;
  const commonName = job?.target?.reference;
  if (typeof commonName !== "string" || commonName.length === 0) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: "renew job has no target.reference to use as the certificate CN",
    };
  }
  if (!isValidCertificateId(job.certificateId)) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: boundErrorMessage(
        `renew job has a missing or malformed certificateId (expected 1-128 chars ` +
          `matching ^[A-Za-z0-9_.:-]+$, got ${JSON.stringify(job.certificateId)})`,
      ),
    };
  }

  const sansResolved = resolveJobSans(job);
  if (sansResolved && sansResolved.error) {
    return { status: "failed", keyRotated: null, errorMessage: sansResolved.error };
  }
  const domains =
    sansResolved && Array.isArray(sansResolved.sans) ? sansResolved.sans : [commonName];
  const csrCommonName = domains.includes(commonName) ? commonName : domains[0];

  const storeOnly = job?.target?.type === "windows-cert-store";
  const deployTargetsResolved = storeOnly ? { targets: [job.target] } : resolveJobDeployTargets(job);
  if (deployTargetsResolved.error) {
    return { status: "failed", keyRotated: null, errorMessage: deployTargetsResolved.error };
  }
  const deployTargets = deployTargetsResolved.targets;
  if (deployTargets.length !== 1 || !["windows-iis", "windows-cert-store"].includes(deployTargets[0].type)) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage:
        "renew job keyMode is os-store-managed but does not resolve to exactly one " +
        "windows-iis deploy target (multi-target windows-iis renewal is not supported yet)",
    };
  }
  const windowsTarget = { ...deployTargets[0], ...(job.iisReassociationGuard ? { iisReassociationGuard:job.iisReassociationGuard } : {}) };
  if (!storeOnly && (
    !isNonEmptyStringValue(windowsTarget.store) ||
    windowsTarget.binding === null ||
    typeof windowsTarget.binding !== "object" ||
    !isNonEmptyStringValue(windowsTarget.binding.site) ||
    !Number.isInteger(windowsTarget.binding.port)
  )) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: "windows-iis target requires target.store and target.binding.{site,port}",
    };
  }

  if (typeof job.commandRef !== "string" || job.commandRef.length === 0) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: "renew job carries no commandRef naming an allowlisted ACME command",
    };
  }
  const commandVerdict = policyEngine.checkCommandRef(job.commandRef);
  if (!commandVerdict.allowed) {
    return {
      status: "rejected",
      keyRotated: null,
      rejectionReason: commandVerdict.rejectionReason,
      errorMessage: boundErrorMessage(commandVerdict.detail),
    };
  }
  if (typeof job.caEndpoint !== "string" || job.caEndpoint.length === 0) {
    return { status: "failed", keyRotated: null, errorMessage: "renew job carries no caEndpoint" };
  }
  if (typeof job.dnsProvider === "string" && job.dnsProvider.length > 0) {
    const dnsVerdict = policyEngine.checkDnsProvider(job.dnsProvider);
    if (!dnsVerdict.allowed) {
      return {
        status: "rejected",
        keyRotated: null,
        rejectionReason: dnsVerdict.rejectionReason,
        errorMessage: boundErrorMessage(dnsVerdict.detail),
      };
    }
  }
  if (typeof job.dnsZone === "string" && job.dnsZone.length > 0) {
    const zoneVerdict = policyEngine.checkDnsZone(job.dnsZone);
    if (!zoneVerdict.allowed) {
      return {
        status: "rejected",
        keyRotated: null,
        rejectionReason: zoneVerdict.rejectionReason,
        errorMessage: boundErrorMessage(zoneVerdict.detail),
      };
    }
  }

  const keyAlgMapped = mapJobKeyAlgorithm(job);
  if (keyAlgMapped && keyAlgMapped.error) {
    return { status: "failed", keyRotated: null, errorMessage: keyAlgMapped.error };
  }
  const cngAlgorithm = keyAlgMapped && keyAlgMapped.algorithm ? keyAlgMapped.algorithm : "rsa-2048";

  let eabCredentials = null;
  const eabAccountRef = resolveJobEabAccountRef(job);
  if (!recoveryOnly && eabAccountRef !== null) {
    try {
      eabCredentials = resolveAcmeAccountCredentials(eabAccountRef, {
        acmeAccounts: executionContext.acmeAccounts,
      });
    } catch (err) {
      return {
        status: "failed",
        keyRotated: null,
        errorMessage: boundErrorMessage(
          `renew job requires ACME account/EAB credentials for ref ${JSON.stringify(eabAccountRef)} ` +
            `but they are not available locally: ${err.message}`,
        ),
      };
    }
  }
  const acmeKind = SUPPORTED_ACME_KINDS.includes(job.acmeKind) ? job.acmeKind : "certbot";

  const stateDir = resolveAgentStateDir(executionContext) || path.dirname(execution.keysDir);
  const cngWorkDir = path.join(stateDir, WINDOWS_CERT_STORE_WORK_DIR_NAME);
  const windowsExecFileImpl = executionContext.windowsExecFileImpl;
  const windowsKeySurvivorHelperPath = executionContext.windowsKeySurvivorHelperPath;
  const windowsConnectImpl = executionContext.windowsConnectImpl;
  const issuer = createAcmeIssuer({
    acmeKind,
    signal,
    argv: commandVerdict.argv,
    caEndpoint: job.caEndpoint,
    preferredChain: resolveJobPreferredChain(job),
    eabCredentials,
    stateDir,
    scratchDir: execution.keysDir,
    jobId,
    checkCaEndpoint: (endpoint) => policyEngine.checkCaEndpoint(endpoint),
    execFileImpl: executionContext.acmeExecFileImpl,
    info: emitInfo,
  });

  if (storeOnly) {
    const { decodeAcmeStoreDispatch, runAcmeStoreOperationForJob, TRANSFERABLE_KEY_POLICY } = require("./issuers/acme-store-journal");
    let binding;
    try { binding = decodeAcmeStoreDispatch(job); }
    catch (error) { return { status: "failed", keyRotated: null, errorMessage: boundErrorMessage(error.message) }; }
    const transferableKey = binding.snapshot.keyPolicy === TRANSFERABLE_KEY_POLICY;
    // The signed policy is not enough: the host operator must also list the name.
    if (transferableKey && !execution.transferableKeyHosts?.includes(binding.snapshot.target.reference)) {
      return { status: "blocked", keyRotated: null, errorMessage: "execution.transferableKeyHosts does not allow a transferable key for this hostname" };
    }
    if (!journalCtx || typeof onBeforeMutation !== "function" || !receiptClient || typeof receiptClient.reportEvidence !== "function") {
      return { status: "failed", keyRotated: null, errorMessage: "ACME store execution requires a durable claim journal and acknowledged receipts" };
    }
    const ensureLease = async () => {
      const gate = await renewJobLeaseOrAbort(leaseOpts || {});
      if (gate && gate.ok === false) throw new Error("ACME store claim lease is unavailable");
    };
    let installedPem = null;
    const storeResult = await runAcmeStoreOperationForJob({
      stateDir, jobId: binding.originalJobId, enrollmentId: binding.enrollmentId, agentId: job.agentId,
      domains, requestSha256: binding.requestSha256, acquireLock: acquireEnrollmentLock, recoveryOnly, keyPolicy: binding.snapshot.keyPolicy,
      recordContainer: async (containerName) => {
        await ensureLease(); onBeforeMutation("keygen");
        recordWindowsCngContainer({ ...journalCtx, containerName, store: "My" });
        recordIssuedContainer({ stateDir, containerName, jobId, certificateId: job.certificateId });
      },
      generateCsr: async ({ enrollmentId, signal: lockSignal }) => {
        await ensureLease();
        return generateCsrViaCng({ commonName: csrCommonName, altNames: domains, jobId: job.certificateId,
          enrollmentId, algorithm: cngAlgorithm, workDir: cngWorkDir, execFileImpl: windowsExecFileImpl, transferableKey,
          signal: signal && lockSignal ? AbortSignal.any([signal, lockSignal]) : signal || lockSignal });
      },
      submit: async ({ csrPem, domains: requestedDomains, signal: lockSignal }) => { await ensureLease(); onBeforeMutation("acme"); return issuer.submit({ csrPem, domains: requestedDomains, signal: lockSignal }); },
      reportReceipt: async (receipt) => {
        await ensureLease();
        let publicReceipt = receipt;
        if (receipt.state === "installed") {
          const facts = describeDeployedCertificate(installedPem);
          if (!facts) throw new Error("ACME installed leaf metadata is unavailable");
          publicReceipt = { ...receipt, serialNumber: facts.serialNumber, validFrom: facts.validFrom,
            validTo: facts.validTo, subject: facts.subject, issuer: facts.issuer,
            ...(facts.dnsSans.length ? { subjectAltNames: facts.dnsSans.join(",") } : {}) };
        }
        await reportAcmeStoreReceipt(receiptClient, jobId, publicReceipt, leaseOpts?.claimId);
      },
      reportIssuance: async (issuance) => { await ensureLease(); await reportIssuanceEvidence(client, jobId, issuance); },
      install: async ({ certificatePem, containerName: ownedContainer, recovery, signal: lockSignal }) => {
        await ensureLease(); installedPem = certificatePem;
        return require("./windows-cert-store/store-only").installStoreOnlyCertificate({ certificatePem, containerName: ownedContainer,
          stateDir, workDir: cngWorkDir, mode: recovery ? "recovery" : "initial", certificateValidated: true, transferableKey,
          onBeforeMutation, onInstallStep: async () => {}, execFileImpl: windowsExecFileImpl,
          signal: signal && lockSignal ? AbortSignal.any([signal, lockSignal]) : signal || lockSignal });
      },
    });
    if (storeResult.status !== "succeeded") return storeResult;
    return runWindowsStoreConsumerTail({ snapshot: binding.snapshot, certificatePem: installedPem, jobId,
      client, stateDir, leaseOpts, onBeforeMutation, signal, windowsExecFileImpl, windowsConnectImpl });
  }

  // Steps 1-2: CNG-native key + CSR. The private key never exists as a
  // file (it is a CNG key handle inside containerName); only the CSR
  // (public material) is ever written to disk, by the issuer, as job-scoped
  // scratch it removes again.
  {
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
  }
  if (typeof onBeforeMutation === "function") onBeforeMutation("keygen");
  emitInfo(`job ${jobId}: generating CNG-native key + CSR for CN ${csrCommonName}`);
  const csrResult = await generateCsrViaCng({
    commonName: csrCommonName,
    altNames: domains,
    jobId: job.certificateId,
    algorithm: cngAlgorithm,
    workDir: cngWorkDir,
    ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
  });
  if (!csrResult.ok) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: boundErrorMessage(
        `CNG CSR generation failed (exit code ${csrResult.exitCode}): ${csrResult.stderrExcerpt}`,
      ),
    };
  }
  const containerName = csrResult.containerName;
  // Recorded onto the same journal entry markMutation("keygen") already
  // wrote above, so a crash between here and cutover leaves a startup
  // sweep (reconcileOrphanedWindowsCngContainers) enough information to
  // autonomously free this exact container -- not just report that SOME
  // mutation happened. Best-effort: a journal-write failure here must
  // never abort an otherwise-healthy renewal over a crash-recovery
  // convenience write; the container remains freeable manually either way.
  if (journalCtx) {
    try {
      recordWindowsCngContainer({
        ...journalCtx,
        containerName,
        store: windowsTarget.store,
      });
    } catch (err) {
      emitLog(
        log,
        `job ${jobId}: failed to record CNG container ${containerName} ` +
          `in the job journal (non-fatal, continuing): ${err.message}`,
      );
    }
  }
  // Durable issuance record (ADR-0012 decision 18's ownership-provenance
  // gate; see windows-cert-store's ISSUED_CONTAINER_RECORD_DIR_NAME doc
  // comment): outlives the job-journal entry above, so
  // recordSupersededWindowsCertificate can later require BOTH the
  // container's naming convention AND this persisted issuance record
  // before ever treating a predecessor certificate as this agent's own to
  // delete. Best-effort for the same reason as the journal write above.
  try {
    recordIssuedContainer({
      stateDir,
      containerName,
      jobId,
      certificateId: job.certificateId,
    });
  } catch (err) {
    emitLog(
      log,
      `job ${jobId}: failed to record CNG container ${containerName} ` +
        `issuance (non-fatal, continuing): ${err.message}`,
    );
  }
  let certificatePem;
  try {
    // Step 3: issuance. The issuer only ever sees the CSR, never how it was
    // produced, so this is the same ACME order the file-based path places.
    {
      const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
      if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
    }
    if (typeof onBeforeMutation === "function") onBeforeMutation(issuer.step);
    const issuance = assertIssuanceOutcome(
      await issuer.submit({ csrPem: csrResult.csrPem, domains }),
    );
    await reportIssuanceEvidence(client, jobId, issuance);
    if (issuance.outcome !== "issued") {
      return { ...resultForUnissuedOutcome(issuance), keyRotated: null };
    }
    // A valid tool-returned leaf can belong to another pending machine key.
    // Refuse it before certreq acceptance; leaving certificatePem unset also
    // permits definitive cleanup of this job's never-accepted CNG container.
    if (!require("./issuers/csr-certificate-key").certificateMatchesCsr(csrResult.csrPem, issuance.certificatePem)) {
      return { status: "failed", keyRotated: null, errorMessage: "ACME_CERTIFICATE_KEY_MISMATCH: returned certificate does not match this enrollment CSR" };
    }
    certificatePem = issuance.certificatePem;
  } finally {
    // Unlike the file-based path, there is no staged private key to worry
    // about leaking here: the CNG key never left the store.
    // certificatePem is only ever assigned on the success path above,
    // just before this finally runs; if issuance was refused,
    // failed, or produced no certificate (every early `return` above), the
    // CNG key container generateCsrViaCng just created is now orphaned --
    // never enrolled, never bound to anything, and (unlike a superseded
    // cert handled by ../windows-retention's ledger/sweep) never recorded
    // anywhere else, so this is the only place that can ever free it.
    // Best-effort and non-fatal: a cleanup failure here must not turn an
    // already-reported ACME failure into a second, different failure, and
    // A complete global inventory must still prove no certificate references
    // this key. Unknown or adopted references retain the ownership receipt for
    // reconciliation; they must never invite manual deletion of a live key.
    if (certificatePem === undefined) {
      try {
        const cleanup = await removeAbandonedKeyContainer({
          containerName,
          ...(windowsKeySurvivorHelperPath ? { keySurvivorHelperPath: windowsKeySurvivorHelperPath } : {}),
          ...(windowsExecFileImpl ? { execFileImpl: windowsExecFileImpl } : {}),
        });
        if (cleanup.ok !== true) {
          emitLog(
            log,
            `job ${jobId}: CNG key cleanup deferred for ${containerName} after ACME failure ` +
              `(${cleanup.reason || "native_delete_failed"}); ` +
              `the key and ownership receipt remain for reconciliation.`,
          );
        } else {
          removeIssuedContainerRecord({ stateDir, containerName });
        }
      } catch (err) {
        emitLog(
          log,
          `job ${jobId}: failed to delete abandoned CNG key container ` +
            `${containerName} after ACME failure: ${err.message}`,
        );
      }
    }
  }

  // Steps 4-6: CNG accept + IIS bind + retention, under the store mutex
  // (decision 13: "the per-target mutex covers the store as well as the
  // binding").
  return runWindowsIisDeployTail({
    jobId,
    client,
    certificatePem,
    target: windowsTarget,
    stateDir,
    cngWorkDir,
    log,
    containerName,
    leaseOpts,
    onBeforeMutation,
    windowsExecFileImpl,
    windowsConnectImpl,
    windowsKeySurvivorHelperPath,
  });
}

/**
 * Rolls back a completed deploy after a later tail step (reload or verify)
 * failed. Without this, a reload/verify failure would leave the NEW
 * certificate installed while the job reports failure -- the operator sees
 * "failed" but the destination silently changed.
 *
 * Only applies when the deploy actually wrote (deployed: true) AND left a
 * backup of the previous content (backupPath / backupPaths.cert). An
 * idempotent skip changed nothing (nothing to roll back). A first-ever
 * deploy has no previous certificate to restore: deleting the fresh file
 * would be worse (the service may already have loaded it), so the cert is
 * retained and the return value sets `orphanedFirstDeploy` so the caller
 * can report `orphaned_unknown_effect` instead of an ordinary failure.
 *
 * The restore goes through deployCertificate itself, so it gets the same
 * policy re-check, atomic write, and metrics as any deploy. After a
 * successful restore, the service reload (when the job requested one and
 * the refs resolve) is re-run best-effort so the service picks the old
 * content back up; its outcome is reported in the rollback evidence but
 * never changes the job's (already failed) result.
 *
 * @param {object} params
 * @returns {Promise<{ rolledBack: boolean, reason: string|null, orphanedFirstDeploy?: boolean }>}
 */
async function rollbackAfterFailedTail({
  job,
  jobId,
  policyEngine,
  client,
  deployResult,
  failedStep,
  log,
}) {
  if (deployResult?.deployed !== true) {
    return { rolledBack: false, reason: "deploy step made no change (idempotent skip)" };
  }

  const certBackup =
    typeof deployResult.backupPath === "string" && deployResult.backupPath.length > 0
      ? deployResult.backupPath
      : deployResult.backupPaths &&
          typeof deployResult.backupPaths.cert === "string" &&
          deployResult.backupPaths.cert.length > 0
        ? deployResult.backupPaths.cert
        : null;

  if (certBackup === null) {
    // First-ever deploy: nothing to restore. Retain the new cert and flag
    // the ambiguous live state for operator reconciliation.
    await reportStepEvidence(client, jobId, [
      buildEvidenceItem({
        eventType: "deployment.updated",
        observedAt: new Date().toISOString(),
        summary:
          `Orphaned first-ever deployment for job ${jobId} after the ${failedStep} step failed: ` +
          `no previous certificate existed to restore. The new certificate may be live on disk ` +
          `and the service may already have loaded it; operator reconciliation is required.`,
        metadata: [
          { name: "step", value: "rollback" },
          { name: "failedStep", value: String(failedStep) },
          { name: "restored", value: false },
          { name: "orphanedFirstDeploy", value: true },
        ],
      }),
    ]);
    return {
      rolledBack: false,
      reason: "no previous certificate existed to restore",
      orphanedFirstDeploy: true,
    };
  }

  let previousPem;
  try {
    previousPem = fs.readFileSync(certBackup, "utf8");
  } catch (err) {
    emitLog(log, `rollback for job ${jobId} could not read the backup: ${err.message}`);
    return { rolledBack: false, reason: "backup file could not be read" };
  }

  const keyBackupPath =
    deployResult.backupPaths && typeof deployResult.backupPaths.key === "string"
      ? deployResult.backupPaths.key
      : null;
  const liveKeyPath =
    typeof deployResult.keyDestination === "string" ? deployResult.keyDestination : null;

  let restore;
  if (keyBackupPath && liveKeyPath) {
    // Matched pair was deployed: restore cert+key together from backups.
    const stagedRestoreKey = `${keyBackupPath}.restore-staging`;
    try {
      fs.copyFileSync(keyBackupPath, stagedRestoreKey);
      restore = await deployCertificateAndKey({
        target: {
          type: job?.target?.type ?? "endpoint",
          reference: job?.target?.reference ?? deployResult.destination,
          certPath: deployResult.destination,
          keyPath: liveKeyPath,
        },
        certificatePem: previousPem,
        privateKeyPath: stagedRestoreKey,
        checkPath: (candidate) => policyEngine.checkPath(candidate),
      });
    } finally {
      fs.rmSync(stagedRestoreKey, { force: true });
    }
  } else {
    restore = await deployCertificate({
      target: {
        type: job?.target?.type ?? "endpoint",
        reference: job?.target?.reference ?? deployResult.destination,
        certPath: deployResult.destination,
      },
      certificatePem: previousPem,
      checkPath: (candidate) => policyEngine.checkPath(candidate),
    });
  }
  const restored = restore.deployed === true || restore.skipped === true;
  if (!restored) {
    emitLog(log, `rollback restore failed for job ${jobId} at stage ${restore.stage}`);
  }
  if (restore.custodyPromotionFailed === true) {
    const custodyWarnMsg =
      `job ${jobId}: restored certificate is installed but the agent custody key was not updated and must not be reused`;
    defaultAgentLogger.warn(custodyWarnMsg);
    mirrorToJobConsole("warn", custodyWarnMsg);
  }

  // The rotation promoted its new key over the live custody file before this
  // rollback ran. With the previous pair back in production, custody has to
  // follow, otherwise no custody key matches the deployed certificate.
  if (
    restored &&
    keyBackupPath &&
    liveKeyPath &&
    typeof deployResult.custodyKeyPath === "string"
  ) {
    const custodyRestore = await restoreCustodyKey({
      custodyKeyPath: deployResult.custodyKeyPath,
      keyPath: liveKeyPath,
      certificatePem: previousPem,
    });
    if (!custodyRestore.restored) {
      const custodyRestoreMsg =
        `job ${jobId}: previous certificate restored but the agent custody key could not be ` +
        `restored (${custodyRestore.reason}); this path needs the custody recovery step`;
      defaultAgentLogger.warn(custodyRestoreMsg);
      mirrorToJobConsole("warn", custodyRestoreMsg);
    }
  }
  // Best-effort re-reload so the service serves the restored content again.
  let reloadNote = "not requested";
  if (restored && typeof job.reloadService === "string" && job.reloadService.length > 0) {
    reloadNote = "skipped (command refs unavailable)";
    const refs = job.reloadCommandRefs;
    if (refs && typeof refs === "object" && typeof refs.validate === "string" && typeof refs.reload === "string") {
      const validateVerdict = policyEngine.checkCommandRef(refs.validate);
      const reloadVerdict = policyEngine.checkCommandRef(refs.reload);
      if (validateVerdict.allowed && reloadVerdict.allowed) {
        try {
          const outcome = await reloadService({
            service: job.reloadService,
            commandProfiles: {
              validateArgv: validateVerdict.argv,
              reloadArgv: reloadVerdict.argv,
            },
          });
          reloadNote = outcome.reloaded === true ? "reloaded" : `reload failed at stage ${outcome.stage}`;
        } catch (err) {
          reloadNote = `reload errored: ${err.message}`;
        }
      }
    }
  }

  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: "deployment.updated",
      observedAt: new Date().toISOString(),
      summary: restored
        ? `Rolled back job ${jobId}: previous certificate restored after the ${failedStep} step failed.`
        : `Rollback attempted for job ${jobId} after the ${failedStep} step failed, but the restore did not complete; the backup file still holds the previous content.`,
      metadata: [
        { name: "step", value: "rollback" },
        { name: "failedStep", value: String(failedStep) },
        { name: "restored", value: restored },
        { name: "reloadAfterRestore", value: reloadNote },
      ],
    }),
  ]);

  return restored
    ? { rolledBack: true, reason: null }
    : { rolledBack: false, reason: "restore write failed; backup retained" };
}

/**
 * Appends a rollback disposition note to a failed/rejected tail outcome's
 * errorMessage so the reported result states what is on disk. First-ever
 * deploys with no backup are promoted to `orphaned_unknown_effect`.
 *
 * @param {object} outcome reportResult fields
 * @param {{ rolledBack: boolean, reason: string|null, orphanedFirstDeploy?: boolean }} rollback
 * @returns {object}
 */
function withRollbackNote(outcome, rollback) {
  if (rollback?.orphanedFirstDeploy === true) {
    const failedDetail =
      typeof outcome.errorMessage === "string" && outcome.errorMessage.length > 0
        ? outcome.errorMessage
        : "a post-deploy step failed";
    return {
      ...outcome,
      status: "orphaned_unknown_effect",
      // Orphaned is a distinct terminal status, not a policy rejection.
      rejectionReason: undefined,
      errorMessage: boundErrorMessage(
        `${failedDetail} (first-ever deployment: no previous certificate existed to restore; ` +
          `the new certificate may be live on disk and the service may already have loaded it; ` +
          `operator reconciliation is required)`,
      ),
    };
  }
  const note = rollback.rolledBack
    ? "rolled back to the previous certificate"
    : `not rolled back: ${rollback.reason}`;
  return {
    ...outcome,
    errorMessage: boundErrorMessage(`${outcome.errorMessage} (${note})`),
  };
}

/**
 * Multi-target deploy/reload/verify as a transactional coordinator.
 *
 * Phases:
 *   1. Preflight ALL targets (no writes): resolve paths, validate cert/SANs/
 *      key-match, path policy, modes/ownership shape, reload refs; renew lease.
 *   2. Apply+verify each target in turn (renew lease before each mutation),
 *      retaining ALL backups until the whole operation commits.
 *   3. On any apply/verify failure: stop; roll back previously-changed
 *      targets in reverse order (restore backup or remove first-deploy files);
 *      reload each restored target. If every changed target is restored =>
 *      `failed`. If any rollback is uncertain => `orphaned_unknown_effect`
 *      (reconciliation details in errorMessage / evidence; no new schema fields).
 *   4. Commit: discard all retained backups only after every target succeeds.
 *
 * @param {object} params
 * @returns {Promise<object>}
 */
async function runDeployReloadVerifyForTargets({
  job,
  jobId,
  policyEngine,
  client,
  certificatePem,
  deployTargets,
  keyPath,
  stagedKeyPath,
  keyRotated = false,
  requestedSans = [],
  log,
  leaseOpts = null,
  onBeforeMutation = null,
}) {
  // Single-target keeps the existing per-target rollback / first-deploy
  // orphaned_unknown_effect semantics. Multi-target uses the transactional
  // coordinator below (retain backups across targets; reverse rollback).
  if (!Array.isArray(deployTargets) || deployTargets.length <= 1) {
    const target = deployTargets[0];
    const jobView = target
      ? {
          ...job,
          target: { type: target.type, reference: target.reference },
          certPath: target.certPath,
          chainPath: target.chainPath || undefined,
          reloadService: target.reloadService || undefined,
          keyPath: target.keyPath || undefined,
          certMode: target.certMode,
          keyMode: target.keyMode,
          chainMode: target.chainMode,
          owner: target.owner,
          group: target.group,
          backupDir: target.backupDir,
          backupRetentionCount: target.backupRetentionCount,
        }
      : job;
    const targetKeyPath =
      target && typeof target.keyPath === "string" && target.keyPath.length > 0
        ? target.keyPath
        : keyPath;
    return runDeployReloadVerify({
      job: jobView,
      jobId,
      policyEngine,
      client,
      certificatePem,
      certPath: target ? target.certPath : job.certPath,
      chainPath: target ? target.chainPath : job.chainPath,
      keyPath: targetKeyPath,
      stagedKeyPath,
      keyRotated:
        keyRotated === true ||
        (typeof targetKeyPath === "string" &&
          targetKeyPath.length > 0 &&
          typeof stagedKeyPath === "string" &&
          stagedKeyPath.length > 0 &&
          path.normalize(path.resolve(targetKeyPath)) !==
            path.normalize(path.resolve(stagedKeyPath))),
      requestedSans,
      log,
      leaseOpts,
      retainBackups: false,
      onBeforeMutation,
    });
  }

  const checkPath = (candidate) => policyEngine.checkPath(candidate);
  const sans =
    Array.isArray(requestedSans) && requestedSans.length > 0
      ? requestedSans
      : typeof job?.target?.reference === "string" && job.target.reference.length > 0
        ? [job.target.reference]
        : [];

  // --- Preflight (all-or-nothing; no writes) ---------------------------------
  {
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
  }

  const keyForValidation =
    typeof stagedKeyPath === "string" && stagedKeyPath.length > 0
      ? stagedKeyPath
      : typeof keyPath === "string" && keyPath.length > 0
        ? keyPath
        : null;
  let privateKeyPem = null;
  const anyTargetNeedsKey = deployTargets.some(
    (t) => typeof t.keyPath === "string" && t.keyPath.length > 0,
  );
  if (anyTargetNeedsKey || keyRotated === true) {
    if (!keyForValidation) {
      return {
        status: "failed",
        errorMessage: boundErrorMessage(
          "preflight failed: deployment requires a permitted local key reference " +
            "but none was resolved (keysDir staging is not an implicit production destination)",
        ),
      };
    }
    try {
      privateKeyPem = fs.readFileSync(keyForValidation, "utf8");
    } catch (err) {
      return {
        status: "failed",
        errorMessage: boundErrorMessage(
          `preflight failed: could not read private key for validation: ${err.message}`,
        ),
      };
    }
  } else if (keyForValidation) {
    try {
      privateKeyPem = fs.readFileSync(keyForValidation, "utf8");
    } catch (err) {
      return {
        status: "failed",
        errorMessage: boundErrorMessage(
          `preflight failed: could not read private key for validation: ${err.message}`,
        ),
      };
    }
  }

  const preDeploy = validateCertificateForDeploy({
    certificatePem,
    privateKeyPem,
    requestedSans: sans,
  });
  if (preDeploy.valid !== true) {
    await reportStepEvidence(client, jobId, [
      buildEvidenceItem({
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        summary: `Multi-target preflight certificate validation failed for job ${jobId}: ${preDeploy.code}.`,
        metadata: [
          { name: "step", value: "preflight" },
          { name: "code", value: String(preDeploy.code) },
        ],
      }),
    ]);
    return {
      status: "failed",
      errorMessage: boundErrorMessage(
        `preflight validation failed (${preDeploy.code}): ${preDeploy.detail}`,
      ),
    };
  }

  for (let i = 0; i < deployTargets.length; i += 1) {
    const target = deployTargets[i];
    const pathVerdict = checkPath(target.certPath);
    if (!pathVerdict || pathVerdict.allowed !== true) {
      return {
        status: "rejected",
        rejectionReason: pathVerdict?.rejectionReason || "path_not_allowlisted",
        errorMessage: boundErrorMessage(
          `preflight: target ${i + 1} certPath rejected by policy`,
        ),
      };
    }
    if (typeof target.keyPath === "string" && target.keyPath.length > 0) {
      const keyVerdict = checkPath(target.keyPath);
      if (!keyVerdict || keyVerdict.allowed !== true) {
        return {
          status: "rejected",
          rejectionReason: keyVerdict?.rejectionReason || "path_not_allowlisted",
          errorMessage: boundErrorMessage(
            `preflight: target ${i + 1} keyPath rejected by policy`,
          ),
        };
      }
    }
    if (typeof target.chainPath === "string" && target.chainPath.length > 0) {
      const chainVerdict = checkPath(target.chainPath);
      if (!chainVerdict || chainVerdict.allowed !== true) {
        return {
          status: "rejected",
          rejectionReason: chainVerdict?.rejectionReason || "path_not_allowlisted",
          errorMessage: boundErrorMessage(
            `preflight: target ${i + 1} chainPath rejected by policy`,
          ),
        };
      }
    }
    if (typeof target.reloadService === "string" && target.reloadService.length > 0) {
      const refs = job.reloadCommandRefs;
      if (
        refs &&
        typeof refs === "object" &&
        typeof refs.validate === "string" &&
        typeof refs.reload === "string"
      ) {
        const validateVerdict = policyEngine.checkCommandRef(refs.validate);
        const reloadVerdict = policyEngine.checkCommandRef(refs.reload);
        if (!validateVerdict.allowed || !reloadVerdict.allowed) {
          return {
            status: "rejected",
            rejectionReason:
              (!validateVerdict.allowed && validateVerdict.rejectionReason) ||
              reloadVerdict.rejectionReason ||
              "command_not_allowlisted",
            errorMessage: boundErrorMessage(
              `preflight: target ${i + 1} reload command refs not allowlisted`,
            ),
          };
        }
      }
    }
  }

  // --- Apply / verify with retained backups ----------------------------------
  const applied = [];
  const targetOutcomes = [];
  const liveStagedKeyPath = stagedKeyPath;

  for (let i = 0; i < deployTargets.length; i += 1) {
    const target = deployTargets[i];
    const jobView = {
      ...job,
      target: {
        type: target.type,
        reference: target.reference,
      },
      certPath: target.certPath,
      chainPath: target.chainPath || undefined,
      reloadService: target.reloadService || undefined,
      keyPath: target.keyPath || undefined,
      certMode: target.certMode,
      keyMode: target.keyMode,
      chainMode: target.chainMode,
      owner: target.owner,
      group: target.group,
      backupDir: target.backupDir,
      backupRetentionCount: target.backupRetentionCount,
    };

    const targetKeyPath =
      typeof target.keyPath === "string" && target.keyPath.length > 0
        ? target.keyPath
        : typeof keyPath === "string" && keyPath.length > 0
          ? keyPath
          : null;

    const result = await runDeployReloadVerify({
      job: jobView,
      jobId,
      policyEngine,
      client,
      certificatePem,
      certPath: target.certPath,
      chainPath: target.chainPath,
      keyPath: targetKeyPath,
      stagedKeyPath: liveStagedKeyPath,
      keyRotated:
        keyRotated === true ||
        (typeof targetKeyPath === "string" &&
          targetKeyPath.length > 0 &&
          typeof liveStagedKeyPath === "string" &&
          liveStagedKeyPath.length > 0 &&
          path.normalize(path.resolve(targetKeyPath)) !==
            path.normalize(path.resolve(liveStagedKeyPath))),
      requestedSans: sans,
      log,
      leaseOpts,
      retainBackups: true,
      onBeforeMutation,
      retainPrivateKeyStaging: i < deployTargets.length - 1,
    });

    targetOutcomes.push({
      index: i,
      reference: target.reference,
      certPath: target.certPath,
      status: result.status,
      errorMessage: result.errorMessage || null,
    });

    if (result.deployResult && result.deployResult.deployed === true) {
      applied.push({
        index: i,
        target,
        jobView,
        deployResult: result.deployResult,
      });
    }

    await reportStepEvidence(client, jobId, [
      buildEvidenceItem({
        eventType:
          result.status === "succeeded" ? "deployment.updated" : "validation.failed",
        observedAt: new Date().toISOString(),
        summary:
          `Deployment target ${i + 1}/${deployTargets.length} ` +
          `(${target.reference}) finished with status ${result.status}.`,
        metadata: [
          { name: "step", value: "multi-target" },
          { name: "targetIndex", value: i },
          { name: "targetCount", value: deployTargets.length },
          { name: "targetReference", value: String(target.reference) },
          { name: "targetStatus", value: String(result.status) },
        ],
      }),
    ]);

    if (result.status !== "succeeded") {
      const rollbackOutcome = await rollbackAppliedTargets({
        applied,
        job,
        jobId,
        policyEngine,
        client,
        log,
        failedIndex: i,
        failedResult: result,
      });
      return {
        ...rollbackOutcome,
        targetOutcomes,
      };
    }
  }

  // --- Commit: discard all retained backups ----------------------------------
  for (const entry of applied) {
    try {
      await discardDeployBackups({
        backupPaths: entry.deployResult.backupPaths,
        backupPath: entry.deployResult.backupPath,
      });
    } catch (err) {
      emitLog(
        log,
        `could not discard deploy backups for job ${jobId} target ${entry.index}: ${err.message}`,
      );
    }
  }

  return {
    status: "succeeded",
    errorMessage: null,
    targetOutcomes,
  };
}

/**
 * Rolls back previously-applied multi-target deploys in reverse order.
 * First-deploy targets (no backup) have newly written files removed.
 */
async function rollbackAppliedTargets({
  applied,
  job: _job,
  jobId,
  policyEngine,
  client,
  log,
  failedIndex,
  failedResult,
}) {
  let uncertain = false;
  const notes = [];

  for (let r = applied.length - 1; r >= 0; r -= 1) {
    const entry = applied[r];
    const deployResult = entry.deployResult;
    const isFirstDeploy =
      deployResult.firstDeploy === true ||
      (!(
        (typeof deployResult.backupPath === "string" && deployResult.backupPath.length > 0) ||
        (deployResult.backupPaths &&
          typeof deployResult.backupPaths.cert === "string" &&
          deployResult.backupPaths.cert.length > 0)
      ));

    if (isFirstDeploy && deployResult.deployed === true) {
      const destinations = [
        deployResult.destination,
        deployResult.keyDestination,
        deployResult.chainDestination,
      ];
      const removal = await removeDeployedArtifacts({
        destinations,
        checkPath: (candidate) => policyEngine.checkPath(candidate),
      });
      if (removal.failed.length > 0) {
        uncertain = true;
        notes.push(
          `target ${entry.index + 1} first-deploy rollback incomplete (files retained for operator recovery)`,
        );
      } else {
        notes.push(`target ${entry.index + 1} first-deploy files removed`);
      }
      // Best-effort reload after removal.
      if (typeof entry.jobView.reloadService === "string") {
        try {
          await maybeReloadForJob({
            job: entry.jobView,
            jobId,
            policyEngine,
            client,
            log,
            leaseOpts: null,
          });
        } catch (_err) {
          // best-effort
        }
      }
      continue;
    }

    const rollback = await rollbackAfterFailedTail({
      job: entry.jobView,
      jobId,
      policyEngine,
      client,
      deployResult,
      failedStep: `multi-target-rollback-after-target-${failedIndex + 1}`,
      log,
    });
    if (rollback.rolledBack !== true) {
      uncertain = true;
      notes.push(
        `target ${entry.index + 1} rollback failed (${rollback.reason || "unknown"}); backup retained`,
      );
    } else {
      notes.push(`target ${entry.index + 1} rolled back`);
    }
  }

  const baseMessage =
    failedResult.errorMessage ||
    `deployment target ${failedIndex + 1} failed with status ${failedResult.status}`;

  if (uncertain) {
    return {
      status: "orphaned_unknown_effect",
      errorMessage: boundErrorMessage(
        `${baseMessage} (multi-target rollback uncertain: ${notes.join("; ")}; ` +
          `needsOperatorReconciliation=true; reconciliationReason=multi_target_rollback_uncertain)`,
      ),
    };
  }

  if (applied.length === 0) {
    return {
      status: failedResult.status === "orphaned_unknown_effect"
        ? "orphaned_unknown_effect"
        : failedResult.status || "failed",
      rejectionReason: failedResult.rejectionReason,
      errorMessage: boundErrorMessage(baseMessage),
    };
  }

  return {
    status: "failed",
    errorMessage: boundErrorMessage(
      `${baseMessage} (prior targets rolled back successfully: ${notes.join("; ")})`,
    ),
  };
}

async function runDeployReloadVerify({
  job,
  jobId,
  policyEngine,
  client,
  certificatePem,
  certPath,
  chainPath = null,
  keyPath,
  stagedKeyPath,
  keyRotated = false,
  requestedSans = [],
  log,
  leaseOpts = null,
  retainBackups = false,
  onBeforeMutation = null,
  retainPrivateKeyStaging = false,
  skipPreDeployValidation = false,
}) {
  // Pre-deploy X.509 validation always runs unless the multi-target
  // coordinator already preflighted. When a local key path is available,
  // full validation includes key-match; otherwise privateKeyPem is null so
  // validateCertificateForDeploy still enforces parse / SAN / validity /
  // chain without requiring a key (standalone deploy path without keyPath).
  const keyForValidation =
    typeof stagedKeyPath === "string" && stagedKeyPath.length > 0
      ? stagedKeyPath
      : typeof keyPath === "string" && keyPath.length > 0
        ? keyPath
        : null;
  let privateKeyPem = null;
  if (!skipPreDeployValidation) {
    if (keyForValidation) {
      try {
        privateKeyPem = fs.readFileSync(keyForValidation, "utf8");
      } catch (err) {
        return {
          status: "failed",
          errorMessage: boundErrorMessage(
            `pre-deploy validation could not read private key: ${err.message}`,
          ),
        };
      }
    }
    const sans =
      Array.isArray(requestedSans) && requestedSans.length > 0
        ? requestedSans
        : typeof job?.target?.reference === "string" && job.target.reference.length > 0
          ? [job.target.reference]
          : [];
    const preDeploy = validateCertificateForDeploy({
      certificatePem,
      privateKeyPem,
      requestedSans: sans,
    });
    if (preDeploy.valid !== true) {
      await reportStepEvidence(client, jobId, [
        buildEvidenceItem({
          eventType: "validation.failed",
          observedAt: new Date().toISOString(),
          summary: `Pre-deploy certificate validation failed for job ${jobId}: ${preDeploy.code}.`,
          metadata: [
            { name: "step", value: "pre-deploy-validate" },
            { name: "code", value: String(preDeploy.code) },
          ],
        }),
      ]);
      return {
        status: "failed",
        errorMessage: boundErrorMessage(
          `pre-deploy validation failed (${preDeploy.code}): ${preDeploy.detail}`,
        ),
      };
    }
  }

  // Deploy step. When a production keyPath is named and a staging key is
  // available, install the matched key+certificate pair atomically for
  // EVERY such target (not only the first). keysDir remains staging only.
  {
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
  }
  if (typeof onBeforeMutation === "function") onBeforeMutation("deploy");
  emitInfo(`job ${jobId}: deploying certificate to ${certPath}`);
  const checkPath = (candidate) => policyEngine.checkPath(candidate);
  const resolvedChainPath =
    typeof chainPath === "string" && chainPath.length > 0
      ? chainPath
      : isAbsolutePathLike(job?.chainPath)
        ? job.chainPath
        : null;

  let deployCertificatePem = certificatePem;
  let deployChainPem;
  if (resolvedChainPath) {
    const split = splitLeafAndChainPem(certificatePem);
    if (!split.chainPem) {
      return {
        status: "failed",
        errorMessage:
          "deploy target.chainPath is configured but the certificate PEM has no intermediate chain blocks to write",
      };
    }
    deployCertificatePem = split.leafPem;
    deployChainPem = split.chainPem;
  }

  const usePairedDeploy =
    typeof keyPath === "string" &&
    keyPath.length > 0 &&
    typeof stagedKeyPath === "string" &&
    stagedKeyPath.length > 0 &&
    (keyRotated === true ||
      path.normalize(path.resolve(keyPath)) !==
        path.normalize(path.resolve(stagedKeyPath)));

  const deployTarget = {
    type: job?.target?.type ?? "endpoint",
    reference: job?.target?.reference ?? certPath,
    certPath,
    ...(resolvedChainPath ? { chainPath: resolvedChainPath } : {}),
    ...(usePairedDeploy ? { keyPath } : {}),
    ...(job?.backupDir ? { backupDir: job.backupDir } : {}),
    ...(Number.isInteger(job?.backupRetentionCount)
      ? { backupRetentionCount: job.backupRetentionCount }
      : {}),
    ...(job?.certMode != null ? { certMode: job.certMode } : {}),
    ...(job?.keyMode != null ? { keyMode: job.keyMode } : {}),
    ...(job?.chainMode != null ? { chainMode: job.chainMode } : {}),
    ...(job?.owner ? { owner: job.owner } : {}),
    ...(job?.group ? { group: job.group } : {}),
  };

  const deployResult = usePairedDeploy
    ? await deployCertificateAndKey({
        target: deployTarget,
        certificatePem: deployCertificatePem,
        privateKeyPath: stagedKeyPath,
        chainPem: deployChainPem,
        checkPath,
        retainPrivateKeyStaging,
      })
    : await deployCertificate({
        target: deployTarget,
        certificatePem: deployCertificatePem,
        chainPem: deployChainPem,
        checkPath,
      });

  if (deployResult.deployed !== true && deployResult.skipped !== true) {
    await reportStepEvidence(client, jobId, [
      buildEvidenceItem({
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        summary: `Deploy step failed for job ${jobId} at stage ${deployResult.stage} (rolledBack: ${deployResult.rolledBack === true}).`,
        metadata: [
          { name: "step", value: "deploy" },
          { name: "stage", value: String(deployResult.stage) },
          { name: "rolledBack", value: deployResult.rolledBack === true },
        ],
      }),
    ]);
    return {
      status: "failed",
      errorMessage: boundErrorMessage(
        `deploy step failed at stage ${deployResult.stage}: ${deployResult.error}`,
      ),
      deployResult,
    };
  }

  // Deploy metrics counters for this job's target type, flattened to
  // numeric publicMetadataEntry items (the evidence module only accepts
  // scalar values).
  const targetTypeForMetrics =
    typeof job?.target?.type === "string" ? job.target.type : "unknown";
  const metricsForType = getDeployMetrics()[targetTypeForMetrics] || {};
  emitInfo(
    deployResult.skipped === true
      ? `job ${jobId}: deploy skipped, destination already up to date`
      : `job ${jobId}: deploy succeeded at ${certPath}`,
  );
  if (deployResult.custodyPromotionFailed === true) {
    const custodyWarnMsg =
      `job ${jobId}: production certificate install succeeded but the agent custody key was not updated and must not be reused`;
    defaultAgentLogger.warn(custodyWarnMsg);
    mirrorToJobConsole("warn", custodyWarnMsg);
  }
  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: "deployment.updated",
      observedAt: new Date().toISOString(),
      summary:
        deployResult.skipped === true
          ? `Deploy step skipped for job ${jobId}: destination already holds this certificate (idempotent).`
          : `Deploy step succeeded for job ${jobId}: certificate installed atomically.`,
      metadata: [
        { name: "step", value: "deploy" },
        { name: "idempotentSkip", value: deployResult.skipped === true },
        ...Object.entries(metricsForType)
          .filter(([, value]) => typeof value === "number")
          .map(([name, value]) => ({ name: `deployMetric_${name}`, value })),
        ...durabilityMetadataEntries(),
      ],
    }),
  ]);

  // Optional reload step: only when the job names a service AND both
  // command profile refs resolve through the agent-local allowlist.
  const reloadOutcome = await maybeReloadForJob({
    job,
    jobId,
    policyEngine,
    client,
    log,
    leaseOpts,
  });
  if (reloadOutcome !== null && reloadOutcome.status !== "succeeded") {
    if (retainBackups === true) {
      return {
        ...reloadOutcome,
        deployResult,
      };
    }
    const rollback = await rollbackAfterFailedTail({
      job,
      jobId,
      policyEngine,
      client,
      deployResult,
      failedStep: "reload",
      log,
    });
    return { ...withRollbackNote(reloadOutcome, rollback), deployResult };
  }

  // Verify step: always fingerprint the deployed PEM; probe the live
  // endpoint only when the job provides a host (job.verifyHost).
  async function failVerification(message, summary, fingerprintSha256) {
    await reportStepEvidence(client, jobId, [
      buildEvidenceItem({
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        fingerprintSha256,
        summary,
        metadata: [{ name: "step", value: "verify" }],
      }),
    ]);
    const failedOutcome = {
      status: "failed",
      errorMessage: boundErrorMessage("verify step failed: " + message),
      deployResult,
    };
    if (retainBackups === true) return failedOutcome;
    const rollback = await rollbackAfterFailedTail({
      job,
      jobId,
      policyEngine,
      client,
      deployResult,
      failedStep: "verify",
      log,
    });
    return { ...withRollbackNote(failedOutcome, rollback), deployResult };
  }

  emitInfo(`job ${jobId}: verifying deployed certificate at ${certPath}`);
  let deployedPem;
  let fingerprint;
  try {
    deployedPem = fs.readFileSync(certPath, "utf8");
    fingerprint = computeCertificateFingerprint(deployedPem);
  } catch {
    return failVerification(
      "could not read a valid certificate from the deployed file",
      `Deployed certificate verification failed for job ${jobId}: the deployed file is missing, unreadable or invalid.`,
    );
  }
  let verifySummary = `Verified deployed certificate fingerprint for job ${jobId}.`;
  if (typeof job.verifyHost === "string" && job.verifyHost.length > 0) {
    // Authorization gate: verifyHost/verifyPort are job-controlled and
    // direct the agent to open a TLS connection, so the destination must
    // pass agent-local policy (metadata/link-local hard-denied, loopback
    // and off-target hosts require an explicit allowlist entry).
    const destinationVerdict = policyEngine.checkVerifyHost(job.verifyHost, {
      targetReference: job?.target?.reference,
    });
    if (!destinationVerdict.allowed) {
      await reportStepEvidence(client, jobId, [
        buildEvidenceItem({
          eventType: "validation.failed",
          observedAt: new Date().toISOString(),
          summary: `Verify step rejected for job ${jobId}: the verify destination is not authorized by agent-local policy.`,
          metadata: [{ name: "step", value: "verify" }],
        }),
      ]);
      const failedOutcome = {
        status: "rejected",
        rejectionReason: destinationVerdict.rejectionReason,
        errorMessage: boundErrorMessage(destinationVerdict.detail),
        deployResult,
      };
      if (retainBackups === true) return failedOutcome;
      const rollback = await rollbackAfterFailedTail({
        job,
        jobId,
        policyEngine,
        client,
        deployResult,
        failedStep: "verify-authorization",
        log,
      });
      return { ...withRollbackNote(failedOutcome, rollback), deployResult };
    }

    const { servername, inferred } = resolveCheckSite({
      certificatePem: deployedPem,
      host: job.verifyHost,
      reference: job?.target?.reference,
    });
    const probeOptions = {
      host: job.verifyHost,
      port: typeof job.verifyPort === "number" ? job.verifyPort : undefined,
      servername: servername ?? null,
      expectedFingerprintSha256: fingerprint,
    };
    let probe = await verifyDeployedCertificateWithRetry(probeOptions);
    // A guessed name can select a different site. Only a fingerprint mismatch
    // permits one check of the same destination's default certificate.
    const checkDefault = inferred && servername && !probe.verified && Boolean(probe.actualFingerprintSha256);
    if (checkDefault) {
      emitInfo(`job ${jobId}: inferred name ${servername} returned a different certificate, checking the default site`);
      probe = await verifyDeployedCertificate({ ...probeOptions, servername: null });
    }
    if (probe.verified !== true) {
      // Report the bounded category without echoing arbitrary TLS library or peer text.
      const cause = checkDefault ? "default site: " + probe.reason : probe.reason;
      const message = probe.actualFingerprintSha256
        ? "live endpoint does not serve the deployed certificate"
        : "could not verify the live endpoint";
      return failVerification(
        message + (servername ? ` for ${servername}` : "") + ` (${cause})`,
        `Live endpoint verification failed for job ${jobId}: ${cause}.`,
        fingerprint,
      );
    }
    verifySummary = `Verified deployed certificate fingerprint for job ${jobId} against live endpoint.`;
  }
  // Public x509 facts about what was actually deployed. The control plane
  // needs these to populate a certificate whose material it never sees: an
  // issue job's inventory row is created before the certificate exists, so
  // this evidence is the only authoritative source for its serial, validity
  // window, subject and SANs. Enrichment is strictly best-effort; an
  // unparseable PEM must not turn a verified deploy into a failure.
  const deployedFacts = describeDeployedCertificate(deployedPem);
  const verifyMetadata = [{ name: "step", value: "verify" }];
  if (deployedFacts) {
    for (const [name, value] of [
      ["serialNumber", deployedFacts.serialNumber],
      ["validFrom", deployedFacts.validFrom],
      ["validTo", deployedFacts.validTo],
      ["subject", deployedFacts.subject],
      ["issuer", deployedFacts.issuer],
      [
        "subjectAltNames",
        deployedFacts.dnsSans.length > 0
          ? deployedFacts.dnsSans.join(",")
          : null,
      ],
    ]) {
      if (value !== null) verifyMetadata.push({ name, value });
    }
  }
  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: "validation.passed",
      observedAt: new Date().toISOString(),
      fingerprintSha256: fingerprint,
      summary: verifySummary,
      metadata: verifyMetadata,
    }),
  ]);
  emitInfo(`job ${jobId}: verify succeeded (fingerprint ${fingerprint})`);

  // Post-verify: only now is it safe to discard the previous key/cert backups
  // (unless the multi-target coordinator retains them until full commit).
  if (retainBackups !== true) {
    try {
      await discardDeployBackups({
        backupPaths: deployResult.backupPaths,
        backupPath: deployResult.backupPath,
      });
    } catch (err) {
      emitLog(
        log,
        `could not discard deploy backups for job ${jobId}: ${err.message}`,
      );
    }
  }

  return { status: "succeeded", errorMessage: null, deployResult };
}

/**
 * Runs the reload step when the job requests one. Returns null when the
 * job carries no reloadService (step skipped), otherwise reportResult
 * fields for the step outcome.
 *
 * @param {object} params
 * @returns {Promise<object|null>}
 */
async function maybeReloadForJob({ job, jobId, policyEngine, client, log, leaseOpts = null }) {
  if (typeof job.reloadService !== "string" || job.reloadService.length === 0) {
    return null;
  }
  const refs = job.reloadCommandRefs;
  if (
    refs === null ||
    typeof refs !== "object" ||
    typeof refs.validate !== "string" ||
    typeof refs.reload !== "string"
  ) {
    return {
      status: "failed",
      errorMessage:
        "job requests a service reload but reloadCommandRefs.validate/.reload " +
        "command references are missing",
    };
  }
  const validateVerdict = policyEngine.checkCommandRef(refs.validate);
  if (!validateVerdict.allowed) {
    return {
      status: "rejected",
      rejectionReason: validateVerdict.rejectionReason,
      errorMessage: boundErrorMessage(validateVerdict.detail),
    };
  }
  const reloadVerdict = policyEngine.checkCommandRef(refs.reload);
  if (!reloadVerdict.allowed) {
    return {
      status: "rejected",
      rejectionReason: reloadVerdict.rejectionReason,
      errorMessage: boundErrorMessage(reloadVerdict.detail),
    };
  }

  {
    const leaseGate = await renewJobLeaseOrAbort(leaseOpts || {});
    if (leaseGate && leaseGate.ok === false) return leaseGate.abort;
  }
  emitInfo(`job ${jobId}: reloading service ${job.reloadService}`);
  const outcome = await reloadService({
    service: job.reloadService,
    commandProfiles: {
      validateArgv: validateVerdict.argv,
      reloadArgv: reloadVerdict.argv,
    },
  });
  if (outcome.reloaded !== true) {
    emitLog(log, `reload step failed for job ${jobId}`);
    await reportStepEvidence(client, jobId, [
      buildEvidenceItem({
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        summary: `Reload step failed for job ${jobId} at stage ${outcome.stage}.`,
        metadata: [
          { name: "step", value: "reload" },
          { name: "stage", value: String(outcome.stage) },
        ],
      }),
    ]);
    return {
      status: "failed",
      errorMessage: boundErrorMessage(`reload step failed at stage ${outcome.stage}`),
    };
  }
  emitInfo(`job ${jobId}: reload succeeded for service ${job.reloadService}`);
  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: "validation.passed",
      observedAt: new Date().toISOString(),
      summary: `Reload step succeeded for job ${jobId} (service validated then reloaded).`,
      metadata: [{ name: "step", value: "reload" }],
    }),
  ]);
  return { status: "succeeded" };
}

/**
 * Deploy action: deploy + optional reload + verify. certificatePem comes
 * from the job (its presence is checked by executeJob before this runs).
 * When an agent-local key exists at keysDir/<certificateId>.key.pem, it is
 * passed through for full pre-deploy key-match validation; otherwise
 * validation still runs key-less (parse/SAN/validity/chain only).
 *
 * @param {object} params
 * @returns {Promise<object>}
 */
async function executeDeployJob({
  job,
  jobId,
  policyEngine,
  client,
  log,
  leaseOpts = null,
  executionContext = null,
  onBeforeMutation = null,
}) {
  const deployTargetsResolved = resolveJobDeployTargets(job);
  if (deployTargetsResolved.error) {
    return {
      status: "failed",
      errorMessage: deployTargetsResolved.error.replace(
        /^job names/,
        "deploy job names",
      ),
    };
  }

  // The windows-iis executor (executeWindowsIisRenewJob / 
  // runWindowsIisDeployTail) only covers the "renew" action's CNG
  // CSR->accept->bind sequence, where acceptCertificateViaCng's certreq
  // -accept has a matching pending request (from the CSR this same job
  // just generated) to complete. A standalone "deploy" job carries an
  // arbitrary job.certificatePem with no such pending request, and
  // certreq -accept matches by public key against one -- there is no
  // "just rebind an already-in-store certificate to this binding" path
  // yet (that would need to read the certificate out of the store by
  // thumbprint, which no module here does). Rather than run this target
  // through the file-based runDeployReloadVerifyForTargets path below
  // (which would misbehave: windows-iis targets carry certPath: null),
  // fail loudly and specifically.
  if (deployTargetsResolved.targets.some((t) => t.type === "windows-iis")) {
    return {
      status: "failed",
      errorMessage:
        "deploy action does not yet support windows-iis targets (only renew, " +
        "via the CNG-native os-store-managed path, does); rebinding an " +
        "already-issued certificate to a different IIS binding without " +
        "re-issuing is not implemented",
    };
  }

  // keysDir is staging/custody only — never an implicit production destination.
  // Resolve a permitted agent-local key for validation / paired install when
  // any target (or the job) names a keyPath, or when a certificateId key exists.
  let keyPath = null;
  const keysDir = executionContext?.execution?.keysDir;
  const needsKey =
    deployTargetsResolved.targets.some(
      (t) => typeof t.keyPath === "string" && t.keyPath.length > 0,
    ) || isAbsolutePathLike(job?.keyPath);

  if (
    typeof keysDir === "string" &&
    keysDir.length > 0 &&
    isValidCertificateId(job.certificateId)
  ) {
    const custodyChoice = resolveAgentCustodyKey(keysDir, job.certificateId, fs, {
      certificatePem: job.certificatePem,
    });
    if (custodyChoice.quarantined && !custodyChoice.path) {
      return {
        status: "failed",
        errorMessage: boundErrorMessage(
          "PRIVATE_KEY_MISMATCH: the agent custody key does not match this certificate",
        ),
      };
    }
    if (custodyChoice.path) {
      keyPath = custodyChoice.path;
    }
  }

  if (needsKey && !keyPath) {
    return {
      status: "failed",
      errorMessage: boundErrorMessage(
        "deploy job requires key-matching validation / keyPath install but no " +
          "permitted local key reference exists under keysDir",
      ),
    };
  }

  const sansResolved = resolveJobSans(job);
  const requestedSans =
    sansResolved && Array.isArray(sansResolved.sans)
      ? sansResolved.sans
      : typeof job?.target?.reference === "string" && job.target.reference.length > 0
        ? [job.target.reference]
        : [];

  return await runDeployReloadVerifyForTargets({
    job,
    jobId,
    policyEngine,
    client,
    certificatePem: job.certificatePem,
    deployTargets: deployTargetsResolved.targets,
    keyPath,
    stagedKeyPath: keyPath,
    keyRotated: false,
    requestedSans,
    log,
    leaseOpts,
    onBeforeMutation,
  });
}

/**
 * Reload action: reload only. The job must request a reloadService.
 *
 * @param {object} params
 * @returns {Promise<object>}
 */
async function executeReloadJob({
  job,
  jobId,
  policyEngine,
  client,
  log,
  leaseOpts = null,
  onBeforeMutation = null,
}) {
  if (typeof onBeforeMutation === "function") onBeforeMutation("reload");
  const outcome = await maybeReloadForJob({
    job,
    jobId,
    policyEngine,
    client,
    log,
    leaseOpts,
  });
  if (outcome === null) {
    return {
      status: "failed",
      errorMessage: "reload job carries no reloadService field",
    };
  }
  return outcome;
}

/**
 * Executes a signed `distribute-trust`/`revoke-trust` job, dispatching to
 * the cross-platform ./trust-store executor. Mirrors the other
 * execute*Job functions' shape so handleClaimedJob needs no trust-specific
 * branch for result reporting.
 *
 * Policy gate: every family's update command is resolved through
 * policyEngine.checkCommandRef against a trust-specific command-ref name
 * (./trust-store's TRUST_STORE_COMMAND_REFS), distinct from any ACME/reload
 * commandRef a renew job carries, so a renew-only policy (no trust-store
 * refs configured) refuses distribute-trust/revoke-trust before any OS-level
 * mutation, on every platform including Windows.
 *
 * The typed trust-result-contract.schema.json object is returned as
 * `trustResult` and carried on the wire by agent-protocol.schema.json's
 * resultBody.trustResult; also reported as evidence metadata.
 *
 * Exported for direct unit testing.
 *
 * @param {object} params
 * @param {object} params.job the verified trust-job-payload.schema.json payload.
 * @param {string} params.jobId
 * @param {"distribute-trust"|"revoke-trust"} params.action
 * @param {"real"|"dry_run"} params.jobMode
 * @param {object} params.policyEngine
 * @param {object} params.client evidence-reporting client
 * @param {(msg: string) => void} [params.log]
 * @param {object} [params.leaseOpts]
 * @param {object} [params.executionContext] from buildExecutionContext, for resolveAgentStateDir.
 * @param {((stage: string) => void)|null} [params.onBeforeMutation]
 * @param {object|null} [params.trustStoreSeams] TEST-ONLY: merged into the
 *   seams object passed to ../trust-store's distributeTrust/revokeTrust, so
 *   no real certutil.exe/update-ca-certificates/update-ca-trust process or
 *   trust store is touched by a wiring test. No production call site sets this.
 * @returns {Promise<{ status: string, rejectionReason?: string|null, keyRotated: null, errorMessage: string|null, trustResult?: object }>}
 */
async function executeTrustJob({
  job,
  jobId,
  action,
  jobMode,
  policyEngine,
  client,
  log: _log,
  leaseOpts = null,
  executionContext = null,
  onBeforeMutation = null,
  trustStoreSeams = null,
}) {
  if (
    !isNonEmptyStringValue(job.trustAnchorId) ||
    (job.anchorType !== "root" && job.anchorType !== "intermediate") ||
    !isNonEmptyStringValue(job.fingerprintSha256)
  ) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage:
        "trust job is missing a valid trustAnchorId/anchorType/fingerprintSha256",
    };
  }
  if (action === "distribute-trust" && typeof job.pem !== "string") {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: "distribute-trust job carries no pem field",
    };
  }

  if (!AGENT_TRUST_STORE_PREREQUISITES.candidate) {
    return {
      status: "blocked",
      keyRotated: null,
      errorMessage:
        "trust-store executor prerequisites do not resolve on this host " +
        "(neither Windows nor a detected Debian/RHEL-family trust store)",
    };
  }
  const family = AGENT_TRUST_STORE_PREREQUISITES.family;

  // Every family gates through the same agent-local command-ref allowlist
  // before any store mutation (ADR-0002: agent-local policy always wins
  // over control-plane intent), so a renew-only agent's policy refuses
  // distribute-trust/revoke-trust on every platform, not just Debian/RHEL.
  let updateCommandArgv;
  let certutilPath;
  if (family === "debian" || family === "rhel" || family === "windows") {
    const commandRefName = trustStoreCommandRefForFamily(family);
    const commandVerdict = policyEngine.checkCommandRef(commandRefName);
    if (!commandVerdict.allowed) {
      return {
        status: "rejected",
        rejectionReason: commandVerdict.rejectionReason,
        keyRotated: null,
        errorMessage: boundErrorMessage(commandVerdict.detail),
      };
    }
    if (family === "windows") {
      certutilPath = commandVerdict.argv[0];
    } else {
      updateCommandArgv = commandVerdict.argv;
    }
  }

  if (jobMode === "dry_run") {
    return { status: "dry_run_complete", keyRotated: null, errorMessage: null };
  }

  const leaseGate = await renewJobLeaseOrAbort({ ...(leaseOpts || {}), required: action === "distribute-trust" && Boolean(leaseOpts?.claimId) });
  if (leaseGate && leaseGate.ok === false) return leaseGate.abort;

  if (typeof onBeforeMutation === "function") {
    onBeforeMutation(action === "distribute-trust" ? "trust-install" : "trust-remove");
  }

  const stateDir = resolveAgentStateDir(executionContext);
  if (!stateDir) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage:
        "trust job cannot run: no agent state directory is configured to " +
        "hold the local ownership-receipt store",
    };
  }
  const receiptDir = path.join(stateDir, "trust-receipts");
  const workDir = path.join(stateDir, "trust-work");
  // TEST-ONLY extension point (never populated by production code): lets
  // tests inject fake exec/fs/spawn implementations into ../trust-store's
  // distributeTrust/revokeTrust without hitting a real certutil.exe/
  // update-ca-certificates/update-ca-trust or the real machine trust store.
  const seams = {
    updateCommandArgv,
    certutilPath,
    freshUpdateCommandArgv: freshUpdateCommandArgvForRevoke(family, action, policyEngine),
    ...(trustStoreSeams || {}),
  };

  const trustResult =
    action === "distribute-trust"
      ? await distributeTrust({ job, family, receiptDir, workDir, seams })
      : await revokeTrust({ job, family, receiptDir, seams });

  await reportStepEvidence(client, jobId, [
    buildEvidenceItem({
      eventType: action === "distribute-trust" ? "trust.distributed" : "trust.revoked",
      observedAt: trustResult.observedAt,
      summary:
        `Trust job ${jobId} (${action}) resolved store=${trustResult.store} ` +
        `outcome=${trustResult.outcome}.`,
      metadata: [
        { name: "trustAnchorId", value: trustResult.trustAnchorId },
        { name: "store", value: trustResult.store },
        { name: "outcome", value: trustResult.outcome },
        { name: "mutationPerformed", value: trustResult.mutationPerformed },
        { name: "receiptState", value: trustResult.receipt.state },
        { name: "failureCategory", value: trustResult.failureCategory },
      ],
    }),
  ]);

  if (trustResult.failureCategory) {
    return {
      status: "failed",
      keyRotated: null,
      errorMessage: boundErrorMessage(
        `trust job ${trustResult.action} did not complete: ${trustResult.failureCategory}`,
      ),
      trustResult,
    };
  }
  return { status: "succeeded", keyRotated: null, errorMessage: null, trustResult };
}

/**
 * Runs one observe-only discovery scan over the configured directories and
 * reports parsed certificates as `certificate.observed` evidence. Only
 * public fields ever leave the host: the discovery module never reads key
 * bytes, and metadata here is limited to schema-safe names/values matching
 * the control-plane observation ingestion contract (filePath required).
 * Evidence bodies are chunked to the schema's 16-item maximum.
 *
 * Exported for direct unit testing.
 *
 * @param {object} params
 * @param {string[]} params.directories
 * @param {object} params.client from createProtocolClient
 * @param {(msg: string) => void} [params.log]
 * @returns {Promise<{ observed: number, warnings: number }>}
 */
// Reserve before any asynchronous work so concurrent scans remain ordered by
// their start even if an older scan completes after a newer configuration.
async function runRevisionedDiscoveryScan({ sequenceAllocator, config, scan, checkerFactory = createScanChecker }) {
  const observationRevision = sequenceAllocator.next();
  const checkRevocation = await checkerFactory(config);
  return scan({ observationRevision, checkRevocation });
}

async function runDiscoveryScan({ directories, client, log = null, checkRevocation = null, observationRevision = null }) {
  const { certificates, warnings, truncated } = discoverCertificates(directories, {
    onWarning: (message) => emitLog(log, message),
    includePublicCertificate: typeof checkRevocation === "function",
  });
  if (truncated) {
    emitLog(log, "discovery scan hit a bound and was truncated");
  }

  const targetHost = os.hostname();
  const items = [];
  const revocationEntries = [];
  const observedAt = new Date().toISOString();
  for (const cert of certificates) {
    if (!cert.parsed) continue;
    // Structured metadata for control-plane ingestion. subjectAltName from
    // Node's X509Certificate is already a comma-separated string (or null
    // when the extension is absent); omit the entry when null rather than
    // sending an empty/null value the ingest path does not need.
    const subject = cert.subject || null;
    const issuer = cert.issuer || null;
    const metadata = [
      { name: "filePath", value: cert.path },
      { name: "targetHost", value: targetHost },
      { name: "subject", value: subject },
      { name: "issuer", value: issuer },
      { name: "serialNumber", value: cert.serialNumber },
      { name: "validFrom", value: cert.validFrom },
      { name: "validTo", value: cert.validTo },
      { name: "coLocatedKeyDetected", value: cert.coLocatedKeyDetected === true },
    ];
    if (typeof cert.subjectAltName === "string" && cert.subjectAltName.length > 0) {
      metadata.splice(5, 0, { name: "subjectAltNames", value: cert.subjectAltName });
    }
    items.push(
      buildEvidenceItem({
        eventType: "certificate.observed",
        observedAt,
        fingerprintSha256: cert.fingerprintSha256,
        summary: `Observed certificate at ${cert.path} (subject: ${subject})`,
        metadata,
      }),
    );
    revocationEntries.push({ item: items[items.length - 1], certificatePem: cert.certificatePem, intermediateCertificates: cert.intermediateCertificates });
  }

  await enrichObservedItems(revocationEntries, checkRevocation, { revision: observationRevision });

  const EVIDENCE_CHUNK_SIZE = 16;
  for (let start = 0; start < items.length; start += EVIDENCE_CHUNK_SIZE) {
    const body = buildEvidenceBody({
      jobId: null,
      evidenceItems: items.slice(start, start + EVIDENCE_CHUNK_SIZE),
    });
    assertEvidencePayloadSafe(body);
    await client.reportEvidence(body);
  }

  return { observed: items.length, warnings: warnings.length };
}

/**
 * Runs one observe-only Windows OS-store/IIS/http.sys discovery scan and
 * reports results as `certificate.observed` evidence, the same event type
 * and evidence pipeline filesystem discovery (runDiscoveryScan) uses. Fills
 * the product gap this feature exists to close: a certificate that lives
 * only in the Windows machine certificate store (bound to an IIS site, or
 * bound directly via http.sys) previously never appeared in Observed
 * Locations at all.
 *
 * A no-op (0 observed, 0 warnings) on any non-Windows host or when
 * PowerShell/IIS/netsh are unavailable -- see collectWindowsDiscoveryObservations's
 * own per-surface graceful degradation. Never throws for a missing
 * prerequisite; the surrounding poll loop only ever needs to handle this
 * scan raising for a genuinely unexpected error (e.g. evidence reporting
 * itself failing).
 *
 * Exported for direct unit testing.
 *
 * @param {object} params
 * @param {object} params.client from createProtocolClient
 * @param {(msg: string) => void} [params.log]
 * @param {typeof collectWindowsDiscoveryObservations} [params.collect] injection seam for tests
 * @returns {Promise<{ observed: number, warnings: number }>}
 */
async function runWindowsDiscoveryScan({
  client,
  stores = ["My"],
  log = null,
  collect = collectWindowsDiscoveryObservations,
  checkRevocation = null,
  observationRevision = null,
  onObservations = null,
  readIisProofSnapshot = readStableAbsenceSnapshot,
  signal = null,
}) {
  const warnings = [];
  const observations = await collect({
    stores,
    includePublicCertificate: typeof checkRevocation === "function",
    onWarning: (message) => warnings.push(message),
  });
  for (const warning of warnings) emitLog(log, warning);

  // A single bounded strict snapshot can attest the current IIS topology.
  // Failure, ambiguity or an oversized scan leaves all observations unproved.
  const candidates = observations.filter(item => {
    const address = canonicalIisAddress(item.boundAddress);
    return item.locationKind === "iis_binding" && !item.sniHost && item.storeLocation === "LocalMachine" &&
      String(item.storeName || "").toLowerCase() === "my" && item.keyPresent === true && address &&
      !["*", "0.0.0.0", "::"].includes(address) && !address.startsWith("::ffff:");
  });
  const proved = new Set();
  if (candidates.length > 0 && candidates.length <= 64 && !signal?.aborted) {
    const started = Date.now();
    try {
      const snapshot = await readIisProofSnapshot({ signal });
      if (!signal?.aborted && Date.now() - started <= 30000) {
        for (const item of candidates) if (provesWildcardAbsent(item, snapshot.iis, snapshot.http, snapshot.certificates)) proved.add(item);
        if (signal?.aborted || Date.now() - started > 30000) proved.clear();
      }
    } catch (error) { proved.clear(); emitLog(log, `IIS topology observation proof unavailable: ${error.message}`); }
  }

  const targetHost = os.hostname();
  const items = [];
  const revocationEntries = [];
  const observedAt = new Date().toISOString();
  for (const observation of observations) {
    // Structured metadata matching agentObservations.js's generalized
    // observation contract. filePath is
    // intentionally absent -- locationKind !== 'filesystem' requires
    // locationSlot instead, never filePath.
    const subject = observation.subject || null;
    const issuer = observation.issuer || null;
    const metadata = [
      { name: "locationKind", value: observation.locationKind },
      { name: "locationSlot", value: observation.locationSlot },
      { name: "targetHost", value: targetHost },
      { name: "subject", value: subject },
      { name: "issuer", value: issuer },
      { name: "serialNumber", value: observation.serialNumber ?? null },
      { name: "validFrom", value: observation.notBefore ?? null },
      { name: "validTo", value: observation.notAfter ?? null },
      // Boolean fact only, read from the certificate's own HasPrivateKey property
      // by collectWindowsDiscoveryObservations -- never a key path, export,
      // or blob. The control plane only derives keyMode: 'os-store-managed'
      // when this is explicitly true (agentObservations.js), so an agent
      // that genuinely could not determine this should omit the field
      // rather than guess; this module always has a real boolean here
      // because listMachineStoreCertificates always returns one.
      { name: "keyPresent", value: observation.keyPresent === true },
      { name: "storeLocation", value: observation.storeLocation ?? null },
      { name: "storeName", value: observation.storeName ?? null },
      // Public certificate-store coordinate only. This is the certificate's
      // SHA-1 thumbprint, never key material, a key path, or an export.
      { name: "thumbprint", value: observation.thumbprint ?? null },
    ];
    if (Array.isArray(observation.subjectAltNames) && observation.subjectAltNames.length > 0) {
      metadata.push({
        name: "subjectAltNames",
        value: JSON.stringify(observation.subjectAltNames),
      });
    } else if (typeof observation.subjectAltNames === "string" && observation.subjectAltNames.length > 0) {
      metadata.push({ name: "subjectAltNames", value: observation.subjectAltNames });
    }
    if (observation.locationKind === "iis_binding") {
      metadata.push({ name: "siteName", value: observation.siteName });
      metadata.push({ name: "port", value: String(observation.port) });
      if (observation.sniHost) metadata.push({ name: "sniHost", value: observation.sniHost });
      if (observation.boundAddress) metadata.push({ name: "boundAddress", value: observation.boundAddress });
      if (proved.has(observation)) metadata.push({ name: "iisTopologyProof", value: "v1" });
    }
    if (observation.locationKind === "http_sys") {
      metadata.push({ name: "port", value: String(observation.port) });
      if (observation.boundAddress) {
        metadata.push({ name: "boundAddress", value: observation.boundAddress });
      }
    }

    items.push(
      buildEvidenceItem({
        eventType: "certificate.observed",
        observedAt,
        fingerprintSha256: observation.fingerprintSha256,
        summary: `Observed certificate at ${observation.locationSlot} (${observation.locationKind}, subject: ${subject})`,
        metadata,
      }),
    );
    revocationEntries.push({ item: items[items.length - 1], certificatePem: observation.certificatePem });
  }

  await enrichObservedItems(revocationEntries, checkRevocation, { revision: observationRevision });

  const EVIDENCE_CHUNK_SIZE = 16;
  for (let start = 0; start < items.length; start += EVIDENCE_CHUNK_SIZE) {
    const body = buildEvidenceBody({
      jobId: null,
      evidenceItems: items.slice(start, start + EVIDENCE_CHUNK_SIZE),
    });
    assertEvidencePayloadSafe(body);
    await client.reportEvidence(body);
  }

  if (typeof onObservations === "function") onObservations(observations);

  return { observed: items.length, warnings: warnings.length };
}

// This reports an independent, short-lived topology proof; it never replays
// certificate observations or changes the freshness of revocation results.
async function runIisAbsenceProofRefresh({ client, candidates, signal, read = readStableAbsenceSnapshot }) {
  if (!Array.isArray(candidates) || candidates.length === 0) return { proofs:0 };
  if (candidates.length > 64) return { proofs:0, incomplete:true };
  const observedAt = new Date().toISOString();
  const snapshot = await read({ signal });
  if (signal?.aborted || Date.now() - Date.parse(observedAt) > 30000) return { proofs:0, incomplete:true };
  const proofs = candidates.filter(item => provesWildcardAbsent(item, snapshot.iis, snapshot.http, snapshot.certificates)).map(item => ({
    evidenceId:crypto.randomUUID(), targetHost:os.hostname(), site:item.siteName, port:item.port, address:item.boundAddress,
    fingerprintSha256:item.fingerprintSha256, thumbprint:item.thumbprint.toLowerCase(), observedAt,
  }));
  for (let start = 0; start < proofs.length; start += 16) await client.reportIisAbsenceProof(proofs.slice(start,start+16));
  return { proofs:proofs.length };
}

/**
 * Performs first-run registration when no credential is stored yet.
 * Requires TOKENTIMER_AGENT_BOOTSTRAP_TOKEN (and optionally
 * TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID) in the environment; the bootstrap
 * token is single-use and never persisted by the agent (plan section 7.2).
 *
 * @param {object} params
 * @param {object} params.client
 * @param {object} params.config from loadAgentConfig
 * @param {string} params.configDir
 * @param {NodeJS.ProcessEnv} [params.env]
 * @param {(...args: unknown[]) => void} [params.log]
 * @param {{ isWindows: Function, clearWindowsServiceBootstrapToken: Function }} [params.platformModule]
 *   injection seam for tests; defaults to the real ./platform module.
 * @returns {Promise<string>} the assigned agentId
 */
async function registerIfNeeded({
  client,
  config,
  configDir,
  env = process.env,
  log = console.error,
  platformModule = { isWindows, clearWindowsServiceBootstrapToken },
}) {
  // Already-registered paths: an earlier run exchanged the bootstrap token,
  // but systemd may still have re-exported it from a leftover bootstrap.env.
  // Scrub it here too so a registered agent never keeps the (already spent)
  // token in its environment, on disk, or (Windows service installs) in the
  // service's own registry Environment value.
  const scrubBootstrapToken = () => {
    if (env.TOKENTIMER_AGENT_BOOTSTRAP_TOKEN !== undefined) {
      delete env.TOKENTIMER_AGENT_BOOTSTRAP_TOKEN;
      delete env.TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID;
    }
    deleteBootstrapEnvFile(configDir);
    if (platformModule.isWindows()) {
      const result = platformModule.clearWindowsServiceBootstrapToken({ configDir, serviceName: env.TOKENTIMER_AGENT_SERVICE_NAME });
      if (!result.cleared && (result.attempted || result.reason === "invalid Windows service name")) {
        log(
          `tokentimer-agent: could not confirm the Windows service registry ` +
            `Environment value no longer holds the bootstrap token (${result.reason}); ` +
            "check the agent service's registry Environment value manually.",
        );
      }
    }
  };

  const recovered = recoverPendingRegistration(configDir);
  if (recovered !== null) {
    clearRegistrationId(configDir);
    scrubBootstrapToken();
    return recovered.agentId;
  }

  const existingCredential = readCredential(configDir);
  if (existingCredential !== null) {
    if (!config.agentId) {
      throw new Error(
        "tokentimer-agent: found a stored credential but no agentId in " +
          "config.json; the config directory is inconsistent. Re-register " +
          "with a fresh bootstrap token or restore config.json.",
      );
    }
    clearRegistrationId(configDir);
    scrubBootstrapToken();
    return config.agentId;
  }

  const bootstrapToken = env.TOKENTIMER_AGENT_BOOTSTRAP_TOKEN;
  if (!bootstrapToken) {
    throw new Error(
      "tokentimer-agent: no stored credential and no " +
        "TOKENTIMER_AGENT_BOOTSTRAP_TOKEN set. Obtain a bootstrap token " +
        "from the dashboard and export it to register this agent.",
    );
  }

  // H1: persist a client-generated registrationId BEFORE the register
  // request so a crash after the server consumes the bootstrap token can
  // retry with the same id and accept an idempotent replayed response.
  const registrationId = ensureRegistrationId(configDir);

  const registration = validateRegistrationResponse(await client.register({
    bootstrapToken,
    bootstrapTokenId: env.TOKENTIMER_AGENT_BOOTSTRAP_TOKEN_ID || "unknown",
    agentVersion: AGENT_VERSION,
    hostname: os.hostname(),
    platform: process.platform,
    nodeVersion: process.version,
    declaredTargetSelectors: config.declaredTargetSelectors,
    declaredCommandProfileNames: config.declaredCommandProfileNames,
    declaredCapabilities: resolveDeclaredCapabilities(config.requireSignedAgentId, env, {
      webrootConfigured: hasUsableWebroot(config),
    }),
    registrationId,
    supportedDnsProviders: listConfiguredDnsProviderIds(config.dnsProviders),
  }), config.protocolVersion);

  persistRegistration(configDir, {
    agentId: registration.agentId,
    credential: registration.credential,
  });
  clearRegistrationId(configDir);
  // The bootstrap token is single-use and has now been exchanged for a
  // stored per-agent credential. Scrub it from this process's environment
  // (so it can never leak into child processes or diagnostics), remove the
  // installer-written bootstrap.env file (so systemd/the Windows service
  // stop re-exporting it on every later start), and clear it out of the
  // Windows service's own registry Environment value if this is a service
  // install.
  scrubBootstrapToken();
  // Trust-on-first-use pinning (ADR-0003): when the register response
  // carries the control plane's job-signing key info, persist it so every
  // later run verifies jobs against the same key. Public material only.
  // allowRepin: this IS the explicit registration flow, the only place a
  // pin rotation is legitimate (a fresh bootstrap token was presented);
  // writeSigningKeyPin refuses silent re-pins everywhere else.
  if (registration.signingKeyId && registration.signingPublicKeyPem) {
    writeSigningKeyPin(
      configDir,
      {
        signingKeyId: registration.signingKeyId,
        signingPublicKeyPem: registration.signingPublicKeyPem,
      },
      { allowRepin: true },
    );
  }
  return registration.agentId;
}

function createCandidateAgentId(hostname = os.hostname(), pid = process.pid) {
  const cleanedHostname = String(hostname || "host")
    .normalize("NFKD")
    .replace(/[^A-Za-z0-9_.:-]+/g, "-");
  let end = cleanedHostname.length;
  while (end > 0 && "-_.:".includes(cleanedHostname[end - 1])) end -= 1;
  const normalizedHostname = cleanedHostname.slice(0, Math.min(end, 96)) || "host";
  const normalizedPid = Number.isInteger(pid) && pid >= 0 ? String(pid) : "0";
  return `candidate-${normalizedHostname}-${normalizedPid}`.slice(0, 128);
}

/**
 * Builds the execution context from a loaded config. Returns null when
 * execution is not configured or not enabled, which callers treat as "run
 * in observe-only bootstrap mode".
 *
 * Startup fail-loud: a corrupted replay store throws here (surfacing as a
 * startup failure) instead of being silently recreated -- see the replay
 * module's rationale (a tampered store is a security signal).
 *
 * Exported for direct unit testing; tests may inject acmeExecFileImpl to
 * stub the ACME child process, and windowsExecFileImpl/windowsConnectImpl
 * to stub the certreq.exe/certutil.exe/netsh.exe child processes and the
 * TLS handshake the CNG/IIS/retention modules invoke
 * (executeWindowsIisRenewJob, runWindowsIisDeployTail).
 *
 * @param {object} params
 * @param {object} params.config from loadAgentConfig
 * @param {Function} [params.acmeExecFileImpl] test-only execFile override
 * @param {Function} [params.windowsExecFileImpl] test-only execFile override
 *   for certreq.exe/certutil.exe/netsh.exe
 * @param {Function} [params.windowsConnectImpl] test-only tls.connect
 *   override for the post-bind verification handshake
 * @param {string} [params.windowsKeySurvivorHelperPath] local test/embedding
 *   override; execution configuration and signed jobs cannot select this path.
 * @returns {{
 *   enabled: true,
 *   execution: object,
 *   outboxDir: string,
 *   replayCache: object,
 *   clockEstimator: object,
 *   pinnedSigningKey: {signingKeyId: string, publicKeyPem: string}|null,
 *   acmeExecFileImpl: Function|undefined,
 *   windowsExecFileImpl: Function|undefined,
 *   windowsConnectImpl: Function|undefined,
 *   windowsKeySurvivorHelperPath: string|undefined,
 * }|null}
 */
function buildExecutionContext({
  config, acmeExecFileImpl, windowsExecFileImpl, windowsConnectImpl, windowsKeySurvivorHelperPath,
  deploymentDestinations = [], deploymentDestinationStateDir, deploymentDestinationWindowsLedger,
} = {}) {
  if (!config?.execution || config.execution.enabled !== true) {
    return null;
  }
  if (typeof config.execution.outboxDir !== "string" || config.execution.outboxDir.length === 0) {
    throw new Error(
      "tokentimer-agent: execution.outboxDir is required when execution is enabled",
    );
  }
  const clockEstimator = createClockOffsetEstimator();
  let replayCache;
  try {
    replayCache = createReplayCache({
      storePath: config.execution.replayStorePath,
      // Retention must cover the same tolerance tail checkJobTimeWindow
      // accepts (expiresAt + tolerance), and the sweep must run on the
      // same offset-adjusted timeline as the acceptance decision --
      // otherwise a nonce could be evicted while its job is still
      // acceptable, reopening the replay window. clockDriftToleranceMs is
      // operator-configurable (config.execution.clockDriftToleranceMs), so
      // it must be threaded through here rather than assuming the default.
      retentionToleranceMs: config.execution.clockDriftToleranceMs,
      now: () => Date.now() + (clockEstimator.getOffsetMs() ?? 0),
    });
  } catch (err) {
    throw new Error(
      "tokentimer-agent: failed to load the replay store at " +
        `${config.execution.replayStorePath}: ${err.message}. A corrupted ` +
        "replay store may indicate tampering; refusing to start execution " +
        "until an operator inspects it.",
    );
  }
  return {
    enabled: true,
    execution: config.execution,
    outboxDir: config.execution.outboxDir,
    replayCache,
    clockEstimator,
    pinnedSigningKey: config.pinnedSigningKey,
    acmeAccounts: config.acmeAccounts || null,
    acmeWebroots: config.acmeWebroots || null,
    issuerRevocationMappings: config.issuerRevocationMappings || null,
    observedRevocation: config.observedRevocation || null,
    materialStores: config.materialStores || null,
    materialBindings: config.materialBindings || null,
    deploymentDestinationRegistry: registerDeploymentDestinations(deploymentDestinations, {
      windowsLedger: deploymentDestinationWindowsLedger,
    }),
    deploymentDestinationStateDir,
    acmeExecFileImpl,
    windowsExecFileImpl,
    windowsConnectImpl,
    windowsKeySurvivorHelperPath,
    adcsValidationTimeoutSeconds: config.adcs?.validationTimeoutSeconds,
    adcsEnrollmentRules: Array.isArray(config.adcs?.enrollmentRules)
      ? config.adcs.enrollmentRules
      : [],
  };
}

/**
 * Runs the agent process: load config, register if needed, then run the
 * heartbeat and claim loops until SIGINT/SIGTERM (or Windows SIGBREAK) or until the control plane
 * retires this agent (heartbeat HTTP 410 -> clean exit, no respawn loop,
 * ADR-0002).
 *
 * @param {string[]} _argv CLI arguments (none supported yet; configuration
 *   is via config.json and TOKENTIMER_AGENT_* env vars)
 * @param {object} [options] trusted runtime composition
 * @param {AbortSignal} [options.signal] aborts the polling loops
 * @param {Function} [options.authorizeDestinationValidationReceipt] rechecks
 *   customer-local authority before sending or retrying a validation receipt
 * @returns {Promise<void>}
 */
async function runAgent(_argv, {
  signal: externalSignal, deploymentDestinations, deploymentDestinationWindowsLedger,
  authorizeDestinationValidationReceipt,
} = {}) {
  if (authorizeDestinationValidationReceipt !== undefined && typeof authorizeDestinationValidationReceipt !== "function") {
    throw new TypeError("Invalid destination validation receipt authority");
  }
  const admissionBinding = takeAdmissionBinding();
  const configDir = resolveConfigDir();
  const config = loadAgentConfig({ configDir });

  // Execution context (null in bootstrap/observe-only mode). Built before
  // any network call so a corrupted replay store fails startup immediately.
  const executionContext = buildExecutionContext({
    config, deploymentDestinations, deploymentDestinationStateDir: configDir, deploymentDestinationWindowsLedger,
  });
  const canRunWindowsMaintenance =
    process.platform === "win32" && executionContext?.execution.dryRun === false;

  // Emitted once at startup via the error sink - not just a code comment -
  // so a misconfigured observe-only agent (no `execution` block, or
  // `execution.enabled: false`) is visible in host.log/journalctl instead
  // of silently never claiming jobs until someone notices one stuck pending.
  // buildExecutionContext only ever returns null or { enabled: true, ... },
  // so nullness alone is the observe-only signal checked below.
  if (executionContext === null) {
    defaultAgentLogger.error(
      "running in OBSERVE-ONLY mode: config.execution is absent or " +
        "execution.enabled is not true. This agent will register, " +
        "heartbeat, and report discovery evidence, but it will NEVER poll " +
        "for or claim jobs (renew, deploy, reload, distribute-trust, " +
        "revoke-trust). If you expected this agent to execute jobs, set " +
        '"execution": { "enabled": true, "dryRun": false } in config.json ' +
        "and restart. See the `execution` block in the Config reference " +
        "section of docs/certops/agent.md.",
    );
  }

  // Crash-safety: surface unresolved side-effect journals for operator
  // reconciliation. Do not auto-re-execute those jobIds.
  try {
    const unresolved = scanUnresolvedJournalEntries(configDir);
    if (unresolved.length > 0) {
      console.error(
        `tokentimer-agent: ${formatUnresolvedJournalReport(unresolved)}`,
      );
    }
  } catch (err) {
    console.error(
      `tokentimer-agent: job-journal scan failed at startup: ${err.message}`,
    );
  }

  const controller = new AbortController();
  const stop = () => controller.abort();
  const admit = admissionBinding ? createOperationAdmission(admissionBinding, stop) : null;
  if (admit && executionContext) {
    executionContext.observedAdmission = controller.signal;
    const observedExec = guardNativeExec(admit, controller.signal);
    executionContext.windowsExecFileImpl = observedExec;
    executionContext.adcsExecFileImpl = observedExec;
    executionContext.beforeStoreReceiptWrite = async (signal, evidence) => {
      let source;
      if (evidence && !signal.aborted) {
        try {
          source = createStoreAcceptanceSource({ ...evidence, workerPid: process.pid });
          defaultAgentLogger.info("adcs-store-acceptance-source-v1", { checkpointBase64: source.bytes.toString("base64") });
        } catch {
          // Keep the ownership admission mandatory when optional evidence is unavailable.
          source = undefined;
        }
      }
      await admit("store-receipt", signal, source?.nonce);
      return true;
    };
  }
  if (externalSignal) {
    if (externalSignal.aborted) return;
    externalSignal.addEventListener("abort", stop, { once: true });
  }
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  // SCM host Stop sends CTRL_BREAK_EVENT; Node exposes it as SIGBREAK.
  // Reuse the same transport/poll shutdown and awaited log drain.
  if (process.platform === "win32") process.once("SIGBREAK", stop);

  // Default deny: with no policy block in config.json every allowlist is
  // empty, so the engine rejects all command/path/CA/DNS dimensions. The
  // agent still runs (heartbeats, claims, reports rejections as evidence)
  // so operators can see policy conflicts instead of silent failures.
  const policyEngine = createPolicyEngine(loadPolicyConfig(config.policy || {}), {
    declaredTargetSelectors: config.declaredTargetSelectors,
  });

  const fetchImpl = config.caBundlePath
    ? createCaAwareFetch({ caBundlePem: readCaBundle(config.caBundlePath) })
    : undefined;

  const onServerDate = executionContext
    ? (dateHeaderValue, localNowMs) =>
        executionContext.clockEstimator.estimateFromResponseDate(
          dateHeaderValue,
          localNowMs,
        )
    : undefined;

  // One persisted, crash-safe sequence stream shared by EVERY protocol
  // client this process creates (candidate/registration client included):
  // the control plane hard-rejects sequence regressions, so all outbound
  // messages must draw from a single counter that survives restarts.
  const sequenceAllocator = createSequenceAllocator(configDir);

  const clientForAgentId = (agentId) =>
    createProtocolClient({
      serverUrl: config.serverUrl,
      agentId,
      protocolVersion: config.protocolVersion,
      getCredential: () => readCredential(configDir),
      signal: controller.signal,
      fetchImpl,
      allowInsecureLocalHttp: config.allowInsecureLocalHttp,
      onServerDate,
      sequenceAllocator,
      authorizeDestinationValidationReceipt,
      ...(admit ? { beforeClaim: () => admit("claim", controller.signal) } : {}),
    });

  // For a not-yet-registered agent the envelope needs a client-generated
  // candidate id; the control plane echoes back the assigned id (schema
  // note on agentId). A registered agent uses its stored id.
  let registeredAgentId;
  try {
    const candidateAgentId = config.agentId || createCandidateAgentId();
    registeredAgentId = await registerIfNeeded({
      client: clientForAgentId(candidateAgentId),
      config,
      configDir,
    });
    // Unresolved journals are reported in every mode. Removing a pending
    // request or unused key is local Windows maintenance and requires real
    // execution. Keep it ahead of new claims and inside the shutdown fence.
    if (canRunWindowsMaintenance && !controller.signal.aborted) {
      try {
        await reconcileOrphanedWindowsCngContainers({
          stateDir: configDir,
          log: console.error,
          signal: controller.signal,
          ...(executionContext.windowsExecFileImpl
            ? { execFileImpl: executionContext.windowsExecFileImpl }
            : {}),
        });
      } catch (err) {
        console.error(
          `tokentimer-agent: windows-cng-container reconciliation failed at startup: ${err.message}`,
        );
      }
    }
  } catch (err) {
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
    if (process.platform === "win32") process.removeListener("SIGBREAK", stop);
    if (externalSignal) externalSignal.removeEventListener("abort", stop);
    throw err;
  }

  const client = clientForAgentId(registeredAgentId);

  // Registration may have just pinned the signing key; reload it so a
  // first-run agent can execute without a restart.
  if (executionContext && !executionContext.pinnedSigningKey) {
    executionContext.pinnedSigningKey = readSigningKeyPin(configDir);
  }

  // B8: drain any un-acknowledged outbox entries from a prior run before
  // new job polling resumes, so a crash after successful execution but
  // before transmission cannot leave a success stranded or re-executed.
  if (executionContext) {
    await drainOutbox(executionContext.outboxDir, client, {
      onTransmissionStart: logAdcsStoreOutboxPass,
      onError: (err, entry) =>
        defaultAgentLogger.error(
          `outbox drain failed for ${entry.id}; will retry`,
          err,
        ),
    });
  }

  const startedAtMs = Date.now();
  const supportedDnsProviders = listConfiguredDnsProviderIds(config.dnsProviders);

  // The first claim negotiates logging against the last heartbeat on record.
  // Wait for this process to refresh it, even if the startup NTP probe is slow.
  const firstHeartbeatAttempt = Promise.withResolvers();
  let heartbeatAcknowledged = false;
  const heartbeatLoop = startPollLoop({
    intervalMs: config.heartbeatIntervalMs,
    signal: controller.signal,
    startImmediately: true,
    onError: (err) => {
      // Keep retrying the outbox while heartbeat retries on its own schedule.
      firstHeartbeatAttempt.resolve();
      defaultAgentLogger.error("poll loop tick failed", err);
    },
    onTick: async () => {
      // Independent of execution mode: this reports host-level NTP sync
      // health (observe-only agents benefit from the drift signal just as
      // much as execution-enabled ones). checkNtpSynced never throws; a
      // missing timedatectl/w32tm binary or an unsupported/stopped time
      // service resolves to null ("unknown") rather than stalling or
      // failing the heartbeat. Platform detection (timedatectl vs. w32tm)
      // is internal to checkNtpSynced.
      const ntpSynced = await checkNtpSynced();
      const response = await client.heartbeat({
        agentVersion: AGENT_VERSION,
        // Observe-only processes do not claim jobs, so heartbeat must revoke
        // the previous execution declaration after a configuration change.
        supportedOperations: resolveClaimSupportedActions(executionContext),
        ntpSynced,
        uptimeSeconds: Math.floor((Date.now() - startedAtMs) / 1000),
        supportedDnsProviders,
        // Re-declared on every heartbeat so an in-place binary
        // upgrade's new capabilities reach the control plane without
        // re-enrollment, and so a runtime flip of
        // CERTOPS_AGENT_REQUIRE_SIGNED_AGENT_ID (ADR-0012 decision 3, step 4)
        // is reflected without a restart. Sending [] here would be a
        // declaration that this build supports nothing, which the control
        // plane honours by clearing the stored set; resolveDeclaredCapabilities
        // never returns an empty set, only the base set or the base set plus
        // agent-id-binding-v1.
        declaredCapabilities: resolveDeclaredCapabilities(config.requireSignedAgentId, process.env, {
          webrootConfigured: hasUsableWebroot(config),
        }),
        // Observe-only processes never claim jobs; publish both profile additions
        // and explicit removals here so their declarations cannot remain stale.
        ...(Array.isArray(config.declaredCommandProfileNames)
          ? { declaredCommandProfileNames: config.declaredCommandProfileNames } : {}),
        // Publishes DNS names added to config.json. An empty list is omitted
        // so a restart cannot wipe the stored selectors.
        ...(Array.isArray(config.declaredTargetSelectors) &&
        config.declaredTargetSelectors.length > 0
          ? { declaredTargetSelectors: config.declaredTargetSelectors }
          : {}),
        // With execution enabled, report the measured clock offset and the
        // pinned signing key id so the control plane can spot drift and
        // key-rotation lag. in observe-only bootstrap mode these stay null.
        ...(executionContext
          ? {
              clockOffsetMs: executionContext.clockEstimator.getOffsetMs(),
              pinnedSigningKeyId:
                executionContext.pinnedSigningKey?.signingKeyId ?? null,
            }
          : {}),
      });
      if (response && response.retired === true) {
        defaultAgentLogger.error("control plane retired this agent; exiting cleanly");
        // Distinct exit status so systemd's RestartPreventExitStatus stops
        // respawning a decommissioned agent into a heartbeat 410 loop.
        process.exitCode = AGENT_RETIRED_EXIT_CODE;
        stop();
        return;
      }
      // H3: adopt a pending signing-key rotation when advertised. The next
      // heartbeat will naturally ack via pinnedSigningKeyId once the
      // in-memory + on-disk pin reflects the new key.
      if (executionContext && response && Object.prototype.hasOwnProperty.call(response, "signingKeyRotation")) {
        adoptSigningKeyRotation({
          rotation: response.signingKeyRotation,
          configDir,
          executionContext,
          log: (msg, details) => defaultAgentLogger.error(msg, details),
        });
      }
      heartbeatAcknowledged = true;
      firstHeartbeatAttempt.resolve();
    },
  });

  // Observe-only discovery loop (filesystem certificate inventory).
  // Only started when config.json opts in with a discovery.directories list;
  // scans run immediately on start, then on the configured interval.
  const loops = [heartbeatLoop];

  // B3: observe-only agents never poll claim (and advertise no actions).
  // Heartbeat + discovery stay fully independent of the execution plane.
  if (shouldPollForJobs(executionContext)) {
    // Retirement can stop the heartbeat loop before an acknowledgement.
    const startup = Promise.race([firstHeartbeatAttempt.promise, heartbeatLoop]);
    loops.push(
      startPollLoop({
        intervalMs: config.pollIntervalMs,
        signal: controller.signal,
        startImmediately: true,
        onTick: async () => {
          // Retry any outbox entries that failed to transmit before claiming
          // more work (idempotent; never re-executes).
          await drainOutbox(executionContext.outboxDir, client, {
            onTransmissionStart: logAdcsStoreOutboxPass,
            onError: (err, entry) =>
              defaultAgentLogger.error(
                `outbox drain failed for ${entry.id}; will retry`,
                err,
              ),
          });
          // Rate-limited retention pass so a permanently-stuck outbox
          // (dead-letter included) cannot grow the directory without
          // bound. Guarded because a quarantine/delete can throw on a
          // transiently locked file (routine EBUSY on Windows), and an
          // unguarded throw here would abort the tick before client.claim
          // and skip the whole claim cycle.
          const pruneAtMs = Date.now();
          if (shouldRunPrunePass(pruneAtMs)) {
            try {
              pruneStaleOutboxEntries(executionContext.outboxDir, pruneAtMs);
              pruneDeadLetterEntries(executionContext.outboxDir, pruneAtMs);
            } catch (err) {
              notePrunePassFailed(pruneAtMs);
              defaultAgentLogger.error("outbox retention pass failed; will retry", err);
            }
          }
          await startup;
          if (!heartbeatAcknowledged || controller.signal.aborted) return;
          const supportedActions = resolveClaimSupportedActions(executionContext);
          const jobs = await client.claim({
            maxJobs: 1,
            supportedActions: admit ? supportedActions.filter((action) => OBSERVED_STORE_ACTIONS.has(action)) : supportedActions,
            supportedDnsProviders,
          });
          for (const job of jobs) {
            if (controller.signal.aborted) break;
            emitInfo(
              `claimed job ${job?.jobId || "(unknown)"} (action=${job?.action || "unknown"})`,
            );
            const outcome = await handleClaimedJob({
              job,
              policyEngine,
              client,
              executionContext,
              boundAgentId: registeredAgentId,
              shutdownSignal: controller.signal,
              requireSignedAgentId: config.requireSignedAgentId,
              log: (msg, details) => defaultAgentLogger.error(msg, details),
            });
            if (outcome && outcome.retired === true) {
              process.exitCode = AGENT_RETIRED_EXIT_CODE;
              stop();
              break;
            }
          }
        },
      }),
    );
  }

  if (config.discovery && config.discovery.directories.length > 0) {
    loops.push(
      startPollLoop({
        intervalMs: config.discovery.intervalMs,
        signal: controller.signal,
        startImmediately: true,
        onTick: () => runRevisionedDiscoveryScan({
          sequenceAllocator,
          config: config.observedRevocation,
          scan: ({ observationRevision, checkRevocation }) => runDiscoveryScan({
            directories: config.discovery.directories,
            client,
            observationRevision,
            checkRevocation,
          }),
        }),
      }),
    );
  }

  // The retention sweep can delete a superseded certificate and its key.
  if (canRunWindowsMaintenance) {
    const retentionStateDir = resolveAgentStateDir(executionContext);
    if (retentionStateDir) {
      loops.push(
        startPollLoop({
          intervalMs: config.windows.sweepIntervalMs,
          signal: controller.signal,
          startImmediately: true,
          onTick: () =>
            runWindowsRetentionSweep({
              stateDir: retentionStateDir,
              retentionHours: config.windows.supersededRetentionHours,
              log: defaultAgentLogger,
              signal: controller.signal,
              ...(executionContext.windowsExecFileImpl
                ? { execFileImpl: executionContext.windowsExecFileImpl }
                : {}),
              ...(executionContext.windowsConnectImpl
                ? { connectImpl: executionContext.windowsConnectImpl }
                : {}),
            }).catch((err) => {
              defaultAgentLogger.error(
                `windows-retention sweep failed: ${err.message}`,
              );
            }),
        }),
      );
    }
  }

  // Windows OS-store/IIS/http.sys discovery: unlike filesystem discovery,
  // this needs no operator-configured directories (self-discovering via
  // ../windows-discovery's certutil/netsh/appcmd calls), so it starts
  // whenever config.windowsDiscovery.enabled is true and the host is
  // actually Windows. It is a no-op elsewhere (isWindows() false), so this
  // check avoids scheduling a poll loop whose every tick is guaranteed to
  // be a trivial [] result.
  if (config.windowsDiscovery && config.windowsDiscovery.enabled && isWindows()) {
    let iisProofCandidates = [];
    const iisProofEnabled = resolveDeclaredCapabilities(config.requireSignedAgentId).includes("iis-explicit-ip-v1");
    loops.push(
      startPollLoop({
        intervalMs: config.windowsDiscovery.intervalMs,
        signal: controller.signal,
        startImmediately: true,
        onTick: () => runRevisionedDiscoveryScan({
          sequenceAllocator,
          config: config.observedRevocation,
          scan: ({ observationRevision, checkRevocation }) => runWindowsDiscoveryScan({
            client,
            stores: config.windowsDiscovery.stores,
            observationRevision,
            checkRevocation,
            signal: controller.signal,
            ...(iisProofEnabled ? { onObservations: observations => { iisProofCandidates = observations.filter(item => item.locationKind === "iis_binding" && item.boundAddress && !["0.0.0.0", "::"].includes(item.boundAddress)); } } : {}),
          }),
        }),
      }),
    );
    if (iisProofEnabled) loops.push(startPollLoop({ intervalMs:60000, signal:controller.signal, startImmediately:false,
      onTick:() => runIisAbsenceProofRefresh({ client, candidates:iisProofCandidates, signal:controller.signal }).catch(err => {
        defaultAgentLogger.error(`IIS topology proof failed: ${err.message}`);
      }) }));
  }

  try {
    await Promise.all(loops);
  } finally {
    process.removeListener("SIGINT", stop);
    process.removeListener("SIGTERM", stop);
    if (process.platform === "win32") process.removeListener("SIGBREAK", stop);
    if (externalSignal) externalSignal.removeEventListener("abort", stop);
    await drainJobLogSessions();
  }
}

module.exports = {
  runAgent,
  runIisAbsenceProofRefresh,
  handleClaimedJob,
  UNVERIFIED_JOB_ID_PLACEHOLDER,
  executeJob,
  formatExecutionFinishLine,
  executeDeployJob,
  executeRenewJob,
  executeWindowsIisRenewJob,
  isAdcsWindowsTarget,
  isStoreOnlyQualified,
  executeTrustJob,
  runWindowsIisDeployTail,
  buildWindowsStoreProofEvidence,
  reportAdcsExpectedIdentity,
  reportAcmeStoreReceipt,
  reportStepEvidence,
  completedJobLeaseLossOutcome,
  finalizeWindowsIisDeployBookkeeping,
  cngKeyAbsentFromStoresAfterAcceptFailure,
  recordSupersededWindowsCertificate,
  runDeployReloadVerify,
  runDeployReloadVerifyForTargets,
  buildExecutionContext,
  buildJobPolicyDescriptor,
  resolveJobCertPath,
  resolveJobDeployTargets,
  resolveJobSans,
  mapJobKeyAlgorithm,
  resolveJobMode,
  isValidCertificateId,
  runRevisionedDiscoveryScan,
  runDiscoveryScan,
  runRevisionedDiscoveryScan,
  runWindowsRetentionSweep,
  runWindowsDiscoveryScan,
  reconcileOrphanedWindowsCngContainers,
  acquireWindowsStoreLocks,
  registerIfNeeded,
  createCandidateAgentId,
  resolveClaimSupportedActions,
  shouldPollForJobs,
  persistAndTransmitOutcome,
  adoptSigningKeyRotation,
  renewJobLeaseOrAbort,
  createLeaseState,
  startExecutionLeaseRenewal,
  startPeriodicLeaseRenewal,
  stopPeriodicLeaseRenewal,
  AGENT_VERSION,
  AGENT_RETIRED_EXIT_CODE,
  EXECUTABLE_JOB_ACTIONS,
  OBSERVE_ONLY_CLAIM_ACTIONS,
  DEFAULT_JOB_LEASE_MS,
  MAX_LEASE_TRANSIENT_RETRIES,
  LEASE_HEARTBEAT_INTERVAL_MS,
  verifyDeployedCertificateWithRetry,
  MAX_VERIFY_TRANSIENT_RETRIES,
  VERIFY_TRANSIENT_RETRY_DELAYS_MS,
  AGENT_CANDIDATE_CAPABILITIES,
  AGENT_DECLARED_CAPABILITIES,
  AGENT_TRUST_STORE_PREREQUISITES,
  resolveDeclaredCapabilities,
};
