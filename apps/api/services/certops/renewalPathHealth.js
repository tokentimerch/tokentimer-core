"use strict";

/**
 * Derived, read-only health for a certificate's automatic-renewal execution
 * path. Certificate lifecycle and observed-location connectivity remain
 * separate axes: this projection answers only whether a live agent could
 * claim the renewal job that the current profile would create.
 *
 * Job requirements are derived through renewalProfile.js/jobs.js semantics,
 * then evaluated with the same pure predicate used by real dispatch. Filesystem
 * discoveries pin through their legacy discovery-agent identity. Windows Store
 * renewals, IIS discoveries and HTTP-01 renewals pin through deployed_agent_id
 * because the store, binding and webroot are host-local. Other paths remain open to eligible agents.
 * Unknown or malformed persisted eligibility facts fail closed to Unknown,
 * never Healthy.
 *
 * Zero custody is unchanged: only routing, capability, compatibility, and
 * liveness metadata is read here; no certificate private-key material exists
 * in this projection.
 */

const { pool } = require("../../db/database");
const { HTTP01_CAPABILITY_REASON } = require("./acmeChallenge");
const { isAgentDeployableKeyMode } = require("./jobs");
const {
  AUTO_RENEW_DISABLED_PROFILE_STATUSES,
  executionFieldsFromRenewalProfile,
  validateRenewalProfile,
} = require("./renewalProfile");
const { computeAgentCompatibility } = require("./agentRegistry");
const { validateAdcsRenewalProfile } = require("./adcsRenewalRules");
const {
  ADCS_PREFLIGHT_MAX_AGE_MS,
  ADCS_PREFLIGHT_WAITING_REASON,
  loadCurrentAdcsIssuerVersion,
  loadQualifyingAdcsAgents,
} = require("./adcsPreflightGate");

const ADCS_PREFLIGHT_WINDOW_HOURS = Math.round(ADCS_PREFLIGHT_MAX_AGE_MS / 3_600_000);
const {
  ADCS_ENROLL_CAPABILITY_REASON,
  explainAgentJobEligibility,
  persistedTextArray,
  resolveAgentJobRoutingRequirements,
} = require("./agentJobEligibility");
const {
  resolveAgentOfflineAfterMs,
  classifyAgentLiveness,
} = require("./agentLiveness");
const { TRUST_JOB_INELIGIBLE_MESSAGE_BY_REASON } = require("./trustAnchors");

const RENEWAL_PATH_STATES = Object.freeze({
  HEALTHY: "healthy",
  DEGRADED: "degraded",
  UNAVAILABLE: "unavailable",
  UNKNOWN: "unknown",
});

const RENEWAL_PATH_REASONS = Object.freeze({
  ALL_PATHS_AVAILABLE: "all_paths_available",
  PARTIAL_LOCATION_OUTAGE: "partial_location_outage",
  AGENT_OFFLINE: "agent_offline",
  ALL_EXECUTORS_OFFLINE: "all_executors_offline",
  NO_EXECUTION_TARGET: "no_execution_target",
  TOPOLOGY_UNKNOWN: "topology_unknown",
  // The certificate's pinned executor (agent_filesystem discovery-agent
  // string) resolves to a real agent that has since been retired. Retirement
  // never re-derives a fresh assignment, so this pin is permanent and
  // distinct from "no execution target was ever configured" -- surfaced
  // separately so an operator knows re-homing (not just waiting for a
  // liveness recovery) is required.
  ASSIGNED_AGENT_RETIRED: "assigned_agent_retired",
  // The certificate's pinned executor resolves to a real, non-retired agent
  // that is currently ineligible for a different determinate reason (version/
  // protocol compatibility, a declared-capability/selector/DNS/command-profile
  // mismatch, etc.) -- surfaced separately from NO_EXECUTION_TARGET so an
  // operator is told an agent IS pinned and why it can't claim the job, rather
  // than being told none is associated at all.
  ASSIGNED_AGENT_INELIGIBLE: "assigned_agent_ineligible",
  // AD CS renewal with no fresh adcs-enroll-v1 declaration on any candidate
  // agent. Dispatch refuses the job, so the path is blocked, not healthy.
  ADCS_ENROLL_CAPABILITY_UNAVAILABLE: "adcs_enroll_capability_unavailable",
  // AD CS renewal waits until an agent runs adcs-preflight for its CA. The
  // scheduler starts nothing before then, so the path is not healthy yet.
  WAITING_FOR_FRESH_PREFLIGHT: ADCS_PREFLIGHT_WAITING_REASON,
  // Not in the product spec's suggested list, but needed so a certificate
  // that is not currently expected to auto-renew never gets shown next to
  // "Renewal path unavailable" -- rule: "auto-renew disabled should not
  // misleadingly show an active renewal dependency failure."
  AUTO_RENEW_DISABLED: "auto_renew_disabled",
  NOT_AGENT_DEPLOYABLE: "not_agent_deployable",
  NO_PROFILE: "no_profile",
  CERTIFICATE_RETIRED: "certificate_retired",
  WINDOWS_STORE_REASSOCIATION: "windows_store_reassociation",
});

// Certificate lifecycle statuses for which "will this renew automatically"
// is a meaningless question -- mirrors the statuses NOT eligible for renewal
// scheduling (see renewalScheduler.js NON_RENEWABLE_CERTIFICATE_STATUSES,
// duplicated narrowly here rather than imported to avoid a require cycle
// between renewalScheduler.js and this module).
const RENEWAL_PATH_NOT_APPLICABLE_CERT_STATUSES = new Set([
  "revoked",
  "decommissioned",
]);

function parseMetadata(value) {
  if (value == null) return {};
  if (typeof value === "object" && !Array.isArray(value)) return value;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? parsed
        : {};
    } catch (_err) {
      return {};
    }
  }
  return {};
}

function targetReferenceFromProfile(profileMetadata) {
  const renewalProfile = profileMetadata?.renewalProfile;
  if (!renewalProfile || typeof renewalProfile !== "object") return null;
  const primary = renewalProfile.target?.reference;
  if (typeof primary === "string" && primary.trim()) return primary.trim();
  const first = Array.isArray(renewalProfile.deploymentTargets)
    ? renewalProfile.deploymentTargets[0]?.reference
    : null;
  return typeof first === "string" && first.trim() ? first.trim() : null;
}

/**
 * Build a lookup of a workspace's agents, keyed both by row id and by
 * agent_id string, plus a helper to find agents declaring a given target
 * selector. Fetched once per workspace call so resolving N certificates
 * costs one query, not N.
 *
 * Retired agents are excluded from `byRowId`/`byAgentIdString`/`all` (a
 * retired agent can never be a live open-claim candidate or a live pinned
 * executor), but their agent_id strings are still tracked in
 * `retiredAgentIdStrings` so resolveRequiredExecutors can distinguish "this
 * certificate's pin target is a real agent that has since retired" (a
 * permanent, distinctly-reported Unavailable) from "no pin was ever
 * configured" (which legitimately falls through to open-claim matching).
 */
async function loadWorkspaceAgentIndex({ db, workspaceId }) {
  const result = await db.query(
    `SELECT id, agent_id, name, hostname, platform, status, last_seen_at,
            created_at, agent_version, protocol_version, clock_offset_ms,
            supported_operations, declared_target_selectors,
            supported_dns_providers, declared_command_profile_names,
            declared_capabilities, capabilities_updated_at, agent_kind
       FROM certops_agents
      WHERE workspace_id = $1`,
    [workspaceId],
  );
  const byRowId = new Map();
  const byAgentIdString = new Map();
  const retiredRowIds = new Set();
  const retiredAgentIdStrings = new Set();
  for (const row of result.rows) {
    if (row.status === "retired") {
      retiredRowIds.add(String(row.id));
      if (row.agent_id) retiredAgentIdStrings.add(row.agent_id);
      continue;
    }
    const agent = {
      id: String(row.id),
      agentId: row.agent_id,
      name: row.name || null,
      hostname: row.hostname || null,
      platform: row.platform || null,
      status: row.status,
      lastSeenAt: row.last_seen_at,
      createdAt: row.created_at,
      agentVersion: row.agent_version,
      protocolVersion: row.protocol_version,
      clockOffsetMs: row.clock_offset_ms,
      supportedOperations: row.supported_operations,
      targetSelectors: row.declared_target_selectors,
      dnsProviders: row.supported_dns_providers,
      commandProfiles: row.declared_command_profile_names,
      declaredCapabilities: row.declared_capabilities,
      capabilitiesUpdatedAt: row.capabilities_updated_at,
      agentKind: row.agent_kind,
    };
    byRowId.set(agent.id, agent);
    if (agent.agentId) byAgentIdString.set(agent.agentId, agent);
  }
  return {
    byRowId,
    byAgentIdString,
    retiredRowIds,
    retiredAgentIdStrings,
    all: [...byRowId.values()],
  };
}

function isAgentOnline(agent, { offlineAfterMs, now }) {
  return (
    classifyAgentLiveness({
      lastSeenAt: agent.lastSeenAt,
      createdAt: agent.createdAt,
      now,
      offlineAfterMs,
    }) === "live"
  );
}

function agentDependencyView(agent, { required, offlineAfterMs, now }) {
  return {
    agentRowId: agent.id,
    agentId: agent.agentId,
    agentName: agent.name,
    hostname: agent.hostname,
    platform: agent.platform,
    required,
    online: isAgentOnline(agent, { offlineAfterMs, now }),
  };
}

/**
 * Resolve the required-executor set for one certificate row against a
 * pre-loaded agent index. Pure function of (certificate row, profile
 * metadata, agent index) so it is trivially unit-testable without a DB.
 *
 * @returns {{ pinned: boolean, pinnedButRetired: boolean, pinnedAgentIneligibleReason: (string|null), pinnedAgentDeclaredOperations: (string[]|null), agents: object[] }}
 *   agents is the full candidate list (dependencies view), already
 *   liveness-annotated. pinnedButRetired is true only when a pin target was
 *   configured but resolves to a now-retired agent (see module doc comment).
 *   pinnedAgentIneligibleReason is set only when the pin target is real,
 *   non-retired, and determinately ineligible for a different reason (e.g.
 *   compatibility_blocked, operation_unsupported) -- absent/null otherwise.
 *   pinnedAgentDeclaredOperations is only populated for operation_unsupported,
 *   so classifyExecutors can tell "declared nothing" from "declared other
 *   operations, just not this one" -- both trigger the same reason code.
 */
function resolveRequiredExecutors({
  certificateRow,
  profileMetadata,
  agentIndex,
  offlineAfterMs,
  now,
  env = process.env,
  jobRequirements = null,
  forceDeployedAgentPin = false,
}) {
  let assignedAgentId = null;
  if (certificateRow.distribution_issuer_agent_id) assignedAgentId = String(certificateRow.distribution_issuer_agent_id);
  if (certificateRow.source === "agent_filesystem") {
    const legacyAgentIdString = certificateRow.discovery_agent_id || null;
    if (legacyAgentIdString) {
      const pinnedAgent = agentIndex.byAgentIdString.get(legacyAgentIdString);
      if (pinnedAgent) {
        assignedAgentId = pinnedAgent.id;
      }
      if (!pinnedAgent && agentIndex.retiredAgentIdStrings.has(legacyAgentIdString)) {
        return {
          pinned: true,
          pinnedButRetired: true,
          targetReference: null,
          agents: [],
        };
      }
    }
  }
  if (
    !assignedAgentId &&
    certificateRow.deployed_agent_id &&
    (certificateRow.source === "agent_windows" || forceDeployedAgentPin)
  ) {
    const candidateId = String(certificateRow.deployed_agent_id);
    if (forceDeployedAgentPin || agentIndex.byRowId.has(candidateId)) assignedAgentId = candidateId;
    if (agentIndex.retiredRowIds?.has(candidateId)) {
      return {
        pinned: true,
        pinnedButRetired: true,
        targetReference: null,
        agents: [],
      };
    }
  }

  const targetReference = targetReferenceFromProfile(profileMetadata);
  if (!targetReference && !assignedAgentId) {
    return { pinned: false, pinnedButRetired: false, targetReference: null, agents: [] };
  }

  // Direct unit callers may omit a full executable profile. The real health
  // path always supplies validated jobRequirements and therefore always uses
  // the shared dispatch predicate below.
  let eligibilityIndeterminate = false;
  let liveEligibilityIndeterminate = false;
  let adcsEnrollBlocked = false;
  let pinnedAgentIneligibleReason = null;
  let pinnedAgentDeclaredOperations = null;
  const matching = jobRequirements
    ? agentIndex.all.filter((agent) => {
        const evaluation = explainAgentJobEligibility({
          offline: !isAgentOnline(agent, { offlineAfterMs, now }),
          agent,
          job: {
            ...jobRequirements,
            assignedAgentId,
          },
          compatibility: computeAgentCompatibility(agent, env),
          env,
          now,
        });
        if (!evaluation.determinate) {
          eligibilityIndeterminate = true;
          if (isAgentOnline(agent, { offlineAfterMs, now })) {
            liveEligibilityIndeterminate = true;
          }
        } else if (evaluation.reason === ADCS_ENROLL_CAPABILITY_REASON) {
          adcsEnrollBlocked = true;
        } else if (
          assignedAgentId &&
          agent.id === assignedAgentId &&
          !evaluation.eligible
        ) {
          pinnedAgentIneligibleReason = evaluation.reason;
          if (evaluation.reason === "operation_unsupported") {
            pinnedAgentDeclaredOperations = persistedTextArray(
              agent.supportedOperations,
            );
          }
        }
        return evaluation.eligible;
      })
    : agentIndex.all.filter((agent) =>
        assignedAgentId
          ? agent.id === assignedAgentId
          : Array.isArray(agent.targetSelectors) &&
            agent.targetSelectors.includes(targetReference),
      );
  return {
    pinned: Boolean(assignedAgentId),
    pinnedButRetired: false,
    pinnedAgentIneligibleReason,
    pinnedAgentDeclaredOperations,
    targetReference,
    eligibilityIndeterminate,
    liveEligibilityIndeterminate,
    adcsEnrollBlocked,
    agents: matching.map((agent) =>
      agentDependencyView(agent, {
        required: Boolean(assignedAgentId) || matching.length === 1,
        offlineAfterMs,
        now,
      }),
    ),
  };
}

// Mirrors AgentFleetPanel.jsx's ExecutionCapabilityBadge tooltip copy for the
// "never declared any operation" case: that text is deliberately
// operation-agnostic (no mention of a specific op), unlike
// TRUST_JOB_INELIGIBLE_MESSAGE_BY_REASON.operation_unsupported, which
// hardcodes "distribute-trust/revoke-trust" and would be misleading here.
//
// ExecutionCapabilityBadge itself never needs the partial-capability case
// below: it only asks "did this agent declare anything at all", not "does it
// support this specific operation", so declaring any operation is enough for
// its "Enabled" state. operation_unsupported here is a per-job answer, so an
// agent that declared e.g. issue/deploy but not renew is a real, different
// case from one that declared nothing -- getting told it's "not declared any
// executable action" would be wrong; it is executing other jobs just fine.
const NO_CAPABILITY_DECLARED_SUMMARY =
  "The agent assigned to renew this certificate has not declared any " +
  "executable action the last time it claimed a job. Most often this means " +
  "it is running observe-only (no execution block, or execution.enabled is " +
  "not true, in its config.json), though a brand-new agent that has not " +
  "polled for a job yet looks identical here.";

function partialCapabilitySummary(declaredOperations) {
  return (
    `The agent assigned to renew this certificate has declared support ` +
    `for ${declaredOperations.join(", ")}, but not for renew. It is not ` +
    `idle; it simply has not been configured (or does not support) ` +
    `automatic-renewal jobs.`
  );
}

function ineligiblePinSummary(reason, declaredOperations) {
  if (reason === "windows_store_only_unavailable") {
    return "The owning agent needs a qualified Windows build with fresh support for Windows Store renewal.";
  }
  if (reason === "iis_explicit_ip_capability_unavailable") {
    return "The assigned agent needs a qualified Windows build with a fresh declaration for explicit-IP IIS bindings.";
  }
  if (reason === HTTP01_CAPABILITY_REASON) {
    return "The owning Linux agent needs a qualified build, execution.enabled set to true and an allowed webroot to renew with HTTP-01.";
  }
  if (reason === "compatibility_blocked") {
    return TRUST_JOB_INELIGIBLE_MESSAGE_BY_REASON.compatibility_blocked;
  }
  if (reason === "operation_unsupported") {
    return Array.isArray(declaredOperations) && declaredOperations.length > 0
      ? partialCapabilitySummary(declaredOperations)
      : NO_CAPABILITY_DECLARED_SUMMARY;
  }
  return (
    `The agent assigned to renew this certificate cannot currently claim ` +
    `the renewal job (${reason}). Check the agent's declared capabilities ` +
    `and compatibility state.`
  );
}

/**
 * Classify a resolved executor set into a renewalPathState projection.
 */
function classifyExecutors({
  agents,
  targetReference,
  hasResolvableTopology,
  http01 = false,
  pinnedButRetired = false,
  pinnedAgentIneligibleReason = null,
  pinnedAgentDeclaredOperations = null,
  adcsEnrollBlocked = false,
  awaitingFreshPreflight = false,
}) {
  if (pinnedButRetired) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.ASSIGNED_AGENT_RETIRED,
      renewalPathSummary: http01
        ? "The HTTP-01 agent has been retired. Discover the certificate file on the replacement host and set up renewal on the new record."
        : "The agent assigned to renew this certificate has been retired. Re-assign this certificate to an active agent.",
    };
  }
  if (pinnedAgentIneligibleReason) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.ASSIGNED_AGENT_INELIGIBLE,
      renewalPathSummary: ineligiblePinSummary(
        pinnedAgentIneligibleReason,
        pinnedAgentDeclaredOperations,
      ),
    };
  }
  if (!hasResolvableTopology) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNKNOWN,
      renewalPathReason: RENEWAL_PATH_REASONS.TOPOLOGY_UNKNOWN,
      renewalPathSummary:
        "TokenTimer does not have enough deployment topology information to determine renewal-path health.",
    };
  }
  const total = agents.length;
  const onlineCount = agents.filter((a) => a.online).length;

  if (total === 0 && adcsEnrollBlocked) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.ADCS_ENROLL_CAPABILITY_UNAVAILABLE,
      renewalPathSummary:
        "No agent that renews this AD CS certificate has declared adcs-enroll-v1 recently. Dispatch will not offer the renewal until an agent running a build that supports AD CS enrollment declares that capability and heartbeats.",
    };
  }
  if (total === 0) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.NO_EXECUTION_TARGET,
      renewalPathSummary: targetReference
        ? `No registered agent currently declares support for deployment target "${targetReference}".`
        : "No agent is currently associated with this certificate's renewal.",
    };
  }
  if (awaitingFreshPreflight) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.WAITING_FOR_FRESH_PREFLIGHT,
      renewalPathSummary: `The AD CS renewal needs a fresh CA check. No eligible agent has a matching safe result from the last ${ADCS_PREFLIGHT_WINDOW_HOURS} hours. TokenTimer requests a new check when renewal is due and waits for a safe result.`,
    };
  }
  if (onlineCount === total) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.HEALTHY,
      renewalPathReason: RENEWAL_PATH_REASONS.ALL_PATHS_AVAILABLE,
      renewalPathSummary:
        total === 1
          ? "The agent responsible for this certificate's renewal is online."
          : `All ${total} renewal execution agents are online.`,
    };
  }
  if (onlineCount === 0) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason:
        total === 1
          ? RENEWAL_PATH_REASONS.AGENT_OFFLINE
          : RENEWAL_PATH_REASONS.ALL_EXECUTORS_OFFLINE,
      renewalPathSummary:
        total === 1
          ? "The only agent able to renew this certificate is offline."
          : `All ${total} renewal execution agents are currently offline.`,
    };
  }
  return {
    renewalPathState: RENEWAL_PATH_STATES.DEGRADED,
    renewalPathReason: RENEWAL_PATH_REASONS.PARTIAL_LOCATION_OUTAGE,
    renewalPathSummary: `${onlineCount} of ${total} renewal execution agents are online; a redundant path is still available.`,
  };
}

/**
 * A certificate with no renewal profile is not expected to auto-renew, so
 * the usual projection stays null. If an agent is already pinned
 * (discovery id, Windows deploy, or any-source deployed_agent_id), still
 * evaluate that pin so an operator can see why that agent cannot renew
 * (retired, compatibility, declared issue/deploy but not renew) instead of
 * a blank renewal column.
 */
function resolvePinProblemWithoutProfile({
  certificateRow,
  agentIndex,
  env,
  now,
  offlineAfterMs,
}) {
  const {
    agents,
    targetReference,
    pinned,
    pinnedButRetired,
    pinnedAgentIneligibleReason,
    pinnedAgentDeclaredOperations,
  } = resolveRequiredExecutors({
    certificateRow,
    profileMetadata: {},
    agentIndex,
    offlineAfterMs,
    now,
    env,
    forceDeployedAgentPin: true,
    jobRequirements: {
      operation: "renew",
      executorKind: "agent",
    },
  });
  if (!pinned && !pinnedButRetired && !pinnedAgentIneligibleReason) {
    return null;
  }
  if (!pinnedButRetired && !pinnedAgentIneligibleReason) {
    return null;
  }
  const classification = classifyExecutors({
    agents,
    targetReference,
    hasResolvableTopology: true,
    pinnedButRetired,
    pinnedAgentIneligibleReason,
    pinnedAgentDeclaredOperations,
  });
  return {
    ...classification,
    dependencies: agents,
  };
}

// Routes the job the scheduler would create. Throws on an incomplete profile,
// which the caller reports as Unknown.
function adcsRenewalRequirements(renewalProfile, certificateRow) {
  const profile = validateAdcsRenewalProfile(renewalProfile);
  return {
    operation: "renew",
    ...resolveAgentJobRoutingRequirements({
      executorKind: "agent",
      payload: {
        target: { type: profile.target.type, reference: profile.target.reference },
      },
    }),
    subjectIsProvisioning: certificateRow.status === "provisioning",
    issuerKind: "adcs",
    payload: { target: profile.target },
  };
}

function acmeRenewalRequirements(renewalProfile, certificateRow) {
  const profile = validateRenewalProfile(renewalProfile);
  const payload = executionFieldsFromRenewalProfile(profile);
  return {
    operation: "renew",
    ...resolveAgentJobRoutingRequirements({
      executorKind: "agent",
      payload,
    }),
    subjectIsProvisioning: certificateRow.status === "provisioning",
    issuerKind: "acme",
    payload: profile.publicationDestination ? { publication: profile.publicationDestination } : payload,
  };
}

/**
 * Full renewal-path projection for one certificate row (as returned by the
 * SELECT in loadCertificateRowsForRenewalPath).
 */
function resolveRenewalPathForRow({
  certificateRow,
  agentIndex,
  env = process.env,
  now = Date.now(),
  adcsPreflightIndex = null,
}) {
  const offlineAfterMs = resolveAgentOfflineAfterMs(env);

  if (certificateRow.windows_store_reassociation || certificateRow.reconciliation_reason === "windows_store_identity_conflict") {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.WINDOWS_STORE_REASSOCIATION,
      renewalPathSummary: certificateRow.reconciliation_reason === "windows_store_identity_conflict"
        ? "Automatic renewal is paused because the renewed certificate is already represented by another Windows store record. Verify both entries and associate the renewal profile with the correct certificate."
        : "Automatic renewal is paused because this older Windows store record may identify more than one certificate. Verify the certificate and associate its renewal profile with the correct current entry.",
      dependencies: [],
    };
  }

  if (
    RENEWAL_PATH_NOT_APPLICABLE_CERT_STATUSES.has(
      String(certificateRow.status || "").toLowerCase(),
    )
  ) {
    return {
      renewalPathState: null,
      renewalPathReason: RENEWAL_PATH_REASONS.CERTIFICATE_RETIRED,
      renewalPathSummary: null,
      dependencies: [],
    };
  }
  const publicationProfile = parseMetadata(certificateRow.profile_public_metadata)?.renewalProfile?.publicationDestination;
  if (!isAgentDeployableKeyMode(certificateRow) && !(certificateRow.key_mode === "vault-managed" && publicationProfile && certificateRow.distribution_issuer_agent_id)) {
    return {
      renewalPathState: null,
      renewalPathReason: RENEWAL_PATH_REASONS.NOT_AGENT_DEPLOYABLE,
      renewalPathSummary: null,
      dependencies: [],
    };
  }
  if (!certificateRow.profile_id) {
    const pinProblem = resolvePinProblemWithoutProfile({
      certificateRow,
      agentIndex,
      env,
      now,
      offlineAfterMs,
    });
    if (pinProblem) return pinProblem;
    return {
      renewalPathState: null,
      renewalPathReason: RENEWAL_PATH_REASONS.NO_PROFILE,
      renewalPathSummary: null,
      dependencies: [],
    };
  }
  if (
    AUTO_RENEW_DISABLED_PROFILE_STATUSES.includes(
      String(certificateRow.profile_status || "").toLowerCase(),
    )
  ) {
    return {
      renewalPathState: null,
      renewalPathReason: RENEWAL_PATH_REASONS.AUTO_RENEW_DISABLED,
      renewalPathSummary: null,
      dependencies: [],
    };
  }

  const profileMetadata = parseMetadata(certificateRow.profile_public_metadata);
  const renewalProfile = profileMetadata.renewalProfile;
  const target = renewalProfile?.target;
  const storeOnly = target?.type === "windows-cert-store";
  const bindingAddress = target?.type === "windows-iis" ? target.binding?.address : null;
  const explicitIisAddress = bindingAddress != null && !["*", "0.0.0.0"].includes(bindingAddress);
  const http01 = renewalProfile?.challenge !== undefined;
  const requiresOwningAgent = storeOnly || explicitIisAddress || http01;
  if (requiresOwningAgent && !certificateRow.deployed_agent_id) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNAVAILABLE,
      renewalPathReason: RENEWAL_PATH_REASONS.TOPOLOGY_UNKNOWN,
      renewalPathSummary: storeOnly
        ? "A Windows Store certificate needs an owning agent before it can renew."
        : http01
          ? "An HTTP-01 certificate needs an owning agent before it can renew."
          : "An explicit-IP IIS binding needs an owning agent before it can renew.",
      dependencies: [],
    };
  }
  let jobRequirements;
  try {
    // The issuer decides the rules, as it does for the scheduler. An ACME-shaped
    // profile switched to AD CS keeps its ACME fields, so shape cannot decide.
    jobRequirements =
      certificateRow.profile_issuer_kind === "adcs"
        ? adcsRenewalRequirements(renewalProfile, certificateRow)
        : acmeRenewalRequirements(renewalProfile, certificateRow);
  } catch (_error) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNKNOWN,
      renewalPathReason: RENEWAL_PATH_REASONS.TOPOLOGY_UNKNOWN,
      renewalPathSummary:
        "TokenTimer cannot resolve a complete executable renewal profile for this certificate.",
      dependencies: [],
    };
  }

  const {
    agents,
    targetReference,
    pinned,
    pinnedButRetired,
    pinnedAgentIneligibleReason,
    pinnedAgentDeclaredOperations,
    eligibilityIndeterminate,
    liveEligibilityIndeterminate,
    adcsEnrollBlocked,
  } = resolveRequiredExecutors({
    certificateRow,
    profileMetadata,
    agentIndex,
    offlineAfterMs,
    now,
    env,
    jobRequirements,
    forceDeployedAgentPin: requiresOwningAgent,
  });
  if (
    eligibilityIndeterminate &&
    liveEligibilityIndeterminate &&
    !agents.some((agent) => agent.online)
  ) {
    return {
      renewalPathState: RENEWAL_PATH_STATES.UNKNOWN,
      renewalPathReason: RENEWAL_PATH_REASONS.TOPOLOGY_UNKNOWN,
      renewalPathSummary:
        "TokenTimer cannot determine agent eligibility from the persisted capability facts.",
      dependencies: [],
    };
  }
  const hasResolvableTopology =
    agents.length > 0 || Boolean(targetReference) || pinned || pinnedButRetired;

  // A fresh, safe preflight on a declaring agent is what lets the scheduler
  // start an AD CS renewal at all. Without one, the path is waiting.
  const freshAgentIds =
    adcsPreflightIndex?.get(
      adcsPreflightKey(
        certificateRow.profile_issuer_id,
        adcsReferenceFromProfile(profileMetadata),
      ),
    ) ?? new Set();
  const awaitingFreshPreflight =
    jobRequirements.issuerKind === "adcs" &&
    !agents.some((agent) => freshAgentIds.has(agent.agentRowId));

  const classification = classifyExecutors({
    agents,
    targetReference,
    hasResolvableTopology,
    pinnedButRetired,
    pinnedAgentIneligibleReason,
    pinnedAgentDeclaredOperations,
    http01,
    adcsEnrollBlocked,
    awaitingFreshPreflight,
  });

  return {
    ...classification,
    dependencies: agents,
  };
}

const CERTIFICATE_ROW_SELECT = `
  SELECT mc.id,
         mc.workspace_id,
         mc.status,
         mc.key_mode,
         mc.source,
         mc.common_name,
         mc.profile_id,
         mc.reconciliation_reason,
         (mc.source = 'agent_windows' AND
           POSITION('/windows_store/' IN COALESCE(mc.source_ref, '')) > 0)
           AS windows_store_reassociation,
         mc.deployed_agent_id,
         mc.public_metadata->'controllerObservation'->>'agentId' AS discovery_agent_id,
         mc.public_metadata AS certificate_public_metadata,
         cp.status AS profile_status,
         cp.issuer_id AS profile_issuer_id,
         ci.kind AS profile_issuer_kind,
         cp.public_metadata AS profile_public_metadata,
         dg.issuer_agent_id AS distribution_issuer_agent_id
    FROM managed_certificates mc
    LEFT JOIN certificate_profiles cp
      ON cp.workspace_id = mc.workspace_id AND cp.id = mc.profile_id
    LEFT JOIN certificate_issuers ci
      ON ci.workspace_id=cp.workspace_id AND ci.id=cp.issuer_id
    LEFT JOIN certops_management_periods mp
      ON mp.workspace_id=mc.workspace_id AND mp.managed_certificate_id=mc.id AND mp.ended_at IS NULL
    LEFT JOIN certops_distribution_groups dg
      ON dg.workspace_id=mp.workspace_id AND dg.managed_certificate_id=mp.managed_certificate_id
     AND dg.management_period_id=mp.id AND dg.state='active'
`;

function adcsReferenceFromProfile(profileMetadata) {
  const reference = profileMetadata?.renewalProfile?.target?.reference;
  return typeof reference === "string" ? reference : null;
}

function adcsPreflightKey(issuerId, reference) {
  return `${issuerId}\u0000${reference}`;
}

// Loads qualifying agents once per issuer and target in the batch, using the
// same gate the scheduler calls, so health and scheduling read one answer.
async function loadAdcsPreflightIndex({ db, workspaceId, certificateRows, nowMs }) {
  const wanted = new Map();
  for (const row of certificateRows) {
    if (row.profile_issuer_kind !== "adcs" || !row.profile_issuer_id) continue;
    const reference = adcsReferenceFromProfile(parseMetadata(row.profile_public_metadata));
    if (reference == null) continue;
    wanted.set(adcsPreflightKey(row.profile_issuer_id, reference), {
      issuerId: String(row.profile_issuer_id),
      reference,
    });
  }
  const issuerIds = [...new Set([...wanted.values()].map((entry) => entry.issuerId))];
  const versions = new Map(
    await Promise.all(
      issuerIds.map(async (issuerId) => [
        issuerId,
        await loadCurrentAdcsIssuerVersion({ db, workspaceId, issuerId }),
      ]),
    ),
  );
  const index = new Map();
  await Promise.all(
    [...wanted].map(async ([key, { issuerId, reference }]) => {
      const agents = await loadQualifyingAdcsAgents({
        db,
        workspaceId,
        issuerId,
        reference,
        version: versions.get(issuerId),
        nowMs,
      });
      index.set(key, new Set(agents.map((agent) => String(agent.id))));
    }),
  );
  return index;
}

async function resolveRenewalPathForCertificate({
  db = pool,
  workspaceId,
  certificateId,
  env = process.env,
} = {}) {
  const [certResult, agentIndex] = await Promise.all([
    db.query(`${CERTIFICATE_ROW_SELECT} WHERE mc.workspace_id = $1 AND mc.id = $2::uuid`, [
      workspaceId,
      certificateId,
    ]),
    loadWorkspaceAgentIndex({ db, workspaceId }),
  ]);
  const certificateRow = certResult.rows[0];
  if (!certificateRow) return null;
  const now = Date.now();
  const adcsPreflightIndex = await loadAdcsPreflightIndex({
    db,
    workspaceId,
    certificateRows: [certificateRow],
    nowMs: now,
  });
  return resolveRenewalPathForRow({ certificateRow, agentIndex, env, now, adcsPreflightIndex });
}

/**
 * Batch projection for every non-retired certificate in a workspace. Used by
 * the Agent Fleet "N auto-renew certificates affected" count and by the
 * agent-down alert enrichment -- both need "which certificates
 * depend on agent X", which is cheapest to answer by resolving every
 * certificate once and filtering, rather than re-querying per agent.
 */
async function resolveRenewalPathsForWorkspace({
  db = pool,
  workspaceId,
  env = process.env,
} = {}) {
  const [certResult, agentIndex] = await Promise.all([
    db.query(
      `${CERTIFICATE_ROW_SELECT}
        WHERE mc.workspace_id = $1
          AND mc.status NOT IN ('revoked', 'decommissioned')`,
      [workspaceId],
    ),
    loadWorkspaceAgentIndex({ db, workspaceId }),
  ]);
  const now = Date.now();
  const adcsPreflightIndex = await loadAdcsPreflightIndex({
    db,
    workspaceId,
    certificateRows: certResult.rows,
    nowMs: now,
  });
  return certResult.rows.map((certificateRow) => ({
    certificateId: String(certificateRow.id),
    commonName: certificateRow.common_name || null,
    ...resolveRenewalPathForRow({ certificateRow, agentIndex, env, now, adcsPreflightIndex }),
  }));
}

/**
 * Batch projection for a specific set of certificate ids (certificate list/
 * detail routes via withRenewalState in routes/certops.js). Costs the same
 * two queries as resolveRenewalPathsForWorkspace but scoped to the page
 * actually being rendered, rather than every certificate in the workspace.
 *
 * @returns {Map<string, object>} certificateId -> renewal-path projection
 */
async function resolveRenewalPathsForCertificateIds({
  db = pool,
  workspaceId,
  certificateIds,
  env = process.env,
} = {}) {
  const ids = Array.isArray(certificateIds)
    ? [...new Set(certificateIds.map(String))]
    : [];
  if (ids.length === 0) return new Map();

  const [certResult, agentIndex] = await Promise.all([
    db.query(
      `${CERTIFICATE_ROW_SELECT}
        WHERE mc.workspace_id = $1
          AND mc.id = ANY($2::uuid[])`,
      [workspaceId, ids],
    ),
    loadWorkspaceAgentIndex({ db, workspaceId }),
  ]);
  const now = Date.now();
  const adcsPreflightIndex = await loadAdcsPreflightIndex({
    db,
    workspaceId,
    certificateRows: certResult.rows,
    nowMs: now,
  });
  const result = new Map();
  for (const certificateRow of certResult.rows) {
    result.set(
      String(certificateRow.id),
      resolveRenewalPathForRow({ certificateRow, agentIndex, env, now, adcsPreflightIndex }),
    );
  }
  return result;
}

/**
 * Auto-renew certificates whose renewal path currently depends on a given
 * agent (Agent Fleet impact count + agent-down alert enrichment). "Depends
 * on" means the agent appears in the resolved dependency set at all --
 * including a redundant (non-required) dependency, because losing a
 * redundant executor is exactly what turns a Healthy path Degraded, which is
 * itself worth surfacing.
 */
async function listCertificatesDependentOnAgent({
  db = pool,
  workspaceId,
  agentRowId,
  env = process.env,
} = {}) {
  const targetAgentRowId = String(agentRowId);
  const all = await resolveRenewalPathsForWorkspace({ db, workspaceId, env });
  return all.filter(
    (entry) =>
      entry.renewalPathState != null &&
      entry.dependencies.some((dep) => dep.agentRowId === targetAgentRowId),
  );
}

/**
 * Agent Fleet impact counts: for every agent in the workspace, how many
 * auto-renew certificates currently depend on it (as either the required
 * executor or a redundant one). One workspace-wide resolve, not one query
 * per agent, so rendering the whole fleet table costs the same two queries
 * as resolving a single certificate.
 *
 * @returns {Map<string, number>} agentRowId -> dependent certificate count
 */
async function countCertificatesDependentPerAgent({
  db = pool,
  workspaceId,
  env = process.env,
} = {}) {
  const all = await resolveRenewalPathsForWorkspace({ db, workspaceId, env });
  const counts = new Map();
  for (const entry of all) {
    if (entry.renewalPathState == null) continue;
    const seenAgentIds = new Set(entry.dependencies.map((dep) => dep.agentRowId));
    for (const agentRowId of seenAgentIds) {
      counts.set(agentRowId, (counts.get(agentRowId) || 0) + 1);
    }
  }
  return counts;
}

module.exports = {
  RENEWAL_PATH_STATES,
  RENEWAL_PATH_REASONS,
  resolveRenewalPathForCertificate,
  resolveRenewalPathsForWorkspace,
  resolveRenewalPathsForCertificateIds,
  listCertificatesDependentOnAgent,
  countCertificatesDependentPerAgent,
  // Exported for unit testing without a DB.
  _test: {
    resolveRenewalPathForRow,
    resolveRequiredExecutors,
    classifyExecutors,
    targetReferenceFromProfile,
    loadWorkspaceAgentIndex,
    loadAdcsPreflightIndex,
    adcsPreflightKey,
    NO_CAPABILITY_DECLARED_SUMMARY,
  },
};
