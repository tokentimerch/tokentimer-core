"use strict";

/**
 * Pure agent-job eligibility rules shared by dispatch and renewal-path
 * health. SQL may pre-filter candidates for efficiency, but this predicate is
 * the authoritative answer to "could this persisted agent claim this job?".
 */

const { certopsCapabilityFreshnessMs } = require("./agentRegistry");
const { HTTP01_CAPABILITY, HTTP01_CAPABILITY_REASON } = require("./acmeChallenge");

const EVIDENCE_CLAIM_BINDING_CAPABILITY = "evidence-claim-binding-v1";
// ADR-0012 decisions 17/20i: freshness-gated capability an agent must
// declare before it can claim a distribute-trust/revoke-trust job - a
// higher-stakes surface than an ordinary certificate deploy, so it requires
// the same "declared AND fresh" proof evidence-claim-binding requires.
const CERTBOT_ACCOUNT_EVIDENCE_CAPABILITY = "certbot-account-evidence-v1";
const TRUST_ANCHOR_DEPLOY_CAPABILITY = "trust-anchor-deploy-v1";
// Gates AD CS enrollment and continuation jobs (issuerKind adcs). Stays
// undeclared in released agents until qualified; the agent refuses them too.
const ADCS_ENROLL_CAPABILITY = "adcs-enroll-v1";
const ADCS_ENROLL_CAPABILITY_REASON = "adcs_enroll_capability_unavailable";
// Duplicated locally rather than imported from jobs.js's
// isTrustAnchorOperation: jobs.js requires this module, so importing back
// would be circular. Kept in sync by hand.
const TRUST_ANCHOR_OPERATION_SET = new Set(["distribute-trust", "revoke-trust"]);
const WIRE_ACTION_BY_OPERATION = Object.freeze({ issue: "renew" });

function wireActionForOperation(operation) {
  return WIRE_ACTION_BY_OPERATION[operation] || operation;
}

function persistedTextArray(value) {
  if (Array.isArray(value)) {
    return value.filter((entry) => typeof entry === "string");
  }
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed)
        ? parsed.filter((entry) => typeof entry === "string")
        : null;
    } catch (_error) {
      return null;
    }
  }
  return value == null ? [] : null;
}

function hasFreshCapability({
  declaredCapabilities,
  capabilitiesUpdatedAt,
  capability,
  env = process.env,
  now = Date.now(),
}) {
  const capabilities = persistedTextArray(declaredCapabilities);
  if (!capabilities || !capabilities.includes(capability)) return false;
  if (!capabilitiesUpdatedAt) return false;
  const updatedAtMs = new Date(capabilitiesUpdatedAt).getTime();
  if (!Number.isFinite(updatedAtMs)) return false;
  const ageMs = now - updatedAtMs;
  if (ageMs < 0) return true;
  return ageMs <= certopsCapabilityFreshnessMs(env);
}

function resolveAgentJobRoutingRequirements({
  operation = null,
  executorKind = "agent",
  assignedAgentId = null,
  requiredTargetSelector = null,
  requiredDnsProvider = null,
  requiredCommandProfile = null,
  payload = {},
} = {}) {
  const body = payload && typeof payload === "object" && !Array.isArray(payload)
    ? payload
    : {};
  return {
    executorKind,
    assignedAgentId: assignedAgentId ?? body.assignedAgentId ?? null,
    requiredTargetSelector:
      requiredTargetSelector ??
      body.targetSelector ??
      (operation !== "cleanup-from-store" && body.target && typeof body.target === "object"
        ? body.target.reference
        : null) ??
      null,
    requiredDnsProvider:
      requiredDnsProvider ?? body.dnsProvider ?? null,
    requiredCommandProfile:
      requiredCommandProfile ?? body.commandRef ?? null,
  };
}

function result(eligible, reason, determinate = true) {
  return { eligible, reason, determinate };
}

/**
 * Evaluate every persisted business rule that controls agent claimability.
 * Liveness is deliberately separate: dispatch authentication proves the
 * caller is live, while health combines this result with last-seen state.
 */
function evaluateAgentJobEligibility({
  agent,
  job,
  compatibility,
  env = process.env,
  now = Date.now(),
} = {}) {
  if (!agent || !job) return result(false, "facts_unavailable", false);
  if (["revoke-from-issuer", "verify-issuer-revocation"].includes(job.operation) &&
      (agent.platform !== "linux" || !job.assignedAgentId ||
       !["issuer-acme-revocation-v1", EVIDENCE_CLAIM_BINDING_CAPABILITY].every(capability =>
         hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities,
           capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt, capability, env, now })))) {
    return result(false, "issuer_revocation_capability_unavailable");
  }
  if (job.payload?.certbotAccount &&
      (agent.platform !== "linux" || !job.assignedAgentId ||
       ![CERTBOT_ACCOUNT_EVIDENCE_CAPABILITY, EVIDENCE_CLAIM_BINDING_CAPABILITY].every(capability =>
         hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities,
           capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt, capability, env, now })))) {
    return result(false, "certbot_account_evidence_capability_unavailable");
  }
  // An older agent would ignore the challenge fields and try DNS-01.
  if (job.payload?.challengeType !== undefined &&
      (agent.platform !== "linux" || !job.assignedAgentId ||
       !hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities,
         capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt, capability: HTTP01_CAPABILITY, env, now }))) {
    return result(false, HTTP01_CAPABILITY_REASON);
  }
  const binding = job.payload?.target?.type === "windows-iis" ? job.payload.target.binding : null;
  if (binding?.address != null && binding.address !== "*" && binding.address !== "0.0.0.0" &&
      (agent.platform !== "win32" || !hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities,
        capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt, capability: "iis-explicit-ip-v1", env, now }))) {
    return result(false, "iis_explicit_ip_capability_unavailable");
  }
  if (job.operation === "adcs-installation-proof" && !hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities,
    capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt, capability: "adcs-store-proof-only-v1", env, now })) {
    return result(false, "adcs_proof_capability_unavailable");
  }
  // Existing IIS and AD CS declarations do not qualify this destination.
  // The dedicated capability is withheld from ordinary builds until qualified.
  if (job.payload?.target?.type === "windows-cert-store") {
    const capability = job.issuerKind === "adcs" ? "windows-store-only-adcs-v1" :
      job.issuerKind === "acme" ? "windows-store-only-acme-v1" : null;
    if (!capability || !job.assignedAgentId || agent.platform !== "win32" ||
        !hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities,
          capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt,
          capability, env, now })) {
      return result(false, "windows_store_only_unavailable");
    }
  }

  const routing = resolveAgentJobRoutingRequirements(job);
  if (routing.executorKind !== "agent") {
    return result(false, "executor_lane_mismatch");
  }
  if (agent.status === "retired") return result(false, "agent_retired");
  if (!compatibility || typeof compatibility.compatibilityState !== "string") {
    return result(false, "compatibility_unknown", false);
  }
  if (compatibility.compatibilityState === "blocked") {
    return result(false, "compatibility_blocked");
  }

  // Assignment alone is enough to rule an agent out. Check it before reading
  // unrelated capability arrays so malformed facts on another agent cannot
  // make a pinned path look indeterminate.
  if (
    routing.assignedAgentId != null &&
    String(routing.assignedAgentId) !== String(agent.id)
  ) {
    return result(false, "assigned_agent_mismatch");
  }

  const supportedOperations = persistedTextArray(agent.supportedOperations);
  if (!supportedOperations) {
    return result(false, "persisted_capabilities_invalid", false);
  }
  if (!supportedOperations.includes(wireActionForOperation(job.operation))) {
    return result(false, "operation_unsupported");
  }
  const { providerOf, providerCapability } = require("../../../../packages/contracts/certops/material-provider.cjs");
  const materialProvider = providerOf(job.payload?.publication || job.payload?.materialDeployment);
  const materialProviderCapability = providerCapability(materialProvider);
  const windowsPublication = agent.platform === "win32" && Boolean(job.payload?.publication);
  if (windowsPublication && (materialProvider !== "openbao-kv2" ||
      job.payload.target?.type !== "domain" || job.payload.keyMode !== "vault-managed" ||
      (job.issuerKind ?? job.payload.issuerKind ?? "acme") !== "acme" || job.payload.acmeKind !== "acme.sh")) {
    return result(false, "material_capability_unavailable");
  }
  const connector = job.operation === "reconcile-from-store"
    ? job.payload?.materialReconciliation?.intent?.connector
    : job.payload?.materialDeployment?.connector;
  const storeOnly = connector === "windows-material-store-only-v1";
  if (connector != null && !storeOnly) return result(false, "material_capability_unavailable");
  if (storeOnly && agent.platform !== "win32") return result(false, "material_capability_unavailable");
  const windowsCapabilities = storeOnly
    ? ["windows-material-store-only-v1", "windows-cert-store-v1"]
    : ["windows-material-iis-v1", "windows-cert-store-v1", "iis-binding-v1"];
  const materialCapabilities = job.payload?.publication
    ? [materialProviderCapability, "certificate-publication-v1", EVIDENCE_CLAIM_BINDING_CAPABILITY,
      ...(windowsPublication ? ["windows-openbao-publication-v1"] : [])]
    : job.operation === "deploy-from-store" ? [materialProviderCapability, "deploy-from-store-v1", EVIDENCE_CLAIM_BINDING_CAPABILITY,
      ...(agent.platform === "win32" ? windowsCapabilities : [])] : [];
  if(job.operation==="cleanup-from-store") {
    const cleanupProvider=providerOf(job.payload?.materialCleanup);
    materialCapabilities.push(providerCapability(cleanupProvider),
      require("../../../../packages/contracts/certops/material-cleanup.cjs").cleanupCapability(cleanupProvider) || "material-cleanup-unsupported",EVIDENCE_CLAIM_BINDING_CAPABILITY);
  }
  if(job.operation==="reconcile-from-store") {
    const intent=job.payload?.materialReconciliation?.intent;
    if(!intent)return result(false,"material_reconciliation_scope_missing");
    if(!["linux","win32"].includes(agent.platform))return result(false,"material_capability_unavailable");
    materialCapabilities.push(providerCapability(providerOf(intent)),"deploy-from-store-v1",EVIDENCE_CLAIM_BINDING_CAPABILITY,
      ...(agent.platform==="win32"?windowsCapabilities:[]));
    if(intent.activationPolicy)materialCapabilities.push("maintenance-calendar-v1");
    if(intent.activationPolicy?.independentStaging===true || intent.preparationOnly===true)materialCapabilities.push("material-consumer-staging-v1");
  }
  if(job.payload?.materialDeployment?.activationPolicy)materialCapabilities.push("maintenance-calendar-v1");
  if(job.payload?.materialDeployment?.activationPolicy?.independentStaging === true || job.payload?.materialDeployment?.preparationOnly === true)
    materialCapabilities.push("material-consumer-staging-v1");
  if (materialCapabilities.length && (!routing.assignedAgentId || materialCapabilities.some((capability) =>
    !hasFreshCapability({ declaredCapabilities: agent.declaredCapabilities, capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt, capability, env, now })))) {
    return result(false, "material_capability_unavailable");
  }

  const needsClaimBoundEvidence = job.operation === "issue" || job.subjectIsProvisioning === true ||
    job.payload?.target?.type === "windows-cert-store";
  if (
    needsClaimBoundEvidence &&
    !hasFreshCapability({
      declaredCapabilities: agent.declaredCapabilities,
      capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt,
      capability: EVIDENCE_CLAIM_BINDING_CAPABILITY,
      env,
      now,
    })
  ) {
    return result(false, "claim_bound_evidence_unavailable");
  }

  // ADR-0012 decision 20i: an agent may only claim a trust-anchor job while
  // its trust-anchor-deploy-v1 declaration is fresh (mirrors the
  // evidence-claim-binding gate above). Since a trust job is pinned to one
  // specific agent, a stale capability makes it unclaimable by anyone until
  // the next heartbeat; the reconciliation sweep (decision 20b/20f) is what
  // eventually reports that as stale rather than leaving it silently stuck.
  if (
    TRUST_ANCHOR_OPERATION_SET.has(job.operation) &&
    !hasFreshCapability({
      declaredCapabilities: agent.declaredCapabilities,
      capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt,
      capability: TRUST_ANCHOR_DEPLOY_CAPABILITY,
      env,
      now,
    })
  ) {
    return result(false, "trust_anchor_deploy_capability_unavailable");
  }

  // Same declared-and-fresh proof as the trust-anchor gate, applied to both
  // initial enrollment and continue-enrollment.
  if (
    job.issuerKind === "adcs" &&
    !hasFreshCapability({
      declaredCapabilities: agent.declaredCapabilities,
      capabilitiesUpdatedAt: agent.capabilitiesUpdatedAt,
      capability: ADCS_ENROLL_CAPABILITY,
      env,
      now,
    })
  ) {
    return result(false, ADCS_ENROLL_CAPABILITY_REASON);
  }

  if (
    routing.requiredTargetSelector
  ) {
    const targetSelectors = persistedTextArray(agent.targetSelectors);
    if (!targetSelectors) {
      return result(false, "persisted_capabilities_invalid", false);
    }
    if (!targetSelectors.includes(routing.requiredTargetSelector)) {
      return result(false, "target_selector_unsupported");
    }
  }
  if (
    routing.requiredDnsProvider
  ) {
    const dnsProviders = persistedTextArray(agent.dnsProviders);
    if (!dnsProviders) {
      return result(false, "persisted_capabilities_invalid", false);
    }
    if (!dnsProviders.includes(routing.requiredDnsProvider)) {
      return result(false, "dns_provider_unsupported");
    }
  }
  if (
    routing.requiredCommandProfile
  ) {
    const commandProfiles = persistedTextArray(agent.commandProfiles);
    if (!commandProfiles) {
      return result(false, "persisted_capabilities_invalid", false);
    }
    if (!commandProfiles.includes(routing.requiredCommandProfile)) {
      return result(false, "command_profile_unsupported");
    }
  }

  const agentKind = agent.agentKind === "diagnostic" ? "diagnostic" : "normal";
  if (
    (job.operation === "protocol_smoke" && agentKind !== "diagnostic") ||
    (job.operation !== "protocol_smoke" && agentKind === "diagnostic")
  ) {
    return result(false, "agent_kind_mismatch");
  }
  return result(true, "eligible");
}

/**
 * Same verdict as evaluateAgentJobEligibility, for explanation surfaces. When
 * the only blocker is the AD CS gate, the reason names it; any other blocker
 * is reported instead, so the explanation never hides a second problem.
 */
function explainAgentJobEligibility(args = {}) {
  const evaluation = evaluateAgentJobEligibility(args);
  if (evaluation.reason !== ADCS_ENROLL_CAPABILITY_REASON) return evaluation;
  const withoutGate = evaluateAgentJobEligibility({
    ...args,
    job: { ...args.job, issuerKind: null },
  });
  return withoutGate.eligible ? evaluation : withoutGate;
}

module.exports = {
  ADCS_ENROLL_CAPABILITY,
  ADCS_ENROLL_CAPABILITY_REASON,
  CERTBOT_ACCOUNT_EVIDENCE_CAPABILITY,
  EVIDENCE_CLAIM_BINDING_CAPABILITY,
  TRUST_ANCHOR_DEPLOY_CAPABILITY,
  evaluateAgentJobEligibility,
  explainAgentJobEligibility,
  hasFreshCapability,
  persistedTextArray,
  resolveAgentJobRoutingRequirements,
  wireActionForOperation,
};
