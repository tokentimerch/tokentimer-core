"use strict";

const { addAbortListener } = require("node:events");
const { containsPrivateKeyMaterial, redactGenericSecrets } = require("../evidence");
const {
  VALIDATE_DEPLOYMENT_DESTINATION,
  EXECUTE_DEPLOYMENT_DESTINATION,
  OBSERVE_DEPLOYMENT_DESTINATION,
  bindDeploymentDestinationExecutionReceipt,
  createDeploymentDestinationExecutionIntent,
  hashDeploymentDestinationObservation,
  hashDeploymentDestinationValidation,
  hasMatchingDeploymentDestinationReceipt,
  hasMatchingDeploymentDestinationOperation,
} = require("../../vendor/contracts/deployment-destination.cjs");
const {
  validateJob,
  validateObservation,
  validateHistoricalObservation,
} = require("../../vendor/contracts/deployment-destination-validator.generated.js");

const { canonicalizeJobPayload } = require("../../vendor/contracts/canonical-json.cjs");
const {
  createInstalledWindowsApplianceLedger,
  createWindowsApplianceLedger,
  hasProtectedDeploymentDestinationState,
  holdDestinationOwnership,
  rememberOwnerObservation,
  hasDestinationOwnership,
  persistDestinationExecutionIntent,
  readDestinationExecutionIntent,
} = require("./ownership");

// On Windows, each protected file check starts PowerShell. A validation needs
// about twenty of them, which takes more than 30 seconds on a slow host.
const PREFLIGHT_TIMEOUT_MS = process.platform === "win32" ? 150_000 : 30_000;
const MAX_TIMER_MS = 2 ** 31 - 1;
const READ_LEASE_REUSE_MS = 1000;

// Read-only adapter checks may share a recent controller confirmation. The
// runner still requests fresh authority at preflight boundaries. A lost
// refresh stays closed for the rest of this attempt.
function createReadLeaseChecks(signal, renewLease, clockOffsetMs) {
  let pending;
  let confirmedAt = -Infinity;
  let confirmedExpiry = 0;
  let lost = false;

  function assertCurrent() {
    signal.throwIfAborted();
    if (lost || confirmedExpiry <= Date.now() + (clockOffsetMs ?? 0)) {
      throw new Error("destination_job_lease_unavailable");
    }
  }

  async function refresh() {
    signal.throwIfAborted();
    if (lost) throw new Error("destination_job_lease_unavailable");
    if (!pending) {
      const startedAt = performance.now();
      pending = Promise.resolve().then(renewLease).then((expiry) => {
        if (!Number.isFinite(expiry)) throw new Error("destination_job_lease_unavailable");
        confirmedExpiry = expiry;
        confirmedAt = startedAt;
      }).catch((error) => {
        lost = true;
        throw error;
      }).finally(() => { pending = undefined; });
    }
    await pending;
    assertCurrent();
  }

  async function check() {
    if (pending || performance.now() - confirmedAt >= READ_LEASE_REUSE_MS ||
        confirmedExpiry <= Date.now() + (clockOffsetMs ?? 0)) await refresh();
    else assertCurrent();
  }

  return { assertCurrent, check, refresh };
}

function registerDeploymentDestinations(adapters, { windowsLedger } = {}) {
  const validators = new Map();
  const executionPreparers = new Map();
  const observers = new Map();
  for (const adapter of adapters) {
    const {
      version, destinationKind, validate, authorizeExecution, prepareExecution, execute, authorizeObservation, observe,
    } = adapter;
    if (version !== 1 || typeof destinationKind !== "string" ||
        !/^[a-z][a-z0-9-]{0,63}$/.test(destinationKind) ||
        typeof validate !== "function" || validators.has(destinationKind)) {
      throw new Error("Invalid deployment destination adapter registration");
    }
    validators.set(destinationKind, validate);
    if (authorizeExecution !== undefined || prepareExecution !== undefined || execute !== undefined) {
      if (typeof authorizeExecution !== "function" || typeof prepareExecution !== "function" ||
          (execute !== undefined && typeof execute !== "function")) {
        throw new Error("Deployment destination execution preparation requires local authorization");
      }
      executionPreparers.set(destinationKind, Object.freeze({ authorizeExecution, prepareExecution, execute }));
    }
    if (authorizeObservation !== undefined || observe !== undefined) {
      if (typeof authorizeObservation !== "function" || typeof observe !== "function") {
        throw new Error("Deployment destination observation requires independent local authorization");
      }
      observers.set(destinationKind, Object.freeze({ authorizeObservation, observe }));
    }
  }
  return Object.freeze({
    hasValidators: validators.size > 0,
    hasWriters: (process.platform === "linux" || (process.platform === "win32" && windowsLedger !== undefined)) &&
      [...executionPreparers.values()].some(({ execute }) => typeof execute === "function"),
    hasObservers: observers.size > 0,
    hasProtectedState: (stateDir) => hasProtectedDeploymentDestinationState(stateDir, windowsLedger),
    windowsLedger,
    resolveValidator: (kind) => validators.get(kind),
    resolveExecutionPreparer: (kind) => executionPreparers.get(kind),
    resolveObserver: (kind) => observers.get(kind),
  });
}

function waitForDestinationWork(work, signal) {
  signal.throwIfAborted();
  let listener;
  const cancelled = new Promise((_resolve, reject) => {
    listener = addAbortListener(signal, () => reject(signal.reason));
  });
  return Promise.race([Promise.resolve().then(work), cancelled])
    .finally(() => listener[Symbol.dispose]());
}

function isDeploymentDestinationValidationJob(job) {
  return job?.action === VALIDATE_DEPLOYMENT_DESTINATION &&
    validateJob(job) && job.claimId === job.attemptId;
}

function isDeploymentDestinationExecutionJob(job) {
  return job?.action === EXECUTE_DEPLOYMENT_DESTINATION &&
    validateJob(job) && job.claimId === job.attemptId && hasMatchingDeploymentDestinationReceipt(job) &&
    (!Object.hasOwn(job, "deploymentDestinationOperation") || hasMatchingDeploymentDestinationOperation(job));
}

function isDeploymentDestinationObservationJob(job) {
  if (job?.action !== OBSERVE_DEPLOYMENT_DESTINATION || !validateJob(job) || job.claimId !== job.attemptId) return false;
  const { ownerJobId, ownerClaimId, validationJobId } = job.deploymentDestinationObservation;
  return ownerJobId !== job.jobId && ownerClaimId !== job.claimId &&
    validationJobId !== job.jobId && validationJobId !== ownerJobId;
}

function publicFactsAreSecretFree(facts) {
  return !containsPrivateKeyMaterial(facts) &&
    JSON.stringify(redactGenericSecrets(facts)) === JSON.stringify(facts);
}

function clonePublicFacts(observed, validate) {
  const facts = structuredClone(observed);
  if (!validate(facts) || !publicFactsAreSecretFree(facts)) return null;
  return facts;
}

function destinationScope(job) {
  return Object.freeze({
    ...job.deploymentDestination,
    workspaceId: job.workspaceId,
    agentId: job.agentId,
  });
}

function destinationLifetime(job, signal, clockOffsetMs, timeoutMs = PREFLIGHT_TIMEOUT_MS) {
  const remaining = Math.floor(Date.parse(job.expiresAt) - (Date.now() + (clockOffsetMs ?? 0)));
  if (!(remaining > 0)) return null;

  const timeout = AbortSignal.timeout(Math.min(remaining, timeoutMs));
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

async function validateDeploymentDestination({ job, jobId, claimId, attemptId, registry, signal, checkLease, clockOffsetMs }) {
  if (!isDeploymentDestinationValidationJob(job) || job.jobId !== jobId ||
      job.claimId !== claimId || job.attemptId !== attemptId) {
    return { status: "blocked", errorMessage: "destination_validation_scope_invalid" };
  }

  const validate = registry?.resolveValidator(job.deploymentDestination.destinationKind);
  if (!validate) return { status: "blocked", errorMessage: "destination_adapter_unavailable" };

  const validationSignal = destinationLifetime(job, signal, clockOffsetMs);
  if (!validationSignal) return { status: "blocked", errorMessage: "destination_validation_expired" };
  const scope = destinationScope(job);

  const lease = createReadLeaseChecks(validationSignal, checkLease, clockOffsetMs);

  try {
    const receipt = await waitForDestinationWork(async () => {
      await lease.refresh();
      const observed = await validate({ scope, jobId, signal: validationSignal, checkLease: lease.check });
      const validation = clonePublicFacts(observed, validateObservation);
      if (!validation) return null;
      await lease.refresh();
      return {
        version: 1,
        validation,
        bindingSha256: hashDeploymentDestinationValidation(job, validation),
      };
    }, validationSignal);
    if (!receipt) return { status: "blocked", errorMessage: "destination_validation_evidence_invalid" };
    return { status: "succeeded", deploymentDestinationValidation: receipt };
  } catch {
    return {
      status: "blocked",
      errorMessage: validationSignal.aborted ? "destination_validation_aborted" : "destination_validation_failed",
    };
  }
}

async function prepareDestinationExecution({ adapter, job, jobId, signal, lease }) {
  const { validationJobId, validationClaimId, receipt } = job.deploymentDestinationExecution;
  const validation = clonePublicFacts(receipt.validation, validateObservation);
  if (!validation) return { blocked: "destination_execution_evidence_invalid" };
  Object.freeze(validation.affectedServiceRefs);
  Object.freeze(validation.permittedEffects);
  const request = Object.freeze({
    scope: destinationScope(job), jobId, validationJobId, validationClaimId,
    validation: Object.freeze(validation), signal, checkLease: lease.check,
  });
  await lease.refresh();
  if (await adapter.authorizeExecution(request) !== true) {
    return { blocked: "destination_execution_local_authorization_required" };
  }
  await lease.refresh();
  const prepared = await adapter.prepareExecution(request);
  const observed = clonePublicFacts(prepared?.validation, validateObservation);
  if (!observed || canonicalizeJobPayload(observed) !== canonicalizeJobPayload(validation)) {
    return { blocked: "destination_execution_validation_changed" };
  }
  const operation = job.deploymentDestinationOperation;
  if (operation && prepared?.mutationDomainSha256 !== operation.mutationDomainSha256) {
    return { blocked: "destination_execution_ownership_domain_mismatch" };
  }
  await lease.refresh();
  return { request, prepared };
}

function blockedExecution(errorMessage) {
  return { status: "blocked", errorMessage };
}

async function executeOwnedDestination({
  job, jobId, stateDir, windowsLedger, adapter, prepared, request, operation, intent, lease, markMutation, clockOffsetMs,
}) {
  const ownership = { stateDir, windowsLedger, workspaceId: job.workspaceId, observation: { ...operation, ownerJobId: jobId } };
  const expiresAt = Date.parse(job.expiresAt);
  const effects = new Set();
  let acceptingEffects = true;
  let effectPending = false;
  let effectFailed = false;

  function confirmCurrentIntent() {
    lease.assertCurrent();
    if (!hasDestinationOwnership(ownership)) throw new Error("destination_execution_ownership_unavailable");
    const recorded = readDestinationExecutionIntent(stateDir, intent, windowsLedger);
    if (!recorded) throw new Error("destination_execution_intent_unavailable");
    lease.assertCurrent();
    if (expiresAt <= Date.now() + (clockOffsetMs ?? 0)) throw new Error("destination_execution_expired");
    return recorded;
  }

  async function refreshAuthority() {
    await lease.refresh();
    if (await adapter.authorizeExecution(request) !== true) {
      throw new Error("destination_execution_local_authorization_required");
    }
  }

  async function executeEffect(effect, dispatch, recheck) {
    if (!acceptingEffects || effectPending || effectFailed ||
        !request.validation.permittedEffects.includes(effect) || effects.has(effect) ||
        typeof dispatch !== "function" || (recheck !== undefined && typeof recheck !== "function")) {
      effectFailed = true;
      throw new Error("destination_execution_effect_refused");
    }
    effectPending = true;
    try {
      await refreshAuthority();
      if (!acceptingEffects || effectFailed) throw new Error("destination_execution_effect_refused");
      // Re-observe vendor state after the controller/local authorization waits.
      // The trusted recheck is read-only and must never send the effect.
      if (recheck) await recheck();
      if (!acceptingEffects || effectFailed) throw new Error("destination_execution_effect_refused");
      confirmCurrentIntent();
      if (effects.size === 0) {
        const marked = markMutation("deployment-destination");
        if (marked && typeof marked.then === "function") {
          void Promise.resolve(marked).catch(() => {});
          throw new Error("destination_execution_intent_unavailable");
        }
        confirmCurrentIntent();
      }
      effects.add(effect);
      // The trusted adapter initiates one external effect in dispatch. No
      // awaited work separates the protected state recheck from invocation.
      return await dispatch();
    } catch (error) {
      effectFailed = true;
      throw error;
    } finally {
      effectPending = false;
    }
  }

  function runEffect(effect, dispatch, recheck) {
    const pending = executeEffect(effect, dispatch, recheck);
    // Close a late gate even when an adapter neglects to await it.
    void pending.catch(() => {});
    return pending;
  }

  function unknownResult() {
    const recorded = readDestinationExecutionIntent(stateDir, intent, windowsLedger);
    const receipt = recorded && bindDeploymentDestinationExecutionReceipt(job, recorded, { state: "unknown" });
    // The protocol refuses an error message next to an execution receipt. The
    // receipt already states that the outcome is unknown.
    return receipt
      ? { status: "orphaned_unknown_effect", errorMessage: null, deploymentDestinationExecutionReceipt: receipt }
      : { status: "orphaned_unknown_effect", errorMessage: "destination_execution_unknown_effect" };
  }

  try {
    return await waitForDestinationWork(async () => {
      await refreshAuthority();
      confirmCurrentIntent();
      const outcome = await adapter.execute(Object.freeze({ ...request, operation, intent, runEffect }), prepared);
      acceptingEffects = false;
      if (effects.size === 0) return blockedExecution("destination_execution_no_effect");
      if (!effectFailed && !effectPending && outcome?.state === "confirmed") {
        await refreshAuthority();
        const recorded = confirmCurrentIntent();
        const receipt = bindDeploymentDestinationExecutionReceipt(job, recorded, outcome);
        if (receipt && publicFactsAreSecretFree(receipt)) {
          return { status: "succeeded", deploymentDestinationExecutionReceipt: receipt };
        }
      }
      return unknownResult();
    }, request.signal);
  } catch {
    if (effects.size > 0) return unknownResult();
    return blockedExecution(request.signal.aborted
      ? "destination_execution_aborted" : "destination_execution_failed_before_effect");
  } finally {
    acceptingEffects = false;
  }
}

async function preflightDeploymentDestinationExecution({
  job, jobId, claimId, attemptId, registry, signal, checkLease, clockOffsetMs, dryRun, stateDir, markMutation,
}) {
  if (!isDeploymentDestinationExecutionJob(job) || job.jobId !== jobId ||
      job.claimId !== claimId || job.attemptId !== attemptId) {
    return blockedExecution("destination_execution_scope_invalid");
  }
  if (dryRun !== false) return blockedExecution("destination_execution_local_dry_run");

  const adapter = registry?.resolveExecutionPreparer(job.deploymentDestination.destinationKind);
  if (!adapter) return blockedExecution("destination_execution_adapter_unavailable");
  const intent = adapter.execute && createDeploymentDestinationExecutionIntent(job);
  if (adapter.execute && (!intent || typeof markMutation !== "function" ||
      (process.platform !== "linux" && registry.hasProtectedState(stateDir) !== true))) {
    return blockedExecution("destination_execution_protection_unavailable");
  }
  const executionSignal = destinationLifetime(
    job, signal, clockOffsetMs, adapter.execute ? MAX_TIMER_MS : PREFLIGHT_TIMEOUT_MS,
  );
  if (!executionSignal) return blockedExecution("destination_execution_expired");

  const lease = createReadLeaseChecks(executionSignal, checkLease, clockOffsetMs);
  let ownershipAttempted = false;
  try {
    const preflightSignal = adapter.execute ? destinationLifetime(job, executionSignal, clockOffsetMs) : executionSignal;
    if (!preflightSignal) return blockedExecution("destination_execution_expired");
    const preflightLease = adapter.execute ? createReadLeaseChecks(preflightSignal, checkLease, clockOffsetMs) : lease;
    const preparation = await waitForDestinationWork(
      () => prepareDestinationExecution({ adapter, job, jobId, signal: preflightSignal, lease: preflightLease }),
      preflightSignal,
    );
    if (preparation.blocked) return blockedExecution(preparation.blocked);
    const operation = job.deploymentDestinationOperation && Object.freeze({ ...job.deploymentDestinationOperation });
    if (!operation) return blockedExecution("destination_execution_protection_unavailable");
    preflightLease.assertCurrent();
    if (adapter.execute) await waitForDestinationWork(() => lease.refresh(), executionSignal);
    let held;
    ownershipAttempted = true;
    try {
      held = holdDestinationOwnership({ stateDir, job, windowsLedger: registry.windowsLedger, workspaceId: job.workspaceId, jobId, operation });
    } catch {
      return blockedExecution("destination_execution_ownership_unavailable");
    }
    if (!held) return blockedExecution("destination_execution_ownership_conflict");
    if (!adapter.execute) return blockedExecution("destination_execution_ownership_held");
    try {
      if (!persistDestinationExecutionIntent(stateDir, intent, registry.windowsLedger)) {
        return blockedExecution("destination_execution_intent_unavailable");
      }
    } catch {
      return blockedExecution("destination_execution_intent_unavailable");
    }
    const request = Object.freeze({ ...preparation.request, signal: executionSignal, checkLease: lease.check });
    return await executeOwnedDestination({
      job, jobId, stateDir, windowsLedger: registry.windowsLedger, adapter, prepared: preparation.prepared, request,
      operation, intent: Object.freeze(intent), lease, markMutation, clockOffsetMs,
    });
  } catch {
    // The control plane may cancel its reservation only when this agent never
    // tried to take the local hold. Keep that case distinguishable.
    if (!ownershipAttempted) {
      return blockedExecution(executionSignal.aborted
        ? "destination_execution_preflight_aborted" : "destination_execution_preflight_failed");
    }
    return blockedExecution(executionSignal.aborted ? "destination_execution_aborted" : "destination_execution_failed");
  }
}

async function observeDeploymentDestination({
  job, jobId, claimId, attemptId, registry, signal, checkLease, clockOffsetMs, stateDir,
}) {
  if (!isDeploymentDestinationObservationJob(job) || job.jobId !== jobId ||
      job.claimId !== claimId || job.attemptId !== attemptId) {
    return { status: "blocked", errorMessage: "destination_observation_scope_invalid" };
  }

  const history = job.deploymentDestinationObservation;
  const adapter = registry?.resolveObserver(history.destinationKind);
  if (!adapter) return { status: "blocked", errorMessage: "destination_observation_adapter_unavailable" };

  const observationSignal = destinationLifetime(job, signal, clockOffsetMs);
  if (!observationSignal) return { status: "blocked", errorMessage: "destination_observation_expired" };

  const lease = createReadLeaseChecks(observationSignal, checkLease, clockOffsetMs);
  const scope = Object.freeze({ ...history, workspaceId: job.workspaceId, agentId: job.agentId });
  const request = Object.freeze({ scope, jobId, signal: observationSignal, checkLease: lease.check });
  // The authorizer resolves the writer domain from current local policy; it
  // cannot inadvertently copy the dispatched digest from this request.
  const { mutationDomainSha256, ...locator } = scope;
  const authorityRequest = Object.freeze({ ...request, scope: Object.freeze(locator) });
  const ownership = { stateDir, windowsLedger: registry.windowsLedger, workspaceId: job.workspaceId, observation: history };

  const blockedOwnership = { status: "blocked", errorMessage: "destination_observation_ownership_unavailable" };
  const blockedAuthority = { status: "blocked", errorMessage: "destination_observation_local_authorization_required" };

  try {
    return await waitForDestinationWork(async () => {
      if (!hasDestinationOwnership(ownership)) return blockedOwnership;
      await lease.refresh();
      if (await adapter.authorizeObservation(authorityRequest) !== mutationDomainSha256) return blockedAuthority;
      await lease.refresh();
      if (!hasDestinationOwnership(ownership)) return blockedOwnership;

      const observation = clonePublicFacts(await adapter.observe(request), validateHistoricalObservation);
      if (!observation) return { status: "blocked", errorMessage: "destination_observation_evidence_invalid" };

      await lease.refresh();
      if (await adapter.authorizeObservation(authorityRequest) !== mutationDomainSha256) return blockedAuthority;
      await lease.refresh();
      if (!hasDestinationOwnership(ownership)) return blockedOwnership;

      rememberOwnerObservation(stateDir, job, observation, registry.windowsLedger);
      if (!hasDestinationOwnership(ownership)) return blockedOwnership;
      return {
        status: "succeeded",
        deploymentDestinationObservationReceipt: {
          version: 1,
          observation,
          bindingSha256: hashDeploymentDestinationObservation(job, observation),
        },
      };
    }, observationSignal);
  } catch {
    return {
      status: "blocked",
      errorMessage: observationSignal.aborted ? "destination_observation_aborted" : "destination_observation_failed",
    };
  }
}

module.exports = {
  createInstalledWindowsApplianceLedger,
  createWindowsApplianceLedger,
  hasProtectedDeploymentDestinationState,
  isDeploymentDestinationObservationJob,
  observeDeploymentDestination,
  isDeploymentDestinationValidationJob,
  isDeploymentDestinationExecutionJob,
  preflightDeploymentDestinationExecution,
  registerDeploymentDestinations,
  validateDeploymentDestination,
};
