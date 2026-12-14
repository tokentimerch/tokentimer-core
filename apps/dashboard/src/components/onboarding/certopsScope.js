// CertOps progress belongs to one objective (discover, automate, vault, AD CS).
// Without scoping, flags saved for one goal satisfy the steps of another: a
// finished "Discover" run would mark the Automate configuration as reviewed.
//
// The active objective's progress stays flat on `certops`, because the API
// reads its job ids from there. When another objective becomes active, the
// previous one is parked under `byObjective` and restored on the way back.

import { isSupported, windowsDestinationFor } from './certopsMatrix.js';

// Facts about the host or an in-flight token, not about a goal's steps.
const HOST_KEYS = ['infrastructure', 'clusterId', 'tokenCreatedAt'];
const PARKED_KEY = 'byObjective';

function withoutParked(certops) {
  const { [PARKED_KEY]: _parked, ...rest } = certops;
  return rest;
}

/**
 * The CertOps progress that applies to `objective`. Progress saved earlier for
 * this objective is restored from the parked copy; otherwise progress saved for
 * a different objective contributes only host facts, and only those that are
 * still valid for the objective.
 */
export function scopeCertops(certops, objective) {
  const saved = certops || {};
  if (!objective || saved.objective === objective) return saved;
  const kept = {};
  for (const key of HOST_KEYS) {
    if (saved[key] !== undefined) kept[key] = saved[key];
  }
  if (kept.infrastructure && !isSupported(objective, kept.infrastructure)) {
    delete kept.infrastructure;
  }
  const parked = saved[PARKED_KEY]?.[objective];
  if (parked && parked.objective === objective) return { ...kept, ...parked };
  return kept;
}

/**
 * The value to store when `objective` is written to. The previous objective's
 * progress is parked rather than dropped, so switching goals and coming back
 * loses nothing. Old sessions without parked copies behave as before.
 */
export function mergeCertops(certops, objective, patch = {}) {
  const saved = certops || {};
  if (!objective) return { ...saved, ...patch };
  const parked = { ...(saved[PARKED_KEY] || {}) };
  if (saved.objective && saved.objective !== objective) {
    parked[saved.objective] = withoutParked(saved);
  }
  delete parked[objective];
  const next = { ...withoutParked(scopeCertops(saved, objective)), ...patch };
  if (Object.keys(parked).length > 0) next[PARKED_KEY] = parked;
  return next;
}

/** The value to store when the chosen objective changes. */
export function switchObjective(certops, objective) {
  return mergeCertops(certops, objective);
}

// Marks that only mean something for the platform they were made on.
const VARIANT_KEYS = [
  // Paths, reload commands and IIS targets belong to the selected host OS.
  // Keeping them can leave an invisible Linux-only validation error on Windows.
  'reloadService',
  'certPath',
  'directories',
  'acmeClientPath',
  'acmeShellPath',
  'windowsDestination',
  'iisSite',
  'iisPort',
  'iisAddress',
  'sniHost',
  'configReviewed',
  'executionAcknowledged',
  'installerKey',
  'clusterId',
  'tokenCreatedAt',
  'agentLaterAt',
  'chosenAgentId',
  'chosenAgentConfirmed',
  'chosenIssuerId',
  'chosenIssuerConfirmed',
  'chosenDistributionId',
  'chosenDistributionConfirmed',
  'dryRunJobId',
  'dryRunRequestKey',
  'dryRunRequestAgentId',
  'issueJobId',
  'storeIssueJobId',
  'issueAttempt',
  'issueReloadService',
  'issueRequest',
  'adcsStoreRequest',
  'acmeStoreInstalledJobId',
];

const WINDOWS_JOB_KEYS = ['dryRunJobId', 'issueJobId', 'storeIssueJobId'];

export function windowsJobRefs(saved) {
  return Object.fromEntries(
    WINDOWS_JOB_KEYS.filter(key => saved[key]).map(key => [key, saved[key]])
  );
}

export function changesWindowsSetup(
  before,
  infrastructure,
  agentId,
  destination
) {
  return (
    before.infrastructure === 'windows' &&
    (infrastructure !== before.infrastructure ||
      (destination && destination !== windowsDestinationFor(before)) ||
      (agentId !== undefined &&
        (agentId || undefined) !== before.chosenAgentId))
  );
}

/**
 * Save the idempotent request before submission. Keep its fields shallow so an
 * unresolved request can also be parked under another onboarding objective.
 */
export function stashWindowsIssueRequest(body) {
  const { payload, ...job } = body;
  const { target, sans, ...fields } = payload;
  const { binding, ...destination } = target;
  return { ...job, fields, destination, sans, ...(binding ? { binding } : {}) };
}

export function restoreWindowsIssueRequest(saved) {
  if (!saved) return null;
  const { fields, destination, binding, sans, ...job } = saved;
  return {
    ...job,
    payload: {
      ...fields,
      target: { ...destination, ...(binding ? { binding } : {}) },
      sans,
    },
  };
}

export function scopeAcmeStoreIssuance(certops, saved) {
  const issue = certops?.acmeStoreIssuance;
  const job = certops?.issueJob;
  if (
    saved.infrastructure === 'windows' &&
    windowsDestinationFor(saved) === 'store' &&
    saved.issueJobId &&
    saved.issueJobId === job?.id &&
    job.id === issue?.jobId &&
    job.mode === 'real' &&
    job.targetType === 'windows-cert-store' &&
    job.agentId &&
    job.agentId === issue.agentId &&
    (!saved.chosenAgentId || saved.chosenAgentId === issue.agentId) &&
    job.certificateId &&
    job.certificateId === issue.certificateId &&
    issue.enrollmentId
  ) {
    return issue;
  }
  return null;
}

const SETTLED = new Set([
  'succeeded',
  'failed',
  'rejected',
  'cancelled',
  'dry_run_complete',
  'blocked',
]);

export function windowsSetupWorkSettled(saved, certops) {
  if (
    (saved.issueRequest && !saved.issueJobId) ||
    (saved.adcsStoreRequest && !saved.storeIssueJobId) ||
    (saved.dryRunRequestKey && !saved.dryRunJobId)
  ) {
    return false;
  }
  const settled = (id, job) =>
    !id || (job?.id === id && SETTLED.has(job.status));
  const acme = scopeAcmeStoreIssuance(certops, saved);
  const adcs = certops?.adcs?.storeIssuance;
  const acmeSettled =
    acme?.jobId === saved.issueJobId &&
    ((acme?.installed === true && !acme.outcomeUncertain) ||
      acme?.enrollmentState === 'cancelled_no_effect');
  const adcsSettled =
    adcs?.jobId === saved.storeIssueJobId &&
    (adcs?.installed === true ||
      [
        'cancelled',
        'refused',
        'denied',
        'abandoned',
        'expired',
        'rejected_invalid',
        'validation_expired',
      ].includes(adcs?.enrollmentState));
  return (
    settled(saved.dryRunJobId, certops?.dryRun) &&
    (acmeSettled ||
      (settled(saved.issueJobId, certops?.issueJob) &&
        (!saved.issueJobId ||
          certops?.issueJob?.targetType !== 'windows-cert-store' ||
          (!acme && certops?.issueJob?.status !== 'succeeded')))) &&
    (!saved.storeIssueJobId || adcsSettled)
  );
}

/**
 * The value to store when the platform is chosen. Picking another platform
 * drops the previous one's step marks, so none of its steps shows as done for
 * the new one. Picking the same platform again changes nothing.
 *
 * `agentId` is the existing agent the operator opted to reuse for this pick:
 * a string sets it, null clears it, and leaving it out keeps what the same
 * platform already had. A choice never outlives the platform it was made for.
 */
export function chooseInfrastructure(
  certops,
  objective,
  infrastructure,
  agentId,
  { destination, reviewedJobIds = [] } = {}
) {
  const before = scopeCertops(certops, objective);
  const platformChanged = before.infrastructure !== infrastructure;
  const windowsChanged = changesWindowsSetup(
    before,
    infrastructure,
    agentId,
    destination
  );
  const next = mergeCertops(certops, objective, { objective, infrastructure });
  if (platformChanged) for (const key of VARIANT_KEYS) delete next[key];
  if (windowsChanged) {
    const jobs = windowsJobRefs(before);
    if (
      Object.values(jobs).some(id => !reviewedJobIds.includes(id)) ||
      (before.issueRequest && !before.issueJobId) ||
      (before.adcsStoreRequest && !before.storeIssueJobId) ||
      (before.dryRunRequestKey && !before.dryRunJobId)
    ) {
      throw new Error(
        'Review the previous jobs on the destination step before changing this setup.'
      );
    }
    if (Object.keys(jobs).length > 0) {
      next.windowsJobHistory = [
        ...(before.windowsJobHistory || []),
        {
          destination: windowsDestinationFor(before),
          agentId: before.chosenAgentId || null,
          issuerId: before.chosenIssuerId || null,
          ...jobs,
        },
      ];
    }
    for (const key of [
      'chosenAgentConfirmed',
      'chosenIssuerConfirmed',
      'configReviewed',
      'executionAcknowledged',
      'dryRunJobId',
      'dryRunRequestKey',
      'dryRunRequestAgentId',
      'issueJobId',
      'storeIssueJobId',
      'issueReloadService',
      'issueRequest',
      'adcsStoreRequest',
      'acmeStoreInstalledJobId',
    ]) {
      delete next[key];
    }
    // A new pick must get its own idempotency key, including when switching back.
    if (before.issueJobId) next.issueAttempt = (before.issueAttempt || 1) + 1;
  }
  if (infrastructure === 'windows' && destination) {
    next.windowsDestination = destination;
  }
  if (
    agentId !== undefined &&
    (agentId || undefined) !== before.chosenAgentId
  ) {
    // The installer confirmation was about the previous agent.
    delete next.installerKey;
    delete next.chosenAgentConfirmed;
    delete next.storeIssueJobId;
  }
  if (agentId) next.chosenAgentId = agentId;
  else if (agentId === null) delete next.chosenAgentId;
  return next;
}

/**
 * The value to store when the operator ticks "My Microsoft CA issuer is
 * already set up" and picks an issuer (a string), or unticks it (null).
 * Picking another issuer drops the confirmation that was about the previous
 * one; Continue on the step confirms the new choice.
 */
export function chooseIssuer(certops, objective, issuerId) {
  const before = scopeCertops(certops, objective);
  const next = mergeCertops(certops, objective, { objective });
  if ((issuerId || undefined) !== before.chosenIssuerId) {
    if (before.storeIssueJobId || before.adcsStoreRequest) {
      throw new Error(
        'Review the previous Windows Store request before changing issuers.'
      );
    }
    delete next.chosenIssuerConfirmed;
    delete next.storeIssueJobId;
  }
  if (issuerId) next.chosenIssuerId = issuerId;
  else delete next.chosenIssuerId;
  return next;
}

/**
 * The value to store when the operator ticks "My Vault distribution is already
 * set up" and picks a group (a string), or unticks it (null). Picking another
 * group drops the confirmation that was about the previous one; Continue on
 * the step confirms the new choice.
 */
export function chooseDistribution(certops, objective, distributionId) {
  const before = scopeCertops(certops, objective);
  const next = mergeCertops(certops, objective, { objective });
  if ((distributionId || undefined) !== before.chosenDistributionId) {
    delete next.chosenDistributionConfirmed;
  }
  if (distributionId) next.chosenDistributionId = distributionId;
  else delete next.chosenDistributionId;
  return next;
}
