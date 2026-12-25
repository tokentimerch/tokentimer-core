// The guide asks for one certificate at a time. Confirming the configuration
// page with other values means another certificate, so what was requested for
// the previous one must not finish the steps of this one.

import { windowsDestinationFor } from './certopsMatrix.js';
import { windowsJobRefs, windowsSetupWorkSettled } from './certopsScope.js';

// What a certificate request was sent for.
const REQUEST_KEYS = [
  'names',
  'zone',
  'dnsProvider',
  'caEndpoint',
  'certPath',
  'reloadService',
  'iisSite',
  'iisPort',
  'iisAddress',
  'sniHost',
  'caHost',
  'caName',
  'template',
];

// The goals that request a certificate, with the key of their request.
const REQUEST_JOB = { automate: 'issueJobId', adcs: 'storeIssueJobId' };

const asRequested = (key, value) =>
  key === 'names'
    ? String(value)
        .toLowerCase()
        .split(/[\s,]+/)
        .filter(Boolean)
        .join()
    : String(value ?? '').trim();

/**
 * What the values of the configuration page mean for the certificate this
 * guide already requested: '' when it is the same one, nothing was requested
 * or Windows work is still open (it is reviewed in Jobs first), 'unfinished'
 * when that request did not succeed, and 'finished' when it did or when its
 * state is unknown.
 * @param {object} saved the progress before this page was confirmed
 * @param {object} values the values of the page
 * @param {object|null} certops the certificate part of the summary
 */
export function replacedOrder(saved, values, certops) {
  const jobId = saved[REQUEST_JOB[saved.objective]];
  const replaced =
    Boolean(jobId) &&
    REQUEST_KEYS.some(
      key =>
        key in values &&
        saved[key] !== undefined &&
        asRequested(key, saved[key]) !== asRequested(key, values[key])
    );
  if (!replaced) return '';
  if (
    saved.infrastructure === 'windows' &&
    !windowsSetupWorkSettled(saved, certops)
  ) {
    return '';
  }
  if (saved.objective === 'adcs') {
    const issue = certops?.adcs?.storeIssuance;
    return issue?.jobId === jobId && issue.installed !== true
      ? 'unfinished'
      : 'finished';
  }
  const job = certops?.issueJob;
  return job?.id === jobId && job.status !== 'succeeded'
    ? 'unfinished'
    : 'finished';
}

/**
 * The changes to save when the operator confirms the configuration page. The
 * request for another certificate no longer counts, and the next one gets a
 * new number. After a finished one, the new config.json has to pass the test
 * again too.
 */
export function confirmConfig(saved, values, certops) {
  const patch = { ...values, configReviewed: true };
  const replaced = replacedOrder(saved, values, certops);
  if (!replaced) return patch;
  patch[REQUEST_JOB[saved.objective]] = null;
  patch.issueReloadService = null;
  patch.issueAttempt = (saved.issueAttempt || 1) + 1;
  if (saved.infrastructure === 'windows') {
    patch.windowsJobHistory = [
      ...(saved.windowsJobHistory || []),
      {
        destination: windowsDestinationFor(saved),
        agentId: saved.chosenAgentId || null,
        issuerId: saved.chosenIssuerId || null,
        ...windowsJobRefs(saved),
      },
    ];
  }
  if (replaced === 'unfinished') return patch;
  return {
    ...patch,
    executionAcknowledged: false,
    dryRunJobId: null,
    dryRunRequestKey: null,
    dryRunRequestAgentId: null,
  };
}
