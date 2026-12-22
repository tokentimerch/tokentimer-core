import { formatDateTime } from './certopsJobsFormat.js';

// RFC 5280 CRLReason codes accepted by the request endpoint.
export const ISSUER_REVOCATION_REASONS = [
  { value: 0, label: 'Unspecified' },
  { value: 1, label: 'Key compromise' },
  { value: 3, label: 'Affiliation changed' },
  { value: 4, label: 'Superseded' },
  { value: 5, label: 'Cessation of operation' },
];

// Stage wording lives here so that `accepted` can never read as revoked.

const REQUEST_STATE_TEXT = {
  waiting: 'Waiting for the agent to send it',
  in_progress: 'The agent is processing it',
  done: 'Processed by the agent',
  cleared: 'Cleared: it must be reviewed and confirmed again',
  cancelled: 'Cancelled',
};

const APPROVAL_STATE_TEXT = {
  not_required: 'Not required',
  pending: 'Waiting for another person to approve',
  not_given: 'Not given before the request ended',
  approved: 'Approved',
  cleared: 'Cleared: it must be reviewed and confirmed again',
  rejected: 'Rejected',
};

const CA_RESPONSE_TEXT = {
  none: 'No response yet',
  accepted:
    'The CA accepted the request. This is not a revocation yet: TokenTimer is verifying the published status.',
  rejected: 'The CA rejected the request. A new request can be made.',
  no_reply:
    'No reply was recorded. The request may have reached the CA. TokenTimer never sends it again by itself; it checks the published status.',
  not_sent: 'The request was not sent. A new request can be made.',
};

const CONFIRMATION_TEXT = {
  not_started: 'Not confirmed. Checking has not started.',
  checking: 'Not confirmed yet. Checking the published CA status.',
  confirmed: 'Revocation confirmed by the published CA status.',
  deadline_passed:
    'Not confirmed. The checking period ended. Ask the CA for the status. If the certificate is not revoked, revoke it directly with the CA. A manual check is still possible.',
};

const VERDICT_TEXT = {
  revoked: 'Published status: revoked',
  good: 'Published status: not revoked yet. Checking continues.',
  issuer_revoked:
    'The issuer is revoked. This concerns the issuer, not this certificate.',
  unknown: 'The status could not be determined.',
  not_configured: 'Status checking is not configured on the agent.',
  disabled: 'Status checking is disabled on the agent.',
};

export const CLEARED_FALLBACK_TEXT =
  'The approval setting or a permission changed. The requester must review and confirm this revocation again.';

export function requestStageText(state) {
  return REQUEST_STATE_TEXT[state] || 'Status unknown';
}

export function approvalStageText(state) {
  return APPROVAL_STATE_TEXT[state] || 'Status unknown';
}

export function caResponseText(state) {
  return CA_RESPONSE_TEXT[state] || 'Status unknown';
}

export function confirmationText(state) {
  return CONFIRMATION_TEXT[state] || 'Status unknown';
}

export function verdictText(verdict) {
  return VERDICT_TEXT[verdict] || 'Unknown published status';
}

/** Short fingerprint prefix for titles. The full value is always shown as well. */
export function shortFingerprint(value) {
  return typeof value === 'string' && value ? value.slice(0, 12) : '--';
}

export function formatWhen(value) {
  return formatDateTime(value);
}

/** Refresh interval: short while an agent works, longer between scheduled checks, 0 when settled. */
export function revocationPollMs(requests) {
  const items = Array.isArray(requests) ? requests : [];
  if (
    items.some(
      item =>
        item?.request?.state === 'waiting' ||
        item?.request?.state === 'in_progress' ||
        item?.confirmation?.checkInProgress === true
    )
  )
    return 15000;
  return items.some(
    item =>
      item?.confirmation?.state === 'checking' ||
      (item?.confirmation?.state === 'not_started' &&
        item?.caResponse?.state === 'no_reply')
  )
    ? 60000
    : 0;
}

/** Origin only: the directory path and account reference are not shown. */
export function directoryOriginOf(value) {
  if (!value) return '';
  try {
    return new URL(value).origin;
  } catch {
    return '';
  }
}

export function reasonLabel(code) {
  return (
    ISSUER_REVOCATION_REASONS.find(option => option.value === code)?.label ||
    'Unspecified'
  );
}
