/** Shared formatting helpers for CertOps job / evidence timeline UI. */

const JOB_STATUS_SCHEMES = {
  pending_approval: 'purple',
  approved: 'gray',
  rejected: 'red',
  pending: 'gray',
  claimed: 'blue',
  running: 'blue',
  succeeded: 'green',
  failed: 'red',
  orphaned_unknown_effect: 'red',
  blocked: 'orange',
  cancelled: 'gray',
  dry_run_complete: 'green',
  awaiting_issuer: 'orange',
};

const JOB_STATUS_LABELS = {
  pending_approval: 'Pending approval',
  approved: 'Approved',
  rejected: 'Rejected',
  pending: 'Pending',
  claimed: 'Claimed',
  running: 'Running',
  succeeded: 'Succeeded',
  failed: 'Failed',
  orphaned_unknown_effect: 'Needs reconciliation',
  blocked: 'Blocked',
  cancelled: 'Cancelled',
  dry_run_complete: 'Dry-run complete',
  awaiting_issuer: 'Awaiting issuer',
};

const JOB_OPERATION_LABELS = {
  issue: 'Issue (new certificate)',
  renew: 'Renew',
  deploy: 'Deploy',
  reload: 'Reload',
  revoke: 'Revoke',
  'revoke-from-issuer': 'Request CA revocation',
  'verify-issuer-revocation': 'Check CA revocation status',
  noop: 'No-op',
  protocol_smoke: 'Protocol smoke',
  'distribute-trust': 'Distribute trust',
  'revoke-trust': 'Revoke trust',
  'continue-enrollment': 'Continue enrollment',
  'adcs-preflight': 'AD CS preflight',
  'adcs-installation-proof': 'Verify AD CS installation',
  'reconcile-from-store': 'Read-only deployment reconciliation',
  'validate-deployment-destination': 'Validate appliance destination',
  'execute-deployment-destination': 'Distribute certificate to appliance',
  'observe-deployment-destination': 'Observe appliance destination',
};

const EVENT_TYPE_LABELS = {
  'alert.requested': 'Alert requested',
  'alert.queued': 'Alert queued',
  'alert.skipped': 'Alert skipped',
  'alert.failed': 'Alert processing failed',
  'alert.delivery': 'Alert delivery attempt',
  'alert.state': 'Alert queue state',
  'job.created': 'Job created',
  'job.accepted': 'Job accepted',
  'job.started': 'Job started',
  'job.progress': 'Job progress',
  'job.completed': 'Job completed',
  'job.failed': 'Job failed',
  'job.rejected': 'Job rejected',
  'job.cancelled': 'Job cancelled',
  'job.status_updated': 'Status updated',
  'evidence.attached': 'Evidence attached',
  'approval.granted': 'Approval granted',
  'approval.rejected': 'Approval rejected',
  'approval.invalidated': 'Approval invalidated',
};

const EVIDENCE_TYPE_LABELS = {
  'certificate.observed': 'Certificate observed',
  'deployment.checked': 'Deployment checked',
  'deployment.updated': 'Deployment updated',
  'validation.passed': 'Validation passed',
  'validation.failed': 'Validation failed',
  'policy.checked': 'Policy checked',
  'adcs-template-verdict': 'AD CS template verdict',
  'adcs-submitted': 'AD CS submitted',
  'adcs-pending': 'AD CS pending',
  'adcs-issued': 'AD CS issued',
  'adcs-denied': 'AD CS denied',
  'adcs-uncertain': 'AD CS uncertain',
  'adcs-validation-deferred': 'AD CS validation deferred',
  'adcs-rejected-invalid': 'AD CS rejected',
};

const EVIDENCE_TYPE_SCHEMES = {
  'certificate.observed': 'blue',
  'deployment.checked': 'blue',
  'deployment.updated': 'blue',
  'validation.passed': 'green',
  'validation.failed': 'red',
  'policy.checked': 'gray',
  'adcs-template-verdict': 'gray',
  'adcs-submitted': 'blue',
  'adcs-pending': 'blue',
  'adcs-issued': 'green',
  'adcs-denied': 'red',
  'adcs-uncertain': 'gray',
  'adcs-validation-deferred': 'gray',
  'adcs-rejected-invalid': 'red',
};

const SUBJECT_TYPE_LABELS = {
  managed_certificate: 'Managed certificate',
  certificate_instance: 'Certificate instance',
  certificate_target: 'Certificate target',
  token: 'Token',
  domain: 'Domain',
  endpoint: 'Endpoint',
  external: 'External',
  trust_anchor: 'Trust anchor',
};

const REDACTED_LITERAL = '[REDACTED]';
const REDACTION_SCAN_MAX_DEPTH = 6;

export function jobStatusScheme(status) {
  return JOB_STATUS_SCHEMES[String(status || '').toLowerCase()] || 'gray';
}

export function jobStatusLabel(status) {
  const key = String(status || '').toLowerCase();
  return JOB_STATUS_LABELS[key] || (status ? String(status) : 'Unknown');
}

export function jobOperationLabel(operation) {
  const key = String(operation || '').toLowerCase();
  return (
    JOB_OPERATION_LABELS[key] || (operation ? String(operation) : 'Unknown')
  );
}

/** Advisory line for a job needing manual reconciliation; reason is optional. */
export function reconciliationAdvisoryText(reason) {
  if (reason === 'operator_cancelled_after_execution_started') {
    return 'TokenTimer stopped coordinating this job. Verify the host before retrying.';
  }
  if (reason === 'certificate_retirement_overlapped_execution') {
    return 'Certificate retirement overlapped this operation. Verify what is installed and remove or replace retired certificates where needed.';
  }
  if (reason === 'installation_verified_iis_reconciliation_required') {
    return 'The certificate and key are verified in the Windows store. Check the dependent IIS bindings and the certificate each listener serves.';
  }
  const suffix = reason ? ` (reason: ${reason})` : '';
  return `This job's side effects could not be confirmed and need manual review${suffix}.`;
}

const PENDING_REASON_LABELS = {
  iis_store_ownership_changed: 'Cancel queued IIS enrollment',
  operation_unsupported: 'Agent cannot run this job',
  agent_retired: 'Agent retired',
  compatibility_blocked: 'Agent incompatible',
  trust_anchor_deploy_capability_unavailable: 'No trust-anchor support',
  adcs_enroll_capability_unavailable: 'No AD CS support',
  acme_http01_capability_unavailable: 'No HTTP-01 webroot',
  agent_offline: 'Agent offline',
  assigned_agent_missing: 'Assigned agent gone',
  awaiting_claim: 'Waiting for an agent',
  awaiting_progress: 'Waiting for progress',
  target_selector_unsupported: 'Agent does not declare this name',
  issuer_revocation_confirmation_required: 'Confirmation cleared',
};

const STALE_REASON_LABELS = {
  reconciliation_stale_no_job: 'No job to track',
  reconciliation_stale_job_pending_approval: 'Waiting on approval',
  reconciliation_stale_job_approved: 'Never claimed after approval',
  reconciliation_stale_job_pending: 'Claim timed out',
  reconciliation_stale_job_claimed: 'Claimed, never started',
  reconciliation_stale_job_running: 'Running too long',
};

/** One-line scan label for a pendingReason code. Full sentence stays in `message`. */
export function pendingReasonLabel(reason) {
  if (!reason) return '';
  const code = typeof reason === 'string' ? reason : reason.code;
  if (code && PENDING_REASON_LABELS[code]) return PENDING_REASON_LABELS[code];
  const message = typeof reason === 'object' ? reason.message : '';
  return message || (code ? String(code) : '');
}

/** One-line scan label for a staleReason code. Full sentence stays in `message`. */
export function staleReasonLabel(reason) {
  if (!reason) return '';
  const code = typeof reason === 'string' ? reason : reason.code;
  if (code && STALE_REASON_LABELS[code]) return STALE_REASON_LABELS[code];
  const message = typeof reason === 'object' ? reason.message : '';
  return message || (code ? String(code) : '');
}

/**
 * Closed-row chip for a job list. Short complete label; `detail` is the
 * expanded-timeline copy. Ordinary failed jobs stay quiet here.
 */
export function jobListAdvisory(job) {
  if (!job) return null;
  if (job.needsOperatorReconciliation) {
    return {
      label: 'Needs review',
      detail:
        job.errorMessage ||
        reconciliationAdvisoryText(job.reconciliationReason),
      tone: 'red',
    };
  }
  if (job.pendingReason?.code || job.pendingReason?.message) {
    const label = pendingReasonLabel(job.pendingReason);
    return {
      label,
      detail: job.pendingReason.message || label,
      tone: 'orange',
    };
  }
  return null;
}

/** Operator-facing user label: display name, then the raw id if none. */
export function userFacingName(userId, displayName) {
  const name = typeof displayName === 'string' ? displayName.trim() : '';
  if (name) return name;
  if (userId == null || userId === '') return '';
  return String(userId);
}

/** True when two operator-facing strings are the same explanation. */
export function sameOperatorMessage(left, right) {
  const a = typeof left === 'string' ? left.trim() : '';
  const b = typeof right === 'string' ? right.trim() : '';
  if (!a || !b) return false;
  return a === b || a.includes(b) || b.includes(a);
}

export function eventTypeLabel(eventType) {
  const key = String(eventType || '');
  return EVENT_TYPE_LABELS[key] || (eventType ? String(eventType) : 'Event');
}

export function evidenceTypeLabel(evidenceType) {
  const key = String(evidenceType || '');
  return (
    EVIDENCE_TYPE_LABELS[key] ||
    (evidenceType ? String(evidenceType) : 'Evidence')
  );
}

export function evidenceTypeScheme(evidenceType) {
  return EVIDENCE_TYPE_SCHEMES[String(evidenceType || '')] || 'gray';
}

/** Human label for a CertOps subject type; falls back to the raw value. */
export function subjectTypeLabel(subjectType) {
  const key = String(subjectType || '');
  return SUBJECT_TYPE_LABELS[key] || (subjectType ? String(subjectType) : '');
}

/**
 * Shortens a UUID-like id for compact display, keeping enough of the start
 * and end to distinguish rows at a glance (e.g. `4a30d1e2...9f0c`). Ids
 * shorter than the threshold are returned unchanged.
 */
export function truncateId(id, { head = 8, tail = 4 } = {}) {
  const value = String(id ?? '').trim();
  if (!value) return '';
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

/**
 * Detect redaction markers in job-log or evidence metadata.
 *
 * The evidence service persists a server-owned nested marker
 * `metadata.redaction = { applied: true, count: N }` (takes precedence);
 * older executor-path rows carry flat `redactionApplied` / `redactionCount`.
 * Also checks `status === 'redacted'`, `redacted === true`, and nested
 * string values containing `[REDACTED]`, with a recursion depth cap.
 */
export function hasRedactionMarkers(metadata) {
  if (!metadata || typeof metadata !== 'object') return false;
  const nested = metadata.redaction;
  if (nested && typeof nested === 'object' && !Array.isArray(nested)) {
    if (nested.applied === true) return true;
    if (typeof nested.count === 'number' && nested.count > 0) return true;
  }
  if (metadata.redactionApplied === true) return true;
  if (metadata.redacted === true) return true;
  if (String(metadata.status || '').toLowerCase() === 'redacted') return true;
  if (
    typeof metadata.redactionCount === 'number' &&
    metadata.redactionCount > 0
  ) {
    return true;
  }
  return scanForRedactedLiteral(metadata, 0);
}

/**
 * Extract the redaction count from metadata, supporting the nested
 * `metadata.redaction.count` shape (precedence) and the flat legacy
 * `metadata.redactionCount`. Returns 0 when no count is recorded.
 */
export function redactionCount(metadata) {
  if (!metadata || typeof metadata !== 'object') return 0;
  const nested = metadata.redaction;
  if (
    nested &&
    typeof nested === 'object' &&
    !Array.isArray(nested) &&
    typeof nested.count === 'number' &&
    Number.isFinite(nested.count) &&
    nested.count > 0
  ) {
    return nested.count;
  }
  if (
    typeof metadata.redactionCount === 'number' &&
    Number.isFinite(metadata.redactionCount) &&
    metadata.redactionCount > 0
  ) {
    return metadata.redactionCount;
  }
  return 0;
}

function scanForRedactedLiteral(value, depth) {
  if (depth > REDACTION_SCAN_MAX_DEPTH) return false;
  if (typeof value === 'string') {
    return value.includes(REDACTED_LITERAL);
  }
  if (!value || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some(item => scanForRedactedLiteral(item, depth + 1));
  }
  return Object.values(value).some(item =>
    scanForRedactedLiteral(item, depth + 1)
  );
}

/** Locale date + time string; '--' when missing or invalid. */
export function formatDateTime(value) {
  if (!value) return '--';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '--';
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

/**
 * Compact relative time for job list rows; falls back to a short absolute date.
 */
export function formatRelativeDateTime(value) {
  if (!value) return '--';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '--';

  const diffMs = Date.now() - date.getTime();
  if (diffMs < 0) return formatDateTime(value);

  const diffMins = Math.floor(diffMs / (1000 * 60));
  const diffHours = Math.floor(diffMs / (1000 * 60 * 60));
  const diffDays = Math.floor(diffMs / (1000 * 60 * 60 * 24));

  if (diffMins < 1) return 'Just now';
  if (diffMins < 60) return `${diffMins}m ago`;
  if (diffHours < 24) return `${diffHours}h ago`;
  if (diffDays < 7) return `${diffDays}d ago`;
  return formatDateTime(value);
}

/** How a job was authorized. Without another approver it is not "Approved". */
export function approvalLabel(approvalAuthority) {
  if (approvalAuthority === 'workspace_policy') return 'Authorized';
  return approvalAuthority === 'solo_confirmation' ? 'Confirmed' : 'Approved';
}
