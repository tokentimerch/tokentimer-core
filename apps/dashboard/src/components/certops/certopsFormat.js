/** Shared formatting helpers for the CertOps inventory UI. */

import { displayDay, displayDayTime } from '../../utils/displayDates.js';

const MS_PER_DAY = 24 * 60 * 60 * 1000;

const CERT_TOKEN_TYPES = new Set([
  'ssl_cert',
  'tls_cert',
  'code_signing',
  'client_cert',
]);

/** Whether a token row is a certificate asset (category or type). */
export function isCertToken(token) {
  if (!token) return false;
  if (token.category === 'cert') return true;
  return CERT_TOKEN_TYPES.has(String(token.type || '').toLowerCase());
}

export function formatDate(value) {
  return displayDay(value) || '--';
}

/**
 * Like formatDate but includes time-of-day (down to the second). Two
 * certificate_instances rows for the same target can legitimately be
 * observed seconds or milliseconds apart (e.g. a certificate rotation
 * mid-reconcile); formatDate's day-only precision makes such rows look
 * identical, so anywhere that distinction matters (observation history)
 * should use this instead.
 */
export function formatDateTime(value) {
  return displayDayTime(value, { seconds: true }) || '--';
}

// The same names as in the certificate details, where a manager acts on them.
const REVIEW_ADDRESSES =
  'A workspace manager can change this in Revocation check → Review addresses.';
const CHECKS_OFF = `Revocation checks are turned off on the agent. ${REVIEW_ADDRESSES}`;
const NO_ADDRESS_APPROVED = `No address is approved on the agent, so it checks nothing. ${REVIEW_ADDRESSES}`;

// Revocation is independent of the certificate lifecycle and location status.
export function observedRevocationDescriptor(result, now = Date.now()) {
  if (!result)
    return {
      label: 'Revocation not checked',
      scheme: 'gray',
      help: 'No agent has reported a revocation check. Open the certificate and read Revocation check.',
    };
  const previous = result.lastVerified;
  const previousChecked = Date.parse(previous?.checkedAt);
  const previousUntil = Date.parse(previous?.validUntil);
  const previousAdverse =
    ['revoked', 'issuer_revoked'].includes(previous?.verdict) &&
    previous?.chainStatus === 'valid' &&
    Number.isFinite(previousChecked) &&
    Number.isFinite(previousUntil) &&
    previousChecked <= now &&
    previousUntil > previousChecked;
  if (
    ['not_configured', 'disabled', 'invalid_observation'].includes(
      result.verdict
    )
  ) {
    const confirmed = `Revocation confirmed on ${formatDateTime(previous?.checkedAt)}.`;
    if (previousAdverse)
      return {
        label:
          previous.verdict === 'revoked'
            ? 'Last known revoked'
            : 'Last known CA revoked',
        scheme: 'red',
        help:
          result.verdict === 'disabled'
            ? `${confirmed} ${CHECKS_OFF}`
            : result.verdict === 'invalid_observation'
              ? 'The latest revocation observation was invalid; check the agent clock and configuration.'
              : `${confirmed} ${NO_ADDRESS_APPROVED}`,
      };
    return {
      label:
        result.verdict === 'disabled'
          ? 'Revocation disabled'
          : result.verdict === 'invalid_observation'
            ? 'Revocation unknown'
            : 'Revocation not checked',
      scheme: result.verdict === 'invalid_observation' ? 'orange' : 'gray',
      help:
        result.verdict === 'disabled'
          ? CHECKS_OFF
          : result.verdict === 'invalid_observation'
            ? 'The latest revocation observation was invalid; check the agent clock and configuration.'
            : NO_ADDRESS_APPROVED,
    };
  }
  const checkedAt = Date.parse(result.checkedAt);
  const validUntil = Date.parse(result.validUntil);
  const checked = Number.isFinite(checkedAt)
    ? formatDateTime(result.checkedAt)
    : 'unknown';
  const issuerFingerprint =
    result.verdict === 'issuer_revoked'
      ? result.revokedIssuerFingerprintSha256
      : previousAdverse && previous.verdict === 'issuer_revoked'
        ? previous.revokedIssuerFingerprintSha256
        : null;
  const issuerDetail = /^[a-f0-9]{64}$/.test(issuerFingerprint || '')
    ? ` Revoked CA certificate: ${issuerFingerprint}.`
    : '';
  const reason = `${result.detail ? ` ${result.detail}` : ''}${issuerDetail}${result.derivedFromIssuerChain ? ' Identified from a certificate chain observation.' : ''}`;
  if (Number.isFinite(checkedAt) && checkedAt > now) {
    const lastRevoked = previousAdverse ? previous.verdict : null;
    if (['revoked', 'issuer_revoked'].includes(lastRevoked))
      return {
        label:
          lastRevoked === 'revoked'
            ? 'Last known revoked'
            : 'Last known CA revoked',
        scheme: 'red',
        help: 'The verification time is in the future; check the agent clock.',
      };
    return {
      label: 'Revocation unknown',
      scheme: 'orange',
      help: 'The verification time is in the future; check the agent clock.',
    };
  }
  if (result.chainStatus === 'invalid' && previousAdverse)
    return {
      label:
        previous.verdict === 'revoked'
          ? 'Last known revoked'
          : 'Last known CA revoked',
      scheme: 'red',
      help: 'The latest chain validation failed; the previous revocation remains unresolved.',
    };
  if (result.chainStatus === 'invalid')
    return {
      label: 'Chain untrusted',
      scheme: 'red',
      help: `Chain validation failed. Checked: ${checked}.${reason}`,
    };
  if (result.verdict === 'unknown') {
    if (previousAdverse)
      return {
        label:
          previous.verdict === 'revoked'
            ? 'Last known revoked'
            : 'Last known CA revoked',
        scheme: 'red',
        help: `Latest verification is unavailable. Last verified: ${formatDateTime(previous.checkedAt)}.${reason}`,
      };
    return {
      label: 'Revocation unknown',
      scheme: 'orange',
      help: `Verification is unavailable. Checked: ${checked}.${reason}`,
    };
  }
  const stale =
    !Number.isFinite(checkedAt) ||
    !Number.isFinite(validUntil) ||
    validUntil <= checkedAt ||
    now >= validUntil;
  if (result.verdict === 'good' && stale && previousAdverse)
    return {
      label:
        result.lastVerified.verdict === 'revoked'
          ? 'Last known revoked'
          : 'Last known CA revoked',
      scheme: 'red',
      help: 'The latest successful check is stale; a previous revocation remains unresolved.',
    };
  const help = `Checked: ${checked}. Valid until: ${formatDateTime(result.validUntil)}.${reason}`;
  if (result.verdict === 'revoked')
    return {
      label: stale ? 'Revoked (stale)' : 'Revoked',
      scheme: 'red',
      help,
    };
  if (result.verdict === 'issuer_revoked')
    return {
      label: stale ? 'CA revoked (stale)' : 'CA revoked',
      scheme: 'red',
      help,
    };
  if (result.verdict === 'good' && result.chainStatus === 'valid' && !stale)
    return { label: 'Revocation checked', scheme: 'green', help };
  return {
    label: stale ? 'Revocation check stale' : 'Revocation unknown',
    scheme: 'orange',
    help,
  };
}

const QUIET_REVOCATION_LABELS = new Set([
  'Revocation not checked',
  'Revocation disabled',
  'Revocation checked',
]);

/** List rows only surface revocation when the operator may need to act. */
export function revocationNeedsAttention(descriptor) {
  return (
    Boolean(descriptor?.label) && !QUIET_REVOCATION_LABELS.has(descriptor.label)
  );
}

export function daysUntil(value) {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return Math.round((date.getTime() - Date.now()) / MS_PER_DAY);
}

/**
 * Derives an expiry descriptor from the certificate's notAfter date.
 * @returns {{ label: string, scheme: string, days: number|null }}
 */
export function expiryDescriptor(notAfter) {
  const days = daysUntil(notAfter);
  if (days === null) return { label: 'Unknown', scheme: 'gray', days: null };
  if (days < 0)
    return { label: `Expired ${Math.abs(days)}d ago`, scheme: 'red', days };
  if (days === 0) return { label: 'Expires today', scheme: 'red', days };
  if (days <= 14) return { label: `${days}d left`, scheme: 'red', days };
  if (days <= 30) return { label: `${days}d left`, scheme: 'orange', days };
  return { label: `${days}d left`, scheme: 'green', days };
}

const STATUS_SCHEMES = {
  provisioning: 'purple',
  active: 'green',
  discovered: 'blue',
  renewing: 'blue',
  expiring: 'orange',
  expired: 'red',
  revoked: 'red',
  decommissioned: 'gray',
};

export function statusScheme(status) {
  return STATUS_SCHEMES[String(status || '').toLowerCase()] || 'gray';
}

const STATUS_LABELS = {
  provisioning: 'Provisioning',
  active: 'Active',
  discovered: 'Discovered',
  renewing: 'Renewing',
  expiring: 'Expiring',
  expired: 'Expired',
  revoked: 'Revoked',
  decommissioned: 'Decommissioned',
};

/** Mirrors MANAGED_CERTIFICATE_STATUSES in apps/api/services/certops/inventory.js. */
export const MANAGED_CERTIFICATE_STATUSES = Object.keys(STATUS_LABELS);

export function statusLabel(status) {
  const key = String(status || '').toLowerCase();
  if (key === 'unknown') return 'Unknown';
  return STATUS_LABELS[key] || (status ? String(status) : 'Unknown');
}

/** Lifecycle belongs to the identity; source expiry must not recolor it. */
export function certificateLifecycleDescriptor(certificate) {
  const identified = Boolean(
    certificate?.identityId || certificate?.fingerprintSha256
  );
  const status = identified
    ? certificate?.lifecycleStatus || certificate?.status
    : certificate?.status || certificate?.lifecycleStatus;
  return {
    status,
    label:
      (identified && certificate?.lifecycleDisplay) ||
      `${statusLabel(status)}${certificate?.stillObserved && isRetiredStatus(status) ? ' · Still observed' : ''}`,
    scheme: statusScheme(status),
  };
}

// Mirrors MANAGED_CERTIFICATE_SOURCES in
// apps/api/services/certops/inventory.js.
const SOURCE_LABELS = {
  manual: 'Manual',
  api: 'API',
  import: 'Imported',
  domain_checker: 'Domain checker',
  endpoint_monitor: 'Endpoint monitor',
  integration: 'Integration',
  auto_sync: 'Auto sync',
  cert_manager: 'cert-manager',
  agent_filesystem: 'Agent (filesystem)',
  agent_windows: 'Agent (Windows)',
  agent_issuance: 'Agent (issuance)',
};

export const MANAGED_CERTIFICATE_SOURCES = Object.keys(SOURCE_LABELS);

// Mirrors the location_kind CHECK constraint added for the generalized
// observation contract (agent Windows store/IIS/http.sys discovery, plus
// plain filesystem). Distinct from `source` above: `source` says who/what
// reported the location, `locationKind` says what kind of place it is.
const LOCATION_KIND_LABELS = {
  filesystem: 'Filesystem',
  windows_store: 'Windows Certificate Store',
  iis_binding: 'IIS binding',
  http_sys: 'HTTP.sys binding',
};

export function locationKindLabel(locationKind, location = {}) {
  const key = String(locationKind || '').toLowerCase();
  if (LOCATION_KIND_LABELS[key]) return LOCATION_KIND_LABELS[key];

  const targetKey = String(location.target?.locationKind || '').toLowerCase();
  if (LOCATION_KIND_LABELS[targetKey]) return LOCATION_KIND_LABELS[targetKey];

  const source = String(location.source || '').toLowerCase();
  const deploymentReference =
    location.deploymentReference || location.target?.deploymentReference || '';
  if (
    source === 'agent_filesystem' ||
    String(deploymentReference).toLowerCase().startsWith('file://')
  ) {
    return LOCATION_KIND_LABELS.filesystem;
  }

  return 'Unknown';
}

export function sourceLabel(source) {
  const key = String(source || '').toLowerCase();
  return SOURCE_LABELS[key] || (source ? String(source) : 'Unknown');
}

/**
 * Renewal-automation states returned as `certificate.renewal.state` by
 * GET /certops/certificates. Kept in sync with
 * apps/api/routes/certops.js deriveCertificateRenewalState.
 */
export const RENEWAL_STATES = {
  auto: 'auto',
  disabled: 'disabled',
  notConfigured: 'not-configured',
  notEligible: 'not-eligible',
  notApplicable: 'not-applicable',
};

const RENEWAL_STATE_FALLBACK_HELP =
  'TokenTimer could not determine whether this certificate renews automatically. Treat it as manual until confirmed.';

/**
 * Presentation descriptor for a certificate's renewal automation.
 *
 * `not-configured` is the state this whole surface exists for: the scheduler
 * will not touch such a certificate, so it silently expires unless an operator
 * renews it by hand. It is therefore the only warning-level scheme here.
 * An unknown or missing `renewal` object (older API build, or a response that
 * predates the field) is also shown as a caution rather than silently as
 * "fine", so a stale server never renders a reassuring badge.
 *
 * `notAfter` is the certificate's expiry. A certificate that has expired was
 * not renewed in time, whatever its profile says, so it must not keep a green
 * "Auto-renews from" badge with a date in the past.
 *
 * @returns {{ state: string, label: string, scheme: string, help: string, isWarning: boolean }}
 */
export function renewalDescriptor(renewal, notAfter) {
  const state = renewal?.state ? String(renewal.state) : null;
  const workspacePaused = renewal?.workspacePaused === true;

  if (state === RENEWAL_STATES.auto) {
    const from = renewal?.renewsFrom
      ? Number(renewal?.renewBeforeDays) < 1
        ? formatDateTime(renewal.renewsFrom)
        : formatDate(renewal.renewsFrom)
      : null;
    const days = Number.isFinite(Number(renewal?.renewBeforeDays))
      ? Number(renewal.renewBeforeDays)
      : null;
    // The profile itself is genuinely enabled here - that's what earned
    // 'auto' - but a paused workspace kill switch means the scheduler will
    // not act on it until resumed. Surfacing that on the badge itself
    // (rather than only via the separate kill-switch banner) means an
    // operator reading one row does not have to cross-reference workspace
    // state elsewhere to know a renewal will not actually run (13.12).
    if (workspacePaused) {
      return {
        state,
        label: 'Auto-renew on (workspace paused)',
        scheme: 'yellow',
        help: 'Automatic renewal is configured, but new renewal work is paused for this workspace. Already-leased jobs can finish.',
        isWarning: true,
      };
    }
    if (notAfter && new Date(notAfter).getTime() < Date.now()) {
      return {
        state,
        label: 'Renewal overdue',
        scheme: 'red',
        help: `This certificate expired on ${formatDate(notAfter)} and was not renewed in time. If a renewal job ran, workspace managers can see its result in Jobs.`,
        isWarning: true,
      };
    }
    return {
      state,
      label: from ? `Auto-renews from ${from}` : 'Auto-renews',
      scheme: 'green',
      help:
        renewal?.detail ||
        (days
          ? `Renewal is attempted automatically from ${days} days before expiry.`
          : 'Renewal is attempted automatically before expiry.'),
      isWarning: false,
    };
  }

  if (state === RENEWAL_STATES.disabled) {
    // Chosen, not broken, so this is not warning-level like 'not-configured'.
    // It is still shown in a colour that reads as "acting on your instruction"
    // rather than green, because the certificate does expire on its own.
    return {
      state,
      label: 'Auto-renewal off',
      scheme: 'yellow',
      help:
        renewal?.detail ||
        'Automatic renewal is switched off for this certificate. It will expire unless it is renewed manually.',
      isWarning: false,
    };
  }

  if (state === RENEWAL_STATES.notConfigured) {
    return {
      state,
      label: 'No auto-renewal',
      scheme: 'orange',
      help:
        renewal?.detail ||
        'This certificate will not renew automatically and will expire unless it is renewed manually.',
      isWarning: true,
    };
  }

  if (state === RENEWAL_STATES.notEligible) {
    return {
      state,
      label: 'Monitored only',
      scheme: 'gray',
      help:
        renewal?.detail ||
        'TokenTimer does not hold this certificate key, so it is monitored only and cannot be renewed by an agent.',
      isWarning: false,
    };
  }

  if (state === RENEWAL_STATES.notApplicable) {
    return {
      state,
      label: 'Renewal not applicable',
      scheme: 'gray',
      help:
        renewal?.detail ||
        'Automatic renewal does not apply to this certificate lifecycle state.',
      isWarning: false,
    };
  }

  return {
    state: state || 'unknown',
    label: 'Renewal unknown',
    scheme: 'yellow',
    help: RENEWAL_STATE_FALLBACK_HELP,
    isWarning: true,
  };
}

/**
 * Presentation descriptor for `certificate.renewalPathState`
 * (renewalPathHealth.js): a SEPARATE axis from `renewal` above. `renewal`
 * answers "is this certificate configured to auto-renew"; this answers "if
 * it tried right now, does a live execution path exist to actually run
 * that renewal". A certificate can be `renewal.state === 'auto'` (correctly
 * configured) while `renewalPathState === 'unavailable'` (the agent that
 * would execute it is offline) at the same time - the UI must show both,
 * never merge them into one badge.
 *
 * Returns `null` for a certificate where the question does not apply
 * (renewalPathState is null server-side: auto-renew disabled, no profile,
 * not agent-deployable, or retired) so callers render nothing rather than a
 * misleading badge next to a certificate that was never expected to have a
 * renewal path in the first place.
 */
export function renewalPathDescriptor(certificate) {
  const state = certificate?.renewalPathState;
  if (!state) return null;

  const summary = certificate?.renewalPathSummary || null;

  if (state === 'healthy') {
    return {
      state,
      label: 'Healthy',
      scheme: 'green',
      help:
        summary || 'A complete renewal execution path is currently available.',
      isWarning: false,
    };
  }
  if (state === 'degraded') {
    return {
      state,
      label: 'Degraded',
      scheme: 'yellow',
      help:
        summary ||
        'One or more renewal execution dependencies are unavailable, but a complete path still exists.',
      isWarning: true,
    };
  }
  // Reported as unavailable on the wire; the reason separates "nothing can
  // run" from "a CA check must run first", which operators act on differently.
  if (
    state === 'unavailable' &&
    certificate?.renewalPathReason === 'waiting_for_fresh_preflight'
  ) {
    return {
      state,
      label: 'Waiting for CA check',
      scheme: 'yellow',
      help:
        summary ||
        'The renewal is waiting for an agent to run a fresh CA check before it can start.',
      isWarning: true,
    };
  }
  if (state === 'unavailable') {
    return {
      state,
      label: 'Renewal path unavailable',
      scheme: 'red',
      help:
        summary ||
        'No complete execution path currently exists to perform this certificate\u2019s configured renewal.',
      isWarning: true,
    };
  }
  return {
    state: 'unknown',
    label: 'Renewal path unknown',
    scheme: 'gray',
    help:
      summary ||
      'TokenTimer does not have enough deployment topology information to determine renewal-path health.',
    isWarning: false,
  };
}

/**
 * `renewalSetup` states, mirroring `RENEWAL_SETUP_STATES` in
 * apps/api/services/certops/renewalAdoption.js: the lifecycle of an
 * adopt-via-issuance intent ("Set up automatic renewal"), distinct from
 * `renewal.state` above, which describes the certificate's steady-state
 * renewal coverage once (or if) that intent resolves.
 */
export const RENEWAL_SETUP_STATES = {
  none: 'none',
  waiting: 'waiting',
  configured: 'configured',
  skipped: 'skipped',
  failed: 'failed',
};

/**
 * Presentation descriptor for `certificate.renewalSetup`. Returns `null` for
 * `none`/missing, the ordinary case for a certificate nobody has tried to
 * adopt yet, so callers can render nothing rather than an empty badge.
 */
export function renewalSetupDescriptor(renewalSetup) {
  const state = renewalSetup?.state;
  if (!state || state === RENEWAL_SETUP_STATES.none) return null;

  if (state === RENEWAL_SETUP_STATES.waiting) {
    return {
      state,
      label: 'Setting up automatic renewal',
      scheme: 'blue',
      message:
        'TokenTimer is waiting on the renewal job this setup started to finish.',
      canRetry: false,
    };
  }
  if (state === RENEWAL_SETUP_STATES.configured) {
    return {
      state,
      label: 'Automatic renewal configured',
      scheme: 'green',
      message: 'A renewal profile was created from this setup.',
      canRetry: false,
    };
  }
  if (state === RENEWAL_SETUP_STATES.skipped) {
    return {
      state,
      label: 'Setup skipped',
      scheme: 'gray',
      message:
        renewalSetup?.message ||
        'Automatic renewal was not configured from this setup attempt.',
      canRetry: false,
    };
  }
  return {
    state,
    label: 'Setup failed',
    scheme: 'red',
    message:
      renewalSetup?.message ||
      'Automatic renewal could not be configured from this setup attempt.',
    canRetry: Boolean(renewalSetup?.intentId),
  };
}

/**
 * Retired lifecycle states. A managed certificate in
 * one of these states is hidden from the dashboard by default and its linked
 * token can no longer be hard-deleted, only revoked/decommissioned.
 */
export const RETIRE_STATUSES = ['revoked', 'decommissioned'];

/** Walk issuer pages until the id is found. The first page is not the catalog. */
export async function findListedIssuer(
  listIssuers,
  workspaceId,
  issuerId,
  options = {}
) {
  let offset = 0;
  for (let page = 0; page < 50; page += 1) {
    const result = await listIssuers(workspaceId, {
      ...options,
      limit: 100,
      offset,
    });
    const items = result?.items || [];
    const found = items.find(item => item.id === issuerId);
    if (found) return found;
    if (items.length < 100) return null;
    offset += items.length;
  }
  return null;
}

/** Load every issuer page the profile picker can select, not only the first. */
export async function listAllIssuers(listIssuers, workspaceId, options = {}) {
  const items = [];
  let offset = 0;
  for (let page = 0; page < 50; page += 1) {
    const result = await listIssuers(workspaceId, {
      ...options,
      limit: 100,
      offset,
    });
    const batch = result?.items || [];
    items.push(...batch);
    if (batch.length < 100) break;
    offset += batch.length;
  }
  return items;
}
export function isRetiredStatus(status) {
  return RETIRE_STATUSES.includes(String(status || '').toLowerCase());
}

/** Identity lifecycle is authoritative; status supports legacy source rows. */
export function isRetiredCertificate(certificate) {
  if (!certificate || typeof certificate !== 'object') {
    return isRetiredStatus(certificate);
  }
  return isRetiredStatus(certificate.lifecycleStatus || certificate.status);
}

/**
 * Partitions the workspace CertOps inventory for the Control Center summary.
 *
 * The panel is titled around certificates linked to the token inventory, so
 * only linked rows are listed and counted. A certificate is linked the moment
 * it becomes real: discovery creates the token up front, and issuance links it
 * at reconciliation, because tokens.expiration is NOT NULL and an unissued
 * certificate has no honest expiry to record.
 *
 * Unlinked rows are reported as counts rather than listed: with no expiry they
 * cannot be sorted or badged, and would read as broken inventory instead of
 * work in flight. They are split by whether being unlinked is expected:
 *
 * - `provisioningCount` is the normal case, an issuance still in flight.
 * - `unlinkedCount` is everything else. No product path should produce it
 *   (reconciliation promotes to active and links the token in one
 *   transaction), so it is surfaced instead of being filtered into silence.
 *   Dropping such a row from both the list and every count is what made the
 *   original inventory bug invisible.
 *
 * @param {Array<object>} certificates
 * @param {{ highlightLimit?: number }} [options]
 * @returns {{
 *   linked: Array<object>,
 *   highlights: Array<object>,
 *   linkedCount: number,
 *   provisioningCount: number,
 *   unlinkedCount: number,
 * }}
 */
export function summarizeManagedCertificates(certificates, options = {}) {
  const highlightLimit = Number.isFinite(options.highlightLimit)
    ? options.highlightLimit
    : 5;
  const items = Array.isArray(certificates) ? certificates : [];
  const identities = new Map();
  for (const [index, cert] of sortCertificatesForToken(items).entries()) {
    if (isRetiredCertificate(cert)) continue;
    const fingerprint = String(cert?.fingerprintSha256 || '')
      .replace(/:/g, '')
      .trim()
      .toLowerCase();
    const key =
      cert?.identityId ||
      (/^[a-f0-9]{64}$/.test(fingerprint)
        ? fingerprint
        : `provisional:${index}`);
    const previous = identities.get(key);
    if (!previous || (previous.tokenId == null && cert?.tokenId != null))
      identities.set(key, cert);
  }
  const active = [...identities.values()];

  const linked = active.filter(cert => cert?.tokenId != null);
  const unlinked = active.filter(cert => cert?.tokenId == null);
  const provisioningCount = unlinked.filter(
    cert => String(cert?.status || '').toLowerCase() === 'provisioning'
  ).length;

  // Soonest expiry first; a missing expiry sorts last rather than first, so an
  // unparseable date cannot masquerade as the most urgent certificate.
  const highlights = [...linked]
    .sort((a, b) => {
      const left = a?.notAfter ? new Date(a.notAfter).getTime() : Infinity;
      const right = b?.notAfter ? new Date(b.notAfter).getTime() : Infinity;
      const l = Number.isFinite(left) ? left : Infinity;
      const r = Number.isFinite(right) ? right : Infinity;
      return l - r;
    })
    .slice(0, highlightLimit);

  return {
    linked,
    highlights,
    linkedCount: linked.length,
    provisioningCount,
    unlinkedCount: unlinked.length - provisioningCount,
  };
}

/**
 * Deterministic ordering for multiple managed certificates that reference the
 * same token (the backend allows e.g. one imported + one monitor-observed row).
 * Ordering: active (non-retired) certificates before retired ones, then most
 * recently updated first (updatedAt, falling back to createdAt), then id
 * ascending as a stable tie-breaker.
 */
export function sortCertificatesForToken(certificates) {
  const items = Array.isArray(certificates) ? [...certificates] : [];
  const ts = cert => {
    const value = cert?.updatedAt || cert?.createdAt || null;
    const time = value ? new Date(value).getTime() : NaN;
    return Number.isFinite(time) ? time : 0;
  };
  return items.sort((a, b) => {
    const aRetired = isRetiredCertificate(a) ? 1 : 0;
    const bRetired = isRetiredCertificate(b) ? 1 : 0;
    if (aRetired !== bRetired) return aRetired - bRetired;
    const diff = ts(b) - ts(a);
    if (diff !== 0) return diff;
    return String(a?.id || '').localeCompare(String(b?.id || ''));
  });
}

/**
 * Deterministic pick for single-certificate display contexts when a token is
 * referenced by several managed certificates: first entry of
 * `sortCertificatesForToken` (active preferred, most recently updated).
 */
export function pickPrimaryCertificate(certificates) {
  const sorted = sortCertificatesForToken(certificates);
  return sorted.length > 0 ? sorted[0] : null;
}

export const AMBIGUOUS_CERTIFICATE_LINK_MESSAGE =
  'This asset is linked to multiple managed certificates. Select the certificate to inspect.';

/** A token link alone cannot identify a certificate across rotation or imports. */
export function resolveTokenCertificate(certificates) {
  const items = Array.isArray(certificates) ? certificates.filter(Boolean) : [];
  const ambiguousLink = items.length > 1;
  return {
    certificate: ambiguousLink ? null : pickPrimaryCertificate(items),
    certificateCount: items.length,
    ambiguousLink,
    // Ambiguity must never make a linked token eligible for hard deletion.
    hasManagedLinks: items.length > 0,
    allRetired:
      items.length > 0 && items.every(item => isRetiredCertificate(item)),
  };
}

/** Matches apps/api/services/certops/inventory.js KEY_REFERENCE_MAX_LENGTH. */
export const KEY_REFERENCE_MAX_LENGTH = 256;

/** Separator between location block and shared technical reference in keyReference. */
const KEY_REFERENCE_TECH_SEP = ' · ';

/**
 * Split user-entered location text into distinct labels (one per line or comma).
 */
export function parseKeyLocationInput(text) {
  if (!text || typeof text !== 'string') return [];
  return text
    .split(/[\n,]+/)
    .map(part => part.trim())
    .filter(Boolean);
}

/**
 * Build the keyReference string stored by the API from location labels and an
 * optional shared technical pointer (same key mode for all locations).
 */
export function buildKeyReferenceFromLocations(locations, technicalReference) {
  const labels = Array.isArray(locations)
    ? locations.map(part => String(part || '').trim()).filter(Boolean)
    : parseKeyLocationInput(locations);
  const tech = String(technicalReference || '').trim();
  if (labels.length === 0) return tech || null;
  const block = labels.join('\n');
  if (!tech) return block;
  return `${block}${KEY_REFERENCE_TECH_SEP}${tech}`;
}

/**
 * Parse a stored keyReference back into location labels and optional technical ref.
 */
export function parseStoredKeyReference(keyReference) {
  const raw = String(keyReference || '').trim();
  if (!raw) return { locations: [], technicalReference: null };

  const sepIndex = raw.lastIndexOf(KEY_REFERENCE_TECH_SEP);
  if (sepIndex !== -1) {
    const locPart = raw.slice(0, sepIndex).trim();
    const tech = raw.slice(sepIndex + KEY_REFERENCE_TECH_SEP.length).trim();
    return {
      locations: parseKeyLocationInput(locPart),
      technicalReference: tech || null,
    };
  }

  return { locations: parseKeyLocationInput(raw), technicalReference: null };
}

const KEY_MODE_LABELS = {
  'agent-local': 'Agent-local',
  'proxy-agent-local': 'Proxy agent-local',
  'cert-manager-managed': 'cert-manager (Kubernetes)',
  'appliance-managed': 'Appliance',
  'hsm-managed': 'HSM',
  'vault-managed': 'Vault',
  'os-store-managed': 'OS store',
  'external-unknown': 'External (unknown)',
};

export function keyModeLabel(keyMode) {
  if (!keyMode) return 'Not recorded';
  return KEY_MODE_LABELS[keyMode] || keyMode;
}

const KEY_MODE_PLACE = {
  'agent-local': 'Local agent',
  'proxy-agent-local': 'Local agent',
  'os-store-managed': 'OS store',
  'vault-managed': 'Vault',
  'hsm-managed': 'HSM',
  'cert-manager-managed': 'cert-manager',
  'appliance-managed': 'Appliance',
};

const KEY_LOCALITY_PLACE_ORDER = [
  'Local agent',
  'Filesystem',
  'OS store',
  'IIS',
  'HTTP.sys',
  'Vault',
  'HSM',
  'cert-manager',
  'Appliance',
];

function locationIsCurrent(location) {
  if (!location || typeof location !== 'object' || location.historical)
    return false;
  return (
    !location.presenceState || location.presenceState === 'confirmed_present'
  );
}

function placeForLocation(location, keyMode) {
  const kind = String(
    location.locationKind || location.target?.locationKind || ''
  ).toLowerCase();
  if (kind === 'windows_store') return 'OS store';
  if (kind === 'iis_binding') return 'IIS';
  if (kind === 'http_sys') return 'HTTP.sys';
  if (kind === 'filesystem') {
    const source = String(location.source || '').toLowerCase();
    if (
      source.startsWith('agent') ||
      keyMode === 'agent-local' ||
      keyMode === 'proxy-agent-local'
    ) {
      return 'Local agent';
    }
    return 'Filesystem';
  }
  return null;
}

function isHumanPlaceLabel(label) {
  const text = String(label || '').trim();
  if (!text || text.length > 48) return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(text) || text.includes('://')) return false;
  return true;
}

/**
 * Short places where a private key is recorded. Custody mode and current
 * observations combine, so one certificate can list several places.
 */
export function keyLocalityPlaces({ keyMode, keyReference, locations } = {}) {
  const found = new Set();
  const modePlace = KEY_MODE_PLACE[keyMode];
  if (modePlace) found.add(modePlace);
  for (const location of Array.isArray(locations) ? locations : []) {
    if (!locationIsCurrent(location)) continue;
    const place = placeForLocation(location, keyMode);
    if (place) found.add(place);
  }
  for (const label of parseStoredKeyReference(keyReference).locations) {
    if (isHumanPlaceLabel(label)) found.add(label);
  }
  const ordered = KEY_LOCALITY_PLACE_ORDER.filter(place => found.has(place));
  const extra = [...found].filter(
    place => !KEY_LOCALITY_PLACE_ORDER.includes(place)
  );
  return [...ordered, ...extra];
}

/** Sentinel value for the import form "Custom..." key locality option. */
export const KEY_MODE_CUSTOM = '__custom__';

/** Select options for recording key locality during PEM import. */
export const KEY_MODE_SELECT_OPTIONS = [
  { value: '', label: 'Not recorded' },
  ...Object.entries(KEY_MODE_LABELS).map(([value, label]) => ({
    value,
    label,
  })),
  { value: KEY_MODE_CUSTOM, label: 'Custom...' },
];

/**
 * User-facing toast copy after POST /certops/imports.
 * The API upserts by fingerprint; existingCount reflects ids known before submit.
 */
export function describeCertificateImportOutcome({
  existingCount = 0,
  newCount = 0,
  totalCount = 0,
} = {}) {
  if (newCount === 0 && existingCount > 0) {
    return existingCount === 1
      ? 'Certificate already registered. Existing record updated.'
      : `${existingCount} certificates already registered. Existing records updated.`;
  }
  if (newCount > 0 && existingCount > 0) {
    return newCount === 1 && existingCount === 1
      ? '1 certificate imported. 1 was already registered.'
      : `${newCount} certificate(s) imported. ${existingCount} already registered.`;
  }
  const count = totalCount || newCount;
  return count === 1
    ? 'Certificate imported.'
    : `${count} certificates imported.`;
}
