"use strict";

/**
 * Capability readiness contract. See docs/CAPABILITY_READINESS.md.
 *
 * A capability moves along one evidence axis: configured, then executed, then
 * verified end to end. The state is derived from that evidence here and
 * nowhere else, so a source can report facts but never declare itself ready.
 * Whether an edition or a deployment offers the capability at all is a separate
 * question, answered by `availability`.
 */

const READINESS_CONTRACT_VERSION = 1;

const READINESS_STATES = Object.freeze({
  READY: "ready",
  NEEDS_ATTENTION: "needs_attention",
  NOT_VERIFIED: "not_verified",
  NOT_CONFIGURED: "not_configured",
});

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** How long a successful check stays proof. Contact with an agent keeps its own threshold. */
const EVIDENCE_MAX_AGE_MS = Object.freeze({
  AUTO_SYNC_GRACE: HOUR_MS,
  ASSET_IMPORT: 30 * DAY_MS,
  AGENT_JOB: 90 * DAY_MS,
  ISSUANCE: 90 * DAY_MS,
  RENEWAL: 90 * DAY_MS,
  ALERT_CHANNEL: 30 * DAY_MS,
});

const ACTION_KINDS = Object.freeze({
  SET_UP: "set_up",
  FIX: "fix",
  VERIFY: "verify",
  REVIEW: "review",
});

const ROLE_RANK = Object.freeze({ viewer: 1, workspace_manager: 2, admin: 3 });
const CAPABILITY_ID = /^[a-z][a-z0-9_]{0,63}$/;
const REASON_CODE = /^[a-z][a-z0-9_]{0,63}$/;

/**
 * Stable reason codes. Never rename one: add a new code instead. `page` names a
 * destination, not a URL, because editions mount their pages differently.
 */
const reasons = new Map();

/** An edition passes replace to change the wording or next step of a known code. */
function registerReadinessReason(code, definition, { replace = false } = {}) {
  if (!REASON_CODE.test(String(code))) {
    throw new Error("readiness reason code must match [a-z][a-z0-9_]{0,63}");
  }
  if (reasons.has(code) !== replace) {
    throw new Error(`readiness reason "${code}" is ${replace ? "not" : "already"} registered`);
  }
  if (typeof definition?.summary !== "string" || !definition.summary) {
    throw new Error("readiness reason summary required");
  }
  const { action = null } = definition;
  if (action) {
    if (!Object.values(ACTION_KINDS).includes(action.kind)) {
      throw new Error("readiness action kind is not known");
    }
    if (typeof action.label !== "string" || typeof action.page !== "string") {
      throw new Error("readiness action needs a label and a page");
    }
  }
  reasons.set(code, Object.freeze({ summary: definition.summary, action }));
}

const { SET_UP, FIX, VERIFY, REVIEW } = ACTION_KINDS;
const SYSTEM_ADMIN = "system_admin";

for (const [code, summary, action] of [
  // Shared
  ["check_unavailable", "This check could not be completed.", { kind: VERIFY, label: "Refresh this page", page: "control_center" }],
  // Assets
  ["import_verified", "The last import completed.", null],
  ["no_import", "No import has been recorded in this workspace.", { kind: SET_UP, label: "Import assets", page: "imports" }],
  ["import_partial", "The last import finished with errors.", { kind: REVIEW, label: "Review the import", page: "audit" }],
  ["import_cancelled", "The last import was cancelled before it finished.", { kind: REVIEW, label: "Import the remaining rows", page: "imports" }],
  ["import_evidence_expired", "The last completed import is more than 30 days old.", { kind: VERIFY, label: "Import again", page: "imports" }],
  // Auto-sync
  ["sync_verified", "The last sync succeeded and the next one is on schedule.", null],
  ["no_auto_sync", "No auto-sync is set up.", { kind: SET_UP, label: "Set up auto-sync", page: "auto_sync" }],
  ["sync_failed", "The last sync failed.", { kind: FIX, label: "Review the connection", page: "auto_sync" }],
  ["sync_partial", "The last sync finished with errors.", { kind: REVIEW, label: "Review the last sync", page: "auto_sync" }],
  ["sync_interrupted", "The last sync stopped before it finished.", { kind: REVIEW, label: "Review the last sync", page: "auto_sync" }],
  ["sync_never_ran", "This auto-sync has never run.", { kind: VERIFY, label: "Run a sync", page: "auto_sync" }],
  ["sync_overdue", "The next sync is more than one hour late.", { kind: VERIFY, label: "Check the schedule", page: "auto_sync" }],
  ["sync_paused", "Auto-sync is paused.", { kind: REVIEW, label: "Review auto-sync", page: "auto_sync" }],
  // Agents
  ["agent_verified", "The agent is connected and has completed a job.", null],
  ["no_agent", "No agent is registered.", { kind: SET_UP, label: "Add an agent", page: "agents" }],
  ["agent_offline", "The agent has stopped reporting.", { kind: FIX, label: "Check the agent", page: "agents" }],
  ["agent_job_failed", "The agent's last job failed.", { kind: REVIEW, label: "Open the job", page: "jobs" }],
  ["agent_job_uncertain", "A job ended without a confirmed result.", { kind: VERIFY, label: "Verify the job result", page: "jobs" }],
  ["agent_job_missing", "The agent is connected but has never completed a job.", { kind: VERIFY, label: "Review the agent", page: "agents" }],
  ["agent_evidence_expired", "The agent has not completed a job for 90 days.", { kind: VERIFY, label: "Review the agent", page: "agents" }],
  // Issuers
  ["issuer_verified", "The issuer has issued a certificate recently.", null],
  ["no_issuer", "No certificate issuer is set up.", { kind: SET_UP, label: "Set up an issuer", page: "renewals" }],
  ["issuer_revalidation_required", "The issuer changed and must be validated again.", { kind: FIX, label: "Validate the issuer", page: "renewals" }],
  ["issuer_preflight_failed", "The last issuer check failed.", { kind: REVIEW, label: "Open the check", page: "jobs" }],
  ["issuance_failed", "The last certificate request failed.", { kind: REVIEW, label: "Open the job", page: "jobs" }],
  ["issuance_uncertain", "A certificate request ended without a confirmed result.", { kind: VERIFY, label: "Verify with the issuer", page: "renewals" }],
  ["issuance_missing", "The issuer has not issued a certificate yet.", { kind: VERIFY, label: "Review the issuer", page: "renewals" }],
  ["issuer_evidence_expired", "The issuer has not issued a certificate for 90 days.", { kind: VERIFY, label: "Review the issuer", page: "renewals" }],
  // Renewals
  ["renewal_verified", "A renewal succeeded recently and every renewal path is available.", null],
  ["no_renewal", "No certificate is set to renew automatically.", { kind: SET_UP, label: "Set up renewal", page: "certificates" }],
  ["renewals_paused", "Certificate operations are paused for this workspace.", { kind: REVIEW, label: "Review the pause", page: "certops_settings", role: "admin" }],
  ["renewal_uncertain", "A renewal ended without a confirmed result.", { kind: VERIFY, label: "Verify the renewal result", page: "jobs" }],
  ["renewal_failed", "The last renewal failed.", { kind: REVIEW, label: "Open the job", page: "jobs" }],
  ["renewal_path_unavailable", "No agent can renew the certificate right now.", { kind: FIX, label: "Review the certificate", page: "certificates" }],
  ["renewal_path_degraded", "Some renewal paths are unavailable.", { kind: FIX, label: "Review the certificate", page: "certificates" }],
  ["renewal_path_unknown", "The renewal path cannot be determined.", { kind: VERIFY, label: "Review the certificate", page: "certificates" }],
  ["renewal_missing", "Renewal is set up but has never succeeded.", { kind: VERIFY, label: "Review renewals", page: "renewals" }],
  ["renewal_evidence_expired", "No renewal has succeeded for 90 days.", { kind: VERIFY, label: "Review renewals", page: "renewals" }],
  // Alert channels
  ["channel_verified", "The provider accepted a recent message. This does not prove that someone received it.", null],
  ["no_alert_channel", "No contact group has an alert channel.", { kind: SET_UP, label: "Set up alerts", page: "alert_preferences" }],
  ["channel_provider_missing", "The delivery provider is not configured.", { kind: FIX, label: "Configure the provider", page: "system_settings", role: SYSTEM_ADMIN }],
  ["channel_failed", "The provider did not accept the last message.", { kind: FIX, label: "Review the channel", page: "alert_preferences" }],
  ["channel_blocked", "The last alert was blocked before it was sent.", { kind: FIX, label: "Review recipients", page: "alert_preferences" }],
  // Only editions with plans or a monthly limit report these two.
  ["channel_not_in_plan", "The current plan does not send alerts through this channel.", { kind: REVIEW, label: "Review the channel", page: "alert_preferences" }],
  ["channel_over_limit", "The monthly alert limit is reached. Alerts are not sent through this channel.", { kind: REVIEW, label: "Review the channel", page: "alert_preferences" }],
  ["channel_uncertain", "The last test ended without a confirmed result.", { kind: VERIFY, label: "Check the destination first", page: "alert_preferences" }],
  ["channel_untested", "No message has been accepted in the last 30 days.", { kind: VERIFY, label: "Send a test", page: "alert_preferences" }],
  ["whatsapp_dry_run", "WhatsApp messages are not sent because WHATSAPP_DRY_RUN is on.", { kind: REVIEW, label: "Review the provider", page: "system_settings", role: SYSTEM_ADMIN }],
  ["email_untested", "No email has been accepted in the last 30 days.", { kind: VERIFY, label: "Send a test email", page: "system_settings", role: SYSTEM_ADMIN }],
  ["email_test_failed", "The last test email was not accepted.", { kind: FIX, label: "Review the mail server", page: "system_settings", role: SYSTEM_ADMIN }],
]) {
  registerReadinessReason(code, { summary, action });
}

function toMs(value) {
  if (value === null || value === undefined) return null;
  const ms = value instanceof Date ? value.getTime() : new Date(value).getTime();
  return Number.isFinite(ms) ? ms : null;
}

function toIso(value) {
  const ms = toMs(value);
  return ms === null ? null : new Date(ms).toISOString();
}

function latest(...values) {
  const known = values.map(toMs).filter((ms) => ms !== null);
  return known.length ? new Date(Math.max(...known)) : null;
}

/**
 * Derives one subject's state from the facts a source reported.
 *
 * Order carries meaning. An unconfirmed result comes before a failure because
 * acting again on it could repeat an effect that already happened.
 *
 * @param {object} check
 * @param {boolean} [check.configured=true]
 * @param {{code: string, at?: any, reference?: string|null}|null} [check.uncertain]
 * @param {{code: string, at?: any, reference?: string|null}|null} [check.problem]
 * @param {any} [check.executedAt] last run or contact, whatever its result
 * @param {any} [check.verifiedAt] last end-to-end success
 * @param {any} [check.expiresAt] when that success stops being proof
 * @param {{ready: string, unverified: string, expired: string, notConfigured?: string}} check.codes
 */
function deriveCheck(check, now = Date.now()) {
  const {
    id = null,
    name = null,
    params = {},
    configured = true,
    uncertain = null,
    problem = null,
    codes,
  } = check;
  const verifiedMs = toMs(check.verifiedAt);
  const expiresMs = toMs(check.expiresAt);
  const finding = uncertain || problem;
  let state;
  let code;
  if (!configured) {
    state = READINESS_STATES.NOT_CONFIGURED;
    code = codes.notConfigured;
  } else if (finding) {
    state = READINESS_STATES.NEEDS_ATTENTION;
    code = finding.code;
  } else if (verifiedMs === null) {
    state = READINESS_STATES.NOT_VERIFIED;
    code = codes.unverified;
  } else if (expiresMs !== null && expiresMs <= now) {
    state = READINESS_STATES.NOT_VERIFIED;
    code = codes.expired;
  } else {
    state = READINESS_STATES.READY;
    code = codes.ready;
  }
  return {
    id: id === null ? null : String(id),
    name,
    state,
    reasonCode: code,
    lastCheckedAt: toIso(latest(check.executedAt, check.verifiedAt, finding?.at)),
    verifiedAt: toIso(check.verifiedAt),
    expiresAt: verifiedMs === null ? null : toIso(check.expiresAt),
    reference: finding?.reference ? String(finding.reference) : null,
    params: { ...params, ...(finding?.params || {}) },
  };
}

const SEVERITY = Object.freeze({
  [READINESS_STATES.NEEDS_ATTENTION]: 3,
  [READINESS_STATES.NOT_VERIFIED]: 2,
  [READINESS_STATES.READY]: 1,
  [READINESS_STATES.NOT_CONFIGURED]: 0,
});

/** Most urgent first, then the oldest check, so the reason shown is stable. */
function compareChecks(a, b) {
  return (
    SEVERITY[b.state] - SEVERITY[a.state] ||
    (toMs(a.lastCheckedAt) ?? 0) - (toMs(b.lastCheckedAt) ?? 0) ||
    String(a.name || a.id || "").localeCompare(String(b.name || b.id || ""))
  );
}

function canPerform(action, viewer) {
  const role = action.role || "workspace_manager";
  if (role === SYSTEM_ADMIN) return viewer?.isSystemAdmin === true;
  return (ROLE_RANK[viewer?.workspaceRole] || 0) >= ROLE_RANK[role];
}

function presentAction(code, params, viewer) {
  const action = reasons.get(code)?.action;
  if (!action) return null;
  return {
    kind: action.kind,
    label: action.label,
    page: action.page,
    params: params || {},
    requiredRole: action.role || "workspace_manager",
    allowed: canPerform(action, viewer),
  };
}

function presentReason(code, subject = null) {
  const reason = reasons.get(code);
  if (!reason) throw new Error(`readiness reason "${code}" is not registered`);
  return { code, summary: reason.summary, subject };
}

const VISIBLE_CHECKS = 5;

/**
 * Turns a capability's checks into its public shape. The capability takes the
 * state of its most urgent check, so one broken connection cannot hide behind
 * healthy ones. `counts` can be supplied when a source aggregates in SQL.
 */
function presentCapability({ definition, checks, counts = null, viewer, now }) {
  const derived = checks.map((check) => deriveCheck(check, now)).sort(compareChecks);
  const lead = derived[0];
  const executed = checks.some((check) => toMs(check.executedAt) !== null || toMs(check.verifiedAt) !== null);
  const configured = lead.state !== READINESS_STATES.NOT_CONFIGURED;
  const verified = derived.map((check) => check.verifiedAt).filter(Boolean).sort();
  return {
    id: definition.id,
    title: definition.title,
    availability: { available: true, reason: null },
    state: lead.state,
    reason: presentReason(
      lead.reasonCode,
      lead.name || lead.id ? { id: lead.id, name: lead.name } : null,
    ),
    evidence: {
      configured,
      executed,
      verified: lead.state === READINESS_STATES.READY,
      lastVerifiedAt: verified.at(-1) || null,
    },
    lastCheckedAt: lead.lastCheckedAt,
    expiresAt: lead.expiresAt,
    reference: lead.reference,
    action: presentAction(lead.reasonCode, lead.params, viewer),
    counts: counts || {
      total: configured ? derived.length : 0,
      ready: derived.filter((check) => check.state === READINESS_STATES.READY).length,
    },
    checks: (configured ? derived : []).slice(0, VISIBLE_CHECKS).map((check) => ({
      id: check.id,
      name: check.name,
      state: check.state,
      reason: presentReason(check.reasonCode),
      lastCheckedAt: check.lastCheckedAt,
      expiresAt: check.expiresAt,
      reference: check.reference,
      action: presentAction(check.reasonCode, check.params, viewer),
    })),
  };
}

/** Not offered here is not a fifth state: the capability has no state at all. */
function presentUnavailable({ definition, reason }) {
  return {
    id: definition.id,
    title: definition.title,
    availability: { available: false, reason },
    state: null,
    reason: null,
    evidence: null,
    lastCheckedAt: null,
    expiresAt: null,
    reference: null,
    action: null,
    counts: null,
    checks: [],
  };
}

module.exports = {
  ACTION_KINDS,
  CAPABILITY_ID,
  EVIDENCE_MAX_AGE_MS,
  READINESS_CONTRACT_VERSION,
  READINESS_STATES,
  VISIBLE_CHECKS,
  deriveCheck,
  latest,
  presentCapability,
  presentUnavailable,
  registerReadinessReason,
  toMs,
  _test: { reasons, compareChecks },
};
