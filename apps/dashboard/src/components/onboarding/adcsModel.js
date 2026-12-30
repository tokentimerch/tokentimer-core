// Prepares the AD CS path: the host-local enrollment rule and the values the
// issuer wizard needs. Pure. The guide cannot verify enrollment; it prepares
// exactly what the documented sequence asks for and says what is left.

import { isJobFinal } from './jobTimeline.js';

const LABEL = '[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
const DNS_NAME = new RegExp(`^(?=.{1,253}$)${LABEL}(\\.${LABEL})*$`);

// Copies of the patterns the agent enforces at startup, so the guide never
// accepts a value the agent would reject. Source of truth:
// packages/agent/src/config/index.js (ADCS_CA_CONFIG_PATTERN and
// ADCS_TEMPLATE_PATTERN) and the enrollment snapshot contract schema. The
// dashboard does not import the agent package; a unit test compares them.
export const ADCS_CA_CONFIG_PATTERN =
  /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\\[A-Za-z0-9 ._()-]{1,64}$/;
export const ADCS_TEMPLATE_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;
const CA_NAME = /^[A-Za-z0-9 ._()-]{1,64}$/;

export const ADCS_KEY_ALGORITHMS = ['rsa', 'ecdsa'];

function splitList(value) {
  return (Array.isArray(value) ? value : String(value || '').split(/[\s,]+/))
    .map(s => String(s).trim())
    .filter(Boolean);
}

function checkHost(host) {
  if (!host)
    return ['Enter the CA server name, for example ca01.corp.example.com.'];
  if (!DNS_NAME.test(host)) {
    return [
      'The CA server must be a DNS name: letters, digits and hyphens, no empty parts, each part up to 63 characters.',
    ];
  }
  return [];
}

function checkCaName(name) {
  if (!name) return ['Enter the CA name as shown in the CA console.'];
  if (name.includes('\\') || name.includes('/')) {
    return ['Enter only the CA name, without the server name or a backslash.'];
  }
  if (!CA_NAME.test(name)) {
    return [
      'The agent accepts only letters, digits, spaces and . _ ( ) - in the CA name, up to 64 characters.',
    ];
  }
  return [];
}

function checkTemplate(template) {
  if (!ADCS_TEMPLATE_PATTERN.test(template)) {
    return [
      'Enter the template common name, not its display name: letters, digits and . _ - only, up to 64 characters, no spaces. For example WebServer.',
    ];
  }
  return [];
}

/** "host\CA name", the form the rule and the issuer must match exactly. */
export function buildCaConfig(host, caName) {
  const h = String(host || '').trim();
  const n = String(caName || '').trim();
  const fieldErrors = {};
  const hostErrors = checkHost(h);
  const nameErrors = checkCaName(n);
  if (hostErrors.length) fieldErrors.caHost = hostErrors;
  if (nameErrors.length) fieldErrors.caName = nameErrors;
  if (hostErrors.length || nameErrors.length) {
    return {
      ok: false,
      problems: [...hostErrors, ...nameErrors],
      fieldErrors,
    };
  }
  const caConfig = `${h}\\${n}`;
  if (!ADCS_CA_CONFIG_PATTERN.test(caConfig)) {
    const problems = ['The CA server and name together are not accepted.'];
    return { ok: false, problems, fieldErrors: { caHost: problems } };
  }
  return { ok: true, caConfig };
}

function normalizeScopes(dnsScopes) {
  return splitList(dnsScopes).map(s => s.toLowerCase().replace(/\.$/, ''));
}

function checkScopes(scopes) {
  if (scopes.length === 0) {
    return ['Enter at least one DNS scope, for example corp.example.com.'];
  }
  const problems = [];
  for (const s of scopes) {
    if (s.includes('*')) {
      problems.push('Do not use a wildcard in a DNS scope.');
    } else if (!DNS_NAME.test(s)) {
      problems.push(`"${s}" is not a valid DNS scope.`);
    }
  }
  return Array.from(new Set(problems));
}

/**
 * The enrollment rule for the agent's config.json. It names the one CA and
 * template the host may contact, the DNS scopes it may request, and the key
 * types, as the AD CS guide requires.
 */
export function buildAdcsRule({
  caHost,
  caName,
  template,
  dnsScopes,
  keyAlgorithms = ['rsa', 'ecdsa'],
}) {
  const fieldErrors = {};
  const ca = buildCaConfig(caHost, caName);
  if (!ca.ok) Object.assign(fieldErrors, ca.fieldErrors);
  const tpl = String(template || '').trim();
  const templateErrors = checkTemplate(tpl);
  if (templateErrors.length) fieldErrors.template = templateErrors;
  const scopes = normalizeScopes(dnsScopes);
  const scopeErrors = checkScopes(scopes);
  if (scopeErrors.length) fieldErrors.dnsScopes = scopeErrors;
  const algos = Array.from(new Set(keyAlgorithms));
  const problems = Object.values(fieldErrors).flat();
  if (algos.length === 0 || algos.some(a => !ADCS_KEY_ALGORITHMS.includes(a)))
    problems.push('Choose RSA, ECDSA or both.');
  if (problems.length) return { ok: false, problems, fieldErrors };
  return {
    ok: true,
    rule: {
      caConfig: ca.caConfig,
      template: tpl,
      dnsScopes: Array.from(new Set(scopes)),
      keyAlgorithms: algos,
    },
  };
}

/** Every requested name must be a scope or sit under one at a dot boundary. */
export function namesCoveredByScopes(names, scopes) {
  const list = (scopes || []).map(s => String(s).toLowerCase());
  const missing = (names || [])
    .map(n => String(n).trim().toLowerCase())
    .filter(Boolean)
    .filter(n => !list.some(s => n === s || n.endsWith(`.${s}`)));
  return { ok: missing.length === 0, missing };
}

/**
 * Names the agent will publish. Plain DNS names only: the renewal profile and
 * the API reject wildcards, and the agent matches a profile's certificate
 * name against this list exactly, so names are saved in lowercase.
 */
export function normalizeAdcsNames(names) {
  const seen = new Set();
  const out = [];
  for (const raw of splitList(names)) {
    const n = raw.toLowerCase().replace(/\.$/, '');
    if (!seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
}

function checkNames(names) {
  if (names.length === 0) {
    return ['Enter at least one name, for example web.corp.example.com.'];
  }
  const problems = [];
  for (const n of names) {
    if (n.includes('*')) {
      problems.push(`${n} is a wildcard. Enter the exact DNS name.`);
    } else if (!DNS_NAME.test(n)) {
      problems.push(`"${n}" is not a valid DNS name.`);
    }
  }
  return problems;
}

/** The agent config fragment: only the rule, merged by the operator. */
export function buildAdcsConfig(args) {
  const built = buildAdcsRule(args);
  const fieldErrors = built.ok ? {} : { ...built.fieldErrors };
  const problems = built.ok ? [] : [...built.problems];
  const names = normalizeAdcsNames(args.names);
  const nameErrors = checkNames(names);
  if (nameErrors.length === 0 && built.ok) {
    const covered = namesCoveredByScopes(names, built.rule.dnsScopes);
    for (const n of covered.missing) {
      nameErrors.push(
        `${n} is not inside any DNS scope, so enrollment would be refused.`
      );
    }
  }
  if (nameErrors.length) {
    fieldErrors.names = nameErrors;
    problems.push(...nameErrors);
  }
  if (problems.length) return { ok: false, problems, fieldErrors };
  return {
    ok: true,
    config: {
      // Routing reads this, not the rule: without it no job reaches the agent.
      declaredTargetSelectors: names,
      // Safe default. The CA check works in dry run; real enrollment is
      // refused until dryRun is set to false.
      execution: { enabled: true, dryRun: true },
      adcs: { enrollmentRules: [built.rule] },
    },
    rule: built.rule,
  };
}

/** Shown next to the generated config: why dryRun is true and when to change it. */
export const ADCS_DRY_RUN_NOTE =
  'This file starts in dry run (execution.dryRun is true). The CA check works, but the agent refuses real enrollment until you turn it on in Connect your Microsoft CA, once the issuer has passed its check. The agent authenticates as its computer account, so no credential goes in this file.';

// Shown once the issuer has passed: the one edit that allows real enrollment.
export const ADCS_REAL_ENROLLMENT_BLOCK = `"execution": {
  "enabled": true,
  "dryRun": false
}`;

/** An issuer that was already in the workspace when the session began. */
export function issuerExistedBefore(issuer) {
  return issuer?.existedBeforeSession === true;
}

/**
 * The issuers a guide may use. Reusing an existing issuer is the operator's
 * explicit choice (`chosenId`, from "My Microsoft CA issuer is already set
 * up"): with one, that issuer is the only candidate. Without it the guide
 * creates a new issuer, so only issuers made during this session count.
 * Summaries from an API that does not say so read every issuer as new.
 */
export function candidateIssuers(issuers, chosenId) {
  const list = Array.isArray(issuers) ? issuers : [];
  if (chosenId) return list.filter(i => i.id === chosenId);
  return list.filter(i => !issuerExistedBefore(i));
}

/**
 * The AD CS summary as one session sees it: only the issuers it may use, and
 * the profile counts of those issuers. A server that does not report profiles
 * per issuer keeps the workspace count.
 */
export function scopeAdcs(adcs, chosenId) {
  if (!adcs) return adcs;
  const issuers = candidateIssuers(adcs.issuers, chosenId);
  const perIssuer = issuers.every(i => Number.isInteger(i.profileCount));
  const sum = key => issuers.reduce((n, i) => n + (i[key] || 0), 0);
  return {
    ...adcs,
    issuers,
    profiles: perIssuer ? sum('profileCount') : adcs.profiles,
    attached: perIssuer ? sum('attachedCertificates') : null,
    installedIisEnrollments: issuers.every(i =>
      Number.isInteger(i.installedIisEnrollments)
    )
      ? sum('installedIisEnrollments')
      : null,
  };
}

export function scopeStoreIssuance(
  adcs,
  { storeIssueJobId, chosenAgentId, chosenIssuerId } = {}
) {
  const issue = adcs?.storeIssuance;
  return issue &&
    storeIssueJobId &&
    chosenAgentId &&
    chosenIssuerId &&
    issue.jobId === storeIssueJobId &&
    issue.agentId === chosenAgentId &&
    issue.issuerId === chosenIssuerId
    ? issue
    : null;
}

// The request is over: nothing it started can still install a certificate.
// Only `denied` proves that the CA issued none.
export const CLOSED_STORE_STATES = new Set([
  'cancelled',
  'refused',
  'denied',
  'abandoned',
  'expired',
  'rejected_invalid',
  'validation_expired',
]);

/**
 * Where the store installation of this setup stands:
 * - installed;
 * - closed: over without an installed certificate, so it can be asked again;
 * - unsent: stopped before anything reached the CA. It can be asked again once
 *   the server has cancelled it;
 * - open: nothing moves it on any more, but the CA may have the request.
 *   Asking again could issue a second certificate;
 * - waiting: the CA has the request and has not issued the certificate;
 * - retrying: the job failed and the server plans another attempt;
 * - running: anything else, including a server that does not know it yet.
 */
export function storeIssuanceStage(issuance) {
  if (issuance?.installed === true) return 'installed';
  if (CLOSED_STORE_STATES.has(issuance?.enrollmentState)) return 'closed';
  if (issuance?.neverSubmitted === true) return 'unsent';
  if (issuance?.stalled === true) return 'open';
  if (issuance?.enrollmentState === 'pending_issuance') return 'waiting';
  const status = issuance?.jobStatus;
  return isJobFinal(status) && status !== 'succeeded' ? 'retrying' : 'running';
}

/**
 * Where the AD CS issuer stands, read from the setup summary: ready (pinned
 * and its check passed), failed (the check found a problem), unpinned (the
 * check passed but no CA certificate was chosen), pending (no verdict yet) or
 * none. The newest issuer decides when none is ready. A summary from an older
 * server has no checked flag, so an issuer that is not safe reads as failed.
 */
export function adcsIssuerState(adcs) {
  const issuers = adcs?.issuers || [];
  const ready = issuers.find(i => i.confirmed && i.safe);
  if (ready) return { kind: 'ready', issuer: ready };
  const latest = issuers[0];
  if (!latest) return { kind: 'none', issuer: null };
  if (latest.checked === false) return { kind: 'pending', issuer: latest };
  if (!latest.safe) return { kind: 'failed', issuer: latest };
  return { kind: 'unpinned', issuer: latest };
}

/**
 * Renewal needs a CA check taken after the CA certificate was pinned. True
 * only when the server says so: an older server reports nothing and reads as
 * fine.
 */
export function issuerNeedsRecheck(issuer) {
  return (
    Boolean(issuer?.confirmed) &&
    (issuer.checkedAfterPin === false ||
      issuer.revalidationRequired === true ||
      (issuer.preflightExpiresAt != null &&
        !(new Date(issuer.preflightExpiresAt).getTime() >= Date.now())))
  );
}

/** What a failed check says and what to do about it. */
export function adcsFailureAdvice(issuer) {
  const reasons = Array.isArray(issuer?.reasons)
    ? issuer.reasons.filter(Boolean)
    : [];
  const pair =
    issuer?.caConfig && issuer?.template
      ? `${issuer.caConfig} with template ${issuer.template}`
      : '';
  return {
    reasons,
    pair,
    action:
      'Fix the CA name or the template, make sure the agent enrollment rule names the same pair, then add the issuer again.',
  };
}
