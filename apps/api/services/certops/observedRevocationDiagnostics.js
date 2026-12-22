"use strict";

const contract = require("../../../../packages/contracts/certops/observed-revocation-reasons.json");

const REASONS = new Set(contract.reasons.map(({ code }) => code));
const AGENT_REASONS = new Set(contract.reasons.filter(({ reportedBy }) => reportedBy === "agent").map(({ code }) => code));
const KINDS = new Set(contract.endpoint.kinds);
const SOURCES = new Set(contract.endpoint.sources);
const APPROVALS = new Set(contract.endpoint.approvals);
const OUTCOMES = new Set([...contract.endpoint.outcomes, ...AGENT_REASONS]);
const ENDPOINT_KEY = /^observedRevocationEndpoint[1-9][0-9]?$/;
const POLICY_KEY = "observedRevocationPolicy";
// Underscores and a final dot are valid in an agent allowlist.
const ORIGIN = /^https?:\/\/(?:[a-z0-9_](?:[a-z0-9._-]{0,251}[a-z0-9_.])?|\[[0-9a-f:.]{2,45}\])(?::[1-9][0-9]{0,4})?$/;
// Control and direction-changing characters could disguise an address or a CA
// name when an operator decides what to approve. PostgreSQL refuses half of a
// surrogate pair, which would reject the whole report.
const UNPRINTABLE = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u;
const VERIFIED = new Set(["good", "revoked", "issuer_revoked"]);
const STATE_REASONS = { disabled: "monitoring_disabled", not_configured: "origins_not_configured", invalid_observation: "observation_invalid" };

const text = (value, max) => (typeof value === "string" && value.length <= max && !UNPRINTABLE.test(value) ? value : null);
const count = (value) => (Number.isSafeInteger(value) && value >= 0 && value <= 9999 ? value : null);

function parseObject(value) {
  if (typeof value !== "string" || value.length > 512) return null;
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch (_) { return null; }
}

// The agent parses each approved origin as a URL and refuses to start when one
// is invalid, for example with an impossible port. Never offer such an origin.
function agentAccepts(origin) {
  try { return Boolean(new URL(origin)); } catch (_) { return false; }
}

function parseEndpoint(value) {
  const entry = parseObject(value);
  if (!entry || !KINDS.has(entry.k) || !SOURCES.has(entry.s) || !APPROVALS.has(entry.a) || !OUTCOMES.has(entry.r)) return null;
  const url = text(entry.u, 512);
  if (!url) return null;
  const origin = typeof entry.o === "string" && ORIGIN.test(entry.o) ? entry.o : null;
  // Only an exact HTTP(S) origin can be approved in an agent configuration.
  if (!origin && entry.a !== "unsupported") return null;
  const endpoint = { url, origin, kind: entry.k, source: entry.s, ca: text(entry.c, 128) || null, approval: entry.a, outcome: entry.r };
  return origin && !agentAccepts(origin) ? { ...endpoint, origin: null, approval: "unsupported", outcome: "unsupported_format" } : endpoint;
}

// Diagnostics never influence a verdict. A malformed entry is dropped alone.
function parseRevocationDiagnostics(metadata) {
  const policy = parseObject(metadata?.[POLICY_KEY]);
  if (policy?.v !== 1) return null;
  const endpoints = Object.keys(metadata).filter((key) => ENDPOINT_KEY.test(key)).sort((a, b) => a.length - b.length || a.localeCompare(b))
    .map((key) => parseEndpoint(metadata[key])).filter(Boolean);
  // Without a count the agent could not list the addresses: they are unknown,
  // not absent.
  const total = count(policy.endpoints);
  return { approvedOriginCount: count(policy.origins), endpointCount: total === null && !endpoints.length ? null : Math.max(total ?? 0, endpoints.length), endpoints };
}

function reasonCodeFor(result, reported) {
  if (!result || VERIFIED.has(result.verdict)) return null;
  if (Object.hasOwn(STATE_REASONS, result.verdict)) return STATE_REASONS[result.verdict];
  if (AGENT_REASONS.has(reported)) return reported;
  return result.chainStatus === "invalid" ? "chain_untrusted" : "reason_not_reported";
}

function withRevocationDiagnostics(result, metadata) {
  if (!result) return result;
  const reasonCode = reasonCodeFor(result, metadata?.observedRevocationReason);
  const diagnostics = parseRevocationDiagnostics(metadata);
  return { ...result, ...(reasonCode ? { reasonCode } : {}), ...(diagnostics ? { diagnostics } : {}) };
}

// Certificate reads are open to viewers, but responder addresses describe
// internal infrastructure. Certificate projections keep the reason only;
// addresses are served by the manager-only revocation origins route. The reason
// is derived for rows stored before agents reported one.
function publicObservedRevocation(result) {
  if (!result || typeof result !== "object") return null;
  const { diagnostics: _addresses, reasonCode, lastVerified, ...visible } = result;
  const reason = VERIFIED.has(visible.verdict) ? null : REASONS.has(reasonCode) ? reasonCode : reasonCodeFor(visible);
  let previous;
  if (lastVerified && typeof lastVerified === "object") {
    const { diagnostics: _previousAddresses, reasonCode: _previousReason, ...rest } = lastVerified;
    previous = rest;
  }
  return { ...visible, ...(reason ? { reasonCode: reason } : {}), ...(previous ? { lastVerified: previous } : {}) };
}

// Addresses are current state, not history: keeping them out of evidence stops
// each scan from storing another copy.
function withoutRevocationDiagnostics(metadata) {
  return Object.fromEntries(Object.entries(metadata).filter(([key]) => key !== POLICY_KEY && !ENDPOINT_KEY.test(key)));
}

module.exports = { parseRevocationDiagnostics, publicObservedRevocation, withRevocationDiagnostics, withoutRevocationDiagnostics };
