"use strict";

const { containsPrivateKeyMaterial, redactGenericSecrets } = require("../evidence");

// The control plane accepts at most 32 metadata entries per observation and
// 512 characters per value (agent-protocol.schema.json), so each address is a
// separate compact entry and the rest is reported as a count.
const MAX_METADATA_ENTRIES = 32;
const MAX_VALUE_LENGTH = 512;
const MAX_REPORTED_ENDPOINTS = 8;
const REASON_CODE = /^[a-z][a-z_]{2,63}$/;
const KINDS = new Set(["ocsp", "crl", "delta_crl"]);
const SOURCES = new Set(["leaf", "issuer", "ocsp_responder"]);
const APPROVALS = new Set(["approved", "not_approved", "unsupported"]);

// Never leave half of a surrogate pair: PostgreSQL refuses it, and the whole
// report would be lost with it.
const cut = (value, max) => value.slice(0, max).replace(/[\uD800-\uDBFF]$/, "");
const text = (value, max) => (typeof value === "string" ? cut(value, max) : "");

function parseEndpoint(value) {
  if (!value || typeof value !== "object" || !KINDS.has(value.kind) || !SOURCES.has(value.source) ||
      !APPROVALS.has(value.approval) || !REASON_CODE.test(value.outcome || "") || !text(value.url, 1)) return null;
  return { url: text(value.url, 512), origin: text(value.origin, 300), kind: value.kind, source: value.source,
    ca: text(value.ca, 128), approval: value.approval, outcome: value.outcome };
}

// Diagnostics describe a result; malformed ones are dropped and can neither
// change a verdict nor discard it. Without a count the addresses are unknown,
// as with an older helper or a failed run; that differs from finding none.
function parseDiagnostics(result) {
  const reason = REASON_CODE.test(result?.reason || "") ? { reason: result.reason } : {};
  if (!Number.isSafeInteger(result?.endpointCount) || result.endpointCount < 0) return reason;
  const endpoints = (Array.isArray(result?.endpoints) ? result.endpoints : []).map(parseEndpoint).filter(Boolean);
  return { ...reason, endpoints, endpointCount: Math.min(Math.max(result.endpointCount, endpoints.length), 9999) };
}

function encodeEndpoint(endpoint) {
  const encode = (url, ca) => JSON.stringify({ u: url, o: endpoint.origin, k: endpoint.kind, s: endpoint.source, c: ca, a: endpoint.approval, r: endpoint.outcome });
  // The origin is what an operator approves, so shorten the path and the CA
  // label first and drop the entry rather than report a partial origin. Text
  // that looks like a secret is redacted before sending, which lengthens the
  // value and breaks its encoding, so report the origin without that text.
  const base = endpoint.origin || cut(endpoint.url, 80);
  for (const [url, ca] of [[endpoint.url, endpoint.ca], [cut(endpoint.url, 160), cut(endpoint.ca, 48)], [base, cut(endpoint.ca, 48)], [base, ""]]) {
    const value = encode(url, ca);
    if (containsPrivateKeyMaterial(value)) return null;
    if (value.length <= MAX_VALUE_LENGTH && redactGenericSecrets(value) === value) return value;
  }
  return null;
}

// Addresses that need a decision come first when the entry limit is reached.
const priority = ({ approval, outcome }) => (approval === "not_approved" ? 0 : outcome === "answered" ? 2 : approval === "unsupported" ? 3 : 1);

function appendDiagnostics(metadata, diagnostics, { approvedOriginCount = 0 } = {}) {
  if (!diagnostics) return;
  if (diagnostics.reason && metadata.length < MAX_METADATA_ENTRIES) metadata.push({ name: "observedRevocationReason", value: diagnostics.reason });
  const room = Math.min(MAX_REPORTED_ENDPOINTS, MAX_METADATA_ENTRIES - metadata.length - 1);
  if (room < 0) return;
  const encoded = [...(diagnostics.endpoints || [])].sort((a, b) => priority(a) - priority(b)).map(encodeEndpoint).filter(Boolean).slice(0, room);
  metadata.push({ name: "observedRevocationPolicy", value: JSON.stringify({ v: 1, origins: approvedOriginCount, ...(Number.isInteger(diagnostics.endpointCount) ? { endpoints: diagnostics.endpointCount } : {}) }) });
  encoded.forEach((value, index) => metadata.push({ name: `observedRevocationEndpoint${index + 1}`, value }));
}

module.exports = { parseDiagnostics, appendDiagnostics, MAX_REPORTED_ENDPOINTS };
