"use strict";

const { safeFetch } = require("./safe-fetch");

const SAFE_FETCH_REASONS = new Set([
  "blocked",
  "blocked_host",
  "blocked_ip",
  "dns_failed",
  "invalid_url",
  "OUTBOUND_POLICY_DENIED",
  "response_too_large",
  "scheme_not_allowed",
  "timeout",
  "unreachable",
]);

class IdpMetadataFetchError extends Error {}

function formatFetchReason(reason) {
  if (typeof reason === "string" && /^http_[1-5][0-9]{2}$/.test(reason)) {
    return `HTTP ${reason.slice(5)}`;
  }
  return SAFE_FETCH_REASONS.has(reason) ? reason.replace(/_/g, " ") : "Fetch failed";
}

/**
 * Fetch IdP SAML metadata XML via the safe-fetch module for the admin UI proxy.
 *
 * @param {string} url
 * @returns {Promise<string>}
 */
async function fetchIdpMetadataXml(url) {
  const target = String(url || "").trim();
  if (!target) {
    throw new Error("Metadata URL is required");
  }
  const result = await safeFetch(target);
  if (!result.ok) {
    throw new IdpMetadataFetchError(formatFetchReason(result.reason));
  }
  const xml = String(result.body || "").trim();
  if (!xml) {
    throw new IdpMetadataFetchError("Empty metadata response");
  }
  return xml;
}

module.exports = {
  IdpMetadataFetchError,
  fetchIdpMetadataXml,
  formatFetchReason,
};
