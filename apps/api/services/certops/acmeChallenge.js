"use strict";

/**
 * ACME challenge rules shared by job creation, renewal profiles and routing
 * (ADR-0020). DNS-01 is the default and carries none of these fields, so its
 * payloads and stored profiles are unchanged.
 */

const HTTP01_CHALLENGE = "http-01";
const HTTP01_CAPABILITY = "acme-http01-webroot-v1";
const HTTP01_CAPABILITY_REASON = "acme_http01_capability_unavailable";
const WEBROOT_REF_PATTERN = /^[A-Za-z0-9_.:-]{1,64}$/;
const WILDCARD_GUIDANCE =
  "HTTP-01 cannot validate wildcard names. Use DNS-01 for this certificate";

function usesHttp01(payload) {
  return payload?.challengeType === HTTP01_CHALLENGE;
}

function hasWildcard(names) {
  return names.some((name) => typeof name === "string" && name.includes("*"));
}

/**
 * Finds the first reason why an HTTP-01 order cannot run, so it is refused
 * before a job exists and before any ACME request.
 *
 * @param {object} request
 * @param {unknown} request.webrootRef name of a webroot in the agent's local configuration
 * @param {unknown} request.acmeKind undefined or null means certbot
 * @param {unknown[]} request.names every name the certificate will contain
 * @param {unknown[]} request.targetTypes
 * @param {boolean} request.hasDns
 * @param {boolean} request.hasPublication
 * @returns {string|null}
 */
function findHttp01Problem({ webrootRef, acmeKind, names, targetTypes, hasDns, hasPublication }) {
  if (typeof webrootRef !== "string" || !WEBROOT_REF_PATTERN.test(webrootRef)) {
    return "webrootRef is required and accepts 1-64 chars from A-Z a-z 0-9 _ . : -";
  }
  if (hasWildcard(names)) return WILDCARD_GUIDANCE;
  if ((acmeKind ?? "certbot") !== "certbot") return "HTTP-01 requires the certbot ACME client";
  if (hasDns) return "HTTP-01 does not accept a DNS provider or zone";
  if (hasPublication || targetTypes.some((type) => ["windows-iis", "windows-cert-store"].includes(type))) {
    return "HTTP-01 supports only certificates installed as files on a Linux agent host";
  }
  return null;
}

module.exports = {
  HTTP01_CAPABILITY,
  HTTP01_CAPABILITY_REASON,
  HTTP01_CHALLENGE,
  WILDCARD_GUIDANCE,
  findHttp01Problem,
  hasWildcard,
  usesHttp01,
};
