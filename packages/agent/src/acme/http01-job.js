"use strict";

/**
 * Reads the ACME challenge a signed job asks for and binds an HTTP-01 job to a
 * webroot this host allows (ADR-0020). A job without challenge fields is a
 * DNS-01 job and passes through unchanged.
 */

const path = require("node:path");

const { authorizeHttp01, inspectWebroot } = require("./http01-webroot");

const HTTP01_CAPABILITY = "acme-http01-webroot-v1";
const HTTP01_CHALLENGE = "http-01";

/** True when this configuration lets the agent serve at least one webroot. */
function hasUsableWebroot({ execution, acmeWebroots, policy } = {}) {
  const allowed = policy?.allowedWebroots;
  return execution?.enabled === true && !!acmeWebroots && Array.isArray(allowed) &&
    allowed.some((ref) => acmeWebroots[ref] !== undefined);
}

/**
 * Finds a reason to stop before any executor reads the job. An unknown or
 * incomplete challenge is refused, never replaced by DNS-01.
 *
 * @param {object} job signature-verified job payload
 * @param {{ qualified: boolean }} build whether this build qualifies HTTP-01
 * @returns {string|null}
 */
function findChallengeProblem(job, { qualified }) {
  if (job.challengeType === undefined && job.webrootRef === undefined) return null;
  if (job.challengeType !== HTTP01_CHALLENGE) {
    return `this agent does not support ACME challenge type ${JSON.stringify(job.challengeType ?? null)}`;
  }
  if (!qualified) return "ACME HTTP-01 is not qualified in this agent build";
  if (job.action !== "renew" || (job.issuerKind ?? "acme") !== "acme") {
    return "ACME HTTP-01 applies only to ACME issuance and renewal";
  }
  if (job.publication || job.keyMode === "os-store-managed") {
    return "ACME HTTP-01 supports only certificates installed as files on this host";
  }
  if (job.dnsProvider !== undefined || job.dnsZone !== undefined) {
    return "an ACME HTTP-01 job must not name a DNS provider or zone";
  }
  return null;
}

/**
 * Resolves and checks the webroot of an HTTP-01 job without writing anything.
 *
 * @param {object} request
 * @param {object} request.job
 * @param {string[]} request.domains every name the certificate will contain
 * @param {string} request.acmeKind
 * @param {{ allowedPaths: readonly string[], allowedWebroots: readonly string[] }} request.policyEngine
 * @param {object} request.executionContext
 * @returns {null | { ok: true, webroot: object, protectedPaths: string[] }
 *   | { ok: false, code: string, detail: string, rejectionReason?: string }}
 *   null for a DNS-01 job
 */
function selectWebroot({ job, domains, acmeKind, policyEngine, executionContext }) {
  if (job.challengeType !== HTTP01_CHALLENGE) return null;
  const { keysDir, outboxDir } = executionContext.execution;
  const protectedPaths = [
    path.dirname(keysDir),
    keysDir,
    ...(outboxDir ? [path.dirname(outboxDir)] : []),
    ...policyEngine.allowedPaths,
  ];
  const authorization = authorizeHttp01({
    webrootRef: job.webrootRef,
    domains,
    acmeKind,
    acmeWebroots: executionContext.acmeWebroots,
    allowedWebroots: policyEngine.allowedWebroots,
    protectedPaths,
  });
  if (!authorization.ok) return authorization;
  const inspection = inspectWebroot(authorization.webroot, { protectedPaths });
  return inspection.ok ? { ok: true, webroot: authorization.webroot, protectedPaths } : inspection;
}

module.exports = { HTTP01_CAPABILITY, findChallengeProblem, hasUsableWebroot, selectWebroot };
