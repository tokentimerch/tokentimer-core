"use strict";

const { revocationStatus } = require("./status");
const { loadTrustMaterial, readConfiguredIntermediates } = require("./config");
const { checkObservedCertificate, inspectObservedCertificate } = require("./helper");
const { appendDiagnostics } = require("./diagnostics");
const { createHash } = require("node:crypto");

async function createScanChecker(config, options = {}) {
  const checker = await selectChecker(config, options);
  if (!checker) return null;
  const approvedOriginCount = config.allowedOrigins?.length || 0;
  return async (certificate) => {
    let result = null;
    try { result = await checker(certificate); } catch (_) { /* reported as a failed verification */ }
    return { ...result, approvedOriginCount };
  };
}

async function selectChecker(config, { load = loadTrustMaterial, check = checkObservedCertificate, inspect = inspectObservedCertificate } = {}) {
  // Reading addresses from a local certificate lets an operator decide what to
  // approve. It uses no trust store and never contacts an address.
  const localOnly = (state, intermediates = []) => async (certificate) => {
    const found = await inspect({ ...certificate, intermediates: [...intermediates, ...(certificate.intermediateCertificates || [])], allowedOrigins: config.allowedOrigins || [] });
    return { state, ...(found || {}) };
  };
  if (!config?.enabled) return config?.explicitlyDisabled ? localOnly("disabled") : null;
  // Report the policy state without making a network request or inventing a
  // check time. This also supersedes a formerly good observation when an
  // operator removes all permitted responder origins.
  if (!config.allowedOrigins?.length) return localOnly("not_configured", readConfiguredIntermediates(config));
  let material;
  try {
    material = await load(config);
  } catch (error) {
    const limited = error?.code === "CERTOPS_TRUST_LIMITS_EXCEEDED";
    return async (certificate) => ({
      verdict: "unknown", chainStatus: "unknown",
      detail: limited ? "local trust material exceeds limits" : "local trust material unavailable",
      reason: limited ? "trust_limits_exceeded" : "chain_unavailable",
      ...(await inspect({ ...certificate, intermediates: certificate.intermediateCertificates || [], allowedOrigins: config.allowedOrigins }) || {}),
    });
  }
  return (certificate) => check({ ...certificate, roots: material.roots, intermediates: [...material.intermediates, ...(certificate.intermediateCertificates || [])], systemRoots: material.systemRoots || [], systemIntermediates: material.systemIntermediates || [], deniedFingerprints: material.deniedFingerprints || [], allowedOrigins: config.allowedOrigins });
}

// Keep network work bounded and reuse a single check when one certificate is
// observed in a store and one or more bindings during the same scan.
async function enrichObservedItems(entries, check, { concurrency = 4, now = () => Date.now(), revision = null } = {}) {
  if (typeof check !== "function") return;
  const pending = new Map();
  let next = 0;
  async function verify(entry) {
    const fingerprintSha256 = entry.item.fingerprintSha256;
    const chain = entry.intermediateCertificates || [];
    const cacheKey = `${fingerprintSha256}:${createHash("sha256").update(JSON.stringify(chain)).digest("hex")}`;
    if (!pending.has(cacheKey)) {
      pending.set(cacheKey, (async () => {
        const attemptedAt = new Date(now()).toISOString();
        let result;
        try { result = await check({ certificatePem: entry.certificatePem, fingerprintSha256, intermediateCertificates: chain }); } catch (_) { result = null; }
        // Report the policy even when the addresses are unknown.
        const describe = (reason) => (Number.isInteger(result?.approvedOriginCount) || reason
          ? { diagnostics: { reason, endpoints: result?.endpoints, endpointCount: result?.endpointCount }, approvedOriginCount: result?.approvedOriginCount || 0 }
          : {});
        if (["not_configured", "disabled"].includes(result?.state)) return { state: result.state, ...describe() };
        const checked = revocationStatus(result, now());
        // A reason only ever explains a missing verdict.
        const reason = checked.verdict !== "unknown" ? undefined
          : result?.reason || (result?.verdict === "unknown" ? undefined : "verification_failed");
        const chainStatus = ["valid", "invalid", "unknown"].includes(result?.chainStatus) ? result.chainStatus : "unknown";
        return {
          verdict: checked.verdict,
          checkedAt: checked.checkedAt || attemptedAt,
          validUntil: checked.validUntil,
          chainStatus,
          detail: typeof result?.detail === "string" ? result.detail.slice(0, 256) : null,
          ...describe(reason),
          ...(checked.verdict === "issuer_revoked" && /^[a-f0-9]{64}$/.test(result?.revokedIssuerFingerprintSha256 || "") ? { revokedIssuerFingerprintSha256: result.revokedIssuerFingerprintSha256 } : {}),
        };
      })());
    }
    const result = await pending.get(cacheKey);
    const metadata = entry.item.metadata || (entry.item.metadata = []);
    if (revision !== null) {
      if (!Number.isSafeInteger(revision) || revision < 1) throw new Error("Invalid observation revision");
      metadata.push({ name: "observedRevocationRevision", value: String(revision) });
    }
    if (result.state) {
      metadata.push({ name: "observedRevocationState", value: result.state });
      appendDiagnostics(metadata, result.diagnostics, result);
      return;
    }
    metadata.push({ name: "observedRevocationVerdict", value: result.verdict });
    metadata.push({ name: "observedRevocationCheckedAt", value: result.checkedAt });
    metadata.push({ name: "observedChainStatus", value: result.chainStatus });
    if (result.validUntil) metadata.push({ name: "observedRevocationValidUntil", value: result.validUntil });
    if (result.revokedIssuerFingerprintSha256) metadata.push({ name: "observedRevokedIssuerFingerprintSha256", value: result.revokedIssuerFingerprintSha256 });
    if (result.detail) metadata.push({ name: "observedRevocationDetail", value: result.detail });
    appendDiagnostics(metadata, result.diagnostics, result);
  }
  const count = Math.min(Math.max(1, Math.floor(concurrency)), 8, entries.length);
  await Promise.all(Array.from({ length: count }, async () => {
    while (next < entries.length) { const index = next++; await verify(entries[index]); }
  }));
}

module.exports = { enrichObservedItems, createScanChecker };
