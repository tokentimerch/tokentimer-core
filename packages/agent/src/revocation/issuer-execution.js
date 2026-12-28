"use strict";

const { X509Certificate, createHash } = require("node:crypto");
const { executeWithHelper } = require("./issuer-helper");
const { issuerRevocationStatus } = require("./issuer-verification");

// Mapping and responder policy must come from locally protected agent config.
async function executeIssuerRevocation({ snapshot, jobId, claimId, stateDir, mappings, observedRevocation, policyEngine, assertClaim, signal, execute = executeWithHelper }) {
  const refuse = (reason = "issuer_policy_unavailable") => ({ status: "refused", reason });
  try {
    if (!snapshot || !jobId || !claimId || !stateDir || typeof assertClaim !== "function" || !Array.isArray(mappings) || mappings.length > 100 || !observedRevocation?.enabled || !Array.isArray(observedRevocation.allowedOrigins) || !observedRevocation.allowedOrigins.length) return refuse();
    const required = ["workspaceId", "registrationId", "agentId", "operationId", "accountId", "accountUri", "directoryUrl", "certificatePem", "certificateSha256", "issuerPem", "issuerSha256"];
    if (required.some((key) => typeof snapshot[key] !== "string" || !snapshot[key] || snapshot[key].length > (key.endsWith("Pem") ? 32768 : 2048))) return refuse();
    if (!Number.isInteger(snapshot.reason) || snapshot.reason < 0 || snapshot.reason > 10 || snapshot.reason === 7) return refuse();
    if (Object.keys(snapshot).some((key) => ![...required, "reason"].includes(key))) return refuse();
    for (const name of ["certificate", "issuer"]) {
      const fingerprint = createHash("sha256").update(new X509Certificate(snapshot[`${name}Pem`]).raw).digest("hex");
      if (snapshot[`${name}Sha256`] !== fingerprint) return refuse("issuer_identity_mismatch");
    }
    const url = new URL(snapshot.directoryUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.hash) return refuse("issuer_origin_denied");
    const matches = mappings.filter((entry) => entry && entry.workspaceId === snapshot.workspaceId && entry.registrationId === snapshot.registrationId && entry.agentId === snapshot.agentId && entry.accountId === snapshot.accountId && entry.accountUri === snapshot.accountUri && entry.directoryUrl === snapshot.directoryUrl && entry.approvedOrigin === url.origin && typeof entry.accountDirectory === "string");
    if (matches.length !== 1) return refuse("issuer_account_unavailable");
    if (policyEngine?.checkCaEndpoint?.(snapshot.directoryUrl)?.allowed !== true) return refuse("issuer_origin_denied");
    const mapping = matches[0];
    const identity = Object.freeze({ ...snapshot, jobId, accountDirectory: mapping.accountDirectory, approvedOrigin: mapping.approvedOrigin });
    const attemptedAt = new Date().toISOString();
    let result;
    // Once execution starts, any failure may follow a send, so it is never a refusal.
    try {
      result = await execute({ stateDir, identity, approvedAccountDirectory: mapping.accountDirectory, assertClaim, observedRevocation, signal });
    } catch (_) { return { status: "outcome_unknown" }; }
    if (result?.status === "status_only" && result.observation !== undefined) {
      return { ...result, issuerRevocationStatus: issuerRevocationStatus({ certificateSha256: snapshot.certificateSha256, issuerSha256: snapshot.issuerSha256, observation: result.observation, attemptedAt }) };
    }
    return result;
  } catch (_) { return refuse(); }
}

function reportIssuerRevocation(result) {
  const outcome = ["refused", "pre_send_failure", "ca_rejected", "ca_accepted", "outcome_unknown", "status_only"].includes(result?.status) ? result.status : "outcome_unknown";
  const issuerRevocationResult = { outcome };
  const statusReport = outcome === "status_only" && result?.issuerRevocationStatus ? { issuerRevocationStatus: result.issuerRevocationStatus } : {};
  if (outcome === "ca_accepted") return { status: "succeeded", issuerRevocationResult };
  if (outcome === "outcome_unknown" || outcome === "status_only") return { status: "orphaned_unknown_effect", issuerRevocationResult, ...statusReport, errorMessage: "Issuer revocation outcome is unknown; reconciliation is required" };
  // Only send bounded codes. Helper diagnostics may contain local account details.
  let errorMessage = "issuer_policy_unavailable";
  if (outcome === "ca_rejected") errorMessage = "issuer_ca_rejected";
  else if (outcome === "pre_send_failure") errorMessage = "issuer_pre_send_failure";
  else if (result.detail === "account directory unavailable") errorMessage = "issuer_account_unavailable";
  else if (["issuer_origin_denied", "issuer_identity_mismatch", "issuer_account_unavailable"].includes(result.reason)) errorMessage = result.reason;
  return { status: "blocked", issuerRevocationResult, errorMessage };
}

module.exports = { executeIssuerRevocation, reportIssuerRevocation };
