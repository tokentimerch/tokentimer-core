"use strict";

const { X509Certificate, createHash } = require("node:crypto");
const { executeWithHelper } = require("./issuer-helper");

// Mapping and responder policy must come from locally protected agent config.
async function executeIssuerRevocation({ snapshot, jobId, claimId, stateDir, mappings, observedRevocation, policyEngine, assertClaim, signal, execute = executeWithHelper }) {
  const refuse = () => ({ status: "refused", detail: "issuer revocation policy or identity unavailable" });
  try {
    if (!snapshot || !jobId || !claimId || !stateDir || typeof assertClaim !== "function" || !Array.isArray(mappings) || mappings.length > 100 || !observedRevocation?.enabled || !Array.isArray(observedRevocation.allowedOrigins) || !observedRevocation.allowedOrigins.length) return refuse();
    const required = ["workspaceId", "registrationId", "agentId", "operationId", "accountId", "accountUri", "directoryUrl", "certificatePem", "certificateSha256", "issuerPem", "issuerSha256"];
    if (required.some((key) => typeof snapshot[key] !== "string" || !snapshot[key] || snapshot[key].length > (key.endsWith("Pem") ? 32768 : 2048))) return refuse();
    if (!Number.isInteger(snapshot.reason) || snapshot.reason < 0 || snapshot.reason > 10 || snapshot.reason === 7) return refuse();
    if (Object.keys(snapshot).some((key) => ![...required, "reason"].includes(key))) return refuse();
    for (const name of ["certificate", "issuer"]) {
      const fingerprint = createHash("sha256").update(new X509Certificate(snapshot[`${name}Pem`]).raw).digest("hex");
      if (snapshot[`${name}Sha256`] !== fingerprint) return refuse();
    }
    const url = new URL(snapshot.directoryUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.hash) return refuse();
    const matches = mappings.filter((entry) => entry && entry.workspaceId === snapshot.workspaceId && entry.registrationId === snapshot.registrationId && entry.agentId === snapshot.agentId && entry.accountId === snapshot.accountId && entry.accountUri === snapshot.accountUri && entry.directoryUrl === snapshot.directoryUrl && entry.approvedOrigin === url.origin && typeof entry.accountDirectory === "string");
    if (matches.length !== 1 || policyEngine?.checkCaEndpoint?.(snapshot.directoryUrl)?.allowed !== true) return refuse();
    const mapping = matches[0];
    const identity = Object.freeze({ ...snapshot, jobId, accountDirectory: mapping.accountDirectory, approvedOrigin: mapping.approvedOrigin });
    return await execute({ stateDir, identity, approvedAccountDirectory: mapping.accountDirectory, assertClaim, observedRevocation, signal });
  } catch (_) { return refuse(); }
}

function reportIssuerRevocation(result) {
  const outcome = ["refused", "pre_send_failure", "ca_rejected", "ca_accepted", "outcome_unknown", "status_only"].includes(result?.status) ? result.status : "outcome_unknown";
  const issuerRevocationResult = { outcome };
  if (outcome === "ca_accepted") return { status: "succeeded", issuerRevocationResult };
  if (outcome === "outcome_unknown" || outcome === "status_only") return { status: "orphaned_unknown_effect", issuerRevocationResult, errorMessage: "Issuer revocation outcome is unknown; reconciliation is required" };
  return { status: "blocked", issuerRevocationResult };
}

module.exports = { executeIssuerRevocation, reportIssuerRevocation };
