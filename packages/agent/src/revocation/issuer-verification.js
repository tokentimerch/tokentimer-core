"use strict";

// Read-only check of an earlier issuer revocation request. It has no path to
// the ACME account, the journal or the revocation helper.
const { X509Certificate, createHash } = require("node:crypto");
const { revocationStatus } = require("./status");
const { createScanChecker } = require("./observation");

const WIRE_VERDICTS = new Set(["revoked", "good", "issuer_revoked", "unknown", "not_configured", "disabled"]);
const DEFINITE = new Set(["revoked", "good", "issuer_revoked"]);
const CHAIN_STATUSES = new Set(["valid", "invalid", "unknown"]);
const SHA256 = /^[a-f0-9]{64}$/;
const CHECK_KEYS = ["workspaceId", "agentId", "requestJobId", "certificatePem", "certificateSha256", "issuerPem", "issuerSha256"];

// Maps a checker result to the wire object. A missing checker is reported as
// disabled, the same as the scan path. Definite verdicts need a valid chain and a
// validUntil after checkedAt; anything else becomes unknown.
function issuerRevocationStatus({ certificateSha256, issuerSha256, observation, attemptedAt, now = Date.now() }) {
  const source = observation && typeof observation === "object" ? observation : {};
  if (source.state === "disabled" || source.state === "not_configured") {
    return { certificateSha256, issuerSha256, verdict: source.state, chainStatus: "unknown", checkedAt: attemptedAt };
  }
  const chainStatus = CHAIN_STATUSES.has(source.chainStatus) ? source.chainStatus : "unknown";
  const checked = revocationStatus({ verdict: source.verdict, checkedAt: typeof source.checkedAt === "string" ? source.checkedAt : attemptedAt, validUntil: source.validUntil }, now);
  let verdict = WIRE_VERDICTS.has(checked.verdict) ? checked.verdict : "unknown";
  if (DEFINITE.has(verdict) && chainStatus !== "valid") verdict = "unknown";
  const status = { certificateSha256, issuerSha256, verdict, chainStatus, checkedAt: checked.checkedAt || attemptedAt };
  if (DEFINITE.has(verdict) && checked.validUntil) status.validUntil = checked.validUntil;
  if (typeof source.detail === "string" && source.detail) status.detail = source.detail.slice(0, 256);
  const revoked = source.revokedIssuerFingerprintSha256;
  if (verdict === "issuer_revoked" && typeof revoked === "string" && SHA256.test(revoked)) status.revokedIssuerSha256 = revoked;
  return status;
}

function parseCertificate(pem, sha256) {
  if (typeof pem !== "string" || pem.length > 32768 || typeof sha256 !== "string" || !SHA256.test(sha256)) throw new Error("invalid certificate");
  const parsed = new X509Certificate(pem);
  if (createHash("sha256").update(parsed.raw).digest("hex") !== sha256) throw new Error("certificate fingerprint mismatch");
  return parsed;
}

/**
 * @returns {Promise<{status: "succeeded", issuerRevocationStatus: object}|{status: "failed", errorMessage: string}>}
 */
async function verifyIssuerRevocation({ identity, check, observedRevocation, checker, now = () => Date.now() }) {
  const invalid = { status: "failed", errorMessage: "issuer revocation check payload is invalid" };
  let leaf, issuer;
  try {
    if (!check || typeof check !== "object" || Array.isArray(check) || Object.keys(check).sort().join() !== [...CHECK_KEYS].sort().join()) return invalid;
    if (check.workspaceId !== identity?.workspaceId || check.agentId !== identity?.agentId || typeof check.requestJobId !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(check.requestJobId)) return invalid;
    leaf = parseCertificate(check.certificatePem, check.certificateSha256);
    issuer = parseCertificate(check.issuerPem, check.issuerSha256);
    if (!leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) return invalid;
  } catch (_) { return invalid; }
  const attemptedAt = new Date(now()).toISOString();
  let observation;
  try {
    const scan = checker ?? await createScanChecker(observedRevocation);
    observation = scan ? await scan({ certificatePem: leaf.toString(), fingerprintSha256: check.certificateSha256, intermediateCertificates: [issuer.toString()] }) : { state: "disabled" };
  } catch (_) {
    return { status: "failed", errorMessage: "issuer revocation check could not run" };
  }
  return { status: "succeeded", issuerRevocationStatus: issuerRevocationStatus({ certificateSha256: check.certificateSha256, issuerSha256: check.issuerSha256, observation, attemptedAt, now: now() }) };
}

module.exports = { issuerRevocationStatus, verifyIssuerRevocation };
