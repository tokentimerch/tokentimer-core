"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createHash, X509Certificate } = require("node:crypto");
const { issuerRevocationStatus, verifyIssuerRevocation } = require("./issuer-verification");

const fixtures = path.join(__dirname, "../verify/fixtures");
const blocks = fs.readFileSync(path.join(fixtures, "chain-leaf-fullchain.crt.pem"), "utf8").match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
const leafPem = new X509Certificate(fs.readFileSync(path.join(fixtures, "chain-leaf.crt.pem"), "utf8")).toString();
const issuerPem = new X509Certificate(blocks[1]).toString();
const otherPem = new X509Certificate(blocks[0]).toString();
const sha = (pem) => createHash("sha256").update(new X509Certificate(pem).raw).digest("hex");
const leafSha = sha(leafPem);
const issuerSha = sha(issuerPem);
const attemptedAt = "2030-01-01T00:00:00.000Z";
const now = Date.parse("2030-01-01T00:01:00.000Z");
const identity = { workspaceId: "ws", agentId: "agent" };
const check = (overrides = {}) => ({ workspaceId: "ws", agentId: "agent", requestJobId: "request-1", certificatePem: leafPem, certificateSha256: leafSha, issuerPem, issuerSha256: issuerSha, ...overrides });
const norm = (observation) => issuerRevocationStatus({ certificateSha256: leafSha, issuerSha256: issuerSha, observation, attemptedAt, now });

test("definite verdicts need a valid chain and a validUntil after checkedAt", () => {
  const good = { verdict: "good", chainStatus: "valid", checkedAt: "2029-12-31T23:59:00.000Z", validUntil: "2030-01-02T00:00:00.000Z" };
  assert.deepEqual(norm(good), { certificateSha256: leafSha, issuerSha256: issuerSha, verdict: "good", chainStatus: "valid", checkedAt: good.checkedAt, validUntil: good.validUntil });
  assert.equal(norm({ ...good, chainStatus: "invalid" }).verdict, "unknown");
  assert.equal(norm({ ...good, validUntil: good.checkedAt }).verdict, "unknown");
  assert.equal(norm({ ...good, validUntil: undefined }).verdict, "unknown");
  assert.equal(norm({ verdict: "revoked", chainStatus: "valid", checkedAt: good.checkedAt }).verdict, "unknown");
});

test("missing or future checkedAt uses the attempt time and absent fields are omitted", () => {
  const plain = norm({ verdict: "unknown" });
  assert.equal(plain.checkedAt, attemptedAt);
  assert.equal(plain.verdict, "unknown");
  assert.equal("validUntil" in plain, false);
  assert.equal("detail" in plain, false);
  assert.equal(norm({ verdict: "good", chainStatus: "valid", checkedAt: "2031-01-01T00:00:00.000Z", validUntil: "2032-01-01T00:00:00.000Z" }).checkedAt, attemptedAt);
  assert.equal(norm("unknown").verdict, "unknown");
});

test("stale evidence keeps its verdict for Core to judge freshness", () => {
  const stale = norm({ verdict: "good", chainStatus: "valid", checkedAt: "2029-01-01T00:00:00.000Z", validUntil: "2029-06-01T00:00:00.000Z" });
  assert.equal(stale.verdict, "good");
  assert.equal(stale.validUntil, "2029-06-01T00:00:00.000Z");
});

test("issuer revocation keeps the revoked issuer only when it is a valid fingerprint", () => {
  const observed = { verdict: "issuer_revoked", chainStatus: "valid", checkedAt: "2029-12-31T23:59:00.000Z", validUntil: "2030-01-02T00:00:00.000Z" };
  assert.equal(norm({ ...observed, revokedIssuerFingerprintSha256: issuerSha }).revokedIssuerSha256, issuerSha);
  assert.equal("revokedIssuerSha256" in norm({ ...observed, revokedIssuerFingerprintSha256: "not-a-hash" }), false);
});

test("disabled and not configured report their state with the attempt time", () => {
  // Addresses that the checker read from the certificate stay on the agent.
  assert.deepEqual(norm({ state: "disabled", endpoints: [{ url: "http://pki.example.test/ca.crl" }], endpointCount: 1, approvedOriginCount: 0 }), { certificateSha256: leafSha, issuerSha256: issuerSha, verdict: "disabled", chainStatus: "unknown", checkedAt: attemptedAt });
  assert.equal(norm({ state: "not_configured" }).verdict, "not_configured");
});

test("long detail is bounded", () => {
  assert.equal(norm({ verdict: "unknown", detail: "x".repeat(400) }).detail.length, 256);
});

test("check rejects a payload with a wrong hash, unexpected keys or another workspace", async () => {
  let called = 0;
  const checker = async () => { called++; return { state: "disabled" }; };
  for (const bad of [check({ certificateSha256: "0".repeat(64) }), check({ issuerSha256: "0".repeat(64) }), { ...check(), extra: 1 }, check({ workspaceId: "other" }), check({ requestJobId: "../x" })]) {
    assert.equal((await verifyIssuerRevocation({ identity, check: bad, checker })).status, "failed");
  }
  assert.equal(called, 0);
});

test("check refuses a leaf that the given issuer did not sign", async () => {
  let called = 0;
  const result = await verifyIssuerRevocation({ identity, check: check({ issuerPem: otherPem, issuerSha256: sha(otherPem) }), checker: async () => { called++; return {}; } });
  assert.equal(result.status, "failed");
  assert.equal("issuerRevocationStatus" in result, false);
  assert.equal(called, 0);
});

test("check reports issuer_revoked and keeps the status without a journal or account", async () => {
  const observed = { verdict: "issuer_revoked", chainStatus: "valid", checkedAt: "2029-12-31T23:59:00.000Z", validUntil: "2030-01-02T00:00:00.000Z", revokedIssuerFingerprintSha256: issuerSha };
  const result = await verifyIssuerRevocation({ identity, check: check(), checker: async (input) => { assert.equal(input.intermediateCertificates.length, 1); return observed; }, now: () => now });
  assert.equal(result.status, "succeeded");
  assert.equal(result.issuerRevocationStatus.verdict, "issuer_revoked");
  assert.equal(result.issuerRevocationStatus.revokedIssuerSha256, issuerSha);
});

test("check treats stale and unconfigured results as succeeded observations", async () => {
  const stale = await verifyIssuerRevocation({ identity, check: check(), checker: async () => ({ verdict: "good", chainStatus: "valid", checkedAt: "2029-01-01T00:00:00.000Z", validUntil: "2029-06-01T00:00:00.000Z" }), now: () => now });
  assert.equal(stale.status, "succeeded");
  assert.equal(stale.issuerRevocationStatus.verdict, "good");
  const disabled = await verifyIssuerRevocation({ identity, check: check(), observedRevocation: { enabled: false }, now: () => now });
  assert.equal(disabled.issuerRevocationStatus.verdict, "disabled");
  const notConfigured = await verifyIssuerRevocation({ identity, check: check(), observedRevocation: { enabled: true, allowedOrigins: [] }, now: () => now });
  assert.equal(notConfigured.issuerRevocationStatus.verdict, "not_configured");
});

test("a checker failure is a failed run with no status", async () => {
  const result = await verifyIssuerRevocation({ identity, check: check(), checker: async () => { throw new Error("down"); } });
  assert.deepEqual(result, { status: "failed", errorMessage: "issuer revocation check could not run" });
});

test("the check module has no path to the journal, the helper or the account", () => {
  const source = fs.readFileSync(path.join(__dirname, "issuer-verification.js"), "utf8");
  assert.doesNotMatch(source, /issuer-journal|issuer-helper|issuer-execution|acme-revoke|issuerRevocationMappings/);
});
