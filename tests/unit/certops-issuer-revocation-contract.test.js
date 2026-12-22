"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { validateSignedJob } = require("../../packages/contracts/certops/validate-signed-job.cjs");

function fixture() {
  const pem = "-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----\n";
  const workspaceId = "123e4567-e89b-12d3-a456-426614174000";
  return {
    schemaVersion: 1, jobId: "job-1", workspaceId, agentId: "agent-1",
    action: "revoke-from-issuer", mode: "real", requestedAt: "2026-01-01T00:00:00Z",
    payload: { issuerRevocation: { workspaceId, registrationId: "registration-1", agentId: "agent-1", operationId: "operation-1", accountId: "account-1", accountUri: "https://ca.example/acct/1", directoryUrl: "https://ca.example/directory", certificatePem: pem, certificateSha256: "a".repeat(64), issuerPem: pem, issuerSha256: "b".repeat(64), reason: 1 } },
  };
}

test("issuer revocation accepts only its typed snapshot", () => {
  const job = fixture();
  assert.equal(validateSignedJob(job).valid, true);
  for (const mutation of [
    x => { delete x.payload.issuerRevocation.accountId; },
    x => { x.payload.issuerRevocation.agentId = "other-agent"; },
    x => { x.payload.issuerRevocation.workspaceId = "123e4567-e89b-12d3-a456-426614174001"; },
    x => { x.payload.issuerRevocation.accountDirectory = "/tmp/accounts"; },
    x => { x.payload.issuerRevocation.approvedOrigin = "https://ca.example"; },
    x => { x.payload.issuerRevocation.privateKey = "secret"; },
    x => { x.payload.issuerRevocation.certificateSha256 = "invalid"; },
    x => { x.payload.issuerRevocation.directoryUrl = "http://ca.example"; },
    x => { x.payload.issuerRevocation.issuerPem = "private material"; },
    x => { x.payload.issuerRevocation.reason = 2; },
  ]) {
    const invalid = fixture(); mutation(invalid);
    assert.equal(validateSignedJob(invalid).valid, false);
  }
});

test("agent result accepts only a bounded public issuance receipt", () => {
  const validate = require("../../packages/agent/vendor/contracts/agent-protocol-validator.generated.js");
  const snapshot = fixture().payload.issuerRevocation;
  const receipt = Object.fromEntries(["operationId", "accountId", "accountUri", "directoryUrl", "certificatePem", "certificateSha256", "issuerPem", "issuerSha256"].map(k => [k, snapshot[k]]));
  const message = { schemaVersion: 1, protocolVersion: "1.0.0", messageType: "result", agentId: "agent-1", sentAt: "2026-01-01T00:00:00Z", body: { jobId: "job-1", attemptId: "attempt-1", status: "succeeded", fileAcmeIssuanceReceipt: receipt } };
  assert.equal(validate(message), true, JSON.stringify(validate.errors));
  for (const mutation of [
    r => { delete r.accountId; },
    r => { r.privateKey = "secret"; },
    r => { r.workspaceId = "unexpected"; },
    r => { r.directoryUrl = "https://"; },
    r => { r.certificatePem += "-----BEGIN PRIVATE KEY-----"; },
    r => { r.issuerSha256 = "invalid"; },
  ]) {
    const invalid = structuredClone(message); mutation(invalid.body.fileAcmeIssuanceReceipt);
    assert.equal(validate(invalid), false);
  }
});

test("signed Certbot account tuple is optional and limited to file ACME renewal", () => {
  const job = { schemaVersion: 1, jobId: "job-1", workspaceId: "123e4567-e89b-12d3-a456-426614174000", agentId: "agent-1", certificateId: "cert-1", action: "renew", target: { type: "domain", reference: "example.com" }, keyMode: "agent-local", requestedAt: "2026-01-01T00:00:00Z" };
  assert.equal(validateSignedJob(job).valid, true);
  job.certbotAccount = { accountId: "account-1", accountUri: "https://ca.example/acct/1", directoryUrl: "https://ca.example/directory" };
  assert.equal(validateSignedJob(job).valid, true, JSON.stringify(validateSignedJob(job).errors));
  for (const mutation of [
    x => { x.certbotAccount.accountDirectory = "/tmp/accounts"; },
    x => { x.certbotAccount.privateKey = "secret"; },
    x => { delete x.certbotAccount.accountId; },
    x => { x.action = "deploy"; },
    x => { x.acmeKind = "acme.sh"; },
    x => { x.issuerKind = "adcs"; },
    x => { x.keyMode = "os-store-managed"; },
  ]) { const invalid = structuredClone(job); mutation(invalid); assert.equal(validateSignedJob(invalid).valid, false); }
});
