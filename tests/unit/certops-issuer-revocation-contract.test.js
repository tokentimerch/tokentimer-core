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

test("a signed status check names the exact certificate and carries no ACME authority", () => {
  const check = () => {
    const job = fixture();
    const { workspaceId, agentId, certificatePem, certificateSha256, issuerPem, issuerSha256 } = job.payload.issuerRevocation;
    job.action = "verify-issuer-revocation";
    job.payload = { issuerRevocationCheck: { workspaceId, agentId, requestJobId: "123e4567-e89b-12d3-a456-426614174009",
      certificatePem, certificateSha256, issuerPem, issuerSha256 } };
    return job;
  };
  assert.equal(validateSignedJob(check()).valid, true, JSON.stringify(validateSignedJob(check()).errors));
  for (const mutation of [
    x => { x.payload.issuerRevocationCheck.workspaceId = "123e4567-e89b-12d3-a456-426614174001"; },
    x => { x.payload.issuerRevocationCheck.agentId = "other-agent"; },
    x => { x.payload.issuerRevocationCheck.accountUri = "https://ca.example/acct/1"; },
    x => { x.payload.issuerRevocationCheck.directoryUrl = "https://ca.example/directory"; },
    x => { x.payload.issuerRevocationCheck.reason = 1; },
    x => { delete x.payload.issuerRevocationCheck.requestJobId; },
    x => { delete x.payload.issuerRevocationCheck.issuerPem; },
    x => { x.payload.issuerRevocation = fixture().payload.issuerRevocation; },
    x => { x.action = "revoke-from-issuer"; },
  ]) {
    const invalid = check(); mutation(invalid);
    assert.equal(validateSignedJob(invalid).valid, false, String(mutation));
  }
});

test("agent result accepts only a bounded revocation status", () => {
  const validate = require("../../packages/agent/vendor/contracts/agent-protocol-validator.generated.js");
  const status = { certificateSha256: "a".repeat(64), issuerSha256: "b".repeat(64), verdict: "revoked", chainStatus: "valid",
    checkedAt: "2026-01-01T00:00:00Z", validUntil: "2026-01-02T00:00:00Z", detail: "checked" };
  const message = { schemaVersion: 1, protocolVersion: "1.0.0", messageType: "result", agentId: "agent-1", sentAt: "2026-01-01T00:00:00Z",
    body: { jobId: "job-1", attemptId: "attempt-1", status: "succeeded", issuerRevocationStatus: status } };
  assert.equal(validate(message), true, JSON.stringify(validate.errors));
  for (const mutation of [
    s => { delete s.issuerSha256; },
    s => { s.verdict = "accepted"; },
    s => { s.chainStatus = "trusted"; },
    s => { s.checkedAt = "yesterday"; },
    s => { s.detail = "x".repeat(257); },
    s => { s.certificatePem = "unexpected"; },
  ]) {
    const invalid = structuredClone(message); mutation(invalid.body.issuerRevocationStatus);
    assert.equal(validate(invalid), false, String(mutation));
  }
});

test("a status check is created only by its dedicated service", async () => {
  const { createCertificateJob } = require("../../apps/api/services/certops/jobs");
  const exact = { client: { query: async () => { throw new Error("reached the database"); } }, workspaceId: "123e4567-e89b-12d3-a456-426614174000",
    operation: "verify-issuer-revocation", source: "control-plane", mode: "real", subjectType: "external",
    subjectId: "123e4567-e89b-12d3-a456-426614174009", assignedAgentId: "123e4567-e89b-12d3-a456-426614174008" };
  for (const change of [{}, { allowIssuerRevocationCheck: true, source: "api" }, { allowIssuerRevocationCheck: true, mode: "dry_run" },
    { allowIssuerRevocationCheck: true, assignedAgentId: null }, { allowIssuerRevocationCheck: true, subjectId: "example.com" },
    { allowIssuerRevocationCheck: true, payload: { reason: 1 } }]) {
    await assert.rejects(createCertificateJob({ ...exact, ...change }), { code: "CERTOPS_JOB_OPERATION_INVALID" });
  }
  await assert.rejects(createCertificateJob({ ...exact, allowIssuerRevocationCheck: true }), /reached the database/);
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

test("a revocation is offered by self-hosted Core only, before any database access", async () => {
  const jobs = require("../../apps/api/services/certops/issuerRevocationJobs");
  const { readIssuerRevocation } = require("../../apps/api/services/certops/issuerRevocationRead");
  const { requestStatusCheck, sweepIssuerRevocations } = require("../../apps/api/services/certops/issuerRevocationVerification");
  for (const env of [{}, { TT_MODE: "core" }, { TT_MODE: "oss", TT_DEPLOYMENT: "self-hosted" }]) {
    assert.equal(jobs.isCoreIssuerRevocationDeployment(env), true, JSON.stringify(env));
  }
  const unexpected = { query() { throw new Error("unexpected query"); }, connect() { throw new Error("unexpected connection"); } };
  const agent = { id: "agent-1" };
  const job = { requested_by_user_id: 1, source: "api", assigned_agent_id: agent.id, subject_id: "123e4567-e89b-12d3-a456-426614174000",
    payload: { issuerRevocation: { reason: 1, certificateSha256: "a".repeat(64) } } };
  await assert.rejects(jobs.authorizeIssuerRevocation(unexpected, job, agent, { TT_MODE: "core" }), /unexpected query/);
  for (const env of [
    { TT_MODE: "enterprise" }, { TT_MODE: "cloud" }, { TT_MODE: "oss", TT_VARIANT: "enterprise" },
    { TT_MODE: "core", TT_DEPLOYMENT: "cloud" }, { TT_DEPLOYMENT: "hosted" }, { TT_MODE: "unrecognized" },
  ]) {
    assert.equal(jobs.isCoreIssuerRevocationDeployment(env), false, JSON.stringify(env));
    const unavailable = { code: "CERTOPS_ISSUER_REVOCATION_UNAVAILABLE", statusCode: 404 };
    await assert.rejects(jobs.requestIssuerRevocation({ env, userId: 1 }), unavailable);
    await assert.rejects(jobs.confirmIssuerRevocationAgain({ env, userId: 1 }), unavailable);
    await assert.rejects(readIssuerRevocation({ env, db: unexpected }), unavailable);
    await assert.rejects(requestStatusCheck({ env, userId: 1 }), unavailable);
    await assert.doesNotReject(sweepIssuerRevocations({ env, dbPool: unexpected }));
    assert.deepEqual(await jobs.authorizeIssuerRevocation(unexpected, job, agent, env), { state: "unavailable" });
  }
});
