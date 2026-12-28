"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { getEventListeners } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { hashDeploymentDestinationValidation } = require("../../../contracts/certops/deployment-destination.cjs");
const { drainOutbox, enqueueOutboxEntry, listOutboxEntries } = require("../outbox");

const {
  ROUTES,
  AgentProtocolError,
  AGENT_PROTOCOL_ERROR_CODES,
  validateEnvelopeShape,
  jitteredDelay,
  withRetry,
  startPollLoop,
  createCaAwareFetch,
  createProtocolClient,
  createCredentialRotationCandidate,
  parseServerUrl,
  readClaimLogStream,
} = require("./index.js");

const CREDENTIAL = "ttagent_agent-1_0123456789abcdef";

let originalFetch;

test.beforeEach(() => {
  originalFetch = global.fetch;
});

test.afterEach(() => {
  global.fetch = originalFetch;
});

/**
 * Builds a fake fetch that records every call and returns a queued
 * Response-like object ({ ok, status, json: async () => ... }) per call.
 */
function stubFetch(responses) {
  const calls = [];
  let index = 0;
  global.fetch = (url, init) => {
    const entry = responses[Math.min(index, responses.length - 1)];
    index += 1;
    calls.push({ url, init, parsedBody: init?.body ? JSON.parse(init.body) : null });
    if (entry.throws) {
      throw entry.throws;
    }
    return Promise.resolve({
      ok: entry.status >= 200 && entry.status < 300,
      status: entry.status,
      headers: { get: (name) => entry.headers?.[name.toLowerCase()] ?? null },
      json: () => Promise.resolve(entry.json ?? {}),
    });
  };
  return calls;
}

test("register: validates and returns the full response before persistence", async () => {
  const calls = stubFetch([
    {
      status: 201,
      json: { agentId: "agent-1", credential: CREDENTIAL, protocolVersion: "1.0.0" },
    },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => null,
  });

  const result = await client.register({
    bootstrapToken: "raw-bootstrap-token",
    bootstrapTokenId: "bst_abc123",
    agentVersion: "0.1.0",
    hostname: "host-1",
    platform: "linux",
    nodeVersion: "v22.0.0",
    declaredTargetSelectors: ["example.com"],
    declaredCommandProfileNames: ["nginx-reload"],
    registrationId: "550e8400-e29b-41d4-a716-446655440000",
  });

  assert.equal(result.agentId, "agent-1");
  assert.equal(result.credential, CREDENTIAL);
  assert.equal(result.protocolVersion, "1.0.0");

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `https://example.test${ROUTES.REGISTER}`);
  assert.equal(calls[0].init.headers.authorization, "Bearer raw-bootstrap-token");
  assert.equal(calls[0].parsedBody.messageType, "register");
  assert.equal(calls[0].parsedBody.body.bootstrapTokenId, "bst_abc123");
  assert.equal(calls[0].parsedBody.body.agentVersion, "0.1.0");
  assert.equal(calls[0].parsedBody.body.registrationId, "550e8400-e29b-41d4-a716-446655440000");
  assert.equal(calls[0].parsedBody.schemaVersion, 1);
});

test("register: accepts a credential whose embedded id differs from agentId (server mints it independently)", async () => {
  // Mirrors the real API: apps/api/services/certops/agentCredentials.js mints
  // the credential's id segment as an unrelated random secret, never derived
  // from (and never expected to equal) the agent-declared agentId.
  const unrelatedCredential = "ttagent_00112233445566ff_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const calls = stubFetch([
    {
      status: 201,
      json: { agentId: "agent-1", credential: unrelatedCredential, protocolVersion: "1.0.0" },
    },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => null,
  });

  const result = await client.register({
    bootstrapToken: "raw-bootstrap-token",
    bootstrapTokenId: "bst_abc123",
    agentVersion: "0.1.0",
  });

  assert.equal(result.agentId, "agent-1");
  assert.equal(result.credential, unrelatedCredential);
  assert.equal(calls.length, 1);
});

test("register: rejects malformed or unexpected response fields", async () => {
  stubFetch([
    {
      status: 201,
      json: {
        agentId: "agent-1",
        credential: CREDENTIAL,
        protocolVersion: "1.0.0",
        serverControlledSecret: "do-not-persist",
      },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
  });
  await assert.rejects(
    () => client.register({ bootstrapToken: "bootstrap-token", bootstrapTokenId: "bst_1", agentVersion: "0.1.0" }),
    (err) => {
      assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
      return true;
    },
  );
});

test("heartbeat: HTTP 410 resolves to { retired: true } without throwing", async () => {
  stubFetch([{ status: 410, json: {} }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const result = await client.heartbeat({ agentVersion: "0.1.0" });
  assert.deepEqual(result, { retired: true });
});

test("heartbeat: clockOffsetMs is carried on the envelope when provided", async () => {
  const calls = stubFetch([{ status: 200, json: {} }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.heartbeat({ agentVersion: "0.1.0", clockOffsetMs: -125 });
  assert.equal(calls[0].parsedBody.clockOffsetMs, -125);

  await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(calls[1].parsedBody.clockOffsetMs, null);
});

test("heartbeat: other non-2xx throws AgentProtocolError with code http_error", async () => {
  stubFetch([{ status: 500, json: { error: "boom" } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await assert.rejects(
    () => client.heartbeat({ agentVersion: "0.1.0" }),
    (err) => {
      assert.ok(err instanceof AgentProtocolError);
      assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR);
      assert.equal(err.status, 500);
      return true;
    },
  );
});

test("heartbeat: network failure throws AgentProtocolError with code network_error", async () => {
  stubFetch([{ throws: new Error("ECONNRESET") }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await assert.rejects(
    () => client.heartbeat({ agentVersion: "0.1.0" }),
    (err) => {
      assert.ok(err instanceof AgentProtocolError);
      assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR);
      return true;
    },
  );
});

test("claim: returns jobs array from response and sends claimBody", async () => {
  const calls = stubFetch([
    { status: 200, json: { jobs: [{ jobId: "job-1" }, { jobId: "job-2" }] } },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const jobs = await client.claim({ maxJobs: 2, supportedActions: ["renew", "reload"] });
  assert.deepEqual(jobs, [{ jobId: "job-1" }, { jobId: "job-2" }]);

  assert.equal(calls[0].url, `https://example.test${ROUTES.CLAIM}`);
  assert.equal(calls[0].init.headers.authorization, `Bearer ${CREDENTIAL}`);
  assert.equal(calls[0].parsedBody.messageType, "claim");
  assert.equal(calls[0].parsedBody.body.maxJobs, 2);
  assert.deepEqual(calls[0].parsedBody.body.supportedActions, ["renew", "reload"]);
});

test("claim: missing jobs field in response returns empty array", async () => {
  stubFetch([{ status: 200, json: {} }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const jobs = await client.claim({ maxJobs: 1 });
  assert.deepEqual(jobs, []);
});

test("claim: a server without logStreams leaves every job without a log offer", async () => {
  stubFetch([{ status: 200, json: { jobs: [{ jobId: "job-1" }] } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const [job] = await client.claim({ maxJobs: 1 });
  assert.deepEqual(job, { jobId: "job-1" });
  assert.equal(readClaimLogStream(job), null);
});

test("claim: log offers pair with jobs by position and never enter the job object", async () => {
  stubFetch([
    {
      status: 200,
      json: {
        jobs: [{ jobId: "job-1" }, { jobId: "job-2" }],
        logStreams: [{ enabled: true, maxBatchBytes: 32768 }, { enabled: false }],
      },
    },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const jobs = await client.claim({ maxJobs: 2 });
  assert.deepEqual(jobs, [{ jobId: "job-1" }, { jobId: "job-2" }]);
  assert.deepEqual(readClaimLogStream(jobs[0]), { enabled: true, maxBatchBytes: 32768 });
  assert.deepEqual(readClaimLogStream(jobs[1]), { enabled: false, maxBatchBytes: 64 * 1024 });
});

test("reportResult: accepts dry_run_complete as a valid result status", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "dry_run_complete",
  });

  assert.equal(calls[0].parsedBody.body.status, "dry_run_complete");
});

test("reportResult: accepts orphaned_unknown_effect as a valid result status", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "orphaned_unknown_effect",
    errorMessage: "first-ever deployment: operator reconciliation required",
  });

  assert.equal(calls[0].parsedBody.body.status, "orphaned_unknown_effect");
});

test("renewLease: POSTs plain body to jobs/:jobId/lease with claimId and sequence", async () => {
  const calls = stubFetch([
    {
      status: 200,
      json: {
        ok: true,
        jobId: "job-1",
        status: "running",
        claimId: "claim-1",
        leaseExpiresAt: "2026-07-24T12:15:00.000Z",
        leaseRenewedAt: "2026-07-24T12:00:00.000Z",
        nonceExpiresAt: "2026-07-24T13:20:00.000Z",
      },
    },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const result = await client.renewLease({ jobId: "job-1", claimId: "claim-1" });
  assert.equal(result.ok, true);
  assert.equal(result.status, "running");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `https://example.test${ROUTES.LEASE}/job-1/lease`);
  assert.equal(calls[0].init.headers.authorization, `Bearer ${CREDENTIAL}`);
  assert.equal(calls[0].parsedBody.claimId, "claim-1");
  assert.equal(calls[0].parsedBody.sequence, 1);
  assert.equal("messageType" in calls[0].parsedBody, false);
});

test("renewLease: 409 and 410 return distinguishable soft failures without throwing", async () => {
  stubFetch([
    {
      status: 409,
      json: {
        error: "Lease renew does not match the current claim for this job",
        code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH",
      },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  assert.deepEqual(
    await client.renewLease({ jobId: "job-1", claimId: "claim-wrong" }),
    {
      ok: false,
      status: 409,
      code: "CERTOPS_AGENT_CLAIM_OWNERSHIP_MISMATCH",
    },
  );

  stubFetch([{ status: 410, json: { code: "CERTOPS_AGENT_RETIRED" } }]);
  const retiredClient = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  assert.deepEqual(
    await retiredClient.renewLease({ jobId: "job-1", claimId: "claim-1" }),
    { ok: false, status: 410, code: "CERTOPS_AGENT_RETIRED" },
  );
});

test("register/heartbeat/claim: accept and forward supportedDnsProviders", async () => {
  const calls = stubFetch([
    {
      status: 201,
      json: { agentId: "agent-1", credential: CREDENTIAL, protocolVersion: "1.0.0" },
    },
    { status: 200, json: { ok: true } },
    { status: 200, json: { jobs: [] } },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.register({
    bootstrapToken: "raw-bootstrap-token",
    bootstrapTokenId: "bst_abc123",
    agentVersion: "0.1.0",
    declaredTargetSelectors: [],
    declaredCommandProfileNames: [],
    supportedDnsProviders: ["cloudflare", "route53"],
  });
  await client.heartbeat({
    agentVersion: "0.1.0",
    supportedDnsProviders: ["cloudflare", "route53"],
  });
  await client.claim({
    maxJobs: 1,
    supportedActions: ["renew"],
    supportedDnsProviders: ["cloudflare", "route53"],
  });

  assert.deepEqual(calls[0].parsedBody.body.supportedDnsProviders, ["cloudflare", "route53"]);
  assert.deepEqual(calls[1].parsedBody.body.supportedDnsProviders, ["cloudflare", "route53"]);
  assert.deepEqual(calls[2].parsedBody.body.supportedDnsProviders, ["cloudflare", "route53"]);
});

test("heartbeat: accepts and forwards declaredCapabilities, omits when absent", async () => {
  const calls = stubFetch([
    { status: 200, json: { ok: true } },
    { status: 200, json: { ok: true } },
    { status: 200, json: { ok: true } },
    { status: 200, json: { ok: true } },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.heartbeat({
    agentVersion: "0.1.0",
    declaredCapabilities: ["evidence-claim-binding-v1", "windows-cert-store-v1"],
  });
  assert.deepEqual(calls[0].parsedBody.body.declaredCapabilities, [
    "evidence-claim-binding-v1",
    "windows-cert-store-v1",
  ]);

  await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal("declaredCapabilities" in calls[1].parsedBody.body, false);

  await client.heartbeat({
    agentVersion: "0.1.0",
    declaredTargetSelectors: ["www.example.com"],
  });
  assert.deepEqual(calls[2].parsedBody.body.declaredTargetSelectors, ["www.example.com"]);

  await client.heartbeat({
    agentVersion: "0.1.0",
    declaredTargetSelectors: [],
  });
  assert.equal("declaredTargetSelectors" in calls[3].parsedBody.body, false);
});

test("heartbeat: distinguishes omitted operations from explicit execution disable", async () => {
  const calls = stubFetch([{ status: 200, json: { ok: true } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => CREDENTIAL });
  await client.heartbeat({ agentVersion: "0.1.0" });
  await client.heartbeat({ agentVersion: "0.1.0", supportedOperations: ["noop"] });
  await client.heartbeat({ agentVersion: "0.1.0", supportedOperations: [] });
  assert.equal("supportedOperations" in calls[0].parsedBody.body, false);
  assert.deepEqual(calls[1].parsedBody.body.supportedOperations, ["noop"]);
  assert.deepEqual(calls[2].parsedBody.body.supportedOperations, []);
  await assert.rejects(client.heartbeat({ agentVersion: "0.1.0", supportedOperations: ["unsupported-operation"] }));
  assert.equal(calls.length, 3);
});

test("reportResult: sends correct envelope shape (messageType + resultBody fields)", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "succeeded",
    keyRotated: true,
    clockOffsetMs: 42,
  });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `https://example.test${ROUTES.RESULTS}`);
  assert.equal(calls[0].parsedBody.messageType, "result");
  assert.equal(calls[0].parsedBody.clockOffsetMs, 42);
  assert.equal(calls[0].parsedBody.body.jobId, "job-1");
  assert.equal(calls[0].parsedBody.body.attemptId, "attempt-1");
  assert.equal(calls[0].parsedBody.body.status, "succeeded");
  assert.equal(calls[0].parsedBody.body.keyRotated, true);
  assert.equal(calls[0].parsedBody.body.rejectionReason, null);
  assert.equal("preflightResult" in calls[0].parsedBody.body, false);
  assert.equal("enrollmentResult" in calls[0].parsedBody.body, false);
  assert.equal("cleanupReceipt" in calls[0].parsedBody.body, false);
});

test("reportResult: forwards preflight and enrollment results when provided", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  const preflightResult = {
    caConfig: "ca.example\\Issuing CA",
    template: "WebServer",
    templateCheck: { verdict: "safe", reasons: [] },
    caCheck: { verdict: "safe", reasons: [], operatorAttested: false },
    caCertificates: [],
  };
  const enrollmentResult = { state: "issued" };

  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "succeeded",
    preflightResult,
    enrollmentResult,
  });

  assert.deepEqual(calls[0].parsedBody.body.preflightResult, preflightResult);
  assert.deepEqual(calls[0].parsedBody.body.enrollmentResult, enrollmentResult);
});

for (const method of ["vault-kv2-soft-delete", "openbao-kv2-soft-delete"]) {
  test(`cleanup result survives durable outbox and protocol serialization: ${method}`, async t => {
    const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
    const { enqueueOutboxEntry, listOutboxEntries, transmitOutboxEntry } = require("../outbox");
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tt-cleanup-result-"));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
    const client = createProtocolClient({serverUrl:"https://example.test",agentId:"agent-1",protocolVersion:"1.0.0",getCredential:()=>CREDENTIAL});
    const id = "12345678-1234-4123-8123-123456789abc";
    const cleanupReceipt = {schemaVersion:1,workspaceId:id,cleanupId:id,groupId:id,materialVersionId:id,providerVersion:7,method,softDeleted:true,observedAt:"2026-11-09T00:00:00.000Z"};
    const result = {jobId:"job-1",attemptId:"attempt-1",claimId:"claim-1",nonce:"nonce-0123456789abcdef",status:"succeeded",cleanupReceipt};
    enqueueOutboxEntry(dir, { result });
    const [persisted] = listOutboxEntries(dir);
    assert.deepEqual(persisted.result.cleanupReceipt,cleanupReceipt);
    await transmitOutboxEntry(persisted,client);
    assert.deepEqual(calls[0].parsedBody.body.cleanupReceipt,cleanupReceipt);
    assert.equal(calls[0].parsedBody.body.claimId,"claim-1");
    assert.equal(calls[0].parsedBody.body.nonce,"nonce-0123456789abcdef");
    await assert.rejects(client.reportResult({...result,cleanupReceipt:{...cleanupReceipt,softDeleted:false}}), {code:AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE});
    assert.equal(calls.length,1,"invalid receipts must never be sent");
  });
}

test("reportResult: sends only closed, claim-bound historical destination receipts", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  const observation = { state: "inconclusive", observedStateSha256: null, affectedServiceRefs: [] };
  const receipt = { version: 1, observation, bindingSha256: "a".repeat(64) };
  const result = {
    jobId: "job-1", attemptId: "claim-1", claimId: "claim-1", nonce: "nonce-0123456789abcdef",
    status: "succeeded", deploymentDestinationObservationReceipt: receipt,
  };
  await client.reportResult(result);
  assert.deepEqual(calls[0].parsedBody.body.deploymentDestinationObservationReceipt, receipt);
  assert.equal(calls[0].parsedBody.body.claimId, result.claimId);
  for (const invalid of [
    { ...result, claimId: null },
    { ...result, status: "blocked" },
    { ...result, deploymentDestinationObservationReceipt: {
      ...receipt, observation: { ...observation, state: "observed" },
    } },
  ]) {
    await assert.rejects(client.reportResult(invalid), { code: AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE });
  }
  assert.equal(calls.length, 1);
});

test("reportResult: validates status and scope for synthetic destination execution receipts", async () => {
  const calls = stubFetch([
    { status: 202, json: { accepted: true } },
    { status: 202, json: { accepted: true } },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  const scope = { jobId: "job-1", attemptId: "claim-1", claimId: "claim-1", nonce: "nonce-0123456789abcdef" };
  const confirmed = {
    state: "confirmed", verifiedFingerprintSha256: "a".repeat(64),
    verifiedServiceRefs: ["portal-https"], verificationSha256: "b".repeat(64),
  };
  const unknown = { state: "unknown" };
  const typedResult = (outcome, status) => ({
    ...scope, status,
    deploymentDestinationExecutionReceipt: {
      version: 1, intendedEffectSha256: "c".repeat(64), outcome, bindingSha256: "d".repeat(64),
    },
  });
  const succeeded = typedResult(confirmed, "succeeded");
  const orphaned = typedResult(unknown, "orphaned_unknown_effect");
  await client.reportResult(succeeded);
  await client.reportResult(orphaned);
  for (const [index, result] of [succeeded, orphaned].entries()) {
    assert.equal(calls[index].parsedBody.body.status, result.status);
    assert.equal(calls[index].parsedBody.body.claimId, scope.claimId);
    assert.equal(calls[index].parsedBody.body.nonce, scope.nonce);
    assert.deepEqual(calls[index].parsedBody.body.deploymentDestinationExecutionReceipt,
      result.deploymentDestinationExecutionReceipt);
  }
  const observationReceipt = {
    version: 1, observation: { state: "inconclusive", observedStateSha256: null, affectedServiceRefs: [] },
    bindingSha256: "e".repeat(64),
  };
  for (const invalid of [
    typedResult(confirmed, "orphaned_unknown_effect"),
    typedResult(unknown, "succeeded"),
    typedResult(unknown, "blocked"),
    typedResult({ ...confirmed, verificationSha256: null }, "succeeded"),
    typedResult({ ...unknown, verifiedServiceRefs: [] }, "orphaned_unknown_effect"),
    { ...succeeded, claimId: null },
    { ...succeeded, attemptId: "different-attempt" },
    { ...succeeded, nonce: null },
    { ...succeeded, deploymentDestinationObservationReceipt: observationReceipt },
  ]) {
    await assert.rejects(client.reportResult(invalid), { code: AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE });
  }
  assert.equal(calls.length, 2);
});

function destinationValidationFixture() {
  const dispatch = {
    agentId: "agent-1",
    jobId: "destination-validation-job",
    claimId: "destination-validation-claim",
    workspaceId: "11111111-2222-4333-8444-555555555555",
    deploymentDestination: {
      version: 1,
      zoneRef: "zone-1",
      destinationKind: "test-appliance",
      destinationRef: "portal-1",
      materialRef: "material-1",
      materialRevision: "revision-2",
      fingerprintSha256: "a".repeat(64),
    },
  };
  const validation = {
    configurationSha256: "b".repeat(64),
    trustSha256: "c".repeat(64),
    observedStateSha256: "d".repeat(64),
    planSha256: "e".repeat(64),
    affectedServiceRefs: ["portal-https"],
    permittedEffects: ["replace-certificate"],
  };
  const nonce = "destination-validation-nonce-001";
  const result = {
    jobId: dispatch.jobId,
    claimId: dispatch.claimId,
    attemptId: dispatch.claimId,
    nonce,
    status: "succeeded",
    deploymentDestinationValidation: {
      version: 1, validation, bindingSha256: hashDeploymentDestinationValidation(dispatch, validation),
    },
  };
  // The composed caller uses independently retained, verified dispatch context.
  const verifiesReceipt = (context) => context.agentId === dispatch.agentId &&
    context.jobId === dispatch.jobId && context.claimId === dispatch.claimId &&
    context.attemptId === dispatch.claimId && context.nonce === nonce && context.status === "succeeded" &&
    context.receipt.bindingSha256 === hashDeploymentDestinationValidation(dispatch, context.receipt.validation);
  return { result, verifiesReceipt };
}

const destinationProtocolOptions = {
  serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0",
  getCredential: () => CREDENTIAL,
};
const ordinaryResult = { jobId: "ordinary-job", attemptId: "ordinary-attempt", status: "succeeded" };
const destinationValidationDenied = () => ({
  code: AGENT_PROTOCOL_ERROR_CODES.DESTINATION_VALIDATION_RECEIPT_UNAUTHORIZED,
});

test("destination validation receipt: checks authority after the preceding fetch settles", async () => {
  const { result, verifiesReceipt } = destinationValidationFixture();
  const predecessorStarted = Promise.withResolvers();
  const releasePredecessor = Promise.withResolvers();
  const receiptCredentialRead = Promise.withResolvers();
  const calls = [];
  let credentialReads = 0;
  let guardCalls = 0;
  let sequence = 0;
  let authorized = true;
  const client = createProtocolClient({
    ...destinationProtocolOptions,
    getCredential: () => {
      if (++credentialReads === 2) receiptCredentialRead.resolve();
      return CREDENTIAL;
    },
    sequenceAllocator: { next: () => ++sequence },
    fetchImpl: async (url, init) => {
      calls.push({ route: new URL(url).pathname, sequence: JSON.parse(init.body).sequence });
      if (calls.length === 1) {
        predecessorStarted.resolve();
        await releasePredecessor.promise;
      }
      return Response.json({});
    },
    authorizeDestinationValidationReceipt: (context) => {
      guardCalls += 1;
      return authorized && verifiesReceipt(context) ? () => authorized : null;
    },
  });
  const heartbeat = client.heartbeat({ agentVersion: "0.1.0" });
  await predecessorStarted.promise;
  const denied = assert.rejects(client.reportResult(result), destinationValidationDenied());
  await receiptCredentialRead.promise;
  await new Promise(setImmediate);
  try {
    assert.equal(guardCalls, 0);
    assert.equal(sequence, 1);
  } finally {
    authorized = false;
    releasePredecessor.resolve();
    await Promise.all([heartbeat, denied]);
  }
  assert.equal(guardCalls, 1);
  assert.equal(sequence, 1);
  assert.deepEqual(calls, [{ route: ROUTES.HEARTBEAT, sequence: 1 }]);

  await client.heartbeat({ agentVersion: "0.1.0" });
  await client.reportResult(ordinaryResult);
  assert.equal(guardCalls, 1);
  assert.deepEqual(calls.slice(1), [
    { route: ROUTES.HEARTBEAT, sequence: 2 },
    { route: ROUTES.RESULTS, sequence: 3 },
  ]);
});

test("destination validation receipt: checks authority after a pending credential read", async () => {
  const { result, verifiesReceipt } = destinationValidationFixture();
  const credentialRead = Promise.withResolvers();
  const credential = Promise.withResolvers();
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  let authorized = true;
  let guardCalls = 0;
  let sequence = 0;
  const client = createProtocolClient({
    ...destinationProtocolOptions,
    getCredential: () => {
      credentialRead.resolve();
      return credential.promise;
    },
    sequenceAllocator: { next: () => ++sequence },
    authorizeDestinationValidationReceipt: (context) => {
      guardCalls += 1;
      return authorized && verifiesReceipt(context) ? () => authorized : null;
    },
  });
  const denied = assert.rejects(client.reportResult(result), destinationValidationDenied());
  await credentialRead.promise;
  try {
    assert.equal(guardCalls, 0);
    assert.equal(sequence, 0);
    assert.equal(calls.length, 0);
  } finally {
    authorized = false;
    credential.resolve(CREDENTIAL);
    await denied;
  }
  assert.equal(guardCalls, 1);
  assert.equal(sequence, 0);
  assert.equal(calls.length, 0);
});

test("destination validation receipt: authorizes the exact frozen snapshot and claim", async () => {
  const { result, verifiesReceipt } = destinationValidationFixture();
  const expected = structuredClone(result);
  const credentialRead = Promise.withResolvers();
  const credential = Promise.withResolvers();
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const contexts = [];
  const abort = new AbortController();
  const options = {
    ...destinationProtocolOptions,
    signal: abort.signal,
    getCredential: () => {
      credentialRead.resolve();
      return credential.promise;
    },
  };
  const client = createProtocolClient({
    ...options,
    authorizeDestinationValidationReceipt: (context) => {
      contexts.push(context);
      return verifiesReceipt(context) ? () => true : null;
    },
  });
  const accepted = client.reportResult(result);
  await credentialRead.promise;
  result.deploymentDestinationValidation.validation.planSha256 = "f".repeat(64);
  result.deploymentDestinationValidation.validation.affectedServiceRefs.push("another-service");
  credential.resolve(CREDENTIAL);
  assert.deepEqual(await accepted, { accepted: true });

  const [context] = contexts;
  assert.deepEqual(Object.keys(context).sort(), [
    "agentId", "attemptId", "claimId", "jobId", "nonce", "receipt", "signal", "status",
  ]);
  assert(Object.isFrozen(context));
  assert(Object.isFrozen(context.receipt));
  assert(Object.isFrozen(context.receipt.validation));
  assert(Object.isFrozen(context.receipt.validation.affectedServiceRefs));
  assert(context.signal instanceof AbortSignal);
  assert.equal(context.signal.aborted, false);
  assert.deepEqual(context.receipt, expected.deploymentDestinationValidation);
  assert.deepEqual(calls[0].parsedBody.body.deploymentDestinationValidation, context.receipt);
  assert.equal(calls[0].parsedBody.body.claimId, expected.claimId);
  assert.equal(calls[0].parsedBody.body.nonce, expected.nonce);
  assert.equal(calls[0].init.headers.authorization, "Bearer " + CREDENTIAL);

  await assert.rejects(client.reportResult({ ...expected, attemptId: "another-attempt" }), destinationValidationDenied());
  assert.equal(contexts.length, 1);
  for (const invalid of [
    { ...expected, attemptId: "another-claim", claimId: "another-claim" },
    { ...expected, nonce: "destination-validation-nonce-002" },
    { ...expected, deploymentDestinationValidation: {
      ...expected.deploymentDestinationValidation, bindingSha256: "f".repeat(64),
    } },
  ]) {
    await assert.rejects(client.reportResult(invalid), destinationValidationDenied());
  }
  assert.equal(calls.length, 1);
  assert.equal(contexts.length, 4);

  const stockClient = createProtocolClient(options);
  await stockClient.reportResult(expected);
  await stockClient.reportResult(ordinaryResult);
  assert.equal(calls.length, 3);
  assert.equal(calls[1].parsedBody.sequence, 1);
  assert.deepEqual(calls[1].parsedBody.body.deploymentDestinationValidation, expected.deploymentDestinationValidation);
  assert.equal(calls[2].parsedBody.sequence, 2);
  assert.equal(Object.hasOwn(calls[2].parsedBody.body, "deploymentDestinationValidation"), false);
  assert.equal(contexts.length, 4);
});

test("destination validation receipt: checks the authorized generation at the send boundary", async () => {
  const { result, verifiesReceipt } = destinationValidationFixture();
  const guardStarted = Promise.withResolvers();
  const guardDecision = Promise.withResolvers();
  const events = [];
  const calls = [];
  let generation = 1;
  let sequence = 0;
  let assertCurrent = guardDecision.promise;
  const client = createProtocolClient({
    ...destinationProtocolOptions,
    sequenceAllocator: {
      next: () => {
        events.push("sequence");
        return ++sequence;
      },
    },
    fetchImpl: (url, init) => {
      events.push("fetch");
      calls.push(JSON.parse(init.body));
      return Promise.resolve(Response.json({ accepted: true }));
    },
    authorizeDestinationValidationReceipt: (context) => {
      guardStarted.resolve(verifiesReceipt(context));
      return assertCurrent;
    },
  });

  const denied = assert.rejects(client.reportResult(result), destinationValidationDenied());
  assert.equal(await guardStarted.promise, true);
  const authorizedGeneration = generation;
  guardDecision.resolve(() => {
    events.push("assertion");
    return generation === authorizedGeneration;
  });
  queueMicrotask(() => {
    generation += 1;
    events.push("revocation");
  });
  await denied;
  assert.deepEqual(events, ["revocation", "assertion"]);
  assert.equal(sequence, 0);
  assert.deepEqual(calls, []);

  await client.reportResult(ordinaryResult);
  assert.equal(calls[0].sequence, 1);
  assert.equal(calls[0].body.jobId, ordinaryResult.jobId);

  events.length = 0;
  const currentGeneration = generation;
  assertCurrent = () => {
    events.push("assertion");
    queueMicrotask(() => {
      generation += 1;
      events.push("revocation");
    });
    return generation === currentGeneration;
  };
  await client.reportResult(result);
  assert.deepEqual(events, ["assertion", "sequence", "fetch", "revocation"]);
  assert.equal(calls[1].sequence, 2);
  assert.deepEqual(calls[1].body.deploymentDestinationValidation, result.deploymentDestinationValidation);
});

test("destination validation receipt: rejects an invalid final assertion before allocating a sequence", async () => {
  const { result } = destinationValidationFixture();
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  let sequence = 0;
  let decision;
  const client = createProtocolClient({
    ...destinationProtocolOptions,
    sequenceAllocator: { next: () => ++sequence },
    authorizeDestinationValidationReceipt: () => decision,
  });
  for (const invalid of [
    true,
    () => "true",
    () => Promise.resolve(true),
    async () => { throw new Error("async assertion rejected"); },
    () => { throw new Error("local policy changed"); },
  ]) {
    decision = invalid;
    await assert.rejects(client.reportResult(result), destinationValidationDenied());
  }
  assert.equal(sequence, 0);
  assert.equal(calls.length, 0);
  await client.reportResult(ordinaryResult);
  assert.equal(calls[0].parsedBody.sequence, 1);
});

test("destination validation receipt: aborts a stalled guard before allocating a sequence", async () => {
  const { result } = destinationValidationFixture();
  const guardStarted = Promise.withResolvers();
  const guardDecision = Promise.withResolvers();
  const abort = new AbortController();
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  let sequence = 0;
  const client = createProtocolClient({
    ...destinationProtocolOptions,
    signal: abort.signal,
    sequenceAllocator: { next: () => ++sequence },
    authorizeDestinationValidationReceipt: ({ signal }) => {
      guardStarted.resolve(signal);
      return guardDecision.promise;
    },
  });
  const denied = assert.rejects(client.reportResult(result), destinationValidationDenied());
  const guardSignal = await guardStarted.promise;
  assert.equal(guardSignal.aborted, false);
  abort.abort();
  await denied;
  assert.equal(guardSignal.aborted, true);
  guardDecision.resolve(() => true);
  await new Promise(setImmediate);
  assert.equal(sequence, 0);
  assert.equal(calls.length, 0);
});

test("destination validation receipt: reauthorizes each due outbox retry", async (t) => {
  const { result, verifiesReceipt } = destinationValidationFixture();
  const outboxDir = fs.mkdtempSync(path.join(os.tmpdir(), "destination-receipt-outbox-"));
  t.after(() => fs.rmSync(outboxDir, { recursive: true, force: true }));
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const nowMs = Date.parse("2026-08-28T00:00:00.000Z");
  enqueueOutboxEntry(outboxDir, { result, createdAt: new Date(nowMs).toISOString() });
  const guardReceipts = [];
  const errors = [];
  let authorized = false;
  let sequence = 0;
  const client = createProtocolClient({
    ...destinationProtocolOptions,
    sequenceAllocator: { next: () => ++sequence },
    authorizeDestinationValidationReceipt: (context) => {
      guardReceipts.push(context.receipt);
      return authorized && verifiesReceipt(context) ? () => authorized : null;
    },
  });

  const first = await drainOutbox(outboxDir, client, { now: () => nowMs, onError: (error) => errors.push(error) });
  assert.deepEqual(first, { transmitted: 0, deferred: 0, quarantined: 0, remaining: 1 });
  assert.equal(errors[0]?.code, destinationValidationDenied().code);
  assert.equal(guardReceipts.length, 1);
  assert.equal(sequence, 0);
  assert.equal(calls.length, 0);

  const [pending] = listOutboxEntries(outboxDir);
  assert.deepEqual(pending.result, result);
  assert.equal(pending.attempts, 1);
  const retryAt = Date.parse(pending.nextRetryAt);
  assert(retryAt > nowMs);
  authorized = true;
  const deferred = await drainOutbox(outboxDir, client, { now: () => retryAt - 1 });
  assert.equal(deferred.deferred, 1);
  assert.equal(guardReceipts.length, 1);

  const replay = await drainOutbox(outboxDir, client, { now: () => retryAt });
  assert.deepEqual(replay, { transmitted: 1, deferred: 0, quarantined: 0, remaining: 0 });
  assert.deepEqual(guardReceipts, [result.deploymentDestinationValidation, result.deploymentDestinationValidation]);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].parsedBody.sequence, 1);
  assert.equal(calls[0].parsedBody.body.nonce, result.nonce);
  assert.deepEqual(calls[0].parsedBody.body.deploymentDestinationValidation, result.deploymentDestinationValidation);
  assert.deepEqual(listOutboxEntries(outboxDir), []);
});

test("reports attach only a well-formed outbox correlation header", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  const passId = "a1".repeat(16);
  const result = { jobId: "job-1", attemptId: "attempt-1", status: "succeeded" };
  const evidence = {
    jobId: "job-1",
    evidenceItems: [{ eventType: "validation.passed", observedAt: "2026-07-24T00:00:00.000Z" }],
  };

  await client.reportEvidence(evidence, { outboxPassId: passId });
  await client.reportResult(result, { outboxPassId: passId });
  await client.reportEvidence(evidence, { outboxPassId: passId.toUpperCase() });
  await client.reportResult(result);

  const header = "x-certops-outbox-pass-id";
  assert.deepEqual(calls.map(({ init }) => init.headers[header]), [passId, passId, undefined, undefined]);
  assert.deepEqual(calls[0].parsedBody.body, calls[2].parsedBody.body);
  assert.deepEqual(calls[1].parsedBody.body, calls[3].parsedBody.body);
  assert.ok(calls.every(({ init }) => init.headers.authorization === `Bearer ${CREDENTIAL}`));
  assert.ok(calls.every(({ parsedBody }) => !Object.hasOwn(parsedBody, "outboxPassId")));
});

test("reportResult: forwards claimId and nonce in the body when provided", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => "ttagent_agent-1_secret",
  });

  await client.reportResult({
    jobId: "job-1",
    attemptId: "claim-uuid-1",
    status: "succeeded",
    claimId: "claim-uuid-1",
    nonce: "nonce-0123456789abcdef",
  });

  assert.equal(calls.length, 1);
  const body = calls[0].parsedBody.body;
  assert.equal(body.claimId, "claim-uuid-1");
  assert.equal(body.nonce, "nonce-0123456789abcdef");
});

test("reportResult: omits claimId and nonce entirely when null or absent (schema-minimal observe-only report)", async () => {
  const calls = stubFetch([
    { status: 202, json: { accepted: true } },
    { status: 202, json: { accepted: true } },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => "ttagent_agent-1_secret",
  });

  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "blocked",
  });
  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "blocked",
    claimId: null,
    nonce: null,
  });

  for (const call of calls) {
    assert.equal("claimId" in call.parsedBody.body, false);
    assert.equal("nonce" in call.parsedBody.body, false);
  }
});

test("reportResult: forwards trustResult in the body when provided, omits it entirely otherwise", async () => {
  const calls = stubFetch([
    { status: 202, json: { accepted: true } },
    { status: 202, json: { accepted: true } },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => "ttagent_agent-1_secret",
  });

  const trustResult = {
    jobId: "job-1",
    workspaceId: "ws-1",
    agentId: "agent-1",
    trustAnchorId: "anchor-1",
    action: "distribute-trust",
    transitionGeneration: 2,
    store: "root",
    outcome: "installed",
  };

  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "succeeded",
    trustResult,
  });
  await client.reportResult({
    jobId: "job-2",
    attemptId: "attempt-2",
    status: "succeeded",
  });

  assert.deepEqual(calls[0].parsedBody.body.trustResult, trustResult);
  assert.equal("trustResult" in calls[1].parsedBody.body, false);
});

test("IIS proofs share the agent's serialized sequence and preserve an id across a failed send", async () => {
  const calls = stubFetch([{ status:200, json:{} }, { status:503, json:{} }, { status:200, json:{} }]);
  const client = createProtocolClient({ serverUrl:"https://example.test", agentId:"agent-1", protocolVersion:"1.0.0", getCredential:()=>CREDENTIAL });
  const proof = { evidenceId:"proof-1", targetHost:"pilot.example.test", site:"Default Web Site", port:443, address:"192.0.2.10", fingerprintSha256:"a".repeat(64), thumbprint:"b".repeat(40), observedAt:new Date().toISOString() };
  const first = client.heartbeat({ agentVersion:"1.0.0" });
  const failed = client.reportIisAbsenceProof([proof]);
  await first;
  await assert.rejects(failed, AgentProtocolError);
  await client.reportIisAbsenceProof([proof]);
  assert.deepEqual(calls.map(call => call.parsedBody.sequence),[1,2,3]);
  assert.equal(calls[1].parsedBody.messageType,"iis-absence-proof");
  assert.equal(calls[1].parsedBody.body.proofs[0].evidenceId,calls[2].parsedBody.body.proofs[0].evidenceId);
});

test("reportEvidence: sends correct envelope shape (messageType + evidenceBody fields)", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const evidenceItems = [
    { eventType: "certificate.observed", observedAt: new Date().toISOString() },
  ];

  await client.reportEvidence({ jobId: "job-1", evidenceItems });

  assert.equal(calls.length, 1);
  assert.equal(calls[0].parsedBody.messageType, "evidence");
  assert.equal(calls[0].parsedBody.body.jobId, "job-1");
  assert.equal(calls[0].parsedBody.body.evidenceItems.length, 1);
  const [sentItem] = calls[0].parsedBody.body.evidenceItems;
  assert.equal(sentItem.eventType, evidenceItems[0].eventType);
  assert.equal(sentItem.observedAt, evidenceItems[0].observedAt);
  assert.equal(typeof sentItem.evidenceId, "string");
  assert.ok(sentItem.evidenceId.length > 0);
});

test("reportEvidence: backfilled evidenceId is stable for the same logical item and stays untouched when caller supplies one", async () => {
  const observedAt = new Date().toISOString();
  const baseItem = { eventType: "certificate.observed", observedAt };

  const calls = stubFetch([
    { status: 202, json: { accepted: true } },
    { status: 202, json: { accepted: true } },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.reportEvidence({ jobId: "job-1", evidenceItems: [{ ...baseItem }] });
  await client.reportEvidence({ jobId: "job-1", evidenceItems: [{ ...baseItem }] });
  const firstId = calls[0].parsedBody.body.evidenceItems[0].evidenceId;
  const secondId = calls[1].parsedBody.body.evidenceItems[0].evidenceId;
  assert.equal(secondId, firstId);

  const explicitCalls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const explicitClient = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  await explicitClient.reportEvidence({
    jobId: "job-1",
    evidenceItems: [{ ...baseItem, evidenceId: "caller-supplied-id" }],
  });
  assert.equal(explicitCalls[0].parsedBody.body.evidenceItems[0].evidenceId, "caller-supplied-id");
});

test("transport: strictly rejects unsafe server URLs and permits explicit local HTTP only", () => {
  for (const value of [
    "http://control-plane.example.test",
    "https://user:password@example.test",
    "https://example.test/#fragment",
    "https://example.test/?query=1",
    "https://example.test/base-path",
  ]) {
    assert.throws(() => parseServerUrl(value), AgentProtocolError);
  }
  assert.equal(
    parseServerUrl("http://127.0.0.1:4010", { allowInsecureLocalHttp: true }),
    "http://127.0.0.1:4010",
  );
  assert.throws(
    () => parseServerUrl("http://example.test", { allowInsecureLocalHttp: true }),
    AgentProtocolError,
  );
});

test("transport: blocks redirects and applies timeout/cancellation-safe fetch options", async () => {
  const calls = stubFetch([{ status: 302, json: { location: "https://elsewhere.test" } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  await assert.rejects(() => client.heartbeat({ agentVersion: "0.1.0" }), (err) => {
    assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR);
    return true;
  });
  assert.equal(calls[0].init.redirect, "error");
  assert.ok(calls[0].init.signal instanceof AbortSignal);
});

test("transport: the request deadline aborts a stalled heartbeat", async () => {
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
    requestTimeoutMs: 20,
    fetchImpl: (_url, { signal }) => new Promise((_, reject) => {
      // The deadline timer is unref'ed. Keep the test alive and bound failures.
      const watchdog = setTimeout(() => reject(new Error("request never timed out")), 2000);
      signal.addEventListener("abort", () => {
        clearTimeout(watchdog);
        reject(signal.reason);
      }, { once: true });
    }),
  });
  await assert.rejects(client.heartbeat({ agentVersion: "0.1.0" }), (error) => {
    assert.equal(error.code, AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR);
    assert.equal(error.cause.name, "TimeoutError");
    return true;
  });
});

test("transport: cancels an in-flight request when shutdown aborts", async () => {
  const controller = new AbortController();
  global.fetch = (_url, init) => new Promise((_, reject) => {
    if (init.signal.aborted) {
      reject(new Error("aborted"));
      return;
    }
    init.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
  });
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
    signal: controller.signal,
  });
  const request = client.heartbeat({ agentVersion: "0.1.0" });
  controller.abort();
  await assert.rejects(request, (err) => {
    assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR);
    return true;
  });
});

test("transport: leaves nothing registered on the shutdown signal after a request", async () => {
  // The signal lives as long as the agent, so a leftover would accumulate for
  // as long as the control plane stays down.
  const shutdown = new AbortController();
  const during = [];
  const outcomes = [
    () => Promise.reject(new Error("connect ECONNREFUSED")),
    () => Promise.resolve(new Response("unavailable", { status: 503 })),
    () => Promise.resolve(new Response("{}", { status: 200 })),
  ];
  for (const outcome of outcomes) {
    const client = createProtocolClient({
      serverUrl: "https://example.test",
      agentId: "agent-1",
      protocolVersion: "1.0.0",
      getCredential: () => CREDENTIAL,
      signal: shutdown.signal,
      fetchImpl: () => {
        during.push(getEventListeners(shutdown.signal, "abort").length);
        return outcome();
      },
    });
    await client.heartbeat({ agentVersion: "0.1.0" }).catch(() => {});
    assert.equal(getEventListeners(shutdown.signal, "abort").length, 0);
  }
  assert.deepEqual(during, [1, 1, 1]);
});

test("transport: rejects bounded oversized response streams without parsing the body", async () => {
  global.fetch = () => Promise.resolve({
    ok: true,
    status: 200,
    headers: { get: () => null },
    body: {
      getReader() {
        let readCount = 0;
        return {
          read() {
            readCount += 1;
            return Promise.resolve(readCount === 1
              ? { done: false, value: new Uint8Array(70 * 1024) }
              : { done: true });
          },
          async cancel() {},
          releaseLock() {},
        };
      },
    },
  });
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  await assert.rejects(() => client.heartbeat({ agentVersion: "0.1.0" }), (err) => {
    assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    return true;
  });
});

test("outbound boundary: rejects unknown/private fields and redacts allowed generic secret text", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "failed",
    errorMessage: "request failed with Authorization: Bearer server-controlled-token",
  });
  assert.match(calls[0].parsedBody.body.errorMessage, /\[REDACTED\]/);
  assert.doesNotMatch(calls[0].parsedBody.body.errorMessage, /server-controlled-token/);

  const malformed = {
    schemaVersion: 1,
    protocolVersion: "1.0.0",
    messageType: "claim",
    agentId: "agent-1",
    sentAt: new Date().toISOString(),
    body: { maxJobs: 1, privateKey: "-----BEGIN PRIVATE KEY-----\nsecret" },
  };
  assert.ok(validateEnvelopeShape(malformed).some((problem) => problem.includes("unknown field")));

  await assert.rejects(
    () => client.reportEvidence({
      evidenceItems: [{
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        summary: "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
      }],
    }),
    (err) => err.code === "PRIVATE_KEY_MATERIAL_REJECTED",
  );
  await assert.rejects(
    () => client.reportEvidence({
      evidenceItems: [{
        eventType: "validation.failed",
        observedAt: new Date().toISOString(),
        unknownField: "not allowed",
      }],
    }),
    (err) => err.code === AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE,
  );
  assert.equal(calls.length, 1, "unsafe evidence must not reach fetch");
});

test("sequence: strictly increasing across every outbound message type", async () => {
  const calls = stubFetch([
    {
      status: 201,
      json: { agentId: "agent-1", credential: CREDENTIAL, protocolVersion: "1.0.0" },
    },
    { status: 200, json: {} },
    { status: 200, json: { jobs: [] } },
    { status: 202, json: { accepted: true } },
    { status: 202, json: { accepted: true } },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  await client.register({
    bootstrapToken: "raw-bootstrap-token",
    bootstrapTokenId: "bst_abc123",
    agentVersion: "0.1.0",
  });
  await client.heartbeat({ agentVersion: "0.1.0" });
  await client.claim({ maxJobs: 1 });
  await client.reportResult({
    jobId: "job-1",
    attemptId: "attempt-1",
    status: "succeeded",
  });
  await client.reportEvidence({
    jobId: "job-1",
    evidenceItems: [
      { eventType: "certificate.observed", observedAt: new Date().toISOString() },
    ],
  });

  assert.equal(calls.length, 5);
  calls.forEach((call, index) => {
    assert.equal(
      call.parsedBody.sequence,
      index + 1,
      `expected envelope ${index} to carry sequence ${index + 1}`,
    );
  });
});

test("sequence: each client instance keeps its own counter starting at 1", async () => {
  const calls = stubFetch([
    { status: 200, json: {} },
    { status: 200, json: {} },
    { status: 200, json: {} },
  ]);

  const clientA = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-a",
    protocolVersion: "1.0.0",
    getCredential: () => "ttagent_agent-a_0123456789abcdef",
  });
  const clientB = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-b",
    protocolVersion: "1.0.0",
    getCredential: () => "ttagent_agent-b_0123456789abcdef",
  });

  await clientA.heartbeat({ agentVersion: "0.1.0" });
  await clientA.heartbeat({ agentVersion: "0.1.0" });
  // A fresh client (e.g. after a process restart) restarts at 1; the
  // control plane treats its register as a new generation.
  await clientB.heartbeat({ agentVersion: "0.1.0" });

  assert.equal(calls[0].parsedBody.sequence, 1);
  assert.equal(calls[1].parsedBody.sequence, 2);
  assert.equal(calls[2].parsedBody.sequence, 1);
});

test("validateEnvelopeShape: flags a non-positive or non-integer sequence, accepts absence", () => {
  const base = {
    schemaVersion: 1,
    protocolVersion: "1.0.0",
    messageType: "heartbeat",
    agentId: "agent-1",
    sentAt: new Date().toISOString(),
    body: { agentVersion: "0.1.0", ntpSynced: null, uptimeSeconds: null },
  };

  assert.deepEqual(validateEnvelopeShape({ ...base }), []);
  assert.deepEqual(validateEnvelopeShape({ ...base, sequence: 1 }), []);
  assert.deepEqual(validateEnvelopeShape({ ...base, sequence: 999 }), []);

  for (const bad of [0, -1, 1.5, "2", null]) {
    const problems = validateEnvelopeShape({ ...base, sequence: bad });
    assert.equal(
      problems.some((p) => p.includes("sequence")),
      true,
      `expected sequence problem for ${JSON.stringify(bad)}`,
    );
  }
});

test("jitteredDelay: stays within expected bounds across many samples", () => {
  const baseMs = 1000;
  const jitterRatio = 0.2;
  for (let i = 0; i < 500; i += 1) {
    const delay = jitteredDelay(baseMs, jitterRatio);
    assert.ok(delay >= baseMs * (1 - jitterRatio) - 1, `delay ${delay} too low`);
    assert.ok(delay <= baseMs * (1 + jitterRatio) + 1, `delay ${delay} too high`);
  }
});

test("jitteredDelay: floors at 0 for degenerate inputs", () => {
  assert.equal(jitteredDelay(0), 0);
  assert.equal(jitteredDelay(-100), 0);
});

test("withRetry: retries on failure and eventually succeeds", async () => {
  let attempts = 0;
  const result = await withRetry(
    () => {
      attempts += 1;
      if (attempts < 3) {
        return Promise.reject(new Error(`transient failure ${attempts}`));
      }
      return Promise.resolve("ok");
    },
    { maxAttempts: 5, baseDelayMs: 1, maxDelayMs: 5 },
  );

  assert.equal(result, "ok");
  assert.equal(attempts, 3);
});

test("withRetry: gives up after maxAttempts, throwing the last error", async () => {
  let attempts = 0;
  await assert.rejects(
    () =>
      withRetry(
        () => {
          attempts += 1;
          return Promise.reject(new Error(`failure ${attempts}`));
        },
        { maxAttempts: 3, baseDelayMs: 1, maxDelayMs: 5 },
      ),
    (err) => {
      assert.equal(err.message, "failure 3");
      return true;
    },
  );
  assert.equal(attempts, 3);
});

test("startPollLoop: calls onTick repeatedly until aborted", async () => {
  const controller = new AbortController();
  let tickCount = 0;

  const loopPromise = startPollLoop({
    intervalMs: 10,
    jitterRatio: 0.1,
    signal: controller.signal,
    startImmediately: false,
    onTick: () => {
      tickCount += 1;
      if (tickCount >= 3) {
        controller.abort();
      }
    },
  });

  await Promise.race([
    loopPromise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("startPollLoop test timed out")), 5000),
    ),
  ]);

  assert.ok(tickCount >= 2, `expected at least 2 ticks, got ${tickCount}`);
});

test("startPollLoop: swallows onTick errors and keeps ticking", async () => {
  const controller = new AbortController();
  let tickCount = 0;
  const loggedErrors = [];

  const loopPromise = startPollLoop({
    intervalMs: 10,
    signal: controller.signal,
    startImmediately: false,
    onError: (err) => loggedErrors.push(err),
    onTick: () => {
      tickCount += 1;
      if (tickCount >= 3) {
        controller.abort();
        return;
      }
      throw new Error(`tick ${tickCount} failed`);
    },
  });

  await Promise.race([
    loopPromise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("startPollLoop test timed out")), 5000),
    ),
  ]);

  assert.ok(tickCount >= 2, `expected at least 2 ticks, got ${tickCount}`);
  assert.ok(loggedErrors.length >= 1, "expected at least one logged error");
});

test("startPollLoop: startImmediately false waits before the first tick", async () => {
  const controller = new AbortController();
  let tickCount = 0;
  const loopPromise = startPollLoop({
    intervalMs: 100,
    signal: controller.signal,
    startImmediately: false,
    onTick: () => {
      tickCount += 1;
    },
  });
  await new Promise((resolve) => setTimeout(resolve, 15));
  assert.equal(tickCount, 0);
  controller.abort();
  await loopPromise;
});

test("startPollLoop: startImmediately true invokes the first tick without waiting", async () => {
  const controller = new AbortController();
  let tickCount = 0;
  await startPollLoop({
    intervalMs: 1_000,
    signal: controller.signal,
    startImmediately: true,
    onTick: () => {
      tickCount += 1;
      controller.abort();
    },
  });
  assert.equal(tickCount, 1);
});

/**
 * Like stubFetch but the queued entries may carry a dateHeader that is
 * exposed through response.headers.get("date"), for clock-sampling tests.
 */
function stubFetchWithHeaders(responses) {
  const calls = [];
  let index = 0;
  global.fetch = (url, init) => {
    const entry = responses[Math.min(index, responses.length - 1)];
    index += 1;
    calls.push({ url, init, parsedBody: init?.body ? JSON.parse(init.body) : null });
    return Promise.resolve({
      ok: entry.status >= 200 && entry.status < 300,
      status: entry.status,
      headers: {
        get: (name) =>
          String(name).toLowerCase() === "date" && entry.dateHeader ? entry.dateHeader : null,
      },
      json: () => Promise.resolve(entry.json ?? {}),
    });
  };
  return calls;
}

test("register: returns null signing-key fields when the response omits them", async () => {
  stubFetch([
    {
      status: 201,
      json: { agentId: "agent-1", credential: CREDENTIAL, protocolVersion: "1.0.0" },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => null,
  });
  const result = await client.register({
    bootstrapToken: "raw-bootstrap-token",
    bootstrapTokenId: "bst_abc123",
    agentVersion: "0.1.0",
  });
  assert.equal(result.signingKeyId, null);
  assert.equal(result.signingPublicKeyPem, null);
});

test("register: passes through signingKeyId and signingPublicKeyPem when the response carries them", async () => {
  const signingPublicKeyPem =
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAfake\n-----END PUBLIC KEY-----\n";
  stubFetch([
    {
      status: 201,
      json: {
        agentId: "agent-1",
        credential: CREDENTIAL,
        protocolVersion: "1.0.0",
        signingKeyId: "signing-key-1",
        signingPublicKeyPem,
      },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => null,
  });
  const result = await client.register({
    bootstrapToken: "raw-bootstrap-token",
    bootstrapTokenId: "bst_abc123",
    agentVersion: "0.1.0",
  });
  assert.equal(result.signingKeyId, "signing-key-1");
  assert.equal(result.signingPublicKeyPem, signingPublicKeyPem);
});

test("register: rejects a signingKeyId without its public key (and vice versa)", async () => {
  stubFetch([
    {
      status: 201,
      json: {
        agentId: "agent-1",
        credential: CREDENTIAL,
        protocolVersion: "1.0.0",
        signingKeyId: "signing-key-1",
      },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
  });
  await assert.rejects(
    () => client.register({ bootstrapToken: "bootstrap-token", bootstrapTokenId: "bst_1", agentVersion: "0.1.0" }),
    (err) => {
      assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
      return true;
    },
  );
});

test("register: rejects a signingPublicKeyPem containing private key material", async () => {
  stubFetch([
    {
      status: 201,
      json: {
        agentId: "agent-1",
        credential: CREDENTIAL,
        protocolVersion: "1.0.0",
        signingKeyId: "signing-key-1",
        signingPublicKeyPem:
          "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n",
      },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "candidate-agent-1",
    protocolVersion: "1.0.0",
  });
  await assert.rejects(
    () => client.register({ bootstrapToken: "bootstrap-token", bootstrapTokenId: "bst_1", agentVersion: "0.1.0" }),
    (err) => {
      assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
      return true;
    },
  );
});

test("onServerDate: fires with the Date header and a local timestamp on successful requests", async () => {
  const dateHeader = "Wed, 22 Jul 2026 12:00:00 GMT";
  stubFetchWithHeaders([
    { status: 200, dateHeader, json: {} },
    { status: 200, dateHeader, json: { jobs: [] } },
  ]);

  const samples = [];
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
    onServerDate: (dateHeaderValue, localNowMs) => {
      samples.push({ dateHeaderValue, localNowMs });
    },
  });

  const before = Date.now();
  await client.heartbeat({ agentVersion: "0.1.0" });
  await client.claim({ maxJobs: 1 });
  const after = Date.now();

  assert.equal(samples.length, 2);
  for (const sample of samples) {
    assert.equal(sample.dateHeaderValue, dateHeader);
    assert.ok(sample.localNowMs >= before && sample.localNowMs <= after);
  }
});

test("onServerDate: not fired on non-2xx responses or when the Date header is absent", async () => {
  stubFetchWithHeaders([
    { status: 500, dateHeader: "Wed, 22 Jul 2026 12:00:00 GMT", json: {} },
    { status: 200, json: {} },
  ]);

  const samples = [];
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
    onServerDate: (dateHeaderValue, localNowMs) => {
      samples.push({ dateHeaderValue, localNowMs });
    },
  });

  await assert.rejects(() => client.heartbeat({ agentVersion: "0.1.0" }));
  await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(samples.length, 0);
});

test("onServerDate: a throwing callback never fails the protocol request", async () => {
  stubFetchWithHeaders([
    { status: 200, dateHeader: "Wed, 22 Jul 2026 12:00:00 GMT", json: {} },
  ]);

  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
    onServerDate: () => {
      throw new Error("clock sampling exploded");
    },
  });

  const result = await client.heartbeat({ agentVersion: "0.1.0" });
  assert.deepEqual(result, {});
});
test("createProtocolClient: fetchImpl override is used instead of global fetch", async () => {
  // Poison global fetch so any accidental use fails the test loudly.
  global.fetch = async () => {
    throw new Error("global fetch must not be called when fetchImpl is provided");
  };

  const fetchImplCalls = [];
  const fetchImpl = async (url, init) => {
    fetchImplCalls.push({ url, init });
    return {
      ok: true,
      status: 200,
      headers: { get: () => null },
      json: async () => ({ ok: true }),
    };
  };

  const client = createProtocolClient({
    serverUrl: "https://cp.example.com",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => "ttagent_agent-1_secret",
    fetchImpl,
  });

  await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(fetchImplCalls.length, 1);
  assert.equal(
    fetchImplCalls[0].url,
    `https://cp.example.com${ROUTES.HEARTBEAT}`,
  );
  assert.equal(
    fetchImplCalls[0].init.headers.authorization,
    "Bearer ttagent_agent-1_secret",
  );
});

test("createCaAwareFetch: requires a non-empty caBundlePem", () => {
  assert.throws(
    () => createCaAwareFetch({ caBundlePem: "" }),
    (err) =>
      err instanceof AgentProtocolError &&
      err.code === AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE,
  );
  assert.throws(() => createCaAwareFetch({}), AgentProtocolError);
});

test("createCaAwareFetch: passes plain http URLs through to the base fetch", async () => {
  const baseCalls = [];
  const caFetch = createCaAwareFetch({
    caBundlePem: "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n",
    baseFetch: async (url, init) => {
      baseCalls.push({ url, init });
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        json: async () => ({}),
      };
    },
  });

  const response = await caFetch("http://plain.example.com/api", { method: "POST" });
  assert.equal(baseCalls.length, 1);
  assert.equal(baseCalls[0].url, "http://plain.example.com/api");
  assert.equal(response.status, 200);
});

test("createCaAwareFetch: https request against an untrusted-by-bundle endpoint fails with a TLS error", async () => {
  // A syntactically valid but wrong CA bundle must cause verification
  // failure (never a silent fallback to the default trust store). Any
  // network/TLS error is acceptable here; the point is that the request
  // does NOT succeed against a host the bundle does not anchor.
  const caFetch = createCaAwareFetch({
    caBundlePem:
      "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUfake\n-----END CERTIFICATE-----\n",
  });
  await assert.rejects(
    caFetch("https://127.0.0.1:1/never-listens", { method: "POST", body: "{}" }),
  );
});

test("renewLease: preserves a rate-limit retry delay", async () => {
  stubFetch([{ status: 429, json: { code: "CERTOPS_MACHINE_RATE_LIMITED" }, headers: { "retry-after": "8" } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => CREDENTIAL });
  await assert.rejects(() => client.renewLease({ jobId: "job-1", claimId: "claim-1" }), (err) => {
    assert.equal(err.status, 429);
    assert.equal(err.retryAfterMs, 8_000);
    return true;
  });
});

test("renewLease: other non-2xx still throws AgentProtocolError", async () => {
  stubFetch([{ status: 500, json: { code: "INTERNAL" } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  await assert.rejects(
    () => client.renewLease({ jobId: "job-1", claimId: "claim-1" }),
    (err) => {
      assert.ok(err instanceof AgentProtocolError);
      assert.equal(err.code, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR);
      assert.equal(err.status, 500);
      return true;
    },
  );
});

test("heartbeat: validates signingKeyRotation and nulls malformed notices", async () => {
  const { generateSigningKeyPair } = require("../signing");
  const key = generateSigningKeyPair();
  stubFetch([
    {
      status: 200,
      json: {
        ok: true,
        signingKeyRotation: {
          pendingSigningKeyId: key.signingKeyId,
          pendingPublicKeyPem: key.publicKeyPem,
          supersedesSigningKeyId: "ttsk_old",
          status: "pending_ack",
        },
      },
    },
    {
      status: 200,
      json: {
        ok: true,
        signingKeyRotation: {
          pendingSigningKeyId: "ttsk_bad",
          pendingPublicKeyPem: "not-a-pem",
          status: "pending_ack",
        },
      },
    },
    {
      status: 200,
      json: { ok: true, signingKeyRotation: null },
    },
  ]);
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });

  const good = await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(good.signingKeyRotation.pendingSigningKeyId, key.signingKeyId);
  assert.equal(good.signingKeyRotation.pendingPublicKeyPem, key.publicKeyPem);

  const bad = await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(bad.signingKeyRotation, null);

  const absent = await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(absent.signingKeyRotation, null);
});

test("log batches omit sequence and do not block heartbeats", async () => {
  let releaseLog;
  const logGate = new Promise((resolve) => {
    releaseLog = resolve;
  });
  const calls = [];
  global.fetch = (url, init) => {
    const body = JSON.parse(init.body);
    calls.push({ url: String(url), body });
    if (String(url).endsWith("/logs")) return logGate;
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => null },
      json: async () => ({}),
    });
  };
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
  });
  const pendingLog = client.postJobLogs({
    jobId: "job-1",
    body: {
      jobId: "job-1",
      claimId: "claim-1",
      final: true,
      lines: [],
      droppedBefore: 0,
    },
  });
  await client.heartbeat({ agentVersion: "0.1.0" });
  assert.equal(calls[0].body.messageType, "log");
  assert.equal("sequence" in calls[0].body, false);
  assert.equal(calls[1].body.messageType, "heartbeat");
  assert.equal(calls[1].body.sequence, 1);
  releaseLog({
    ok: true,
    status: 200,
    headers: { get: () => null },
    json: async () => ({
      ackThroughSeq: 0,
      newlyStored: 0,
      duplicateCount: 0,
      serverDroppedCount: 0,
      streamDisabled: false,
    }),
  });
  const ack = await pendingLog;
  assert.equal(ack.status, 200);
});

test("postJobLogs completes when client shutdown signal is already aborted", async () => {
  const shutdown = new AbortController();
  shutdown.abort();
  const calls = [];
  global.fetch = (url, init) => {
    calls.push({ url: String(url), init });
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => null },
      json: async () => ({
        ackThroughSeq: 0,
        newlyStored: 0,
        duplicateCount: 0,
        serverDroppedCount: 0,
        streamDisabled: false,
      }),
    });
  };
  const client = createProtocolClient({
    serverUrl: "https://example.test",
    agentId: "agent-1",
    protocolVersion: "1.0.0",
    getCredential: () => CREDENTIAL,
    signal: shutdown.signal,
  });
  const ack = await client.postJobLogs({
    jobId: "job-1",
    body: {
      jobId: "job-1",
      claimId: "claim-1",
      final: true,
      lines: [],
      droppedBefore: 0,
    },
  });
  assert.equal(calls.length, 1);
  assert.match(calls[0].url, /\/logs$/);
  assert.equal(calls[0].init.signal.aborted, false);
  assert.equal(ack.ok, true);
  assert.equal(ack.status, 200);
});

test("heartbeat: command profile removal and replacement remain explicit", async () => {
  const calls = stubFetch([{ status: 200, json: { ok: true } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => CREDENTIAL });
  await client.heartbeat({ agentVersion: "0.1.0" });
  await client.heartbeat({ agentVersion: "0.1.0", declaredCommandProfileNames: ["nginx-reload"] });
  await client.heartbeat({ agentVersion: "0.1.0", declaredCommandProfileNames: [] });
  assert.equal("declaredCommandProfileNames" in calls[0].parsedBody.body, false);
  assert.deepEqual(calls[1].parsedBody.body.declaredCommandProfileNames, ["nginx-reload"]);
  assert.deepEqual(calls[2].parsedBody.body.declaredCommandProfileNames, []);
  await assert.rejects(client.heartbeat({ agentVersion: "0.1.0", declaredCommandProfileNames: ["unsafe command"] }));
  assert.equal(calls.length, 3);
});

test("IIS consumer authorization uses the credential and sequence and fails closed", async () => {
  const calls = stubFetch([{ status: 200, json: { allowed: true } }, { status: 200, json: { allowed: false } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => CREDENTIAL });
  const args = { jobId: "job-1", claimId: "claim-1", consumerId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", authorizationRevision: 3 };
  assert.equal(await client.authorizeIisConsumer(args), true);
  assert.equal(await client.authorizeIisConsumer(args), false);
  assert.equal(calls[0].url, `https://example.test${ROUTES.LEASE}/job-1/iis-consent`);
  assert.equal(calls[0].init.headers.authorization, `Bearer ${CREDENTIAL}`);
  assert.equal(calls[0].parsedBody.sequence, 1);
  assert.equal(calls[1].parsedBody.sequence, 2);
  assert.equal(calls[0].parsedBody.authorizationRevision, 3);
  await assert.rejects(client.authorizeIisConsumer({ ...args, authorizationRevision: 0 }));
});

const ROTATION_OPERATION = "0123456789abcdef0123456789abcdef";
const OLD_ROTATION_CREDENTIAL = `ttagent_${"1".repeat(16)}_${"2".repeat(64)}`;
const NEW_ROTATION_CREDENTIAL = `ttagent_${"3".repeat(16)}_${"4".repeat(64)}`;
const NEW_ROTATION_HASH = "a".repeat(64);

test("rotation identity uses the enrolled bearer and rejects ambiguous replies", async () => {
  const identity = { id:"11111111-1111-4111-8111-111111111111", agentId:"agent-a", workspaceId:"22222222-2222-4222-8222-222222222222" };
  const calls = stubFetch([{status:200,json:identity},{status:200,json:{...identity,extra:true}}]);
  const client = createProtocolClient({ serverUrl:"https://example.test", agentId:"agent-a", protocolVersion:"1.0.0", getCredential:()=>OLD_ROTATION_CREDENTIAL });
  assert.deepEqual(await client.readCredentialRotationIdentity(),identity);
  assert.equal(calls[0].init.method,"POST");
  assert.equal(calls[0].init.redirect,"error");
  assert.equal(calls[0].init.headers.authorization,`Bearer ${OLD_ROTATION_CREDENTIAL}`);
  await assert.rejects(client.readCredentialRotationIdentity(),{code:AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE});
});

test("rotation identity rejects malformed agent and workspace identifiers", async () => {
  for (const identity of [
    {id:"bad",agentId:"agent-a",workspaceId:"22222222-2222-4222-8222-222222222222"},
    {id:"11111111-1111-4111-8111-111111111111",agentId:"bad/agent",workspaceId:"22222222-2222-4222-8222-222222222222"},
    {id:"11111111-1111-4111-8111-111111111111",agentId:"agent-a",workspaceId:"invalid"},
  ]) {
    stubFetch([{status:200,json:identity}]);
    const client=createProtocolClient({serverUrl:"https://example.test",agentId:"agent-a",protocolVersion:"1.0.0",getCredential:()=>OLD_ROTATION_CREDENTIAL});
    await assert.rejects(client.readCredentialRotationIdentity(),{code:AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE});
  }
});

test("rotation transport prepares with old bearer and confirms with candidate bearer", async () => {
  const calls = stubFetch([{ status: 200, json: { state: "pending" } }, { status: 200, json: { state: "committed" } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => OLD_ROTATION_CREDENTIAL });
  assert.deepEqual(await client.prepareCredentialRotation({ operationId: ROTATION_OPERATION, candidatePrefix: `ttagent_${"3".repeat(16)}`, candidateHash: NEW_ROTATION_HASH }), { state: "pending" });
  assert.deepEqual(await client.confirmCredentialRotation({ operationId: ROTATION_OPERATION, candidateCredential: NEW_ROTATION_CREDENTIAL }), { state: "committed" });
  assert.equal(calls[0].init.headers.authorization, `Bearer ${OLD_ROTATION_CREDENTIAL}`);
  assert.equal(calls[1].init.headers.authorization, `Bearer ${NEW_ROTATION_CREDENTIAL}`);
  assert.deepEqual(calls[0].parsedBody, { operationId: ROTATION_OPERATION, candidatePrefix: `ttagent_${"3".repeat(16)}`, candidateHash: NEW_ROTATION_HASH });
  assert.deepEqual(calls[1].parsedBody, { operationId: ROTATION_OPERATION });
  assert.equal(JSON.stringify(calls.map(call => call.parsedBody)).includes(NEW_ROTATION_CREDENTIAL), false);
});

test("rotation confirmation can retry the same operation after a lost response without leaking secrets", async () => {
  const calls = stubFetch([{ throws: new Error(`secret ${NEW_ROTATION_CREDENTIAL}`) }, { status: 200, json: { state: "committed" } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0" });
  const params = { operationId: ROTATION_OPERATION, candidateCredential: NEW_ROTATION_CREDENTIAL };
  await assert.rejects(client.confirmCredentialRotation(params), error => {
    assert.equal(error.code, AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR);
    assert.equal(JSON.stringify(error).includes(NEW_ROTATION_CREDENTIAL), false);
    assert.equal(String(error).includes(NEW_ROTATION_CREDENTIAL), false);
    assert.equal(error.cause, undefined);
    return true;
  });
  assert.deepEqual(await client.confirmCredentialRotation(params), { state: "committed" });
  assert.deepEqual(calls[0].parsedBody, calls[1].parsedBody);
  assert.equal(calls[0].init.headers.authorization, calls[1].init.headers.authorization);
});

test("rotation transport refuses malformed input and ambiguous success responses", async () => {
  const calls = stubFetch([{ status: 200, json: { state: "committed", extra: "unexpected" } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => OLD_ROTATION_CREDENTIAL });
  await assert.rejects(client.prepareCredentialRotation({ operationId: ROTATION_OPERATION.toUpperCase(), candidatePrefix: `ttagent_${"3".repeat(16)}`, candidateHash: NEW_ROTATION_HASH }), { code: AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE });
  await assert.rejects(client.confirmCredentialRotation({ operationId: ROTATION_OPERATION, candidateCredential: OLD_ROTATION_CREDENTIAL + "x" }), { code: AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE });
  assert.equal(calls.length, 0);
  await assert.rejects(client.confirmCredentialRotation({ operationId: ROTATION_OPERATION, candidateCredential: NEW_ROTATION_CREDENTIAL }), { code: AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE });
});

test("rotation candidate uses bounded random identifiers and hashes the full credential", () => {
  const candidate = createCredentialRotationCandidate();
  assert.match(candidate.operationId, /^[a-f0-9]{32}$/);
  assert.match(candidate.candidatePrefix, /^ttagent_[a-f0-9]{16}$/);
  assert.match(candidate.candidateCredential, /^ttagent_[a-f0-9]{16}_[a-f0-9]{64}$/);
  assert.equal(candidate.candidateCredential.startsWith(`${candidate.candidatePrefix}_`), true);
  assert.equal(candidate.candidateHash, require("node:crypto").createHash("sha256").update(candidate.candidateCredential).digest("hex"));
  assert.equal(JSON.stringify(candidate).includes(candidate.candidateCredential), false);
  assert.equal(require("node:util").inspect(candidate).includes(candidate.candidateCredential), false);
});

test("rotation transport never exposes server response contents in errors or logs", async () => {
  const calls = stubFetch([{ status: 401, json: { error: NEW_ROTATION_CREDENTIAL } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0" });
  const seen = [];
  const originalError = console.error, originalWarn = console.warn, originalLog = console.log;
  console.error = (...args) => seen.push(args); console.warn = (...args) => seen.push(args); console.log = (...args) => seen.push(args);
  try {
    await assert.rejects(client.confirmCredentialRotation({ operationId: ROTATION_OPERATION, candidateCredential: NEW_ROTATION_CREDENTIAL }), error => {
      assert.equal(error.status, 401);
      assert.equal(JSON.stringify(error).includes(NEW_ROTATION_CREDENTIAL), false);
      assert.equal(String(error).includes(NEW_ROTATION_CREDENTIAL), false);
      return true;
    });
    assert.equal(JSON.stringify(seen).includes(NEW_ROTATION_CREDENTIAL), false);
    assert.equal(JSON.stringify(calls[0].parsedBody).includes(NEW_ROTATION_CREDENTIAL), false);
  } finally { console.error = originalError; console.warn = originalWarn; console.log = originalLog; }
});

test("rotation acknowledgement retries with the candidate bearer without exposing errors", async () => {
  const calls = stubFetch([{ throws: new Error(`lost ${NEW_ROTATION_CREDENTIAL}`) }, { status: 200, json: { state: "acknowledged" } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0" });
  const params = { operationId: ROTATION_OPERATION, candidateCredential: NEW_ROTATION_CREDENTIAL };
  await assert.rejects(client.acknowledgeCredentialRotation(params), error => {
    assert.equal(error.code, AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR);
    assert.equal(String(error).includes(NEW_ROTATION_CREDENTIAL), false);
    assert.equal(error.cause, undefined);
    return true;
  });
  assert.deepEqual(await client.acknowledgeCredentialRotation(params), { state: "acknowledged" });
  assert.deepEqual(calls[0].parsedBody, { operationId: ROTATION_OPERATION });
  assert.equal(calls[0].init.headers.authorization, `Bearer ${NEW_ROTATION_CREDENTIAL}`);
  assert.equal(calls[0].init.headers.authorization, calls[1].init.headers.authorization);
});

test("reportResult preserves claim-bound file ACME receipt", async () => {
  const fs = require("node:fs");
  const path = require("node:path");
  const { X509Certificate, createHash } = require("node:crypto");
  const chain = fs.readFileSync(path.join(__dirname, "../verify/fixtures/chain-leaf-fullchain.crt.pem"), "utf8").match(/-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----/g);
  const leaf = new X509Certificate(chain[0]), issuer = new X509Certificate(chain[1]);
  const digest = (certificate) => createHash("sha256").update(certificate.raw).digest("hex");
  const receipt = { operationId: "job-1", accountId: "a".repeat(32), accountUri: "https://ca.test/acct/1", directoryUrl: "https://ca.test/directory", certificatePem: leaf.toString(), certificateSha256: digest(leaf), issuerPem: issuer.toString(), issuerSha256: digest(issuer) };
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const client = createProtocolClient({ serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => CREDENTIAL });
  await client.reportResult({ jobId: "job-1", attemptId: "attempt-1", claimId: "claim-1", status: "succeeded", fileAcmeIssuanceReceipt: receipt });
  assert.deepEqual(calls[0].parsedBody.body.fileAcmeIssuanceReceipt, receipt);
  assert.equal(calls[0].parsedBody.body.claimId, "claim-1");
  assert.match(calls[0].init.headers.authorization || calls[0].init.headers.Authorization, /^Bearer /);
});

test("reportResult carries issuer submission without asserting certificate status", async () => {
  const calls = stubFetch([{ status: 202, json: { accepted: true } }]);
  const client = createProtocolClient({
    serverUrl: "https://example.test", agentId: "agent-1", protocolVersion: "1.0.0", getCredential: () => CREDENTIAL,
  });
  const result = { jobId: "job-1", attemptId: "attempt-1", claimId: "claim-1", status: "orphaned_unknown_effect" };
  await client.reportResult({ ...result, issuerRevocationResult: { outcome: "outcome_unknown" } });
  assert.deepEqual(calls[0].parsedBody.body.issuerRevocationResult, { outcome: "outcome_unknown" });
  assert.equal(calls[0].parsedBody.body.claimId, "claim-1");
});
