"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, randomUUID } = require("node:crypto");
const { checkAgentIdBinding, verifyJobSignature } = require("../../packages/agent/src/signing");
const agentVersion = require("../../packages/agent/package.json").version;
const { jobCompletedEvent } = require("../fixtures/certops-docs-examples");
const { releaseClient } = require("./release-upgrade-identity.cjs");

const oauth = "/api/v1/mcp/oauth";
const mcp = "/api/v1/operator/mcp";
const whoami = "/api/v1/operator/whoami";
const redirectUri = "http://127.0.0.1:4567/callback";
const protocolVersion = "2025-06-18";
const mcpAccept = "application/json, text/event-stream";
const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);

function readEventPayload(text, operation) {
  const events = text.split(/\r?\n\r?\n/).map(event => event.split(/\r?\n/)
    .filter(line => line.startsWith("data:"))
    .map(line => line.slice(5).replace(/^ /, ""))
    .join("\n")).filter(Boolean);
  assert.equal(events.length, 1, `${operation}: expected one SSE payload`);
  try { return JSON.parse(events[0]); } catch { assert.fail(`${operation}: invalid SSE JSON-RPC payload`); }
}

function jsonRpcResult({ status, body: json, headers, text }, requestId, operation) {
  assert.equal(status, 200, `${operation}: expected HTTP 200`);
  // The published server can wrap the envelope in an event stream. In either
  // transport, HTTP success can still carry a JSON-RPC error.
  const body = /^text\/event-stream(?:;|$)/i.test(headers?.get("content-type") || "")
    ? readEventPayload(text, operation)
    : json;
  assert.ok(isRecord(body), `${operation}: missing JSON-RPC response`);
  assert.ok(!Object.hasOwn(body, "error"), `${operation}: JSON-RPC returned an error`);
  assert.equal(body.jsonrpc, "2.0", `${operation}: invalid JSON-RPC version`);
  assert.ok(body.id === requestId, `${operation}: response ID does not match the request`);
  assert.ok(isRecord(body.result), `${operation}: JSON-RPC result is missing or invalid`);
  return body.result;
}

function assertMcpInitialization(response, requestId) {
  const result = jsonRpcResult(response, requestId, "MCP initialization");
  assert.equal(result.protocolVersion, protocolVersion, "MCP did not negotiate the requested supported version");
  assert.ok(isRecord(result.capabilities?.tools), "MCP initialization omitted tool capabilities");
  assert.ok(result.serverInfo?.name === "tokentimer" && typeof result.serverInfo.version === "string" &&
    result.serverInfo.version.length > 0, "MCP initialization omitted TokenTimer server information");
}

function agentRequest(api, agent, route, type, body, bearer = agent.credential) {
  return api.request(`/api/v1/certops/agent/${route}`, "POST", {
    schemaVersion: 1, protocolVersion: "1.0.0", messageType: type,
    agentId: agent.id, sentAt: new Date().toISOString(), body,
  }, { bearer });
}

async function issueOAuth(baseUrl, browser, workspaceId) {
  // Use the real consent and PKCE flow so the saved credentials exercise the
  // historical bindings to this client, resource and workspace.
  const anonymous = releaseClient(baseUrl);
  const registration = await anonymous.request(`${oauth}/register`, "POST", {
    client_name: "Upgrade rehearsal client", redirect_uris: [redirectUri], grant_types: ["authorization_code", "refresh_token"],
  });
  assert.equal(registration.status, 201, "Could not register loopback MCP client");
  const clientId = registration.body?.client_id;
  const verifier = randomBytes(32).toString("base64url");
  const state = randomUUID();
  const query = new URLSearchParams({
    client_id: clientId, redirect_uri: redirectUri, response_type: "code", scope: "mcp:connect", state,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256",
    resource: baseUrl + mcp,
  });
  const started = await browser.request(`${oauth}/authorize?${query}`, "GET", undefined, { redirect: "manual" });
  assert.equal(started.status, 303, "OAuth authorization initiation failed");
  const requestId = new URL(started.headers.get("location")).searchParams.get("request");
  assert.ok(requestId, "OAuth authorization request identifier absent");
  const consent = await browser.request(`${oauth}/requests/${requestId}`);
  assert.equal(consent.status, 200, "OAuth consent could not bind the browser session");
  assert.ok(consent.body?.workspaces?.some(workspace => workspace.id === workspaceId), "Workspace unavailable at consent");
  const approved = await browser.request(`${oauth}/requests/${requestId}/decision`, "POST", {
    decision: "approve", workspaceId, lifetimeDays: 30, renewals: false, agentHealth: false,
  });
  assert.equal(approved.status, 200, "OAuth consent failed");
  const callback = new URL(approved.body.redirectUrl);
  assert.ok(callback.searchParams.get("state") === state, "OAuth state changed");
  const issued = await anonymous.request(`${oauth}/token`, "POST", {
    grant_type: "authorization_code", code: callback.searchParams.get("code"),
    code_verifier: verifier, client_id: clientId, redirect_uri: redirectUri, resource: baseUrl + mcp,
  }, { form: true });
  assert.equal(issued.status, 200, "OAuth code exchange failed");
  assert.ok(issued.body?.access_token && issued.body?.refresh_token, "OAuth exchange returned no credential pair");
  return { clientId, access: issued.body.access_token, refresh: issued.body.refresh_token };
}

async function seedMachineCredentials(baseUrl, workspaceId, { admin, manager }) {
  // Issue credentials on the published runtime. The later probes keep the
  // originals in memory and reuse them against both databases.
  const api = releaseClient(baseUrl);
  const prefix = `/api/v1/workspaces/${workspaceId}/certops`;
  const bootstrap = await admin.request(`${prefix}/agent-bootstrap-tokens`, "POST", {
    name: "Upgrade rehearsal agent", expiresAt: new Date(Date.now() + 600000).toISOString(),
  });
  assert.equal(bootstrap.status, 201, "Historical bootstrap issuance failed");
  const agent = { id: randomUUID() };
  const registration = await agentRequest(api, agent, "register", "register", {
    bootstrapTokenId: bootstrap.body?.token?.id, registrationId: randomUUID(),
    hostname: "upgrade-rehearsal-agent", platform: "linux", agentVersion, declaredCapabilities: ["agent-id-binding-v1"],
  }, bootstrap.body?.plaintextToken);
  assert.equal(registration.status, 201, "Historical agent registration failed");
  const { credential, signingKeyId, signingPublicKeyPem } = registration.body;
  assert.ok(credential && signingKeyId && signingPublicKeyPem, "Agent registration omitted its credential or signing pin");
  Object.assign(agent, { credential, signingKeyId, signingPublicKeyPem });

  const executor = await admin.request(`${prefix}/tokens`, "POST", { name: "Upgrade rehearsal executor", scopes: ["certops:events:write"] });
  const readOnly = await admin.request(`${prefix}/tokens`, "POST", { name: "Read-only rehearsal token", scopes: ["certops:read"] });
  assert.equal(executor.status, 201, "Historical executor token issuance failed");
  assert.equal(readOnly.status, 201, "Historical read token issuance failed");
  assert.ok(executor.body?.plaintextToken && readOnly.body?.plaintextToken, "CertOps token issuance returned no credential");

  const connection = await manager.request(`/api/v1/workspaces/${workspaceId}/operator/connections`, "POST", {
    name: "Viewer-only rehearsal operator", roleCeiling: "viewer", scopes: ["mcp:identity:read"],
    expiresAt: new Date(Date.now() + 86400000).toISOString(),
  });
  assert.equal(connection.status, 201, "Historical operator connection failed");
  assert.ok(connection.body?.credential && connection.body?.connection?.id, "Operator connection returned no credential or ID");
  return {
    agent, workspaceId, executor: executor.body.plaintextToken, readOnly: readOnly.body.plaintextToken,
    operator: connection.body.credential, connectionId: connection.body.connection.id,
    oauth: await issueOAuth(baseUrl, manager, workspaceId),
  };
}

async function assertAgentContinuity(api, admin, workspaceId, agent) {
  const prefix = `/api/v1/workspaces/${workspaceId}/certops`;
  const heartbeat = await agentRequest(api, agent, "heartbeat", "heartbeat", {
    agentVersion, ntpSynced: true, pinnedSigningKeyId: agent.signingKeyId, supportedOperations: ["noop"],
  });
  assert.equal(heartbeat.status, 200, "Original enrolled agent credential failed");
  const fleet = await admin.request(`${prefix}/agents`);
  assert.equal(fleet.status, 200);
  const row = fleet.body?.items?.find(item => item.agentId === agent.id);
  assert.ok(row?.id, "Original agent missing from the fleet");
  if (agent.row) assert.equal(row.id, agent.row, "Agent ID was replaced");
  agent.row = row.id;
  const created = await admin.request(`${prefix}/jobs`, "POST", { operation: "noop", assignedAgentId: agent.row });
  assert.equal(created.status, 201, "Noop creation failed");
  const claim = await agentRequest(api, agent, "jobs/claim", "claim", { maxJobs: 1, supportedActions: ["noop"] });
  assert.equal(claim.status, 200, "Original agent could not claim a job");
  assert.equal(claim.body?.jobs?.length, 1, "Original agent did not receive its assigned noop");
  const job = claim.body.jobs[0];
  assert.equal(job.jobId, created.body.job.id);
  assert.equal(checkAgentIdBinding({ job, boundAgentId: agent.id, requireSignedAgentId: true }).allowed, true);
  const verify = value => verifyJobSignature({ job: value, publicKeyPem: agent.signingPublicKeyPem, pinnedSigningKeyId: agent.signingKeyId }).allowed;
  assert.equal(verify(job), true, "Original public key pin did not verify candidate signature");
  assert.equal(verify({ ...job, action: "revoke" }), false);
  assert.equal((await agentRequest(api, agent, "heartbeat", "heartbeat", { agentVersion }, "ttagent_invalid_disposable_fixture")).status, 401);
  const result = await agentRequest(api, agent, "jobs/results", "result", {
    jobId: job.jobId, attemptId: job.attemptId, status: "succeeded", keyRotated: false, nonce: job.nonce,
  });
  assert.equal(result.status, 200, "Original agent could not submit its noop result");
  assert.equal(result.body?.status, "succeeded");
}

async function assertExecutorContinuity(api, client, fixture, foreignWorkspace) {
  const makeJob = async workspaceId => (await client.query(
    "INSERT INTO certificate_jobs(workspace_id,operation,status,source,subject_type,subject_id) VALUES($1,'deploy','pending','api','managed_certificate',$2) RETURNING id",
    [workspaceId, `cert-${randomUUID()}`],
  )).rows[0].id;
  const job = await makeJob(fixture.workspaceId);
  const foreign = await makeJob(foreignWorkspace);
  const send = (workspaceId, jobId, bearer) => api.request(`/api/v1/certops/jobs/${jobId}/events`, "POST",
    jobCompletedEvent({ workspaceId, jobId }), { bearer });
  assert.equal((await send(fixture.workspaceId, job, fixture.readOnly)).status, 403, "Read-only token wrote an executor event");
  const isolated = await send(foreignWorkspace, foreign, fixture.executor);
  assert.ok([401, 403, 404].includes(isolated.status), `Executor crossed workspace boundary (HTTP ${isolated.status})`);
  const completed = await send(fixture.workspaceId, job, fixture.executor);
  assert.equal(completed.status, 202, "Original executor credential failed to accept event");
  assert.equal(completed.body?.status, "succeeded");
  const persisted = await client.query("SELECT status FROM certificate_jobs WHERE id=$1", [foreign]);
  assert.equal(persisted.rows[0].status, "pending", "Foreign workspace job was changed");
}

function initializeMcp(api, bearer) {
  return api.request(mcp, "POST", {
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion, capabilities: {}, clientInfo: { name: "upgrade-rehearsal", version: "1" } },
  }, { bearer, headers: { accept: mcpAccept }, rawResponse: true });
}

async function assertOAuthMcpAccess(api, bearer, workspaceId) {
  assertMcpInitialization(await initializeMcp(api, bearer), 1);
  const options = { bearer, headers: { accept: mcpAccept, "mcp-protocol-version": protocolVersion }, rawResponse: true };
  const notification = await api.request(mcp, "POST", {
    jsonrpc: "2.0", method: "notifications/initialized",
  }, options);
  assert.equal(notification.status, 202, "MCP initialized notification was rejected");

  // Initialization alone cannot prove that the token still authorizes a tool
  // or that the server resolves its original workspace binding.
  const response = await api.request(mcp, "POST", {
    jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "tt_whoami", arguments: {} },
  }, options);
  const result = jsonRpcResult(response, 2, "MCP tt_whoami");
  assert.ok(result.isError === undefined || result.isError === false, "MCP tt_whoami returned a tool error");
  assert.equal(result.structuredContent?.workspace?.id, workspaceId, "MCP OAuth tool did not resolve the bound workspace");
}

async function assertOperatorContinuity(baseUrl, api, fixture, rotateRefreshToken) {
  const operator = { bearer: fixture.operator };
  const identity = await api.request(whoami, "GET", undefined, operator);
  assert.equal(identity.status, 200, "Original operator credential failed");
  assert.equal(identity.body?.connection?.id, fixture.connectionId);
  assert.equal(identity.body?.workspace?.id, fixture.workspaceId);
  assert.equal(identity.body?.role?.effective, "viewer");
  assert.equal((await api.request("/api/v1/operator/jobs", "GET", undefined, operator)).status, 403, "Limited connection gained job scope");

  await assertOAuthMcpAccess(api, fixture.oauth.access, fixture.workspaceId);
  assert.equal((await initializeMcp(api, "ttopm_invalid_disposable_fixture")).status, 401, "Invalid OAuth credential reached MCP");
  if (rotateRefreshToken) {
    const rotated = await api.request(`${oauth}/token`, "POST", {
      grant_type: "refresh_token", refresh_token: fixture.oauth.refresh, client_id: fixture.oauth.clientId, resource: baseUrl + mcp,
    }, { form: true });
    assert.equal(rotated.status, 200, "Original refresh token failed after re-entry");
    assert.ok(rotated.body?.access_token && rotated.body?.refresh_token, "Refresh returned no credential pair");
    assert.ok(rotated.body.refresh_token !== fixture.oauth.refresh, "Refresh token was reused");
    await assertOAuthMcpAccess(api, rotated.body.access_token, fixture.workspaceId);
  }
}

async function assertMachineCredentials(client, baseUrl, { admin }, fixture, foreignWorkspace, { rotateRefreshToken = false } = {}) {
  const api = releaseClient(baseUrl);
  await assertAgentContinuity(api, admin, fixture.workspaceId, fixture.agent);
  await assertExecutorContinuity(api, client, fixture, foreignWorkspace);
  await assertOperatorContinuity(baseUrl, api, fixture, rotateRefreshToken);
}

module.exports = { seedMachineCredentials, assertMachineCredentials, assertMcpInitialization };
