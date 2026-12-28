"use strict";
const { before, after, test } = require("node:test");
const assert = require("node:assert/strict");
const { randomUUID, randomBytes } = require("node:crypto");
const { spawnSync } = require("node:child_process");
let pool, container, persistence;
const name = "tt-acme-store-" + randomUUID();
function docker(args) { const r = spawnSync("docker", args, { encoding: "utf8", timeout: 120000 }); assert.equal(r.status, 0, r.stderr || String(r.error)); return r.stdout.trim(); }
before(async () => {
  container = docker(["run", "-d", "--name", name, "--label", "tokentimer.test=acme-store-persistence", "--memory=512m", "--cpus=2", "-p", "127.0.0.1::5432", "-e", "POSTGRES_USER=acme_test", "-e", "POSTGRES_PASSWORD=isolated-acme-only", "-e", "POSTGRES_DB=certops_acme_ci_test", "postgres:16-alpine"]);
  const port = JSON.parse(docker(["inspect", container]))[0].NetworkSettings.Ports["5432/tcp"][0].HostPort;
  let ready = false;
  for (let i = 0; i < 240; i++) { if (spawnSync("docker", ["exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "acme_test"], { timeout: 10000 }).status === 0) { ready = true; break; } await new Promise(resolve => setTimeout(resolve, 250)); }
  assert.ok(ready);
  Object.assign(process.env, { NODE_ENV: "test", CERTOPS_ENABLED: "true", CERTOPS_SIGNING_ENCRYPTION_KEY: randomBytes(32).toString("hex"), DB_HOST: "127.0.0.1", DB_PORT: port, DB_NAME: "certops_acme_ci_test", DB_USER: "acme_test", DB_PASSWORD: "isolated-acme-only" });
  const migration = spawnSync(process.execPath, ["apps/api/migrations/migrate.js"], { encoding: "utf8", timeout: 120000, env: process.env });
  assert.equal(migration.status, 0, migration.stderr || String(migration.error));
  ({ pool } = require("../../apps/api/db/database"));
  persistence = require("../../apps/api/services/certops/acmeStorePersistence");
}, { timeout: 180000 });
after(async () => {
  if (pool) await pool.end();
  if (container) { const info = JSON.parse(docker(["inspect", container]))[0]; assert.equal(info.Name, "/" + name); assert.equal(info.Config.Labels["tokentimer.test"], "acme-store-persistence"); docker(["rm", "--force", "--volumes", container]); }
});

async function seedAcmeStoreAttempt() {
  const user = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'ACME','x','local',true) RETURNING id", [randomUUID() + "@example.test"])).rows[0].id;
  const workspaceId = randomUUID(), certificateId = randomUUID(), agentId = randomUUID(), otherAgent = randomUUID(), jobId = randomUUID(), claimId = randomUUID(), enrollmentId = randomUUID();
  await pool.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'ACME',$2,'oss')", [workspaceId, user]);
  await pool.query("INSERT INTO managed_certificates(id,workspace_id,common_name) VALUES($1,$2,'app.example.com')", [certificateId, workspaceId]);
  const { generateAgentCredential } = require("../../apps/api/services/certops/agentCredentials");
  const agents = [
    { id: agentId, publicId: "one-" + randomUUID(), credential: generateAgentCredential() },
    { id: otherAgent, publicId: "two-" + randomUUID(), credential: generateAgentCredential() },
  ];
  for (const { id, publicId, credential } of agents) {
    await pool.query("INSERT INTO certops_agents(id,workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status) VALUES($1,$2,$3,'ACME','1','1.0.0',$4,$5,'active')",
      [id, workspaceId, publicId, credential.credentialPrefix, credential.credentialHash]);
  }
  const agentPublicId = agents[0].publicId;
  await pool.query("UPDATE managed_certificates SET status='provisioning',source='agent_issuance',key_mode='os-store-managed',deployed_agent_id=$2 WHERE id=$1", [certificateId, agentId]);
  const target = { type: "windows-cert-store", reference: "app.example.com", store: "My" };
  const payload = { target, caEndpoint: "https://acme.example.com/directory", commandRef: "certbot-csr", dnsProvider: "provider", dnsZone: "example.com", sans: ["app.example.com"], keyAlgorithm: "rsa", keySize: 2048 };
  await pool.query("INSERT INTO certificate_jobs(id,workspace_id,subject_type,subject_id,operation,status,assigned_agent_id,claimed_by_agent_id,claim_id,lease_expires_at,payload) VALUES($1,$2,'managed_certificate',$3,'issue','running',$4,$4,$5,NOW()+INTERVAL '5 minutes',$6::jsonb)", [jobId, workspaceId, certificateId, agentId, claimId, JSON.stringify(payload)]);
  const request = { workspaceId, certificateId, agentId, agentPublicId, jobId, target, caEndpoint: payload.caEndpoint, commandRef: payload.commandRef,
    dnsProvider: payload.dnsProvider, dnsZone: payload.dnsZone, dnsNames: payload.sans, keyAlgorithm: "rsa-2048", acmeKind: "certbot", issuanceMode: "issue", predecessorFingerprintSha256: null };
  return { workspaceId, agentId, otherAgent, agents, agentPublicId, jobId, claimId, enrollmentId, request };
}

test("persisted ACME state accepts only the current owner claim and idempotent receipts", async () => {
  const { workspaceId, agentId, otherAgent, agentPublicId, jobId, claimId, enrollmentId, request } = await seedAcmeStoreAttempt();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const created = await persistence.createAcmeStoreEnrollmentTx({ client, enrollmentId, request });
    const binding = await persistence.loadAcmeStoreBindingTx({ client, workspaceId, jobId, agentId });
    assert.equal(binding.enrollmentId, enrollmentId); assert.equal(binding.requestSha256, created.requestSha256);
    await assert.rejects(persistence.loadAcmeStoreBindingTx({ client, workspaceId, jobId, agentId: otherAgent }));
    const containerName = require("../../apps/api/services/certops/acmeStoreContract").containerForJob(jobId);
    const evidence = { agentId, jobId, enrollmentId, claimId, containerName, requestSha256: created.requestSha256, state: "prepared", csrSha256: "a".repeat(64), csrSpkiSha256: "b".repeat(64) };
    const receiptId = randomUUID(), params = { client, workspaceId, enrollmentId, authenticatedAgentRowId: agentId, claimId, receiptId, evidence };
    assert.deepEqual(await persistence.applyAcmeStoreReceiptTx(params), { replayed: false, state: "prepared" });
    assert.deepEqual(await persistence.applyAcmeStoreReceiptTx(params), { replayed: true, state: "prepared" });
    await assert.rejects(persistence.applyAcmeStoreReceiptTx({ ...params, evidence: { ...evidence, csrSha256: "c".repeat(64) } }));
    await assert.rejects(persistence.applyAcmeStoreReceiptTx({ ...params, authenticatedAgentRowId: otherAgent }));
    await assert.rejects(persistence.applyAcmeStoreReceiptTx({ ...params, claimId: randomUUID() }));
    const newClaimId = randomUUID();
    await client.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [jobId, newClaimId]);
    await assert.rejects(persistence.applyAcmeStoreReceiptTx(params));
    assert.deepEqual(await persistence.applyAcmeStoreReceiptTx({ ...params, claimId: newClaimId, evidence: { ...evidence, claimId: newClaimId } }), { replayed: true, state: "prepared" });
    await client.query("UPDATE certificate_jobs SET claim_id=$2 WHERE id=$1", [jobId, claimId]);
    const record = (state, fields) => persistence.applyAcmeStoreReceiptTx({ ...params, receiptId: randomUUID(), evidence: { ...evidence, state, ...fields } });
    const spki = "b".repeat(64), fingerprint = "c".repeat(64);
    await record("submitting", { csrSpkiSha256: spki });
    await assert.rejects(record("issued", { csrSpkiSha256: spki, leafSpkiSha256: "d".repeat(64), fingerprintSha256: fingerprint }));
    await record("issued", { csrSpkiSha256: spki, leafSpkiSha256: spki, fingerprintSha256: fingerprint });
    await record("installing", { csrSpkiSha256: spki, fingerprintSha256: fingerprint });
    const proof = { csrSpkiSha256: spki, fingerprintSha256: fingerprint, store: "LocalMachine\\My", keyPossessionVerified: true, machineKey: true, nonExportable: true };
    await assert.rejects(record("installed", { ...proof, machineKey: false }));
    await record("installed", proof);
    await client.query("COMMIT");
  } catch (error) { await client.query("ROLLBACK"); throw error; }
  finally { client.release(); }
  const stored = (await pool.query("SELECT state,csr_sha256 FROM certops_acme_store_enrollments WHERE id=$1", [enrollmentId])).rows[0];
  assert.equal(stored.state, "installed"); assert.equal(stored.csr_sha256, "a".repeat(64));
  // Authentication and ingestion are distinct moments. A credential rotated
  // or retired between them must never write evidence or advance sequence.
  const { bindAuthenticatedCredential } = require("../../apps/api/services/certops/agentCredentialFence");
  const { persistAgentJobEvidenceBatch } = require("../../apps/api/services/certops/agentObservations");
  const raw = "temporary-test-credential", digest = require("node:crypto").createHash("sha256").update(raw).digest("hex");
  await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1", [agentId, digest]);
  const authenticated = bindAuthenticatedCredential({ id: agentId, workspaceId, agentId: agentPublicId, status: "active" }, raw);
  let advanced = false;
  const batch = { dbPool: pool, agent: authenticated, envelope: {}, jobId, claimId,
    evidenceItems: [{ evidenceId: "race-test", eventType: "validation.passed", observedAt: new Date().toISOString() }],
    deps: { enforceAgentSequence: async () => { advanced = true; }, assertEvidenceClaimOwnership: async () => ({ claimId }),
      createCertificateEvidence: async () => { throw new Error("must not persist"); } } };
  await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1", [agentId, "f".repeat(64)]);
  await assert.rejects(persistAgentJobEvidenceBatch(batch), { code: "CERTOPS_AGENT_CREDENTIAL_STALE" });
  await pool.query("UPDATE certops_agents SET credential_hash=$2,status='retired',retired_at=NOW() WHERE id=$1", [agentId, digest]);
  await assert.rejects(persistAgentJobEvidenceBatch(batch), { code: "CERTOPS_AGENT_RETIRED" });
  assert.equal(advanced, false);
}, { timeout: 120000 });

async function prepareIssuedCheckpoint(t, { onIssued, windowMs = 5_000, wrongCoverage = false }) {
  const { createRequire } = require("node:module");
  const apiRequire = createRequire(require.resolve("../../apps/api/package.json"));
  const express = apiRequire("express");
  const { createCertOpsAgentRouter } = require("../../apps/api/routes/certops-agent");
  const { createAgentCredentialAuth } = require("../../apps/api/middleware/agent-auth");
  const { createProtocolClient } = require("../../packages/agent/src/protocol");
  const { buildAcmeStoreReceiptEvidence } = require("../../packages/agent/src/issuers/acme-store-journal");
  const { createAcmeStoreIssuedCheckpoint } = require("../helpers/acme-store-issued-checkpoint");
  const { workspaceId, agentId, agents, jobId, claimId, enrollmentId, request } = await seedAcmeStoreAttempt();
  const dnsName = request.dnsNames[0];
  const coverageId = randomBytes(16).toString("hex");
  const orderId = randomBytes(32).toString("hex");
  const fingerprintSha256 = randomBytes(32).toString("hex");
  const csrSpkiSha256 = randomBytes(32).toString("hex");
  const csrSha256 = randomBytes(32).toString("hex");
  const containerName = require("../../apps/api/services/certops/acmeStoreContract").containerForJob(jobId);
  const writer = await pool.connect();
  let requestSha256;
  try {
    await writer.query("BEGIN");
    ({ requestSha256 } = await persistence.createAcmeStoreEnrollmentTx({ client: writer, enrollmentId, request }));
    for (const state of ["prepared", "submitting"]) {
      await persistence.applyAcmeStoreReceiptTx({
        client: writer,
        workspaceId,
        enrollmentId,
        authenticatedAgentRowId: agentId,
        claimId,
        receiptId: randomUUID(),
        evidence: { agentId, jobId, claimId, enrollmentId, requestSha256, containerName, state, csrSha256, csrSpkiSha256 },
      });
    }
    await writer.query("COMMIT");
  } catch (error) {
    await writer.query("ROLLBACK");
    throw error;
  } finally {
    writer.release();
  }

  const { Pool } = require("pg");
  const readOnlyPool = new Pool({
    host: "127.0.0.1", port: Number(process.env.DB_PORT), database: process.env.DB_NAME, user: process.env.DB_USER,
    password: process.env.DB_PASSWORD, options: "-c default_transaction_read_only=on",
  });
  t.after(() => readOnlyPool.end());
  assert.equal((await readOnlyPool.query("SHOW transaction_read_only")).rows[0].transaction_read_only, "on");
  const fixture = { workspaceId, agentId, enrollmentId, jobId, claimId, requestSha256, dnsName, coverageId };
  const checkpoint = createAcmeStoreIssuedCheckpoint({
    fixture, readOnlyPool, onIssued, windowMs,
    // Only the CA observation is a fixture. The route, client, credential,
    // ordering, claim, ACME receipt and other-pool readbacks are real.
    observeCa: async ({ dnsName: observedDnsName }) => ({
      source: "isolated-ca-proxy", dnsName: observedDnsName,
      coverageId: wrongCoverage ? randomBytes(16).toString("hex") : coverageId,
      coverageComplete: true, ordersForDns: 1, finalizedOrdersForDns: 1, orderId, fingerprintSha256,
    }),
  });
  t.after(checkpoint.close);
  const app = express();
  app.use(express.json());
  app.use(createCertOpsAgentRouter({
    dbPool: pool,
    credentialAuthMiddleware: createAgentCredentialAuth({ client: pool }),
    persistAgentJobEvidenceBatch: checkpoint.persistAgentJobEvidenceBatch,
  }));
  const server = await new Promise((resolve, reject) => {
    const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
    listener.once("error", reject);
  });
  t.after(() => new Promise((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
    server.closeAllConnections();
  }));

  const receiptId = randomUUID();
  const item = buildAcmeStoreReceiptEvidence({
    receiptId, enrollmentId, requestSha256, containerName, state: "issued",
    csrSha256, csrSpkiSha256, leafSpkiSha256: csrSpkiSha256, fingerprintSha256,
  }, claimId);
  const clients = agents.map(({ publicId, credential }) => createProtocolClient({
    serverUrl: "http://127.0.0.1:" + server.address().port, agentId: publicId, protocolVersion: "1.0.0",
    getCredential: () => credential.plaintextCredential, allowInsecureLocalHttp: true, requestTimeoutMs: 4_000,
  }));
  const body = { jobId, claimId, evidenceItems: [item] };
  const { storeCalibrationDatabaseSha256 } = require("../../infra/certops-adcs/store-calibration-issuance-check.cjs");
  const { openAcmeIssuedCommitReader } = require("../../infra/certops-adcs/store-acme-restart-readbacks.cjs");
  const { rows: [backend] } = await readOnlyPool.query(`SELECT current_database() AS backend_database,
    inet_server_addr()::text AS backend_address, inet_server_port() AS backend_port,
    (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started`);
  const readCommit = openAcmeIssuedCommitReader(readOnlyPool, storeCalibrationDatabaseSha256(backend));
  const commitIdentity = { workspaceId, agentRowId: agentId, jobId, claimId, enrollmentId, receiptId, requestSha256,
    containerName, clientEvidenceId: item.evidenceId, fingerprintSha256 };
  const readIssuedCommit = (changes = {}) => readCommit({ ...commitIdentity,
    evidenceSha256: "a".repeat(64), ...changes }, AbortSignal.timeout(5000));
  const readState = async () => (await readOnlyPool.query(`
    SELECT e.state, count(r.receipt_id)::int AS receipts
    FROM certops_acme_store_enrollments e
    LEFT JOIN certops_acme_store_receipts r ON r.enrollment_id=e.id AND r.receipt_id=$2
    WHERE e.id=$1 GROUP BY e.state`, [enrollmentId, receiptId])).rows[0];
  return { clients, body, fixture, orderId, fingerprintSha256, receiptId, csrSpkiSha256, readState, readIssuedCommit, commitIdentity };
}

test("the real ACME evidence route holds its issued acknowledgement after an exact independent commit read", async t => {
  const arrived = Promise.withResolvers();
  const release = Promise.withResolvers();
  let calls = 0;
  let observationSignal;
  const run = await prepareIssuedCheckpoint(t, {
    onIssued: (observation, signal) => {
      calls++;
      observationSignal = signal;
      arrived.resolve(observation);
      return release.promise;
    },
  });
  const [owner, foreignAgent] = run.clients;
  await assert.rejects(foreignAgent.reportEvidence(run.body), { status: 400 });
  await assert.rejects(owner.reportEvidence({ ...run.body, claimId: randomUUID() }), { status: 400 });
  const original = run.body.evidenceItems[0];
  const invalidContainer = {
    ...original, metadata: original.metadata.map(field =>
      field.name === "containerName" ? { ...field, value: "foreign-container" } : field),
  };
  await assert.rejects(owner.reportEvidence({ ...run.body, evidenceItems: [invalidContainer] }));
  assert.deepEqual(await run.readState(), { state: "submitting", receipts: 0 });
  await assert.rejects(run.readIssuedCommit(), /independently committed/);
  let acknowledged = false;
  const response = owner.reportEvidence(run.body).then(value => {
    acknowledged = true;
    return value;
  });
  try {
    const observation = await Promise.race([
      arrived.promise,
      response.then(() => assert.fail("The real ACK escaped before observation")),
    ]);
    const { requestSha256: _requestSha256, ...identity } = run.fixture;
    assert.deepEqual(observation, {
      ...identity, receiptId: run.receiptId, orderId: run.orderId,
      fingerprintSha256: run.fingerprintSha256, csrSpkiSha256: run.csrSpkiSha256,
    });
    assert.deepEqual(await run.readState(), { state: "issued", receipts: 1 });
    const { commitObservedAtUnixMs, ...committed } = await run.readIssuedCommit();
    assert.ok(commitObservedAtUnixMs <= Date.now());
    assert.deepEqual(committed, { ...run.commitIdentity, state: "issued" });
    await assert.rejects(run.readIssuedCommit({ claimId: randomUUID() }), /independently committed/);
    assert.equal(acknowledged, false);
  } finally {
    release.resolve();
  }
  assert.deepEqual(await response, { ok: true, evidenceCount: 1 });
  assert.equal(observationSignal.aborted, false);
  await owner.reportEvidence(run.body);
  const otherReceipt = {
    ...original, metadata: original.metadata.map(field =>
      field.name === "receiptId" ? { ...field, value: randomUUID() } : field),
  };
  await assert.rejects(owner.reportEvidence({ ...run.body, evidenceItems: [otherReceipt] }), { status: 400 });
  assert.equal(calls, 1);
  assert.deepEqual(await run.readState(), { state: "issued", receipts: 1 });
}, { timeout: 15_000 });

test("a foreign CA observation cannot release the ACME checkpoint or record a second receipt", async t => {
  const run = await prepareIssuedCheckpoint(t, { wrongCoverage: true, onIssued: () => assert.fail("Foreign CA coverage") });
  await assert.rejects(run.clients[0].reportEvidence(run.body), { status: 500 });
  assert.deepEqual(await run.readState(), { state: "issued", receipts: 1 });
  await run.clients[0].reportEvidence(run.body);
  assert.deepEqual(await run.readState(), { state: "issued", receipts: 1 });
}, { timeout: 15_000 });

test("the ACME observation window expires with the issued receipt still recoverable", async t => {
  let reached = false;
  let aborted = false;
  const run = await prepareIssuedCheckpoint(t, {
    windowMs: 1_000,
    onIssued: (_observation, signal) => {
      reached = true;
      return new Promise(resolve => signal.addEventListener("abort", () => { aborted = true; resolve(); }, { once: true }));
    },
  });
  await assert.rejects(run.clients[0].reportEvidence(run.body), { status: 500 });
  assert.ok(reached && aborted);
  assert.deepEqual(await run.readState(), { state: "issued", receipts: 1 });
  await run.clients[0].reportEvidence(run.body);
  assert.deepEqual(await run.readState(), { state: "issued", receipts: 1 });
}, { timeout: 15_000 });

test("internal ACME store first issue atomically binds owner, enrollment and replay", async () => {
  const user = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'ACME','x','local',true) RETURNING id", [randomUUID() + "@example.test"])).rows[0].id;
  const workspaceId = randomUUID(), agentId = randomUUID();
  await pool.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'ACME',$2,'oss')", [workspaceId, user]);
  await pool.query(`INSERT INTO certops_agents(id,workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,platform,declared_target_selectors,declared_capabilities,capabilities_updated_at)
    VALUES($1,$2,$3,'ACME','0.18.0','1.0.0',$4,$5,'active','win32',$6::jsonb,$7::jsonb,NOW())`,
  [agentId, workspaceId, "agent-" + randomUUID(), "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex"), JSON.stringify(["app.example.com"]), JSON.stringify(["windows-store-only-acme-v1", "evidence-claim-binding-v1"])]);
  const issue = require("../../apps/api/services/certops/issuance").createCertificateIssuanceJob;
  const options = { workspaceId, assignedAgentId: agentId, idempotencyKey: randomUUID(), operation: "issue", source: "api", mode: "real", requestedByUserId: user,
    transactionOwned: true, payload: { target: { type: "windows-cert-store", reference: "app.example.com", store: "My" },
      caEndpoint: "https://acme.example.com/directory", commandRef: "certbot-csr", dnsProvider: "provider", dnsZone: "example.com", keyAlgorithm: "rsa", keySize: 2048, accountRef: "account-main" } };
  const run = async () => { const client = await pool.connect(); try { await client.query("BEGIN"); const result = await issue({ ...options, client }); await client.query("COMMIT"); return result; } catch (e) { await client.query("ROLLBACK"); throw e; } finally { client.release(); } };
  const first = await run();
  assert.equal(first.created, true);
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM certops_acme_store_enrollments WHERE original_job_id=$1", [first.job.id])).rows[0].n, 1);
  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW()-INTERVAL '2 days' WHERE id=$1", [agentId]);
  const replay = await run();
  assert.equal(replay.created, false);
  assert.equal(replay.job.id, first.job.id);
  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW() WHERE id=$1", [agentId]);
  const approvedOptions = { ...options, idempotencyKey: randomUUID(), requiresApproval: true };
  const approved = await (async () => { const client = await pool.connect(); try { await client.query("BEGIN");
    const result = await issue({ ...approvedOptions, client }); await client.query("COMMIT"); return result;
  } catch (error) { await client.query("ROLLBACK"); throw error; } finally { client.release(); } })();
  const approver = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'Approver','x','local',true) RETURNING id", [randomUUID() + "@example.test"])).rows[0].id;
  await require("../../apps/api/services/certops/jobApprovals").approveJob({ workspaceId, jobId: approved.job.id, approverUserId: approver });
  assert.equal((await pool.query("SELECT status FROM certificate_jobs WHERE id=$1", [approved.job.id])).rows[0].status, "pending");
  const raw = randomBytes(32).toString("hex");
  const agentPublic = (await pool.query(`UPDATE certops_agents SET credential_hash=$2,declared_command_profile_names=$3::jsonb,
    supported_dns_providers=$4::jsonb WHERE id=$1 RETURNING agent_id`, [agentId, require("node:crypto").createHash("sha256").update(raw).digest("hex"),
    JSON.stringify(["certbot-csr"]), JSON.stringify(["provider"])])).rows[0].agent_id;
  const agent = require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: agentId, workspaceId,
    agentId: agentPublic, status: "active", platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1" }, raw);
  const claims = await require("../../apps/api/services/certops/agentDispatch").claimJobs({ dbPool: pool, agent,
    body: { maxJobs: 16, supportedActions: ["renew"], supportedDnsProviders: ["provider"] },
    deps: { enforceAgentSequence: async () => {}, signJobForDispatch: async ({ job }) => job } });
  assert.ok(claims.jobs.some(job => job.jobId === approved.job.id), "the approved frozen ACME enrollment is claimable");
  // Synthetic installed predecessor: this exercises server admission only.
  const target = options.payload.target;
  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW() WHERE id=$1", [agentId]);
  await pool.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1", [first.job.id]);
  await pool.query("UPDATE certops_acme_store_enrollments SET state='installed' WHERE original_job_id=$1", [first.job.id]);
  await pool.query("UPDATE managed_certificates SET status='active',fingerprint_sha256=$2,not_after=NOW()+interval '10 days' WHERE id=$1", [first.job.subjectId, randomBytes(32).toString("hex")]);
  const derived = await require("../../apps/api/services/certops/renewalProfileDerivation").ensureDerivedRenewalProfile({
    client: pool, workspaceId, certificateId: first.job.subjectId, jobId: first.job.id,
    payload: first.job.payload, certificate: { commonName: target.reference, subjectAltNames: [target.reference] }, operation: "issue" });
  assert.ok(derived.profileId, `ACME store profile must derive: ${derived.reason}`);
  const derivedRow = (await pool.query("SELECT key_mode,public_metadata FROM certificate_profiles WHERE id=$1", [derived.profileId])).rows[0];
  assert.equal(derivedRow.key_mode, "os-store-managed");
  assert.equal(derivedRow.public_metadata.renewalProfile.ca.accountRef, "account-main");
  assert.deepEqual(derivedRow.public_metadata.renewalProfile.deploymentTargets, []);
  assert.equal((await pool.query("SELECT automation_enabled FROM certops_management_periods WHERE managed_certificate_id=$1 AND ended_at IS NULL", [first.job.subjectId])).rows[0].automation_enabled, false);
  const renew = require("../../apps/api/services/certops/jobs").manualRenewalJobCreator({ certificateId: first.job.subjectId });
  const renewalOptions = { workspaceId, subjectId: first.job.subjectId, assignedAgentId: agentId, idempotencyKey: randomUUID(),
    operation: "renew", source: "api", mode: "real", requestedByUserId: user, transactionOwned: true, payload: {} };
  const tx = async fn => { const client = await pool.connect(); try { await client.query("BEGIN"); const result = await fn(client); await client.query("COMMIT"); return result; } catch (e) { await client.query("ROLLBACK"); throw e; } finally { client.release(); } };
  const runRenewal = (changes = {}) => tx(client => renew({ ...renewalOptions, ...changes, client }));
  await assert.rejects(runRenewal({ assignedAgentId: randomUUID() }), /owned by the selected agent/);
  await assert.rejects(runRenewal({ idempotencyKey: undefined }), {
    code: "CERTOPS_ACME_STORE_INVALID",
  });
  const renewed = await runRenewal();
  assert.equal(renewed.created, true);
  const binding = (await pool.query("SELECT request_bytes FROM certops_acme_store_enrollments WHERE original_job_id=$1", [renewed.job.id])).rows[0];
  assert.equal(JSON.parse(binding.request_bytes.toString("utf8")).predecessorFingerprintSha256.length, 64);
  assert.equal(JSON.parse(binding.request_bytes.toString("utf8")).eabAccountRef, "account-main");
  assert.equal((await runRenewal()).created, false);
  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW()-interval '2 days' WHERE id=$1", [agentId]);
  await assert.rejects(runRenewal({ idempotencyKey: randomUUID() }), {
    code: "CERTOPS_ACME_STORE_ORDER_UNCERTAIN",
    message: /already open or uncertain/,
  });

  const { cancelCertificateJob } = require("../../apps/api/services/certops/jobCancellation");
  const { rejectJob } = require("../../apps/api/services/certops/jobApprovals");
  const cancelled = await tx(client => cancelCertificateJob({
    client, workspaceId, jobId: renewed.job.id, actorUserId: user,
  }));
  assert.equal(cancelled.status, "cancelled");
  const replayCancelled = await runRenewal();
  assert.equal(replayCancelled.created, false);
  assert.equal(replayCancelled.job.status, "cancelled");
  assert.equal((await pool.query("SELECT state FROM certops_acme_store_enrollments WHERE original_job_id=$1", [renewed.job.id])).rows[0].state, "cancelled_no_effect");

  await pool.query("UPDATE certops_agents SET capabilities_updated_at=NOW() WHERE id=$1", [agentId]);
  const replacement = await runRenewal({ idempotencyKey: randomUUID(), requiresApproval: true });
  assert.equal(replacement.created, true);
  assert.equal(replacement.job.status, "pending_approval");
  await rejectJob({ workspaceId, jobId: replacement.job.id, approverUserId: approver });
  assert.equal((await pool.query("SELECT state FROM certops_acme_store_enrollments WHERE original_job_id=$1", [replacement.job.id])).rows[0].state, "cancelled_no_effect");

  const running = await runRenewal({ idempotencyKey: randomUUID() });
  const claimId = randomUUID();
  await pool.query(`UPDATE certificate_jobs SET status='running', claimed_by_agent_id=$2,
    claim_id=$3, lease_renewed_at=NOW(), lease_expires_at=NOW()+INTERVAL '5 minutes', attempt_count=1
    WHERE id=$1`, [running.job.id, agentId, claimId]);
  const orphaned = await tx(client => cancelCertificateJob({
    client, workspaceId, jobId: running.job.id, actorUserId: user,
  }));
  assert.equal(orphaned.status, "orphaned_unknown_effect");
  const recovery = await persistence.lookupAcmeStoreRecoveryByJob({ client: pool, workspaceId, jobId: running.job.id });
  assert.equal(recovery.recoveryAvailable, true);
  assert.equal(recovery.state, "keygen_intent");
  await assert.rejects(runRenewal({ idempotencyKey: randomUUID() }), { code: "CERTOPS_ACME_STORE_ORDER_UNCERTAIN" });
});


test("a transferable key keeps its policy through manual and scheduled renewals and never converts an ordinary certificate", { timeout: 120000 }, async () => {
  const { agentId, workspaceId, user, first: ordinary, tx } = await createRecoveryFixture();
  const { createAcmeStoreIssueTx, createAcmeStoreRenewalTx } = require("../../apps/api/services/certops/acmeStoreIssuance");
  const { ensureDerivedRenewalProfile } = require("../../apps/api/services/certops/renewalProfileDerivation");
  const { runRenewalSchedulerSweep } = require("../../apps/api/services/certops/renewalScheduler");
  const hostname = "app.example.com";
  const allowed = { ...process.env, CERTOPS_TRANSFERABLE_KEY_BINDINGS: JSON.stringify([{ workspaceId, agentId, hostname }]) };
  const denied = { ...process.env, CERTOPS_TRANSFERABLE_KEY_BINDINGS: "" };
  const payload = { target: { type: "windows-cert-store", reference: hostname, store: "My" }, caEndpoint: "https://acme.example.com/directory",
    commandRef: "acme-windows-transferable", acmeKind: "acme.sh", dnsProvider: "provider", dnsZone: "example.com", keyAlgorithm: "rsa", keySize: 2048 };
  const base = { workspaceId, assignedAgentId: agentId, source: "api", mode: "real", requestedByUserId: user, transactionOwned: true };
  const issue = env => tx(client => createAcmeStoreIssueTx({ ...base, client, env, idempotencyKey: randomUUID(), operation: "issue", payload }));
  const renew = (certificateId, env, idempotencyKey = randomUUID()) => tx(client => createAcmeStoreRenewalTx({ ...base, client, env,
    idempotencyKey, operation: "renew", subjectId: certificateId, payload: {} }));
  const policyOf = async jobId => JSON.parse((await pool.query("SELECT request_bytes FROM certops_acme_store_enrollments WHERE original_job_id=$1",
    [jobId])).rows[0].request_bytes.toString("utf8")).keyPolicy;
  // Synthetic installation: only the server admission is under test here.
  const install = async (job, jobPayload, derive) => {
    const fingerprint = randomBytes(32).toString("hex"), certificateId = job.subjectId;
    await pool.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1", [job.id]);
    await pool.query("UPDATE certops_acme_store_enrollments SET state='installed',fingerprint_sha256=$2 WHERE original_job_id=$1", [job.id, fingerprint]);
    await pool.query("UPDATE managed_certificates SET status='active',fingerprint_sha256=$2,not_after=NOW()+interval '3 days' WHERE id=$1", [certificateId, fingerprint]);
    if (!derive) return null;
    const derived = await ensureDerivedRenewalProfile({ client: pool, workspaceId, certificateId, jobId: job.id, payload: jobPayload,
      certificate: { commonName: hostname, subjectAltNames: [hostname] }, operation: "issue" });
    assert.ok(derived.profileId, derived.reason);
    return derived.profileId;
  };

  await assert.rejects(issue(denied), /not enabled for this agent and hostname/);
  const issued = await issue(allowed);
  assert.equal(await policyOf(issued.job.id), "transferable-v1");
  await install(issued.job, issued.job.payload, true);
  const certificateId = issued.job.subjectId;
  await assert.rejects(renew(certificateId, denied), /not enabled for this agent and hostname/);
  const manual = await renew(certificateId, allowed);
  assert.equal(await policyOf(manual.job.id), "transferable-v1");
  await install(manual.job, null, false);

  await pool.query("UPDATE certops_management_periods SET automation_enabled=TRUE WHERE managed_certificate_id=$1 AND ended_at IS NULL", [certificateId]);
  const sweep = env => runRenewalSchedulerSweep({ dbPool: pool, env, mode: "real", logger: {} });
  const refused = await sweep(denied);
  assert.equal(refused.created, 0);
  assert.match(refused.errors.find(item => item.certificateId === certificateId).error, /not enabled for this agent and hostname/);
  const scheduled = await sweep(allowed);
  assert.equal(scheduled.created, 1, JSON.stringify(scheduled));
  const scheduledJob = (await pool.query("SELECT id FROM certificate_jobs WHERE subject_id=$1 AND source='automation'", [certificateId])).rows[0];
  assert.equal(await policyOf(scheduledJob.id), "transferable-v1");

  // A profile edit cannot turn a protected key into a transferable one, or back.
  const setProfile = (profileId, commandRef, acmeKind) => pool.query(`UPDATE certificate_profiles SET public_metadata=
    jsonb_set(jsonb_set(public_metadata,'{renewalProfile,acme,commandRef}',to_jsonb($2::text)),'{renewalProfile,acme,kind}',to_jsonb($3::text)) WHERE id=$1`,
  [profileId, commandRef, acmeKind]);
  const profileId = await install(ordinary.job, ordinary.job.payload, true);
  await setProfile(profileId, payload.commandRef, payload.acmeKind);
  await assert.rejects(renew(ordinary.job.subjectId, allowed), /cannot change the predecessor key policy/);
});

async function createRecoveryFixture() {
  const user = (await pool.query("INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified) VALUES($1::text,$1::text,'ACME','x','local',true) RETURNING id", [randomUUID() + "@example.test"])).rows[0].id;
  const workspaceId = randomUUID(), agentId = randomUUID(), otherAgentId = randomUUID();
  await pool.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'ACME',$2,'oss')", [workspaceId, user]);
  for (const agent of [agentId, otherAgentId]) await pool.query(`INSERT INTO certops_agents(id,workspace_id,agent_id,name,agent_version,protocol_version,credential_prefix,credential_hash,status,platform,declared_target_selectors,declared_capabilities,capabilities_updated_at)
    VALUES($1,$2,$3,'ACME','0.18.0','1.0.0',$4,$5,'active','win32',$6::jsonb,$7::jsonb,NOW())`,
    [agent, workspaceId, "agent-" + randomUUID(), "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex"), JSON.stringify(["app.example.com"]), JSON.stringify(["windows-store-only-acme-v1", "evidence-claim-binding-v1"])]);
  const issue = require("../../apps/api/services/certops/acmeStoreIssuance").createAcmeStoreIssueTx;
  const tx = async fn => { const client = await pool.connect(); try { await client.query("BEGIN"); const value = await fn(client); await client.query("COMMIT"); return value; } catch(e) { await client.query("ROLLBACK"); throw e; } finally { client.release(); } };
  const first = await tx(client => issue({ client, workspaceId, assignedAgentId: agentId, idempotencyKey: randomUUID(), operation: "issue", source: "api", mode: "real", requestedByUserId: user, transactionOwned: true,
    payload: { target: { type: "windows-cert-store", reference: "app.example.com", store: "My" }, caEndpoint: "https://acme.example.com/directory", commandRef: "certbot-csr", dnsProvider: "provider", dnsZone: "example.com", keyAlgorithm: "rsa", keySize: 2048 } }));
  const enrollment = (await pool.query("SELECT * FROM certops_acme_store_enrollments WHERE original_job_id=$1", [first.job.id])).rows[0];
  const options = { workspaceId, enrollmentId: enrollment.id, orphanedJobId: first.job.id, actorUserId: user, reason: "Inspect the original order", acknowledgeUnknownEffect: true };
  const recover = overrides => tx(client => persistence.continueAcmeStoreEnrollmentTx({ client, ...options, ...overrides }));
  return { workspaceId, agentId, otherAgentId, user, first, enrollment, tx, recover };
}

test("ACME continuation diagnostic reads committed migrated state without authorizing resumption", { timeout: 120000 }, async t => {
  const { Pool } = require("pg");
  const { readAcmeContinuationCommit } = require("../../infra/certops-adcs/store-acme-continuation-readback.cjs");
  const { storeCalibrationDatabaseSha256 } = require("../../infra/certops-adcs/store-calibration-issuance-check.cjs");
  const { workspaceId, agentId, user, first, enrollment } = await createRecoveryFixture();
  const reason = "Continue the original ACME Store enrollment after protected native interruption";
  const reconciliationReason = "lease_expired_after_side_effect_window_agent_unresponsive";
  await pool.query("UPDATE workspaces SET certops_require_approval_always=true WHERE id=$1", [workspaceId]);
  await pool.query(`UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true,
    claim_id=NULL,claimed_by_agent_id=NULL,lease_expires_at=NULL,completed_at=NOW(),
    error_code='effects_unknown',reconciliation_reason=$2 WHERE id=$1`, [first.job.id, reconciliationReason]);
  await pool.query(`INSERT INTO certificate_job_log(workspace_id,job_id,event_type,status,metadata)
    VALUES($1,$2,'job.failed','orphaned_unknown_effect',$3::jsonb)`, [workspaceId, first.job.id,
    JSON.stringify({ sweep: "lease-reaper", outcome: "orphaned_unknown_effect", errorCode: "effects_unknown", reconciliationReason })]);
  await pool.query("CREATE ROLE acme_diagnostic_reader LOGIN PASSWORD 'isolated-reader-only'");
  await pool.query("GRANT SELECT ON certops_acme_store_enrollments,certops_agents,certificate_jobs,certificate_job_log,audit_events TO acme_diagnostic_reader");
  const readOnlyPool = new Pool({ host: "127.0.0.1", port: Number(process.env.DB_PORT),
    database: process.env.DB_NAME, user: "acme_diagnostic_reader", password: "isolated-reader-only" });
  t.after(() => readOnlyPool.end());
  await assert.rejects(readOnlyPool.query("UPDATE certificate_jobs SET status='pending'"), { code: "42501" });
  const source = (await readOnlyPool.query(`SELECT current_database() AS backend_database,
    inet_server_addr()::text AS backend_address, inet_server_port() AS backend_port,
    (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started`)).rows[0];
  const input = { readOnlyPool, workspaceId, enrollmentId: enrollment.id, originalJobId: first.job.id,
    agentRowId: agentId, requestSha256: enrollment.request_sha256, actorUserId: user,
    databaseSha256: storeCalibrationDatabaseSha256(source), signal: new AbortController().signal };
  const unknown = changes => assert.rejects(readAcmeContinuationCommit({ ...input, ...changes }),
    { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  const writer = await pool.connect();
  let jobId;
  try {
    for (const finish of ["ROLLBACK", "COMMIT"]) {
      await writer.query("BEGIN");
      const result = await persistence.continueAcmeStoreEnrollmentTx({ client: writer, workspaceId,
        enrollmentId: enrollment.id, orphanedJobId: first.job.id, actorUserId: user,
        reason, acknowledgeUnknownEffect: true });
      jobId = result.jobId;
      await unknown();
      await writer.query(finish);
      if (finish === "ROLLBACK") await unknown();
    }
  } finally {
    await writer.query("ROLLBACK").catch(() => {});
    writer.release();
  }
  const expected = status => ({ state: "diagnostic-observation", jobId, jobStatus: status,
    resumeAuthorized: false, qualificationPassed: false });
  assert.deepEqual(await readAcmeContinuationCommit(input), expected("pending_approval"));
  for (const status of ["pending", "claimed", "running", "failed"]) {
    await pool.query(`UPDATE certificate_jobs SET status=$2,claim_id=$3,claimed_by_agent_id=$4,
      lease_expires_at=CASE WHEN $3::uuid IS NULL THEN NULL ELSE NOW()+interval '5 minutes' END WHERE id=$1`,
    [jobId, status, ["claimed", "running"].includes(status) ? randomUUID() : null,
      ["claimed", "running"].includes(status) ? agentId : null]);
    assert.deepEqual(await readAcmeContinuationCommit(input), expected(status));
  }
  await unknown({ actorUserId: user + 100000 });
  await unknown({ requestSha256: "b".repeat(64) });
  await unknown({ databaseSha256: "c".repeat(64) });
  await pool.query("UPDATE certificate_jobs SET requested_by_user_id=NULL WHERE id=$1", [jobId]);
  await unknown();
  await pool.query("UPDATE certificate_jobs SET requested_by_user_id=$2 WHERE id=$1", [jobId, user]);
  await pool.query("UPDATE certificate_jobs SET payload=jsonb_set(payload,'{dnsZone}','\"other.example\"') WHERE id=$1", [jobId]);
  await unknown();
  await pool.query("UPDATE certificate_jobs SET payload=(SELECT payload FROM certificate_jobs WHERE id=$2) WHERE id=$1",
    [jobId, first.job.id]);
  assert.deepEqual(await readAcmeContinuationCommit(input), expected("failed"));
  const originalPayload = (await pool.query("SELECT payload FROM certificate_jobs WHERE id=$1", [first.job.id])).rows[0].payload;
  for (const [field, value] of [
    ["dnsZone", "other.example"], ["caEndpoint", "https://other.example/directory"],
    ["commandRef", "other-command"], ["dnsProvider", "other-provider"], ["sans", ["other.example"]],
    ["target", { type: "windows-cert-store", store: "My", reference: "other.example.com" }],
    ["keyAlgorithm", "ecdsa"], ["keySize", 3072], ["keyMode", "other"], ["acmeKind", "acme.sh"], ["preferredChain", "other"],
    ["eabRef", "other"], ["accountRef", "other"], ["keyRotation", false],
  ]) {
    await pool.query("UPDATE certificate_jobs SET payload=jsonb_set(payload,ARRAY[$3],$4::jsonb) WHERE id IN ($1,$2)",
      [first.job.id, jobId, field, JSON.stringify(value)]);
    await unknown();
    await pool.query("UPDATE certificate_jobs SET payload=$3::jsonb WHERE id IN ($1,$2)",
      [first.job.id, jobId, JSON.stringify(originalPayload)]);
  }

  const claimId = randomUUID();
  await pool.query(`UPDATE certificate_jobs SET status='running',claim_id=$2,claimed_by_agent_id=$3,
    lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1`, [jobId, claimId, agentId]);
  const evidence = { agentId, jobId, enrollmentId: enrollment.id, claimId, containerName: enrollment.container_name,
    requestSha256: enrollment.request_sha256, csrSha256: "a".repeat(64), csrSpkiSha256: "b".repeat(64) };
  for (const [state, extra] of [
    ["prepared", {}], ["submitting", {}],
    ["issued", { leafSpkiSha256: evidence.csrSpkiSha256, fingerprintSha256: "c".repeat(64) }],
    ["installing", { fingerprintSha256: "c".repeat(64) }],
    ["installed", { fingerprintSha256: "c".repeat(64), store: "LocalMachine\\My",
      keyPossessionVerified: true, machineKey: true, nonExportable: true }],
  ]) {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await persistence.applyAcmeStoreReceiptTx({ client, workspaceId, enrollmentId: enrollment.id,
        authenticatedAgentRowId: agentId, claimId, receiptId: randomUUID(), evidence: { ...evidence, state, ...extra } });
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally { client.release(); }
  }
  await pool.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1", [jobId]);
  await pool.query(`UPDATE certificate_jobs SET needs_operator_reconciliation=false,
    reconciliation_reason='installation_verified_by_acme_continuation',
    result_metadata=jsonb_build_object('reconciliationJobId',$2::text) WHERE id=$1`, [first.job.id, jobId]);
  await unknown();
  await pool.query(`UPDATE certificate_jobs SET needs_operator_reconciliation=true,
    reconciliation_reason=$2,result_metadata='{}'::jsonb WHERE id=$1`, [first.job.id, reconciliationReason]);
  const reconciliation = await pool.connect();
  try {
    await reconciliation.query("BEGIN");
    await persistence.reconcileAcmeStoreRecoveryTx({ client: reconciliation, workspaceId, jobId, agentId });
    await reconciliation.query("COMMIT");
  } catch (error) {
    await reconciliation.query("ROLLBACK");
    throw error;
  } finally { reconciliation.release(); }
  const original = (await pool.query(`SELECT needs_operator_reconciliation,reconciliation_reason,result_metadata
    FROM certificate_jobs WHERE id=$1`, [first.job.id])).rows[0];
  assert.equal(original.needs_operator_reconciliation, false);
  assert.equal(original.reconciliation_reason, "installation_verified_by_acme_continuation");
  assert.equal(original.result_metadata.reconciliationJobId, jobId);
  assert.equal((await pool.query(`SELECT 1 FROM audit_events WHERE workspace_id=$1
    AND action='CERTOPS_ACME_STORE_RECOVERY_RECONCILED'`, [workspaceId])).rowCount, 1);
  assert.deepEqual(await readAcmeContinuationCommit(input), expected("succeeded"));

  const waitingPool = new Pool({ host: "127.0.0.1", port: Number(process.env.DB_PORT),
    database: process.env.DB_NAME, user: "acme_diagnostic_reader", password: "isolated-reader-only", max: 1 });
  const held = await waitingPool.connect();
  let heldReleased = false;
  t.after(() => { if (!heldReleased) held.release(true); return waitingPool.end(); });
  const heldPid = (await held.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
  const waitingController = new AbortController();
  const waitingRead = readAcmeContinuationCommit({ ...input, readOnlyPool: waitingPool, signal: waitingController.signal });
  waitingRead.catch(() => {});
  for (let i = 0; i < 50 && waitingPool.waitingCount === 0; i++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(waitingPool.waitingCount, 1);
  waitingController.abort();
  await assert.rejects(waitingRead, { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  assert.equal(waitingPool.waitingCount, 1);
  held.release();
  heldReleased = true;
  for (let i = 0; i < 100 && waitingPool.totalCount !== 0; i++) await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(waitingPool.totalCount, 0, "late acquisition must be destroyed");
  const replacement = await waitingPool.connect();
  assert.notEqual((await replacement.query("SELECT pg_backend_pid() AS pid")).rows[0].pid, heldPid);
  replacement.release();

  const controller = new AbortController(), started = Promise.withResolvers();
  let backendPid;
  const delayedPool = { async connect() {
    const client = await readOnlyPool.connect();
    backendPid = (await client.query("SELECT pg_backend_pid() AS pid")).rows[0].pid;
    return {
      query(query) {
        if (typeof query === "string") return client.query(query);
        started.resolve();
        return client.query("SELECT pg_sleep(30)");
      },
      release: destroy => client.release(destroy),
    };
  } };
  const interrupted = readAcmeContinuationCommit({ ...input, readOnlyPool: delayedPool, signal: controller.signal });
  await started.promise;
  let sleeping = false;
  for (let i = 0; i < 50 && !sleeping; i++) {
    sleeping = (await pool.query("SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event='PgSleep'", [backendPid])).rowCount > 0;
    if (!sleeping) await new Promise(resolve => setTimeout(resolve, 20));
  }
  assert.equal(sleeping, true);
  const abortAt = performance.now();
  controller.abort();
  await assert.rejects(interrupted, { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  const returnedMs = performance.now() - abortAt;
  let active = true;
  for (let i = 0; i < 70 && active; i++) {
    active = (await pool.query("SELECT 1 FROM pg_stat_activity WHERE pid=$1", [backendPid])).rowCount > 0;
    if (active) await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(active, false, "aborted backend must terminate within the server timeout");
  t.diagnostic(`abort: caller returned in ${Math.round(returnedMs)} ms; backend exited in ${Math.round(performance.now() - abortAt)} ms`);
  await pool.query(`INSERT INTO audit_events(actor_user_id,workspace_id,action,target_type,metadata)
    SELECT actor_user_id,workspace_id,action,target_type,metadata FROM audit_events
    WHERE workspace_id=$1 AND action='CERTOPS_ACME_STORE_RECOVERY_REQUESTED'`, [workspaceId]);
  await unknown();
});

test("orphan continuation is acknowledged, atomic and pinned to the original owner", async () => {
  const { workspaceId, agentId, otherAgentId, first, enrollment, tx, recover } = await createRecoveryFixture();
  const originalClaim = randomUUID(), receiptId = randomUUID();
  await pool.query("UPDATE certificate_jobs SET status='running',claim_id=$2,claimed_by_agent_id=$3,lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1", [first.job.id, originalClaim, agentId]);
  const evidence = { agentId, jobId: first.job.id, enrollmentId: enrollment.id, claimId: originalClaim, containerName: enrollment.container_name,
    requestSha256: enrollment.request_sha256, state: "prepared", csrSha256: "a".repeat(64), csrSpkiSha256: "b".repeat(64) };
  await tx(client => persistence.applyAcmeStoreReceiptTx({ client, workspaceId, enrollmentId: enrollment.id, authenticatedAgentRowId: agentId, claimId: originalClaim, receiptId, evidence }));
  const leaf = "c".repeat(64), installedReceiptId = randomUUID();
  const stage = async (state, extra, stageId = randomUUID()) => tx(client => persistence.applyAcmeStoreReceiptTx({
    client, workspaceId, enrollmentId: enrollment.id, authenticatedAgentRowId: agentId, claimId: originalClaim,
    receiptId: stageId, evidence: { ...evidence, state, ...extra },
  }));
  await stage("submitting", {});
  await stage("issued", { leafSpkiSha256: evidence.csrSpkiSha256, fingerprintSha256: leaf });
  await stage("installing", { fingerprintSha256: leaf });
  const installedProof = { fingerprintSha256: leaf, store: "LocalMachine\\My", keyPossessionVerified: true, machineKey: true, nonExportable: true };
  await stage("installed", installedProof, installedReceiptId);
  // Model the agent reporting uncertainty after the API received installation
  // evidence. This terminal result retains the original claim.
  await pool.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true,lease_expires_at=NULL,completed_at=NOW() WHERE id=$1", [first.job.id]);
  await assert.rejects(recover({ acknowledgeUnknownEffect: false }), /acknowledgement/);
  await assert.rejects(recover({ audit: async () => { throw new Error("audit failed"); } }), /audit failed/);
  assert.equal((await pool.query("SELECT current_job_id FROM certops_acme_store_enrollments WHERE id=$1", [enrollment.id])).rows[0].current_job_id, first.job.id);
  const [one, two] = await Promise.all([recover(), recover()]);
  assert.equal(one.jobId, two.jobId); assert.equal(Number(one.created) + Number(two.created), 1);
  const continuation = (await pool.query("SELECT * FROM certificate_jobs WHERE id=$1", [one.jobId])).rows[0];
  assert.equal(continuation.operation, "continue-enrollment"); assert.equal(continuation.assigned_agent_id, agentId);
  const binding = await tx(client => persistence.loadAcmeStoreBindingTx({ client, workspaceId, jobId: one.jobId, agentId }));
  assert.equal(binding.originalJobId, first.job.id); assert.equal(binding.requestSha256, enrollment.request_sha256);
  await assert.rejects(tx(client => persistence.loadAcmeStoreBindingTx({ client, workspaceId, jobId: one.jobId, agentId: otherAgentId })));
  const rawCredential = randomBytes(32).toString("hex");
  const owner = (await pool.query(`UPDATE certops_agents SET credential_hash=$2,
    declared_command_profile_names=$3::jsonb,supported_dns_providers=$4::jsonb WHERE id=$1 RETURNING agent_id`,
  [agentId, require("node:crypto").createHash("sha256").update(rawCredential).digest("hex"), JSON.stringify(["certbot-csr"]), JSON.stringify(["provider"])] )).rows[0];
  const agent = require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({ id: agentId,
    workspaceId, agentId: owner.agent_id, status: "active", platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1" }, rawCredential);
  const signingKey = await require("../../apps/api/services/certops/jobSigning").ensureActiveSigningKey({ client: pool });
  const canonicalize = require("../../packages/contracts/certops/canonical-json.cjs").canonicalizeJobPayload;
  const lockedJob = { ...continuation, acme_store_bound: true };
  const lockManaged = require("../../apps/api/services/certops/managementClaim").lockManagedJobForClaim;
  assert.equal(await tx(client => lockManaged({ client, workspaceId: randomUUID(), job: lockedJob })), false);
  assert.equal(await tx(client => lockManaged({ client, workspaceId, job: { ...lockedJob, assigned_agent_id: otherAgentId } })), false);
  const claimed = await require("../../apps/api/services/certops/agentDispatch").claimJobs({ dbPool: pool, agent,
    body: { maxJobs: 1, supportedActions: ["continue-enrollment"], supportedDnsProviders: ["provider"] }, env: { CERTOPS_ENABLED: "true" },
    deps: { enforceAgentSequence: async () => {} } });
  assert.equal(claimed.jobs.length, 1, "original agent claims the bound continuation");
  const signed = claimed.jobs[0], { signature, ...signedBody } = signed;
  assert.equal(require("node:crypto").verify(null, Buffer.from(canonicalize(signedBody)), signingKey.publicKeyPem, Buffer.from(signature, "base64")), true);
  const schemaResult = require("../../packages/contracts/certops/validate-signed-job.cjs").validateSignedJob(signed);
  assert.equal(schemaResult.valid, true, JSON.stringify(schemaResult.errors));
  const verification = require("../../packages/agent/src/signing").verifyJobEnvelope({ claimed: signed,
    publicKeyPem: signingKey.publicKeyPem, pinnedSigningKeyId: signingKey.signingKeyId });
  assert.equal(verification.allowed, true, verification.detail);
  assert.equal(signed.acmeStoreEnrollment.originalJobId, first.job.id);
  const runtime = require("../../packages/agent/src/issuers/acme-store-journal");
  const decoded = runtime.decodeAcmeStoreDispatch(signed);
  assert.equal(decoded.enrollmentId, enrollment.id);
  let durable = null, mutations = 0;
  const storage = { read: () => durable && structuredClone(durable), write: value => { durable = structuredClone(value); } };
  const lock = { assertHeld() {}, run: fn => fn(new AbortController().signal), release() {} };
  const recoveryArgs = { stateDir: "unused", jobId: decoded.originalJobId, enrollmentId: decoded.enrollmentId,
    agentId: signed.agentId, domains: decoded.snapshot.dnsNames, requestSha256: decoded.requestSha256, storage,
    acquireLock: () => lock, recordContainer: async () => { mutations++; }, generateCsr: async () => { mutations++; },
    submit: async () => { mutations++; }, install: async () => { mutations++; }, reportReceipt: async () => {}, reportIssuance: async () => {}, recoveryOnly: true };
  runtime.prepareStoreEnrollment({ ...recoveryArgs, assertLock() {} });
  const recovered = await runtime.runAcmeStoreOperation(recoveryArgs);
  assert.equal(recovered.outcome, "uncertain");
  assert.equal(mutations, 0, "uncertain continuation never creates a key or submits an order");
  const newClaim = randomUUID();
  await pool.query("UPDATE certificate_jobs SET status='running',claim_id=$2,claimed_by_agent_id=$3,lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1", [one.jobId, newClaim, agentId]);
  const replay = await tx(client => persistence.applyAcmeStoreReceiptTx({ client, workspaceId, enrollmentId: enrollment.id, authenticatedAgentRowId: agentId, claimId: newClaim, receiptId, evidence: { ...evidence, jobId: one.jobId, claimId: newClaim } }));
  assert.equal(replay.replayed, true);
  const installedReplay = await tx(client => persistence.applyAcmeStoreReceiptTx({ client, workspaceId, enrollmentId: enrollment.id,
    authenticatedAgentRowId: agentId, claimId: newClaim, receiptId: installedReceiptId,
    evidence: { ...evidence, state: "installed", ...installedProof, jobId: one.jobId, claimId: newClaim } }));
  assert.equal(installedReplay.replayed, true);
  await pool.query("UPDATE certificate_jobs SET payload=jsonb_set(payload,'{dnsZone}', '\"changed.example\"'::jsonb) WHERE id=$1", [one.jobId]);
  await assert.rejects(tx(client => persistence.loadAcmeStoreBindingTx({ client, workspaceId, jobId: one.jobId, agentId })));
  await pool.query("UPDATE certops_agents SET status='retired',retired_at=NOW() WHERE id=$1", [agentId]);
  await assert.rejects(tx(client => persistence.loadAcmeStoreBindingTx({ client, workspaceId, jobId: one.jobId, agentId })));
}, { timeout: 120000 });

test("concurrent operator requests continue a reaped ACME job only once", async t => {
  const { workspaceId, agentId, user, first, enrollment } = await createRecoveryFixture();
  const jobId = first.job.id;
  const lookup = () => persistence.lookupAcmeStoreRecoveryByJob({ client: pool, workspaceId, jobId });
  // Age only this fixture's lease. The worker performs the terminal transition and records its own job log.
  await pool.query(`UPDATE certificate_jobs SET status='running',claim_id=$3,claimed_by_agent_id=$4,attempt_count=1,
    started_at=NOW()-interval '3 hours',lease_renewed_at=NOW()-interval '3 hours',lease_expires_at=NOW()-interval '2 hours'
    WHERE workspace_id=$1 AND id=$2`, [workspaceId, jobId, randomUUID(), agentId]);
  assert.deepEqual(await lookup(), { enrollmentId: enrollment.id, state: "keygen_intent", outcomeUncertain: false, recoveryAvailable: false });
  const { reapExpiredLeases } = await import("../../apps/worker/src/certops-worker.js");
  const client = await pool.connect();
  try {
    assert.deepEqual(await reapExpiredLeases({ client, batchSize: 1 }), { scanned: 1, requeued: 0, failed: 1, deferred: 0 });
  } finally {
    client.release();
  }
  const orphan = await pool.query(`SELECT status,claim_id,claimed_by_agent_id,needs_operator_reconciliation
    FROM certificate_jobs WHERE workspace_id=$1 AND id=$2`, [workspaceId, jobId]);
  assert.deepEqual(orphan.rows, [{ status: "orphaned_unknown_effect", claim_id: null, claimed_by_agent_id: null, needs_operator_reconciliation: true }]);
  assert.deepEqual(await lookup(), { enrollmentId: enrollment.id, state: "keygen_intent", outcomeUncertain: true, recoveryAvailable: true });
  const express = require("../../apps/api/node_modules/express");
  const app = express();
  app.use(express.json());
  app.use((req, _res, next) => {
    req.user = { id: user };
    req.authz = { workspaceRole: "workspace_manager" };
    req.workspace = { id: workspaceId };
    req.isAuthenticated = () => true;
    next();
  });
  app.use(require("../../apps/api/routes/certops-enrollments"));
  const server = await new Promise(resolve => {
    const instance = app.listen(0, "127.0.0.1", () => resolve(instance));
  });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}/api/v1/workspaces/${workspaceId}/certops/acme-store-enrollments/${enrollment.id}/recover`;
  const request = async () => {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orphanedJobId: jobId, reason: "Inspect the original order", acknowledgeUnknownEffect: true }),
    });
    return { status: res.status, body: await res.json() };
  };

  // Hold the workspace lock until both POSTs are waiting in the real route.
  // A shared agent lock followed by an upgrade deadlocks after this release.
  const gate = await pool.connect();
  let requests;
  try {
    await gate.query("BEGIN");
    await gate.query("SELECT id FROM workspaces WHERE id=$1 FOR UPDATE", [workspaceId]);
    requests = Promise.all([request(), request()]);
    const deadline = Date.now() + 10000;
    while (true) {
      const { rows: [{ blocked }] } = await pool.query(`SELECT count(*)::int AS blocked FROM pg_stat_activity
        WHERE datname=current_database() AND wait_event_type='Lock'
          AND (query LIKE '%certops_require_approval_always%' OR query LIKE '%SELECT a.id FROM certops_agents a JOIN certops_acme_store_enrollments e%')`);
      if (blocked === 2) break;
      assert.ok(Date.now() < deadline, "both recovery requests reached PostgreSQL");
      await new Promise(resolve => setTimeout(resolve, 25));
    }
  } finally {
    await gate.query("ROLLBACK");
    gate.release();
  }
  const [replay, created] = (await requests).sort((left, right) => left.status - right.status);
  assert.deepEqual([replay.status, created.status], [200, 201], JSON.stringify([replay, created]));
  assert.equal(created.body.created, true);
  assert.deepEqual(replay.body, { jobId: created.body.jobId, created: false });
  assert.deepEqual(await lookup(), { enrollmentId: enrollment.id, state: "keygen_intent", outcomeUncertain: true, recoveryAvailable: false });
  const continuations = await pool.query("SELECT id,assigned_agent_id FROM certificate_jobs WHERE workspace_id=$1 AND operation='continue-enrollment'", [workspaceId]);
  assert.deepEqual(continuations.rows, [{ id: created.body.jobId, assigned_agent_id: agentId }]);
});

test("a verified terminal ACME continuation resolves only its historical chain and replays once", async () => {
  const { workspaceId, agentId, first, enrollment, recover, tx } = await createRecoveryFixture();
  const orphan = jobId => pool.query(`UPDATE certificate_jobs SET status='orphaned_unknown_effect',
    claim_id=$2,claimed_by_agent_id=$3,completed_at=NOW(),attempt_count=1,
    needs_operator_reconciliation=TRUE,error_code='effects_unknown' WHERE id=$1`, [jobId, randomUUID(), agentId]);
  await orphan(first.job.id);
  const intermediate = await recover();
  await orphan(intermediate.jobId);
  const continuation = await recover({ orphanedJobId: intermediate.jobId });
  const unrelated = randomUUID();
  await pool.query(`INSERT INTO certificate_jobs(id,workspace_id,subject_type,subject_id,operation,status,
    assigned_agent_id,needs_operator_reconciliation) VALUES($1,$2,'managed_certificate',$3,'renew','orphaned_unknown_effect',$4,TRUE)`,
  [unrelated, workspaceId, first.job.subjectId, agentId]);

  const claimId = randomUUID();
  await pool.query(`UPDATE certificate_jobs SET status='running',claim_id=$2,claimed_by_agent_id=$3,
    attempt_count=1,lease_expires_at=NOW()+interval '5 minutes' WHERE id=$1`, [continuation.jobId, claimId, agentId]);
  const boundEvidence = {
    enrollmentId: enrollment.id, requestSha256: enrollment.request_sha256, containerName: enrollment.container_name,
    csrSha256: "a".repeat(64), csrSpkiSha256: "b".repeat(64),
  };
  const proof = {
    ...boundEvidence, fingerprintSha256: "c".repeat(64),
    store: "LocalMachine\\My", keyPossessionVerified: true, machineKey: true, nonExportable: true,
    validTo: "2029-01-01T00:00:00Z",
  };
  for (const [state, detail] of [
    ["prepared", {}],
    ["submitting", {}],
    ["issued", { fingerprintSha256: proof.fingerprintSha256, leafSpkiSha256: proof.csrSpkiSha256 }],
    ["installing", { fingerprintSha256: proof.fingerprintSha256 }],
    ["installed", { ...proof }],
  ]) {
    await tx(client => persistence.applyAcmeStoreReceiptTx({ client, workspaceId, enrollmentId: enrollment.id,
      authenticatedAgentRowId: agentId, claimId, receiptId: randomUUID(),
      evidence: { ...boundEvidence, agentId, jobId: continuation.jobId, claimId, state, ...detail },
    }));
  }
  await pool.query(`INSERT INTO certificate_evidence(workspace_id,job_id,evidence_type,claim_id,attempt_count,created_by_agent_id,metadata)
    VALUES($1,$2,'validation.passed',$3,1,$4,$5::jsonb)`, [workspaceId, continuation.jobId, claimId, agentId,
    JSON.stringify({ ...proof, step: "acme-store-receipt", state: "installed" })]);

  const rawCredential = randomBytes(32).toString("hex");
  const { rows: [owner] } = await pool.query("UPDATE certops_agents SET credential_hash=$2 WHERE id=$1 RETURNING agent_id",
    [agentId, require("node:crypto").createHash("sha256").update(rawCredential).digest("hex")]);
  const agent = require("../../apps/api/services/certops/agentCredentialFence").bindAuthenticatedCredential({
    id: agentId, agentId: owner.agent_id, workspaceId, status: "active", platform: "win32", protocolVersion: "1.0.0", agentVersion: "0.18.1",
  }, rawCredential);
  const dispatch = require("../../apps/api/services/certops/agentDispatch");
  let duplicate = false;
  const submit = () => dispatch.ingestResult({ dbPool: pool, agent,
    body: { jobId: continuation.jobId, claimId, status: "succeeded", nonce: randomUUID() },
    deps: { enforceAgentSequence: async () => {}, consumeNonce: async () => duplicate
      ? { consumed: false, code: "CERTOPS_NONCE_REPLAYED" } : { consumed: true } },
  });
  await submit();
  const { rows: [certificate] } = await pool.query("SELECT status,fingerprint_sha256 FROM managed_certificates WHERE id=$1", [first.job.subjectId]);
  assert.deepEqual(certificate, { status: "active", fingerprint_sha256: proof.fingerprintSha256 });
  const { rows: historical } = await pool.query(`SELECT id,status,error_code,needs_operator_reconciliation,reconciliation_reason,
    result_metadata->>'reconciliationJobId' AS reconciliation_job_id FROM certificate_jobs WHERE id=ANY($1::uuid[])`,
  [[first.job.id, intermediate.jobId]]);
  assert.equal(historical.length, 2);
  for (const row of historical) {
    assert.equal(row.status, "orphaned_unknown_effect");
    assert.equal(row.error_code, "effects_unknown");
    assert.equal(row.needs_operator_reconciliation, false);
    assert.equal(row.reconciliation_reason, "installation_verified_by_acme_continuation");
    assert.equal(row.reconciliation_job_id, continuation.jobId);
  }
  assert.equal((await pool.query("SELECT needs_operator_reconciliation FROM certificate_jobs WHERE id=$1", [unrelated])).rows[0].needs_operator_reconciliation, true);
  assert.deepEqual(await persistence.lookupAcmeStoreRecoveryByJob({ client: pool, workspaceId, jobId: first.job.id }),
    { enrollmentId: enrollment.id, state: "installed", outcomeUncertain: false, recoveryAvailable: false });
  assert.deepEqual(await recover(), { jobId: intermediate.jobId, created: false });
  assert.deepEqual(await recover({ orphanedJobId: intermediate.jobId }), { jobId: continuation.jobId, created: false });
  duplicate = true;
  assert.equal((await submit()).duplicate, true);
  const { rows: audit } = await pool.query(`SELECT metadata FROM audit_events WHERE workspace_id=$1 AND action='CERTOPS_ACME_STORE_RECOVERY_RECONCILED'`, [workspaceId]);
  assert.deepEqual(audit, [{ metadata: { enrollmentId: enrollment.id, originalJobId: first.job.id, reconciliationJobId: continuation.jobId } }]);
});
