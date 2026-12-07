"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const { createHash, randomUUID } = require("node:crypto");
const { test } = require("node:test");
const { readAcmeContinuationCommit } = require("../../infra/certops-adcs/store-acme-continuation-readback.cjs");
const { storeCalibrationDatabaseSha256 } = require("../../infra/certops-adcs/store-calibration-issuance-check.cjs");
const { freezeAcmeStoreRequest } = require("../../apps/api/services/certops/acmeStoreContract");

const [workspaceId, enrollmentId, originalJobId, agentRowId, jobId, certificateId] =
  Array.from({ length: 6 }, () => randomUUID());
const target = { type: "windows-cert-store", store: "My", reference: "app.example.test" };
const payload = { target, sans: ["app.example.test"], caEndpoint: "https://acme.example.test/directory",
  commandRef: "certbot-csr", dnsProvider: "provider", dnsZone: "example.test", keyAlgorithm: "rsa",
  keySize: 2048, keyMode: "os-store-managed" };
const requestBytes = freezeAcmeStoreRequest({ workspaceId, agentId: agentRowId, agentPublicId: "agent",
  jobId: originalJobId, certificateId, target, dnsNames: payload.sans, caEndpoint: payload.caEndpoint,
  commandRef: payload.commandRef, dnsProvider: payload.dnsProvider, dnsZone: payload.dnsZone,
  keyAlgorithm: "rsa-2048", acmeKind: "certbot", issuanceMode: "issue", predecessorFingerprintSha256: null }).requestBytes;
const backend = { read_only: true, backend_database: "test", backend_address: "127.0.0.1",
  backend_port: 5432, backend_started: "123456", job_id: jobId, job_status: "claimed",
  certificate_id: certificateId, agent_public_id: "agent", original_payload: payload, request_bytes: requestBytes };
const binding = { workspaceId, enrollmentId, originalJobId, agentRowId, actorUserId: 7,
  requestSha256: createHash("sha256").update(requestBytes).digest("hex"),
  databaseSha256: storeCalibrationDatabaseSha256(backend), signal: new AbortController().signal };

function poolFor(rows) {
  const queries = [], releases = [];
  return { queries, releases, async connect() { return {
    async query(query) { queries.push(query); return typeof query === "string" ? {} : { rows }; },
    release(destroy) { releases.push(destroy); },
  }; } };
}

test("diagnostic rejects missing, duplicate, writable, changed, or corrupt evidence", async () => {
  for (const rows of [[], [backend, backend], [{ ...backend, read_only: false }],
    [{ ...backend, backend_started: "123457" }], [{ ...backend, job_id: originalJobId }],
    [{ ...backend, request_bytes: Buffer.from("{}") }], [{ ...backend, certificate_id: randomUUID() }],
    [{ ...backend, agent_public_id: "other" }], [{ ...backend, original_payload: { ...payload, dnsZone: "other.test" } }],
    [{ ...backend, original_payload: { ...payload, target: {} } }],
    [{ ...backend, original_payload: { ...payload, keyRotation: false } }]]) {
    const readOnlyPool = poolFor(rows);
    await assert.rejects(readAcmeContinuationCommit({ ...binding, readOnlyPool }),
      { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
    assert.deepEqual(readOnlyPool.releases, [true]);
  }
});

test("claimed continuation remains a diagnostic snapshot", async () => {
  const readOnlyPool = poolFor([backend]);
  assert.deepEqual(await readAcmeContinuationCommit({ ...binding, readOnlyPool }), {
    state: "diagnostic-observation", jobId, jobStatus: "claimed", resumeAuthorized: false, qualificationPassed: false,
  });
  assert.deepEqual(readOnlyPool.queries.slice(0, 3),
    ["BEGIN READ ONLY", "SET LOCAL statement_timeout = '4s'", "SET LOCAL lock_timeout = '1s'"]);
  assert.equal(readOnlyPool.queries.at(-1), "ROLLBACK");
  assert.deepEqual(readOnlyPool.releases, [true]);
});

test("payload comparison follows frozen-request normalization", async () => {
  const original_payload = { ...payload, sans: [target.reference, target.reference],
    caEndpoint: "https://acme.example.test:443/directory", acmeKind: null, preferredChain: "" };
  const result = await readAcmeContinuationCommit({ ...binding, readOnlyPool: poolFor([{ ...backend, original_payload }]) });
  assert.equal(result.resumeAuthorized, false);
});

test("abort destroys an in-flight connection and ignores its late result", async () => {
  const controller = new AbortController(), started = Promise.withResolvers(), pending = Promise.withResolvers();
  const releases = [];
  const readOnlyPool = { async connect() { return {
    query(query) { if (typeof query === "string") return Promise.resolve(); started.resolve(); return pending.promise; },
    release(destroy) { releases.push(destroy); },
  }; } };
  const read = readAcmeContinuationCommit({ ...binding, signal: controller.signal, readOnlyPool });
  await started.promise;
  controller.abort();
  await assert.rejects(read, { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  assert.deepEqual(releases, [true]);
  pending.resolve({ rows: [backend] });
});

test("a connection acquired after abort is discarded", async () => {
  const controller = new AbortController(), acquisition = Promise.withResolvers(), started = Promise.withResolvers();
  const releases = [];
  const read = readAcmeContinuationCommit({ ...binding, signal: controller.signal,
    readOnlyPool: { connect() { started.resolve(); return acquisition.promise; } } });
  await started.promise;
  controller.abort();
  await assert.rejects(read, { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  acquisition.resolve({ release: destroy => releases.push(destroy) });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(releases, [true]);
});

test("node:test enforces a timeout passed before the callback", () => {
  const child = spawnSync(process.execPath, ["-e", `
    const { test } = require("node:test");
    test("bounded", { timeout: 30 }, async t => {
      const timer = setInterval(() => {}, 1000);
      t.after(() => clearInterval(timer));
      await new Promise(() => {});
    });
  `], { encoding: "utf8", timeout: 5000 });
  assert.equal(child.status, 1, child.stderr);
  assert.match(child.stdout, /test timed out after 30ms/);
});
