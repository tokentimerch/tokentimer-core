"use strict";

const assert = require("node:assert/strict");
const { randomBytes, randomUUID, createHash } = require("node:crypto");
const test = require("node:test");

const enabled = process.env.TT_ADCS_STORE_CHECKPOINT_PG === "1";
const skip = enabled ? false : "requires an explicitly enabled disposable migrated PostgreSQL database";

test("the Store result checkpoint reads only the exact committed audit pair", { skip, timeout: 30_000 }, async t => {
  const { NODE_ENV, DB_HOST, DB_NAME, DB_PORT, DB_USER, DB_PASSWORD } = process.env;
  assert.equal(NODE_ENV, "test");
  assert.equal(DB_HOST, "127.0.0.1");
  assert.match(DB_NAME ?? "", /^[a-z0-9_]+_test$/);
  assert.match(DB_PORT ?? "", /^[0-9]{1,5}$/);
  const port = Number(DB_PORT);
  assert.ok(port > 0 && port <= 65_535);
  assert.ok(DB_USER);
  const { Pool } = require("pg");
  const { createAdcsStoreResultCheckpoint } = require("../helpers/adcs-store-result-checkpoint");
  const { generateAgentCredential } = require("../../apps/api/services/certops/agentCredentials");
  const { recordStoreOutboxReceipt } = require("../../apps/api/services/certops/storeOutboxReceipts");
  const connection = {
    host: DB_HOST, database: DB_NAME, port, user: DB_USER, password: DB_PASSWORD, connectionTimeoutMillis: 3_000,
  };
  const writer = new Pool(connection);
  const readOnlyPool = new Pool({ ...connection, options: "-c default_transaction_read_only=on" });
  t.after(() => Promise.all([writer.end(), readOnlyPool.end()]));
  for (const pool of [writer, readOnlyPool]) {
    const { rows } = await pool.query("SELECT current_database() AS name");
    assert.equal(rows[0].name, DB_NAME);
  }
  const { rows } = await readOnlyPool.query("SHOW transaction_read_only");
  assert.equal(rows[0].transaction_read_only, "on");

  async function seedAttempt() {
    const workspaceId = randomUUID();
    const certificateId = randomUUID();
    const agentId = randomUUID();
    const jobId = randomUUID();
    const claimId = randomUUID();
    const publicAgentId = "fixture-" + agentId;
    const credential = generateAgentCredential();
    const target = { type: "windows-cert-store", reference: "checkpoint.example.test", store: "My" };
    const destinationSha256 = createHash("sha256").update(JSON.stringify(target)).digest("hex");
    const user = (await writer.query(
      `INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified)
       VALUES($1::text,$1::text,'Checkpoint fixture','fixture','local',true) RETURNING id`,
      [randomUUID() + "@example.test"],
    )).rows[0].id;
    await writer.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'Checkpoint fixture',$2,'oss')", [workspaceId, user]);
    await writer.query(
      `INSERT INTO managed_certificates(id,workspace_id,common_name,source,status)
       VALUES($1,$2,$3,'agent_issuance','provisioning')`,
      [certificateId, workspaceId, target.reference],
    );
    await writer.query(
      `INSERT INTO certops_agents(id,workspace_id,agent_id,name,agent_version,protocol_version,
         credential_prefix,credential_hash,status) VALUES($1,$2,$3,'Fixture','1','1.0.0',$4,$5,'active')`,
      [agentId, workspaceId, publicAgentId, credential.credentialPrefix, credential.credentialHash],
    );
    const issuerId = (await writer.query(
      "INSERT INTO certificate_issuers(workspace_id,kind,name,current_version) VALUES($1,'adcs','Fixture CA',1) RETURNING id",
      [workspaceId],
    )).rows[0].id;
    const snapshot = Buffer.from(JSON.stringify({ destinationType: target.type, destinationSha256 }));
    const enrollmentId = (await writer.query(
      `INSERT INTO certificate_enrollments(workspace_id,certificate_id,issuer_id,issuer_version,
         agent_id,state,snapshot_bytes,snapshot_sha256,deploy_target,attempt)
       VALUES($1,$2,$3,1,$4,'installing',$5,$6,$7::jsonb,1) RETURNING id`,
      [workspaceId, certificateId, issuerId, agentId, snapshot, createHash("sha256").update(snapshot).digest("hex"), JSON.stringify(target)],
    )).rows[0].id;
    await writer.query(
      `INSERT INTO certificate_jobs(id,workspace_id,subject_type,subject_id,operation,status,mode,
         assigned_agent_id,claimed_by_agent_id,claim_id,attempt_count,lease_expires_at,payload,enrollment_id)
       VALUES($1,$2,'managed_certificate',$3,'issue','running','real',$4,$4,$5,1,now()+interval '5 minutes',$6::jsonb,$7)`,
      [jobId, workspaceId, certificateId, agentId, claimId, JSON.stringify({ target }), enrollmentId],
    );
    const outboxPassId = randomBytes(16).toString("hex");
    const completedAt = new Date().toISOString();
    return {
      fixture: { workspaceId, agentId, enrollmentId, jobId, claimId },
      certificateId,
      destinationSha256,
      publicAgentId,
      credential,
      result: { ok: true, jobId, status: "succeeded", completedAt },
      input: { agent: { workspaceId, id: agentId }, body: { jobId, claimId }, outboxPassId },
    };
  }

  function makeCheckpoint(attempt, fixture = attempt.fixture) {
    // Only the app's response boundary is simulated. Readback runs against
    // real, separately committed rows with the shipped audit writer.
    return createAdcsStoreResultCheckpoint({ fixture, readOnlyPool, ingestResult: async () => attempt.result });
  }

  async function writeAudits(attempt, { evidencePassId, beforeCommit } = {}) {
    const { input, result, fixture } = attempt;
    const client = await writer.connect();
    const receipt = {
      client, agent: input.agent, jobId: fixture.jobId, claimId: fixture.claimId,
      attemptCount: 1, duplicate: false,
    };
    try {
      await client.query("BEGIN");
      await client.query(
        "UPDATE certificate_jobs SET status='succeeded',completed_at=$1,lease_expires_at=NULL WHERE workspace_id=$2 AND id=$3",
        [result.completedAt, fixture.workspaceId, fixture.jobId],
      );
      if (evidencePassId) await recordStoreOutboxReceipt({
        ...receipt, passId: evidencePassId, kind: "evidence", payload: [{ evidenceId: "checkpoint-fixture" }],
      });
      await recordStoreOutboxReceipt({
        ...receipt, passId: input.outboxPassId, kind: "result", payload: { status: result.status },
      });
      if (beforeCommit) await beforeCommit();
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    const { rows: committed } = await readOnlyPool.query(
      `SELECT metadata FROM audit_events WHERE workspace_id=$1
        AND action='CERTOPS_ADCS_STORE_OUTBOX_RECEIPT' AND metadata->>'jobId'=$2 ORDER BY id`,
      [fixture.workspaceId, fixture.jobId],
    );
    const expected = [["result", input.outboxPassId]];
    if (evidencePassId) expected.unshift(["evidence", evidencePassId]);
    assert.deepEqual(committed.map(({ metadata }) => [metadata.kind, metadata.passId]), expected);
    return committed.at(-1).metadata.attemptSha256;
  }

  const exact = await seedAttempt();
  const checkpoint = makeCheckpoint(exact);
  const attemptSha256 = await writeAudits(exact, {
    evidencePassId: exact.input.outboxPassId,
    async beforeCommit() {
      assert.equal(await checkpoint.ingestResult(exact.input), exact.result);
      assert.equal(checkpoint.observation(), null);
    },
  });
  await assert.rejects(checkpoint.ingestResult(exact.input), /qualification result acknowledgement unavailable/);
  assert.deepEqual(checkpoint.observation(), {
    attemptSha256, completedAt: exact.result.completedAt, outboxPassId: exact.input.outboxPassId,
  });
  assert.equal(await checkpoint.ingestResult(exact.input), exact.result);

  const wrongEnrollment = makeCheckpoint(exact, { ...exact.fixture, enrollmentId: randomUUID() });
  assert.equal(await wrongEnrollment.ingestResult(exact.input), exact.result);
  assert.equal(wrongEnrollment.observation(), null);

  for (const evidencePassId of [undefined, randomBytes(16).toString("hex")]) {
    const unmatched = await seedAttempt();
    await writeAudits(unmatched, { evidencePassId });
    const withoutPair = makeCheckpoint(unmatched);
    assert.equal(await withoutPair.ingestResult(unmatched.input), unmatched.result);
    assert.equal(withoutPair.observation(), null);
  }

  await t.test("the authorized agent outbox retries against the actual result route", {
    skip: process.env.TT_ADCS_STORE_CHECKPOINT_HTTP !== "1" && "requires explicit loopback HTTP fixture opt-in",
  }, async httpTest => {
    assert.equal(process.env.CERTOPS_ENABLED, "true");
    const fs = require("node:fs");
    const os = require("node:os");
    const path = require("node:path");
    const express = require("express");
    const { createCertOpsAgentRouter } = require("../../apps/api/routes/certops-agent");
    const { createAgentCredentialAuth } = require("../../apps/api/middleware/agent-auth");
    const { createProtocolClient } = require("../../packages/agent/src/protocol");
    const { enqueueOutboxEntry, drainOutbox, listOutboxEntries, listDeadLetterEntries } = require("../../packages/agent/src/outbox");
    const { fixture, certificateId, destinationSha256, publicAgentId, credential } = await seedAttempt();
    const { workspaceId, agentId, jobId, claimId } = fixture;
    const fingerprintSha256 = randomBytes(32).toString("hex");
    const metadata = Object.entries({
      step: "store-verify", store: "LocalMachine\\My", enrollmentId: fixture.enrollmentId,
      destinationType: "windows-cert-store", destinationSha256,
      validTo: new Date(Date.now() + 86_400_000).toISOString(),
      keyPossessionVerified: true, machineKey: true, nonExportable: true,
    }).map(([name, value]) => ({ name, value }));
    const nonce = randomBytes(24).toString("hex");
    await writer.query(
      `INSERT INTO certops_consumed_nonces(nonce,job_id,workspace_id,issued_to_agent_id,expires_at)
       VALUES($1,$2,$3,$4,now()+interval '5 minutes')`,
      [nonce, jobId, workspaceId, agentId],
    );

    const checkpoint = createAdcsStoreResultCheckpoint({ fixture, readOnlyPool });
    const app = express();
    app.use(express.json({ limit: "32kb" }));
    app.use(createCertOpsAgentRouter({
      dbPool: writer,
      credentialAuthMiddleware: createAgentCredentialAuth({ client: writer }),
      ingestResult: checkpoint.ingestResult,
    }));
    const server = await new Promise((resolve, reject) => {
      const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
      listener.once("error", reject);
    });
    httpTest.after(() => new Promise((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
      server.closeAllConnections();
    }));
    const { address, port: serverPort } = server.address();
    assert.equal(address, "127.0.0.1");
    const serverUrl = "http://127.0.0.1:" + serverPort;
    const denied = await fetch(serverUrl + "/api/v1/certops/agent/jobs/results", {
      method: "POST", headers: { "content-type": "application/json" }, body: "{}",
      signal: AbortSignal.timeout(5_000),
    });
    assert.equal(denied.status, 401);
    await denied.body.cancel();

    const client = createProtocolClient({
      serverUrl, agentId: publicAgentId, protocolVersion: "1.0.0",
      getCredential: () => credential.plaintextCredential, allowInsecureLocalHttp: true, requestTimeoutMs: 5_000,
    });
    const temp = fs.realpathSync(os.tmpdir());
    const directory = fs.mkdtempSync(path.join(temp, "tt-adcs-checkpoint-outbox-"));
    httpTest.after(() => {
      assert.equal(path.dirname(fs.realpathSync(directory)), temp);
      fs.rmSync(directory, { recursive: true });
    });
    const persisted = enqueueOutboxEntry(directory, {
      outboxCorrelationScope: "adcs-store",
      evidence: [{ jobId, claimId, evidenceItems: [{
        evidenceId: "fixture-store-verification", observedAt: new Date().toISOString(),
        eventType: "validation.passed", fingerprintSha256, metadata,
      }] }],
      result: { jobId, claimId, attemptId: claimId, nonce, status: "succeeded" },
    });
    const starts = [];
    const failures = [];
    const drainAt = now => drainOutbox(directory, client, {
      now: () => now,
      onError: error => failures.push(error.status),
      onTransmissionStart: pass => starts.push(pass.outboxPassId),
    });
    const readPromotion = async () => (await readOnlyPool.query(
      `SELECT c.status, c.fingerprint_sha256,
         (SELECT count(*)::int FROM audit_events a WHERE a.workspace_id=c.workspace_id
           AND a.action='CERTOPS_CERTIFICATE_ISSUED' AND a.metadata->>'jobId'=$3
           AND a.metadata->>'managedCertificateId'=c.id::text) AS promotions
       FROM managed_certificates c WHERE c.workspace_id=$1 AND c.id=$2`,
      [workspaceId, certificateId, jobId],
    )).rows;
    assert.deepEqual(await readPromotion(), [{ status: "provisioning", fingerprint_sha256: null, promotions: 0 }]);
    const initial = await drainAt(Date.now());
    assert.equal(initial.transmitted, 0);
    assert.deepEqual(failures, [500]);
    assert.equal(starts.length, 1);
    assert.equal(checkpoint.observation()?.outboxPassId, starts[0]);
    const [retained] = listOutboxEntries(directory);
    assert.deepEqual(retained.result, persisted.result);
    assert.deepEqual(retained.evidence, persisted.evidence);
    const job = (await readOnlyPool.query(
      "SELECT status,completed_at FROM certificate_jobs WHERE workspace_id=$1 AND id=$2", [workspaceId, jobId],
    )).rows[0];
    assert.equal(job.status, "succeeded");
    assert.equal(job.completed_at.toISOString(), checkpoint.observation().completedAt);
    const promoted = [{ status: "active", fingerprint_sha256: fingerprintSha256, promotions: 1 }];
    assert.deepEqual(await readPromotion(), promoted, "The first commit must include the certificate promotion");

    assert.equal((await drainAt(Date.parse(retained.nextRetryAt))).transmitted, 1);
    assert.deepEqual(listOutboxEntries(directory), []);
    assert.deepEqual(listDeadLetterEntries(directory), []);
    assert.equal(starts.length, 2);
    assert.notEqual(starts[0], starts[1]);
    assert.deepEqual(await readPromotion(), promoted, "Replaying the outbox must not promote the certificate again");
    const { rows: audits } = await readOnlyPool.query(
      `SELECT id,metadata FROM audit_events WHERE workspace_id=$1
        AND action='CERTOPS_ADCS_STORE_OUTBOX_RECEIPT' AND metadata->>'jobId'=$2 ORDER BY id`,
      [workspaceId, jobId],
    );
    assert.deepEqual(audits.map(({ metadata }) => [metadata.kind, metadata.duplicate, metadata.passId]), [
      ["evidence", false, starts[0]], ["result", false, starts[0]],
      ["evidence", true, starts[1]], ["result", true, starts[1]],
    ]);
    for (let index = 0; index < 2; index++) {
      const original = audits[index];
      const retry = audits[index + 2].metadata;
      assert.equal(retry.originalAuditId, String(original.id));
      assert.equal(retry.samePayload, true);
      assert.equal(retry.payloadSha256, original.metadata.payloadSha256);
      assert.equal(retry.attemptSha256, checkpoint.observation().attemptSha256);
    }
    for (const query of [
      "SELECT count(*)::int AS n FROM certificate_evidence WHERE workspace_id=$1 AND job_id=$2",
      "SELECT count(*)::int AS n FROM certificate_job_log WHERE workspace_id=$1 AND job_id=$2 AND event_type='job.completed'",
    ]) {
      const { rows: counts } = await readOnlyPool.query(query, [workspaceId, jobId]);
      assert.equal(counts[0].n, 1);
    }
  });
});
