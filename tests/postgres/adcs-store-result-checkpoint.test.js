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
    const target = { type: "windows-cert-store", reference: "checkpoint.example.test", store: "My" };
    const user = (await writer.query(
      `INSERT INTO users(email,email_original,display_name,password_hash,auth_method,email_verified)
       VALUES($1::text,$1::text,'Checkpoint fixture','fixture','local',true) RETURNING id`,
      [randomUUID() + "@example.test"],
    )).rows[0].id;
    await writer.query("INSERT INTO workspaces(id,name,created_by,plan) VALUES($1,'Checkpoint fixture',$2,'oss')", [workspaceId, user]);
    await writer.query(
      "INSERT INTO managed_certificates(id,workspace_id,common_name) VALUES($1,$2,$3)",
      [certificateId, workspaceId, target.reference],
    );
    await writer.query(
      `INSERT INTO certops_agents(id,workspace_id,agent_id,name,agent_version,protocol_version,
         credential_prefix,credential_hash,status) VALUES($1,$2,$3,'Fixture','1','1.0.0',$4,$5,'active')`,
      [agentId, workspaceId, publicAgentId, "ttagent_" + randomBytes(8).toString("hex"), randomBytes(32).toString("hex")],
    );
    const issuerId = (await writer.query(
      "INSERT INTO certificate_issuers(workspace_id,kind,name,current_version) VALUES($1,'adcs','Fixture CA',1) RETURNING id",
      [workspaceId],
    )).rows[0].id;
    const snapshot = Buffer.from("{}");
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
});
