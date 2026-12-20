"use strict";
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");

assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /^distribution_lifecycle_[a-f0-9]+_test$/);
assert.equal(process.env.NODE_ENV, "test");

const { pool } = require("../../apps/api/db/database");
const operations = require("../../apps/api/services/certops/distributionOperations");
const material = require("../../apps/api/services/certops/materialDistribution");
const maintenance = require("../../apps/api/services/certops/distributionMaintenance");
const { fixture } = require("../helpers/distribution-lifecycle-fixture.cjs");

test.after(() => pool.end());

test("Store-only snapshots the connector and accepts only installed assurance", async () => {
  const f = await fixture({ materialProvider: "openbao-kv2" });
  const connector = "windows-material-store-only-v1";
  const binding = { ...f.binding, verificationPolicy: "installed", connector };
  const saveBinding = () => operations.putBinding({ ...f, binding, actorUserId: f.actor });
  await assert.rejects(saveBinding, { code: "CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH" });
  await pool.query(`UPDATE certops_agents SET platform='win32',capabilities_updated_at=clock_timestamp(),
    declared_capabilities=declared_capabilities || $2::jsonb WHERE id=$1`,
  [f.consumer, JSON.stringify([connector, "windows-cert-store-v1"])]);
  const saved = await saveBinding();
  assert.equal(saved.connector, connector);
  const policy = { method: "none", disruptive: false, requiresApproval: false, timezone: "UTC",
    windows: [], blackouts: [], validUntil: null, emergency: null };
  const setPolicy = candidate => maintenance.putConsumerPolicy({ ...f, policy: candidate,
    expectedAuthorizationRevision: saved.authorization_revision, actorUserId: f.actor });
  await assert.rejects(() => setPolicy({ ...policy, method: "rebind" }), { code: "CERTOPS_ACTIVATION_CONNECTOR_UNSUPPORTED" });
  await assert.rejects(() => setPolicy({ ...policy, independentStaging: true }), { code: "CERTOPS_DEPLOYMENT_STAGING_UNSUPPORTED" });
  assert.equal((await setPolicy(policy)).authorizationRevision, saved.authorization_revision + 1);
  await operations.requestRollout({ ...f, actorUserId: f.actor });
  const rollout = (await pool.query(`SELECT * FROM certops_distribution_rollouts WHERE workspace_id=$1 AND group_id=$2`,
    [f.workspaceId, f.groupId])).rows[0];
  assert.ok(rollout);
  await operations.transaction(client => operations.advanceRollout(client, f.workspaceId, f.groupId, rollout.id));
  const job = (await pool.query(`UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=assigned_agent_id,
    lease_expires_at=clock_timestamp()+interval '5 minutes',attempt_count=1 WHERE id=(SELECT job_id FROM certops_consumer_deployments
    WHERE workspace_id=$1 AND rollout_id=$3 AND binding_id=$4) RETURNING *`, [f.workspaceId, crypto.randomUUID(), rollout.id, f.bindingId])).rows[0];
  assert.equal(job.payload.materialDeployment.connector, connector);
  assert.equal(job.payload.materialDeployment.activationPolicy.method, "none");

  const version = (await pool.query("SELECT valid_to FROM certops_material_versions WHERE workspace_id=$1 AND id=$2",
    [f.workspaceId, f.materialVersionId])).rows[0];
  const receipt = { schemaVersion: 1, workspaceId: f.workspaceId, groupId: f.groupId, bindingId: f.bindingId,
    materialVersionId: f.materialVersionId, generation: Number(rollout.generation), fetched: true, installed: true,
    bound: false, servedVerified: false, trustValidated: false, fingerprintSha256: f.fingerprint,
    validTo: new Date(version.valid_to).toISOString(), observedAt: new Date().toISOString() };
  const accept = candidate => operations.transaction(client => material.acceptDeploymentReceipt({
    client, workspaceId: f.workspaceId, agentId: f.consumer, job, receipt: candidate, jobStatus: "succeeded",
  }));
  await assert.rejects(() => accept({ ...receipt, bound: true, servedVerified: true }), { code: "CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH" });
  await accept(receipt);
  await pool.query("UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp() WHERE id=$1", [job.id]);
  const [consumer] = await material.consumerMatrix({ client: pool, workspaceId: f.workspaceId, groupId: f.groupId });
  assert.equal(consumer.latest_deployment.stage, "installed");
  assert.equal(consumer.converged, true);
  assert.equal(consumer.store_installed, true);
  assert.equal(consumer.files_installed, false);
  assert.equal(consumer.live_verified, false);
});
