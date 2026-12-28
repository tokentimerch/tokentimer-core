"use strict";

// Dedicated migrated PostgreSQL only. Builds a workspace holding CertOps
// distribution material and deletes it through the production route.
const { before, after, describe, it } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
assert.equal(process.env.DB_HOST, "127.0.0.1");
assert.match(process.env.DB_NAME || "", /^pr329_.*_test$/);
assert.equal(process.env.NODE_ENV, "test");
const request = require("supertest");
const express = require("../../apps/api/node_modules/express");
const { pool } = require("../../apps/api/db/database");
const { EXECUTE, OBSERVE, VALIDATE, prepareDestinationJob, reserveDestinationOperation } =
  require("../../apps/api/services/certops/deploymentDestinations");
const { hashDeploymentDestinationObservation, hashDeploymentDestinationValidation } =
  require("../../packages/contracts/certops/deployment-destination.cjs");
const { canonicalizeJobPayload } = require("../../packages/contracts/certops/canonical-json.cjs");

const sha = (char) => char.repeat(64);
const hex = (bytes) => crypto.randomBytes(bytes).toString("hex");
let app, userId;

async function insert(table, row) {
  const keys = Object.keys(row);
  const res = await pool.query(
    `INSERT INTO ${table}(${keys.join(",")}) VALUES(${keys.map((_, i) => `$${i + 1}`).join(",")}) RETURNING id`,
    keys.map((key) => row[key]),
  );
  return res.rows[0]?.id;
}

async function buildWorkspace() {
  const ws = crypto.randomUUID();
  await pool.query(
    "INSERT INTO workspaces(id,name,created_by) VALUES($1,'CertOps delete',$2)",
    [ws, userId],
  );
  await pool.query(
    "INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES($1,$2,'admin')",
    [ws, userId],
  );
  const wireAgentId = `agent-${crypto.randomUUID()}`;
  const agent = await insert("certops_agents", {
    workspace_id: ws,
    agent_id: wireAgentId,
    agent_version: "1.0.0",
    protocol_version: "1.0.0",
    credential_prefix: `ttagent_${hex(8)}`,
    credential_hash: hex(32),
  });
  await insert("certops_agent_bootstrap_tokens", {
    workspace_id: ws,
    name: "bootstrap",
    token_prefix: `ttboot_${hex(8)}`,
    token_hash: hex(32),
    expires_at: new Date(Date.now() + 3600e3),
  });
  const cert = await insert("managed_certificates", { workspace_id: ws });
  // A trigger opens the management period when the certificate is inserted.
  const period = (
    await pool.query(
      "SELECT id FROM certops_management_periods WHERE workspace_id=$1 AND managed_certificate_id=$2 AND ended_at IS NULL",
      [ws, cert],
    )
  ).rows[0].id;
  const identity = await insert("certops_certificate_identities", {
    workspace_id: ws,
    fingerprint_sha256: hex(32),
  });
  const issueJob = await insert("certificate_jobs", {
    workspace_id: ws,
    operation: "issue",
  });
  const approvalJob = await insert("certificate_jobs", {
    workspace_id: ws,
    operation: "distribute-trust",
  });
  const deployJob = await insert("certificate_jobs", {
    workspace_id: ws,
    operation: "deploy",
  });
  await pool.query(
    "INSERT INTO certificate_job_log(workspace_id,job_id,event_type) VALUES($1,$2,'job.created')",
    [ws, issueJob],
  );
  await insert("certops_outbox", {
    workspace_id: ws,
    event_type: "material_published",
    dedupe_key: `k-${crypto.randomUUID()}`,
  });
  const group = await insert("certops_distribution_groups", {
    workspace_id: ws,
    managed_certificate_id: cert,
    management_period_id: period,
    issuer_agent_id: agent,
    material_store_ref: "store",
    issuance_profile_ref: "profile",
    profile_revision: 1,
  });
  const version = await insert("certops_material_versions", {
    workspace_id: ws,
    group_id: group,
    management_period_id: period,
    publishing_job_id: issueJob,
    profile_revision: 1,
  });
  await pool.query(
    "UPDATE certops_distribution_groups SET latest_material_version_id=$1, generation=1 WHERE id=$2",
    [version, group],
  );
  const binding = await insert("certops_consumer_bindings", {
    workspace_id: ws,
    group_id: group,
    assigned_agent_id: agent,
    deployment_profile_ref: "consumer",
    profile_revision: 1,
    verification_policy: "served",
  });
  const rollout = await insert("certops_distribution_rollouts", {
    workspace_id: ws,
    group_id: group,
    material_version_id: version,
    generation: 1,
    approved_intent_hash: sha("b"),
    approval_job_id: approvalJob,
  });
  await insert("certops_consumer_deployments", {
    workspace_id: ws,
    group_id: group,
    rollout_id: rollout,
    binding_id: binding,
    assigned_agent_id: agent,
    deployment_profile_ref: "consumer",
    profile_revision: 1,
    authorization_revision: 1,
    required: true,
    wave: 0,
    verification_policy: "served",
    freshness_seconds: 3600,
    job_id: deployJob,
  });
  await pool.query(
    `INSERT INTO certops_consumer_current_state(workspace_id,group_id,binding_id,
       desired_material_version_id,desired_generation,observed_material_version_id)
     VALUES($1,$2,$3,$4,1,$4)`,
    [ws, group, binding, version],
  );
  await pool
    .query(
      `INSERT INTO audit_events(actor_user_id,subject_user_id,action,target_type,workspace_id,metadata)
     VALUES($1,$1,'TOKEN_CREATED','token',$2,'{}'::jsonb)`,
      [userId, ws],
    )
    .catch(() => {});
  return { ws, group, version, agent, wireAgentId };
}

function destinationCandidate(workspace, destinationRef, domain) {
  const agent = { workspaceId: workspace.ws, id: workspace.agent, agentId: workspace.wireAgentId };
  const deploymentDestination = {
    version: 1, zoneRef: "fixture-zone", destinationKind: "test-appliance", destinationRef,
    materialRef: "fixture-certificate", materialRevision: "fixture-revision", fingerprintSha256: sha("a"),
  };
  const validation = {
    configurationSha256: sha("b"), trustSha256: sha("c"), observedStateSha256: sha("d"), planSha256: sha("e"),
    affectedServiceRefs: ["https-portal"], permittedEffects: ["replace-certificate"], mutationDomainSha256: domain,
  };
  const validationJobId = crypto.randomUUID();
  const validationClaimId = crypto.randomUUID();
  const receipt = {
    version: 1, validation, bindingSha256: hashDeploymentDestinationValidation({
      jobId: validationJobId, claimId: validationClaimId, workspaceId: agent.workspaceId,
      agentId: agent.agentId, deploymentDestination,
    }, validation),
  };
  const job = {
    id: crypto.randomUUID(), operation: EXECUTE, status: "pending", attempt_count: 0, assigned_agent_id: agent.id,
    approved_payload_hash: sha("1"), approved_canonical_intent_hash: sha("2"),
    payload: {
      deploymentDestination,
      deploymentDestinationExecution: { version: 1, validationJobId, validationClaimId, receipt },
    },
  };
  return {
    agent, job, claimId: crypto.randomUUID(),
    policy: { resolveMutationDomain({ scope }) {
      assert.equal(scope.destinationRef, destinationRef);
      return domain;
    } },
  };
}

describe(
  "Workspace deletion with CertOps material (real PostgreSQL and HTTP route)",
  { concurrency: false },
  () => {
    before(async () => {
      userId = (
        await pool.query(
          `INSERT INTO users(email,display_name,email_verified,password_hash)
           VALUES($1,'Workspace delete test',TRUE,'synthetic-fixture') RETURNING id`,
          [`ws-delete-${crypto.randomUUID()}@example.test`],
        )
      ).rows[0].id;
      app = express();
      app.use(express.json());
      app.use((req, _res, next) => {
        req.user = { id: userId, email_verified: true };
        req.isAuthenticated = () => true;
        next();
      });
      app.use(require("../../apps/api/routes/workspaces"));
    });
    after(async () => {
      await pool.end();
    });

    it("deletes a workspace that owns distribution groups, material, rollouts and jobs", async () => {
      const { ws, group, version } = await buildWorkspace();
      const latest = await pool.query(
        "SELECT latest_material_version_id FROM certops_distribution_groups WHERE id=$1",
        [group],
      );
      assert.equal(latest.rows[0].latest_material_version_id, version);

      const res = await request(app).delete(`/api/v1/workspaces/${ws}`);
      assert.equal(res.status, 204, JSON.stringify(res.body));

      for (const table of [
        "workspaces",
        "certops_distribution_groups",
        "certops_material_versions",
        "certops_consumer_bindings",
        "certops_distribution_rollouts",
        "certops_consumer_deployments",
        "certops_consumer_current_state",
        "certops_agents",
        "certificate_jobs",
      ]) {
        const col = table === "workspaces" ? "id" : "workspace_id";
        const left = await pool.query(
          `SELECT count(*)::int AS n FROM ${table} WHERE ${col}=$1`,
          [ws],
        );
        assert.equal(left.rows[0].n, 0, `${table} rows must be gone`);
      }
    });

    it("leaves other workspaces untouched", async () => {
      const keep = await buildWorkspace();
      const drop = await buildWorkspace();
      const res = await request(app).delete(`/api/v1/workspaces/${drop.ws}`);
      assert.equal(res.status, 204, JSON.stringify(res.body));
      const left = await pool.query(
        "SELECT count(*)::int AS n FROM certops_material_versions WHERE workspace_id=$1",
        [keep.ws],
      );
      assert.equal(left.rows[0].n, 1);
    });

    it("keeps a physical writer reserved across reassignment and workspace deletion", async () => {
      const owner = await buildWorkspace();
      const reassigned = await buildWorkspace();
      const domain = hex(32);
      const reserve = (workspaceId) => pool.query(
        `INSERT INTO certops_deployment_destination_operations
           (workspace_id, mutation_domain_sha256, operation_id, owner_job_id, owner_claim_id, owner_agent_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT DO NOTHING`,
        [workspaceId, domain, hex(32), crypto.randomUUID(), crypto.randomUUID(), crypto.randomUUID()],
      );

      assert.equal((await reserve(owner.ws)).rowCount, 1);
      assert.equal((await reserve(reassigned.ws)).rowCount, 0);

      const response = await request(app).delete(`/api/v1/workspaces/${owner.ws}`);
      assert.equal(response.status, 204, JSON.stringify(response.body));
      assert.equal((await reserve(reassigned.ws)).rowCount, 0);
      const hold = await pool.query(
        `SELECT workspace_id FROM certops_deployment_destination_operations WHERE mutation_domain_sha256 = $1`,
        [domain],
      );
      assert.deepEqual(hold.rows, [{ workspace_id: owner.ws }]);
    });

    it("fences concurrent offers for one physical writer until rollback or committed ownership", async () => {
      const firstWorkspace = await buildWorkspace();
      const secondWorkspace = await buildWorkspace();
      const domain = hex(32);
      const first = destinationCandidate(firstWorkspace, "first-alias", domain);
      const contender = destinationCandidate(secondWorkspace, "second-alias", domain);
      const separate = destinationCandidate(secondWorkspace, "separate-device", hex(32));
      const [left, right] = await Promise.all([pool.connect(), pool.connect()]);
      try {
        await left.query("BEGIN");
        await right.query("BEGIN; SET LOCAL statement_timeout = '1500ms'");
        assert.equal((await reserveDestinationOperation({ client: left, ...first })).ownerClaimId, first.claimId);
        assert.equal(await reserveDestinationOperation({ client: right, ...contender }), null);
        assert.equal((await reserveDestinationOperation({ client: right, ...separate })).ownerClaimId, separate.claimId);

        // The first offer failed before dispatch committed. Only then can the contender take ownership.
        await left.query("ROLLBACK");
        const committed = await reserveDestinationOperation({ client: right, ...contender });
        assert.equal(committed.ownerClaimId, contender.claimId);
        await right.query("COMMIT");

        // Loss of the response after commit must not grant a new owner.
        await left.query("BEGIN; SET LOCAL statement_timeout = '1500ms'");
        assert.equal(await reserveDestinationOperation({ client: left, ...first }), null);
        assert.equal(await reserveDestinationOperation({ client: left, ...contender }), null);
        const { rows } = await left.query(
          `SELECT workspace_id, owner_job_id, owner_claim_id, operation_id
             FROM certops_deployment_destination_operations WHERE mutation_domain_sha256 = $1`,
          [domain],
        );
        assert.deepEqual(rows, [{ workspace_id: secondWorkspace.ws, owner_job_id: contender.job.id,
          owner_claim_id: contender.claimId, operation_id: committed.operationId }]);
      } finally {
        await Promise.all([left, right].map(async (client) => {
          try { await client.query("ROLLBACK"); } finally { client.release(); }
        }));
      }
    });

    it("continues an uncertain owner through a fresh observation and cancels a refused reservation", async () => {
      const workspace = await buildWorkspace();
      await pool.query("UPDATE certops_agents SET platform='linux' WHERE id=$1", [workspace.agent]);
      const domain = hex(32);
      const digest = (value) => crypto.createHash("sha256").update(canonicalizeJobPayload(value)).digest("hex");
      const candidate = () => destinationCandidate(workspace, "recovered-portal", domain);
      const storeJob = ({ id, operation, status, payload, result = {}, claimId = null, reconcile = false, message = null }) => insert("certificate_jobs", {
        id, workspace_id: workspace.ws, operation, mode: "real", status, payload: JSON.stringify(payload),
        result_metadata: JSON.stringify(result), assigned_agent_id: workspace.agent, claim_id: claimId,
        claimed_by_agent_id: claimId && workspace.agent, completed_at: new Date(), needs_operator_reconciliation: reconcile,
        error_message: message, approved_payload_hash: operation === EXECUTE ? sha("1") : null,
        approved_canonical_intent_hash: operation === EXECUTE ? sha("2") : null,
      });
      const active = async () => (await pool.query(
        `SELECT operation_id, owner_job_id, predecessor_operation_id FROM certops_deployment_destination_operations
          WHERE mutation_domain_sha256=$1 AND superseded_by_operation_id IS NULL`, [domain])).rows;
      const recovery = { authorizeOwnerRecovery: () => true };

      const owner = candidate();
      const held = await reserveDestinationOperation({ client: pool, ...owner });
      const execution = owner.job.payload.deploymentDestinationExecution;
      // The lease expired: the control plane no longer has the claim or an outcome.
      await storeJob({ id: owner.job.id, operation: EXECUTE, status: "orphaned_unknown_effect", payload: owner.job.payload, reconcile: true,
        result: { deploymentDestinationDispatch: { operation: held,
          authoritySha256: digest({ execution, approval: { payloadSha256: sha("1"), intentSha256: sha("2") } }) } } });

      const { zoneRef, destinationKind, destinationRef } = owner.job.payload.deploymentDestination;
      const observationId = crypto.randomUUID();
      const observationClaim = crypto.randomUUID();
      const deploymentDestinationObservation = { version: 1, operationId: held.operationId, mutationDomainSha256: domain,
        ownerJobId: owner.job.id, ownerClaimId: owner.claimId, validationJobId: execution.validationJobId,
        zoneRef, destinationKind, destinationRef };
      const observation = { state: "observed", observedStateSha256: execution.receipt.validation.observedStateSha256,
        affectedServiceRefs: ["https-portal"], verifiedFingerprintSha256: sha("9") };
      await storeJob({ id: observationId, operation: OBSERVE, status: "succeeded", claimId: observationClaim,
        payload: { deploymentDestinationObservation },
        result: { deploymentDestinationObservation: { version: 1, agentId: workspace.wireAgentId, claimId: observationClaim, receipt: {
          version: 1, observation, bindingSha256: hashDeploymentDestinationObservation({ jobId: observationId, claimId: observationClaim,
            workspaceId: workspace.ws, agentId: workspace.wireAgentId, deploymentDestinationObservation }, observation) } } } });

      const successor = candidate();
      Object.assign(successor.job, { requested_by_user_id: 1, approved_by_user_id: 2 });
      Object.assign(successor.job.payload.deploymentDestinationExecution,
        { handoffObservationJobId: observationId, renewalPredecessorOperationId: held.operationId });
      const permitted = { ...successor, policy: { ...successor.policy, ...recovery } };
      assert.equal(await reserveDestinationOperation({ client: pool, ...successor }), null);
      const client = await pool.connect();
      let next;
      try {
        await client.query("BEGIN");
        next = await reserveDestinationOperation({ client, ...permitted });
        await client.query("COMMIT");
      } finally { client.release(); }
      assert.deepEqual(await active(), [{ operation_id: next.operationId, owner_job_id: successor.job.id,
        predecessor_operation_id: held.operationId }]);
      const prior = await pool.query("SELECT status, needs_operator_reconciliation FROM certificate_jobs WHERE id=$1", [owner.job.id]);
      assert.deepEqual(prior.rows, [{ status: "orphaned_unknown_effect", needs_operator_reconciliation: false }]);

      // The agent refuses the successor before its local hold. Queueing again restores the uncertain owner.
      await storeJob({ id: successor.job.id, operation: EXECUTE, status: "blocked", claimId: successor.claimId,
        payload: successor.job.payload, message: "destination_execution_preflight_failed" });
      const again = candidate();
      const accepted = again.job.payload.deploymentDestinationExecution;
      await storeJob({ id: accepted.validationJobId, operation: VALIDATE, status: "succeeded", claimId: accepted.validationClaimId,
        payload: { deploymentDestination: again.job.payload.deploymentDestination }, result: { deploymentDestinationValidation: {
          version: 1, agentId: workspace.wireAgentId, claimId: accepted.validationClaimId, receipt: accepted.receipt } } });
      const queue = async (policy) => {
        const transaction = await pool.connect();
        try {
          await transaction.query("BEGIN");
          await prepareDestinationJob({ client: transaction, transactionOwned: true, requestedByUserId: userId,
            assignedAgentId: workspace.agent, destinationValidationJobId: accepted.validationJobId,
            deploymentDestinationPolicy: { ...again.policy, authorize: () => true, verifyExecutionReceipt: () => true, ...policy },
          }, workspace.ws, EXECUTE);
          await transaction.query("COMMIT");
        } finally { transaction.release(); }
      };
      await queue({});
      assert.equal((await active())[0].operation_id, next.operationId);
      await queue(recovery);
      assert.deepEqual(await active(), [{ operation_id: held.operationId, owner_job_id: owner.job.id, predecessor_operation_id: null }]);
    });
  },
);
