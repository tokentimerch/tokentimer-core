"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
assert.equal(process.env.DB_HOST,"127.0.0.1");
assert.match(process.env.DB_NAME || "",/^distribution_lifecycle_[a-f0-9]+_test$/);
assert.equal(process.env.NODE_ENV,"test");
const {pool}=require("../../apps/api/db/database");
const operations=require("../../apps/api/services/certops/distributionOperations");
const lifecycle=require("../../apps/api/services/certops/distributionLifecycle");
const {approveJob}=require("../../apps/api/services/certops/jobApprovals");
const {fixture,proveConsumer}=require("../helpers/distribution-lifecycle-fixture.cjs");
const maintenance=require("../../apps/api/services/certops/distributionMaintenance");
const scheduler=require("../../apps/api/services/certops/distributionScheduler");
const monitoring=require("../../apps/api/services/certops/distributionMonitoring");
const administration=require("../../apps/api/services/certops/distributionAdministration");
const discovery=require("../../apps/api/services/certops/consumerDiscovery");
const request=require("supertest");
test.after(()=>pool.end());

function rolloutTestApp(actorUserId) {
  const express = require("../../apps/api/node_modules/express");
  const { requestCorrelation } = require("../../apps/api/utils/request-context");
  const { requireAuth } = require("../../apps/api/middleware/auth");
  const { loadWorkspace, requireWorkspaceMembership } = require("../../apps/api/services/rbac");
  const app = express();
  app.use(requestCorrelation, express.json(), (req, _res, next) => {
    req.user = { id: actorUserId, auth_method: "local" };
    req.isAuthenticated = () => true;
    next();
  });
  app.use("/api/v1/workspaces/:id", requireAuth, loadWorkspace, requireWorkspaceMembership);
  app.use(require("../../apps/api/routes/certops"));
  return app;
}

test("a real rollout request keeps its API reference through replay and repeated outbox claims", async () => {
  const f = await fixture({ requireApproval: false });
  const app = rolloutTestApp(f.actor);
  const path = `/api/v1/workspaces/${f.workspaceId}/certops/distribution-groups/${f.groupId}/rollouts`;
  const rollout = () => request(app).post(path)
    .set("Idempotency-Key", "diagnostics-rollout")
    .set("X-Request-Id", "synthetic-user-controlled")
    .send({ materialVersionId: f.materialVersionId });
  const started = await rollout();
  assert.equal(started.status, 201, JSON.stringify(started.body));
  const correlationId = started.headers["x-request-id"];
  assert.match(correlationId, /^[0-9a-f-]{36}$/);
  const replay = await rollout();
  assert.equal(replay.status, 201);
  assert.equal(replay.body.id, started.body.id);
  assert.notEqual(replay.headers["x-request-id"], correlationId);

  const events = (await pool.query(
    "SELECT id,payload FROM certops_outbox WHERE workspace_id=$1 AND event_type='distribution_rollout_requested'",
    [f.workspaceId],
  )).rows;
  assert.equal(events.length, 1);
  assert.equal(events[0].payload.correlationId, correlationId);
  const log = [];
  const { drainCertOpsOutbox } = await import("../../apps/worker/src/certops-worker.js");
  const outboxId = String(events[0].id);
  const worker = { dbPool: pool, log: { info: (_message, fields) => log.push(fields) } };
  await drainCertOpsOutbox(worker);
  // The rollout is waiting for the consumer. Advance the retry clock without
  // forging consumer progress and let the worker claim the same row again.
  await pool.query(
    "UPDATE certops_outbox SET next_retry_at=clock_timestamp()-interval '1 second' WHERE id=$1 AND status='pending'",
    [outboxId],
  );
  await drainCertOpsOutbox(worker);
  const expected = {
    correlationId,
    outboxId,
    eventType: "distribution_rollout_requested",
    disposition: "deferred",
  };
  assert.deepEqual(log.filter((entry) => entry.outboxId === outboxId), [expected, expected]);

  // A worker that cannot start because its lease expired still sees its
  // claim ID until takeover. It must neither mark the row skipped nor report
  // that it processed the intent.
  await pool.query(
    "UPDATE certops_outbox SET next_retry_at=clock_timestamp()-interval '1 second' WHERE id=$1",
    [outboxId],
  );
  await drainCertOpsOutbox({
    ...worker,
    distributionResolver: async (args) => {
      if (String(args.row.id) === outboxId) {
        await pool.query(
          "UPDATE certops_outbox SET claimed_until=clock_timestamp()-interval '1 second' WHERE id=$1",
          [outboxId],
        );
      }
      return operations.handleDistributionIntent(args);
    },
  });
  assert.deepEqual(log.at(-1), { ...expected, disposition: "claim_lost" });
  const expired = (await pool.query(
    "SELECT status,payload FROM certops_outbox WHERE id=$1",
    [outboxId],
  )).rows[0];
  assert.equal(expired.status, "pending");
  assert.equal(expired.payload.correlationId, correlationId);
  await drainCertOpsOutbox(worker);
  assert.deepEqual(log.at(-1), expected);
});

test("a rollout started by approval carries the reference from approval through its worker intent", async () => {
  const f = await fixture({ requireApproval: true });
  const job = await operations.requestRollout({ ...f, actorUserId: f.actor });
  const approved = await request(rolloutTestApp(f.approver))
    .post(`/api/v1/workspaces/${f.workspaceId}/certops/jobs/${job.id}/approve`)
    .send({})
    .expect(200);
  const correlationId = approved.headers["x-request-id"];
  const log = [];
  const worker = { dbPool: pool, log: { info: (_message, fields) => log.push(fields) } };
  const { drainCertOpsOutbox } = await import("../../apps/worker/src/certops-worker.js");
  await drainCertOpsOutbox(worker);
  const outbox = (await pool.query(
    `SELECT event_type,payload
       FROM certops_outbox
      WHERE workspace_id=$1 AND event_type IN ('distribution_approval_granted','distribution_rollout_requested')
      ORDER BY event_type`,
    [f.workspaceId],
  )).rows;
  assert.deepEqual(outbox.map(({ event_type, payload }) => [event_type, payload.correlationId]), [
    ["distribution_approval_granted", correlationId],
    ["distribution_rollout_requested", correlationId],
  ]);
  await drainCertOpsOutbox(worker);
  assert.deepEqual(log.filter((entry) => entry.correlationId === correlationId).map((entry) => entry.eventType), [
    "distribution_approval_granted", "distribution_rollout_requested",
  ]);
});

test("a solo-confirmed exact rollout authorizes bound children at creation, retry, and claim", async t => {
  const key = "CERTOPS_DISABLE_JOB_APPROVALS";
  const previous = process.env[key];
  t.after(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
  process.env[key] = "true";
  const f = await fixture({ requireApproval: false });
  const app = rolloutTestApp(f.actor);
  const path = `/api/v1/workspaces/${f.workspaceId}/certops/distribution-groups/${f.groupId}/rollouts`;
  const payload = { materialVersionId: f.materialVersionId, soloConfirm: true };
  await request(app).post(path).send({
    ...payload, expectedBindings: [{ bindingId: f.bindingId, authorizationRevision: 2 }],
  }).expect(409);
  const { body: parent } = await request(app).post(path).send({
    ...payload, expectedBindings: [{ bindingId: f.bindingId, authorizationRevision: 1 }],
  }).expect(201);
  assert.equal(parent.status, "pending");
  assert.equal(parent.approvalAuthority, "solo_confirmation");
  assert.equal(String(parent.approvedByUserId), String(f.actor));

  const reviewed = await operations.transaction(client => operations.processDistributionIntent({
    client,
    row: { workspace_id: f.workspaceId, event_type: "distribution_approval_granted" },
    payload: { jobId: parent.id },
  }));
  assert.equal(reviewed.queued, true);
  const rollout = (await pool.query("SELECT id FROM certops_distribution_rollouts WHERE approval_job_id=$1", [parent.id])).rows[0];
  await operations.transaction(client => operations.advanceRollout(client, f.workspaceId, f.groupId, rollout.id));
  const child = (await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND operation='deploy-from-store'", [f.workspaceId])).rows[0];
  assert.equal(child.status, "pending");
  assert.equal(child.approval_authority, null);
  assert.equal(child.approved_by_user_id, null);
  assert.equal(child.payload.materialDeployment.rolloutId, rollout.id);

  const checkClaim = () => operations.transaction(client => require("../../apps/api/services/certops/materialDistribution").resolveDistributionJobDefaults({
    client, workspaceId: f.workspaceId, operation: child.operation, subjectId: child.subject_id,
    payload: child.payload, assignedAgentId: child.assigned_agent_id, jobId: child.id, forClaim: true,
  }));
  assert.equal((await checkClaim()).rolloutApprovalAuthority, "solo_confirmation");

  const retryPath = `/api/v1/workspaces/${f.workspaceId}/certops/distribution-jobs/${child.id}/retry`;
  const resume = () => operations.setRolloutState({
    workspaceId: f.workspaceId, groupId: f.groupId, rolloutId: rollout.id,
    state: "deploying", actorUserId: f.actor,
  });
  await pool.query("UPDATE certificate_jobs SET status='failed',attempt_count=1 WHERE id=$1", [child.id]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='failed' WHERE job_id=$1", [child.id]);
  await pool.query("UPDATE certops_distribution_rollouts SET state='degraded' WHERE id=$1", [rollout.id]);
  process.env[key] = "false";
  const stale = await request(app).post(retryPath).expect(409);
  assert.equal(stale.body.code, "CERTOPS_DISTRIBUTION_AUTHORIZATION_STALE");
  process.env[key] = "true";

  const { body: retried } = await request(app).post(retryPath).expect(200);
  assert.equal(retried.jobId, child.id);
  assert.equal(retried.status, "pending");
  await assert.rejects(checkClaim(), { code: "CERTOPS_DEPLOYMENT_INTENT_MISMATCH" });
  await resume();
  assert.equal((await checkClaim()).rolloutApprovalAuthority, "solo_confirmation");

  process.env[key] = "false";
  await assert.rejects(checkClaim(), { code: "CERTOPS_DISTRIBUTION_AUTHORIZATION_STALE" });
  process.env[key] = "true";
  await pool.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',needs_operator_reconciliation=true WHERE id=$1", [child.id]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='orphaned_unknown_effect' WHERE job_id=$1", [child.id]);
  const { body: held } = await request(app).post(retryPath).expect(200);
  assert.equal(held.status, "pending_approval");
  const evidence = (await pool.query("SELECT stage FROM certops_consumer_deployments WHERE job_id=$1", [child.id])).rows[0];
  assert.equal(evidence.stage, "orphaned_unknown_effect");
});

test("workspace Job approval revokes a queued solo rollout and a different operator can approve a fresh request", async t => {
  const key = "CERTOPS_DISABLE_JOB_APPROVALS";
  const previous = process.env[key];
  process.env[key] = "true";
  t.after(() => {
    if (previous === undefined) delete process.env[key];
    else process.env[key] = previous;
  });
  const f = await fixture({ requireApproval: false });
  const app = rolloutTestApp(f.actor);
  const workspacePath = `/api/v1/workspaces/${f.workspaceId}/certops`;
  const rolloutPath = `${workspacePath}/distribution-groups/${f.groupId}/rollouts`;
  const payload = {
    materialVersionId: f.materialVersionId,
    soloConfirm: true,
    expectedBindings: [{ bindingId: f.bindingId, authorizationRevision: 1 }],
  };
  const { body: solo } = await request(app).post(rolloutPath).send(payload).expect(201);
  assert.equal(solo.approvalAuthority, "solo_confirmation");

  const { body: settings } = await request(app).put(`${workspacePath}/settings`)
    .send({ certOpsRequireApprovalAlways: true }).expect(200);
  assert.equal(settings.jobApprovalMode, "independent");
  const { rows: [stored] } = await pool.query(
    "SELECT status, approval_authority FROM certificate_jobs WHERE id = $1",
    [solo.id],
  );
  assert.deepEqual(stored, { status: "pending_approval", approval_authority: null });
  const stale = await operations.transaction(client => operations.processDistributionIntent({
    client,
    row: { workspace_id: f.workspaceId, event_type: "distribution_approval_granted" },
    payload: { jobId: solo.id },
  }));
  assert.equal(stale.queued, false);

  const { body: held } = await request(app).post(rolloutPath).send(payload).expect(201);
  assert.equal(held.status, "pending_approval");
  assert.equal(held.approvalAuthority, undefined);
  const decision = await request(rolloutTestApp(f.approver))
    .post(`${workspacePath}/jobs/${held.id}/approve`).send({}).expect(200);
  assert.equal(String(decision.body.approvedByUserId), String(f.approver));
  assert.equal(decision.body.approvalAuthority, undefined);
  await request(app).put(`${workspacePath}/settings`).send({ certOpsRequireApprovalAlways: false }).expect(200);
  const { rows } = await pool.query("SELECT status FROM certificate_jobs WHERE id = $1", [solo.id]);
  assert.equal(rows[0].status, "pending_approval");
});

test("agent/profile collisions return a conflict and preserve disabled binding history",async()=>{
  const f=await fixture(),replacement=require("node:crypto").randomUUID();
  const input={...f,bindingId:replacement,binding:{...f.binding},actorUserId:f.actor};
  const conflict=error=>error.code==="CERTOPS_BINDING_PROFILE_IN_USE"&&error.statusCode===409;
  await assert.rejects(operations.putBinding(input),conflict);
  await operations.putBinding({...f,binding:{...f.binding,state:"removed"},actorUserId:f.actor});
  const before=(await pool.query("SELECT * FROM certops_consumer_bindings WHERE workspace_id=$1 AND id=$2",[f.workspaceId,f.bindingId])).rows[0];
  await assert.rejects(operations.putBinding(input),conflict);
  assert.deepEqual((await pool.query("SELECT * FROM certops_consumer_bindings WHERE workspace_id=$1 AND id=$2",[f.workspaceId,f.bindingId])).rows[0],before);
  assert.equal((await pool.query("SELECT 1 FROM certops_consumer_bindings WHERE workspace_id=$1 AND id=$2",[f.workspaceId,replacement])).rowCount,0);
  const independent=await operations.putBinding({...input,binding:{...input.binding,deploymentProfileRef:"distinct-local-profile"}});
  assert.equal(independent.id,replacement);assert.equal(independent.authorization_revision,1);
});
function publish(f,revision){return operations.transaction(client=>lifecycle.onMaterialPublished({client,workspaceId:f.workspaceId,
  payload:{groupId:f.groupId,materialVersionId:f.materialVersionId,policyRevision:revision}}));}
async function configure(f,mode){const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.mode=mode;
  if(mode==="preauthorized")policy.authorizationExpiresAt=new Date(Date.now()+86400000).toISOString();
  return lifecycle.putPolicy({workspaceId:f.workspaceId,groupId:f.groupId,policy,expectedRevision:0,actorUserId:f.actor});}
async function approve(f,jobId){await approveJob({workspaceId:f.workspaceId,jobId,approverUserId:f.approver});
  return operations.transaction(client=>operations.processDistributionIntent({client,row:{workspace_id:f.workspaceId,event_type:"distribution_approval_granted"},payload:{jobId}}));}
test("manual publication is durable metadata and never creates a rollout",async()=>{
  const f=await fixture();await publish(f,0);await publish(f,0);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rowCount,0);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_automations WHERE workspace_id=$1",[f.workspaceId])).rowCount,1);
});
test("concurrent/restarted publication handling creates exactly one genuine pending approval for the exact version",async()=>{
  const f=await fixture(),policy=await configure(f,"approval_request");
  await Promise.all(Array.from({length:5},()=>publish(f,policy.revision)));
  const jobs=(await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND payload ? 'distributionRollout'",[f.workspaceId])).rows;
  assert.equal(jobs.length,1);assert.equal(jobs[0].status,"pending_approval");assert.equal(jobs[0].approved_payload_hash,null);
  assert.equal(jobs[0].payload.distributionRollout.materialVersionId,f.materialVersionId);
  await approve(f,jobs[0].id);await publish(f,policy.revision);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rowCount,1);
});
test("a departed policy configurator cannot create a doomed approval request and a handoff authorizes future publications",async()=>{
  const f=await fixture(),policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.mode="approval_request";
  const configured=await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.approver});
  await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2",[f.workspaceId,f.approver]);
  assert.equal((await publish(f,configured.revision)).reason,"authorization_stale");
  assert.equal((await pool.query("SELECT 1 FROM certificate_jobs WHERE workspace_id=$1 AND payload ? 'distributionRollout'",[f.workspaceId])).rowCount,0);
  assert.equal((await pool.query("SELECT outcome FROM certops_distribution_automations WHERE workspace_id=$1 AND material_version_id=$2",[f.workspaceId,f.materialVersionId])).rows[0].outcome,"authorization_stale");
  const other=await fixture();await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES($1,$2,'workspace_manager')",[f.workspaceId,other.approver]);
  const renewed=await lifecycle.putPolicy({...f,policy,expectedRevision:configured.revision,actorUserId:f.actor});
  const id=require("node:crypto").randomUUID();
  const issuing=await require("../../apps/api/services/certops/jobs").createCertificateJob({workspaceId:f.workspaceId,operation:"noop",source:"api",subjectType:"managed_certificate",subjectId:f.certificateId});
  await pool.query("INSERT INTO certops_material_versions(id,workspace_id,group_id,management_period_id,publishing_job_id,profile_revision,state,certificate_identity_id,provider_version,fingerprint_sha256,valid_to,published_at,publishing_claim_id) SELECT $1,workspace_id,group_id,management_period_id,$2,profile_revision,'published',certificate_identity_id,2,fingerprint_sha256,valid_to,clock_timestamp(),$3 FROM certops_material_versions WHERE workspace_id=$4 AND id=$5",[id,issuing.id,require("node:crypto").randomUUID(),f.workspaceId,f.materialVersionId]);
  await pool.query("UPDATE certops_distribution_groups SET latest_material_version_id=$3 WHERE workspace_id=$1 AND id=$2",[f.workspaceId,f.groupId,id]);
  assert.equal((await publish({...f,materialVersionId:id},renewed.revision)).reason,"approval_requested");
  const job=(await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND payload ? 'distributionRollout'",[f.workspaceId])).rows[0];
  assert.equal(job.status,"pending_approval");assert.equal(job.requested_by_user_id,f.actor);
  await approveJob({workspaceId:f.workspaceId,jobId:job.id,approverUserId:other.approver});
  assert.equal((await operations.transaction(client=>operations.processDistributionIntent({client,row:{workspace_id:f.workspaceId,event_type:"distribution_approval_granted"},payload:{jobId:job.id}}))).queued,true);
});
test("preauthorized mode needs a real bounded policy review; workspace mandatory approval cannot be bypassed",async()=>{
  for(const requireApproval of [false,true]){
    const f=await fixture({requireApproval}),policy=await configure(f,"preauthorized");
    const review=(await pool.query("SELECT payload FROM certificate_jobs WHERE id=$1",[policy.approval_job_id])).rows[0].payload.distributionPolicyApproval;
    assert.equal(review.scope.bindings[0].bindingId,f.bindingId);assert.equal(review.scope.bindings[0].activationClass,"reload");
    assert.equal(review.scope.policy.maxParallel,1);assert.equal(review.scope.rolloutBehavior.requiredFailure,"pause");
    await approve(f,policy.approval_job_id);const result=await publish(f,policy.revision);
    assert.equal(result.reason,requireApproval?"authorization_stale":"authorized");
    const rollouts=(await pool.query("SELECT * FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rows;
    assert.equal(rollouts.length,requireApproval?0:1);
    assert.equal((await pool.query("SELECT 1 FROM certops_job_approvals WHERE workspace_id=$1 AND decision='approved'",[f.workspaceId])).rowCount,1,"Automation never manufactures a human approval");
  }
});
test("membership changes and changed policy revisions refuse old standing authority and delayed events",async()=>{
  const f=await fixture(),policy=await configure(f,"preauthorized");await approve(f,policy.approval_job_id);
  await operations.putBinding({...f,binding:{...f.binding,wave:1},actorUserId:f.actor});
  assert.equal((await publish(f,policy.revision)).reason,"authorization_stale");
  const second=await fixture();await configure(second,"approval_request");
  assert.equal((await publish(second,0)).reason,"policy_changed");
});
test("removing the independent reviewer invalidates existing standing authority before a new rollout",async()=>{
  const f=await fixture(),policy=await configure(f,"preauthorized");await approve(f,policy.approval_job_id);
  await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2",[f.workspaceId,f.approver]);
  assert.equal((await publish(f,policy.revision)).reason,"authorization_stale");
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rowCount,0);
});

test("policy updates use optimistic revisions and are isolated by workspace",async()=>{
  const f=await fixture();const policy=await configure(f,"manual");
  await assert.rejects(()=>lifecycle.putPolicy({...f,actorUserId:f.actor,policy:{...policy.policy,maxParallel:2},expectedRevision:0}),{code:"CERTOPS_LIFECYCLE_POLICY_REVISION_CHANGED"});
  const other=await fixture();assert.equal(await lifecycle.loadPolicy(pool,other.workspaceId,f.groupId),null);
});
test("disruptive activation requires genuine approval, waits outside its window and freezes policy revisions",async()=>{
  const f=await fixture();
  const policy={method:"reload",disruptive:true,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[],validUntil:null,emergency:null};
  await maintenance.putConsumerPolicy({...f,policy,expectedAuthorizationRevision:1,actorUserId:f.actor});
  const job=await operations.requestRollout({...f,actorUserId:f.actor});
  assert.equal(job.status,"pending_approval");await approve(f,job.id);
  const rollout=(await pool.query("SELECT * FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rows[0];
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  assert.equal((await pool.query("SELECT 1 FROM certificate_jobs WHERE workspace_id=$1 AND operation='deploy-from-store'",[f.workspaceId])).rowCount,0);
  assert.equal((await pool.query("SELECT activation_policy FROM certops_consumer_deployments WHERE rollout_id=$1",[rollout.id])).rows[0].activation_policy.method,"reload");
  await assert.rejects(()=>maintenance.putConsumerPolicy({...f,policy:{...policy,emergency:{start:new Date().toISOString(),end:new Date(Date.now()+3600000).toISOString(),reference:"change248"}},expectedAuthorizationRevision:2,actorUserId:f.actor}),{code:"CERTOPS_EMERGENCY_AUTHORIZATION_REQUIRED"});
});
test("concurrent recurring schedulers create one read-only exact desired-version rollout and honor workspace approval",async()=>{
  for(const requireApproval of [false,true]){
    const f=await fixture({requireApproval});
    const initial=await operations.requestRollout({...f,actorUserId:f.actor});
    if(requireApproval)await approve(f,initial.id);
    const rollout=(await pool.query("SELECT * FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rows[0];
    await pool.query("UPDATE certops_distribution_rollouts SET state='verified' WHERE id=$1",[rollout.id]);
    const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.verification.enabled=true;
    await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
    const results=await Promise.all(Array.from({length:4},()=>operations.transaction(client=>scheduler.scheduleGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}))));
    assert.equal(results.filter(result=>result.scheduled).length,1);
    const job=(await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND idempotency_key LIKE 'verification:%'",[f.workspaceId])).rows[0];
    assert.equal(job.payload.distributionRollout.verificationOnly,true);assert.equal(job.payload.distributionRollout.materialVersionId,f.materialVersionId);
    assert.equal(job.status,requireApproval?"pending_approval":"succeeded");
  }
});
for(const mode of ["manual","approval_request"]) test(`unchanged ${mode} policy can be reauthorized after its configurator leaves`,async()=>{
  const f=await fixture();
  const initial=await operations.requestRollout({...f,actorUserId:f.actor});
  await pool.query("UPDATE certops_distribution_rollouts SET state='verified' WHERE approval_job_id=$1",[initial.id]);
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.mode=mode;policy.verification.enabled=true;
  const configured=await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.approver});
  const same=await lifecycle.putPolicy({...f,policy,expectedRevision:configured.revision,actorUserId:f.actor});
  assert.equal(same.revision,configured.revision);assert.equal(same.configured_by_user_id,f.approver);
  await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2",[f.workspaceId,f.approver]);
  assert.equal((await operations.transaction(client=>scheduler.scheduleGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}))).reason,"verification_authorization_stale");
  const renewed=await lifecycle.putPolicy({...f,policy,expectedRevision:configured.revision,actorUserId:f.actor});
  assert.equal(renewed.revision,configured.revision+1);assert.equal(renewed.configured_by_user_id,f.actor);
  await pool.query("UPDATE certops_distribution_schedules SET next_run_at=clock_timestamp()-interval '1 second' WHERE workspace_id=$1",[f.workspaceId]);
  assert.equal((await operations.transaction(client=>scheduler.scheduleGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}))).scheduled,true);
});
test("offline recurring verification backs off without creating jobs or stealing live work",async()=>{
  const f=await fixture();const initial=await operations.requestRollout({...f,actorUserId:f.actor});
  await pool.query("UPDATE certops_distribution_rollouts SET state='verified' WHERE approval_job_id=$1",[initial.id]);
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.verification.enabled=true;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
  await pool.query("UPDATE certops_agents SET last_seen_at=NOW()-interval '1 day' WHERE id=$1",[f.consumer]);
  assert.equal((await operations.transaction(client=>scheduler.scheduleGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}))).reason,"required_agent_offline");
  const schedule=(await pool.query("SELECT * FROM certops_distribution_schedules WHERE workspace_id=$1",[f.workspaceId])).rows[0];
  assert.equal(schedule.failures,1);assert.ok(new Date(schedule.next_run_at).getTime()>Date.now()+3600000);
});
test("pending verification preserves fresh proof without hiding expired evidence",async()=>{
  const f=await fixture();await operations.putBinding({...f,binding:{...f.binding,freshnessSeconds:604800},actorUserId:f.actor});
  await operations.requestRollout({...f,actorUserId:f.actor});await proveConsumer(f);
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.alerts.enabled=true;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
  await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});
  const monitor=()=>operations.transaction(client=>monitoring.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId,now:Date.now()+2*86400000}));
  await monitor();
  let incidents=(await pool.query("SELECT code FROM certops_distribution_incidents WHERE workspace_id=$1 AND resolved_at IS NULL",[f.workspaceId])).rows.map(row=>row.code);
  assert.ok(!incidents.includes('unknown_coverage'));assert.ok(!incidents.includes('renewal_not_converged'));
  await pool.query("UPDATE certops_consumer_current_state SET observed_at=clock_timestamp()-interval '8 days' WHERE workspace_id=$1 AND binding_id=$2",[f.workspaceId,f.bindingId]);
  await monitor();
  incidents=(await pool.query("SELECT code FROM certops_distribution_incidents WHERE workspace_id=$1 AND resolved_at IS NULL",[f.workspaceId])).rows.map(row=>row.code);
  assert.ok(incidents.includes('renewal_not_converged'));
});
test("failed verification does not recover stale proof when the job is retried",async()=>{
  const f=await fixture();await operations.requestRollout({...f,actorUserId:f.actor});await proveConsumer(f);
  await pool.query("UPDATE certops_consumer_current_state SET observed_at=clock_timestamp()+interval '20 seconds' WHERE workspace_id=$1 AND binding_id=$2",[f.workspaceId,f.bindingId]);
  await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});
  const verification=(await pool.query("SELECT id FROM certops_distribution_rollouts WHERE workspace_id=$1 AND verification_only ORDER BY generation DESC LIMIT 1",[f.workspaceId])).rows[0];
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,verification.id));
  const job=(await pool.query(`SELECT d.job_id FROM certops_consumer_deployments d JOIN certops_distribution_rollouts r ON r.id=d.rollout_id
    WHERE d.workspace_id=$1 AND d.binding_id=$2 AND r.verification_only ORDER BY r.generation DESC LIMIT 1`,[f.workspaceId,f.bindingId])).rows[0].job_id;
  await pool.query(`INSERT INTO certificate_job_log(workspace_id,job_id,event_type,status,message)
    VALUES($1,$2,'job.failed','failed','material_drift_detected')`,[f.workspaceId,job]);
  const matrix=await require("../../apps/api/services/certops/materialDistribution").consumerMatrix({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.equal(matrix[0].converged,false);
});

test("an inconclusive maintenance forecast is unknown, while a missed expiry remains critical",async()=>{
  const now=Date.now(),day=86400000;
  for(const validDays of [90,10]){
  const f=await fixture({validDays});
  const activation={method:"reload",disruptive:true,requiresApproval:true,timezone:"UTC",
    windows:[{days:[0,1,2,3,4,5,6],start:"00:00",end:"23:59"}],
    blackouts:[{start:new Date(now-day).toISOString(),end:new Date(now+40*day).toISOString()}],validUntil:null,emergency:null};
  await maintenance.putConsumerPolicy({...f,policy:activation,expectedAuthorizationRevision:1,actorUserId:f.actor});
  await pool.query(`INSERT INTO certops_consumer_current_state(workspace_id,group_id,binding_id,desired_material_version_id,desired_generation)
    VALUES($1,$2,$3,$4,1)`,[f.workspaceId,f.groupId,f.bindingId,f.materialVersionId]);
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.alerts.enabled=true;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
  const monitor=()=>operations.transaction(client=>monitoring.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
  await monitor();
  const incidents=await pool.query("SELECT 1 FROM certops_distribution_incidents WHERE workspace_id=$1 AND code=$2 AND severity=$3",[f.workspaceId,"maintenance_window_missed","critical"]);
  assert.equal(incidents.rowCount,validDays===90?0:1);
  const diagnostics=(await administration.preflight({workspaceId:f.workspaceId,groupId:f.groupId})).consumers[0].diagnostics;
  const expected=validDays===90?{code:"CERTOPS_ACTIVATION_WINDOW_FORECAST_UNKNOWN",status:"unknown",reason:"maintenance_search_horizon_exceeded"}:
    {code:"CERTOPS_ACTIVATION_WINDOW_UNAVAILABLE",status:"blocked",reason:"no_window_before_expiry"};
  assert.deepEqual(diagnostics.find(d=>d.reason===expected.reason),expected);
  }
});
test("distribution PagerDuty recovery uses only the accepted original integration",async()=>{
  const f=await fixture(),crypto=require("node:crypto");
  const incident=(await pool.query(`INSERT INTO certops_distribution_incidents(workspace_id,group_id,code,dedupe_key,severity)
    VALUES($1,$2,'consumer_offline',$3,'critical') RETURNING id`,[f.workspaceId,f.groupId,crypto.randomUUID()])).rows[0];
  const a={kind:'pagerduty',url:'https://events.pagerduty.com/v2/enqueue',routingKey:'a'.repeat(32)},
    b={...a,routingKey:'b'.repeat(32)};
  await pool.query(`INSERT INTO workspace_settings(workspace_id,webhook_urls) VALUES($1,$2::jsonb)
    ON CONFLICT(workspace_id) DO UPDATE SET webhook_urls=EXCLUDED.webhook_urls`,[f.workspaceId,JSON.stringify([a,b])]);
  await pool.query("UPDATE workspace_settings SET webhooks_alerts_enabled=true WHERE workspace_id=$1",[f.workspaceId]);
  const recoveryPolicy=structuredClone(lifecycle.DEFAULT_POLICY);recoveryPolicy.alerts.enabled=true;
  await lifecycle.putPolicy({...f,policy:recoveryPolicy,expectedRevision:0,actorUserId:f.actor});
  const service=await import('../../apps/worker/src/shared/distributionPagerDuty.js'),calls=[];
  const send=async(url,payload)=>{calls.push({url,payload});return {success:true};};
  const client=await pool.connect();
  try {
    await service.deliverDistributionPagerDutyTrigger(client,{alert:{workspace_id:f.workspaceId,distributionContext:{incidentId:incident.id}},webhook:a,
      payload:{event_action:'trigger',routing_key:a.routingKey,dedup_key:`distribution:${incident.id}`},send});
    await pool.query("UPDATE certops_distribution_incidents SET resolved_at=clock_timestamp() WHERE id=$1",[incident.id]);
    await pool.query("UPDATE workspace_settings SET webhook_urls=$2::jsonb WHERE workspace_id=$1",[f.workspaceId,JSON.stringify([b])]);
    await service.reconcileDistributionPagerDuty(client,{send});
    assert.equal(calls.length,1);
    const parked=(await pool.query("SELECT * FROM certops_distribution_pagerduty WHERE incident_id=$1",[incident.id])).rows[0];
    assert.equal(parked.last_error,'original_destination_unavailable');assert.equal(parked.resolve_attempts,0);
    await pool.query("UPDATE workspace_settings SET webhook_urls=$2::jsonb WHERE workspace_id=$1",[f.workspaceId,JSON.stringify([a,b])]);
    await pool.query("UPDATE certops_distribution_pagerduty SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE incident_id=$1",[incident.id]);
    await service.reconcileDistributionPagerDuty(client,{send});
    assert.equal(calls.length,2);assert.equal(calls[1].payload.routing_key,a.routingKey);
    assert.equal(calls[1].payload.event_action,'resolve');assert.equal(calls[1].payload.dedup_key,`distribution:${incident.id}`);
    assert.ok((await pool.query("SELECT resolved_at FROM certops_distribution_pagerduty WHERE incident_id=$1",[incident.id])).rows[0].resolved_at);
  } finally { client.release(); }
});
test("consumer incidents deduplicate, survive source publication, and resolve only on fresh consumer proof",async()=>{
  const f=await fixture();await operations.requestRollout({...f,actorUserId:f.actor});await proveConsumer(f);
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.alerts.enabled=true;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
  await pool.query("UPDATE certops_agents SET status='offline' WHERE id=$1",[f.consumer]);
  const monitor=()=>operations.transaction(client=>monitoring.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
  await monitor();await monitor();
  const incidents=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1",[f.workspaceId])).rows;
  assert.equal(incidents.length,1);assert.equal(incidents[0].code,"required_consumer_offline");assert.equal(incidents[0].revision,1);
  await pool.query("UPDATE certops_agents SET status='active',last_seen_at=clock_timestamp() WHERE id=$1",[f.consumer]);
  await monitor();assert.equal((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incidents[0].id])).rows[0].resolved_at,null,"Old proof cannot resolve a newly opened incident");
  await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});await proveConsumer(f);
  await pool.query("UPDATE certops_agents SET status='offline' WHERE id=$1",[f.consumer]);await monitor();
  await pool.query("UPDATE certops_agents SET status='active',last_seen_at=clock_timestamp() WHERE id=$1",[f.consumer]);await monitor();
  assert.equal((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incidents[0].id])).rows[0].resolved_at,null,"Proof before the latest incident condition must not resolve it after heartbeat recovery");
  await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});await proveConsumer(f);await monitor();
  assert.ok((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incidents[0].id])).rows[0].resolved_at);
});
test("a failed publishing job opens an incident while its exact material allocation remains unresolved",async()=>{
  const f=await fixture({published:false}),policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.alerts.enabled=true;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
  await pool.query("UPDATE certificate_jobs SET status='failed',completed_at=clock_timestamp() WHERE id=(SELECT publishing_job_id FROM certops_material_versions WHERE workspace_id=$1 AND id=$2)",[f.workspaceId,f.materialVersionId]);
  await operations.transaction(client=>monitoring.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
  const incident=(await pool.query("SELECT code,evidence FROM certops_distribution_incidents WHERE workspace_id=$1",[f.workspaceId])).rows[0];
  assert.equal(incident.code,"publication_failed");assert.equal(incident.evidence.materialVersionId,f.materialVersionId);
  assert.equal((await pool.query("SELECT state FROM certops_material_versions WHERE id=$1",[f.materialVersionId])).rows[0].state,"allocated");
});

test("stable discovered consumers survive fingerprint rotation, stale observations and tenant boundaries",async()=>{
  const f=await fixture(),other=await fixture();
  const observation={workspaceId:f.workspaceId,agentRowId:f.consumer,targetHost:"web",locationKind:"iis_binding",locationSlot:"default:443",
    locationRef:"iis://Default:443",windowsFields:{storeLocation:"LocalMachine",storeName:"My"},fingerprintSha256:f.fingerprint,observedAt:new Date().toISOString()};
  const id=await discovery.recordConsumerObservation(pool,observation,{id:f.certificateId});
  assert.equal(await discovery.recordConsumerObservation(pool,{...observation,fingerprintSha256:"b".repeat(64),observedAt:new Date(Date.now()+100).toISOString()},{id:f.certificateId}),id);
  await discovery.recordConsumerObservation(pool,{...observation,observedAt:"2025-01-01T00:00:00Z"},{id:f.certificateId});
  assert.equal((await pool.query("SELECT observed_fingerprint_sha256 FROM certops_discovered_consumers WHERE id=$1",[id])).rows[0].observed_fingerprint_sha256,"b".repeat(64));
  assert.equal(await discovery.recordConsumerObservation(pool,{...observation,locationKind:"windows_store"},{id:f.certificateId}),null);
  assert.equal((await pool.query("SELECT 1 FROM certops_discovered_consumers WHERE workspace_id=$1 AND id=$2",[other.workspaceId,id])).rowCount,0);
});
for(const [provider,providerVersion] of [["vault-kv2",7],["openbao-kv2",7],["azure-key-vault","a".repeat(32)]]) test(`public ${provider} preflight preserves its provider/version and uses that provider's capability`,async()=>{
  const f=await fixture({materialProvider:provider,providerVersion});
  const {providerCapability}=require("../../packages/contracts/certops/material-provider.cjs");
  const capabilities=[providerCapability(provider),"deploy-from-store-v1","evidence-claim-binding-v1"];
  await pool.query("UPDATE certops_agents SET declared_capabilities=$2::jsonb,capabilities_updated_at=clock_timestamp() WHERE id=$1",[f.consumer,JSON.stringify(capabilities)]);
  const result=await administration.preflight({workspaceId:f.workspaceId,groupId:f.groupId});
  const consumer=result.consumers.find(c=>c.bindingId===f.bindingId),intent=consumer.publicIntent;
  assert.equal(intent.provider,provider);assert.equal(intent.providerVersion,providerVersion);
  assert.equal(consumer.diagnostics.some(d=>d.code==="CERTOPS_AGENT_CAPABILITY_UNAVAILABLE"),false);
  const fs=require("node:fs"),path=require("node:path"),os=require("node:os");
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),"tt-preflight-handoff-"));
  try{
    const file=path.join(directory,"intent.json");
    require("../../packages/agent/src/material-store").writeProtectedJson(file,intent);
    assert.deepEqual(require("../../packages/agent/bin/preflight-material-binding").readPublicPreflightIntent(file,f.bindingId),intent);
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
  await pool.query("UPDATE certops_agents SET declared_capabilities=$2::jsonb WHERE id=$1",[f.consumer,JSON.stringify(capabilities.slice(1))]);
  const missing=await administration.preflight({workspaceId:f.workspaceId,groupId:f.groupId});
  assert.ok(missing.consumers[0].diagnostics.some(d=>d.code==="CERTOPS_AGENT_CAPABILITY_UNAVAILABLE"&&d.capability===providerCapability(provider)));
});

for(const [provider,providerVersion] of [["vault-kv2",7],["openbao-kv2",9],["azure-key-vault","a".repeat(32)]]) test(`distribution overview and retention expose exact ${provider} version`,async()=>{
  const f=await fixture({materialProvider:provider,providerVersion});
  const overview=await administration.overview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  const retention=await administration.retentionPreview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.equal(overview.versions.find(v=>v.id===f.materialVersionId).provider_version,providerVersion);
  assert.equal(retention.versions.find(v=>v.id===f.materialVersionId).provider_version,providerVersion);
});

test("public Windows preflight reports missing native qualification capabilities",async()=>{
  const f=await fixture();
  await pool.query("UPDATE certops_agents SET platform='win32' WHERE id=$1",[f.consumer]);
  const result=await administration.preflight({workspaceId:f.workspaceId,groupId:f.groupId});
  const unavailable=result.consumers[0].diagnostics.filter(d=>d.code==="CERTOPS_AGENT_CAPABILITY_UNAVAILABLE").map(d=>d.capability);
  for(const capability of ["windows-material-iis-v1","windows-cert-store-v1","iis-binding-v1"])assert.ok(unavailable.includes(capability),capability);
});

test("management/preflight/retention reads are non-mutating and do not expose credentials",async()=>{
  const f=await fixture();await operations.requestRollout({...f,actorUserId:f.actor});
  const count=(await pool.query("SELECT count(*) AS count FROM certificate_jobs WHERE workspace_id=$1",[f.workspaceId])).rows[0].count;
  const view=await administration.overview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.equal(view.discoveryCoverage,"partial");assert.equal(view.consumers[0].binding_id,f.bindingId);
  const preflight=await administration.preflight({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.equal(preflight.nonMutating,true);assert.equal(preflight.consumers[0].ready,false);
  assert.equal(preflight.consumers[0].publicIntent.materialVersionId,f.materialVersionId);assert.equal(preflight.consumers[0].publicIntent.bindingId,f.bindingId);
  const retention=await administration.retentionPreview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.equal(retention.cleanupAvailable,false);assert.ok(retention.versions[0].retainedReasons.includes("desired_consumer_version"));
  assert.equal((await pool.query("SELECT count(*) AS count FROM certificate_jobs WHERE workspace_id=$1",[f.workspaceId])).rows[0].count,count);
  assert.doesNotMatch(JSON.stringify({view,preflight,retention}),/credential_hash|credential_prefix|PRIVATE KEY|privateKeyPem/);
  const other=await fixture();await assert.rejects(()=>administration.overview({client:pool,workspaceId:other.workspaceId,groupId:f.groupId}),{code:"CERTOPS_DISTRIBUTION_NOT_FOUND"});
});
test("revoking a policy reviewer invalidates previously approved automatic rollout authority",async()=>{
  const f=await fixture(),policy=await configure(f,"preauthorized");await approve(f,policy.approval_job_id);
  await pool.query("UPDATE workspace_memberships SET role='viewer' WHERE workspace_id=$1 AND user_id=$2",[f.workspaceId,f.approver]);
  assert.equal((await publish(f,policy.revision)).reason,"authorization_stale");
});
test("unchanged configuration can obtain a fresh policy review after consumer authorization changes",async()=>{
  const f=await fixture(),policy=await configure(f,"preauthorized");await approve(f,policy.approval_job_id);
  await operations.putBinding({...f,binding:{...f.binding,wave:1},actorUserId:f.actor});
  const next=await lifecycle.putPolicy({...f,policy:policy.policy,expectedRevision:policy.revision,actorUserId:f.actor});
  assert.equal(next.revision,policy.revision+1);assert.notEqual(next.approval_job_id,policy.approval_job_id);
  assert.equal((await pool.query("SELECT status FROM certificate_jobs WHERE id=$1",[next.approval_job_id])).rows[0].status,"pending_approval");
});
test("cancelled approval requests close their notification without creating a rollout",async()=>{
  const f=await fixture(),policy=await configure(f,"preauthorized");
  assert.equal((await pool.query("SELECT 1 FROM operational_notifications WHERE workspace_id=$1 AND resolved_at IS NULL",[f.workspaceId])).rowCount,1);
  await pool.query("UPDATE certificate_jobs SET status='cancelled' WHERE workspace_id=$1 AND id=$2",[f.workspaceId,policy.approval_job_id]);
  assert.equal((await pool.query("SELECT 1 FROM operational_notifications WHERE workspace_id=$1 AND resolved_at IS NULL",[f.workspaceId])).rowCount,0);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_rollouts WHERE workspace_id=$1",[f.workspaceId])).rowCount,0);
});
test("retry refuses changed consumer authorization without clearing the original uncertain stage",async()=>{
  const f=await fixture(),parent=await operations.requestRollout({...f,actorUserId:f.actor});
  const rollout=(await pool.query("SELECT id FROM certops_distribution_rollouts WHERE approval_job_id=$1",[parent.id])).rows[0];
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const job=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE workspace_id=$1 AND binding_id=$2",[f.workspaceId,f.bindingId])).rows[0];
  await pool.query("UPDATE certificate_jobs SET status='orphaned_unknown_effect',attempt_count=1 WHERE id=$1",[job.job_id]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='orphaned_unknown_effect' WHERE job_id=$1",[job.job_id]);
  await operations.putBinding({...f,binding:{...f.binding,wave:2},actorUserId:f.actor});
  await assert.rejects(()=>operations.retryDistributionJob({workspaceId:f.workspaceId,jobId:job.job_id,actorUserId:f.actor}),{code:"CERTOPS_MATERIAL_RETRY_AUTHORIZATION_STALE"});
  assert.equal((await pool.query("SELECT stage FROM certops_consumer_deployments WHERE job_id=$1",[job.job_id])).rows[0].stage,"orphaned_unknown_effect");
});
test("historical canary success with expired proof cannot authorize later waves or complete a rollout",async()=>{
  const f=await fixture();await operations.requestRollout({...f,actorUserId:f.actor});const proof=await proveConsumer(f);
  await pool.query("UPDATE certops_distribution_rollouts SET state='deploying' WHERE id=$1",[proof.rollout.id]);
  await pool.query("UPDATE certops_consumer_deployments SET observed_at=clock_timestamp()-interval '2 hours' WHERE rollout_id=$1",[proof.rollout.id]);
  const result=await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,proof.rollout.id));
  assert.equal(result.reason,"consumer_verification_stale");
  assert.equal((await pool.query("SELECT state FROM certops_distribution_rollouts WHERE id=$1",[proof.rollout.id])).rows[0].state,"paused");
});
test("real HTTP routes preserve session, manager, emergency-admin, tenant and private-material boundaries",async()=>{
  const f=await fixture(),other=await fixture(),express=require("../../apps/api/node_modules/express"),app=express();
  app.use(express.json());app.use((req,_res,next)=>{const id=Number(req.get("X-Test-Session"));if([f.actor,f.approver,other.actor].includes(id)){req.user={id,auth_method:"local"};req.isAuthenticated=()=>true;}next();});
  const auth=require("../../apps/api/middleware/auth"),rbac=require("../../apps/api/services/rbac");
  app.use("/api/v1/workspaces/:id",auth.requireAuth,rbac.loadWorkspace,rbac.requireWorkspaceMembership);app.use(require("../../apps/api/routes/certops"));
  const base=`/api/v1/workspaces/${f.workspaceId}/certops/distribution-groups/${f.groupId}`;
  assert.equal((await request(app).get(`${base}/management`).set("X-Test-Session",String(f.actor))).status,200);
  assert.equal((await request(app).get(`${base}/management`).set("X-Test-Session",String(other.actor))).status,403);
  const saved=await request(app).put(`${base}/policy`).set("X-Test-Session",String(f.approver)).send({policy:structuredClone(lifecycle.DEFAULT_POLICY),expectedRevision:0});
  assert.equal(saved.status,200,JSON.stringify(saved.body));
  const update=async(policy,expectedRevision)=>request(app).put(`${base}/policy`).set("X-Test-Session",String(f.actor)).send({policy,expectedRevision});
  const stale=await update(structuredClone(lifecycle.DEFAULT_POLICY),0);
  assert.equal(stale.status,409);assert.equal(stale.body.code,"CERTOPS_LIFECYCLE_POLICY_REVISION_CHANGED");
  for(const policy of [{...structuredClone(lifecycle.DEFAULT_POLICY),maxParallel:0},{...structuredClone(lifecycle.DEFAULT_POLICY),authorizationExpiresAt:"invalid"}]){
    const invalid=await update(policy,1);assert.equal(invalid.status,422);assert.match(invalid.body.code,/^CERTOPS_LIFECYCLE_/);
  }
  const current=await update({...structuredClone(lifecycle.DEFAULT_POLICY),maxParallel:2},1);
  assert.equal(current.status,200,JSON.stringify(current.body));
  assert.equal((await request(app).post(`${base}/cleanups`).set("X-Test-Session",String(f.approver)).send({materialVersionId:f.materialVersionId,expectedRevision:1})).status,403,"Cleanup requests require an administrator, independently of manager access");
  assert.equal((await request(app).post(`${base}/cleanups`).set("X-Test-Session",String(f.actor)).send({materialVersionId:f.materialVersionId,expectedRevision:1,token:"forbidden-field"})).status,422);
  assert.equal((await request(app).post(`${base}/cleanups`).set("X-Test-Session",String(f.actor)).send({materialVersionId:f.materialVersionId,expectedRevision:1})).status,409,"Disabled cleanup never creates an executable operation");
  const emergency={method:"reload",disruptive:true,requiresApproval:true,timezone:"UTC",windows:[],blackouts:[],validUntil:null,
    emergency:{start:new Date().toISOString(),end:new Date(Date.now()+3600000).toISOString(),reference:"change248"}};
  assert.equal((await request(app).post(`${base}/consumers/${f.bindingId}/emergency`).set("X-Test-Session",String(f.approver)).send({policy:emergency,expectedAuthorizationRevision:1})).status,403);
  const granted=await request(app).post(`${base}/consumers/${f.bindingId}/emergency`).set("X-Test-Session",String(f.actor)).send({policy:emergency,expectedAuthorizationRevision:1});
  assert.equal(granted.status,200,JSON.stringify(granted.body));
  // Detection fixture only; no actual key is generated or included.
  const refused=await request(app).put(`${base}/policy`).set("X-Test-Session",String(f.actor)).send({policy:{...structuredClone(lifecycle.DEFAULT_POLICY),privateKeyPem:"synthetic-forbidden-field"},expectedRevision:1});
  assert.equal(refused.status,422);
  await pool.query("UPDATE workspace_memberships SET role='viewer' WHERE workspace_id=$1 AND user_id=$2",[f.workspaceId,f.approver]);
  assert.equal((await request(app).put(`${base}/policy`).set("X-Test-Session",String(f.approver)).send({policy:structuredClone(lifecycle.DEFAULT_POLICY),expectedRevision:2})).status,403);
});
test("pending retained-version approvals protect an otherwise eligible old material version",async()=>{
  const f=await fixture(),crypto=require("node:crypto"),{createCertificateJob}=require("../../apps/api/services/certops/jobs");
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);policy.retention.minimumVersions=2;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f.actor});
  let old;
  for(const days of [100,101]){
    const job=await createCertificateJob({workspaceId:f.workspaceId,operation:"noop",source:"api",subjectType:"managed_certificate",subjectId:f.certificateId});
    const id=crypto.randomUUID();await pool.query(`INSERT INTO certops_material_versions(id,workspace_id,group_id,management_period_id,publishing_job_id,
      profile_revision,state,certificate_identity_id,provider_version,fingerprint_sha256,valid_to,published_at,created_at,publishing_claim_id)
      SELECT $1,$2,$3,management_period_id,$4,profile_revision,'published',$5,1,$6,clock_timestamp()+interval '30 days',
        clock_timestamp()-$7*interval '1 day',clock_timestamp()-$7*interval '1 day',$8 FROM certops_distribution_groups WHERE workspace_id=$2 AND id=$3`,
      [id,f.workspaceId,f.groupId,job.id,f.identity,f.fingerprint,days,crypto.randomUUID()]);old=id;
  }
  const before=await administration.retentionPreview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.equal(before.versions.find(row=>row.id===old).metadataEligible,true);
  const rollback=await operations.requestRollout({...f,materialVersionId:old,actorUserId:f.actor});assert.equal(rollback.status,"pending_approval");
  const after=await administration.retentionPreview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.ok(after.versions.find(row=>row.id===old).retainedReasons.includes("job_or_pending_approval"));assert.equal(after.cleanupAvailable,false);
});

// Public database fixtures only. Advancing due timestamps exercises durable
// scheduling without sleeping through production backoff intervals.
async function verificationTick(f){
  return operations.transaction(client=>scheduler.scheduleGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
}
async function verificationDue(f){
  await pool.query("UPDATE certops_distribution_schedules SET next_run_at=clock_timestamp()-interval '1 second' WHERE workspace_id=$1 AND group_id=$2",[f.workspaceId,f.groupId]);
}
async function verificationSchedule(f){
  return (await pool.query("SELECT * FROM certops_distribution_schedules WHERE workspace_id=$1 AND group_id=$2",[f.workspaceId,f.groupId])).rows[0];
}
async function verificationRollout(f){
  return (await pool.query("SELECT * FROM certops_distribution_rollouts WHERE workspace_id=$1 AND group_id=$2 ORDER BY generation DESC LIMIT 1",[f.workspaceId,f.groupId])).rows[0];
}
async function verificationJobs(f){
  return (await pool.query("SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND idempotency_key LIKE 'verification:%' ORDER BY created_at",[f.workspaceId])).rows;
}
async function proveVerification(f,{skipBindingIds=[]}={}){
  const material=require("../../apps/api/services/certops/materialDistribution"),crypto=require("node:crypto");
  const rollout=await verificationRollout(f);
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const children=(await pool.query("SELECT d.*,j.status AS job_status FROM certops_consumer_deployments d JOIN certificate_jobs j ON j.workspace_id=d.workspace_id AND j.id=d.job_id WHERE d.workspace_id=$1 AND d.rollout_id=$2",[f.workspaceId,rollout.id])).rows;
  assert.ok(children.length);
  const version=(await pool.query("SELECT * FROM certops_material_versions WHERE workspace_id=$1 AND id=$2",[f.workspaceId,rollout.material_version_id])).rows[0];
  for(const child of children){
    if(skipBindingIds.includes(child.binding_id))continue;
    if(child.job_status==="pending_approval")await approveJob({workspaceId:f.workspaceId,jobId:child.job_id,approverUserId:f.approver});
    const job=(await pool.query("UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=assigned_agent_id,lease_expires_at=clock_timestamp()+interval '5 minutes',attempt_count=1 WHERE workspace_id=$1 AND id=$3 RETURNING *",[f.workspaceId,crypto.randomUUID(),child.job_id])).rows[0];
    // Use the database clock so a small host/database skew cannot make fresh
    // proof appear older than the incident it is meant to resolve.
    const observedAt=(await pool.query("SELECT clock_timestamp()+interval '5 milliseconds' AS observed_at")).rows[0].observed_at.toISOString();
    const receipt={schemaVersion:1,workspaceId:f.workspaceId,groupId:f.groupId,bindingId:child.binding_id,materialVersionId:version.id,
      generation:Number(rollout.generation),fetched:true,installed:true,bound:child.verification_policy!=="installed",
      servedVerified:child.verification_policy!=="installed",trustValidated:child.verification_policy==="trust",
      fingerprintSha256:version.fingerprint_sha256,validTo:new Date(version.valid_to).toISOString(),observedAt};
    await operations.transaction(client=>material.acceptDeploymentReceipt({client,workspaceId:f.workspaceId,agentId:child.assigned_agent_id,job,receipt,jobStatus:"succeeded"}));
    await pool.query("UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp() WHERE id=$1",[job.id]);
  }
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  return rollout;
}
async function prepareVerification({requireApproval=false,method="served",optional=false,secondRequired=false,alerts=false,configuredBy="actor"}={}){
  const f=await fixture({requireApproval});
  if(method!=="served"){f.binding={...f.binding,verificationPolicy:method};await operations.putBinding({...f,binding:f.binding,actorUserId:f.actor});}
  if(optional){
    f.optionalBindingId=require("node:crypto").randomUUID();
    await operations.putBinding({...f,bindingId:f.optionalBindingId,binding:{...f.binding,agentId:f.issuer,deploymentProfileRef:"optional_web",required:secondRequired},actorUserId:f.actor});
  }
  const initial=await operations.requestRollout({...f,maxParallel:optional?2:1,actorUserId:f.actor});
  if(initial.status==="pending_approval")await approve(f,initial.id);
  await proveVerification(f);
  const policy=structuredClone(lifecycle.DEFAULT_POLICY);
  policy.maxParallel=optional?2:1;Object.assign(policy.verification,{enabled:true,intervalSeconds:300,maxBackoffSeconds:1200,failureThreshold:2});
  policy.alerts.enabled=alerts;
  await lifecycle.putPolicy({...f,policy,expectedRevision:0,actorUserId:f[configuredBy]});
  return f;
}
async function failVerification(f,{advance=true,status="failed",reconciliation=false}={}){
  const rollout=await verificationRollout(f);
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const child=(await pool.query("SELECT * FROM certops_consumer_deployments WHERE workspace_id=$1 AND rollout_id=$2 AND binding_id=$3",[f.workspaceId,rollout.id,f.bindingId])).rows[0];
  const original=(await pool.query("SELECT status FROM certificate_jobs WHERE id=$1",[child.job_id])).rows[0];
  if(original.status==="pending_approval")await approveJob({workspaceId:f.workspaceId,jobId:child.job_id,approverUserId:f.approver});
  await pool.query("UPDATE certificate_jobs SET status=$2,attempt_count=1,error_code='CERTOPS_VERIFICATION_FAILED',error_message='Synthetic listener mismatch',completed_at=clock_timestamp(),needs_operator_reconciliation=$3 WHERE id=$1",[child.job_id,status,reconciliation]);
  await pool.query("UPDATE certops_consumer_deployments SET stage=$2,failure_code='material_listener_mismatch' WHERE workspace_id=$1 AND job_id=$3",[f.workspaceId,status==="orphaned_unknown_effect"?"orphaned_unknown_effect":"failed",child.job_id]);
  const result=advance?await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id)):null;
  return {rollout,child,result};
}

test("required recurring verification recovers automatically with fresh installed, served and trust proof and preserved failure history",async()=>{
  for(const method of ["installed","served","trust"]){
    const f=await prepareVerification({method});
    assert.equal((await verificationTick(f)).scheduled,true);
    const failed=await failVerification(f);assert.equal(failed.result.reason,"recurring_verification_failed");
    assert.equal((await verificationRollout(f)).state,"degraded");
    const oldJob=(await pool.query("SELECT * FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0];
    const oldChild=(await pool.query("SELECT * FROM certops_consumer_deployments WHERE job_id=$1",[failed.child.job_id])).rows[0];
    await assert.rejects(operations.retryDistributionJob({workspaceId:f.workspaceId,jobId:failed.child.job_id,actorUserId:f.actor}),
      {code:"CERTOPS_MATERIAL_RETRY_AUTHORIZATION_STALE"},"completed recurring cycles keep their scheduler/backoff semantics");
    await verificationDue(f);
    assert.equal((await verificationTick(f)).reason,"verification_backoff");
    const backedOff=await verificationSchedule(f);assert.equal(backedOff.failures,1);assert.equal(backedOff.last_job_id,null);
    assert.ok(new Date(backedOff.next_run_at).getTime()>Date.now()+590000);
    assert.equal((await verificationTick(f)).reason,"not_due");
    const audits=(await pool.query("SELECT * FROM audit_events WHERE workspace_id=$1 ORDER BY id",[f.workspaceId])).rows;
    await verificationDue(f);
    const recovery=await Promise.all(Array.from({length:5},()=>verificationTick(f)));
    assert.equal(recovery.filter(result=>result.scheduled).length,1);
    const parent=(await verificationJobs(f)).at(-1),latest=await verificationRollout(f);
    assert.equal(parent.payload.distributionRollout.verificationOnly,true);
    assert.equal(parent.payload.distributionRollout.materialVersionId,f.materialVersionId);
    assert.ok(Number(latest.generation)>Number(failed.rollout.generation));
    await proveVerification(f);
    const row=(await require("../../apps/api/services/certops/materialDistribution").consumerMatrix({client:pool,workspaceId:f.workspaceId,groupId:f.groupId}))[0];
    assert.equal(row.converged,true);assert.equal(row.verification_method,method);
    const newChild=(await pool.query("SELECT j.payload FROM certops_consumer_deployments d JOIN certificate_jobs j ON j.id=d.job_id WHERE d.rollout_id=$1",[latest.id])).rows[0];
    assert.equal(newChild.payload.materialDeployment.verificationOnly,true);
    assert.equal(newChild.payload.materialDeployment.authorizationRevision,oldChild.authorization_revision);
    assert.deepEqual((await pool.query("SELECT * FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0],oldJob);
    assert.deepEqual((await pool.query("SELECT * FROM certops_consumer_deployments WHERE job_id=$1",[failed.child.job_id])).rows[0],oldChild);
    const after=(await pool.query("SELECT * FROM audit_events WHERE workspace_id=$1 ORDER BY id",[f.workspaceId])).rows;
    assert.deepEqual(after.filter(event=>audits.some(old=>old.id===event.id)),audits);
  }
});
test("repeated recurring failures consume each outcome once, cap exponential backoff and reset after fresh success",async()=>{
  const f=await prepareVerification();assert.equal((await verificationTick(f)).scheduled,true);
  for(const expectedFailures of [1,2,3]){
    const failed=await failVerification(f);
    assert.equal((await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,failed.rollout.id))).reason,"rollout_inactive");
    await verificationDue(f);
    const outcomes=await Promise.all(Array.from({length:4},()=>verificationTick(f)));
    assert.equal(outcomes.filter(result=>result.reason==="verification_backoff").length,1);
    const schedule=await verificationSchedule(f),seconds=Math.min(1200,300*2**expectedFailures);
    assert.equal(schedule.failures,expectedFailures);assert.equal(Number(schedule.sequence),expectedFailures);
    assert.ok(Math.abs(new Date(schedule.next_run_at).getTime()-Date.now()-seconds*1000)<2000);
    assert.equal((await verificationJobs(f)).length,expectedFailures);
    await verificationDue(f);
    const retried=await Promise.all(Array.from({length:4},()=>verificationTick(f)));
    assert.equal(retried.filter(result=>result.scheduled).length,1);
    assert.ok(Math.abs(new Date((await verificationSchedule(f)).next_run_at).getTime()-Date.now()-300000)<2000);
  }
  await proveVerification(f);await verificationDue(f);await verificationTick(f);
  assert.equal((await verificationSchedule(f)).failures,0);
});
test("active deployments and manually requested paused verification stay protected from recurring recovery",async()=>{
  for(const verificationOnly of [false,true]){
    const f=await prepareVerification();
    await operations.requestRollout({...f,verificationOnly,actorUserId:f.actor});
    const rollout=await verificationRollout(f);
    assert.equal((await verificationTick(f)).reason,"rollout_in_progress");
    await failVerification(f);
    assert.equal((await verificationRollout(f)).state,"paused");
    await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
    assert.equal((await verificationJobs(f)).length,0);
    assert.equal((await pool.query("SELECT state FROM certops_distribution_rollouts WHERE id=$1",[rollout.id])).rows[0].state,"paused");
  }
});
test("an explicit or legacy ambiguous pause is never automatically resumed, even when its verification jobs failed",async()=>{
  for(const legacy of [false,true]){
    const f=await prepareVerification();await verificationTick(f);const failed=await failVerification(f,{advance:false});
    if(legacy)await pool.query("UPDATE certops_distribution_rollouts SET state='paused' WHERE id=$1",[failed.rollout.id]);
    else await operations.setRolloutState({...f,rolloutId:failed.rollout.id,state:"paused",actorUserId:f.actor});
    await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,failed.rollout.id));
    await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
    assert.equal((await verificationRollout(f)).state,"paused");assert.equal((await verificationJobs(f)).length,1);
    // Explicit operator resume re-enters normal admission; it can then settle
    // the old failed cycle and hand subsequent attempts back to the scheduler.
    await operations.setRolloutState({...f,rolloutId:failed.rollout.id,state:"deploying",actorUserId:f.actor});
    assert.equal((await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,failed.rollout.id))).reason,"recurring_verification_failed");
    await verificationDue(f);assert.equal((await verificationTick(f)).reason,"verification_backoff");
  }
});
test("failed recurring cycles wait for already-created optional claims and do not start additional work",async()=>{
  const f=await prepareVerification({optional:true});await verificationTick(f);
  const failed=await failVerification(f,{advance:false});
  const optional=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[failed.rollout.id,f.optionalBindingId])).rows[0];
  const claim=require("node:crypto").randomUUID();
  await pool.query("UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=assigned_agent_id,lease_expires_at=clock_timestamp()+interval '5 minutes' WHERE id=$1",[optional.job_id,claim]);
  const result=await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,failed.rollout.id));
  assert.equal(result.reason,"waiting_for_verification_children");assert.equal(result.deferred,true);
  await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
  assert.equal((await pool.query("SELECT claim_id FROM certificate_jobs WHERE id=$1",[optional.job_id])).rows[0].claim_id,claim);
  assert.equal((await verificationJobs(f)).length,1);
  await pool.query("UPDATE certificate_jobs SET status='failed',completed_at=clock_timestamp() WHERE id=$1",[optional.job_id]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='failed' WHERE job_id=$1",[optional.job_id]);
  assert.equal((await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,failed.rollout.id))).reason,"recurring_verification_failed");
});
test("optional failure remains degraded and does not acquire a required-failure recovery gate",async()=>{
  const f=await prepareVerification({optional:true});await verificationTick(f);
  const rollout=await proveVerification(f,{skipBindingIds:[f.optionalBindingId]});
  const optional=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[rollout.id,f.optionalBindingId])).rows[0];
  // Model the settled optional failure before normal rollout completion.
  await pool.query("UPDATE certificate_jobs SET status='failed',completed_at=clock_timestamp() WHERE id=$1",[optional.job_id]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='failed',failure_code='material_optional_probe_failed' WHERE job_id=$1",[optional.job_id]);
  assert.equal((await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id))).reason,"rollout_completed");
  assert.equal((await verificationRollout(f)).state,"degraded");
  await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,true);
  assert.equal((await verificationSchedule(f)).failures,0);
});
test("uncertain effects and reconciliation fences never become automatic verification failures",async()=>{
  for(const facts of [{status:"orphaned_unknown_effect"},{status:"failed",reconciliation:true}]){
    const f=await prepareVerification();await verificationTick(f);
    const failed=await failVerification(f,facts);
    assert.equal(failed.result.reason,"required_consumer_failed");
    assert.equal((await verificationRollout(f)).state,"paused");
    const before=(await pool.query("SELECT * FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0];
    await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
    assert.equal((await verificationJobs(f)).length,1);
    assert.deepEqual((await pool.query("SELECT * FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0],before);
  }
});
test("binding authorization changes fence failed cycles and reject stale original execution",async()=>{
  const f=await prepareVerification();await verificationTick(f);const failed=await failVerification(f,{advance:false});
  await operations.putBinding({...f,binding:{...f.binding,wave:1},actorUserId:f.actor});
  assert.equal((await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,failed.rollout.id))).reason,"required_consumer_failed");
  await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
  const job=(await pool.query("SELECT * FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0];
  await assert.rejects(()=>operations.transaction(client=>require("../../apps/api/services/certops/materialDistribution").resolveDistributionJobDefaults({
    client,workspaceId:f.workspaceId,operation:job.operation,subjectId:job.subject_id,assignedAgentId:job.assigned_agent_id,payload:job.payload,jobId:job.id})),{code:"CERTOPS_DEPLOYMENT_INTENT_MISMATCH"});
  assert.equal((await verificationJobs(f)).length,1);
});
test("offline agents, revoked configuration owners and paused workspaces defer fresh recovery attempts",async()=>{
  for(const condition of ["offline","revoked","paused"]){
    const f=await prepareVerification({configuredBy:condition==="revoked"?"approver":"actor"});
    await verificationTick(f);await failVerification(f);await verificationDue(f);await verificationTick(f);
    if(condition==="offline")await pool.query("UPDATE certops_agents SET last_seen_at=clock_timestamp()-interval '1 day' WHERE id=$1",[f.consumer]);
    if(condition==="revoked")await pool.query("UPDATE workspace_memberships SET role='viewer' WHERE workspace_id=$1 AND user_id=$2",[f.workspaceId,f.approver]);
    if(condition==="paused")await pool.query("UPDATE workspaces SET certops_paused=true WHERE id=$1",[f.workspaceId]);
    await verificationDue(f);
    if(condition==="paused")await assert.rejects(()=>verificationTick(f),{code:"CERTOPS_WORKSPACE_PAUSED"});
    else assert.equal((await verificationTick(f)).reason,condition==="offline"?"required_agent_offline":"verification_authorization_stale");
    assert.equal((await verificationJobs(f)).length,1);
  }
});
test("each recovery cycle still requires real workspace approval and pending approvals prevent duplicate attempts",async()=>{
  const f=await prepareVerification({requireApproval:true});
  const first=await verificationTick(f);assert.equal(first.scheduled,true);
  let parent=(await verificationJobs(f))[0];assert.equal(parent.status,"pending_approval");assert.equal(parent.approved_by_user_id,null);
  await verificationDue(f);assert.equal((await verificationTick(f)).reason,"verification_approval_pending");
  await approve(f,parent.id);
  const rollout=await verificationRollout(f);await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const child=(await pool.query("SELECT j.* FROM certops_consumer_deployments d JOIN certificate_jobs j ON j.id=d.job_id WHERE d.rollout_id=$1",[rollout.id])).rows[0];
  assert.equal(child.status,"pending_approval");
  await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
  await failVerification(f);await verificationDue(f);assert.equal((await verificationTick(f)).reason,"verification_backoff");
  await verificationDue(f);
  const attempts=await Promise.all(Array.from({length:4},()=>verificationTick(f)));assert.equal(attempts.filter(result=>result.scheduled).length,1);
  parent=(await verificationJobs(f)).at(-1);assert.equal(parent.status,"pending_approval");assert.equal(parent.approved_by_user_id,null);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_rollouts WHERE approval_job_id=$1",[parent.id])).rowCount,0);
});
test("recovery incidents retain failed evidence and resolve only after fresh current consumer proof",async()=>{
  const f=await prepareVerification({alerts:true,method:"installed"});await verificationTick(f);await failVerification(f);
  const monitor=()=>operations.transaction(client=>monitoring.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
  await monitor();
  const incident=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND code='verification_failed' AND binding_id=$2",[f.workspaceId,f.bindingId])).rows[0];
  assert.ok(incident);
  await verificationDue(f);await verificationTick(f);await monitor();
  assert.equal((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolved_at,null);
  await verificationDue(f);await verificationTick(f);await monitor();
  assert.equal((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolved_at,null,"Creating a fresh cycle is not successful verification");
  await proveVerification(f);await monitor();
  assert.ok((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolved_at);
  assert.equal((await pool.query("SELECT state FROM certops_distribution_rollouts WHERE workspace_id=$1 AND state='degraded'",[f.workspaceId])).rowCount,1);
});
test("HTTP management exposes uncertain failed jobs and scheduler preserves the reconciliation fence",async()=>{
  const f=await prepareVerification();await verificationTick(f);
  const failed=await failVerification(f,{status:"failed",reconciliation:true});
  const express=require("../../apps/api/node_modules/express"),app=express();app.use(express.json());
  app.use((req,_res,next)=>{req.user={id:f.actor,auth_method:"local"};req.isAuthenticated=()=>true;next();});
  const auth=require("../../apps/api/middleware/auth"),rbac=require("../../apps/api/services/rbac");
  app.use("/api/v1/workspaces/:id",auth.requireAuth,rbac.loadWorkspace,rbac.requireWorkspaceMembership);app.use(require("../../apps/api/routes/certops"));
  const response=await request(app).get(`/api/v1/workspaces/${f.workspaceId}/certops/distribution-groups/${f.groupId}/management`);
  assert.equal(response.status,200,JSON.stringify(response.body));
  const consumer=response.body.consumers.find(row=>row.binding_id===f.bindingId);
  assert.equal(consumer.latest_deployment.needsOperatorReconciliation,true);assert.equal(consumer.health_status,"uncertain_external_effects");
  await operations.setRolloutState({...f,rolloutId:failed.rollout.id,state:"retired",actorUserId:f.actor});
  await verificationDue(f);assert.equal((await verificationTick(f)).reason,"unresolved_uncertain_effects");
  assert.equal((await pool.query("SELECT needs_operator_reconciliation FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0].needs_operator_reconciliation,true);
});
test("fresh later proof cannot clear an older job's unresolved operator reconciliation fence",async()=>{
  const f=await prepareVerification();await verificationTick(f);
  const failed=await failVerification(f,{status:"orphaned_unknown_effect",reconciliation:true});
  await operations.setRolloutState({...f,rolloutId:failed.rollout.id,state:"retired",actorUserId:f.actor});
  // Model a newer rollout accepted before unresolved work was fenced.
  await pool.query("UPDATE certificate_jobs SET needs_operator_reconciliation=FALSE WHERE id=$1",[failed.child.job_id]);
  await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});await proveVerification(f);
  await pool.query("UPDATE certificate_jobs SET needs_operator_reconciliation=TRUE WHERE id=$1",[failed.child.job_id]);
  await verificationDue(f);assert.equal((await verificationTick(f)).reason,"unresolved_uncertain_effects");
  const original=(await pool.query("SELECT status,needs_operator_reconciliation FROM certificate_jobs WHERE id=$1",[failed.child.job_id])).rows[0];
  assert.equal(original.status,"orphaned_unknown_effect");assert.equal(original.needs_operator_reconciliation,true);
  assert.equal((await verificationJobs(f)).length,1);
});
test("proof of an orphaned inspection allows recurring verification to resume",async()=>{
  const f=await prepareVerification();await verificationTick(f);
  const failed=await failVerification(f,{status:"orphaned_unknown_effect",reconciliation:true});
  const reconciliation=require("../../apps/api/services/certops/materialReconciliation"),crypto=require("node:crypto");
  const inspection=await reconciliation.requestReconciliation({workspaceId:f.workspaceId,jobId:failed.child.job_id,actorUserId:f.actor});
  await approveJob({workspaceId:f.workspaceId,jobId:inspection.id,approverUserId:f.approver});
  const job=(await pool.query("UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=assigned_agent_id,lease_expires_at=clock_timestamp()+interval '5 minutes' WHERE id=$1 RETURNING *",[inspection.id,crypto.randomUUID()])).rows[0];
  const intent=job.payload.materialReconciliation.intent;
  await operations.transaction(client=>reconciliation.acceptReceipt({client,workspaceId:f.workspaceId,agentId:f.consumer,job,receipt:{schemaVersion:1,workspaceId:f.workspaceId,originalJobId:failed.child.job_id,groupId:f.groupId,bindingId:f.bindingId,materialVersionId:f.materialVersionId,generation:intent.generation,fingerprintSha256:intent.fingerprintSha256,proofKind:"deployed",observedAt:new Date().toISOString()}}));
  await pool.query("UPDATE certificate_jobs SET status='succeeded' WHERE id=$1",[inspection.id]);
  await verificationDue(f);
  assert.notEqual((await verificationTick(f)).reason,"unresolved_uncertain_effects");
});
test("recovery pins the current authorized desired version rather than an unapproved newer publication",async()=>{
  const f=await prepareVerification();await verificationTick(f);await failVerification(f);await verificationDue(f);await verificationTick(f);
  const before=await administration.retentionPreview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.ok(before.versions.find(row=>row.id===f.materialVersionId).retainedReasons.includes("uncertain_or_reconcilable_deployment"));
  const id=require("node:crypto").randomUUID();
  const publishing=await require("../../apps/api/services/certops/jobs").createCertificateJob({workspaceId:f.workspaceId,operation:"noop",source:"api",subjectType:"managed_certificate",subjectId:f.certificateId});
  await pool.query("INSERT INTO certops_material_versions(id,workspace_id,group_id,management_period_id,publishing_job_id,profile_revision,state,certificate_identity_id,provider_version,fingerprint_sha256,valid_to,published_at,publishing_claim_id) SELECT $1,workspace_id,group_id,management_period_id,$2,profile_revision,'published',certificate_identity_id,1,fingerprint_sha256,valid_to,clock_timestamp(),$3 FROM certops_material_versions WHERE workspace_id=$4 AND id=$5",
    [id,publishing.id,require("node:crypto").randomUUID(),f.workspaceId,f.materialVersionId]);
  await pool.query("UPDATE certops_distribution_groups SET latest_material_version_id=$3 WHERE workspace_id=$1 AND id=$2",[f.workspaceId,f.groupId,id]);
  await verificationDue(f);await verificationTick(f);
  assert.equal((await verificationJobs(f)).at(-1).payload.distributionRollout.materialVersionId,f.materialVersionId);
  await proveVerification(f);
  await operations.requestRollout({...f,materialVersionId:id,actorUserId:f.actor});await proveVerification(f);
  await verificationDue(f);await verificationTick(f);
  assert.equal((await verificationJobs(f)).at(-1).payload.distributionRollout.materialVersionId,id);
  const after=await administration.retentionPreview({client:pool,workspaceId:f.workspaceId,groupId:f.groupId});
  assert.ok(after.versions.find(row=>row.id===f.materialVersionId).retainedReasons.includes("uncertain_or_reconcilable_deployment"));
});
test("required verification escalation counts failed cycles even though every fresh job has only one attempt",async()=>{
  const f=await prepareVerification({alerts:true});await verificationTick(f);
  let incidentId;
  for(const count of [1,2]){
    await failVerification(f);await verificationDue(f);await verificationTick(f);
    await operations.transaction(client=>monitoring.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
    const incident=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId,f.bindingId])).rows[0];
    assert.equal(incident.evidence.failureCount,count);
    if(incidentId)assert.equal(incident.id,incidentId);else incidentId=incident.id;
    if(count<2){await verificationDue(f);await verificationTick(f);}
  }
});

async function finishConsumerCycle(f,outcomes={}){
  const rollout=await proveVerification(f,{skipBindingIds:Object.keys(outcomes)});
  for(const [bindingId,status] of Object.entries(outcomes)){
    const child=(await pool.query("SELECT * FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[rollout.id,bindingId])).rows[0];
    assert.ok(child.job_id,"The selected wave must have created this consumer's job");
    const uncertain=status==="orphaned_unknown_effect" || status==="uncertain_failed";
    const storedStatus=status==="uncertain_failed"?"failed":status;
    await pool.query("UPDATE certificate_jobs SET status=$2,attempt_count=1,completed_at=CASE WHEN $2 IN ('pending','claimed','running','pending_approval') THEN NULL ELSE clock_timestamp() END,needs_operator_reconciliation=$3,error_code='CERTOPS_VERIFICATION_FAILED' WHERE id=$1",[child.job_id,storedStatus,uncertain]);
    if(!["pending","pending_approval","claimed","running"].includes(status))
      await pool.query("UPDATE certops_consumer_deployments SET stage=$2,failure_code='material_listener_mismatch' WHERE job_id=$1",[child.job_id,status==="orphaned_unknown_effect"?status:"failed"]);
  }
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  return rollout;
}
async function startNextConsumerCycle(f){
  await verificationDue(f);
  let result=await verificationTick(f);
  if(result.reason==="verification_backoff"){await verificationDue(f);result=await verificationTick(f);}
  assert.equal(result.scheduled,true);
  return result;
}
async function consumerFailureSummary(f){
  return monitoring.verificationFailureCounts(pool,f.workspaceId,f.groupId);
}
async function monitorConsumers(f,service=monitoring){
  return operations.transaction(client=>service.monitorGroup({client,workspaceId:f.workspaceId,groupId:f.groupId}));
}
async function enableFixtureNotificationQueue(f){
  // Disposable queue eligibility only: no delivery worker or real recipient.
  await pool.query("INSERT INTO workspace_settings(workspace_id,contact_groups,default_contact_group_id,email_alerts_enabled) VALUES($1,$2,'verification_fixture',true) ON CONFLICT(workspace_id) DO UPDATE SET contact_groups=EXCLUDED.contact_groups,default_contact_group_id=EXCLUDED.default_contact_group_id,email_alerts_enabled=true",
    [f.workspaceId,JSON.stringify([{id:"verification_fixture",name:"Fixture only",email_contact_ids:[require("node:crypto").randomUUID()]}])]);
}
test("consumer A's two verification failures cannot make consumer B's first failure notification-eligible",async()=>{
  const f=await prepareVerification({optional:true,secondRequired:true,alerts:true});await enableFixtureNotificationQueue(f);
  await verificationTick(f);await finishConsumerCycle(f,{[f.bindingId]:"failed"});await monitorConsumers(f);
  let counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,1);assert.equal(counts.get(f.optionalBindingId).failures,0);
  await startNextConsumerCycle(f);await finishConsumerCycle(f,{[f.bindingId]:"failed",[f.optionalBindingId]:"failed"});
  await Promise.all(Array.from({length:4},()=>monitorConsumers(f)));
  counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,2);assert.equal(counts.get(f.optionalBindingId).failures,1);
  const incidents=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId])).rows;
  assert.equal(incidents.find(row=>row.binding_id===f.bindingId).evidence.failureCount,2);
  assert.ok(incidents.find(row=>row.binding_id===f.bindingId).last_notified_at);
  assert.equal(incidents.find(row=>row.binding_id===f.optionalBindingId).evidence.failureCount,1);
  assert.equal(incidents.find(row=>row.binding_id===f.optionalBindingId).last_notified_at,null);
  const queued=(await pool.query("SELECT metadata FROM alert_queue WHERE metadata->>'groupId'=$1 AND metadata->>'code'='verification_failed'",[f.groupId])).rows;
  assert.equal(queued.length,1);assert.equal(queued[0].metadata.evidence.bindingId,f.bindingId);
});
test("required and optional consumer failures form independent streaks across consecutive cycles",async()=>{
  const f=await prepareVerification({optional:true,alerts:true});await enableFixtureNotificationQueue(f);await verificationTick(f);
  await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  let counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,1);assert.equal(counts.get(f.optionalBindingId).failures,0);
  await startNextConsumerCycle(f);await finishConsumerCycle(f,{[f.bindingId]:"blocked",[f.optionalBindingId]:"failed"});
  counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,2);assert.equal(counts.get(f.optionalBindingId).failures,1);
  await monitorConsumers(f);
  let optional=(await pool.query("SELECT last_notified_at,evidence FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId,f.optionalBindingId])).rows[0];
  assert.equal(optional.evidence.failureCount,1);assert.equal(optional.last_notified_at,null);
  await startNextConsumerCycle(f);await finishConsumerCycle(f,{[f.optionalBindingId]:"failed"});
  counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,0);assert.equal(counts.get(f.optionalBindingId).failures,2);
  await monitorConsumers(f);
  optional=(await pool.query("SELECT last_notified_at,evidence FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId,f.optionalBindingId])).rows[0];
  assert.equal(optional.evidence.failureCount,2);assert.ok(optional.last_notified_at);
});
test("fresh successful verification resets only that binding's streak and resolves its incident before the next first failure",async()=>{
  const f=await prepareVerification({optional:true,secondRequired:true,alerts:true});await enableFixtureNotificationQueue(f);await verificationTick(f);
  for(const count of [1,2]){
    await finishConsumerCycle(f,{[f.bindingId]:"failed"});await monitorConsumers(f);
    assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,count);
    await startNextConsumerCycle(f);
  }
  const incident=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId,f.bindingId])).rows[0];
  await monitorConsumers(f);
  assert.equal((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolved_at,null,"Pending work is not a successful reset");
  await finishConsumerCycle(f);await monitorConsumers(f);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  assert.ok((await pool.query("SELECT resolved_at FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolved_at);
  await startNextConsumerCycle(f);await finishConsumerCycle(f,{[f.bindingId]:"failed"});await monitorConsumers(f);
  const next=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId,f.bindingId])).rows[0];
  assert.notEqual(next.id,incident.id);assert.equal(next.evidence.failureCount,1);assert.equal(next.last_notified_at,null);
});
test("restarts, repeated job attempts and concurrent monitors cannot double-count one failed verification cycle",async()=>{
  const f=await prepareVerification({alerts:true});await verificationTick(f);const rollout=await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  const child=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[rollout.id,f.bindingId])).rows[0];
  for(const status of ["pending","failed","failed"])await pool.query("UPDATE certificate_jobs SET status=$2,attempt_count=attempt_count+1 WHERE id=$1",[child.job_id,status]);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  const script="const {pool}=require('./apps/api/db/database');require('./apps/api/services/certops/distributionMonitoring').verificationFailureCounts(pool,process.argv[1],process.argv[2]).then(c=>{process.stdout.write('restart-count:'+JSON.stringify([...c])+'\\n');return pool.end()}).catch(()=>{process.exitCode=1;pool.end()});";
  const restarted=require("node:child_process").spawnSync(process.execPath,["-e",script,f.workspaceId,f.groupId],{cwd:require("node:path").resolve(__dirname,"../.."),env:process.env,encoding:"utf8",timeout:30000,windowsHide:true});
  assert.equal(restarted.status,0,restarted.stderr);
  const marker=restarted.stdout.split("\n").find(line=>line.startsWith("restart-count:"));
  assert.equal(new Map(JSON.parse(marker.slice("restart-count:".length))).get(f.bindingId).failures,1);
  await verificationDue(f);
  await Promise.all([...Array.from({length:4},()=>monitorConsumers(f)),...Array.from({length:4},()=>verificationTick(f))]);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM certops_consumer_verification_outcomes WHERE workspace_id=$1 AND rollout_id=$2 AND binding_id=$3",[f.workspaceId,rollout.id,f.bindingId])).rows[0].count,1);
});
test("pending approvals and live verification jobs do not create failure outcomes",async()=>{
  const f=await prepareVerification({requireApproval:true,alerts:true});const scheduled=await verificationTick(f);
  await monitorConsumers(f);assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  await approve(f,scheduled.jobId);const rollout=await verificationRollout(f);
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const child=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[rollout.id,f.bindingId])).rows[0];
  await monitorConsumers(f);assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  await approveJob({workspaceId:f.workspaceId,jobId:child.job_id,approverUserId:f.approver});
  for(const status of ["pending","claimed","running"]){
    await pool.query("UPDATE certificate_jobs SET status=$2 WHERE id=$1",[child.job_id,status]);
    await monitorConsumers(f);assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  }
  assert.equal((await pool.query("SELECT 1 FROM certops_consumer_verification_outcomes WHERE workspace_id=$1 AND rollout_id=$2",[f.workspaceId,rollout.id])).rowCount,0);
});
test("concurrent consumer results and retries count each cycle once without acquiring the group's scheduler lock",async()=>{
  const f=await prepareVerification({optional:true,alerts:true});await verificationTick(f);
  const rollout=await verificationRollout(f);
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const children=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE workspace_id=$1 AND rollout_id=$2 ORDER BY binding_id",[f.workspaceId,rollout.id])).rows;
  assert.equal(children.length,2);
  const groupLock=await pool.connect();
  try{
    await groupLock.query("BEGIN");
    await groupLock.query("SELECT id FROM certops_distribution_groups WHERE workspace_id=$1 AND id=$2 FOR UPDATE",[f.workspaceId,f.groupId]);
    const updates=await Promise.allSettled([...children,children[0]].map(child=>operations.transaction(async client=>{
      await client.query("SET LOCAL statement_timeout='5s'");
      await client.query("UPDATE certificate_jobs SET status='failed',completed_at=clock_timestamp() WHERE workspace_id=$1 AND id=$2",[f.workspaceId,child.job_id]);
    })));
    for(const result of updates)assert.equal(result.status,"fulfilled",result.reason?.message);
  }finally{await groupLock.query("ROLLBACK");groupLock.release();}
  const counts=await consumerFailureSummary(f);
  assert.equal(counts.get(f.bindingId).failures,1);assert.equal(counts.get(f.optionalBindingId).failures,1);
  assert.equal((await pool.query("SELECT count(*)::int AS count FROM certops_consumer_verification_outcomes WHERE workspace_id=$1 AND rollout_id=$2",[f.workspaceId,rollout.id])).rows[0].count,2);
  // Reclassification after a late reconciliation flag removes this cycle
  // from ordinary failures while the original failed job remains preserved.
  await pool.query("UPDATE certificate_jobs SET needs_operator_reconciliation=true WHERE id=$1",[children[0].job_id]);
  const uncertain=(await pool.query("SELECT d.binding_id,j.status FROM certops_consumer_deployments d JOIN certificate_jobs j ON j.id=d.job_id WHERE d.job_id=$1",[children[0].job_id])).rows[0];
  assert.equal((await consumerFailureSummary(f)).get(uncertain.binding_id).failures,0);
  assert.equal(uncertain.status,"failed");
  await monitorConsumers(f);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='uncertain_effects' AND resolved_at IS NULL",[f.workspaceId,uncertain.binding_id])).rowCount,1);
});
test("rejected verification counts once but offline, uncertainty and manual deployment failures retain their own semantics",async()=>{
  for(const status of ["blocked","rejected","cancelled"]){
    const f=await prepareVerification({alerts:true});await verificationTick(f);await finishConsumerCycle(f,{[f.bindingId]:status});
    await monitorConsumers(f);assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  }
  for(const status of ["orphaned_unknown_effect","uncertain_failed"]){
    const f=await prepareVerification({alerts:true});await verificationTick(f);await finishConsumerCycle(f,{[f.bindingId]:status});await monitorConsumers(f);
    assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
    const incidents=(await pool.query("SELECT code FROM certops_distribution_incidents WHERE workspace_id=$1 AND resolved_at IS NULL",[f.workspaceId])).rows.map(row=>row.code);
    assert.ok(incidents.includes("uncertain_effects"));assert.ok(!incidents.includes("verification_failed"));
    await verificationDue(f);assert.equal((await verificationTick(f)).scheduled,false);
  }
  const f=await prepareVerification({alerts:true});
  await pool.query("UPDATE certops_agents SET status='offline' WHERE id=$1",[f.consumer]);await monitorConsumers(f);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  assert.equal((await pool.query("SELECT 1 FROM certops_distribution_incidents WHERE workspace_id=$1 AND code='required_consumer_offline'",[f.workspaceId])).rowCount,1);
  await pool.query("UPDATE certops_agents SET status='active' WHERE id=$1",[f.consumer]);
  await operations.requestRollout({...f,actorUserId:f.actor});await finishConsumerCycle(f,{[f.bindingId]:"failed"});await monitorConsumers(f);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  const incident=(await pool.query("SELECT last_notified_at,evidence FROM certops_distribution_incidents WHERE workspace_id=$1 AND binding_id=$2 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId,f.bindingId])).rows[0];
  assert.equal(incident.last_notified_at,null);assert.equal(incident.evidence.failureCount,0);
});
test("changed binding authorization or replacement membership cannot inherit an older target's failures",async()=>{
  const f=await prepareVerification();await verificationTick(f);await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  await operations.putBinding({...f,binding:{...f.binding,deploymentProfileRef:"reviewed_new_profile",profileRevision:2},actorUserId:f.actor});
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,0);
  await startNextConsumerCycle(f);await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  const replacement=require("node:crypto").randomUUID();
  await operations.putBinding({...f,bindingId:replacement,binding:{...f.binding,deploymentProfileRef:"another_consumer"},actorUserId:f.actor});
  assert.equal((await consumerFailureSummary(f)).get(replacement).failures,0);
});
test("consumers in later waves are counted only when their own verification actually settles",async()=>{
  const f=await prepareVerification({optional:true,secondRequired:true});
  await operations.putBinding({...f,bindingId:f.optionalBindingId,binding:{...f.binding,agentId:f.issuer,deploymentProfileRef:"optional_web",wave:1},actorUserId:f.actor});
  await verificationTick(f);await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  let counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,1);assert.equal(counts.get(f.optionalBindingId).failures,0);
  await startNextConsumerCycle(f);await finishConsumerCycle(f,{[f.optionalBindingId]:"failed"});
  counts=await consumerFailureSummary(f);assert.equal(counts.get(f.bindingId).failures,0);assert.equal(counts.get(f.optionalBindingId).failures,1);
});
test("consumer streaks remain exact beyond the alert threshold rather than truncating a history scan",async()=>{
  const f=await prepareVerification();await verificationTick(f);
  for(const count of [1,2,3,4,5]){
    await finishConsumerCycle(f,{[f.bindingId]:"failed"});
    assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,count);
    if(count<5)await startNextConsumerCycle(f);
  }
});
test("late fresh proof from an older generation cannot erase a newer generation's failed verification",async()=>{
  const f=await prepareVerification();await verificationTick(f);
  const old=await verificationRollout(f);await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,old.id));
  const oldChild=(await pool.query("SELECT * FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[old.id,f.bindingId])).rows[0];
  const job=(await pool.query("UPDATE certificate_jobs SET status='claimed',claim_id=$2,claimed_by_agent_id=assigned_agent_id,lease_expires_at=clock_timestamp()+interval '5 minutes' WHERE id=$1 RETURNING *",[oldChild.job_id,require("node:crypto").randomUUID()])).rows[0];
  await operations.requestRollout({...f,verificationOnly:true,actorUserId:f.actor});await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  const version=(await pool.query("SELECT * FROM certops_material_versions WHERE workspace_id=$1 AND id=$2",[f.workspaceId,f.materialVersionId])).rows[0];
  const receipt={schemaVersion:1,workspaceId:f.workspaceId,groupId:f.groupId,bindingId:f.bindingId,materialVersionId:f.materialVersionId,
    generation:Number(old.generation),fetched:true,installed:true,bound:true,servedVerified:true,trustValidated:false,
    fingerprintSha256:version.fingerprint_sha256,validTo:new Date(version.valid_to).toISOString(),observedAt:new Date().toISOString()};
  const accepted=await operations.transaction(client=>require("../../apps/api/services/certops/materialDistribution").acceptDeploymentReceipt({client,workspaceId:f.workspaceId,agentId:f.consumer,job,receipt,jobStatus:"succeeded"}));
  assert.equal(accepted.historicalOnly,true);
  await pool.query("UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp() WHERE id=$1",[job.id]);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  assert.equal((await require("../../apps/api/services/certops/materialDistribution").consumerMatrix({client:pool,workspaceId:f.workspaceId,groupId:f.groupId}))[0].converged,false);
});
test("success without sufficiently fresh verification evidence cannot reset a consumer's failure streak",async()=>{
  const f=await prepareVerification();await verificationTick(f);await finishConsumerCycle(f,{[f.bindingId]:"failed"});
  await startNextConsumerCycle(f);const rollout=await verificationRollout(f);
  await operations.transaction(client=>operations.advanceRollout(client,f.workspaceId,f.groupId,rollout.id));
  const child=(await pool.query("SELECT job_id FROM certops_consumer_deployments WHERE rollout_id=$1 AND binding_id=$2",[rollout.id,f.bindingId])).rows[0];
  await pool.query("UPDATE certops_consumer_deployments SET stage='served_verified',observed_fingerprint_sha256=$2,observed_at=clock_timestamp()-interval '2 hours',observed_valid_to=clock_timestamp()+interval '1 day' WHERE job_id=$1",[child.job_id,f.fingerprint]);
  await pool.query("UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp() WHERE id=$1",[child.job_id]);
  assert.equal((await consumerFailureSummary(f)).get(f.bindingId).failures,1);
  assert.equal((await pool.query("SELECT 1 FROM certops_consumer_verification_outcomes WHERE workspace_id=$1 AND rollout_id=$2",[f.workspaceId,rollout.id])).rowCount,0);
});

test("quota exhaustion preserves durable recovery until quota returns, with one retryable PagerDuty resolve event",async()=>{
  const f=await prepareVerification({alerts:true});await enableFixtureNotificationQueue(f);await verificationTick(f);
  await finishConsumerCycle(f,{[f.bindingId]:"failed"});await startNextConsumerCycle(f);
  await finishConsumerCycle(f,{[f.bindingId]:"failed"});await monitorConsumers(f);
  const incident=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId])).rows[0];
  assert.ok(incident.last_notified_at);
  await pool.query(`INSERT INTO alert_queue(user_id,certops_agent_id,alert_key,threshold_days,due_date,channels,status,metadata)
    SELECT $1,$2,'cert_distribution:quota:' || gen_random_uuid()::text,0,CURRENT_DATE,'[]'::jsonb,'sent','{}'::jsonb
    FROM generate_series(1,20-(SELECT count(*)::int FROM alert_queue WHERE certops_agent_id IN ($2,$3) AND alert_key LIKE 'cert_distribution:%' AND created_at>clock_timestamp()-interval '1 hour'))`,[f.actor,f.consumer,f.issuer]);
  await startNextConsumerCycle(f);await finishConsumerCycle(f);await monitorConsumers(f);
  let resolved=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0];
  assert.ok(resolved.resolved_at);assert.equal(resolved.resolution_delivery_pending,true);
  const key=`cert_distribution:${incident.id}:${resolved.revision}:resolved`;
  assert.equal((await pool.query("SELECT 1 FROM alert_queue WHERE alert_key=$1",[key])).rowCount,0);
  await monitorConsumers(f);assert.equal((await pool.query("SELECT resolution_delivery_pending FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolution_delivery_pending,true);
  await pool.query("UPDATE alert_queue SET created_at=clock_timestamp()-interval '2 hours' WHERE certops_agent_id IN ($1,$2)",[f.consumer,f.issuer]);
  const group=(await pool.query("SELECT * FROM certops_distribution_groups WHERE id=$1",[f.groupId])).rows[0];
  const policy=(await lifecycle.loadPolicy(pool,f.workspaceId,f.groupId)).policy;
  await assert.rejects(()=>operations.transaction(async client=>{
    const failing={query:async(sql,params)=>{const value=await client.query(sql,params);if(sql.includes("INSERT INTO alert_queue"))throw new Error("simulated enqueue transaction failure");return value;}};
    await monitoring.queuePendingResolutions(failing,f.workspaceId,group,policy);
  }),/simulated enqueue transaction failure/);
  assert.equal((await pool.query("SELECT 1 FROM alert_queue WHERE alert_key=$1",[key])).rowCount,0);
  assert.equal((await pool.query("SELECT resolution_delivery_pending FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0].resolution_delivery_pending,true);
  await Promise.all(Array.from({length:5},()=>monitorConsumers(f)));
  const queued=(await pool.query("SELECT * FROM alert_queue WHERE alert_key=$1",[key])).rows;
  assert.equal(queued.length,1);assert.equal(queued[0].status,"pending");
  resolved=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0];
  assert.equal(resolved.resolution_delivery_pending,false);
  const {loadDistributionAlertContext,buildDistributionWebhookPayload}=await import("../../apps/worker/src/shared/distributionAlerts.js");
  const alert={...queued[0],workspace_id:f.workspaceId};assert.equal(await loadDistributionAlertContext(pool,alert),true);
  const payload=buildDistributionWebhookPayload("pagerduty",alert,{routingKey:"synthetic-test-only"});
  assert.equal(payload.event_action,"resolve");assert.equal(payload.dedup_key,`distribution:${incident.id}`);
  const {postJson}=await import("../../apps/worker/src/notify/webhooks.js");
  assert.equal((await postJson("https://events.pagerduty.com/__fail__",payload,"pagerduty")).success,false);
  assert.equal((await postJson("https://events.pagerduty.com/__ok__",payload,"pagerduty")).success,true,"Existing test-mode provider handler accepts retry with the same correlation key");
  await monitorConsumers(f);assert.equal((await pool.query("SELECT 1 FROM alert_queue WHERE alert_key=$1",[key])).rowCount,1);
});

async function resolvedRecoveryFixture({quotaBlocked=false}={}){
  const f=await prepareVerification({alerts:true});await enableFixtureNotificationQueue(f);
  // Link the synthetic publication identity to its real managed source so the
  // ordinary retirement API closes this distribution's management period.
  await pool.query("UPDATE managed_certificates SET fingerprint_sha256=$2,identity_observed_at=clock_timestamp() WHERE workspace_id=$1 AND id=$3",
    [f.workspaceId,f.fingerprint,f.certificateId]);
  await verificationTick(f);
  await finishConsumerCycle(f,{[f.bindingId]:"failed"});await startNextConsumerCycle(f);
  await finishConsumerCycle(f,{[f.bindingId]:"failed"});await monitorConsumers(f);
  const incident=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE workspace_id=$1 AND code='verification_failed' AND resolved_at IS NULL",[f.workspaceId])).rows[0];
  assert.ok(incident.last_notified_at,"The recovery follows an actual queued incident");
  if(quotaBlocked)await pool.query(`INSERT INTO alert_queue(user_id,certops_agent_id,alert_key,threshold_days,due_date,channels,status,metadata)
    SELECT $1,$2,'cert_distribution:quota:' || gen_random_uuid()::text,0,CURRENT_DATE,'[]'::jsonb,'sent','{}'::jsonb
    FROM generate_series(1,20-(SELECT count(*)::int FROM alert_queue WHERE certops_agent_id IN ($2,$3) AND alert_key LIKE 'cert_distribution:%' AND created_at>clock_timestamp()-interval '1 hour'))`,[f.actor,f.consumer,f.issuer]);
  await startNextConsumerCycle(f);await finishConsumerCycle(f);await monitorConsumers(f);
  const resolved=(await pool.query("SELECT * FROM certops_distribution_incidents WHERE id=$1",[incident.id])).rows[0];
  assert.ok(resolved.resolved_at);assert.equal(resolved.resolution_delivery_pending,quotaBlocked);
  return {...f,incident:resolved,recoveryKey:`cert_distribution:${incident.id}:${resolved.revision}:resolved`};
}
async function closeRecoverySource(f,action){
  const identity=require("../../apps/api/services/certops/certificateIdentity");
  if(action==="retire")await identity.retireCertificateIdentity({workspaceId:f.workspaceId,identityId:f.identity,
    expectedFingerprintSha256:f.fingerprint,status:"revoked",reason:"Isolated recovery delivery regression",actorUserId:f.actor});
  else {
    const period=(await pool.query("SELECT management_period_id FROM certops_distribution_groups WHERE workspace_id=$1 AND id=$2",[f.workspaceId,f.groupId])).rows[0];
    await identity.stopManagingSource({workspaceId:f.workspaceId,periodId:period.management_period_id,actorUserId:f.actor});
  }
  assert.ok((await pool.query("SELECT p.ended_at FROM certops_distribution_groups g JOIN certops_management_periods p ON p.workspace_id=g.workspace_id AND p.id=g.management_period_id WHERE g.workspace_id=$1 AND g.id=$2",[f.workspaceId,f.groupId])).rows[0].ended_at);
}
for(const action of ["stop","retire"]){
  test(`${action} after proved recovery cannot strand a quota-delayed resolution`,async()=>{
    const f=await resolvedRecoveryFixture({quotaBlocked:true});await closeRecoverySource(f,action);
    await pool.query("UPDATE alert_queue SET created_at=clock_timestamp()-interval '2 hours' WHERE certops_agent_id IN ($1,$2)",[f.consumer,f.issuer]);
    await pool.query("UPDATE certops_distribution_policies SET next_monitor_at='2000-01-01' WHERE workspace_id=$1 AND group_id=$2",[f.workspaceId,f.groupId]);
    await monitoring.runDistributionMonitoring({dbPool:pool,batchSize:100});
    const queued=(await pool.query("SELECT * FROM alert_queue WHERE alert_key=$1",[f.recoveryKey])).rows;
    assert.equal(queued.length,1,"The normal sweep must drain recovery after management ends");
    assert.equal((await pool.query("SELECT resolution_delivery_pending FROM certops_distribution_incidents WHERE id=$1",[f.incident.id])).rows[0].resolution_delivery_pending,false);
    await Promise.all(Array.from({length:3},()=>monitorConsumers(f)));
    assert.equal((await pool.query("SELECT 1 FROM alert_queue WHERE alert_key=$1",[f.recoveryKey])).rowCount,1);
    assert.equal((await pool.query("SELECT 1 FROM certops_distribution_incidents WHERE workspace_id=$1",[f.workspaceId])).rowCount,1,"Closed management cannot create a new health incident");
  });
  test(`${action} after recovery enqueue preserves worker eligibility and PagerDuty correlation`,async()=>{
    const f=await resolvedRecoveryFixture();
    const queued=(await pool.query("SELECT * FROM alert_queue WHERE alert_key=$1",[f.recoveryKey])).rows[0];assert.ok(queued);
    await closeRecoverySource(f,action);
    const {loadDistributionAlertContext,buildDistributionWebhookPayload}=await import("../../apps/worker/src/shared/distributionAlerts.js");
    const alert={...queued,workspace_id:f.workspaceId};
    assert.equal(await loadDistributionAlertContext(pool,alert),true,"Already proved recovery remains eligible after management ends");
    const payload=buildDistributionWebhookPayload("pagerduty",alert,{routingKey:"synthetic-test-only"});
    assert.equal(payload.event_action,"resolve");assert.equal(payload.dedup_key,`distribution:${f.incident.id}`);
    const {postJson}=await import("../../apps/worker/src/notify/webhooks.js");
    assert.equal((await postJson("https://events.pagerduty.com/__fail__",payload,"pagerduty")).success,false);
    assert.equal((await postJson("https://events.pagerduty.com/__ok__",payload,"pagerduty")).success,true,"The existing test-mode transport retries the same recovery after retirement");
    assert.equal(await loadDistributionAlertContext(pool,{...queued,workspace_id:require("node:crypto").randomUUID()}),false,"A different workspace cannot deliver the recovery");
    const opened=(await pool.query("SELECT * FROM alert_queue WHERE metadata->>'incidentId'=$1 AND metadata->>'transition'='opened'",[f.incident.id])).rows[0];
    assert.ok(opened);assert.equal(await loadDistributionAlertContext(pool,{...opened,workspace_id:f.workspaceId}),false,"Retirement does not replay the old trigger");
  });
}
test("workspace pause preserves committed recovery without authorizing new execution",async()=>{
  const f=await resolvedRecoveryFixture({quotaBlocked:true});
  await pool.query("UPDATE workspaces SET certops_paused=true WHERE id=$1",[f.workspaceId]);
  const jobs=(await pool.query("SELECT count(*)::int AS n FROM certificate_jobs WHERE workspace_id=$1",[f.workspaceId])).rows[0].n;
  await pool.query("UPDATE alert_queue SET created_at=clock_timestamp()-interval '2 hours' WHERE certops_agent_id IN ($1,$2)",[f.consumer,f.issuer]);
  await monitorConsumers(f);
  const queued=(await pool.query("SELECT * FROM alert_queue WHERE alert_key=$1",[f.recoveryKey])).rows[0];assert.ok(queued);
  const {loadDistributionAlertContext}=await import("../../apps/worker/src/shared/distributionAlerts.js");
  assert.equal(await loadDistributionAlertContext(pool,{...queued,workspace_id:f.workspaceId}),true);
  assert.equal((await pool.query("SELECT count(*)::int AS n FROM certificate_jobs WHERE workspace_id=$1",[f.workspaceId])).rows[0].n,jobs);
});
test("disabling incident alerts cancels recovery delivery even after management ends",async()=>{
  const f=await resolvedRecoveryFixture({quotaBlocked:true});
  const saved=await lifecycle.loadPolicy(pool,f.workspaceId,f.groupId),policy=structuredClone(saved.policy);policy.alerts.enabled=false;
  await lifecycle.putPolicy({...f,policy,expectedRevision:saved.revision,actorUserId:f.actor});await closeRecoverySource(f,"stop");
  await pool.query("UPDATE alert_queue SET created_at=clock_timestamp()-interval '2 hours' WHERE certops_agent_id IN ($1,$2)",[f.consumer,f.issuer]);
  await monitorConsumers(f);
  assert.equal((await pool.query("SELECT 1 FROM alert_queue WHERE alert_key=$1",[f.recoveryKey])).rowCount,0);
  const {loadDistributionAlertContext}=await import("../../apps/worker/src/shared/distributionAlerts.js");
  assert.equal(await loadDistributionAlertContext(pool,{workspace_id:f.workspaceId,metadata:{incidentId:f.incident.id,transition:"resolved"}}),false);
});


test("independent manual review is fenced by reviewer and workspace epochs and exact intent", async () => {
  const f = await fixture();
  const group = (await pool.query("SELECT * FROM certops_distribution_groups WHERE id=$1", [f.groupId])).rows[0];
  const review = async () => {
    const job = await operations.requestRollout({ ...f, requiresApproval: true, actorUserId: f.actor });
    assert.equal(job.status, "pending_approval");
    await approve(f, job.id);
    return job.id;
  };
  const check = id => operations.transaction(client =>
    lifecycle.assertAutomaticRolloutAuthorized(client, f.workspaceId, group, id));
  const stale = { code: "CERTOPS_DISTRIBUTION_AUTHORIZATION_STALE" };
  const original = await review();
  await check(original);
  await pool.query("DELETE FROM workspace_memberships WHERE workspace_id=$1 AND user_id=$2", [f.workspaceId, f.approver]);
  await assert.rejects(check(original), stale);
  await pool.query("INSERT INTO workspace_memberships(workspace_id,user_id,role) VALUES($1,$2,'workspace_manager')", [f.workspaceId, f.approver]);
  await assert.rejects(check(original), stale);

  const restored = await review();
  await check(restored);
  for (const paused of [true, false]) {
    await pool.query("UPDATE workspaces SET certops_paused=$2 WHERE id=$1", [f.workspaceId, paused]);
  }
  await assert.rejects(check(restored), stale);

  const current = await review();
  await check(current);
  await pool.query("UPDATE certificate_jobs SET payload=jsonb_set(payload,'{distributionRollout,maxParallel}','2'::jsonb) WHERE id=$1", [current]);
  await assert.rejects(check(current), stale);
  await check(await review());
});

test("degraded optional deployment retries the original job once, with explicit resume and intact proof", async () => {
  const f = await fixture();
  const optionalBindingId = require("node:crypto").randomUUID();
  await operations.putBinding({ ...f, bindingId: optionalBindingId, actorUserId: f.actor,
    binding: { ...f.binding, agentId: f.issuer, deploymentProfileRef: "optional_retry_web", required: false } });
  const parent = await operations.requestRollout({ ...f, maxParallel: 2, requiresApproval: true, actorUserId: f.actor });
  await approve(f, parent.id);
  const rollout = await proveVerification(f, { skipBindingIds: [optionalBindingId] });
  const deployments = async () => (await pool.query(
    "SELECT * FROM certops_consumer_deployments WHERE rollout_id=$1 ORDER BY binding_id", [rollout.id],
  )).rows;
  const before = await deployments();
  const optional = before.find(row => row.binding_id === optionalBindingId);
  const required = before.find(row => row.binding_id === f.bindingId);
  const jobId = optional.job_id;
  await pool.query("UPDATE certificate_jobs SET status='failed',attempt_count=1,completed_at=clock_timestamp() WHERE id=$1", [jobId]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='failed',failure_code='material_optional_probe_failed' WHERE job_id=$1", [jobId]);
  const advance = () => operations.transaction(client => operations.advanceRollout(client, f.workspaceId, f.groupId, rollout.id));
  await advance();
  assert.equal((await verificationRollout(f)).state, "degraded");

  const retry = () => operations.retryDistributionJob({ workspaceId: f.workspaceId, jobId, actorUserId: f.actor });
  const changed = { code: "CERTOPS_MATERIAL_RETRY_AUTHORIZATION_STALE" };
  await pool.query("UPDATE certops_consumer_current_state SET desired_generation=desired_generation+1 WHERE binding_id=$1", [optionalBindingId]);
  await assert.rejects(retry(), changed);
  await pool.query("UPDATE certops_consumer_current_state SET desired_generation=desired_generation-1 WHERE binding_id=$1", [optionalBindingId]);
  const wrongVersion = require("node:crypto").randomUUID();
  await pool.query("UPDATE certificate_jobs SET payload=jsonb_set(payload,'{materialDeployment,materialVersionId}',to_jsonb($2::text)) WHERE id=$1", [jobId, wrongVersion]);
  await assert.rejects(retry(), changed);
  await pool.query("UPDATE certificate_jobs SET payload=jsonb_set(payload,'{materialDeployment,materialVersionId}',to_jsonb($2::text)) WHERE id=$1", [jobId, f.materialVersionId]);
  await pool.query("UPDATE certops_consumer_bindings SET authorization_revision=authorization_revision+1 WHERE id=$1", [optionalBindingId]);
  await assert.rejects(retry(), changed);
  await pool.query("UPDATE certops_consumer_bindings SET authorization_revision=authorization_revision-1 WHERE id=$1", [optionalBindingId]);

  const outcomes = await Promise.allSettled([retry(), retry()]);
  assert.equal(outcomes.filter(result => result.status === "fulfilled").length, 1);
  assert.equal(outcomes.find(result => result.status === "fulfilled").value.jobId, jobId);
  assert.equal((await verificationRollout(f)).state, "paused");
  assert.equal((await advance()).reason, "rollout_inactive");
  assert.deepEqual((await deployments()).find(row => row.binding_id === f.bindingId), required);
  await operations.setRolloutState({ ...f, rolloutId: rollout.id, state: "deploying", actorUserId: f.actor });
  await proveVerification(f, { skipBindingIds: [f.bindingId] });
  assert.equal((await verificationRollout(f)).state, "verified");
  assert.equal((await deployments()).find(row => row.binding_id === optionalBindingId).job_id, jobId);
  assert.deepEqual((await deployments()).find(row => row.binding_id === f.bindingId), required);
});

for (const kind of ["activation", "staging"]) test(`reassignment refuses a terminal ${kind} with unresolved effects`, async () => {
  const f = await fixture();
  if (kind === "staging") {
    await operations.putBinding({ ...f, binding: { ...f.binding, verificationPolicy: "installed" }, actorUserId: f.actor });
    f.binding = { ...f.binding, verificationPolicy: "installed" };
    const policy = { method: "none", disruptive: false, requiresApproval: true, timezone: "UTC", windows: [], blackouts: [], validUntil: null, emergency: null, independentStaging: true };
    await maintenance.putConsumerPolicy({ ...f, policy, expectedAuthorizationRevision: 2, actorUserId: f.actor });
  }
  const parent = await operations.requestRollout({ ...f, actorUserId: f.actor });
  if (parent.status === "pending_approval") {
    await approveJob({ workspaceId: f.workspaceId, jobId: parent.id, approverUserId: f.approver });
    await operations.transaction(client => operations.processDistributionIntent({ client, row: { workspace_id: f.workspaceId, event_type: "distribution_approval_granted" }, payload: { jobId: parent.id } }));
  }
  const rollout = (await pool.query("SELECT id FROM certops_distribution_rollouts WHERE approval_job_id=$1", [parent.id])).rows[0];
  await operations.transaction(client => operations.advanceRollout(client, f.workspaceId, f.groupId, rollout.id));
  const child = (await pool.query("SELECT job_id, staging_job_id FROM certops_consumer_deployments WHERE workspace_id=$1 AND binding_id=$2", [f.workspaceId, f.bindingId])).rows[0];
  const jobId = kind === "staging" ? child.staging_job_id : child.job_id;
  assert.ok(jobId);
  await pool.query("UPDATE certificate_jobs SET status='blocked', needs_operator_reconciliation=true WHERE id=$1", [jobId]);
  await pool.query("UPDATE certops_consumer_deployments SET stage='failed' WHERE workspace_id=$1 AND binding_id=$2", [f.workspaceId, f.bindingId]);
  const replacement = { ...f, binding: { ...f.binding, agentId: f.issuer }, actorUserId: f.actor };
  await assert.rejects(operations.putBinding(replacement), { code: "CERTOPS_CONSUMER_REASSIGNMENT_REQUIRES_RECONCILIATION" });
  assert.equal((await pool.query("SELECT assigned_agent_id FROM certops_consumer_bindings WHERE id=$1", [f.bindingId])).rows[0].assigned_agent_id, f.consumer);
  await pool.query("UPDATE certificate_jobs SET needs_operator_reconciliation=false WHERE id=$1", [jobId]);
  assert.equal((await operations.putBinding(replacement)).assigned_agent_id, f.issuer);
});

test("failed repeat cannot suppress recovery of an accepted distribution incident",async()=>{
  const f=await fixture(),crypto=require("node:crypto");
  const incident=(await pool.query(`INSERT INTO certops_distribution_incidents(workspace_id,group_id,code,dedupe_key,severity) VALUES($1,$2,'consumer_offline',$3,'critical') RETURNING id`,[f.workspaceId,f.groupId,crypto.randomUUID()])).rows[0];
  const hook={kind:'pagerduty',url:'https://events.pagerduty.com/v2/enqueue',routingKey:'a'.repeat(32)};
  await pool.query(`INSERT INTO workspace_settings(workspace_id,webhook_urls) VALUES($1,$2::jsonb) ON CONFLICT(workspace_id) DO UPDATE SET webhook_urls=EXCLUDED.webhook_urls`,[f.workspaceId,JSON.stringify([hook])]);
  await pool.query("UPDATE workspace_settings SET webhooks_alerts_enabled=true WHERE workspace_id=$1",[f.workspaceId]);
  const recoveryPolicy=structuredClone(lifecycle.DEFAULT_POLICY);recoveryPolicy.alerts.enabled=true;
  await lifecycle.putPolicy({...f,policy:recoveryPolicy,expectedRevision:0,actorUserId:f.actor});
  const service=await import('../../apps/worker/src/shared/distributionPagerDuty.js'),calls=[];
  const client=await pool.connect();
  try {
    const args={alert:{workspace_id:f.workspaceId,distributionContext:{incidentId:incident.id}},webhook:hook,payload:{event_action:'trigger'},send:async()=>({success:true})};
    await service.deliverDistributionPagerDutyTrigger(client,args);
    await service.deliverDistributionPagerDutyTrigger(client,{...args,send:async()=>({success:false,error:'http_429'})});
    await pool.query("UPDATE certops_distribution_incidents SET resolved_at=clock_timestamp() WHERE id=$1",[incident.id]);
    await service.reconcileDistributionPagerDuty(client,{send:async(url,payload)=>{calls.push(payload);return {success:true};}});
    assert.equal(calls.length,1);assert.equal(calls[0].event_action,'resolve');assert.equal(calls[0].routing_key,hook.routingKey);
    const row=(await pool.query("SELECT trigger_accepted_at,resolved_at FROM certops_distribution_pagerduty WHERE incident_id=$1",[incident.id])).rows[0];
    assert.ok(row.trigger_accepted_at);assert.ok(row.resolved_at);
  } finally {client.release();}
});
