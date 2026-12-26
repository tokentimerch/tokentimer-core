"use strict";
// Public metadata orchestration. This module has no customer network client.
const crypto = require("node:crypto");
const { pool } = require("../../db/database");
const material = require("./materialDistribution");
const { createCertificateJob, getCertificateJobById, assertSafePublicValue, jobCreationRequestFingerprint } = require("./jobs");
const { SOLO_CONFIRMATION } = require("./jobApprovalAuthority");
const { assertDistributionPolicy: lockWorkspaceForCertOpsSideEffect } = require("./distributionPolicy");

function fail(code, statusCode = 409) { const e = new Error(code); e.code = code; e.statusCode = statusCode; throw e; }
async function transaction(work, dbPool = pool) {
  const client = await dbPool.connect();
  try { await client.query("BEGIN"); const value = await work(client); await client.query("COMMIT"); return value; }
  catch (e) { await client.query("ROLLBACK"); throw e; }
  finally { client.release(); }
}
async function putBinding({ workspaceId, groupId, bindingId = crypto.randomUUID(), binding, actorUserId }) {
  material.validateDistributionContract("consumerBinding", binding);
  groupId = material.normalizeDistributionId(groupId);
  bindingId = material.normalizeDistributionId(bindingId);
  binding = {...binding,agentId:binding.agentId.toLowerCase()};
  return transaction(async (client) => {
    await lockWorkspaceForCertOpsSideEffect({client,workspaceId});
    await material.lockGroup(client, workspaceId, groupId);
    const old = (await client.query(`SELECT * FROM certops_consumer_bindings WHERE workspace_id=$1 AND id=$2 FOR UPDATE`, [workspaceId, bindingId])).rows[0];
    if (old && old.group_id !== groupId) fail("CERTOPS_BINDING_GROUP_IMMUTABLE");
    if (old && old.assigned_agent_id !== binding.agentId) {
      const live = await client.query(`SELECT 1 FROM certops_consumer_deployments d
        LEFT JOIN certificate_jobs j ON j.workspace_id=d.workspace_id AND (j.id=d.job_id OR j.id=d.staging_job_id)
        WHERE d.workspace_id=$1 AND d.binding_id=$2
          AND (j.status IN ('claimed','running') OR j.needs_operator_reconciliation IS TRUE OR d.stage='orphaned_unknown_effect'
            OR (j.status='orphaned_unknown_effect' AND NOT (
              d.stage='failed' AND d.connector IS NOT DISTINCT FROM 'windows-material-store-only-v1'
              AND j.needs_operator_reconciliation IS FALSE AND j.result_metadata->>'reconciliationJobId' IS NOT NULL
              AND j.result_metadata->>'reconciliationProofKind' IS NOT DISTINCT FROM 'absent'))) LIMIT 1`, [workspaceId, bindingId]);
      if (live.rowCount) fail("CERTOPS_CONSUMER_REASSIGNMENT_REQUIRES_RECONCILIATION");
    }
    const storeOnly = binding.connector === "windows-material-store-only-v1";
    const agent = (await client.query("SELECT platform,declared_capabilities,capabilities_updated_at FROM certops_agents WHERE workspace_id=$1 AND id=$2", [workspaceId,binding.agentId])).rows[0];
    if (storeOnly && (agent?.platform !== "win32" || binding.verificationPolicy !== "installed" ||
      !require("./agentJobEligibility").hasFreshCapability({declaredCapabilities:agent.declared_capabilities,capabilitiesUpdatedAt:agent.capabilities_updated_at,capability:"windows-material-store-only-v1"})))
      fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH",422);
    if (!storeOnly && binding.verificationPolicy === "installed" && agent?.platform === "win32") fail("CERTOPS_DEPLOYMENT_ASSURANCE_MISMATCH",422);
    if (storeOnly) {
      const policy = (await client.query("SELECT policy FROM certops_consumer_lifecycle WHERE workspace_id=$1 AND binding_id=$2", [workspaceId,bindingId])).rows[0]?.policy;
      if (policy?.independentStaging === true) fail("CERTOPS_DEPLOYMENT_STAGING_UNSUPPORTED",422);
      if (!require("./distributionMaintenance").supportedActivation(policy,binding.verificationPolicy,agent.platform,binding.connector))
        fail("CERTOPS_ACTIVATION_CONNECTOR_UNSUPPORTED",422);
    }
    // Compare validated typed values while holding the group and binding locks.
    // An identical PUT must preserve approvals, proofs and local authorization.
    const authorization = { assigned_agent_id: binding.agentId, deployment_profile_ref: binding.deploymentProfileRef,
      profile_revision: binding.profileRevision, required: binding.required, wave: binding.wave,
      verification_policy: binding.verificationPolicy, connector: binding.connector || null, freshness_seconds: binding.freshnessSeconds, state: binding.state };
    if (old && Object.entries(authorization).every(([key,value]) => old[key] === value)) return old;
    if (old) {
      const unresolved = await client.query(`SELECT 1 FROM certops_consumer_deployments d
        JOIN certificate_jobs j ON j.workspace_id=d.workspace_id AND (j.id=d.job_id OR j.id=d.staging_job_id)
        WHERE d.workspace_id=$1 AND d.binding_id=$2 AND
          (j.needs_operator_reconciliation IS TRUE OR (j.status IN ('claimed','running')
            AND j.payload->'materialDeployment'->>'verificationOnly' IS DISTINCT FROM 'true'))
        LIMIT 1`, [workspaceId,bindingId]);
      if (unresolved.rowCount) fail("CERTOPS_CONSUMER_CHANGE_REQUIRES_RECONCILIATION");
    }
    let row;
    try { row = (await client.query(`INSERT INTO certops_consumer_bindings(id,workspace_id,group_id,assigned_agent_id,deployment_profile_ref,
      profile_revision,required,wave,verification_policy,freshness_seconds,state,connector)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
      ON CONFLICT(id) DO UPDATE SET assigned_agent_id=EXCLUDED.assigned_agent_id,
      deployment_profile_ref=EXCLUDED.deployment_profile_ref,profile_revision=EXCLUDED.profile_revision,
      required=EXCLUDED.required,wave=EXCLUDED.wave,verification_policy=EXCLUDED.verification_policy,
      freshness_seconds=EXCLUDED.freshness_seconds,state=EXCLUDED.state,connector=EXCLUDED.connector,
      authorization_revision=certops_consumer_bindings.authorization_revision+1
      WHERE certops_consumer_bindings.workspace_id=EXCLUDED.workspace_id RETURNING *`,
    [bindingId,workspaceId,groupId,binding.agentId,binding.deploymentProfileRef,binding.profileRevision,
      binding.required,binding.wave,binding.verificationPolicy,binding.freshnessSeconds,binding.state,binding.connector || null])).rows[0];
    } catch (error) {
      // The profile reservation survives removal; do not replace its history.
      if (error.code === "23505" && error.constraint === "certops_consumer_bindings_workspace_id_assigned_agent_id_de_key") {
        const conflict = new Error("This agent and local deployment profile already belong to a binding, including a disabled binding. Edit that binding or choose a distinct local deployment profile.");
        conflict.code = "CERTOPS_BINDING_PROFILE_IN_USE";
        conflict.status = conflict.statusCode = 409;
        throw conflict;
      }
      throw error;
    }
    if (!row) fail("CERTOPS_BINDING_NOT_FOUND",404);
    await require("../audit").writeAudit({ client, actorUserId, workspaceId, action: "CERTOPS_CONSUMER_BINDING_CHANGED",
      targetType: "certops_consumer_binding", targetId: bindingId, metadata: { bindingId, groupId, authorizationRevision: row.authorization_revision } });
    return row;
  });
}
async function requestRollout({ workspaceId, groupId, materialVersionId, maxParallel = 1, verificationOnly = false, requiresApproval = false, soloConfirm = false, expectedBindings, actorUserId, idempotencyKey, client: transactionClient, dbPool = pool }) {
  workspaceId = material.normalizeDistributionId(workspaceId);
  groupId = material.normalizeDistributionId(groupId);
  materialVersionId = material.normalizeDistributionId(materialVersionId);
  if (typeof requiresApproval !== "boolean") fail("CERTOPS_JOB_INVALID",422);
  if (idempotencyKey !== undefined && idempotencyKey !== null) {
    if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length > 128) fail("CERTOPS_JOB_INVALID",422);
    idempotencyKey = idempotencyKey.trim() || null;
    if (idempotencyKey) assertSafePublicValue(idempotencyKey);
  }
  const requestHash = rolloutRequestHash({groupId,materialVersionId,maxParallel,verificationOnly,requiresApproval,soloConfirm,actorUserId});
  const work = async (client) => {
    await lockWorkspaceForCertOpsSideEffect({client,workspaceId});
    if (idempotencyKey) {
      // Serialize even an initially absent key, across groups in this tenant.
      // Resolve before checking mutable membership, generation or validity.
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",[JSON.stringify([workspaceId,idempotencyKey])]);
      const existing = (await client.query(`SELECT id,payload,requested_by_user_id,distribution_request_hash
        FROM certificate_jobs WHERE workspace_id=$1 AND idempotency_key=$2`,[workspaceId,idempotencyKey])).rows[0];
      if (existing) {
        const prior=existing.payload?.distributionRollout;
        const priorHash=existing.distribution_request_hash || (prior && rolloutRequestHash({...prior,actorUserId:existing.requested_by_user_id}));
        if (!prior || priorHash !== requestHash) fail("CERTOPS_JOB_IDEMPOTENCY_CONFLICT");
        return getCertificateJobById({client,workspaceId,jobId:existing.id});
      }
    }
    const { group, intent, bindings } = await material.buildRolloutIntent({ client, workspaceId, groupId, materialVersionId, maxParallel, verificationOnly });
    if (soloConfirm) require("./jobApprovalAuthority").assertReviewedDistributionBindings(expectedBindings, bindings);
    const job = await createCertificateJob({ client, workspaceId, operation: "noop", source: "control-plane",
      subjectType: "managed_certificate", subjectId: group.managed_certificate_id,
      assignedAgentId: group.issuer_agent_id, requestedByUserId: actorUserId,
      requiresApproval:requiresApproval || soloConfirm || (!verificationOnly && (group.latest_material_version_id && materialVersionId!==group.latest_material_version_id || intent.bindings.some(b=>b.activationPolicy?.requiresApproval || b.activationPolicy?.disruptive))),
      idempotencyKey, payload: { distributionRollout: intent } });
    await client.query("UPDATE certificate_jobs SET distribution_request_hash=$3 WHERE workspace_id=$1 AND id=$2",[workspaceId,job.id,requestHash]);
    if (job.status === "pending") {
      // With approval off, authorize and freeze the exact intent in this same
      // transaction. Do not invent a human decision or an approval ledger row.
      await material.createRolloutSnapshot({ client, workspaceId, groupId,
        materialVersionId, maxParallel, verificationOnly, approvalJobId: job.id,
        approvedIntentHash: material.hashIntent(intent), approvalRequired: false });
      await client.query("UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp(),updated_at=clock_timestamp() WHERE workspace_id=$1 AND id=$2 AND status='pending'",[workspaceId,job.id]);
      return getCertificateJobById({ client, workspaceId, jobId: job.id });
    }
    const confirmed = await require("./jobApprovals").confirmNewJob({ client, job, soloConfirm, actorUserId });
    await require("./distributionLifecycle").notifyApproval(client,workspaceId,confirmed);
    return confirmed;
  };
  return transactionClient ? work(transactionClient) : transaction(work, dbPool);
}
function rolloutRequestHash({groupId,materialVersionId,maxParallel=1,verificationOnly=false,requiresApproval=false,soloConfirm=false,actorUserId}) {
  // Keep the legacy/default request hash stable across the upgrade.
  return material.hashIntent({groupId:groupId.toLowerCase(),materialVersionId:materialVersionId.toLowerCase(),maxParallel,verificationOnly,...(requiresApproval?{requiresApproval:true}:{}),...(soloConfirm?{soloConfirm:true}:{}),actorUserId:actorUserId==null?null:String(actorUserId)});
}
async function setRolloutState({ workspaceId, groupId, rolloutId, state, actorUserId }) {
  if (!["paused","deploying","retired"].includes(state)) fail("CERTOPS_ROLLOUT_STATE_INVALID",422);
  groupId = material.normalizeDistributionId(groupId);
  rolloutId = material.normalizeDistributionId(rolloutId);
  return transaction(async (client) => {
    if(state==="deploying")await lockWorkspaceForCertOpsSideEffect({client,workspaceId});
    // Containment must remain possible after a source is disabled or retired.
    // Only resuming can enqueue execution and requires current admission.
    const group = await material.lockGroup(client,workspaceId,groupId,{allowInactive:state!=="deploying"});
    if (state === "deploying") {
      const existing = (await client.query(`SELECT approval_job_id FROM certops_distribution_rollouts
        WHERE workspace_id=$1 AND group_id=$2 AND id=$3 AND state<>'retired' FOR UPDATE`,
      [workspaceId,groupId,rolloutId])).rows[0];
      if (!existing) fail("CERTOPS_ROLLOUT_NOT_FOUND",404);
      await require("./distributionLifecycle").assertAutomaticRolloutAuthorized(client,workspaceId,group,existing.approval_job_id);
    }
    const row = (await client.query(`UPDATE certops_distribution_rollouts SET state=$4
      WHERE workspace_id=$1 AND group_id=$2 AND id=$3 AND state<>'retired' RETURNING *`, [workspaceId,groupId,rolloutId,state])).rows[0];
    if (!row) fail("CERTOPS_ROLLOUT_NOT_FOUND",404);
    if (state === "deploying") await material.enqueueDistributionEvent(client,workspaceId,"distribution_rollout_requested",`${rolloutId}:resume:${crypto.randomUUID()}`,{ groupId,rolloutId });
    await require("../audit").writeAudit({ client,actorUserId,workspaceId,action:"CERTOPS_ROLLOUT_STATE_CHANGED",
      targetType:"certops_distribution_rollout",targetId:rolloutId,metadata:{ groupId, rolloutId, materialVersionId: row.material_version_id, state } });
    return row;
  });
}
async function advanceRollout(client, workspaceId, groupId, rolloutId) {
  await lockWorkspaceForCertOpsSideEffect({client,workspaceId});
  // Read inactive groups under the same locks solely to retire stale work.
  // Admission/dispatch continue to require an active group and valid version.
  const group = await material.lockGroup(client,workspaceId,groupId,{allowInactive:true});
  const rollout = (await client.query(`SELECT r.*,v.provider_version,v.provider_version_ref,v.fingerprint_sha256,v.valid_to FROM certops_distribution_rollouts r
    JOIN certops_material_versions v ON v.workspace_id=r.workspace_id AND v.id=r.material_version_id
    WHERE r.workspace_id=$1 AND r.group_id=$2 AND r.id=$3 FOR UPDATE OF r`,[workspaceId,groupId,rolloutId])).rows[0];
  if (!rollout || ["retired","installed","verified"].includes(rollout.state) ||
    rollout.verification_only && rollout.state==="degraded") return { queued: false,reason:"rollout_inactive" };
  let stale = group.state !== "active" || !!group.ended_at || Number(group.generation)!==Number(rollout.generation);
  if (!stale) {
    try { await material.assertDeployableVersion(client,workspaceId,groupId,rollout.material_version_id); }
    catch (error) {
      if (error.code !== "CERTOPS_ROLLOUT_VERSION_INVALID") throw error;
      stale = true;
    }
  }
  if (stale) {
    await client.query(`UPDATE certops_distribution_rollouts SET state='retired' WHERE workspace_id=$1 AND id=$2`,[workspaceId,rolloutId]);
    return { queued:false,reason:"rollout_superseded" };
  }
  try {
    await require("./distributionLifecycle").assertAutomaticRolloutAuthorized(client,workspaceId,group,rollout.approval_job_id);
  } catch (error) {
    if (!["CERTOPS_DISTRIBUTION_AUTHORIZATION_STALE", "CERTOPS_DISTRIBUTION_POLICY_STALE"].includes(error.code)) throw error;
    await client.query("UPDATE certops_distribution_rollouts SET state='paused' WHERE workspace_id=$1 AND id=$2",[workspaceId,rolloutId]);
    return { queued:false,reason:"rollout_authorization_stale" };
  }
  if (rollout.state === "paused") return {queued:false,reason:"rollout_inactive"};
  const rows = (await client.query(`SELECT d.*,j.status AS job_status,j.needs_operator_reconciliation,
    j.payload->'materialDeployment'->>'verificationOnly' AS job_verification_only,
    b.state AS binding_state,b.authorization_revision AS current_revision,a.platform AS agent_platform
    FROM certops_consumer_deployments d LEFT JOIN certificate_jobs j ON j.workspace_id=d.workspace_id AND j.id=COALESCE(d.job_id,d.staging_job_id)
    JOIN certops_consumer_bindings b ON b.workspace_id=d.workspace_id AND b.id=d.binding_id
    JOIN certops_agents a ON a.workspace_id=d.workspace_id AND a.id=d.assigned_agent_id
    WHERE d.workspace_id=$1 AND d.rollout_id=$2 ORDER BY d.wave,d.binding_id FOR UPDATE OF d`,[workspaceId,rolloutId])).rows;
  const done = (d) => d.verification_policy === "installed" ? d.stage === "installed"
    : d.stage === "trust_validated" || d.stage === "served_verified" && d.verification_policy === "served";
  const failed = (d) => ["failed","blocked","cancelled","rejected","orphaned_unknown_effect"].includes(d.job_status) || d.binding_state !== "active" || d.current_revision !== d.authorization_revision;
  const now=Date.now();
  if (rows.some((d)=>d.required && failed(d))) {
    // A scheduler-owned read-only cycle may finish unsuccessfully, rather than
    // becoming a resumable deployment. Never infer this from a paused rollout:
    // an operator pause (including an older ambiguous pause) remains a fence.
    const recurring = rollout.verification_only && (await client.query(`SELECT 1
      FROM certops_distribution_schedules s JOIN certificate_jobs j ON j.workspace_id=s.workspace_id AND j.id=s.last_job_id
      WHERE s.workspace_id=$1 AND s.group_id=$2 AND s.last_job_id=$3
        AND j.idempotency_key='verification:' || s.group_id::text || ':' || s.sequence::text
        AND j.payload->'distributionRollout'->>'verificationOnly'='true'`,
    [workspaceId,groupId,rollout.approval_job_id])).rowCount;
    const safe = recurring && rows.every(d=>d.binding_state==="active" && d.current_revision===d.authorization_revision &&
      d.stage!=="orphaned_unknown_effect" && !d.needs_operator_reconciliation && (!d.job_id ||
        d.job_verification_only==="true" && ["pending_approval","pending","claimed","running","succeeded","failed","blocked"].includes(d.job_status)));
    if(safe){
      // Already-created children must settle. Do not start more waves or
      // supersede a live claim merely because a different consumer failed.
      if(rows.some(d=>d.job_id && ["pending_approval","pending","claimed","running"].includes(d.job_status)))
        return {deferred:true,retryInMs:15000,reason:"waiting_for_verification_children"};
      await client.query(`UPDATE certops_distribution_rollouts SET state='degraded' WHERE workspace_id=$1 AND id=$2`,[workspaceId,rolloutId]);
      await require("../audit").writeAudit({client,workspaceId,action:"CERTOPS_RECURRING_VERIFICATION_FAILED",
        targetType:"certops_distribution_rollout",targetId:rolloutId,
        metadata:{groupId,rolloutId,jobId:rollout.approval_job_id}});
      return {queued:false,reason:"recurring_verification_failed"};
    }
    await client.query(`UPDATE certops_distribution_rollouts SET state='paused' WHERE workspace_id=$1 AND id=$2`,[workspaceId,rolloutId]);
    return { queued:false,reason:"required_consumer_failed" };
  }
  if(rows.some(d=>done(d) && !failed(d) && (!d.observed_at || !d.observed_valid_to ||
    now-new Date(d.observed_at).getTime()>=d.freshness_seconds*1000 || new Date(d.observed_at).getTime()>now+30000 ||
    new Date(d.observed_valid_to).getTime()<=now))){
    await client.query(`UPDATE certops_distribution_rollouts SET state='paused' WHERE workspace_id=$1 AND id=$2`,[workspaceId,rolloutId]);
    return {queued:false,reason:"consumer_verification_stale"};
  }
  const outstanding = rows.filter((d)=>!done(d) && !failed(d));
  if (!outstanding.length) {
    // Historical verification cannot authorize a changed or inactive binding.
    // Keep its receipt, but report optional failures as degraded.
    const complete = rows.length > 0 && rows.every((d)=>done(d) && !failed(d));
    const state = !complete ? "degraded" : rows.some(d=>d.verification_policy==="installed") ? "installed" : "verified";
    await client.query(`UPDATE certops_distribution_rollouts SET state=$3 WHERE workspace_id=$1 AND id=$2`,[workspaceId,rolloutId,state]);
    return { queued:true,reason:"rollout_completed" };
  }
  const wave = Math.min(...outstanding.map((d)=>d.wave));
  const active = outstanding.filter((d)=>d.job_id || d.staging_job_id && !d.staging_receipt).length;
  let capacity = Math.max(0,rollout.max_parallel-active);
  for (const d of outstanding.filter((d)=>d.wave===wave && !d.job_id)) {
    const preparationOnly = !rollout.verification_only && d.activation_policy?.independentStaging === true && !d.staging_receipt;
    if (preparationOnly && d.staging_job_id) continue;
    if(!rollout.verification_only && d.activation_policy) {
      const maintenance=require("./distributionMaintenance");
      if(!maintenance.supportedActivation(d.activation_policy,d.verification_policy,d.agent_platform || "linux",d.connector))continue;
      if(d.activation_policy.validUntil && Date.parse(d.activation_policy.validUntil) <= now)continue;
      if(!preparationOnly && !maintenance.activationDecision(d.activation_policy).allowed)continue;
    }
    if (!capacity--) break;
    const job = await createCertificateJob({ client, workspaceId, operation:"deploy-from-store",source:"control-plane",
      subjectType:"managed_certificate",subjectId:group.managed_certificate_id,assignedAgentId:d.assigned_agent_id,
      idempotencyKey:`distribution:${rolloutId}:${d.binding_id}${preparationOnly ? ":stage" : ""}`,payload:{ keyMode:"vault-managed",
        target:{ type:"endpoint",reference:d.binding_id },materialDeployment:{ bindingId:d.binding_id,
          rolloutId,groupId,materialVersionId:rollout.material_version_id,materialStoreRef:group.material_store_ref,
          providerVersion:rollout.provider_version_ref ?? rollout.provider_version,
          ...(group.material_store_provider && group.material_store_provider !== "vault-kv2" ? {provider:group.material_store_provider} : {}),
          fingerprintSha256:rollout.fingerprint_sha256,generation:Number(rollout.generation),
          deploymentProfileRef:d.deployment_profile_ref,profileRevision:d.profile_revision,
          authorizationRevision:d.authorization_revision,verificationPolicy:d.verification_policy,
          ...(d.connector ? {connector:d.connector} : {}),
          ...(d.activation_policy?{activationPolicy:d.activation_policy}:{}),
          ...(preparationOnly?{preparationOnly:true}:{}),
          ...(rollout.verification_only?{verificationOnly:true}:{}) } } });
    if (preparationOnly) await client.query(`UPDATE certops_consumer_deployments SET staging_job_id=$4 WHERE workspace_id=$1 AND rollout_id=$2 AND binding_id=$3 AND staging_job_id IS NULL`,[workspaceId,rolloutId,d.binding_id,job.id]);
    else await client.query(`UPDATE certops_consumer_deployments SET job_id=$4 WHERE workspace_id=$1 AND rollout_id=$2 AND binding_id=$3 AND job_id IS NULL`,[workspaceId,rolloutId,d.binding_id,job.id]);
  }
  await client.query(`UPDATE certops_distribution_rollouts SET state='deploying' WHERE workspace_id=$1 AND id=$2`,[workspaceId,rolloutId]);
  return { deferred:true,retryInMs:15000,reason:"waiting_for_consumers" };
}

async function handleDistributionIntent({ dbPool = pool, row, claimId, payload }) {
  return transaction(async (client) => {
    const owner = await client.query(`SELECT id FROM certops_outbox WHERE id=$1 AND claim_id=$2 AND claimed_until>clock_timestamp() FOR UPDATE`,[row.id,claimId]);
    if (!owner.rowCount) return { queued:false,reason:"outbox_claim_lost" };
    return processDistributionIntent({client,row,payload});
  },dbPool);
}

// Variant workers may hold the outbox row in their caller-owned transaction.
// Keep expansion and its acknowledgement atomic on that same connection.
async function processDistributionIntent({client,row,payload}) {
    if (row.event_type === "material_published") {
      return require("./distributionLifecycle").onMaterialPublished({client,workspaceId:row.workspace_id,payload});
    }
    if (row.event_type === "distribution_approval_granted") {
      await lockWorkspaceForCertOpsSideEffect({client,workspaceId:row.workspace_id});
      const job = (await client.query(`SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND id=$2 FOR UPDATE`,[row.workspace_id,payload.jobId])).rows[0];
      if (job?.payload?.distributionPolicyApproval) return require("./distributionLifecycle").acceptPolicyApproval({client,workspaceId:row.workspace_id,job});
      if (!job?.payload?.distributionRollout || !["pending","succeeded"].includes(job.status)) return { queued:false,reason:"approval_no_longer_active" };
      const intent=job.payload.distributionRollout;
      try {
        await material.createRolloutSnapshot({ client,workspaceId:row.workspace_id,groupId:intent.groupId,
          materialVersionId:intent.materialVersionId,maxParallel:intent.maxParallel,verificationOnly:intent.verificationOnly,approvalJobId:job.id,approvedIntentHash:material.hashIntent(intent) });
      } catch (error) {
        // These logical precondition failures occur before snapshot writes.
        // A fresh request/approval is required; never rewrite the frozen intent
        // or retry it against changed membership, validity or generation.
        if (job.status !== "pending" || !["CERTOPS_ROLLOUT_APPROVAL_MISMATCH","CERTOPS_ROLLOUT_VERSION_INVALID",
          "CERTOPS_ROLLOUT_POLICY_INVALID","CERTOPS_DISTRIBUTION_INACTIVE","CERTOPS_DISTRIBUTION_AUTHORIZATION_STALE",
          "CERTOPS_DISTRIBUTION_POLICY_STALE","CERTOPS_ROLLOUT_REQUIRES_RECONCILIATION"].includes(error.code)) throw error;
        await client.query(`UPDATE certificate_jobs SET status='failed',error_code='CERTOPS_ROLLOUT_APPROVAL_STALE',
          error_message='Rollout authorization changed; request a new rollout approval',completed_at=clock_timestamp(),updated_at=clock_timestamp(),
          approved_by_user_id=NULL,approved_at=NULL,approved_payload_hash=NULL,approved_canonical_intent_hash=NULL,approval_authority=NULL
          WHERE workspace_id=$1 AND id=$2`,[row.workspace_id,job.id]);
        await client.query(`INSERT INTO certops_job_approvals(workspace_id,job_id,decision,payload_hash,reason)
          VALUES($1,$2,'invalidated',$3,$4)`,[row.workspace_id,job.id,job.approved_payload_hash,error.code]);
        await require("./jobs").appendCertificateJobLog({client,workspaceId:row.workspace_id,jobId:job.id,
          eventType:"approval.invalidated",status:"failed",message:"Rollout approval is stale; request a new rollout",
          metadata:{reason:error.code}});
        return {queued:false,reason:"rollout_approval_stale"};
      }
      await client.query(`UPDATE certificate_jobs SET status='succeeded',completed_at=clock_timestamp(),updated_at=clock_timestamp() WHERE workspace_id=$1 AND id=$2 AND status='pending'`,[row.workspace_id,job.id]);
      return { queued:true,reason:"approved_rollout_created" };
    }
    return advanceRollout(client,row.workspace_id,payload.groupId,payload.rolloutId);

}

async function retryDistributionJob({ workspaceId,jobId,actorUserId }) {
  jobId = material.normalizeDistributionId(jobId);
  return transaction(async(client)=>{
    await lockWorkspaceForCertOpsSideEffect({client,workspaceId});
    const job=(await client.query(`SELECT * FROM certificate_jobs WHERE workspace_id=$1 AND id=$2 FOR UPDATE`,[workspaceId,jobId])).rows[0];
    if(!job || !(job.payload?.publication || job.payload?.materialDeployment || job.payload?.materialCleanup))fail("CERTOPS_MATERIAL_JOB_NOT_FOUND",404);
    const intent=job.payload.publication||job.payload.materialDeployment||job.payload.materialCleanup;
    const group=await material.lockGroup(client,workspaceId,intent.groupId);
    if(!["failed","blocked","orphaned_unknown_effect"].includes(job.status) || job.attempt_count>=3)fail("CERTOPS_MATERIAL_RETRY_UNAVAILABLE");
    let degradedRolloutId=null;
    let rolloutHasSoloApproval = false;
    let retainsSoloApproval = false;
    if(job.payload.materialDeployment){
      const current=(await client.query(`SELECT d.stage,d.authorization_revision,b.authorization_revision AS current_revision,
        d.assigned_agent_id,b.assigned_agent_id AS current_agent,b.state AS binding_state,r.generation,r.material_version_id,
        r.id AS rollout_id,r.state AS rollout_state,r.verification_only,r.approval_job_id,s.desired_generation,s.desired_material_version_id
        FROM certops_consumer_deployments d JOIN certops_consumer_bindings b ON b.workspace_id=d.workspace_id AND b.id=d.binding_id
        JOIN certops_distribution_rollouts r ON r.workspace_id=d.workspace_id AND r.id=d.rollout_id
        JOIN certops_consumer_current_state s ON s.workspace_id=d.workspace_id AND s.binding_id=d.binding_id
        WHERE d.workspace_id=$1 AND (d.job_id=$2 OR d.staging_job_id=$2) FOR SHARE OF d,b,r,s`,[workspaceId,jobId])).rows[0];
      const degradedDeployment=current?.rollout_state==="degraded" && current.verification_only===false;
      if(!current || current.binding_state!=="active" || current.current_revision!==current.authorization_revision ||
        current.assigned_agent_id!==current.current_agent || current.assigned_agent_id!==job.assigned_agent_id ||
        (!["pending","deploying","paused"].includes(current.rollout_state) && !degradedDeployment) || Number(current.generation)!==Number(group.generation) ||
        Number(current.generation)!==Number(current.desired_generation) || current.material_version_id!==intent.materialVersionId ||
        current.desired_material_version_id!==intent.materialVersionId)fail("CERTOPS_MATERIAL_RETRY_AUTHORIZATION_STALE");
      await material.assertDeployableVersion(client,workspaceId,intent.groupId,intent.materialVersionId);
      const rolloutAuthority = await require("./distributionLifecycle").assertAutomaticRolloutAuthorized(client,workspaceId,group,current.approval_job_id);
      rolloutHasSoloApproval = rolloutAuthority === SOLO_CONFIRMATION;
      if (rolloutHasSoloApproval && !job.approved_payload_hash &&
          job.status !== "orphaned_unknown_effect" && !job.needs_operator_reconciliation &&
          current.stage !== "orphaned_unknown_effect" && job.source === "control-plane" &&
          !job.requested_by_user_id && !job.requested_by_api_token_id && !job.requested_by_connection_id &&
          job.creation_request_hash === jobCreationRequestFingerprint({
            status: "pending", operation: job.operation, source: job.source, mode: job.mode,
            subjectType: job.subject_type, subjectId: job.subject_id, payload: job.payload,
          })) {
        // Only resume the original job that entered the queue under the exact
        // parent. An individually held job has a different creation digest.
        const exact = await material.resolveDistributionJobDefaults({
          client, workspaceId, operation: job.operation, subjectId: job.subject_id,
          payload: job.payload, assignedAgentId: job.assigned_agent_id, jobId, forRetry: true,
        });
        retainsSoloApproval = exact.rolloutApprovalAuthority === SOLO_CONFIRMATION;
      }
      if(degradedDeployment)degradedRolloutId=current.rollout_id;
    }else if(job.payload.materialCleanup){
      await require("./materialCleanup").resolveCleanupDefaults({client,workspaceId,operation:job.operation,subjectId:job.subject_id,payload:job.payload,assignedAgentId:job.assigned_agent_id,jobId:job.id});
    }else{
      await material.resolveDistributionJobDefaults({client,workspaceId,operation:job.operation,subjectId:job.subject_id,
        assignedAgentId:job.assigned_agent_id,payload:job.payload,jobId:job.id});
    }
    if(job.approved_payload_hash && require("./jobApprovals").computeJobPayloadApprovalHash(job.payload)!==job.approved_payload_hash)fail("CERTOPS_MATERIAL_RETRY_AUTHORIZATION_STALE");
    // An optional failure may have completed the rollout as degraded. Keep the
    // retry fenced until explicit resume, just like recovery of a required
    // failure. Do not reopen scheduler-owned verification cycles or alter proof.
    if(degradedRolloutId)await client.query(`UPDATE certops_distribution_rollouts SET state='paused'
      WHERE workspace_id=$1 AND id=$2 AND state='degraded' AND verification_only=false`,[workspaceId,degradedRolloutId]);
    // The payload/version/approval/consumer membership remain unchanged.
    // An uncertain local deployment still needs read-only reconciliation.
    const workspace=(await client.query(`SELECT certops_require_approval_always FROM workspaces WHERE id=$1 FOR SHARE`,[workspaceId])).rows[0];
    const needsReview = (workspace.certops_require_approval_always || rolloutHasSoloApproval) &&
      !job.approved_payload_hash && !retainsSoloApproval;
    const status = needsReview ? "pending_approval" : "pending";
    await client.query(`UPDATE certificate_jobs SET status=$3,claim_id=NULL,claimed_by_agent_id=NULL,lease_expires_at=NULL,
      lease_renewed_at=NULL,completed_at=NULL,started_at=NULL,next_attempt_at=NULL,error_code=NULL,error_message=NULL,updated_at=clock_timestamp()
      WHERE workspace_id=$1 AND id=$2`,[workspaceId,jobId,status]);
    if(job.payload.materialDeployment)await client.query(`UPDATE certops_consumer_deployments SET stage='pending',failure_code=NULL
      WHERE workspace_id=$1 AND (job_id=$2 OR staging_job_id=$2) AND stage<>'orphaned_unknown_effect'`,[workspaceId,jobId]);
    await require("../audit").writeAudit({client,workspaceId,actorUserId,action:"CERTOPS_MATERIAL_JOB_RETRY_REQUESTED",targetType:"certificate_job",targetId:jobId,metadata:{jobId, materialVersionId:intent.materialVersionId, previousStatus:job.status, status}});
    return {jobId,status,materialVersionId:intent.materialVersionId};
  });
}

module.exports={ transaction,putBinding,requestRollout,setRolloutState,advanceRollout,handleDistributionIntent,processDistributionIntent,retryDistributionJob };
