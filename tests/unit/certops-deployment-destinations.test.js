"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { createCertificateJob } = require("../../apps/api/services/certops/jobs");
const { ingestResult } = require("../../apps/api/services/certops/agentDispatch");
const { EXECUTE, VALIDATE, OBSERVE, assertDestinationObservationSource, prepareDestinationJob, assertDestinationExecutionSource,
  assertDestinationOperationLease, reserveDestinationOperation, persistSignedDestinationDispatch,
  checkDestinationResult, loadDestinationValidation } =
  require("../../apps/api/services/certops/deploymentDestinations");
const { hashDeploymentDestinationValidation, hasMatchingDeploymentDestinationOperation,
  createDeploymentDestinationExecutionIntent, bindDeploymentDestinationExecutionReceipt,
  createDeploymentDestinationOperation, hashDeploymentDestinationObservation } = require("../../packages/contracts/certops/deployment-destination.cjs");
const { canonicalizeJobPayload } = require("../../packages/contracts/certops/canonical-json.cjs");

const workspaceId = "00000000-0000-4000-8000-000000000001";
const assignedAgentId = "00000000-0000-4000-8000-000000000002";
const validationJobId = "00000000-0000-4000-8000-000000000003";
const requesterId = "00000000-0000-4000-8000-000000000004";
const executeJobId = "00000000-0000-4000-8000-000000000005";
const wireAgentId = "agent.portal-42";
const scope = {
  version: 1, zoneRef: "zone-1", destinationKind: "test-appliance", destinationRef: "portal-1",
  materialRef: "certificate-local", materialRevision: "revision-2", fingerprintSha256: "a".repeat(64),
};
const validation = {
  configurationSha256: "a".repeat(64), trustSha256: "b".repeat(64), observedStateSha256: "c".repeat(64),
  planSha256: "d".repeat(64), affectedServiceRefs: ["admin-portal"], permittedEffects: ["replace-cert"],
  mutationDomainSha256: "e".repeat(64),
};
const unavailable = { code: "CERTOPS_DESTINATION_VALIDATION_UNAVAILABLE" };
const digest = (value) => createHash("sha256").update(canonicalizeJobPayload(value)).digest("hex");

function fixtures({ includeMutationDomain = true } = {}) {
  const claimId = "validation-claim-1";
  const observed = { ...validation };
  if (!includeMutationDomain) delete observed.mutationDomainSha256;
  const receipt = {
    version: 1, validation: observed,
    bindingSha256: hashDeploymentDestinationValidation({
      jobId: validationJobId, claimId, agentId: wireAgentId, workspaceId, deploymentDestination: scope,
    }, observed),
  };
  const committed = {
    id: validationJobId, claim_id: claimId, validation_fresh: true, payload: { deploymentDestination: scope },
    result_metadata: { deploymentDestinationValidation: { version: 1, agentId: wireAgentId, claimId, receipt } },
  };
  const checks = [];
  const client = { query(sql, params) {
    if (sql.includes("FROM certops_agents")) return { rows: [{ id: assignedAgentId, agentId: wireAgentId }] };
    assert.match(sql, /FOR SHARE/);
    assert.match(sql, /claimed_by_agent_id = assigned_agent_id/);
    assert.deepEqual(params, [validationJobId, workspaceId, assignedAgentId, 900]);
    return { rows: [committed] };
  } };
  return {
    committed, receipt, checks,
    options: {
      client, workspaceId, requestedByUserId: requesterId, transactionOwned: true, assignedAgentId,
      destinationValidationJobId: validationJobId,
      deploymentDestinationPolicy: {
        authorize(context) { checks.push(context); return true; },
        verifyExecutionReceipt: () => true,
      },
    },
  };
}

test("ordinary job callers cannot create native destination operations", async () => {
  for (const operation of [VALIDATE, EXECUTE, OBSERVE]) {
    await assert.rejects(createCertificateJob({ workspaceId, operation }), unavailable);
  }
});

test("execution derives its exact scope and effects from a fresh committed validation and binds the assigned agent", async () => {
  const { options, committed, receipt, checks } = fixtures();
  const job = await prepareDestinationJob(options, workspaceId, EXECUTE);
  assert.deepEqual(job.payload.deploymentDestination, scope);
  assert.deepEqual(job.payload.deploymentDestinationExecution, {
    version: 1, validationJobId, validationClaimId: committed.claim_id, receipt,
  });
  assert.equal(job.requiredTargetSelector, scope.destinationRef);
  assert.equal(job.mode, "real");
  assert.equal(job.executorKind, "agent");
  assert.equal(checks[0].phase, "queue");
  assert.equal(checks[0].agentId, wireAgentId);
  assert.equal(checks[0].agentRowId, assignedAgentId);
  const sourceCheck = {
    client: options.client, workspaceId, assignedAgentId, agentId: wireAgentId, jobId: executeJobId, payload: job.payload,
  };
  await assertDestinationExecutionSource(sourceCheck);
  await assert.rejects(assertDestinationExecutionSource({ ...sourceCheck, agentId: assignedAgentId }), unavailable);
  await assert.rejects(assertDestinationExecutionSource({ ...sourceCheck, jobId: validationJobId }), unavailable);
  await assert.rejects(assertDestinationExecutionSource({
    ...sourceCheck, payload: { ...job.payload, deploymentDestination: { ...scope, materialRevision: "different" } },
  }), unavailable);
  committed.validation_fresh = false;
  await assert.rejects(assertDestinationExecutionSource(sourceCheck), unavailable);
});

test("execution ignores no authority fields and refuses token callers, caller supplied plans, and inactive policy", async () => {
  const { options } = fixtures();
  for (const override of [
    { payload: { deploymentDestination: scope } },
    { requestedByApiTokenId: "token-id" },
    { status: "pending" },
    { deploymentDestinationPolicy: { authorize: () => true } },
    { deploymentDestinationPolicy: { authorize: () => false, verifyExecutionReceipt: () => true } },
  ]) await assert.rejects(prepareDestinationJob({ ...options, ...override }, workspaceId, EXECUTE), unavailable);
});


test("legacy validation is readable but requires revalidation before execution queue or approval", async () => {
  const { options, receipt, committed, checks } = fixtures({ includeMutationDomain: false });
  const accepted = await loadDestinationValidation({
    client: options.client, workspaceId, assignedAgentId, validationJobId,
  });
  assert.deepEqual(accepted.execution.receipt, receipt);
  assert.equal(accepted.execution.receipt.validation.mutationDomainSha256, undefined);

  const revalidation = {
    code: "CERTOPS_DESTINATION_VALIDATION_UNAVAILABLE",
    message: "Validate the destination again to bind its mutation domain before executing",
  };
  await assert.rejects(prepareDestinationJob(options, workspaceId, EXECUTE), revalidation);
  await assert.rejects(assertDestinationExecutionSource({
    client: options.client, workspaceId, assignedAgentId, agentId: wireAgentId, jobId: executeJobId,
    payload: {
      deploymentDestination: scope,
      deploymentDestinationExecution: {
        version: 1, validationJobId, validationClaimId: committed.claim_id, receipt,
      },
    },
  }), revalidation);
  assert.deepEqual(checks, []);
});

test("reserves one canonical mutation domain across jobs, claims, aliases, agents and workspaces", async () => {
  const { options } = fixtures();
  const { payload } = await prepareDestinationJob(options, workspaceId, EXECUTE);
  const domain = "e".repeat(64);
  const otherDomain = "f".repeat(64);
  const claimId = "00000000-0000-4000-8000-000000000006";
  const nextClaimId = "00000000-0000-4000-8000-000000000007";
  const nextJobId = "00000000-0000-4000-8000-000000000008";
  const agent = { id: assignedAgentId, workspaceId, agentId: wireAgentId };
  const job = {
    id: executeJobId, assigned_agent_id: assignedAgentId, operation: EXECUTE,
    status: "pending", mode: "real", attempt_count: 0, payload,
    approved_payload_hash: "a".repeat(64), approved_canonical_intent_hash: "b".repeat(64),
  };
  const holds = new Map();
  const policy = { resolveMutationDomain: () => domain };
  let allowLock = true;
  let dispatch;
  const client = { query(sql, params) {
    if (sql.includes("pg_try_advisory_xact_lock")) {
      assert.deepEqual(params, [`certops-destination-domain-v1:${domain}`]);
      return { rows: [{ locked: allowLock }] };
    }
    if (sql.includes("INSERT INTO certops_deployment_destination_operations")) {
      assert.match(sql, /ON CONFLICT DO NOTHING/);
      const key = params[1];
      if (holds.has(key) || Array.from(holds.values()).some((value) => value[3] === params[3])) {
        return { rows: [] };
      }
      holds.set(key, params);
      return { rows: [{ operation_id: params[2] }] };
    }
    if (sql.includes("FROM certops_deployment_destination_operations")) {
      assert.match(sql, /FOR SHARE/);
      const held = holds.get(params[1]);
      return { rows: held?.every((part, index) => part === params[index]) ? [{ operation_id: params[2] }] : [] };
    }
    assert.match(sql, /UPDATE certificate_jobs/);
    dispatch = JSON.parse(params[3]);
    return { rows: [{ id: executeJobId }] };
  } };

  const ownerArgs = { client, agent, job, policy, claimId };
  assert.equal(await reserveDestinationOperation({ ...ownerArgs, policy: {} }), null);
  assert.equal(await reserveDestinationOperation({
    ...ownerArgs, policy: { resolveMutationDomain: () => otherDomain },
  }), null);
  allowLock = false;
  assert.equal(await reserveDestinationOperation(ownerArgs), null);
  assert.equal(holds.size, 0);
  allowLock = true;
  const operation = await reserveDestinationOperation(ownerArgs);
  const nonce = "execution-claim-nonce-0001";
  const signedJob = {
    jobId: executeJobId, workspaceId, agentId: wireAgentId, claimId, action: EXECUTE, ...payload,
    deploymentDestinationApproval: { payloadSha256: job.approved_payload_hash, intentSha256: job.approved_canonical_intent_hash },
    deploymentDestinationOperation: operation,
  };
  assert.equal(hasMatchingDeploymentDestinationOperation(signedJob), true);
  assert.equal(hasMatchingDeploymentDestinationOperation({ ...signedJob, claimId: nextClaimId }), false);
  assert.equal(hasMatchingDeploymentDestinationOperation({
    ...signedJob, deploymentDestination: { ...scope, materialRevision: "different" },
  }), false);
  assert.equal(hasMatchingDeploymentDestinationOperation({
    ...signedJob, deploymentDestinationApproval: { ...signedJob.deploymentDestinationApproval, intentSha256: "c".repeat(64) },
  }), false);
  assert.deepEqual(holds.get(domain), [
    workspaceId, domain, operation.operationId, executeJobId, claimId, assignedAgentId,
  ]);

  const nextAgent = { ...agent, agentId: "agent-alias-2", id: requesterId };
  const alias = { ...scope, zoneRef: "second-zone", destinationRef: "second-name", materialRevision: "revision-3" };
  const nextValidationJobId = "00000000-0000-4000-8000-000000000009";
  const nextValidationClaimId = "next-validation-claim";
  const nextReceipt = {
    ...payload.deploymentDestinationExecution.receipt,
    bindingSha256: hashDeploymentDestinationValidation({
      jobId: nextValidationJobId, claimId: nextValidationClaimId, workspaceId,
      agentId: nextAgent.agentId, deploymentDestination: alias,
    }, validation),
  };
  const anotherJob = {
    ...job, id: nextJobId, assigned_agent_id: nextAgent.id,
    payload: {
      ...payload, deploymentDestination: alias,
      deploymentDestinationExecution: {
        version: 1, validationJobId: nextValidationJobId, validationClaimId: nextValidationClaimId, receipt: nextReceipt,
      },
    },
  };
  assert.equal(await reserveDestinationOperation({ ...ownerArgs, job: anotherJob, agent: nextAgent, claimId: nextClaimId }), null);
  assert.equal(await reserveDestinationOperation({ ...ownerArgs, claimId: nextClaimId }), null);

  const remappedAgent = { ...nextAgent, workspaceId: "00000000-0000-4000-8000-000000000010" };
  const remappedJob = { ...anotherJob, payload: {
    ...anotherJob.payload,
    deploymentDestinationExecution: {
      ...anotherJob.payload.deploymentDestinationExecution,
      receipt: { ...nextReceipt, bindingSha256: hashDeploymentDestinationValidation({
        jobId: nextValidationJobId, claimId: nextValidationClaimId, workspaceId: remappedAgent.workspaceId,
        agentId: remappedAgent.agentId, deploymentDestination: alias,
      }, validation) },
    },
  } };
  assert.equal(await reserveDestinationOperation({
    ...ownerArgs, job: remappedJob, agent: remappedAgent, claimId: nextClaimId,
  }), null);

  await persistSignedDestinationDispatch({ client, signedJob, nonce, agentRowId: agent.id });
  assert.deepEqual(dispatch.operation, operation);
  await assert.rejects(persistSignedDestinationDispatch({ client, signedJob, nonce, agentRowId: nextAgent.id }), unavailable);
  const claimed = {
    ...job, claim_id: claimId, status: "running", lease_live: true,
    result_metadata: { deploymentDestinationDispatch: dispatch },
  };
  await assertDestinationOperationLease({ client, agent, job: claimed, policy });
  await assert.rejects(assertDestinationOperationLease({ client, agent, job: claimed, policy: {} }), unavailable);
  await assert.rejects(assertDestinationOperationLease({
    client, agent, job: claimed, policy: { resolveMutationDomain: () => otherDomain },
  }), unavailable);
  await assert.rejects(assertDestinationOperationLease({
    client, agent, job: { ...claimed, claim_id: nextClaimId }, policy,
  }), unavailable);

  const resultPolicy = { authorize: () => true };
  const result = await checkDestinationResult({
    client, agent, job: claimed, policy: resultPolicy, body: { nonce }, jobStatus: "blocked",
  });
  assert.deepEqual(result.deploymentDestinationDispatch.operation, operation);
  assert.equal(holds.size, 1);
  await checkDestinationResult({
    client, agent, job: { ...claimed, status: "blocked", result_metadata: result },
    policy: resultPolicy, body: { nonce }, jobStatus: "blocked",
  });
  assert.equal(holds.size, 1);
  await assert.rejects(checkDestinationResult({
    client, agent, job: claimed, policy: resultPolicy, body: { nonce }, jobStatus: "succeeded",
  }), { code: "CERTOPS_DESTINATION_VALIDATION_RECEIPT_INVALID" });
  const dispatchJob = { ...signedJob, attemptId: claimId, mode: "real", nonce };
  const intent = createDeploymentDestinationExecutionIntent(dispatchJob);
  assert.ok(intent);
  const confirmed = bindDeploymentDestinationExecutionReceipt(dispatchJob, intent, {
    state: "confirmed", verifiedFingerprintSha256: scope.fingerprintSha256,
    verificationSha256: "f".repeat(64), verifiedServiceRefs: validation.affectedServiceRefs,
  });
  const unknown = bindDeploymentDestinationExecutionReceipt(dispatchJob, intent, { state: "unknown" });
  assert.ok(confirmed && unknown);

  const resultCheck = { client, agent, job: claimed,
    body: { nonce, deploymentDestinationExecutionReceipt: confirmed }, jobStatus: "succeeded" };
  await assert.rejects(checkDestinationResult({ ...resultCheck, policy: resultPolicy }), unavailable);
  const invalid = { code: "CERTOPS_DESTINATION_VALIDATION_RECEIPT_INVALID" };
  let verified = 0;
  const writerPolicy = { verifyExecutionReceipt() { return false; } };
  await assert.rejects(checkDestinationResult({ ...resultCheck, policy: writerPolicy }), invalid);
  writerPolicy.verifyExecutionReceipt = ({ intent: verifiedIntent, receipt, scope: verifiedScope }) => {
    verified += 1;
    assert.deepEqual(verifiedIntent, intent);
    assert.equal(Object.isFrozen(verifiedIntent), true);
    assert.deepEqual(verifiedScope, scope);
    assert.equal(Object.isFrozen(verifiedScope), true);
    assert.ok(receipt.bindingSha256 === confirmed.bindingSha256 || receipt.bindingSha256 === unknown.bindingSha256);
    return true;
  };
  await assert.rejects(checkDestinationResult({
    ...resultCheck, policy: writerPolicy, jobStatus: "orphaned_unknown_effect",
  }), invalid);
  await assert.rejects(checkDestinationResult({
    ...resultCheck, policy: writerPolicy, body: {
      nonce, deploymentDestinationExecutionReceipt: { ...confirmed, bindingSha256: "c".repeat(64) },
    },
  }), invalid);
  assert.equal(verified, 0);
  const executionResult = await checkDestinationResult({ ...resultCheck, policy: writerPolicy });
  const { confirmedEvidenceSha256, ...confirmedExecution } = executionResult.deploymentDestinationExecution;
  assert.match(confirmedEvidenceSha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(confirmedExecution, {
    version: 1, agentId: wireAgentId, claimId, receipt: confirmed,
  });
  await checkDestinationResult({ ...resultCheck, policy: writerPolicy,
    job: { ...claimed, status: "succeeded", result_metadata: executionResult },
  });
  assert.equal(verified, 1);
  const interrupted = await checkDestinationResult({
    ...resultCheck, policy: writerPolicy, jobStatus: "orphaned_unknown_effect",
    body: { nonce, deploymentDestinationExecutionReceipt: unknown },
  });
  assert.deepEqual(interrupted.deploymentDestinationExecution.receipt, unknown);
  assert.equal(verified, 2);
  const receiptUnavailable = await checkDestinationResult({
    ...resultCheck, jobStatus: "orphaned_unknown_effect", body: { nonce },
    policy: { verifyExecutionReceipt({ jobStatus, intent: recordedIntent, receipt }) {
      assert.equal(jobStatus, "orphaned_unknown_effect");
      assert.deepEqual(recordedIntent, intent);
      return receipt === null;
    } },
  });
  assert.equal(receiptUnavailable.deploymentDestinationExecution.receipt, null);
  assert.equal(holds.size, 1);
  holds.delete(domain);
  await assert.rejects(assertDestinationOperationLease({ client, agent, job: claimed, policy }), unavailable);
  await assert.rejects(checkDestinationResult({
    client, agent, job: claimed, policy: resultPolicy, body: { nonce }, jobStatus: "blocked",
  }), unavailable);
});

for (const renewal of [false, true]) test(
  (renewal ? "owner renewal" : "handoff") + " requires a confirmed execution and fresh owner observation for the exact successor",
  async () => {
  const { options } = fixtures();
  const { payload } = await prepareDestinationJob(options, workspaceId, EXECUTE);
  const ownerClaimId = "00000000-0000-4000-8000-000000000006";
  const successorClaimId = "00000000-0000-4000-8000-000000000007";
  const observationJobId = "00000000-0000-4000-8000-000000000008";
  const observationClaimId = "00000000-0000-4000-8000-000000000009";
  const successorJobId = "00000000-0000-4000-8000-00000000000a";
  const successorAgentId = "00000000-0000-4000-8000-00000000000b";
  const domain = validation.mutationDomainSha256;
  const owner = { id: assignedAgentId, workspaceId, agentId: wireAgentId };
  const successor = renewal ? owner : { id: successorAgentId, workspaceId, agentId: "agent.incoming" };
  const approval = { payloadSha256: "a".repeat(64), intentSha256: "b".repeat(64) };
  const nonce = "original-execution-claim-nonce";
  const priorSigned = {
    ...payload, agentId: wireAgentId, workspaceId, jobId: executeJobId, claimId: ownerClaimId, attemptId: ownerClaimId,
    action: EXECUTE, mode: "real", nonce, deploymentDestinationApproval: approval,
  };
  const operation = createDeploymentDestinationOperation(priorSigned, domain);
  priorSigned.deploymentDestinationOperation = operation;
  const originalReceipt = bindDeploymentDestinationExecutionReceipt(priorSigned,
    createDeploymentDestinationExecutionIntent(priorSigned), {
      state: "confirmed", verifiedFingerprintSha256: scope.fingerprintSha256,
      verifiedServiceRefs: ["admin-portal"], verificationSha256: "a".repeat(64),
    });
  const dispatch = {
    operation,
    authoritySha256: digest({ execution: payload.deploymentDestinationExecution, approval }),
    bindingSha256: digest({ jobId: executeJobId, workspaceId, agentId: wireAgentId, claimId: ownerClaimId,
      operation: EXECUTE, scope, nonce }),
  };
  const prior = {
    id: executeJobId, operation: EXECUTE, payload, mode: "real", status: "running", lease_live: true,
    claim_id: ownerClaimId, approved_payload_hash: approval.payloadSha256, approved_canonical_intent_hash: approval.intentSha256,
    result_metadata: { deploymentDestinationDispatch: dispatch },
  };
  const observationScope = {
    version: 1, operationId: operation.operationId, mutationDomainSha256: domain,
    ownerJobId: executeJobId, ownerClaimId, validationJobId,
    zoneRef: scope.zoneRef, destinationKind: scope.destinationKind, destinationRef: scope.destinationRef,
  };
  const observation = {
    state: "observed", observedStateSha256: validation.observedStateSha256, affectedServiceRefs: ["admin-portal"],
    verifiedFingerprintSha256: scope.fingerprintSha256,
  };
  const observationSigned = {
    jobId: observationJobId, claimId: observationClaimId, agentId: wireAgentId, workspaceId,
    deploymentDestinationObservation: observationScope,
  };
  const observationReceipt = { version: 1, observation,
    bindingSha256: hashDeploymentDestinationObservation(observationSigned, observation) };
  const nextScope = { ...scope, fingerprintSha256: "f".repeat(64), materialRevision: "revision-3" };
  const successorReceipt = { version: 1, validation, bindingSha256: hashDeploymentDestinationValidation({
    jobId: validationJobId, claimId: payload.deploymentDestinationExecution.validationClaimId, agentId: successor.agentId,
    workspaceId, deploymentDestination: nextScope,
  }, validation) };
  const nextJob = {
    id: successorJobId, operation: EXECUTE, mode: "real", status: "pending", attempt_count: 0, assigned_agent_id: successor.id,
    requested_by_user_id: 41, approved_by_user_id: 42, approved_payload_hash: approval.payloadSha256,
    approved_canonical_intent_hash: approval.intentSha256,
    payload: { ...payload, deploymentDestination: nextScope, deploymentDestinationExecution: {
      ...payload.deploymentDestinationExecution, receipt: successorReceipt, handoffObservationJobId: observationJobId,
    } },
  };
  let row;
  let updated = false;
  let insertFailure = false;
  let successorReserve;
  const authorizeHandoffPhases = [];
  const cleared = [];
  const policy = {
    ...options.deploymentDestinationPolicy,
    resolveMutationDomain: () => domain,
    [renewal ? "authorizeOwnerRenewal" : "authorizeOwnershipTransition"](context) { authorizeHandoffPhases.push(context); return true; },
  };
  const client = { query(sql, params) {
    if (sql.includes("pg_try_advisory_xact_lock")) return { rows: [{ locked: true }] };
    if (sql.includes("JOIN certops_agents successor")) {
      assert.deepEqual(params, [workspaceId, domain, successor.id, observationJobId, 900]);
      assert.match(sql, /original.platform <> successor.platform/);
      assert.match(sql, /original.platform IN \('linux','win32'\) AND successor.platform IN \('linux','win32'\)/);
      assert.match(sql, /OR h.owner_agent_id = successor.id\)/);
      assert.match(sql, /prior.status = 'succeeded' AND prior.claim_id = h.owner_claim_id AND prior.claimed_by_agent_id = h.owner_agent_id\)/);
      assert.match(sql, /OR \(h.owner_agent_id = successor.id AND prior.status IN \('orphaned_unknown_effect','blocked'\)/);
      assert.match(sql, /prior.lease_expires_at <= clock_timestamp\(\)/);
      assert.match(sql, /obs.completed_at >= prior.completed_at/);
      assert.match(sql, /obs.completed_at > clock_timestamp\(\) - make_interval/);
      return { rows: row && !updated ? [row] : [] };
    }
    if (sql.includes("UPDATE certificate_jobs j")) {
      assert.match(sql, /SET needs_operator_reconciliation = FALSE/);
      cleared.push(params);
      return { rows: [] };
    }
    if (sql.includes("UPDATE certops_deployment_destination_operations")) {
      assert.deepEqual(params.slice(0, 3), [workspaceId, domain, operation.operationId]);
      assert.match(sql, /superseded_by_operation_id IS NULL/);
      updated = true;
      return { rows: [{ operation_id: operation.operationId }] };
    }
    if (sql.includes("INSERT INTO certops_deployment_destination_operations")) {
      assert.equal(updated, true);
      if (insertFailure) throw new Error("constraint failure");
      successorReserve = params;
      return { rows: [] };
    }
    if (sql.includes("FROM certops_agents")) return { rows: [successor] };
    if (sql.includes("validation_fresh")) return { rows: [{
      id: validationJobId, claim_id: payload.deploymentDestinationExecution.validationClaimId, validation_fresh: true,
      payload: { deploymentDestination: nextScope }, result_metadata: { deploymentDestinationValidation: {
        version: 1, agentId: successor.agentId, claimId: payload.deploymentDestinationExecution.validationClaimId, receipt: successorReceipt,
      } },
    }] };
    assert.match(sql, /SELECT operation_id FROM certops_deployment_destination_operations/);
    return { rows: updated && sql.includes("superseded_by_operation_id IS NULL") ? [] : [{ operation_id: operation.operationId }] };
  } };

  const ingest = (job) => checkDestinationResult({ client, agent: owner, job, policy, jobStatus: "succeeded",
    body: { nonce, deploymentDestinationExecutionReceipt: originalReceipt } });
  const originalResult = await ingest(prior);
  assert.match(originalResult.deploymentDestinationExecution.confirmedEvidenceSha256, /^[a-f0-9]{64}$/);
  row = {
    operation_id: operation.operationId, owner_job_id: executeJobId, owner_claim_id: ownerClaimId,
    owner_agent_id: owner.id, owner_wire_id: owner.agentId, execution_payload: payload, execution_result: originalResult,
    approved_payload_hash: approval.payloadSha256, approved_canonical_intent_hash: approval.intentSha256,
    observation_claim_id: observationClaimId, observation_payload: { deploymentDestinationObservation: observationScope },
    observation_result: { deploymentDestinationObservation: {
      version: 1, claimId: observationClaimId, agentId: owner.agentId, receipt: observationReceipt,
    } },
  };

  const { validateDeploymentDestinationExecution } = require("../../packages/contracts/certops/validate-signed-job.cjs");
  const original = payload.deploymentDestinationExecution;
  assert.equal(validateDeploymentDestinationExecution(original), true);
  assert.equal(validateDeploymentDestinationExecution({ ...original, renewalPredecessorOperationId: operation.operationId }), false);
  if (renewal) nextJob.payload.deploymentDestinationExecution.renewalPredecessorOperationId = operation.operationId;
  assert.equal(validateDeploymentDestinationExecution(nextJob.payload.deploymentDestinationExecution), true);
  const args = { client, agent: successor, job: nextJob, policy, claimId: successorClaimId };
  for (const replacement of [renewal ? undefined : operation.operationId, "f".repeat(64)]) {
    const altered = structuredClone(nextJob);
    if (replacement === undefined) delete altered.payload.deploymentDestinationExecution.renewalPredecessorOperationId;
    else altered.payload.deploymentDestinationExecution.renewalPredecessorOperationId = replacement;
    assert.equal(await reserveDestinationOperation({ ...args, job: altered }), null);
  }
  const queue = { ...options, client, assignedAgentId: successor.id, destinationHandoffObservationJobId: observationJobId };
  await assert.rejects(prepareDestinationJob(queue, workspaceId, EXECUTE), unavailable);
  const wrongPermission = { ...policy, authorizeOwnershipTransition: renewal ? () => true : undefined,
    authorizeOwnerRenewal: renewal ? undefined : () => true };
  await assert.rejects(prepareDestinationJob({ ...queue, deploymentDestinationPolicy: wrongPermission }, workspaceId, EXECUTE), unavailable);
  assert.equal(await reserveDestinationOperation({ ...args, policy: wrongPermission }), null);
  if (renewal) {
    for (const change of [{ fingerprintSha256: scope.fingerprintSha256 }, { materialRevision: scope.materialRevision },
      { materialRef: "other" }, { zoneRef: "another" }, { destinationRef: "wrong" }]) {
      const altered = { ...nextJob, payload: { ...nextJob.payload, deploymentDestination: { ...nextScope, ...change } } };
      assert.equal(await reserveDestinationOperation({ ...args, job: altered }), null);
    }
    assert.equal(updated, false);
    // Moving the destination to another managed certificate needs its own permission.
    const otherMaterial = { ...nextJob, payload: { ...nextJob.payload,
      deploymentDestination: { ...nextScope, materialRef: "other" } } };
    const replace = (allowed) => reserveDestinationOperation({ ...args, job: otherMaterial,
      policy: { ...policy, authorizeOwnerReplacement: ({ evidence }) => evidence.replacement === true && allowed } });
    assert.equal(await replace(false), null);
    assert.equal(updated, false);
    assert.match((await replace(true)).operationId, /^[a-f0-9]{64}$/);
    updated = false;
    authorizeHandoffPhases.length = 0;
  }
  const prepared = await prepareDestinationJob({ ...queue, deploymentDestinationPolicy: policy }, workspaceId, EXECUTE);
  assert.deepEqual(prepared.payload, nextJob.payload);
  await assertDestinationExecutionSource({ client, workspaceId, jobId: nextJob.id, assignedAgentId: successor.id,
    agentId: successor.agentId, payload: prepared.payload });
  assert.equal(await reserveDestinationOperation({ ...args, policy: { resolveMutationDomain: () => domain } }), null);
  assert.equal(await reserveDestinationOperation({ ...args, job: { ...nextJob, approved_by_user_id: "41" } }), null);
  row.execution_result = structuredClone(originalResult);
  delete row.execution_result.deploymentDestinationExecution.confirmedEvidenceSha256;
  assert.equal(await reserveDestinationOperation(args), null);
  row.execution_result = originalResult;
  for (const changed of [
    { ...observation, verifiedFingerprintSha256: undefined },
    { ...observation, verifiedFingerprintSha256: nextScope.fingerprintSha256 },
    { ...observation, observedStateSha256: "f".repeat(64) },
    { ...observation, affectedServiceRefs: ["wrong-portal"] },
  ]) {
    const evidence = Object.fromEntries(Object.entries(changed).filter(([, value]) => value !== undefined));
    row.observation_result.deploymentDestinationObservation.receipt = { ...observationReceipt, observation: evidence,
      bindingSha256: hashDeploymentDestinationObservation(observationSigned, evidence) };
    assert.equal(await reserveDestinationOperation(args), null);
  }
  row.observation_result.deploymentDestinationObservation.receipt = { ...observationReceipt, bindingSha256: "f".repeat(64) };
  assert.equal(await reserveDestinationOperation(args), null);
  assert.equal(updated, false);
  row.observation_result.deploymentDestinationObservation.receipt = observationReceipt;
  if (renewal) {
    // An uncertain owner may only be continued by its own agent, with a separate permission.
    const confirmedRow = row;
    const recovery = { ...policy, authorizeOwnerRenewal: undefined, authorizeOwnerRecovery: ({ evidence }) => evidence.recovery === true };
    const unknown = { ...originalResult.deploymentDestinationExecution, confirmedEvidenceSha256: undefined,
      receipt: { ...originalReceipt, outcome: { state: "unknown" } } };
    delete unknown.confirmedEvidenceSha256;
    const previous = { ...observation, verifiedFingerprintSha256: "9".repeat(64) };
    const observe = (facts) => ({ deploymentDestinationObservation: { version: 1, claimId: observationClaimId, agentId: owner.agentId,
      receipt: { version: 1, observation: facts, bindingSha256: hashDeploymentDestinationObservation(observationSigned, facts) } } });
    const retry = { ...nextJob, payload: { ...nextJob.payload, deploymentDestination: scope } };
    const uncertain = (status, outcome) => ({ ...confirmedRow, execution_status: status, observation_result: observe(previous),
      execution_result: { deploymentDestinationDispatch: dispatch, ...(outcome && { deploymentDestinationExecution: outcome }) } });
    for (const [status, outcome] of [["orphaned_unknown_effect", unknown], ["orphaned_unknown_effect", { ...unknown, receipt: null }],
      ["orphaned_unknown_effect", undefined], ["blocked", undefined]]) {
      row = uncertain(status, outcome);
      assert.equal(await reserveDestinationOperation({ ...args, job: retry }), null, "renewal permission is not enough");
      assert.equal(updated, false);
      const recovered = await reserveDestinationOperation({ ...args, job: retry, policy: recovery });
      assert.notEqual(recovered.operationId, operation.operationId);
      assert.deepEqual(successorReserve.slice(6, 8), [operation.operationId, observationJobId]);
      assert.deepEqual(cleared.pop(), [workspaceId, operation.operationId, recovered.operationId]);
      updated = false;
    }
    row = uncertain("orphaned_unknown_effect", originalResult.deploymentDestinationExecution);
    assert.equal(await reserveDestinationOperation({ ...args, job: retry, policy: recovery }), null, "a confirmed outcome is not uncertain");
    for (const facts of [{ ...previous, state: "inconclusive", verifiedFingerprintSha256: undefined },
      { ...previous, observedStateSha256: "f".repeat(64) }, { ...previous, affectedServiceRefs: ["wrong-portal"] },
      { ...previous, verifiedFingerprintSha256: scope.fingerprintSha256 }]) {
      if (facts.verifiedFingerprintSha256 === undefined) delete facts.verifiedFingerprintSha256;
      row = { ...uncertain("orphaned_unknown_effect", unknown), observation_result: observe(facts) };
      assert.equal(await reserveDestinationOperation({ ...args, job: retry, policy: recovery }), null);
    }
    row = { ...uncertain("orphaned_unknown_effect", unknown), owner_agent_id: successorAgentId };
    assert.equal(await reserveDestinationOperation({ ...args, job: retry, policy: recovery }), null, "another agent cannot recover");
    assert.equal(updated, false);
    assert.deepEqual(cleared, []);
    row = confirmedRow;
    authorizeHandoffPhases.length = 0;
    authorizeHandoffPhases.push({ phase: "queue" });
  }
  insertFailure = true;
  await assert.rejects(reserveDestinationOperation(args), /constraint failure/);
  // The claim's owning transaction rolls back the failed reservation.
  updated = false;
  insertFailure = false;
  const next = await reserveDestinationOperation(args);
  assert.notEqual(next.operationId, operation.operationId);
  assert.deepEqual(successorReserve.slice(0, 8), [workspaceId, domain, next.operationId, successorJobId,
    successorClaimId, successor.id, operation.operationId, observationJobId]);
  assert.match(successorReserve[8], /^[a-f0-9]{64}$/);
  assert.equal(await reserveDestinationOperation(args), null);
  await assert.rejects(assertDestinationOperationLease({ client, agent: owner, job: prior, policy }), unavailable);
  assert.deepEqual(await ingest({ ...prior, status: "succeeded", lease_live: false, result_metadata: originalResult }), originalResult);
  assert.deepEqual(authorizeHandoffPhases.map(({ phase }) => phase), ["queue", "claim", "claim"]);
});

test("queueing another execution cancels only a reservation refused before its local hold, with recovery permission", async () => {
  const domain = validation.mutationDomainSha256;
  const refusedOperationId = "1".repeat(64);
  const predecessor = "2".repeat(64);
  async function queueAfter(incumbent, authorizeOwnerRecovery, { locked = true, restorable = true } = {}) {
    const { options } = fixtures();
    const writes = [];
    const client = { query(sql, params) {
      if (sql.includes("pg_try_advisory_xact_lock")) return { rows: [{ locked }] };
      if (sql.includes("j.error_message")) {
        assert.match(sql, /h.superseded_by_operation_id IS NULL/);
        assert.match(sql, /j.claim_id = h.owner_claim_id AND j.status IN \('blocked','rejected'\)/);
        assert.match(sql, /FOR UPDATE OF h, j/);
        assert.deepEqual(params, [workspaceId, domain, assignedAgentId]);
        return { rows: incumbent ? [{ operation_id: refusedOperationId, predecessor_operation_id: null, ...incumbent }] : [] };
      }
      if (/^\s*(DELETE FROM|UPDATE) certops_deployment_destination_operations/.test(sql)) {
        writes.push([sql.trim().split(" ")[0], ...params.slice(2)]);
        return { rows: restorable ? [{ operation_id: predecessor }] : [] };
      }
      return options.client.query(sql, params);
    } };
    await prepareDestinationJob({ ...options, client,
      deploymentDestinationPolicy: { ...options.deploymentDestinationPolicy, authorizeOwnerRecovery } }, workspaceId, EXECUTE);
    return writes;
  }
  const refused = { status: "blocked", error_message: "destination_execution_preflight_failed" };
  const contexts = [];
  const permit = (context) => { contexts.push(context); return true; };
  assert.deepEqual(await queueAfter(refused, undefined), []);
  assert.deepEqual(await queueAfter(refused, () => false), []);
  assert.deepEqual(await queueAfter(null, permit), []);
  for (const code of ["destination_execution_failed_before_effect", "destination_execution_aborted", "destination_execution_no_effect",
    "destination_execution_ownership_unavailable", null]) {
    assert.deepEqual(await queueAfter({ ...refused, error_message: code }, permit), []);
  }
  assert.deepEqual(contexts, []);
  assert.deepEqual(await queueAfter(refused, permit), [["DELETE", refusedOperationId]]);
  assert.deepEqual(await queueAfter({ status: "rejected", error_message: null }, permit), [["DELETE", refusedOperationId]]);
  const renewed = { ...refused, predecessor_operation_id: predecessor };
  assert.deepEqual(await queueAfter(renewed, permit), [["DELETE", refusedOperationId], ["UPDATE", refusedOperationId, predecessor]]);
  assert.equal(contexts[0].phase, "cancel-refused");
  assert.deepEqual(contexts[0].evidence, { predecessorOperationId: refusedOperationId, predecessorAgentRowId: assignedAgentId,
    refusedBeforeHold: true });
  await assert.rejects(queueAfter(renewed, permit, { restorable: false }), unavailable);
  await assert.rejects(queueAfter(refused, permit, { locked: false }), unavailable);
});

test("observation uses the authenticated historical claim and persists only a bounded read-only receipt", async () => {
  const { options } = fixtures();
  const { payload } = await prepareDestinationJob(options, workspaceId, EXECUTE);
  const ownerClaimId = "00000000-0000-4000-8000-000000000006";
  const currentClaimId = "00000000-0000-4000-8000-000000000007";
  const jobId = "00000000-0000-4000-8000-000000000008";
  const domain = payload.deploymentDestinationExecution.receipt.validation.mutationDomainSha256;
  const agent = { id: assignedAgentId, workspaceId, agentId: wireAgentId };
  const approval = { payloadSha256: "a".repeat(64), intentSha256: "b".repeat(64) };
  const ownership = createDeploymentDestinationOperation({
    ...payload, agentId: wireAgentId, workspaceId, claimId: ownerClaimId, deploymentDestinationApproval: approval,
  }, domain);
  const historical = {
    operation_id: ownership.operationId, owner_job_id: executeJobId, owner_claim_id: ownerClaimId,
    mutation_domain_sha256: domain, payload, approved_payload_hash: approval.payloadSha256,
    approved_canonical_intent_hash: approval.intentSha256,
    result_metadata: { deploymentDestinationDispatch: { operation: ownership } },
  };
  let currentDomain = domain;
  let canRead = true;
  let dispatch;
  const checks = [];
  const client = { query(sql, params) {
    if (sql.includes("FROM certops_agents")) return { rows: [{ id: assignedAgentId, agentId: wireAgentId }] };
    if (sql.includes("JOIN certificate_jobs j")) {
      assert.match(sql, /h.owner_agent_id = \$3/);
      assert.match(sql, /j.operation = 'execute-deployment-destination'/);
      assert.doesNotMatch(sql, /j.claim_id|lease_live|validation_fresh/);
      return { rows: params[0] === workspaceId && params[1] === ownership.operationId && params[2] === assignedAgentId ? [historical] : [] };
    }
    assert.match(sql, /UPDATE certificate_jobs/);
    assert.equal(params[6], "deploymentDestinationObservation");
    dispatch = JSON.parse(params[3]);
    return { rows: [{ id: jobId }] };
  } };
  const policy = {
    authorize({ phase, operation, scope: authorizedScope }) {
      assert.equal(operation, OBSERVE);
      assert.equal(authorizedScope.materialRef, undefined);
      assert.equal(authorizedScope.materialRevision, undefined);
      assert.equal(authorizedScope.fingerprintSha256, undefined);
      checks.push(phase);
      return canRead;
    },
    resolveMutationDomain({ scope: localSelector }) {
      assert.equal(localSelector.mutationDomainSha256, undefined);
      return currentDomain;
    },
  };
  const request = {
    ...options, client, deploymentDestinationPolicy: policy, destinationObservationOperationId: ownership.operationId,
  };
  const prepared = await prepareDestinationJob(request, workspaceId, OBSERVE);
  const observationScope = prepared.payload.deploymentDestinationObservation;
  assert.deepEqual(observationScope, {
    version: 1, operationId: ownership.operationId, mutationDomainSha256: domain,
    ownerJobId: executeJobId, ownerClaimId, validationJobId,
    zoneRef: scope.zoneRef, destinationKind: scope.destinationKind, destinationRef: scope.destinationRef,
  });
  assert.equal(prepared.payload.deploymentDestination, undefined);
  assert.equal(prepared.requiredTargetSelector, scope.destinationRef);
  await assert.rejects(prepareDestinationJob({
    ...request, payload: { deploymentDestinationObservation: observationScope },
  }, workspaceId, OBSERVE), unavailable);

  const nonce = "observation-claim-nonce-0001";
  const signedJob = {
    ...prepared.payload, action: OBSERVE, jobId, claimId: currentClaimId, workspaceId, agentId: wireAgentId,
  };
  await persistSignedDestinationDispatch({ client, signedJob, nonce, agentRowId: assignedAgentId });
  const job = {
    id: jobId, operation: OBSERVE, status: "running", mode: "real", lease_live: true,
    assigned_agent_id: assignedAgentId, required_target_selector: scope.destinationRef, claim_id: currentClaimId,
    payload: prepared.payload, result_metadata: { deploymentDestinationDispatch: dispatch },
  };
  await assertDestinationObservationSource({ client, agent, job, policy });
  await assert.rejects(assertDestinationObservationSource({
    client, agent: { ...agent, id: requesterId }, job, policy,
  }), unavailable);
  historical.owner_claim_id = currentClaimId;
  await assert.rejects(assertDestinationObservationSource({ client, agent, job, policy }), unavailable);
  historical.owner_claim_id = ownerClaimId;
  currentDomain = "9".repeat(64);
  await assert.rejects(assertDestinationObservationSource({ client, agent, job, policy }), unavailable);
  currentDomain = domain;

  const observation = { state: "observed", observedStateSha256: "f".repeat(64), affectedServiceRefs: ["admin-portal"] };
  const receipt = {
    version: 1, observation, bindingSha256: hashDeploymentDestinationObservation(signedJob, observation),
  };
  const observationResult = (sourceJob = job, patch = {}) => checkDestinationResult({
    client, agent, job: sourceJob, policy, jobStatus: "succeeded",
    body: { nonce, deploymentDestinationObservationReceipt: receipt, ...patch },
  });
  await assert.rejects(observationResult({ ...job, operation: "renew" }), unavailable);
  const invalidReceipt = { code: "CERTOPS_DESTINATION_VALIDATION_RECEIPT_INVALID" };
  await assert.rejects(observationResult(job, { deploymentDestinationObservationReceipt: null }), invalidReceipt);
  await assert.rejects(observationResult(job, { deploymentDestinationValidation: payload.deploymentDestinationExecution.receipt }), invalidReceipt);
  await assert.rejects(observationResult(job, { nonce: "earlier-claim-nonce-0001" }), invalidReceipt);
  canRead = false;
  await assert.rejects(observationResult(), unavailable);
  canRead = true;
  const recorded = await observationResult();
  assert.deepEqual(recorded.deploymentDestinationObservation, {
    version: 1, claimId: currentClaimId, agentId: wireAgentId, receipt,
  });
  const terminal = { ...job, status: "succeeded", lease_live: false, result_metadata: recorded };
  canRead = false;
  assert.deepEqual(await observationResult(terminal), recorded);
  const changed = { ...observation, observedStateSha256: "c".repeat(64) };
  await assert.rejects(observationResult(terminal, { deploymentDestinationObservationReceipt: {
    version: 1, observation: changed, bindingSha256: hashDeploymentDestinationObservation(signedJob, changed),
  } }), invalidReceipt);
  assert.deepEqual(checks, ["queue", "result", "result"]);

  // Exercise the terminal writer and nonce replay with the same signed scope.
  const liveJob = { ...job, claimed_by_agent_id: agent.id };
  let storedJob = { ...liveJob };
  const queries = [];
  const timeline = [];
  const resultClient = { async query(sql, params) {
    queries.push(sql);
    if (sql.includes("FOR UPDATE")) return { rows: [storedJob] };
    if (sql.includes("JOIN certificate_jobs j")) return client.query(sql, params);
    if (sql.includes("UPDATE certificate_jobs")) {
      assert.match(sql, /lease_expires_at > clock_timestamp\(\)/);
      storedJob = { ...storedJob, status: params[1], error_code: params[2], error_message: params[3],
        completed_at: new Date(), result_metadata: JSON.parse(params[6]) };
      return { rows: [storedJob] };
    }
    if (sql.includes("INSERT INTO certificate_job_log")) timeline.push(params);
    return { rows: [] };
  }, release() {} };
  const report = (patch = {}) => ingestResult({
    dbPool: { connect: async () => resultClient }, agent,
    body: { jobId, claimId: currentClaimId, nonce, status: "succeeded", deploymentDestinationObservationReceipt: receipt, ...patch },
    deps: {
      deploymentDestinationPolicy: policy,
      assertCurrentAgentCredential() {},
      consumeNonce: () => storedJob.status === "running" ? { consumed: true } :
        { consumed: false, code: "CERTOPS_NONCE_REPLAYED" },
    },
  });
  canRead = true;
  assert.equal((await report()).status, "succeeded");
  assert.deepEqual(storedJob.result_metadata.deploymentDestinationObservation, recorded.deploymentDestinationObservation);
  canRead = false;
  assert.deepEqual(await report(), { ok: true, duplicate: true });
  await assert.rejects(report({ deploymentDestinationObservationReceipt: {
    version: 1, observation: changed, bindingSha256: hashDeploymentDestinationObservation(signedJob, changed),
  } }), invalidReceipt);
  assert.equal(queries.filter((sql) => sql.includes("UPDATE certificate_jobs")).length, 1);
  assert.equal(queries.filter((sql) => sql.includes("INSERT INTO certificate_job_log")).length, 1);

  const localDetail = "https://appliance.fixture.test refused /private/portal-client.pem";
  canRead = true;
  storedJob = { ...liveJob };
  await report({ status: "blocked", deploymentDestinationObservationReceipt: null,
    errorMessage: localDetail, rejectionReason: localDetail });
  assert.equal(storedJob.error_code, "AGENT_RESULT_BLOCKED");
  assert.equal(storedJob.error_message, "destination_observation_failed");
  assert.equal(timeline.at(-1)[4], "destination_observation_failed");
  assert.ok(!JSON.stringify(storedJob).includes(localDetail));
  assert.ok(!JSON.stringify(timeline.at(-1)).includes(localDetail));

  storedJob = { ...liveJob };
  await report({ status: "blocked", deploymentDestinationObservationReceipt: null,
    errorMessage: "destination_observation_ownership_unavailable" });
  assert.equal(storedJob.error_message, "destination_observation_ownership_unavailable");
  assert.equal(queries.some((sql) => /(?:INSERT INTO|UPDATE|DELETE FROM) certops_deployment_destination_operations/.test(sql)), false);
  assert.equal(historical.result_metadata.deploymentDestinationDispatch.operation, ownership);
});
