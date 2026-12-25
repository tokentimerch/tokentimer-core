"use strict";

const { createHash } = require("node:crypto");
const { canonicalizeJobPayload } = require("../../../../packages/contracts/certops/canonical-json.cjs");
const {
  VALIDATE_DEPLOYMENT_DESTINATION: VALIDATE,
  EXECUTE_DEPLOYMENT_DESTINATION: EXECUTE,
  OBSERVE_DEPLOYMENT_DESTINATION: OBSERVE,
  hashDeploymentDestinationObservation,
  isDeploymentDestinationAction: isDestinationOperation,
  hashDeploymentDestinationValidation,
  createDeploymentDestinationOperation,
  createDeploymentDestinationExecutionIntent,
  hasMatchingDeploymentDestinationExecutionReceipt,
  hasMatchingDeploymentDestinationOperation,
} = require("../../../../packages/contracts/certops/deployment-destination.cjs");
const {
  validateDeploymentDestinationScope: validScope,
  validateDeploymentDestinationReceipt: validReceipt,
  validateDeploymentDestinationExecution: validExecution,
  validateDeploymentDestinationObservationScope: validObservationScope,
  validateDeploymentDestinationObservationReceipt: validObservationReceipt,
} = require("../../../../packages/contracts/certops/validate-signed-job.cjs");
const { containsPrivateKeyMaterial, containsGenericSecretMaterial } = require("../../utils/secretMaterial");
const { hasDestinationExecutionAuthority } = require("./jobApprovalAuthority");

const UNAVAILABLE = "CERTOPS_DESTINATION_VALIDATION_UNAVAILABLE";
const INVALID_RECEIPT = "CERTOPS_DESTINATION_VALIDATION_RECEIPT_INVALID";
const VALIDATION_MAX_AGE_MS = 15 * 60_000;
const SHA256_PATTERN = /^[a-f0-9]{64}$/;
const UUID_PATTERN = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const HANDOFF_JOB_ID_PATTERN = new RegExp(UUID_PATTERN.source);
// The agent reports these codes only when it did not take its local hold.
const REFUSED_BEFORE_HOLD = new Set([
  "destination_execution_scope_invalid", "destination_execution_local_dry_run",
  "destination_execution_adapter_unavailable", "destination_execution_protection_unavailable",
  "destination_execution_expired", "destination_execution_evidence_invalid",
  "destination_execution_local_authorization_required", "destination_execution_validation_changed",
  "destination_execution_ownership_domain_mismatch", "destination_execution_ownership_conflict",
  "destination_execution_preflight_failed", "destination_execution_preflight_aborted",
]);

function destinationError(code = UNAVAILABLE) {
  return Object.assign(new Error(code === INVALID_RECEIPT
    ? "Deployment destination validation receipt is invalid"
    : "Deployment destination operation is unavailable"), { code });
}

function destinationScope(payload, operation) {
  return operation === OBSERVE ? payload?.deploymentDestinationObservation : payload?.deploymentDestination;
}

function validDestinationScope(scope, operation) {
  return operation === OBSERVE ? validObservationScope(scope) : validScope(scope);
}

function containsSecret(value) {
  return containsPrivateKeyMaterial(value) || containsGenericSecretMaterial(value);
}

function hashPublic(value) {
  return createHash("sha256").update(canonicalizeJobPayload(value)).digest("hex");
}

function claimBinding({ jobId, workspaceId, agentId, claimId, operation, scope, nonce }) {
  return hashPublic({ jobId, workspaceId, agentId, claimId, operation, scope, nonce });
}

function executionAuthorityHash(payload, payloadSha256, intentSha256) {
  return hashPublic({ execution: payload.deploymentDestinationExecution, approval: { payloadSha256, intentSha256 } });
}

function confirmedExecutionEvidenceHash(claim, dispatch, receipt) {
  return hashPublic({
    contract: "certops-deployment-destination-confirmed-evidence-v1",
    workspaceId: claim.workspaceId, jobId: claim.jobId, agentId: claim.agentId, claimId: claim.claimId,
    authoritySha256: dispatch.authoritySha256, dispatchBindingSha256: dispatch.bindingSha256, receipt,
  });
}

function assertSignedDestinationAuthority(job) {
  const authoritySha256 = job.result_metadata?.deploymentDestinationDispatch?.authoritySha256;
  if (!authoritySha256 || authoritySha256 !== executionAuthorityHash(
    job.payload, job.approved_payload_hash, job.approved_canonical_intent_hash,
  )) throw destinationError();
}

function deploymentOperationJob(agent, job, claimId = String(job.claim_id)) {
  return {
    jobId: String(job.id), claimId, workspaceId: agent.workspaceId, agentId: agent.agentId,
    deploymentDestination: job.payload.deploymentDestination,
    deploymentDestinationExecution: job.payload.deploymentDestinationExecution,
    deploymentDestinationApproval: {
      payloadSha256: job.approved_payload_hash, intentSha256: job.approved_canonical_intent_hash,
    },
  };
}

async function resolveMutationDomain({ client, agent, job, policy }) {
  if (typeof policy?.resolveMutationDomain !== "function") return null;
  // Resolve the controller-wide physical identity from active provisioning in
  // this transaction. The signed scope is a constraint, not the source of the
  // identity being compared.
  const scope = structuredClone(destinationScope(job.payload, job.operation));
  if (job.operation === OBSERVE) delete scope.mutationDomainSha256;
  const domain = await policy.resolveMutationDomain({
    client, workspaceId: agent.workspaceId, agentRowId: agent.id, agentId: agent.agentId,
    jobId: job.id == null ? null : String(job.id),
    scope: Object.freeze(scope),
  });
  return typeof domain === "string" && SHA256_PATTERN.test(domain) ? domain : null;
}

// A lease that expired or a refused result leaves no recorded outcome.
function unconfirmedOutcome(outcome, wireAgentId, claimId) {
  if (outcome === undefined) return true;
  return outcome?.version === 1 && outcome.agentId === wireAgentId && outcome.claimId === claimId &&
    outcome.confirmedEvidenceSha256 === undefined && !containsSecret(outcome.receipt) &&
    (outcome.receipt === null || outcome.receipt?.outcome?.state === "unknown");
}

async function loadOwnershipTransition({ client, agent, scope, validation, domain, observationJobId }) {
  if (typeof observationJobId !== "string" || !HANDOFF_JOB_ID_PATTERN.test(observationJobId)) return null;
  const row = (await client.query(
    `SELECT h.operation_id, h.owner_job_id, h.owner_claim_id, h.owner_agent_id,
            prior.status AS execution_status, prior.payload AS execution_payload, prior.result_metadata AS execution_result,
            prior.approved_payload_hash, prior.approved_canonical_intent_hash,
            obs.claim_id AS observation_claim_id, obs.payload AS observation_payload,
            obs.result_metadata AS observation_result, original.agent_id AS owner_wire_id
       FROM certops_deployment_destination_operations h
       JOIN certificate_jobs prior ON prior.workspace_id = h.workspace_id AND prior.id = h.owner_job_id
       JOIN certificate_jobs obs ON obs.workspace_id = h.workspace_id AND obs.id = $4
       JOIN certops_agents original ON original.workspace_id = h.workspace_id AND original.id = h.owner_agent_id
       JOIN certops_agents successor ON successor.workspace_id = h.workspace_id AND successor.id = $3
      WHERE h.workspace_id = $1 AND h.mutation_domain_sha256 = $2 AND h.superseded_by_operation_id IS NULL
        AND original.platform IN ('linux','win32') AND successor.platform IN ('linux','win32')
        AND ((h.owner_agent_id <> successor.id AND original.platform <> successor.platform)
          OR h.owner_agent_id = successor.id)
        AND original.status = 'active' AND successor.status = 'active'
        AND prior.operation = 'execute-deployment-destination' AND prior.mode = 'real'
        AND prior.assigned_agent_id = h.owner_agent_id
        AND ((prior.status = 'succeeded' AND prior.claim_id = h.owner_claim_id AND prior.claimed_by_agent_id = h.owner_agent_id)
          OR (h.owner_agent_id = successor.id AND prior.status IN ('orphaned_unknown_effect','blocked')
            AND (prior.claim_id IS NULL OR prior.claim_id = h.owner_claim_id)
            AND (prior.claimed_by_agent_id IS NULL OR prior.claimed_by_agent_id = h.owner_agent_id)))
        AND (prior.lease_expires_at IS NULL OR prior.lease_expires_at <= clock_timestamp())
        AND obs.operation = 'observe-deployment-destination' AND obs.mode = 'real' AND obs.status = 'succeeded'
        AND obs.assigned_agent_id = h.owner_agent_id AND obs.claimed_by_agent_id = h.owner_agent_id
        AND obs.completed_at >= prior.completed_at
        AND obs.completed_at > clock_timestamp() - make_interval(secs => $5)
      FOR SHARE OF prior, obs, original, successor`,
    [agent.workspaceId, domain, agent.id, observationJobId, VALIDATION_MAX_AGE_MS / 1000],
  )).rows[0];
  if (!row?.execution_payload) return null;

  const history = row.observation_payload?.deploymentDestinationObservation;
  const observed = row.observation_result?.deploymentDestinationObservation;
  const outcome = row.execution_result?.deploymentDestinationExecution;
  const dispatch = row.execution_result?.deploymentDestinationDispatch;
  const outgoing = {
    ...deploymentOperationJob({ workspaceId: agent.workspaceId, agentId: row.owner_wire_id }, {
      id: row.owner_job_id, payload: row.execution_payload,
      approved_payload_hash: row.approved_payload_hash,
      approved_canonical_intent_hash: row.approved_canonical_intent_hash,
    }, String(row.owner_claim_id)),
    action: EXECUTE, mode: "real", attemptId: String(row.owner_claim_id),
    deploymentDestinationOperation: dispatch?.operation,
  };
  const priorScope = outgoing.deploymentDestination;
  if (!validScope(priorScope) || !validExecution(outgoing.deploymentDestinationExecution) ||
      !hasMatchingDeploymentDestinationOperation(outgoing) || dispatch.operation.operationId !== row.operation_id ||
      dispatch.authoritySha256 !== executionAuthorityHash(row.execution_payload, row.approved_payload_hash, row.approved_canonical_intent_hash) ||
      dispatch.operation.mutationDomainSha256 !== domain || !validObservationScope(history) ||
      history.operationId !== row.operation_id || history.mutationDomainSha256 !== domain ||
      history.ownerJobId !== outgoing.jobId || history.ownerClaimId !== outgoing.claimId ||
      history.validationJobId !== outgoing.deploymentDestinationExecution.validationJobId ||
      !["zoneRef", "destinationKind", "destinationRef"].every((field) => history[field] === priorScope[field] && priorScope[field] === scope[field])) return null;

  // An uncertain or blocked owner proves nothing about the appliance. Only its
  // own agent may continue, from what a fresh observation actually found.
  const recovery = row.execution_status !== undefined && row.execution_status !== "succeeded";
  const replacement = row.owner_agent_id === agent.id && scope.materialRef !== priorScope.materialRef;
  if (recovery && (row.owner_agent_id !== agent.id || !unconfirmedOutcome(outcome, row.owner_wire_id, outgoing.claimId))) return null;
  const affectedServiceRefs = recovery ? [validation.affectedServiceRefs]
    : [outcome?.receipt?.outcome?.verifiedServiceRefs, validation.affectedServiceRefs];

  // The transient signing nonce is swept. Use the stamp persisted only after
  // authenticating and approving the original confirmed execution result.
  if ((!recovery && (outcome?.version !== 1 || outcome.agentId !== row.owner_wire_id || outcome.claimId !== outgoing.claimId ||
      outcome.receipt?.outcome?.state !== "confirmed" || containsSecret(outcome.receipt) ||
      outcome.confirmedEvidenceSha256 !== confirmedExecutionEvidenceHash(outgoing, dispatch, outcome.receipt))) ||
      observed?.version !== 1 || observed.agentId !== row.owner_wire_id || observed.claimId !== String(row.observation_claim_id) ||
      !validObservationReceipt(observed.receipt) || containsSecret(observed.receipt) || observed.receipt.observation.state !== "observed" ||
      !SHA256_PATTERN.test(observed.receipt.observation.verifiedFingerprintSha256 ?? "") ||
      (!recovery && observed.receipt.observation.verifiedFingerprintSha256 !== outcome.receipt.outcome.verifiedFingerprintSha256) ||
      observed.receipt.observation.observedStateSha256 !== validation.observedStateSha256 ||
      !affectedServiceRefs.every((refs) =>
        Array.isArray(refs) && refs.length === observed.receipt.observation.affectedServiceRefs.length &&
        refs.every((ref) => observed.receipt.observation.affectedServiceRefs.includes(ref))) ||
      observed.receipt.bindingSha256 !== hashDeploymentDestinationObservation({
        jobId: observationJobId, claimId: observed.claimId, workspaceId: agent.workspaceId, agentId: row.owner_wire_id,
        deploymentDestinationObservation: history,
      }, observed.receipt.observation)) return null;

  // The same revision may be retried after an uncertain attempt, unless the
  // appliance already serves it.
  if (recovery) {
    const { verifiedFingerprintSha256 } = observed.receipt.observation;
    if (row.owner_wire_id !== agent.agentId || scope.fingerprintSha256 === verifiedFingerprintSha256) return null;
    return Object.freeze({ predecessorOperationId: row.operation_id, observationJobId, recovery: true, ...(replacement && { replacement }),
      evidenceSha256: hashPublic({ execution: { status: row.execution_status, operation: dispatch.operation,
        authoritySha256: dispatch.authoritySha256 }, observation: observed.receipt }),
      predecessorAgentRowId: row.owner_agent_id, previousFingerprintSha256: verifiedFingerprintSha256 });
  }

  // Renewal is a distinct opt-in, never implied by cross-platform handoff permission.
  if (row.owner_agent_id === agent.id && (row.owner_wire_id !== agent.agentId ||
      scope.materialRevision === priorScope.materialRevision ||
      scope.fingerprintSha256 === priorScope.fingerprintSha256 ||
      outcome.receipt.outcome.verifiedFingerprintSha256 !== priorScope.fingerprintSha256)) return null;
  return Object.freeze({ predecessorOperationId: row.operation_id, observationJobId, ...(replacement && { replacement }),
    evidenceSha256: hashPublic({ execution: outcome.confirmedEvidenceSha256, observation: observed.receipt }),
    predecessorAgentRowId: row.owner_agent_id, previousFingerprintSha256: outcome.receipt.outcome.verifiedFingerprintSha256 });
}

async function authorizeOwnershipTransition({ client, agent, job, policy, domain, observationJobId, phase }) {
  if (![policy?.authorizeOwnershipTransition, policy?.authorizeOwnerRenewal, policy?.authorizeOwnerRecovery]
    .some((hook) => typeof hook === "function")) return null;
  if (phase === "claim" && (!hasDestinationExecutionAuthority(job) ||
      !SHA256_PATTERN.test(job.approved_payload_hash ?? "") || !SHA256_PATTERN.test(job.approved_canonical_intent_hash ?? ""))) return null;
  const scope = job.payload.deploymentDestination;
  const validation = job.payload.deploymentDestinationExecution.receipt.validation;
  const evidence = await loadOwnershipTransition({ client, agent, scope, validation, domain, observationJobId });
  if (!evidence) return null;
  const sameAgent = evidence.predecessorAgentRowId === agent.id;
  if (phase === "claim" && job.payload.deploymentDestinationExecution.renewalPredecessorOperationId !==
      (sameAgent ? evidence.predecessorOperationId : undefined)) return null;
  // Each permission is a distinct opt-in. Recovery is never implied by renewal.
  const sameAgentHook = evidence.recovery ? policy.authorizeOwnerRecovery : policy.authorizeOwnerRenewal;
  const authorize = sameAgent ? sameAgentHook : policy.authorizeOwnershipTransition;
  const context = Object.freeze({ client, phase, evidence, scope: Object.freeze(structuredClone(scope)),
    workspaceId: agent.workspaceId, agentRowId: agent.id, jobId: job.id ?? null,
    requestedByUserId: job.requested_by_user_id, approvedByUserId: job.approved_by_user_id ?? null,
    approvalAuthority: job.approval_authority ?? null });
  if (typeof authorize !== "function" || await authorize.call(policy, context) !== true) return null;
  // Replacing the managed certificate itself is never implied by a renewal.
  if (evidence.replacement && (typeof policy.authorizeOwnerReplacement !== "function" ||
      await policy.authorizeOwnerReplacement(context) !== true)) return null;
  return evidence;
}

// The caller holds the job row and has rechecked approval and the receipt.
// The insert, claim transition, signing and nonce commit or roll back together.
async function reserveDestinationOperation({ client, agent, job, policy, claimId }) {
  if (job.operation !== EXECUTE || job.status !== "pending" || Number(job.attempt_count) !== 0 ||
      String(job.assigned_agent_id) !== String(agent.id) || !UUID_PATTERN.test(claimId)) throw destinationError();
  const domain = await resolveMutationDomain({ client, agent, job, policy });
  if (!domain || domain !== job.payload.deploymentDestinationExecution.receipt.validation.mutationDomainSha256) {
    return null;
  }
  const operation = createDeploymentDestinationOperation(deploymentOperationJob(agent, job, claimId), domain);
  const lock = await client.query(
    "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0)) AS locked",
    [`certops-destination-domain-v1:${domain}`],
  );
  if (lock.rows[0]?.locked !== true) return null;
  const observationJobId = job.payload.deploymentDestinationExecution.handoffObservationJobId;
  if (!observationJobId && job.payload.deploymentDestinationExecution.renewalPredecessorOperationId !== undefined) return null;
  if (observationJobId !== undefined) {
    const evidence = await authorizeOwnershipTransition({ client, agent, job, policy, domain, observationJobId, phase: "claim" });
    if (!evidence) return null;
    const incumbent = await client.query(
      `UPDATE certops_deployment_destination_operations
          SET superseded_by_operation_id = $4
        WHERE workspace_id = $1 AND mutation_domain_sha256 = $2 AND operation_id = $3
          AND superseded_by_operation_id IS NULL
        RETURNING operation_id`,
      [agent.workspaceId, domain, evidence.predecessorOperationId, operation.operationId],
    );
    if (!incumbent.rows[0]) return null;
    // Any insertion failure must propagate and roll back the incumbent update.
    await client.query(
      `INSERT INTO certops_deployment_destination_operations
         (workspace_id, mutation_domain_sha256, operation_id, owner_job_id, owner_claim_id, owner_agent_id,
          predecessor_operation_id, handoff_observation_job_id, handoff_evidence_sha256)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [agent.workspaceId, domain, operation.operationId, job.id, claimId, agent.id,
        evidence.predecessorOperationId, observationJobId, evidence.evidenceSha256],
    );
    if (evidence.recovery) {
      // The successor now carries the fence. The prior job keeps its status and history.
      await client.query(
        `UPDATE certificate_jobs j
            SET needs_operator_reconciliation = FALSE, reconciliation_reason = NULL, updated_at = NOW()
           FROM certops_deployment_destination_operations h
          WHERE h.workspace_id = $1 AND h.operation_id = $2 AND h.superseded_by_operation_id = $3
            AND j.workspace_id = h.workspace_id AND j.id = h.owner_job_id AND j.needs_operator_reconciliation`,
        [agent.workspaceId, evidence.predecessorOperationId, operation.operationId],
      );
    }
    return operation;
  }
  const result = await client.query(
    `INSERT INTO certops_deployment_destination_operations
       (workspace_id, mutation_domain_sha256, operation_id, owner_job_id, owner_claim_id, owner_agent_id)
     VALUES ($1, $2, $3, $4, $5, $6)
     ON CONFLICT DO NOTHING
     RETURNING operation_id`,
    [agent.workspaceId, domain, operation.operationId, job.id, claimId, agent.id],
  );
  return result.rows[0] ? operation : null;
}

// An agent that refused its claim before taking its local hold never owned the
// appliance, yet its reservation blocks every later claim. An operator who
// queues another execution for the same agent may cancel it, which restores any
// prior owner. Result delivery alone never releases a reservation, and the
// agent's own durable hold still refuses a writer if the report was wrong.
async function cancelRefusedReservation({ client, agent, job, policy, domain }) {
  if (typeof policy?.authorizeOwnerRecovery !== "function") return;
  const lock = await client.query(
    "SELECT pg_try_advisory_xact_lock(hashtextextended($1, 0)) AS locked",
    [`certops-destination-domain-v1:${domain}`],
  );
  if (lock.rows[0]?.locked !== true) throw destinationError();
  const refused = (await client.query(
    `SELECT h.operation_id, h.predecessor_operation_id, j.status, j.error_message
       FROM certops_deployment_destination_operations h
       JOIN certificate_jobs j ON j.workspace_id = h.workspace_id AND j.id = h.owner_job_id
      WHERE h.workspace_id = $1 AND h.mutation_domain_sha256 = $2 AND h.owner_agent_id = $3
        AND h.superseded_by_operation_id IS NULL AND j.operation = 'execute-deployment-destination'
        AND j.claim_id = h.owner_claim_id AND j.status IN ('blocked','rejected')
      FOR UPDATE OF h, j`,
    [agent.workspaceId, domain, agent.id],
  )).rows[0];
  // A rejected claim failed verification, before any adapter was reached.
  if (!refused || (refused.status === "blocked" && !REFUSED_BEFORE_HOLD.has(refused.error_message))) return;
  if (await policy.authorizeOwnerRecovery({ client, phase: "cancel-refused", evidence: Object.freeze({
    predecessorOperationId: refused.operation_id, predecessorAgentRowId: agent.id, refusedBeforeHold: true,
  }), scope: Object.freeze(structuredClone(job.payload.deploymentDestination)), workspaceId: agent.workspaceId, agentRowId: agent.id, jobId: null,
  requestedByUserId: job.requested_by_user_id, approvedByUserId: null }) !== true) return;
  const parameters = [agent.workspaceId, domain, refused.operation_id];
  await client.query(
    `DELETE FROM certops_deployment_destination_operations
      WHERE workspace_id = $1 AND mutation_domain_sha256 = $2 AND operation_id = $3`, parameters);
  if (refused.predecessor_operation_id) {
    const restored = await client.query(
      `UPDATE certops_deployment_destination_operations SET superseded_by_operation_id = NULL
        WHERE workspace_id = $1 AND mutation_domain_sha256 = $2 AND superseded_by_operation_id = $3 AND operation_id = $4
        RETURNING operation_id`,
      [...parameters, refused.predecessor_operation_id],
    );
    if (!restored.rows[0]) throw destinationError();
  }
}

async function assertRecordedDestinationOperation({ client, agent, job, operation, requireActive = true }) {
  if (!operation || operation.ownerClaimId !== String(job.claim_id)) throw destinationError();
  const result = await client.query(
    `SELECT operation_id FROM certops_deployment_destination_operations
      WHERE workspace_id = $1 AND mutation_domain_sha256 = $2 AND operation_id = $3
        AND owner_job_id = $4 AND owner_claim_id = $5 AND owner_agent_id = $6
        ${requireActive ? "AND superseded_by_operation_id IS NULL" : ""}
      FOR SHARE`,
    [agent.workspaceId, operation.mutationDomainSha256, operation.operationId, job.id, job.claim_id, agent.id],
  );
  if (result.rows[0]?.operation_id !== operation.operationId) throw destinationError();
}

async function assertDestinationOperationLease({ client, agent, job, policy }) {
  const operation = job.result_metadata?.deploymentDestinationDispatch?.operation;
  const domain = await resolveMutationDomain({ client, agent, job, policy });
  if (!domain || domain !== operation?.mutationDomainSha256 ||
      !hasMatchingDeploymentDestinationOperation({
        ...deploymentOperationJob(agent, job), deploymentDestinationOperation: operation,
      })) throw destinationError();
  await assertRecordedDestinationOperation({ client, agent, job, operation });
}

async function persistSignedDestinationDispatch({ client, signedJob, nonce, agentRowId }) {
  const scope = destinationScope(signedJob, signedJob.action);
  const bindingSha256 = claimBinding({
    jobId: signedJob.jobId,
    workspaceId: signedJob.workspaceId,
    agentId: signedJob.agentId,
    claimId: signedJob.claimId,
    operation: signedJob.action,
    scope,
    nonce,
  });
  const dispatch = { bindingSha256 };
  if (signedJob.action === EXECUTE) {
    const { payloadSha256, intentSha256 } = signedJob.deploymentDestinationApproval;
    dispatch.authoritySha256 = executionAuthorityHash(signedJob, payloadSha256, intentSha256);
    if (signedJob.deploymentDestinationOperation) {
      if (!hasMatchingDeploymentDestinationOperation(signedJob)) throw destinationError();
      dispatch.operation = signedJob.deploymentDestinationOperation;
      await assertRecordedDestinationOperation({
        client, agent: { id: agentRowId, workspaceId: signedJob.workspaceId },
        job: { id: signedJob.jobId, claim_id: signedJob.claimId }, operation: dispatch.operation,
      });
    }
  }
  const result = await client.query(
    `UPDATE certificate_jobs
        SET result_metadata = jsonb_set(result_metadata, '{deploymentDestinationDispatch}', $4::jsonb, true)
      WHERE id = $1 AND workspace_id = $2 AND claim_id = $3 AND status = 'claimed'
        AND operation = $5 AND payload->($7::text) = $6::jsonb
      RETURNING id`,
    [signedJob.jobId, signedJob.workspaceId, signedJob.claimId, JSON.stringify(dispatch),
      signedJob.action, JSON.stringify(scope),
      signedJob.action === OBSERVE ? "deploymentDestinationObservation" : "deploymentDestination"],
  );
  if (!result.rows[0]) throw destinationError();
}

async function requireDestinationPolicy({ client, policy, phase, workspaceId, agent, job }) {
  const scope = destinationScope(job.payload, job.operation);
  if (typeof policy?.authorize !== "function" || !isDestinationOperation(job.operation) ||
      job.mode !== "real" || String(job.assigned_agent_id ?? "") !== String(agent.id) ||
      !agent.agentId || !validDestinationScope(scope, job.operation) || job.required_target_selector !== scope.destinationRef ||
      containsSecret(scope)) throw destinationError();
  const allowed = await policy.authorize({
    client,
    phase,
    workspaceId,
    agentRowId: agent.id,
    agentId: agent.agentId,
    operation: job.operation,
    jobId: job.id == null ? null : String(job.id),
    requestedByUserId: job.requested_by_user_id ?? null,
    approvedByUserId: job.approved_by_user_id ?? null,
    approvalAuthority: job.approval_authority ?? null,
    scope: Object.freeze(structuredClone(scope)),
  });
  if (allowed !== true) throw destinationError();
}

function verifyReceipt({ jobId, claimId, workspaceId, agentId, scope, receipt }) {
  if (!validScope(scope) || !validReceipt(receipt) || containsSecret(receipt) ||
      receipt.bindingSha256 !== hashDeploymentDestinationValidation({
        jobId, claimId, workspaceId, agentId, deploymentDestination: scope,
      }, receipt.validation)) throw destinationError(INVALID_RECEIPT);
}

async function checkExecutionResult({ client, policy, agent, job, body, jobStatus }) {
  if (job.operation !== EXECUTE || typeof policy?.verifyExecutionReceipt !== "function") {
    throw destinationError();
  }

  const receipt = body.deploymentDestinationExecutionReceipt ?? null;
  const reportedReceipt = Object.hasOwn(body, "deploymentDestinationExecutionReceipt");
  const dispatch = job.result_metadata?.deploymentDestinationDispatch;
  const active = job.status === "claimed" || job.status === "running";
  const expectedStatus = receipt?.outcome?.state === "confirmed" ? "succeeded" : "orphaned_unknown_effect";
  const mixedOutput = ["trustResult", "enrollmentResult", "preflightResult", "publicationReceipt",
    "publicationCertificatePem", "deploymentReceipt", "cleanupReceipt", "reconciliationReceipt",
    "keyRotated", "deploymentDestinationValidation", "deploymentDestinationObservationReceipt"]
    .some((field) => body[field] != null);
  if (job.mode !== "real" || !agent.agentId || !validScope(job.payload?.deploymentDestination) ||
      !validExecution(job.payload?.deploymentDestinationExecution) || typeof body.nonce !== "string" ||
      (active && job.lease_live !== true) || (reportedReceipt && (!receipt || containsSecret(receipt))) ||
      mixedOutput || jobStatus !== expectedStatus) {
    throw destinationError(INVALID_RECEIPT);
  }

  assertSignedDestinationAuthority(job);
  const claim = {
    ...deploymentOperationJob(agent, job), action: EXECUTE, mode: job.mode,
    attemptId: String(job.claim_id), nonce: body.nonce,
    deploymentDestinationOperation: dispatch.operation,
  };
  const scope = claim.deploymentDestination;
  if (dispatch.bindingSha256 !== claimBinding({ ...claim, operation: EXECUTE, scope }) ||
      !hasMatchingDeploymentDestinationOperation(claim)) throw destinationError(INVALID_RECEIPT);
  await assertRecordedDestinationOperation({ client, agent, job, operation: dispatch.operation, requireActive: active });

  const intent = createDeploymentDestinationExecutionIntent(claim);
  if (!intent || (receipt !== null && !hasMatchingDeploymentDestinationExecutionReceipt(claim, intent, receipt))) {
    throw destinationError(INVALID_RECEIPT);
  }

  if (active) {
    const verified = await policy.verifyExecutionReceipt({
      client, workspaceId: agent.workspaceId, agentRowId: agent.id, agentId: agent.agentId,
      jobId: claim.jobId, claimId: claim.claimId, jobStatus, intent: Object.freeze(intent),
      scope: Object.freeze(structuredClone(scope)), receipt: structuredClone(receipt),
    });
    if (verified !== true) throw destinationError(INVALID_RECEIPT);
  } else {
    const committed = job.result_metadata?.deploymentDestinationExecution;
    if (job.status !== jobStatus || !Object.hasOwn(committed ?? {}, "receipt") ||
        hashPublic(committed.receipt) !== hashPublic(receipt)) {
      throw destinationError(INVALID_RECEIPT);
    }
  }

  return {
    deploymentDestinationDispatch: dispatch,
    deploymentDestinationExecution: {
      version: 1, agentId: claim.agentId, claimId: claim.claimId, receipt: structuredClone(receipt),
      ...(jobStatus === "succeeded" && (active || job.result_metadata?.deploymentDestinationExecution?.confirmedEvidenceSha256) ? {
        confirmedEvidenceSha256: confirmedExecutionEvidenceHash(claim, dispatch, receipt),
      } : {}),
    },
  };
}
async function checkDestinationResult({ client, policy, agent, job, body, jobStatus }) {
  if (Object.hasOwn(body, "deploymentDestinationExecutionReceipt") ||
      (job.operation === EXECUTE && jobStatus === "orphaned_unknown_effect" &&
        typeof policy?.verifyExecutionReceipt === "function")) {
    return checkExecutionResult({ client, policy, agent, job, body, jobStatus });
  }
  const validationReceipt = body.deploymentDestinationValidation ?? null;
  const observationReceipt = body.deploymentDestinationObservationReceipt ?? null;
  if (!isDestinationOperation(job.operation)) {
    if (validationReceipt || observationReceipt) throw destinationError();
    return null;
  }
  if (typeof policy?.authorize !== "function") throw destinationError();
  const observing = job.operation === OBSERVE;
  const scope = destinationScope(job.payload, job.operation);
  const receipt = observing ? observationReceipt : validationReceipt;
  const receiptField = observing ? "deploymentDestinationObservation" : "deploymentDestinationValidation";
  const active = job.status === "claimed" || job.status === "running";
  const expectsReceipt = job.operation !== EXECUTE && jobStatus === "succeeded";
  // Success and uncertain effects from a writer use the execution result path.
  // This path still accepts safe closed execution statuses without a receipt.
  const allowedStatus = expectsReceipt || ["failed", "blocked", "rejected"].includes(jobStatus);
  const mixedOutput = (observing ? validationReceipt !== null : observationReceipt !== null) ||
    ["trustResult", "enrollmentResult", "preflightResult", "publicationReceipt",
      "publicationCertificatePem", "deploymentReceipt", "cleanupReceipt", "reconciliationReceipt",
      "keyRotated"].some((field) => body[field] != null);

  if (job.mode !== "real" || !agent.agentId || !validDestinationScope(scope, job.operation) ||
      (active && job.lease_live !== true) || mixedOutput || (receipt !== null) !== expectsReceipt ||
      !allowedStatus || typeof body.nonce !== "string") throw destinationError(INVALID_RECEIPT);

  const dispatch = job.result_metadata?.deploymentDestinationDispatch;
  const claim = { jobId: String(job.id), workspaceId: agent.workspaceId, agentId: agent.agentId, claimId: String(job.claim_id) };
  if (dispatch?.bindingSha256 !== claimBinding({
    ...claim, operation: job.operation, scope, nonce: body.nonce,
  })) throw destinationError(INVALID_RECEIPT);

  if (job.operation === EXECUTE && dispatch.operation) {
    await assertRecordedDestinationOperation({ client, agent, job, operation: dispatch.operation, requireActive: active });
  }
  if (receipt && observing) {
    if (!validObservationReceipt(receipt) || containsSecret(receipt) ||
        receipt.bindingSha256 !== hashDeploymentDestinationObservation({
          ...claim, deploymentDestinationObservation: scope,
        }, receipt.observation)) throw destinationError(INVALID_RECEIPT);
  } else if (receipt) {
    verifyReceipt({ ...claim, scope, receipt });
  }

  if (active && job.operation !== EXECUTE) {
    await requireDestinationPolicy({ client, policy, phase: "result", workspaceId: agent.workspaceId, agent, job });
    if (observing) {
      await assertDestinationObservationSource({ client, agent, job, policy });
    } else {
      const observedDomain = receipt?.validation.mutationDomainSha256;
      if (observedDomain !== undefined &&
          observedDomain !== await resolveMutationDomain({ client, agent, job, policy })) {
        throw destinationError(INVALID_RECEIPT);
      }
    }
  } else if (!active && hashPublic({ receipt }) !==
      hashPublic({ receipt: job.result_metadata?.[receiptField]?.receipt ?? null })) {
    throw destinationError(INVALID_RECEIPT);
  }

  return {
    deploymentDestinationDispatch: dispatch,
    ...(receipt ? { [receiptField]: {
      version: 1, agentId: agent.agentId, claimId: claim.claimId, receipt: structuredClone(receipt),
    } } : {}),
  };
}

async function loadDestinationObservation({ client, agent, operationId }) {
  if (typeof operationId !== "string" || !SHA256_PATTERN.test(operationId)) throw destinationError();
  const original = (await client.query(
    `SELECT h.operation_id, h.owner_job_id, h.owner_claim_id, h.mutation_domain_sha256,
            j.payload, j.result_metadata, j.approved_payload_hash, j.approved_canonical_intent_hash
       FROM certops_deployment_destination_operations h
       JOIN certificate_jobs j ON j.workspace_id = h.workspace_id AND j.id = h.owner_job_id
      WHERE h.workspace_id = $1 AND h.operation_id = $2 AND h.owner_agent_id = $3
        AND j.operation = 'execute-deployment-destination' AND j.mode = 'real'
      FOR SHARE OF h, j`,
    [agent.workspaceId, operationId, agent.id],
  )).rows[0];
  if (!original || original.operation_id !== operationId || !validScope(original.payload?.deploymentDestination) ||
      !validExecution(original.payload?.deploymentDestinationExecution)) throw destinationError();

  const stamp = original.result_metadata?.deploymentDestinationDispatch?.operation;
  const ownerClaimId = String(original.owner_claim_id);
  if (stamp?.operationId !== operationId || stamp.ownerClaimId !== ownerClaimId ||
      stamp.mutationDomainSha256 !== original.mutation_domain_sha256 ||
      !hasMatchingDeploymentDestinationOperation({
        ...deploymentOperationJob(agent, { ...original, id: original.owner_job_id }, ownerClaimId),
        deploymentDestinationOperation: stamp,
      })) throw destinationError();

  const scope = original.payload.deploymentDestination;
  return {
    version: 1, operationId, mutationDomainSha256: stamp.mutationDomainSha256,
    ownerJobId: String(original.owner_job_id), ownerClaimId,
    validationJobId: original.payload.deploymentDestinationExecution.validationJobId,
    zoneRef: scope.zoneRef, destinationKind: scope.destinationKind, destinationRef: scope.destinationRef,
  };
}

async function assertDestinationObservationSource({ client, agent, job, policy }) {
  const scope = destinationScope(job.payload, job.operation);
  if (!validObservationScope(scope) || [scope.ownerJobId, scope.validationJobId].includes(String(job.id))) {
    throw destinationError();
  }
  const original = await loadDestinationObservation({ client, agent, operationId: scope.operationId });
  if (hashPublic(scope) !== hashPublic(original) ||
      await resolveMutationDomain({ client, agent, job, policy }) !== scope.mutationDomainSha256) {
    throw destinationError();
  }
}

async function loadDestinationValidation({ client, workspaceId, validationJobId, assignedAgentId }) {
  const query = await client.query(
    `SELECT id, claim_id, payload, result_metadata,
            (completed_at > clock_timestamp() - make_interval(secs => $4)) AS validation_fresh
       FROM certificate_jobs
      WHERE id = $1 AND workspace_id = $2 AND assigned_agent_id = $3
        AND claimed_by_agent_id = assigned_agent_id
        AND operation = 'validate-deployment-destination' AND mode = 'real'
        AND status = 'succeeded'
      FOR SHARE`,
    [validationJobId, workspaceId, assignedAgentId, VALIDATION_MAX_AGE_MS / 1000],
  );
  const row = query.rows[0];
  const record = row?.result_metadata?.deploymentDestinationValidation;
  const scope = row?.payload?.deploymentDestination;
  if (!row?.validation_fresh || !record || record.version !== 1 ||
      record.claimId !== String(row.claim_id) || typeof record.agentId !== "string") throw destinationError();

  verifyReceipt({ jobId: String(row.id), claimId: record.claimId, workspaceId, agentId: record.agentId,
    scope, receipt: record.receipt });
  return { scope, agentId: record.agentId, execution: {
    version: 1, validationJobId: String(row.id), validationClaimId: record.claimId, receipt: record.receipt,
  } };
}

function requireValidatedMutationDomain(accepted) {
  if (!accepted.execution.receipt.validation.mutationDomainSha256) {
    throw Object.assign(new Error("Validate the destination again to bind its mutation domain before executing"), {
      code: UNAVAILABLE,
    });
  }
}

async function prepareDestinationJob(options, workspaceId, operation) {
  const { client, deploymentDestinationPolicy: policy, assignedAgentId, requestedByUserId } = options;
  if (!client || options.transactionOwned !== true || typeof policy?.authorize !== "function" ||
      (typeof client.connect === "function" && typeof client.idleCount === "number") ||
      !UUID_PATTERN.test(assignedAgentId ?? "") || !requestedByUserId ||
      options.requestedByApiTokenId != null || options.requestedByConnectionId != null ||
      options.subjectType != null || options.subjectId != null || (options.mode != null && options.mode !== "real") ||
      options.resultMetadata != null || options.status != null || options.source === "automation" ||
      (operation !== EXECUTE && options.destinationHandoffObservationJobId !== undefined)) {
    throw destinationError();
  }
  const agent = (await client.query(
    `SELECT id, agent_id AS "agentId" FROM certops_agents
      WHERE workspace_id = $1 AND id = $2 AND status = 'active' FOR SHARE`,
    [workspaceId, assignedAgentId],
  )).rows[0];
  if (!agent) throw destinationError();

  const payload = { schemaVersion: 1 };
  if (operation === VALIDATE) {
    if (Object.keys(options.payload ?? {}).some((key) => key !== "deploymentDestination")) throw destinationError();
    payload.deploymentDestination = options.payload?.deploymentDestination;
  } else if (operation === OBSERVE) {
    if (options.payload != null) throw destinationError();
    payload.deploymentDestinationObservation = await loadDestinationObservation({
      client, agent: { ...agent, workspaceId }, operationId: options.destinationObservationOperationId,
    });
  } else {
    if (options.payload != null || !UUID_PATTERN.test(options.destinationValidationJobId ?? "")) throw destinationError();
    const accepted = await loadDestinationValidation({
      client, workspaceId, assignedAgentId, validationJobId: options.destinationValidationJobId,
    });
    if (accepted.agentId !== agent.agentId) throw destinationError();
    requireValidatedMutationDomain(accepted);
    if (accepted.execution.receipt.validation.permittedEffects.length === 0 ||
        typeof policy.verifyExecutionReceipt !== "function") throw destinationError();
    payload.deploymentDestination = accepted.scope;
    payload.deploymentDestinationExecution = accepted.execution;
    if (options.destinationHandoffObservationJobId !== undefined) {
      if (typeof options.destinationHandoffObservationJobId !== "string" ||
          !HANDOFF_JOB_ID_PATTERN.test(options.destinationHandoffObservationJobId)) throw destinationError();
      payload.deploymentDestinationExecution.handoffObservationJobId = options.destinationHandoffObservationJobId;
    }
  }
  const targetSelector = destinationScope(payload, operation)?.destinationRef;
  const draft = {
    operation, mode: "real", assigned_agent_id: assignedAgentId, requested_by_user_id: requestedByUserId,
    payload, required_target_selector: targetSelector,
  };
  await requireDestinationPolicy({ client, policy, phase: "queue", workspaceId, agent, job: draft });
  if (operation === EXECUTE) {
    await cancelRefusedReservation({ client, agent: { ...agent, workspaceId }, job: draft, policy,
      domain: payload.deploymentDestinationExecution.receipt.validation.mutationDomainSha256 });
  }
  const observationJobId = payload.deploymentDestinationExecution?.handoffObservationJobId;
  if (observationJobId !== undefined) {
    const evidence = await authorizeOwnershipTransition({ client, agent: { ...agent, workspaceId },
      job: draft, policy, phase: "queue", observationJobId,
      domain: payload.deploymentDestinationExecution.receipt.validation.mutationDomainSha256 });
    if (!evidence) throw destinationError();
    if (evidence.predecessorAgentRowId === agent.id) {
      payload.deploymentDestinationExecution.renewalPredecessorOperationId = evidence.predecessorOperationId;
    }
  }
  if (operation === OBSERVE && await resolveMutationDomain({
    client, agent: { ...agent, workspaceId }, job: draft, policy,
  }) !== payload.deploymentDestinationObservation.mutationDomainSha256) throw destinationError();
  return {
    ...options, payload, mode: "real", executorKind: "agent", source: "api",
    requiredTargetSelector: targetSelector,
    requiredDnsProvider: null, requiredCommandProfile: null,
  };
}

async function assertDestinationExecutionSource({ client, workspaceId, jobId, assignedAgentId, agentId, payload }) {
  const execution = payload?.deploymentDestinationExecution;
  if (!validExecution(execution) || !validScope(payload?.deploymentDestination) ||
      !UUID_PATTERN.test(execution.validationJobId) || execution.validationJobId === String(jobId)) throw destinationError();
  const accepted = await loadDestinationValidation({ client, workspaceId, assignedAgentId, validationJobId: execution.validationJobId });
  const { handoffObservationJobId, renewalPredecessorOperationId, ...validationSource } = execution;
  if (renewalPredecessorOperationId !== undefined && !handoffObservationJobId) throw destinationError();
  if ((agentId != null && agentId !== accepted.agentId) ||
      hashPublic(validationSource) !== hashPublic(accepted.execution) ||
      hashPublic(payload.deploymentDestination) !== hashPublic(accepted.scope)) throw destinationError();
  requireValidatedMutationDomain(accepted);
}

module.exports = {
  VALIDATE, EXECUTE, OBSERVE, UNAVAILABLE, INVALID_RECEIPT, REFUSED_BEFORE_HOLD, isDestinationOperation,
  persistSignedDestinationDispatch, requireDestinationPolicy, checkDestinationResult,
  prepareDestinationJob, loadDestinationValidation, assertDestinationExecutionSource,
  assertSignedDestinationAuthority, reserveDestinationOperation, assertDestinationOperationLease,
  assertDestinationObservationSource,
};
