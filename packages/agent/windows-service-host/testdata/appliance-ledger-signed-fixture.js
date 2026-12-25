"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { buildExecutionContext, handleClaimedJob, resolveClaimSupportedActions } = require("../../src");
const { createPolicyEngine, loadPolicyConfig } = require("../../src/policy");
const { generateSigningKeyPair, signJobPayload } = require("../../src/signing");
const { hasUnresolvedJournalForJob } = require("../../src/job-journal");
const { createWindowsApplianceLedger, hasDestinationOwnership, readDestinationExecutionIntent } =
  require("../../src/deployment-destinations/ownership");
const { createDeploymentDestinationExecutionIntent, createDeploymentDestinationOperation,
  hasMatchingDeploymentDestinationExecutionReceipt } = require("../../vendor/contracts/deployment-destination.cjs");

async function main() {
  const [stateDir, hostExe] = process.argv.slice(2);
  const windowsLedger = createWindowsApplianceLedger(hostExe);
  const { signingKeyId, publicKeyPem, privateKeyPem } = generateSigningKeyPair();
  const workspaceId = "11111111-2222-4333-8444-555555555555";
  const agentId = "fixture-agent";
  const materialFingerprint = "a".repeat(64);
  const domain = "b".repeat(64);
  const approved = Object.freeze({
    configurationSha256: "c".repeat(64), trustSha256: "d".repeat(64), observedStateSha256: "e".repeat(64),
    planSha256: "f".repeat(64), mutationDomainSha256: domain,
    affectedServiceRefs: ["portal-https"], permittedEffects: ["bind-certificate"],
  });
  const deploymentDestination = Object.freeze({ version: 1, zoneRef: "fixture-zone", destinationKind: "fixture-appliance",
    destinationRef: "fixture-appliance-1", materialRef: "material", materialRevision: "revision-1",
    fingerprintSha256: materialFingerprint });
  const now = Date.now();
  const signedBase = { schemaVersion: 1, signingKeyId, workspaceId, agentId, deploymentDestination, mode: "real",
    requestedAt: new Date(now).toISOString(), issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 60_000).toISOString(), leaseExpiresAt: new Date(now + 60_000).toISOString() };
  const signedValidation = { ...signedBase, jobId: "fixture-validate", action: "validate-deployment-destination",
    claimId: "fixture-validate-claim", attemptId: "fixture-validate-claim", nonce: "fixture-validation-nonce-003" };
  const resultReports = [];
  const dispatched = [];
  const checkpointBefore = Buffer.from(JSON.stringify({ stage: "bind_intent" }));
  const checkpointAfter = Buffer.from(JSON.stringify({ stage: "verified" }));
  const exclusion = { destinationKind: deploymentDestination.destinationKind,
    applianceSha256: "7".repeat(64), originSha256: "8".repeat(64) };
  const authorizedExecutions = new Set(["fixture-execute"]);
  let servedFingerprint = null;
  const adapter = {
    version: 1,
    destinationKind: deploymentDestination.destinationKind,
    validate: () => approved,
    authorizeExecution: ({ validation, jobId }) => validation.mutationDomainSha256 === domain && authorizedExecutions.has(jobId),
    prepareExecution: () => ({ validation: approved, mutationDomainSha256: domain }),
    authorizeObservation: () => domain,
    observe: () => ({ state: "observed", observedStateSha256: approved.observedStateSha256,
      verifiedFingerprintSha256: servedFingerprint, affectedServiceRefs: approved.affectedServiceRefs }),
    async execute({ scope, runEffect, intent, operation, jobId }) {
      assert.equal(windowsLedger.acquireVendorExclusion(stateDir, intent, exclusion), true);
      windowsLedger.appendCheckpoint(stateDir, intent, { sequence: 1, previousSha256: "", bytes: checkpointBefore });
      await runEffect("bind-certificate", () => {
        assert.equal(hasDestinationOwnership({ stateDir, windowsLedger, workspaceId,
          observation: { ...operation, ownerJobId: jobId } }), true);
        assert.deepEqual(readDestinationExecutionIntent(stateDir, intent, windowsLedger), intent);
        assert.equal(hasUnresolvedJournalForJob(stateDir, jobId), true);
        assert.deepEqual(windowsLedger.readCheckpoints(stateDir, intent), [checkpointBefore]);
        dispatched.push(intent.operationId);
        servedFingerprint = scope.fingerprintSha256;
      }, () => assert.equal(windowsLedger.assertVendorExclusion(stateDir, intent, exclusion), true));
      windowsLedger.appendCheckpoint(stateDir, intent, { sequence: 2, bytes: checkpointAfter,
        previousSha256: createHash("sha256").update(checkpointBefore).digest("hex") });
      return { state: "confirmed", verifiedFingerprintSha256: servedFingerprint,
        verificationSha256: "1".repeat(64), verifiedServiceRefs: ["portal-https"] };
    },
  };
  const executionContext = buildExecutionContext({ deploymentDestinationStateDir: stateDir,
    deploymentDestinationWindowsLedger: windowsLedger, deploymentDestinations: [adapter],
    config: { execution: { enabled: true, dryRun: false, outboxDir: path.join(stateDir, "outbox"),
      replayStorePath: path.join(stateDir, "replay.json"), clockDriftToleranceMs: 0 },
    pinnedSigningKey: { signingKeyId, publicKeyPem } } });
  assert(resolveClaimSupportedActions(executionContext).includes("execute-deployment-destination"));
  const policyEngine = createPolicyEngine(loadPolicyConfig({}), { declaredTargetSelectors: [deploymentDestination.destinationRef] });
  const client = {
    async reportResult(result) { resultReports.push(result); },
    async reportEvidence() {},
    async postJobLogs() {},
    async renewLease({ jobId, claimId }) {
      return { ok: true, status: "running", jobId, claimId, leaseExpiresAt: new Date(Date.now() + 30_000).toISOString() };
    },
  };
  const signClaim = (job) => ({ ...job, signature: signJobPayload({ job, privateKeyPem }) });
  const run = (job) => handleClaimedJob({ job, executionContext, client, policyEngine,
    boundAgentId: agentId, requireSignedAgentId: true, log() {} });
  assert.equal((await run(signClaim(signedValidation))).status, "succeeded");
  const receipt = resultReports.at(-1).deploymentDestinationValidation;
  assert.deepEqual(receipt?.validation, approved);
  const execute = { ...signedBase, jobId: "fixture-execute", action: "execute-deployment-destination",
    claimId: "fixture-execute-claim", attemptId: "fixture-execute-claim", nonce: "fixture-execution-nonce-003",
    deploymentDestinationApproval: { payloadSha256: "2".repeat(64), intentSha256: "3".repeat(64) },
    deploymentDestinationExecution: { version: 1, validationJobId: signedValidation.jobId,
      validationClaimId: signedValidation.claimId, receipt } };
  execute.deploymentDestinationOperation = createDeploymentDestinationOperation(execute, domain);
  const executionClaim = signClaim(execute);
  const intent = createDeploymentDestinationExecutionIntent(executionClaim);

  assert.equal((await run({ ...executionClaim, signature: "invalid-signature" })).status, "failed");
  assert.deepEqual(dispatched, []);
  assert.equal((await run(executionClaim)).status, "succeeded");
  const executionReceipt = resultReports.at(-1).deploymentDestinationExecutionReceipt;
  assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(executionClaim, intent, executionReceipt), true);
  assert.equal(executionReceipt.outcome.state, "confirmed");
  assert.deepEqual(windowsLedger.readCheckpoints(stateDir, intent), [checkpointBefore, checkpointAfter]);
  assert.equal((await run(executionClaim)).status, "rejected");
  assert.deepEqual(dispatched, [intent.operationId]);

  // The same Windows agent deploys two successive renewals of its certificate.
  const succeeds = async (job) => {
    assert.equal((await run(signClaim(job))).status, "succeeded");
    return resultReports.at(-1);
  };
  const owns = (job) => hasDestinationOwnership({ stateDir, windowsLedger, workspaceId,
    observation: { ...job.deploymentDestinationOperation, ownerJobId: job.jobId } });
  const observe = (owner, observationId) => {
    const { deploymentDestination: _scope, ...observationBase } = signedBase;
    const { zoneRef, destinationKind, destinationRef } = deploymentDestination;
    return succeeds({ ...observationBase, jobId: observationId, action: "observe-deployment-destination",
      claimId: observationId, attemptId: observationId, nonce: "observation-nonce-" + observationId,
      deploymentDestinationObservation: { ...owner.deploymentDestinationOperation, ownerJobId: owner.jobId,
        validationJobId: owner.deploymentDestinationExecution.validationJobId, zoneRef, destinationKind, destinationRef } });
  };
  const renewal = async (name, predecessor, observationId, fingerprintSha256) => {
    const renewed = { ...signedBase, deploymentDestination: { ...deploymentDestination, materialRevision: name, fingerprintSha256 } };
    const ids = (suffix) => ({ jobId: name + suffix, claimId: name + suffix + "-claim", attemptId: name + suffix + "-claim",
      nonce: "fixture-nonce-" + name + suffix });
    const validation = { ...renewed, ...ids("-validate"), action: "validate-deployment-destination" };
    const report = await succeeds(validation);
    const job = { ...renewed, ...ids("-execute"), action: "execute-deployment-destination",
      deploymentDestinationApproval: execute.deploymentDestinationApproval,
      deploymentDestinationExecution: { version: 1, validationJobId: validation.jobId, validationClaimId: validation.claimId,
        receipt: report.deploymentDestinationValidation, handoffObservationJobId: observationId,
        renewalPredecessorOperationId: predecessor.deploymentDestinationOperation.operationId } };
    job.deploymentDestinationOperation = createDeploymentDestinationOperation(job, domain);
    authorizedExecutions.add(job.jobId);
    return job;
  };
  const firstObservation = "00000000-0000-4000-8000-000000000001";
  const secondObservation = "00000000-0000-4000-8000-000000000002";
  const unobserved = await renewal("unobserved", execute, firstObservation, "b".repeat(64));
  assert.notEqual((await run(signClaim(unobserved))).status, "succeeded");
  assert.equal(dispatched.length, 1);
  assert.equal(owns(execute), true);
  await observe(execute, firstObservation);
  const unchanged = await renewal("unchanged", execute, firstObservation, materialFingerprint);
  assert.notEqual((await run(signClaim(unchanged))).status, "succeeded");
  assert.equal(dispatched.length, 1);
  const second = await renewal("second", execute, firstObservation, "b".repeat(64));
  await succeeds(second);
  assert.deepEqual([owns(execute), owns(second), servedFingerprint], [false, true, "b".repeat(64)]);
  const competitor = await renewal("competitor", execute, firstObservation, "c".repeat(64));
  assert.notEqual((await run(signClaim(competitor))).status, "succeeded");
  await observe(second, secondObservation);
  const third = await renewal("third", second, secondObservation, "c".repeat(64));
  await succeeds(third);
  assert.deepEqual([owns(execute), owns(second), owns(third)], [false, false, true]);
  assert.deepEqual(dispatched, [execute, second, third].map((job) => job.deploymentDestinationOperation.operationId));
}

main().catch((error) => {
  process.stderr.write(String(error.stack) + "\n");
  process.exitCode = 1;
});
