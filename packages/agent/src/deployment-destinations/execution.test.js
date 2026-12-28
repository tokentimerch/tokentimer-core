"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const {
  createDeploymentDestinationExecutionIntent,
  createDeploymentDestinationOperation,
  hashDeploymentDestinationValidation,
  hasMatchingDeploymentDestinationExecutionReceipt,
} = require("../../vendor/contracts/deployment-destination.cjs");
const { preflightDeploymentDestinationExecution, registerDeploymentDestinations } = require("./index");
const { hasDestinationOwnership, readDestinationExecutionIntent } = require("./ownership");

// skip-reason: platform - durable destination ownership uses Linux filesystem guarantees
const linuxOnly = { skip: process.platform !== "linux" };
const validationJobId = "validation-job";
const validationClaimId = "validation-claim";
const domain = "f".repeat(64);
const proof = Object.freeze({
  configurationSha256: "b".repeat(64),
  trustSha256: "c".repeat(64),
  observedStateSha256: "d".repeat(64),
  planSha256: "e".repeat(64),
  mutationDomainSha256: domain,
  affectedServiceRefs: Object.freeze(["portal-https"]),
  permittedEffects: Object.freeze(["import-certificate", "bind-certificate"]),
});
const confirmed = Object.freeze({
  state: "confirmed",
  verifiedFingerprintSha256: "a".repeat(64),
  verificationSha256: "7".repeat(64),
  verifiedServiceRefs: Object.freeze(["portal-https"]),
});

function executionClaim() {
  const now = Date.now();
  const job = {
    schemaVersion: 1,
    jobId: "execution-job",
    workspaceId: "11111111-2222-4333-8444-555555555555",
    agentId: "local-agent",
    requestedAt: new Date(now).toISOString(),
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 60_000).toISOString(),
    nonce: "execution-test-nonce-001",
    signingKeyId: "test-signing-key",
    claimId: "execution-claim",
    attemptId: "execution-claim",
    leaseExpiresAt: new Date(now + 60_000).toISOString(),
    action: "execute-deployment-destination",
    mode: "real",
    deploymentDestination: {
      version: 1,
      zoneRef: "zone-1",
      destinationKind: "test-appliance",
      destinationRef: "portal-1",
      materialRef: "material-1",
      materialRevision: "revision-2",
      fingerprintSha256: confirmed.verifiedFingerprintSha256,
    },
    deploymentDestinationApproval: { payloadSha256: "1".repeat(64), intentSha256: "2".repeat(64) },
  };
  job.deploymentDestinationExecution = {
    version: 1,
    validationJobId,
    validationClaimId,
    receipt: {
      version: 1,
      validation: proof,
      bindingSha256: hashDeploymentDestinationValidation({
        ...job, jobId: validationJobId, claimId: validationClaimId,
      }, proof),
    },
  };
  job.deploymentDestinationOperation = createDeploymentDestinationOperation(job, domain);
  return job;
}

function writer(overrides) {
  return {
    version: 1,
    destinationKind: "test-appliance",
    validate: () => proof,
    authorizeExecution: () => true,
    prepareExecution: () => ({ validation: proof, mutationDomainSha256: domain }),
    ...overrides,
  };
}

function stateDirectory(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certops-destination-execution-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function execute(stateDir, { job = executionClaim(), adapter, ...overrides }) {
  return preflightDeploymentDestinationExecution({
    job, jobId: job.jobId, claimId: job.claimId, attemptId: job.attemptId,
    registry: registerDeploymentDestinations([adapter]),
    dryRun: false, stateDir, checkLease: async () => Date.now() + 20_000,
    markMutation() {}, ...overrides,
  });
}

function hasHold(stateDir, job) {
  return hasDestinationOwnership({
    stateDir, workspaceId: job.workspaceId,
    observation: { ...job.deploymentDestinationOperation, ownerJobId: job.jobId },
  });
}

function intentPath(stateDir, job) {
  return path.join(stateDir, "deployment-destination-intents", job.deploymentDestinationOperation.operationId + ".json");
}

test("a writer registration must include independent authorization and preparation", () => {
  assert.throws(() => registerDeploymentDestinations([
    writer({ execute() {}, authorizeExecution: undefined }),
  ]), /local authorization/);
  assert.equal(registerDeploymentDestinations([writer()]).hasWriters, false);
  assert.equal(registerDeploymentDestinations([writer({ execute() {} })]).hasWriters, process.platform === "linux");
});

test("without a first-effect marker a registered writer is refused before preparation", async (t) => {
  const stateDir = stateDirectory(t);
  const adapter = writer({
    prepareExecution: () => assert.fail("read preparation must not start"),
    execute: () => assert.fail("writer must not start"),
  });
  assert.deepEqual(await execute(stateDir, { adapter, markMutation: undefined }), {
    status: "blocked", errorMessage: "destination_execution_protection_unavailable",
  });
  assert.deepEqual(fs.readdirSync(stateDir), []);
});

test("without a writer the operation still holds ownership as read-only preflight", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const job = executionClaim();
  assert.deepEqual(await execute(stateDir, { job, adapter: writer() }), {
    status: "blocked", errorMessage: "destination_execution_ownership_held",
  });
  assert.equal(hasHold(stateDir, job), true);
  assert.deepEqual(fs.readdirSync(stateDir), ["deployment-destination-ownership"]);
});

test("a protected writer confirms the exact fingerprint after two approved effects and refuses replay", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const job = executionClaim();
  const events = [];
  const intent = createDeploymentDestinationExecutionIntent(job);
  const adapter = writer({
    prepareExecution: () => ({ validation: proof, mutationDomainSha256: domain, localData: "same attempt" }),
    execute: async ({ intent: actual, operation, runEffect }, prepared) => {
      assert.deepEqual(actual, intent);
      assert.deepEqual(operation, job.deploymentDestinationOperation);
      assert.equal(prepared.localData, "same attempt");
      await runEffect("import-certificate", () => {
        assert.deepEqual(readDestinationExecutionIntent(stateDir, intent), intent);
        assert.equal(hasHold(stateDir, job), true);
        events.push("import");
      });
      await runEffect("bind-certificate", () => events.push("bind"));
      return confirmed;
    },
  });
  const markMutation = (stage) => {
    assert.equal(stage, "deployment-destination");
    assert.deepEqual(readDestinationExecutionIntent(stateDir, intent), intent);
    assert.equal(fs.statSync(intentPath(stateDir, job)).mode & 0o777, 0o600);
    events.push("marker");
  };

  const outcome = await execute(stateDir, { job, adapter, markMutation });
  assert.equal(outcome.status, "succeeded");
  assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(
    job, intent, outcome.deploymentDestinationExecutionReceipt,
  ), true);
  assert.deepEqual(outcome.deploymentDestinationExecutionReceipt.outcome, confirmed);
  assert.deepEqual(events, ["marker", "import", "bind"]);
  assert.equal(hasHold(stateDir, job), true);

  assert.deepEqual(await execute(stateDir, { job, adapter, markMutation }), {
    status: "blocked", errorMessage: "destination_execution_ownership_conflict",
  });
  assert.deepEqual(events, ["marker", "import", "bind"]);
});

test("writer refusal when current local authorization or lease no longer permits the first effect", linuxOnly, async (t) => {
  for (const revoked of ["authority", "lease"]) {
    const stateDir = stateDirectory(t);
    const job = executionClaim();
    let current = true;
    let effectSent = false;
    const options = {
      job,
      adapter: writer({
        authorizeExecution: () => current || revoked !== "authority",
        execute: async ({ runEffect }) => {
          current = false;
          await runEffect("import-certificate", () => { effectSent = true; });
          return confirmed;
        },
      }),
      checkLease: async () => {
        if (!current && revoked === "lease") throw new Error("private controller error");
        return Date.now() + 20_000;
      },
      markMutation: () => assert.fail("must not mark a denied write"),
    };
    assert.deepEqual(await execute(stateDir, options), {
      status: "blocked", errorMessage: "destination_execution_failed_before_effect",
    });
    assert.equal(effectSent, false);
    assert.equal(hasHold(stateDir, job), true);
  }
});

test("a foreign or truncated durable intent prevents external effects and stays held", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const job = executionClaim();
  let sent = false;
  const adapter = writer({
    execute: async ({ runEffect }) => {
      fs.writeFileSync(intentPath(stateDir, job), "{}");
      await runEffect("import-certificate", () => { sent = true; });
      return confirmed;
    },
  });
  assert.deepEqual(await execute(stateDir, { job, adapter }), {
    status: "blocked", errorMessage: "destination_execution_failed_before_effect",
  });
  assert.equal(sent, false);
  assert.equal(hasHold(stateDir, job), true);
});

// A refused result would be sent again until the outbox gives up on it.
function assertProtocolAccepts(job, result) {
  assert.equal(result.errorMessage, null);
  const { FIXTURES } = require("../../../contracts/certops/agent-protocol-parity-fixtures.cjs");
  const { validateAgentProtocolMessage } = require("../protocol/schemaValidation");
  const message = structuredClone(FIXTURES.find(({ id }) => id === "result-orphaned_unknown_effect-valid").message);
  message.body = { jobId: job.jobId, attemptId: job.attemptId, claimId: job.claimId, nonce: job.nonce ?? "destination-result-nonce-0001",
    rejectionReason: null, keyRotated: null, ...result };
  const accepted = validateAgentProtocolMessage(message);
  assert.equal(accepted.valid, true, JSON.stringify(accepted.errors));
  message.body.errorMessage = "destination_execution_unknown_effect";
  assert.equal(validateAgentProtocolMessage(message).valid, false);
}

test("uncertain errors after dispatch retain ownership and only report an exact sealed unknown receipt", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const job = executionClaim();
  const adapter = writer({
    execute: async ({ runEffect }) => {
      await assert.rejects(runEffect("import-certificate", () => { throw new Error("private transport response"); }));
      await assert.rejects(runEffect("bind-certificate", () => assert.fail("no additional write after ambiguity")));
      return confirmed;
    },
  });
  const result = await execute(stateDir, { job, adapter });
  assert.equal(result.status, "orphaned_unknown_effect");
  assertProtocolAccepts(job, result);
  assert.deepEqual(result.deploymentDestinationExecutionReceipt.outcome, { state: "unknown" });
  assert.equal(hasMatchingDeploymentDestinationExecutionReceipt(
    job, createDeploymentDestinationExecutionIntent(job), result.deploymentDestinationExecutionReceipt,
  ), true);
  assert.equal(hasHold(stateDir, job), true);
});

test("loss of the durable intent after dispatch reports unknown without fabricating a receipt", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const job = executionClaim();
  const adapter = writer({
    execute: async ({ runEffect }) => {
      await runEffect("import-certificate", () => {});
      fs.unlinkSync(intentPath(stateDir, job));
      return confirmed;
    },
  });
  assert.deepEqual(await execute(stateDir, { job, adapter }), {
    status: "orphaned_unknown_effect", errorMessage: "destination_execution_unknown_effect",
  });
  assert.equal(hasHold(stateDir, job), true);
});

test("aborting after the dispatch starts preserves a bound unknown outcome", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const job = executionClaim();
  const controller = new AbortController();
  const adapter = writer({
    execute: async ({ runEffect }) => {
      await runEffect("import-certificate", () => {
        controller.abort(new Error("private cancellation reason"));
        return new Promise(() => {});
      });
      return confirmed;
    },
  });
  const result = await execute(stateDir, { job, adapter, signal: controller.signal });
  assert.equal(result.status, "orphaned_unknown_effect");
  assertProtocolAccepts(job, result);
  assert.deepEqual(result.deploymentDestinationExecutionReceipt.outcome, { state: "unknown" });
  assert.equal(hasHold(stateDir, job), true);
});

test("a writer cannot dispatch an effect omitted from the signed plan", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const adapter = writer({
    execute: async ({ runEffect }) => {
      await assert.rejects(runEffect("delete-certificate", () => assert.fail("unapproved external effect")));
      return confirmed;
    },
  });
  assert.deepEqual(await execute(stateDir, { adapter }), {
    status: "blocked", errorMessage: "destination_execution_no_effect",
  });
});

// skip-reason: platform - only an unsupported platform refuses the writer
test("without supported durable ownership a writer is refused", { skip: process.platform === "linux" }, async (t) => {
  const stateDir = stateDirectory(t);
  const adapter = writer({
    prepareExecution: () => assert.fail("writer preflight must not start"),
    execute: () => assert.fail("writer must not start"),
  });
  assert.deepEqual(await execute(stateDir, { adapter }), {
    status: "blocked", errorMessage: "destination_execution_protection_unavailable",
  });
  assert.deepEqual(fs.readdirSync(stateDir), []);
});

test("cancellation during the first-effect marker prevents dispatch", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const controller = new AbortController();
  let sent = false;
  const adapter = writer({
    execute: async ({ runEffect }) => {
      await runEffect("import-certificate", () => { sent = true; });
      return confirmed;
    },
  });
  assert.deepEqual(await execute(stateDir, {
    adapter, signal: controller.signal, markMutation: () => controller.abort(),
  }), { status: "blocked", errorMessage: "destination_execution_aborted" });
  assert.equal(sent, false);
});

test("a writer cannot dispatch a queued effect after returning", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  let gateOpened = false;
  let lateEffect;
  let sent = false;
  const gate = Promise.withResolvers();
  const adapter = writer({
    execute: ({ runEffect }) => {
      gateOpened = true;
      lateEffect = runEffect("import-certificate", () => { sent = true; });
      return confirmed;
    },
  });
  const result = await execute(stateDir, {
    adapter,
    checkLease: async () => gateOpened ? gate.promise : Date.now() + 20_000,
  });
  assert.deepEqual(result, { status: "blocked", errorMessage: "destination_execution_no_effect" });
  gate.resolve(Date.now() + 20_000);
  await assert.rejects(lateEffect, /destination_execution_effect_refused/);
  assert.equal(sent, false);
});

test("vendor state is rechecked after authority and no write is sent on drift", linuxOnly, async (t) => {
  const stateDir = stateDirectory(t);
  const events = [];
  let inWriter = false;
  const adapter = writer({
    authorizeExecution: () => {
      if (inWriter) events.push("authorize");
      return true;
    },
    execute: async ({ runEffect }) => {
      inWriter = true;
      await runEffect("import-certificate", () => events.push("dispatch"), () => {
        events.push("recheck");
        throw new Error("private vendor drift");
      });
      return confirmed;
    },
  });
  const result = await execute(stateDir, { adapter, markMutation: () => events.push("marker") });
  assert.deepEqual(result, { status: "blocked", errorMessage: "destination_execution_failed_before_effect" });
  assert.deepEqual(events, ["authorize", "recheck"]);
});
