"use strict";

// Qualification coordinator, not a native fixture. Its independent CA and
// process observers must be supplied by a disposable Windows lab. Never infer
// zero new orders or keys from the agent journal or job status alone.
// A Pebble fixture can use createPebbleCaObserver({ proxy, inspectIsolation })
// as the CA observation's read hook. The fixture creates that observation
// without side effects; its start hook owns resource creation. Both the CA
// observation and native capture expose stop hooks with drainage receipts.
const assert = require("node:assert/strict");
const { createHash, createPublicKey, randomBytes, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { startResultOutageGateway } = require("./certops-acme-result-outage");
const { verifyJobEnvelope, checkAgentIdBinding, checkJobTimeWindow } = require("../../../packages/agent/src/signing");
const { decodeAcmeStoreDispatch, storeEnrollmentLockId } = require("../../../packages/agent/src/issuers/acme-store-journal");
const { buildEnrollmentContainerName } = require("../../../packages/agent/src/windows-cert-store");

const HASH = /^[a-f0-9]{64}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const CAPTURE = /^[a-f0-9]{32}$/;
const CONTAINER = /^tokentimer-enr-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const PHASES = ["after-finalization-before-save", "after-save-upload-lost"];

// The issued receipt follows the durable leaf and precedes native install.
async function startAcmeStoreIssuedEvidenceOutage({ upstreamUrl, upstreamTls, ingress, phase, claimRoute,
  faultMode = "pre-send", readIssuedCommit }) {
  assert.equal(phase, "after-save-upload-lost");
  assert.ok(["pre-send", "committed-ack-loss"].includes(faultMode), "Unknown ACME issued transport fault");
  assert.ok(faultMode === "pre-send" ? readIssuedCommit === undefined : ingress && typeof readIssuedCommit === "function",
    "Committed ACK loss needs prepared ingress and an independent ACME commit reader");
  if (ingress) {
    assert.ok(claimRoute, "Prepared ingress needs the original ACME claim route");
    assert.match(ingress.signingKeySpkiSha256, HASH);
    ingress = Object.freeze({ ...ingress });
  }
  if (claimRoute) {
    const { dnsName, caDirectory } = claimRoute;
    assert.match(dnsName, /^tt-acme-[a-f0-9]{24}(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.test$/);
    assert.match(caDirectory, /^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/dir$/);
    assert.equal(new URL(caDirectory).href, caDirectory);
    claimRoute = Object.freeze({ dnsName, caDirectory });
  }
  let enrollment, expectedClaim, originalClaim, continuationJobId, continuationClaim;
  function inspectClaim(bytes) {
    const { jobs } = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    assert.ok(Array.isArray(jobs) && jobs.length <= 16, "Expected a bounded original claim response");
    if (jobs.length === 0) return;
    const continuing = originalClaim !== undefined;
    const selectedJobId = continuing ? continuationJobId : expectedClaim?.jobId;
    assert.ok(selectedJobId && !continuationClaim && jobs.length === 1,
      "One owned ACME claim must be selected before each dispatch");
    const verified = verifyJobEnvelope({ claimed: jobs[0], publicKeyPem: expectedClaim.publicKeyPem,
      pinnedSigningKeyId: expectedClaim.signingKeyId });
    assert.equal(verified.allowed, true, "The original ACME claim signature is invalid");
    const { job } = verified;
    assert.equal(checkAgentIdBinding({ job, boundAgentId: expectedClaim.agentId, requireSignedAgentId: true }).allowed, true);
    const nowMs = Date.now();
    assert.equal(checkJobTimeWindow({ job, nowMs, toleranceMs: 0 }).allowed, true);
    assert.ok(nowMs < Date.parse(job.expiresAt) && nowMs < Date.parse(job.leaseExpiresAt), "Original signed claim expired");
    assert.equal(job.mode, "real");
    assert.equal(job.action, continuing ? "continue-enrollment" : "renew");
    assert.equal(job.workspaceId, expectedClaim.workspaceId);
    assert.equal(job.jobId, selectedJobId);
    assert.match(job.claimId, UUID);
    assert.equal(job.attemptId, job.claimId);
    const { enrollmentId, originalJobId, requestSha256, snapshot } = decodeAcmeStoreDispatch(job);
    assert.equal(originalJobId, expectedClaim.jobId);
    assert.equal(enrollmentId, expectedClaim.enrollmentId);
    assert.equal(requestSha256, expectedClaim.requestSha256);
    assert.equal(snapshot.issuanceMode, "issue");
    assert.deepEqual(snapshot.iisConsumers ?? [], [], "The ACME qualification claim must be Store-only");
    assert.deepEqual(snapshot.dnsNames, [claimRoute.dnsName]);
    assert.equal(snapshot.caEndpoint, claimRoute.caDirectory);
    if (ingress) assert.equal(snapshot.agentId, expectedClaim.agentRowId, "Original controller agent record changed");
    const claimResponseSha256 = createHash("sha256").update(bytes).digest("hex");
    if (continuing) {
      assert.notEqual(job.claimId, originalClaim.claimId, "The continuation requires a fresh claim");
      continuationClaim = Object.freeze({ jobId: job.jobId, claimId: job.claimId, originalJobId, ...enrollment, claimResponseSha256 });
      return;
    }
    gateway.arm(job.jobId, job.claimId);
    enrollment = { enrollmentId, requestSha256, containerName: buildEnrollmentContainerName(storeEnrollmentLockId(job.jobId)) };
    originalClaim = Object.freeze({ jobId: job.jobId, claimId: job.claimId, ...enrollment, claimResponseSha256 });
  }
  const gateway = await startResultOutageGateway({
    upstreamUrl,
    upstreamTls,
    ingress,
    messageType: "evidence",
    inspectClaim: claimRoute ? inspectClaim : undefined,
    admitRequest(route, bytes) {
      if (!expectedClaim) return false;
      const { workspaceId, agentId } = expectedClaim;
      const envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      const owns = (jobId, claimId) => [originalClaim, continuationClaim].some(
        claim => claim && claim.jobId === jobId && claim.claimId === claimId,
      );
      if (route.endsWith("/lease")) return owns(route.split("/").at(-2), envelope.claimId);
      if ((envelope.workspaceId != null && envelope.workspaceId !== workspaceId) || envelope.agentId !== agentId) return false;
      const { messageType, body } = envelope;
      if (route.endsWith("/claim")) return messageType === "claim" && (body?.maxJobs ?? 1) === 1;
      if (route.endsWith("/heartbeat")) return messageType === "heartbeat";
      if (route.endsWith("/logs")) return messageType === "log" && owns(route.split("/").at(-2), body?.claimId);
      return route.endsWith("/results") && ["evidence", "result"].includes(messageType) &&
        owns(body?.jobId, body?.claimId ?? body?.attemptId);
    },
    readCommittedEvidence: readIssuedCommit && (async (attempt, signal) => {
      const { workspaceId, agentRowId } = expectedClaim;
      const identity = { ...attempt, workspaceId, agentRowId };
      const readback = await readIssuedCommit(Object.freeze(identity), signal);
      const { commitObservedAtUnixMs, ...committed } = readback ?? {};
      const now = Date.now();
      assert.ok(Number.isSafeInteger(commitObservedAtUnixMs) && commitObservedAtUnixMs > 0 && commitObservedAtUnixMs <= now,
        "Independent ACME commit time required");
      const { evidenceSha256: _wireDigest, ...persisted } = identity;
      assert.deepEqual(committed, { ...persisted, state: "issued" }, "Independent ACME commit differs from the held evidence");
      return { commitObservedAtUnixMs };
    }),
    selectEvidence(body) {
      const claimId = body.claimId ?? body.attemptId;
      if (!enrollment || (body.attemptId !== undefined && body.claimId !== undefined && body.attemptId !== body.claimId) ||
          !Array.isArray(body.evidenceItems) || body.evidenceItems.length !== 1) return false;
      const [item] = body.evidenceItems;
      if (item?.eventType !== "validation.passed" || typeof item.fingerprintSha256 !== "string" ||
          !HASH.test(item.fingerprintSha256) || !Array.isArray(item.metadata)) return false;
      const fields = new Map();
      for (const field of item.metadata) {
        if (typeof field?.name !== "string" || fields.has(field.name)) return false;
        fields.set(field.name, field.value);
      }
      const matches = fields.get("step") === "acme-store-receipt" && fields.get("state") === "issued" &&
        fields.get("enrollmentId") === enrollment.enrollmentId && fields.get("requestSha256") === enrollment.requestSha256 &&
        (!claimRoute || fields.get("containerName") === enrollment.containerName);
      if (!matches || faultMode === "pre-send") return matches;
      assert.match(fields.get("receiptId"), UUID);
      assert.equal(item.evidenceId, createHash("sha256").update(`acme-store-evidence:${fields.get("receiptId")}:${claimId}`).digest("hex"));
      return { ...enrollment, receiptId: fields.get("receiptId"), clientEvidenceId: item.evidenceId,
        fingerprintSha256: item.fingerprintSha256 };
    },
  });
  return Object.freeze({
    ...gateway,
    faultMode,
    expectClaim({ agentId, agentRowId, workspaceId, jobId, enrollmentId, requestSha256, publicKeyPem, signingKeyId }) {
      assert.ok(claimRoute && !expectedClaim, "An original ACME claim route must be configured exactly once");
      gateway.claimSignal.throwIfAborted();
      for (const id of [workspaceId, jobId, enrollmentId]) assert.match(id, UUID);
      assert.ok(typeof agentId === "string" && agentId.length > 0 && agentId.length <= 128);
      assert.match(requestSha256, HASH);
      assert.match(signingKeyId, /^[A-Za-z0-9_.:-]{1,128}$/);
      assert.ok(typeof publicKeyPem === "string" && publicKeyPem.length <= 2048);
      if (ingress) {
        assert.match(agentRowId, UUID);
        const key = createPublicKey(publicKeyPem);
        assert.equal(key.asymmetricKeyType, "ed25519");
        assert.equal(createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex"),
          ingress.signingKeySpkiSha256, "Original ACME job signing key changed");
      }
      expectedClaim = Object.freeze({ agentId, agentRowId, workspaceId, jobId, enrollmentId, requestSha256, publicKeyPem, signingKeyId });
    },
    readOriginalClaim() {
      gateway.claimSignal?.throwIfAborted();
      assert.ok(originalClaim, "No signed original ACME claim has been observed");
      return originalClaim;
    },
    expectContinuation({ jobId }) {
      assert.ok(originalClaim && !continuationJobId &&
        (faultMode === "pre-send" ? gateway.observation().refusedEvidence > 0 : gateway.readFirstAcknowledgementLoss()),
        "An observed issued refusal is required before selecting one ACME continuation");
      gateway.claimSignal.throwIfAborted();
      assert.match(jobId, UUID);
      assert.notEqual(jobId, originalClaim.jobId, "The continuation requires a fresh job");
      continuationJobId = jobId;
    },
    readContinuationClaim() {
      gateway.claimSignal?.throwIfAborted();
      assert.ok(continuationClaim, "No signed ACME continuation claim has been observed");
      return continuationClaim;
    },
    arm({ jobId, claimId, enrollmentId, requestSha256 }) {
      assert.equal(claimRoute, undefined, "The owned ACME route requires original signed claim readback");
      assert.equal(enrollment, undefined, "The issued evidence outage is already bound");
      assert.match(enrollmentId, UUID);
      assert.match(requestSha256, HASH);
      gateway.arm(jobId, claimId);
      enrollment = { enrollmentId, requestSha256 };
    },
  });
}

function createRunDnsName(zone) {
  assert.match(zone, /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/);
  return `tt-acme-${randomBytes(12).toString("hex")}.${zone}`;
}

function readCandidateArchive(archivePath, expectedSha256) {
  assert.ok(path.isAbsolute(archivePath), "A local candidate archive path is required");
  assert.match(expectedSha256, HASH, "The immutable agent archive digest is required");
  const actual = createHash("sha256").update(fs.readFileSync(archivePath)).digest("hex");
  assert.equal(actual, expectedSha256, "Agent archive does not match the candidate");
  return actual;
}

function validateCaptureBaseline(counter) {
  assert.equal(counter?.coverageComplete, true, "Independent capture must cover the whole run");
  assert.match(counter.captureId, CAPTURE);
  for (const key of ["orders", "keygens", "accepts"]) {
    assert.ok(Number.isSafeInteger(counter[key]) && counter[key] >= 0, "Invalid " + key + " count");
  }
}

function validateCaBaseline(ca, dnsName) {
  assert.ok(["independent-ca", "isolated-ca-proxy"].includes(ca?.source));
  assert.equal(ca.coverageComplete, true, "CA observation must cover the whole run");
  assert.match(ca.coverageId, CAPTURE);
  assert.equal(ca.dnsName, dnsName);
  assert.equal(ca.ordersForDns, 0, "The run DNS must not have an earlier CA order");
  assert.equal(ca.finalizedOrdersForDns, 0);
}

function validateCaCheckpoint(ca, baseline, dnsName) {
  assert.equal(ca?.source, baseline.source);
  assert.equal(ca.coverageComplete, true, "CA observation must have complete independently verified coverage");
  assert.match(ca.coverageId, CAPTURE);
  assert.equal(ca.coverageId, baseline.coverageId);
  assert.equal(ca.dnsName, dnsName);
  assert.equal(ca.ordersForDns, 1, "Count all CA orders for this unique DNS name");
  assert.equal(ca.finalizedOrdersForDns, 1);
  assert.ok(typeof ca.orderId === "string" && ca.orderId.length > 0);
  assert.match(ca.fingerprintSha256, HASH, "The CA must independently identify the issued leaf");
}

function validateCounter(before, fault, after) {
  for (const counter of [before, fault, after]) {
    assert.equal(counter?.coverageComplete, true, "Independent capture must cover the whole run");
    assert.match(counter.captureId, CAPTURE);
    for (const key of ["orders", "keygens", "accepts"]) {
      assert.ok(Number.isSafeInteger(counter[key]) && counter[key] >= 0, `Invalid ${key} count`);
    }
  }
  assert.equal(before.captureId, fault.captureId);
  assert.equal(before.captureId, after.captureId);
  assert.equal(fault.orders - before.orders, 1, "The initial attempt must create exactly one order");
  assert.equal(fault.keygens - before.keygens, 1, "The initial attempt must create exactly one key");
  assert.equal(fault.accepts, before.accepts, "These interruptions occur before native acceptance");
  assert.equal(after.orders, fault.orders, "Recovery must not create another order");
  assert.equal(after.keygens, fault.keygens, "Recovery must not create another key");
  assert.ok(after.accepts >= fault.accepts, "Native counts cannot go backwards");
}

function validateFault(phase, fault, candidateSha256, caAtFault) {
  assert.equal(fault?.phase, phase);
  assert.equal(fault.candidateSha256, candidateSha256);
  assert.equal(fault.nativeIdentity, "LocalSystem");
  assert.equal(fault.noIis, true);
  assert.equal(fault.nativeProcessDrained, true, "Native process drainage must be confirmed before recovery");
  assert.equal(fault.caFinalizationObserved, true);
  assert.match(fault.containerName, CONTAINER);
  assert.match(fault.csrSpkiSha256, HASH);
  assert.equal(fault.keySpkiSha256, fault.csrSpkiSha256);
  assert.equal(fault.machineKey, true);
  assert.equal(fault.nonExportable, true);
  assert.equal(fault.keyPossessionVerified, true);
  assert.equal(fault.leafDurable, phase === "after-save-upload-lost");
  assert.equal(fault.evidenceUploadDropped, phase === "after-save-upload-lost");
  if (fault.leafDurable) {
    assert.match(fault.fingerprintSha256, HASH);
    assert.equal(fault.fingerprintSha256, caAtFault.fingerprintSha256);
    assert.equal(fault.leafSpkiSha256, fault.csrSpkiSha256);
  }
}

function verifyCrashRecovery({ phase, dnsName, candidateSha256, before, atFault, after, caBefore, caAtFault, caAfter, fault, recovered, inventory }) {
  assert.ok(PHASES.includes(phase));
  assert.match(dnsName, /^tt-acme-[a-f0-9]{24}\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/);
  assert.match(candidateSha256, HASH);
  validateCounter(before, atFault, after);
  validateCaBaseline(caBefore, dnsName);
  for (const ca of [caAtFault, caAfter]) validateCaCheckpoint(ca, caBefore, dnsName);
  assert.equal(caAtFault.orderId, caAfter.orderId);
  assert.equal(caAtFault.fingerprintSha256, caAfter.fingerprintSha256);
  assert.equal(caAtFault.source, caAfter.source);
  assert.equal(caAtFault.coverageId, caAfter.coverageId);
  assert.equal(caBefore.source, caAtFault.source);
  assert.equal(caBefore.coverageId, caAtFault.coverageId);
  validateFault(phase, fault, candidateSha256, caAtFault);
  assert.equal(recovered?.containerName, fault.containerName);
  assert.equal(recovered.csrSpkiSha256, fault.csrSpkiSha256);
  assert.equal(recovered.keySpkiSha256, fault.csrSpkiSha256);
  assert.equal(recovered.machineKey, true);
  assert.equal(recovered.nonExportable, true);
  assert.equal(recovered.keyPossessionVerified, true);
  assert.ok(["installed", "uncertain"].includes(recovered.outcome));
  if (phase === "after-save-upload-lost") assert.equal(recovered.outcome, "installed");
  assert.equal(inventory?.serviceVerified, false);
  assert.equal(inventory.provisioningRegistrations, 1);
  if (recovered.outcome === "installed") {
    assert.match(recovered.fingerprintSha256, HASH);
    assert.equal(recovered.leafSpkiSha256, fault.csrSpkiSha256);
    assert.equal(recovered.store, "LocalMachine\\My");
    assert.equal(recovered.fingerprintSha256, caAfter.fingerprintSha256);
    if (fault.leafDurable) assert.equal(recovered.fingerprintSha256, fault.fingerprintSha256);
    assert.equal(inventory.promotions, 1);
    assert.equal(inventory.fingerprintSha256, recovered.fingerprintSha256);
    assert.equal(after.accepts - atFault.accepts, 1, "Recovery must accept the original leaf once");
  } else {
    assert.equal(phase, "after-finalization-before-save");
    assert.equal(recovered.outcomeVisible, true);
    assert.equal(inventory.promotions, 0);
    assert.equal(after.accepts, atFault.accepts, "An uncertain outcome must not install a leaf");
  }
  return true;
}

// Records contain only explicitly selected public identity and status facts.
function publicFacts(value) {
  const out = {};
  if (!value || typeof value !== "object") return out;
  for (const key of ["candidateSha256", "csrSpkiSha256", "keySpkiSha256", "fingerprintSha256", "leafSpkiSha256"]) {
    if (typeof value[key] === "string" && HASH.test(value[key])) out[key] = value[key];
  }
  for (const key of ["coverageComplete", "noIis", "nativeProcessDrained", "caFinalizationObserved", "machineKey", "nonExportable", "keyPossessionVerified", "leafDurable", "evidenceUploadDropped", "outcomeVisible", "serviceVerified"]) {
    if (typeof value[key] === "boolean") out[key] = value[key];
  }
  for (const key of ["orders", "keygens", "accepts", "ordersForDns", "finalizedOrdersForDns", "provisioningRegistrations", "promotions"]) {
    if (Number.isSafeInteger(value[key]) && value[key] >= 0) out[key] = value[key];
  }
  for (const key of ["captureId", "coverageId"]) {
    if (typeof value[key] === "string" && CAPTURE.test(value[key])) out[key] = value[key];
  }
  if (PHASES.includes(value.phase)) out.phase = value.phase;
  if (typeof value.dnsName === "string" && /^tt-acme-[a-f0-9]{24}\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(value.dnsName)) out.dnsName = value.dnsName;
  if (typeof value.containerName === "string" && CONTAINER.test(value.containerName)) out.containerName = value.containerName;
  if (typeof value.orderId === "string" && /^[a-zA-Z0-9_-]{1,128}$/.test(value.orderId)) out.orderId = value.orderId;
  if (["independent-ca", "isolated-ca-proxy"].includes(value.source)) out.source = value.source;
  if (["installed", "uncertain"].includes(value.outcome)) out.outcome = value.outcome;
  if (value.nativeIdentity === "LocalSystem") out.nativeIdentity = value.nativeIdentity;
  if (value.store === "LocalMachine\\My") out.store = value.store;
  return out;
}

// Observer signals must abort as soon as coverage is lost. The native fixture
// must terminate and drain its external work when that happens.
async function runObservedAction(fixture, signal, action, options) {
  assert.equal(signal.aborted, false, "Observation coverage was lost before the action");
  let onAbort;
  const aborted = new Promise(resolve => {
    onAbort = () => resolve({ aborted: true });
    signal.addEventListener("abort", onAbort, { once: true });
  });
  const settled = Promise.resolve().then(() => {
    signal.throwIfAborted();
    return action({ ...options, signal });
  }).then(
    value => ({ value }),
    reason => ({ error: reason instanceof Error ? reason : new Error("Observed action rejected", { cause: reason }) }),
  );
  try {
    const result = await Promise.race([settled, aborted]);
    if (result.aborted || signal.aborted || result.error) {
      const coverageLost = result.aborted || signal.aborted;
      const errors = coverageLost ? [new Error("Observation coverage was lost during the action")] : [result.error];
      let drainTimer, drainageProven = false;
      try {
        const drainTimeout = new Promise((_, reject) => {
          drainTimer = setTimeout(() => reject(new Error("Interrupted action drainage timed out")), 5000);
        });
        const drain = await Promise.race([Promise.resolve().then(() => fixture.abortAndDrainAction(options)), drainTimeout]);
        assert.equal(drain?.drained, true, "Interrupted action drainage must be confirmed");
        drainageProven = true;
      } catch (error) { errors.push(error); }
      finally { clearTimeout(drainTimer); }
      let settleTimer;
      const timeout = new Promise(resolve => { settleTimer = setTimeout(() => resolve({ timeout: true }), 5000); });
      const stopped = await Promise.race([settled, timeout]);
      clearTimeout(settleTimer);
      if (stopped.timeout) errors.push(new Error("Interrupted action did not settle after drainage"));
      else if (stopped.error && stopped.error !== result.error) errors.push(stopped.error);
      const failure = new AggregateError(errors, coverageLost ? "Observation coverage lost during action" : "Observed action failed");
      // A timeout or unproven termination is not evidence that work stopped.
      // The caller must retain the observers and require operator intervention.
      failure.preserveObservers = !drainageProven || Boolean(stopped.timeout);
      throw failure;
    }
    return result.value;
  } finally {
    signal.removeEventListener("abort", onAbort);
  }
}

async function exerciseSyntheticCoordinator({ fixture, archivePath, archiveSha256, zone }) {
  assert.equal(process.platform, "win32", "A real Windows member is required");
  assert.equal(process.env.CERTOPS_WINDOWS_DISPOSABLE_HOST, "1", "A disposable lab host is required");
  for (const key of ["inspectHost", "prepareRun", "createCapture", "issueAndInterrupt", "createCaObservation",
    "restartAndRecover", "readInventory", "persistEvidence", "readEvidence", "abortAndDrainAction"]) {
    assert.equal(typeof fixture?.[key], "function", "Missing native lab hook: " + key);
  }
  const candidateSha256 = readCandidateArchive(archivePath, archiveSha256);
  const host = await fixture.inspectHost({ candidateSha256 });
  assert.equal(host?.nativeIdentity, "LocalSystem");
  assert.equal(host.noIis, true);
  assert.equal(host.agentArchiveSha256, candidateSha256);
  assert.equal(host.storeOnlyAcmeCapability, true, "The candidate must declare the qualification capability");
  const results = [], receiptIds = new Set();
  for (const phase of PHASES) {
    const dnsName = createRunDnsName(zone);
    let capture, captureCreated = false, captureId, caObservation, caCreated = false, caId, bodyError;
    let lastCounter, lastCa, caBefore, pendingResult, finalCounter, finalCa, preserveObservers = false;
    let point = "starting";
    // Actual flush and independent readback must be verified in the native
    // fixture; these interface assertions alone are not qualification proof.
    const persist = async (stage, facts = {}) => {
      const recordJson = JSON.stringify({ schema: 1, phase, dnsName, candidateSha256, stage, ...facts });
      const sha256 = createHash("sha256").update(recordJson, "utf8").digest("hex");
      const saved = await fixture.persistEvidence({ recordJson, sha256 });
      assert.equal(saved?.flushed, true, "Evidence flush must be confirmed");
      assert.match(saved.receiptId, CAPTURE);
      assert.equal(receiptIds.has(saved.receiptId), false, "Evidence receipt was reused");
      receiptIds.add(saved.receiptId);
      const readback = await fixture.readEvidence({ receiptId: saved.receiptId });
      assert.equal(typeof readback, "string", "Evidence must be independently read back");
      assert.equal(readback, recordJson, "Evidence readback differs");
      assert.equal(createHash("sha256").update(readback, "utf8").digest("hex"), sha256);
    };
    try {
      await persist("starting");
      point = "capture-start";
      // Factories must be side-effect-free; resource creation belongs in start.
      capture = await fixture.createCapture({ phase, dnsName, candidateSha256 });
      captureCreated = true;
      assert.equal(typeof capture?.start, "function", "Native capture start is required");
      assert.equal(typeof capture?.read, "function", "Native operation capture is required");
      assert.equal(typeof capture?.stop, "function", "Native capture cleanup is required");
      point = "ca-start";
      caObservation = await fixture.createCaObservation({ phase, dnsName, candidateSha256 });
      caCreated = true;
      assert.equal(typeof caObservation?.start, "function", "CA observation start is required");
      assert.equal(typeof caObservation?.read, "function", "CA observation read is required");
      assert.equal(typeof caObservation?.stop, "function", "CA observation cleanup is required");
      await caObservation.start();
      caBefore = await caObservation.read({ phase, dnsName, boundary: "before-capture" });
      caId = typeof caBefore?.coverageId === "string" && CAPTURE.test(caBefore.coverageId) ? caBefore.coverageId : null;
      validateCaBaseline(caBefore, dnsName);
      lastCa = caBefore;
      point = "capture-start";
      await capture.start();
      assert.ok(capture.signal instanceof AbortSignal && caObservation.signal instanceof AbortSignal, "Independent observation loss signals are required");
      const observationSignal = AbortSignal.any([capture.signal, caObservation.signal]);
      assert.equal(observationSignal.aborted, false, "Observation coverage lost during startup");
      const before = await capture.read();
      captureId = typeof before?.captureId === "string" && CAPTURE.test(before.captureId) ? before.captureId : null;
      validateCaptureBaseline(before);
      for (const key of ["orders", "keygens", "accepts"]) assert.equal(before[key], 0, "Native capture baseline must be empty");
      lastCounter = before;
      const caReady = await caObservation.read({ phase, dnsName, boundary: "after-capture-start" });
      validateCaBaseline(caReady, dnsName);
      assert.equal(caReady.source, caBefore.source);
      assert.equal(caReady.coverageId, caBefore.coverageId, "CA observation changed during capture startup");
      lastCa = caReady;
      await persist("baseline", { capture: publicFacts(before), ca: publicFacts(caReady) });
      point = "prepare";
      await runObservedAction(fixture, observationSignal, fixture.prepareRun, { phase, dnsName, candidateSha256 });
      const prepared = await capture.read();
      validateCaptureBaseline(prepared);
      assert.equal(prepared.captureId, before.captureId, "Native capture changed during preparation");
      lastCounter = prepared;
      for (const key of ["orders", "keygens", "accepts"]) {
        assert.equal(prepared[key], before[key], "Native operations occurred during preparation");
      }
      const caPrepared = await caObservation.read({ phase, dnsName, boundary: "after-prepare" });
      validateCaBaseline(caPrepared, dnsName);
      assert.equal(caPrepared.source, caBefore.source, "CA source changed during preparation");
      assert.equal(caPrepared.coverageId, caBefore.coverageId, "CA observation changed during preparation");
      lastCa = caPrepared;
      await persist("prepared", { capture: publicFacts(prepared), ca: publicFacts(caPrepared) });
      point = "issue";
      const fault = await runObservedAction(fixture, observationSignal, fixture.issueAndInterrupt, { phase, dnsName, candidateSha256 });
      await persist("fault-observed", { fault: publicFacts(fault) });
      point = "fault-check";
      const atFault = await capture.read();
      validateCounter(before, atFault, atFault);
      lastCounter = atFault;
      const caAtFault = await caObservation.read({ phase, dnsName });
      validateCaCheckpoint(caAtFault, caBefore, dnsName);
      lastCa = caAtFault;
      validateFault(phase, fault, candidateSha256, caAtFault);
      await persist("fault-verified", { capture: publicFacts(atFault), ca: publicFacts(caAtFault), fault: publicFacts(fault) });
      point = "recovery-check";
      const beforeRecovery = await capture.read();
      validateCounter(before, atFault, beforeRecovery);
      assert.equal(beforeRecovery.accepts, atFault.accepts, "Unexpected acceptance before recovery");
      lastCounter = beforeRecovery;
      const caBeforeRecovery = await caObservation.read({ phase, dnsName, boundary: "before-recovery" });
      validateCaCheckpoint(caBeforeRecovery, caBefore, dnsName);
      assert.equal(caBeforeRecovery.orderId, caAtFault.orderId, "CA order changed before recovery");
      assert.equal(caBeforeRecovery.fingerprintSha256, caAtFault.fingerprintSha256, "CA leaf changed before recovery");
      lastCa = caBeforeRecovery;
      point = "recover";
      const recovered = await runObservedAction(fixture, observationSignal, fixture.restartAndRecover, { phase, dnsName, fault });
      await persist("recovery-observed", { recovered: publicFacts(recovered) });
      point = "verify";
      const after = await capture.read();
      const caAfter = await caObservation.read({ phase, dnsName });
      const inventory = await fixture.readInventory({ phase, dnsName, fault, recovered });
      const evidence = { phase, dnsName, candidateSha256, before, atFault, after, caBefore, caAtFault, caAfter, fault, recovered, inventory };
      verifyCrashRecovery(evidence);
      lastCounter = after;
      lastCa = caAfter;
      await persist("pre-drain-validated", { capture: publicFacts(after), ca: publicFacts(caAfter),
        recovered: publicFacts(recovered), inventory: publicFacts(inventory) });
      pendingResult = { phase, dnsName, candidateSha256, before: publicFacts(before), atFault: publicFacts(atFault),
        after: publicFacts(after), caBefore: publicFacts(caBefore), caAtFault: publicFacts(caAtFault),
        caAfter: publicFacts(caAfter), fault: publicFacts(fault), recovered: publicFacts(recovered),
        inventory: publicFacts(inventory) };
      assert.equal(observationSignal.aborted, false, "Observation coverage lost before drainage");
      point = "cleanup";
    } catch (error) {
      preserveObservers = error?.preserveObservers === true;
      bodyError = error;
      try { await persist("failed", { point, code: "QUALIFICATION_FAILED" }); }
      catch (persistError) { bodyError = new AggregateError([error, persistError], "Qualification and failure evidence persistence failed"); }
      throw bodyError;
    } finally {
      const errors = [];
      if (preserveObservers) {
        try { await persist("observers-preserved", { code: "OPERATOR_INTERVENTION_REQUIRED" }); }
        catch (error) { throw new AggregateError([bodyError, error], "Observers retained; intervention evidence persistence failed"); }
      } else {
      // Keep the CA observer active until the native capture has drained.
      if (captureCreated) {
        try {
          assert.equal(typeof capture?.stop, "function", "Native capture cleanup is required");
          const receipt = await capture.stop();
          assert.equal(receipt?.drained, true, "Native capture drainage must be confirmed");
          assert.match(receipt.captureId, CAPTURE);
          if (captureId) assert.equal(receipt.captureId, captureId, "Native capture changed during cleanup");
          finalCounter = receipt.finalCounter;
          if (!bodyError) {
            validateCaptureBaseline(finalCounter);
            assert.equal(finalCounter.captureId, lastCounter.captureId);
            for (const key of ["orders", "keygens", "accepts"]) {
              assert.equal(finalCounter[key], lastCounter[key], "Native operations occurred during drainage");
            }
          }
        } catch (error) { errors.push(error); }
      }
      if (caCreated) {
        try {
          assert.equal(typeof caObservation?.stop, "function", "CA observation cleanup is required");
          const receipt = await caObservation.stop();
          assert.equal(receipt?.drained, true, "CA observation drainage must be confirmed");
          assert.match(receipt.coverageId, CAPTURE);
          if (caId) assert.equal(receipt.coverageId, caId, "CA observation changed during cleanup");
          finalCa = receipt.finalObservation;
          if (!bodyError) {
            validateCaCheckpoint(finalCa, caBefore, dnsName);
            assert.equal(finalCa.orderId, lastCa.orderId, "CA order changed during drainage");
            assert.equal(finalCa.fingerprintSha256, lastCa.fingerprintSha256, "CA leaf changed during drainage");
          }
        } catch (error) { errors.push(error); }
      }
      try {
        if (errors.length || bodyError) {
          await persist("cleanup-failed", { code: errors.length ? "OBSERVER_CLEANUP_FAILED" : "QUALIFICATION_FAILED",
            capture: publicFacts(finalCounter), ca: publicFacts(finalCa) });
        } else {
          await persist("completed", { code: "OBSERVERS_DRAINED", capture: publicFacts(finalCounter), ca: publicFacts(finalCa) });
        }
      } catch (error) { errors.push(error); }
      if (errors.length) {
        if (bodyError) errors.unshift(bodyError);
        if (errors.length === 1) throw errors[0];
        throw new AggregateError(errors, "Qualification and observer cleanup failed");
      }
      }
    }
    results.push(pendingResult);
  }
  return results;
}

const QUALIFICATION_CLOSED = "Native ACME qualification is unavailable: real observation and action drainage are not qualified";

function qualificationClosed() {
  return new Error(QUALIFICATION_CLOSED);
}

// A LocalSystem label, a drained boolean, or a caller-built SCM object is not
// a live read. The campaign has to carry the actors those reads consume.
function liveCampaignReady(campaign) {
  if (!campaign || typeof campaign !== "object" || Array.isArray(campaign)) return false;
  if (typeof campaign.openPhase !== "function") return false;
  if (typeof campaign.persistEvidence !== "function" || typeof campaign.readEvidence !== "function") return false;
  if (typeof campaign.archivePath !== "string" || typeof campaign.archiveSha256 !== "string") return false;
  if (!Buffer.isBuffer(campaign.custodyBytes) || !campaign.custody || typeof campaign.custody !== "object") return false;
  const windows = campaign.windows;
  if (!windows || typeof windows.publisherProfileEku !== "string" || !windows.installed) return false;
  if (typeof windows.installed.root !== "string" || typeof windows.installed.config !== "string") return false;
  return true;
}

function phaseReady(phase) {
  if (!phase || typeof phase !== "object" || typeof phase.dnsName !== "string") return false;
  if (!(phase.signal instanceof AbortSignal) || typeof phase.readRefusal !== "function") return false;
  if (typeof phase.inspectHost !== "function" || typeof phase.inspectKey !== "function") return false;
  for (const observer of [phase.capture, phase.caObservation]) {
    if (!observer || typeof observer.start !== "function" || typeof observer.read !== "function" ||
      typeof observer.stop !== "function" || !(observer.signal instanceof AbortSignal)) return false;
  }
  const termination = phase.termination;
  if (!termination || !Array.isArray(termination.readers) || !Array.isArray(termination.handles) ||
    !(termination.compensation instanceof Promise) || !termination.readContext) return false;
  if (typeof termination.scm?.readService !== "function" || !(termination.scm.exited instanceof Promise)) return false;
  for (const actors of [phase.interruption, phase.restartInterruption]) {
    if (!actors || typeof actors !== "object") return false;
    for (const key of ["retentionAdmission", "processBinding", "review", "securityReader", "etwActor", "media"]) {
      if (actors[key] == null) return false;
    }
  }
  const restart = phase.restart;
  if (typeof restart?.recovery?.selectContinuation !== "function" || typeof restart.recovery.readController !== "function" ||
    typeof restart.readInstalled !== "function" || typeof restart.observer?.checkAfterRestart !== "function" ||
    !restart.service || !restart.binding || !restart.original) {
    return false;
  }
  return true;
}

// Succeeds only when, before either observer stops, the live reads prove all of
// the following: continuous independent capture; both original interruptions
// (after finalization, before save; and after save with committed ACK loss)
// and their drainage; persistent evidence with an independent readback;
// installed files and runtime compared with the candidate archive; service
// process token SID S-1-5-18 from the Windows owner read; and a quiescent
// agent service with no active work that cannot dispatch another operation.
// readAcmeRestart establishes that quiescence through checkAcmeRestartQuiescence
// and observeAcmeCampaignTermination. A LocalSystem string, nativeProcessDrained,
// or a Stopped SCM snapshot taken after an observer stops does not qualify.
// Settlement or drainage of a JavaScript hook does not establish quiescence.
async function qualifyCrashRecovery(campaign) {
  if (!liveCampaignReady(campaign)) throw qualificationClosed();
  const { verifyAcmeStoreWindowsReadback } = require("../../../scripts/certops-acme-store-media-intake.cjs");
  const { observeAcmeCampaignTermination } = require("../../../infra/certops-adcs/store-acme-termination-contract.cjs");
  const { createAcmeOriginalInterruption, readProtectedAcmeScenario } =
    require("../../../infra/certops-adcs/store-acme-original-interruption.cjs");
  const { readAcmeRestart, verifyAcmeRestartRoles } = require("../../../infra/certops-adcs/store-acme-restart-readbacks.cjs");
  const { verifyAcmeRetentionAdmission } = require("../../../infra/certops-adcs/store-acme-retention-admission.cjs");
  const candidateSha256 = readCandidateArchive(campaign.archivePath, campaign.archiveSha256);
  const scenarios = [
    { phase: "after-finalization-before-save" },
    { phase: "after-save-upload-lost", faultMode: "committed-ack-loss" },
  ];
  const receipts = new Set();
  const results = [];
  for (const spec of scenarios) {
    const scenario = readProtectedAcmeScenario(spec);
    let phase, bodyError, captureStarted = false, caStarted = false, observersOpen = false;
    try {
      phase = await campaign.openPhase(scenario);
      if (!phaseReady(phase)) throw qualificationClosed();
      observersOpen = true;
      const scm = {
        ...phase.termination.scm,
        async readService(context) {
          assert.equal(observersOpen, true, "A Stopped SCM snapshot after an observer stops is not quiescence");
          assert.notEqual(phase.capture.stopped, true, "A Stopped SCM snapshot after an observer stops is not quiescence");
          assert.notEqual(phase.caObservation.stopped, true, "A Stopped SCM snapshot after an observer stops is not quiescence");
          return phase.termination.scm.readService(context);
        },
      };
      const persist = async (stage, facts) => {
        assert.equal(observersOpen, true, "Evidence readback must finish before either observer stops");
        const recordJson = JSON.stringify({ schema: 1, phase: scenario.phase, dnsName: phase.dnsName, candidateSha256, stage, ...facts });
        const sha256 = createHash("sha256").update(recordJson, "utf8").digest("hex");
        const saved = await campaign.persistEvidence({ recordJson, sha256 });
        assert.equal(saved?.flushed, true, "Evidence flush must be confirmed");
        assert.match(saved.receiptId, CAPTURE);
        assert.equal(receipts.has(saved.receiptId), false, "Evidence receipt was reused");
        receipts.add(saved.receiptId);
        const readback = await campaign.readEvidence({ receiptId: saved.receiptId });
        assert.equal(readback, recordJson, "Evidence readback differs");
        assert.equal(createHash("sha256").update(readback, "utf8").digest("hex"), sha256);
        assert.equal(observersOpen, true, "Evidence readback must finish before either observer stops");
      };
      await phase.caObservation.start();
      caStarted = true;
      await phase.capture.start();
      captureStarted = true;
      assert.equal(phase.capture.signal.aborted, false, "Independent capture was already withdrawn");
      assert.equal(phase.caObservation.signal.aborted, false, "CA observation was already withdrawn");
      const caBefore = await phase.caObservation.read({ phase: scenario.phase, dnsName: phase.dnsName, boundary: "before-capture" });
      validateCaBaseline(caBefore, phase.dnsName);
      const before = await phase.capture.read();
      validateCaptureBaseline(before);
      for (const key of ["orders", "keygens", "accepts"]) assert.equal(before[key], 0, "Native capture baseline must be empty");
      await persist("baseline", { capture: publicFacts(before), ca: publicFacts(caBefore) });
      await observeAcmeCampaignTermination({
        scope: "acme-restart", lease: phase.signal, readers: phase.termination.readers, handles: phase.termination.handles,
        scm, compensation: phase.termination.compensation, readContext: phase.termination.readContext,
      });
      const admitted = verifyAcmeRetentionAdmission(phase.interruption.retentionAdmission);
      assert.equal(admitted.binding.archiveSha256, candidateSha256, "The admitted archive differs from the candidate");
      const hostObservation = await phase.inspectHost({ candidateSha256, signal: phase.signal });
      assert.equal(typeof hostObservation?.noIis, "boolean", "Live host IIS absence observation is required");
      let windowsProof, faultRefusal, faultHeld;
      const interruption = createAcmeOriginalInterruption({
        ...phase.interruption, scm, phase: scenario.phase, faultMode: scenario.faultMode,
        restartQuiescence: false, signal: phase.signal,
      });
      const restartWitness = createAcmeOriginalInterruption({
        ...phase.restartInterruption, scm, phase: scenario.phase, faultMode: scenario.faultMode,
        restartQuiescence: true, signal: phase.signal,
      });
      const drainage = await interruption.run({
        async startOriginalService(attempt) {
          attempt.throwIfAborted();
          assert.equal(observersOpen, true, "Installed readback must finish before either observer stops");
          if (typeof phase.noteOriginalRunning === "function") await phase.noteOriginalRunning();
          windowsProof = verifyAcmeStoreWindowsReadback(campaign.custodyBytes, campaign.custody, {
            publisherProfileEku: campaign.windows.publisherProfileEku,
            installed: campaign.windows.installed,
            ...(campaign.windows.pwshPath ? { pwshPath: campaign.windows.pwshPath } : {}),
          });
          assert.equal(windowsProof.packageSha256, candidateSha256, "Installed files differ from the candidate archive");
          assert.equal(windowsProof.qualificationProfile, "acme-store");
          assert.equal(windowsProof.scope, "acme-store-signed-installed-readback");
          for (const lifetime of [windowsProof.service?.hostLifetime, windowsProof.service?.workerLifetime]) {
            assert.equal(lifetime?.sid, "S-1-5-18", "Service process token SID must be S-1-5-18");
          }
          return {
            scope: "acme-store-signed-installed-readback", memberVmId: admitted.binding.memberVmId, archiveSha256: candidateSha256,
            service: { hostLifetime: windowsProof.service.hostLifetime, workerLifetime: windowsProof.service.workerLifetime },
          };
        },
        async readRefusal(attempt) {
          const checkpoint = await phase.readRefusal(attempt);
          assert.equal(typeof checkpoint?.readHeldCheckpoint, "function", "Original held checkpoint read is required");
          faultRefusal = checkpoint;
          return { ...checkpoint, async readHeldCheckpoint(heldSignal) {
            const held = await checkpoint.readHeldCheckpoint(heldSignal);
            faultHeld = held;
            return held;
          } };
        },
      });
      assert.equal(drainage.captureId, before.captureId, "Interruption drainage belongs to another capture");
      assert.equal(drainage.archiveSha256, candidateSha256);
      assert.ok(faultHeld?.journal, "Original held checkpoint observation is required");
      const faultJournal = faultHeld.journal;
      assert.match(faultJournal.containerName, CONTAINER);
      assert.match(faultJournal.csrSpkiSha256, HASH);
      const atFault = await phase.capture.read();
      const caAtFault = await phase.caObservation.read({ phase: scenario.phase, dnsName: phase.dnsName });
      const faultKey = await phase.inspectKey({ containerName: faultJournal.containerName, stage: "at-fault", signal: phase.signal });
      assert.equal(faultKey?.containerName, faultJournal.containerName, "Fault key observation belongs to another container");
      let controllerReadback, restartHeld;
      const rawReadController = phase.restart.recovery.readController;
      const rawReadRestartHeld = phase.restart.readHeldCheckpoint ?? phase.restart.recovery.readHeldCheckpoint;
      const wrappedRestart = {
        ...phase.restart,
        recovery: {
          ...phase.restart.recovery,
          async readController(context) {
            controllerReadback = await rawReadController(context);
            return controllerReadback;
          },
          ...(phase.restart.readHeldCheckpoint ? {} : {
            async readHeldCheckpoint(context) {
              restartHeld = await rawReadRestartHeld(context);
              return restartHeld;
            },
          }),
        },
        ...(phase.restart.readHeldCheckpoint ? {
          async readHeldCheckpoint(context) {
            restartHeld = await rawReadRestartHeld(context);
            return restartHeld;
          },
        } : {}),
      };
      const active = verifyAcmeRestartRoles(wrappedRestart.recovery, phase.signal, !wrappedRestart.results, wrappedRestart.readHeldCheckpoint);
      const restart = await readAcmeRestart({
        ...wrappedRestart, scm, signal: active, phase: scenario.phase, drained: drainage, before, atFault, restartWitness,
        readers: phase.termination.readers, handles: phase.termination.handles, compensation: phase.termination.compensation,
      });
      assert.ok(restart.quiescence?.sessionGuid, "JavaScript hook drainage is not agent quiescence");
      assert.notEqual(restart.quiescence.sessionGuid, drainage.sessionGuid, "Restart cannot reuse original process drainage");
      assert.ok(controllerReadback && typeof controllerReadback === "object", "Independent controller recovery readback is required");
      assert.ok(restartHeld?.journal && restartHeld?.store, "Restart held checkpoint readback is required");
      const after = await phase.capture.read();
      const caAfter = await phase.caObservation.read({ phase: scenario.phase, dnsName: phase.dnsName });
      const recoveredJournal = restartHeld.journal;
      const recoveredKey = await phase.inspectKey({
        containerName: recoveredJournal.containerName, stage: "after-restart", signal: phase.signal,
      });
      assert.equal(recoveredKey?.containerName, recoveredJournal.containerName, "Recovered key observation belongs to another container");
      const nativeIdentity = windowsProof.service.hostLifetime.sid === "S-1-5-18" &&
        windowsProof.service.workerLifetime.sid === "S-1-5-18" ? phase.restart.service.account : undefined;
      const nativeProcessDrained = HASH.test(drainage.processDrainSha256 ?? "") &&
        HASH.test(drainage.etwSha256 ?? "") &&
        typeof drainage.latestExitFileTime === "string" && drainage.latestExitFileTime.length > 0 &&
        HASH.test(drainage.receiptId ?? "");
      const caFinalizationObserved = caAtFault.finalizedOrdersForDns === 1 &&
        typeof caAtFault.orderId === "string" && caAtFault.orderId.length > 0 &&
        HASH.test(caAtFault.fingerprintSha256 ?? "") &&
        faultRefusal?.order?.finalizedOrdersForDns === 1;
      const leafDurable = faultJournal.state === "issued" && typeof faultJournal.certificatePem === "string";
      const transport = faultRefusal?.transport ?? {};
      const evidenceUploadDropped = transport.faultMode === "committed-ack-loss"
        ? transport.deliveryRestored === false && Number.isSafeInteger(transport.acknowledgementLostAtUnixMs) && transport.forwardedEvidence > 0
        : transport.refusedEvidence > 0 && transport.deliveryRestored === false;
      let faultFingerprint, faultLeafSpki;
      if (leafDurable) {
        const leaf = new X509Certificate(faultJournal.certificatePem);
        faultFingerprint = createHash("sha256").update(leaf.raw).digest("hex");
        faultLeafSpki = createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("hex");
        assert.equal(faultLeafSpki, faultJournal.csrSpkiSha256, "Held leaf key differs from the original request");
        assert.equal(faultFingerprint, caAtFault.fingerprintSha256);
      }
      const installedObserved = restartHeld.store.status === "complete";
      let recoveredFingerprint, recoveredLeafSpki;
      if (installedObserved) {
        assert.equal(typeof recoveredJournal.certificatePem, "string", "Installed checkpoint must carry the durable leaf");
        const leaf = new X509Certificate(recoveredJournal.certificatePem);
        recoveredFingerprint = createHash("sha256").update(leaf.raw).digest("hex");
        recoveredLeafSpki = createHash("sha256").update(leaf.publicKey.export({ type: "spki", format: "der" })).digest("hex");
        assert.equal(recoveredLeafSpki, recoveredJournal.csrSpkiSha256, "Recovered leaf key differs from the original request");
        assert.equal(recoveredFingerprint, restartHeld.store.fingerprintSha256, "Recovered leaf differs from observed machine store");
      }
      const evidence = {
        phase: scenario.phase, dnsName: phase.dnsName, candidateSha256, before, atFault, after, caBefore, caAtFault, caAfter,
        fault: {
          phase: scenario.phase, candidateSha256, nativeIdentity, noIis: hostObservation.noIis,
          nativeProcessDrained, caFinalizationObserved,
          containerName: faultJournal.containerName, csrSpkiSha256: faultJournal.csrSpkiSha256,
          keySpkiSha256: faultKey.keySpkiSha256, machineKey: faultKey.machineKey,
          nonExportable: faultKey.nonExportable, keyPossessionVerified: faultKey.keyPossessionVerified,
          leafDurable, evidenceUploadDropped,
          ...(leafDurable ? { fingerprintSha256: faultFingerprint, leafSpkiSha256: faultLeafSpki } : {}),
        },
        recovered: {
          outcome: controllerReadback.state,
          containerName: recoveredJournal.containerName, csrSpkiSha256: recoveredJournal.csrSpkiSha256,
          keySpkiSha256: recoveredKey.keySpkiSha256, machineKey: recoveredKey.machineKey,
          nonExportable: recoveredKey.nonExportable, keyPossessionVerified: recoveredKey.keyPossessionVerified,
          ...(installedObserved
            ? { fingerprintSha256: recoveredFingerprint, leafSpkiSha256: recoveredLeafSpki, store: restartHeld.store.store }
            : { outcomeVisible: controllerReadback.state === "uncertain" && restart.state === "uncertain" }),
        },
        inventory: {
          provisioningRegistrations: controllerReadback.provisioningRegistrations,
          promotions: controllerReadback.promotions,
          serviceVerified: controllerReadback.serviceVerified,
          ...(controllerReadback.fingerprintSha256 ? { fingerprintSha256: controllerReadback.fingerprintSha256 } : {}),
        },
      };
      verifyCrashRecovery(evidence);
      assert.equal(phase.capture.signal.aborted, false, "Capture stopped before quiescence was proven");
      assert.equal(phase.caObservation.signal.aborted, false, "CA observation stopped before quiescence was proven");
      await persist("quiescent", { capture: publicFacts(after), ca: publicFacts(caAfter), recovered: publicFacts(evidence.recovered) });
      results.push(evidence);
    } catch (error) {
      bodyError = error;
    } finally {
      observersOpen = false;
      const errors = [];
      if (bodyError) errors.push(bodyError);
      if (captureStarted) {
        try {
          const receipt = await phase.capture.stop();
          if (!bodyError) {
            assert.equal(receipt?.drained, true, "Native capture drainage must be confirmed");
            assert.equal(receipt.captureId, results.at(-1)?.before.captureId);
          }
        } catch (error) { errors.push(error); }
      }
      if (caStarted) {
        try {
          const receipt = await phase.caObservation.stop();
          if (!bodyError) {
            assert.equal(receipt?.drained, true, "CA observation drainage must be confirmed");
            assert.equal(receipt.coverageId, results.at(-1)?.caBefore.coverageId);
          }
        } catch (error) { errors.push(error); }
      }
      if (errors.length === 1) throw errors[0];
      if (errors.length > 1) throw new AggregateError(errors, "Qualification and observer cleanup failed");
    }
  }
  assert.equal(results.length, scenarios.length);
  return results;
}

module.exports = { PHASES, createRunDnsName, readCandidateArchive, validateCounter, verifyCrashRecovery, qualifyCrashRecovery,
  runObservedAction, startAcmeStoreIssuedEvidenceOutage };
