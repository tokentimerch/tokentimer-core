"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, sign } = require("node:crypto");
const { beforeAbort, checkpointHost } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");
const { retainCaExportBytes } = require("../../tests/e2e/helpers/certops-adcs-store-ca-exports");
const { openOriginalProofDrainage } = require("../../tests/e2e/helpers/certops-adcs-proof-only-drainage");
const { buildEnrollmentContainerName } = require("../../packages/agent/src/windows-cert-store");

const SOURCES = Object.freeze(["ca", "cng", "etw", "security", "store", "transport"]);
const EFFECTS = Object.freeze({
  ca: ["caSubmissions", "caRetrievals"], cng: ["keyCreations"], etw: [], security: [],
  store: ["certificateAccepts", "storeMutations", "bindingMutations"], transport: [],
});
const SHA = /^[a-f0-9]{64}$/;
const HEX_ID = /^[a-f0-9]{32}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const DECIMAL = /^[1-9][0-9]*$/;
const LIMIT = 400 * 1024;
const SID = "S-1-5-18";
const ACTION = "adcs-installation-proof";
const OBSERVATION = "certops-adcs-proof-only-observation-v1";
const json = value => Buffer.from(JSON.stringify(value));
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = key => sha(key.export({ type: "spki", format: "der" }));
const exact = (value, names) => assert.deepEqual(Object.keys(value).sort(), [...names].sort());

function decode(value) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(LIMIT / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= LIMIT && bytes.toString("base64") === value);
  return bytes;
}

function iso(value) {
  const millis = Date.parse(value);
  assert.ok(Number.isFinite(millis) && new Date(millis).toISOString() === value);
  return millis;
}

function validateTransport(facts, replay, binding) {
  const { wire, transport } = facts;
  assert.deepEqual(wire, { action: ACTION, jobId: replay.jobId, claimId: replay.claimId, attempt: 1,
    agentId: binding.expectedIdentity.agentId, principalSid: SID, expectedIdentity: binding.expectedIdentity });
  const { committed, replayed, acknowledgementLostAt, evidenceDuplicate, resultDuplicate } = transport;
  assert.ok(evidenceDuplicate === true && resultDuplicate === true);
  const identity = { attemptIdentitySha256: replay.attemptSha256,
    evidenceBatchSha256: replay.evidencePayloadSha256, resultSha256: replay.resultPayloadSha256 };
  for (const time of [committed, replayed]) {
    assert.deepEqual(time, { ...identity, observedAt: time.observedAt });
    iso(time.observedAt);
  }
  assert.ok(iso(committed.observedAt) <= iso(acknowledgementLostAt) && iso(acknowledgementLostAt) < iso(replayed.observedAt));
  exact(facts, ["wire", "transport"]);
  return { wire, transport };
}

// The custodied bytes are the original reader evidence and its attestation,
// not a counter supplied by the agent or inferred from a successful job.
function readOriginalCut(result, { source, publicKey, scope, armed, replay, through }) {
  exact(result, ["receiptBase64", "signatureBase64", "evidenceBase64"]);
  const evidence = decode(result.evidenceBase64);
  const claim = readSignedReview({ ...result, publicKey });
  const { from, to, facts, mutations } = claim;
  assert.deepEqual(claim, {
    schema: "certops-adcs-proof-only-source-v1", source, scope,
    observationSha256: sha(json(armed)), replaySha256: sha(json(replay)),
    evidenceSha256: sha(evidence), from, to, lostRecords: 0, continuous: true, facts, mutations,
  }, "Original cut changed its proof-only run or evidence");
  assert.ok(iso(from) <= iso(armed.armedAt) && iso(to) >= through && iso(to) <= Date.now(),
    "Original source did not cover the replay");
  assert.deepEqual(mutations, Object.fromEntries(EFFECTS[source].map(name => [name, 0])),
    "Original source detected a proof-only mutation");
  if (source === "store") {
    const { fingerprintSha256, csrSpkiSha256, enrollmentId } = armed.binding.expectedIdentity;
    assert.deepEqual(facts, { inspection: { store: "LocalMachine\\My", fingerprintSha256, csrSpkiSha256,
      containerName: buildEnrollmentContainerName(enrollmentId), machineKey: true, nonExportable: true,
      keyPossessionVerified: true } });
  } else if (source === "transport") validateTransport(facts, replay, armed.binding);
  else assert.deepEqual(facts, {});
  const bytes = json(result);
  assert.ok(bytes.length <= LIMIT, "Signed source cut exceeds original custody bound");
  return { facts, mutations, bytes, through: iso(to), evidenceSha256: sha(evidence) };
}

function bindProofOnlyWitness({ original, prepared, replay: approvedReplay, claimFence, approval, approvalPublicKey,
  nativePublicKey, signer, sourceReaders, observationRetention, drainageRetention, expectedArm, signal }) {
  assert.ok(signal instanceof AbortSignal && original.signal instanceof AbortSignal);
  const nativeKey = readReviewKey(nativePublicKey);
  assert.ok(createPublicKey(signer).equals(nativeKey));
  const approved = readSignedReview({ ...approval, publicKey: approvalPublicKey });
  const approvalSha256 = sha(Buffer.from(approval.receiptBase64, "base64"));
  const { archiveSha256, preparationSha256, captureId, observationRunId, collectorSha256, expiresUnixMs } = original.binding;
  const observationKey = observationRetention.publicKey;
  assert.ok(observationKey?.type === "public" && observationKey.asymmetricKeyType === "ed25519");
  const storeId = spki(observationKey);
  const ranges = original.replayRanges;
  if (!ranges) exact(sourceReaders, SOURCES);
  const namedKeys = [nativeKey, readReviewKey(approvalPublicKey), observationKey, readReviewKey(drainageRetention.publicKey),
    ...(ranges ? [] : SOURCES.map(name => readReviewKey(sourceReaders[name].publicKey)))].map(spki);
  assert.equal(new Set(namedKeys).size, namedKeys.length, "Original witness, custody and source signers must be independent");
  assert.equal(claimFence.observationCustodySpkiSha256, storeId);
  const drainage = openOriginalProofDrainage({ ...original, captureId, retention: drainageRetention },
    { approvalPublicKey, nativePublicKey });
  assert.deepEqual(approved, { schema: "certops-adcs-store-proof-only-ingress-v1",
    scope: "original-controller-transport-after-proof-admission", resourceGroup: prepared.resourceGroup,
    prepareWorkflowSha: prepared.prepareWorkflowSha, registrationSha256: prepared.registrationDigest,
    preparationSha256, memberVmId: prepared.memberVmId, expiresAt: prepared.expiresAt, apiOrigin: "https://10.64.0.6",
    controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256, replay: approvedReplay,
    originalDrainage: drainage.approvalBinding, claimFence, stockConfigurationSha256: approved.stockConfigurationSha256,
    upstreamPort: approved.upstreamPort });
  assert.equal(prepared.preparationDigest, preparationSha256);
  assert.equal(Date.parse(prepared.expiresAt), expiresUnixMs);
  assert.equal(approvedReplay.candidateArchiveSha256, archiveSha256);
  assert.equal(approvedReplay.workspaceId, original.workspaceId);
  assert.equal(claimFence.databaseSha256, original.databaseSha256);
  assert.equal(expectedArm.installedMediaReceiptSha256, claimFence.installedMediaReceiptSha256);
  assert.equal(expectedArm.controlledCaManifestSha256, claimFence.controlledCaManifestSha256);
  for (const value of Object.values(expectedArm)) assert.match(value, SHA);
  exact(expectedArm, ["calibrationSha256", "installedMediaReceiptSha256", "controlledCaManifestSha256"]);
  const scope = Object.freeze({ approvalSha256, preparationSha256, candidateArchiveSha256: archiveSha256, observationRunId, captureId });
  const lease = AbortSignal.any([signal, AbortSignal.timeout(expiresUnixMs - Date.now())]);
  const cancel = new AbortController();
  const live = AbortSignal.any([lease, cancel.signal, original.signal, ...(ranges ? [] : SOURCES.map(name => {
    const reader = sourceReaders[name];
    assert.equal(typeof reader.read, "function");
    assert.ok(reader.signal instanceof AbortSignal);
    return reader.signal;
  }))]);
  const handles = new Set();
  let state = "idle", armed, pending;
  const signed = payload => {
    const bytes = json(payload);
    assert.ok(bytes.length <= 8192);
    return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, signer).toString("base64") };
  };
  async function retain(bytes, signal) {
    const { receiptId } = await retainCaExportBytes({ bytes, storeId, publicKey: observationKey,
      retention: observationRetention, signal });
    assert.ok(!handles.has(receiptId), "Proof-only custody handle reused");
    handles.add(receiptId);
    return receiptId;
  }

  async function arm(binding, signal) {
    const { challenge, expectedIdentity } = binding;
    assert.match(challenge, HEX_ID);
    exact(expectedIdentity, ["receiptId", "enrollmentId", "agentId", "originalJobId", "originalClaimId", "originalAttempt",
      "snapshotSha256", "destinationSha256", "fingerprintSha256", "csrSpkiSha256"]);
    for (const name of ["receiptId", "enrollmentId", "agentId", "originalJobId", "originalClaimId"]) assert.match(expectedIdentity[name], UUID);
    for (const name of ["snapshotSha256", "destinationSha256", "fingerprintSha256", "csrSpkiSha256"]) assert.match(expectedIdentity[name], SHA);
    for (const name of ["enrollmentId", "originalJobId", "originalClaimId", "originalAttempt"]) {
      assert.equal(expectedIdentity[name], approvedReplay[name]);
    }
    assert.deepEqual(binding, { ...expectedArm, challenge, expectedIdentity, collectorSha256,
      workspaceId: approvedReplay.workspaceId, memberVmId: prepared.memberVmId, candidateArchiveSha256: archiveSha256 });
    await original.check(signal);
    if (ranges) await ranges.arm(original.host, signal);
    signal.throwIfAborted();
    armed = { schema: OBSERVATION, phase: "armed", binding, observationRunId, host: checkpointHost(original.host),
      worker: checkpointHost(original.worker), principalSid: SID, installedFilesMatchArchive: true,
      protectedInstallation: true, proofOnlyCapability: true, armedAt: new Date().toISOString() };
    return { armedReceiptId: await retain(json(signed(armed)), signal) };
  }

  async function complete(input, signal) {
    const { challenge, jobId, replay } = input;
    exact(input, ["challenge", "jobId", "replay"]);
    assert.equal(challenge, armed.binding.challenge);
    assert.match(jobId, UUID);
    assert.notEqual(jobId, approvedReplay.originalJobId);
    assert.equal(replay.jobId, jobId);
    assert.match(replay.claimId, UUID);
    assert.notEqual(replay.claimId, approvedReplay.originalClaimId);
    for (const key of ["attemptSha256", "evidencePayloadSha256", "resultPayloadSha256", "originalResultBodySha256"]) assert.match(replay[key], SHA);
    const committed = Date.parse(replay.completedAt);
    assert.ok(iso(armed.armedAt) < committed && committed <= Date.now());
    const challenges = { scope, armed, replay };
    if (ranges) {
      const rangeReceiptIds = {}, rangeSha256 = {};
      const incomplete = code => ({ incomplete: signed({ schema: "certops-adcs-proof-only-native-coverage-v1", scope,
        observationSha256: sha(json(armed)), replaySha256: sha(json(replay)), rangeReceiptIds, rangeSha256, code }) });
      let measured;
      try { measured = await ranges.close(challenges, signal); }
      catch {
        signal.throwIfAborted();
        return incomplete("CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE");
      }
      for (const [source, range] of Object.entries(measured)) {
        const bytes = json(range);
        rangeReceiptIds[source] = await retain(bytes, signal);
        rangeSha256[source] = sha(bytes);
      }
      await original.check(signal);
      // These readers establish capture continuity, not all operation coverage.
      return incomplete(measured.ca.coverage.requestEvents ? "CERTOPS_PROOF_ONLY_CA_ACTIVITY_OBSERVED" :
        "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
    }
    const results = await Promise.allSettled(SOURCES.map(async source => {
      signal.throwIfAborted();
      return [source, readOriginalCut(await sourceReaders[source].read(structuredClone(challenges), signal), {
        source, publicKey: sourceReaders[source].publicKey, scope, armed, replay, through: committed,
      })];
    }));
    const failed = results.find(result => result.status === "rejected");
    if (failed) throw failed.reason;
    const cuts = Object.fromEntries(results.map(result => result.value));
    assert.equal(new Set(Object.values(cuts).map(cut => cut.evidenceSha256)).size, SOURCES.length);
    const { transport, wire } = cuts.transport.facts;
    assert.ok(iso(armed.armedAt) < iso(transport.committed.observedAt));
    assert.ok(Object.values(cuts).every(cut => cut.through >= iso(transport.replayed.observedAt)));
    const drainedAt = new Date(Math.max(...Object.values(cuts).map(cut => cut.through))).toISOString();
    const sourceReceiptIds = {}, readbackSha256 = {}, mutations = {};
    for (const source of SOURCES) {
      const { bytes, mutations: counts } = cuts[source];
      sourceReceiptIds[source] = await retain(bytes, signal);
      readbackSha256[source] = sha(bytes);
      Object.assign(mutations, counts);
    }
    assert.deepEqual(await original.inspect(armed.binding.expectedIdentity, signal), cuts.store.facts.inspection,
      "Native machine Store inspection differs from the original cut");
    await original.check(signal);
    const completed = { schema: OBSERVATION, phase: "complete", binding: armed.binding, observationRunId,
      host: armed.host, worker: armed.worker, continuous: true, drainedAt, readBackAt: new Date().toISOString(),
      readbackSha256, mutations, inspection: cuts.store.facts.inspection, wire, transport };
    return { sourceReceiptIds, envelopeReceiptId: await retain(json(signed(completed)), signal) };
  }

  async function drain(input, signal) {
    const { nonce, claimFenceSha256, fenceReceipt } = input;
    assert.match(nonce, SHA);
    assert.deepEqual(input, { approvalSha256, nonce, prepared, replay: approvedReplay, claimFenceSha256, fenceReceipt });
    for (const name of ["auditId", "revision"]) assert.match(fenceReceipt[name], DECIMAL);
    assert.deepEqual(fenceReceipt, { schema: "certops-adcs-store-proof-only-admission-fence-v1",
      approvalSha256, nonce, workspaceId: approvedReplay.workspaceId, databaseSha256: claimFence.databaseSha256,
      actorUserId: claimFence.actorUserId, auditId: fenceReceipt.auditId, revision: fenceReceipt.revision });
    assert.equal(proofOnlyFenceSha256(fenceReceipt), claimFenceSha256);
    state = "draining";
    cancel.abort(new Error("Proof-only admission closed"));
    let evidence;
    try {
      // Cancel and settle protected requests; do not attest quiescence on a timeout.
      await beforeAbort(AbortSignal.any([signal, AbortSignal.timeout(2000)]), () => pending?.catch(() => {}));
    } finally {
      // Safety cleanup must still be attempted if a source failed to settle.
      evidence = await original.drain(signal, drainageRetention.publicKey);
    }
    const { bytes, evidenceSha256 } = evidence;
    assert.equal(sha(bytes), evidenceSha256);
    const processDrainageReceiptId = await drainageRetention.writeAndFlush(Buffer.from(bytes), { signal });
    assert.match(processDrainageReceiptId, SHA);
    // The Linux fence reopens this single-use custody handle before restoring ingress.
    signal.throwIfAborted();
    state = "drained";
    return signed({ schema: "certops-adcs-store-proof-only-ingress-quiescence-v1", approvalSha256, nonce,
      workspaceId: approvedReplay.workspaceId, memberVmId: prepared.memberVmId, claimFenceVerified: true,
      originalServiceAndDescendantsDrained: true, outstandingProtectedOperations: 0, claimFenceSha256,
      processDrainageSha256: evidenceSha256, processDrainageReceiptId });
  }

  return Object.freeze({ scope, async dispatch(route, request, attempt) {
    exact(request, ["scope", "input"]);
    assert.deepEqual(request.scope, scope);
    if (route === "/drain") {
      assert.ok(!["draining", "drained"].includes(state));
      return drain(request.input, AbortSignal.any([attempt, lease]));
    }
    assert.ok((route === "/arm" && state === "idle") || (route === "/complete" && state === "armed"));
    const active = AbortSignal.any([attempt, live]);
    active.throwIfAborted();
    state = route === "/arm" ? "arming" : "completing";
    pending = (route === "/arm" ? arm : complete)(request.input, active);
    try {
      const result = await pending;
      active.throwIfAborted();
      state = route === "/arm" ? "armed" : result.incomplete ? "incomplete" : "completed";
      return result;
    } catch (error) {
      if (!["draining", "drained"].includes(state)) state = "failed";
      throw error;
    }
  } });
}

module.exports = { bindProofOnlyWitness, readOriginalCut };
