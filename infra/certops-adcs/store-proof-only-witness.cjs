"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, sign } = require("node:crypto");
const { isDeepStrictEqual } = require("node:util");
const { beforeAbort, checkpointHost } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");
const { summarizeProofOnlyHostRequests, proofOnlyCoverageCode } = require("./store-proof-only-replay-ranges.cjs");
const { retainCaExportBytes } = require("../../tests/e2e/helpers/certops-adcs-store-ca-exports");
const { openOriginalProofDrainage } = require("../../tests/e2e/helpers/certops-adcs-proof-only-drainage");
const { listHttpSysBindings } = require("../../packages/agent/src/windows-discovery");
const { buildEnrollmentContainerName } = require("../../packages/agent/src/windows-cert-store");

const SHA = /^[a-f0-9]{64}$/;
const HEX_ID = /^[a-f0-9]{32}$/;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const DECIMAL = /^[1-9][0-9]*$/;
const SID = "S-1-5-18";
const OBSERVATION = "certops-adcs-proof-only-observation-v1";
const json = value => Buffer.from(JSON.stringify(value));
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = key => sha(key.export({ type: "spki", format: "der" }));
const exact = (value, names) => assert.deepEqual(Object.keys(value).sort(), [...names].sort());

function iso(value) {
  const millis = Date.parse(value);
  assert.ok(Number.isFinite(millis) && new Date(millis).toISOString() === value);
  return millis;
}

// Compact listHttpSysBindings to the selector, key form, and thumbprint.
// A failed or aborted query stays a failed snapshot, not an empty binding set.
function httpSysSnapshot(result) {
  if (!result || result.ok !== true || !Array.isArray(result.bindings)) {
    return { ok: false, aborted: result?.reason === "aborted" };
  }
  const bindings = result.bindings.map(binding => ({
    ipPort: typeof binding?.ipPort === "string" ? binding.ipPort : null,
    keyedBy: binding?.keyedBy === "ipport" || binding?.keyedBy === "hostnameport" ? binding.keyedBy : null,
    thumbprint: typeof binding?.thumbprint === "string" ? binding.thumbprint : null,
  }));
  bindings.sort((left, right) => `${left.keyedBy}\0${left.ipPort}\0${left.thumbprint}`
    .localeCompare(`${right.keyedBy}\0${right.ipPort}\0${right.thumbprint}`));
  return { ok: true, bindings };
}

async function readMemberHttpSysBindings(signal) {
  signal.throwIfAborted();
  const result = await listHttpSysBindings({ signal });
  signal.throwIfAborted();
  return httpSysSnapshot(result);
}

// Key, certificate, store, and binding counts are written only when that probe
// agreed. A host challenge tally is not a submission or retrieval measurement.
function measuredMutations({ expected, inspection, httpSysBindings }) {
  const mutations = {};
  if (httpSysBindings?.armed?.ok === true && httpSysBindings?.complete?.ok === true) {
    mutations.bindingMutations = isDeepStrictEqual(httpSysBindings.armed, httpSysBindings.complete) ? 0 : 1;
  }
  if (inspection && expected) {
    const containerName = buildEnrollmentContainerName(expected.enrollmentId);
    const sameKey = inspection.csrSpkiSha256 === expected.csrSpkiSha256
      && inspection.containerName === containerName
      && inspection.machineKey === true && inspection.nonExportable === true
      && inspection.keyPossessionVerified === true;
    const sameCertificate = inspection.fingerprintSha256 === expected.fingerprintSha256
      && inspection.store === "LocalMachine\\My";
    if (sameKey) mutations.keyCreations = 0;
    if (sameCertificate) mutations.certificateAccepts = 0;
    if (sameKey && sameCertificate) mutations.storeMutations = 0;
  }
  return mutations;
}

function bindProofOnlyWitness({ original, prepared, replay: approvedReplay, claimFence, approval, approvalPublicKey,
  nativePublicKey, signer, observationRetention, drainageRetention, expectedArm, signal }) {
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
  assert.ok(typeof ranges?.arm === "function" && typeof ranges?.close === "function",
    "Original proof-only native range capture required");
  assert.ok(readReviewKey(ranges.custodyPublicKey).equals(observationKey),
    "Original CA cut custody must match approved observation custody");
  const namedKeys = [nativeKey, readReviewKey(approvalPublicKey), observationKey, readReviewKey(drainageRetention.publicKey)].map(spki);
  assert.equal(new Set(namedKeys).size, namedKeys.length, "Original witness and custody signers must be independent");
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
  const live = AbortSignal.any([lease, cancel.signal, original.signal]);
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
    await ranges.arm(original.host, signal);
    signal.throwIfAborted();
    const httpSysBindings = await readMemberHttpSysBindings(signal);
    armed = { schema: OBSERVATION, phase: "armed", binding, observationRunId, host: checkpointHost(original.host),
      worker: checkpointHost(original.worker), principalSid: SID, installedFilesMatchArchive: true,
      protectedInstallation: true, proofOnlyCapability: true, armedAt: new Date().toISOString(), httpSysBindings };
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
    const rangeReceiptIds = {}, rangeSha256 = {};
    const coveragePacket = (code, hostAdmission, httpSysBindings) => signed({
      schema: "certops-adcs-proof-only-native-coverage-v2", scope, observationSha256: sha(json(armed)),
      replaySha256: sha(json(replay)), rangeReceiptIds, rangeSha256, code, hostAdmission, httpSysBindings,
    });
    // The second read is the complete end of the same trial window. The pair is
    // what the reopened proof-only observation compares for bindingMutations.
    async function httpSysBindingsAtComplete() {
      return { armed: armed.httpSysBindings, complete: await readMemberHttpSysBindings(signal) };
    }
    // The staged process owns the Store inspection. Keep the object it returns.
    async function inspectOriginal(active) {
      if (typeof original.inspect !== "function") return undefined;
      const { enrollmentId, fingerprintSha256, csrSpkiSha256 } = armed.binding.expectedIdentity;
      return original.inspect({ enrollmentId, fingerprintSha256, csrSpkiSha256 }, active);
    }
    function signedComplete({ httpSysBindings, inspection }) {
      const mutations = measuredMutations({
        expected: armed.binding.expectedIdentity, inspection, httpSysBindings,
      });
      return signed({
        schema: OBSERVATION, phase: "complete", binding: armed.binding,
        observationRunId: armed.observationRunId, host: armed.host, worker: armed.worker, httpSysBindings,
        ...(Object.keys(rangeSha256).length ? { readbackSha256: { ...rangeSha256 } } : {}),
        ...(inspection ? { inspection } : {}),
        ...(Object.keys(mutations).length ? { mutations } : {}),
      });
    }
    async function finish(code, hostAdmission) {
      const httpSysBindings = await httpSysBindingsAtComplete();
      const inspection = await inspectOriginal(signal);
      return {
        incomplete: coveragePacket(code, hostAdmission, httpSysBindings),
        completed: signedComplete({ httpSysBindings, inspection }),
      };
    }
    let measured, hostAdmission;
    try {
      measured = await ranges.close(challenges, signal);
      hostAdmission = summarizeProofOnlyHostRequests(measured);
    } catch {
      signal.throwIfAborted();
      return finish("CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE", null);
    }
    for (const [source, range] of Object.entries(measured)) {
      const bytes = json(range);
      rangeReceiptIds[source] = await retain(bytes, signal);
      rangeSha256[source] = sha(bytes);
    }
    await original.check(signal);
    return finish(proofOnlyCoverageCode(measured, hostAdmission), hostAdmission);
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
      state = route === "/arm" ? "armed" : "incomplete";
      return result;
    } catch (error) {
      if (!["draining", "drained"].includes(state)) state = "failed";
      throw error;
    }
  } });
}

module.exports = { bindProofOnlyWitness };
