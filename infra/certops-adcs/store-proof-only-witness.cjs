"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, sign } = require("node:crypto");
const { beforeAbort, checkpointHost } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");
const { summarizeProofOnlyHostRequests, proofOnlyCoverageCode, PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED } =
  require("./store-proof-only-replay-ranges.cjs");
const { retainCaExportBytes } = require("../../tests/e2e/helpers/certops-adcs-store-ca-exports");
const { openOriginalProofDrainage } = require("../../tests/e2e/helpers/certops-adcs-proof-only-drainage");
const { listHttpSysBindings } = require("../../packages/agent/src/windows-discovery");
const { proofOnlyOperationRestriction } = require("../../packages/agent/src/adcs-proof-only");

const RECEIPT_LIMIT = 8192;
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

// Keep the reader result. A failed, aborted, missing, or non-Windows read is
// not an empty binding list and is not zero binding mutations.
function httpSysRead(result, platform) {
  if (platform !== "win32") return { ok: false, reason: "non-windows", platform };
  if (!result || typeof result !== "object") return { ok: false, reason: "missing", platform };
  if (result.reason === "aborted" || result.reason === "missing" || result.reason === "failed" ||
      result.ok !== true || !Array.isArray(result.bindings)) {
    const reason = result.reason === "aborted" || result.reason === "missing" || result.reason === "failed"
      ? result.reason : "failed";
    const read = { ok: false, reason, platform };
    if (reason === "aborted") read.aborted = true;
    if (result.exitCode !== undefined) read.exitCode = result.exitCode;
    if (typeof result.stderrExcerpt === "string") read.stderrExcerpt = result.stderrExcerpt;
    return read;
  }
  return { ok: true, platform, bindings: result.bindings };
}

function sealProofOnlyReceipt(payload, signer) {
  const bytes = json(payload);
  const receiptBase64 = bytes.toString("base64");
  const signatureBase64 = sign(null, bytes, signer).toString("base64");
  const envelope = json({ receiptBase64, signatureBase64 });
  assert.ok(bytes.length <= RECEIPT_LIMIT, "proof-only receipt payload exceeds 8192 bytes");
  assert.ok(Buffer.byteLength(receiptBase64) <= RECEIPT_LIMIT, "proof-only receipt base64 exceeds 8192 bytes");
  assert.ok(envelope.length <= RECEIPT_LIMIT, "proof-only signed envelope exceeds 8192 bytes");
  return { receiptBase64, signatureBase64 };
}

function bindProofOnlyWitness({ original, prepared, replay: approvedReplay, claimFence, approval, approvalPublicKey,
  nativePublicKey, signer, observationRetention, drainageRetention, expectedArm, signal,
  readHttpSysBindings = listHttpSysBindings, platform = process.platform }) {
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
  const signed = payload => sealProofOnlyReceipt(payload, signer);
  async function retainHttpSys(phase, active) {
    active.throwIfAborted();
    let result;
    if (platform !== "win32") result = null;
    else {
      try {
        result = await readHttpSysBindings({ signal: active });
      } catch (error) {
        active.throwIfAborted();
        result = { ok: false, reason: error?.code === "ABORT_ERR" ? "aborted" : "missing" };
      }
    }
    active.throwIfAborted();
    const bytes = json({ phase, read: httpSysRead(result, platform) });
    const receiptId = await retain(bytes, active);
    return { receiptId, contentSha256: sha(bytes), campaign: { ...scope } };
  }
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
    const httpSysBindings = await retainHttpSys("armed", signal);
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
    const coveragePacket = (code, hostAdmission, httpSysBindings) => {
      const includeSourceKeys = code === PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED ||
        hostAdmission?.kind === "source-signed-operation-window";
      return signed({
        schema: "certops-adcs-proof-only-native-coverage-v2", scope, observationSha256: sha(json(armed)),
        replaySha256: sha(json(replay)), rangeReceiptIds, rangeSha256, code, hostAdmission, httpSysBindings,
        ...(includeSourceKeys && { sourcePublicKeys: ranges.sourcePublicKeys }),
      });
    };
    // The full reads stay in retention. The signed pair is only the link.
    async function httpSysBindingsAtComplete() {
      return { armed: armed.httpSysBindings, complete: await retainHttpSys("complete", signal) };
    }
    // The staged process owns the Store inspection. Keep the object it returns.
    async function inspectOriginal(active) {
      if (typeof original.inspect !== "function") return undefined;
      const { enrollmentId, fingerprintSha256, csrSpkiSha256 } = armed.binding.expectedIdentity;
      return original.inspect({ enrollmentId, fingerprintSha256, csrSpkiSha256 }, active);
    }
    function signedComplete({ httpSysBindings, inspection }) {
      const expected = armed.binding.expectedIdentity;
      return signed({
        schema: OBSERVATION, phase: "complete", binding: armed.binding,
        observationRunId: armed.observationRunId, host: armed.host, worker: armed.worker,
        principalSid: SID, completedAt: replay.completedAt, httpSysBindings,
        operationRestriction: proofOnlyOperationRestriction({
          service: { host: armed.host, worker: armed.worker, principalSid: SID },
          certificate: {
            enrollmentId: expected.enrollmentId,
            fingerprintSha256: expected.fingerprintSha256,
            csrSpkiSha256: expected.csrSpkiSha256,
          },
          window: { observationRunId: armed.observationRunId, armedAt: armed.armedAt, completedAt: replay.completedAt },
        }),
        ...(Object.keys(rangeSha256).length ? { readbackSha256: { ...rangeSha256 } } : {}),
        ...(inspection ? { inspection } : {}),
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
    let measured;
    try {
      measured = await ranges.close(challenges, signal);
    } catch (error) {
      signal.throwIfAborted();
      if (error?.code === "CERTOPS_PROOF_ONLY_OPERATION_BINDING_REJECTED") throw error;
      return finish("CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE", null);
    }
    const coverageOptions = ranges.sourcePublicKeys ? { sourceKeys: ranges.sourcePublicKeys, armed, replay } : undefined;
    const hostAdmission = summarizeProofOnlyHostRequests(measured, coverageOptions);
    for (const [source, range] of Object.entries(measured)) {
      const bytes = json(range);
      rangeReceiptIds[source] = await retain(bytes, signal);
      rangeSha256[source] = sha(bytes);
    }
    await original.check(signal);
    const code = proofOnlyCoverageCode(measured, hostAdmission, coverageOptions);
    if (code === PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED || hostAdmission?.kind === "source-signed-operation-window") {
      assert.ok(ranges.sourcePublicKeys, "Proof-only operation binding is not authenticated to the replay window");
    }
    return finish(code, hostAdmission);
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

module.exports = { bindProofOnlyWitness, sealProofOnlyReceipt };
