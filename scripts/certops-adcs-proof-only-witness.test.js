"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { setTimeout: delay } = require("node:timers/promises");
const test = require("node:test");
const { bindProofOnlyWitness } = require("../infra/certops-adcs/store-proof-only-witness.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");
const { openProofOnlyStagingFence, openProofOnlyStagingFenceSource, proofOnlyFenceSha256 } =
  require("../infra/certops-adcs/store-proof-only-admission-fence.cjs");
const { storeCalibrationDatabaseSha256 } = require("../infra/certops-adcs/store-calibration-issuance-check.cjs");
const { openOriginalProofDrainage } = require("../tests/e2e/helpers/certops-adcs-proof-only-drainage");
const { prepareOriginalStoreDrainage } = require("../tests/e2e/helpers/certops-adcs-store-process-drainage");
const { verifyProofOnlyQuiescence } = require("../tests/e2e/helpers/certops-adcs-proof-only-nginx-controller");

const sources = ["ca", "cng", "etw", "security", "store", "transport"];
const hash = data => createHash("sha256").update(data).digest("hex");
const hex = digit => digit.repeat(64);
const id = digit => `${digit.repeat(8)}-${digit.repeat(4)}-${digit.repeat(4)}-${digit.repeat(4)}-${digit.repeat(12)}`;
const json = value => Buffer.from(JSON.stringify(value));
const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
const now = () => new Date().toISOString();
function envelope(value, key) {
  const raw = json(value);
  return { receiptBase64: raw.toString("base64"), signatureBase64: sign(null, raw, key.privateKey).toString("base64") };
}

function setup(mode) {
  const keys = Object.fromEntries(["approval", "native", "observation", "drainage", ...sources]
    .map(name => [name, generateKeyPairSync("ed25519")]));
  const nativePublicKey = pem(keys.native), approvalPublicKey = pem(keys.approval);
  const signal = AbortSignal.timeout(10000);
  const expiresUnixMs = Date.now() + 60000;
  const prepared = { memberVmId: id("1"), preparationDigest: hex("a"), expiresAt: new Date(expiresUnixMs).toISOString(),
    resourceGroup: "tt-certops-1-1", prepareWorkflowSha: "1".repeat(40), registrationDigest: hex("b"),
    controllerTlsCertificateSha256: hex("c") };
  const replay = { workspaceId: id("2"), candidateArchiveSha256: hex("d"), originalJobId: id("3"),
    originalClaimId: id("4"), enrollmentId: id("5"), originalAttempt: 2, wireAgentId: "proof-agent" };
  const expectedIdentity = {
    receiptId: id("6"), enrollmentId: replay.enrollmentId, agentId: id("7"), originalJobId: replay.originalJobId,
    originalClaimId: replay.originalClaimId, originalAttempt: 2, snapshotSha256: hex("1"), destinationSha256: hex("2"),
    fingerprintSha256: hex("3"), csrSpkiSha256: hex("4"),
  };
  const expectedArm = { calibrationSha256: hex("7"), installedMediaReceiptSha256: hex("8"), controlledCaManifestSha256: hex("9") };
  const binding = { ...expectedArm, expectedIdentity, workspaceId: replay.workspaceId, memberVmId: prepared.memberVmId,
    collectorSha256: hex("e"), candidateArchiveSha256: replay.candidateArchiveSha256, challenge: "a".repeat(32) };
  const trace = { observationRunId: "b".repeat(32), sessionGuid: id("8"), afterOrdinal: "0", computer: "member" };
  const captureId = "c".repeat(32);
  const created = new Date(Date.now() - 2000).toISOString();
  const ticks = (BigInt(Date.parse(created)) + 11644473600000n) * 10000n;
  const time = delta => (ticks + BigInt(delta)).toString(16).padStart(16, "0");
  const host = { pid: 30, createdFileTime: time(0) };
  const worker = { pid: 40, createdFileTime: time(1) };
  const hostImage = { ...host, image: "C:\\proof\\host.exe" };
  const workerImage = { ...worker, image: "C:\\proof\\node.exe" };
  const event = (id, recordId, identity, processSequence, parentPid = 0, parentProcessSequence = "0") => ({
    provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: trace.computer, id, recordId: String(recordId),
    fields: { ...identity, processSequence, parentPid, parentProcessSequence },
  });
  const proofBinding = { trace, key: keys.drainage.publicKey, captureId, candidateArchiveSha256: replay.candidateArchiveSha256,
    serviceProcess: { pid: host.pid, created } };
  const bytes = prepareOriginalStoreDrainage({ ...proofBinding,
    witness: { type: "exits", observationRunId: trace.observationRunId, captureId,
      candidateArchiveSha256: replay.candidateArchiveSha256, interruptionFileTime: time(2),
      handles: { host: { ...hostImage, exitedFileTime: time(6) }, worker: { ...workerImage, exitedFileTime: time(5) } } },
    etw: { ...trace, throughOrdinal: "4", finalDrainProven: true, loss: { events: 0, realtimeBuffers: 0, logBuffers: 0 },
      events: [event(1, 1, hostImage, "1"), event(1, 2, workerImage, "2", host.pid, "1"),
        event(2, 3, workerImage, "2"), event(2, 4, hostImage, "1")] },
  });
  const records = new Map();
  const storeId = hash(keys.observation.publicKey.export({ type: "spki", format: "der" }));
  const observationRetention = { publicKey: keys.observation.publicKey, async writeAndFlush({ bytes, contentSha256 }) {
    const receiptId = hash(json({ storeId, contentSha256 }));
    records.set(receiptId, bytes);
    return { receiptId, contentSha256, storeId, flushCompleted: true };
  }, async readBack({ receiptId, nonce }) {
    const bytes = records.get(receiptId);
    return { bytes, signature: sign(null, json({ receiptId, storeId, nonce, contentSha256: hash(bytes) }), keys.observation.privateKey) };
  } };
  const events = [];
  let stored;
  const drainageRetention = { publicKey: pem(keys.drainage), async writeAndFlush(raw) {
    stored = raw;
    events.push("drain-flush");
    return hash(raw);
  }, async readBack(receiptId) {
    assert.equal(receiptId, hash(stored));
    events.push("drain-reopen");
    return { bytes: stored, signature: sign(null, stored, keys[mode === "wrong-drain-key" ? "native" : "drainage"].privateKey) };
  } };
  const inspection = { store: "LocalMachine\\My", fingerprintSha256: expectedIdentity.fingerprintSha256,
    csrSpkiSha256: expectedIdentity.csrSpkiSha256, containerName: "tokentimer-enr-" + expectedIdentity.enrollmentId,
    machineKey: true, nonExportable: true, keyPossessionVerified: true };
  const original = { host, worker, trace, signal, workspaceId: replay.workspaceId, databaseSha256: hex("5"),
    binding: { archiveSha256: replay.candidateArchiveSha256,
    preparationSha256: prepared.preparationDigest, captureId, observationRunId: trace.observationRunId,
    collectorSha256: binding.collectorSha256, expiresUnixMs },
  async check() { events.push("scm-check"); },
  async inspect() { return mode === "store-changed" ? { ...inspection, machineKey: false } : inspection; },
  async drain() { events.push("stop"); return { bytes, evidenceSha256: hash(bytes) }; } };
  if (mode?.startsWith("range-")) original.replayRanges = {
    async arm() { events.push("range-arm"); },
    async close() {
      events.push("range-close");
      if (mode === "range-missing") throw new Error("No closing native cut");
      return Object.fromEntries(["ca", "cng", "etw", "security"].map(source => [source, {
        source, coverage: { requestEvents: mode === "range-ca" && source === "ca" ? 1 : 0 },
      }]));
    },
  };
  const claimFence = { databaseSha256: hex("5"), actorUserId: 42, observationCustodySpkiSha256: storeId,
    installedMediaReceiptSha256: expectedArm.installedMediaReceiptSha256,
    controlledCaManifestSha256: expectedArm.controlledCaManifestSha256 };
  const drainage = openOriginalProofDrainage({ ...original, captureId, retention: drainageRetention },
    { nativePublicKey, approvalPublicKey });
  const approval = envelope({ schema: "certops-adcs-store-proof-only-ingress-v1",
    scope: "original-controller-transport-after-proof-admission", resourceGroup: prepared.resourceGroup,
    prepareWorkflowSha: prepared.prepareWorkflowSha, registrationSha256: prepared.registrationDigest,
    preparationSha256: prepared.preparationDigest, memberVmId: prepared.memberVmId, expiresAt: prepared.expiresAt,
    apiOrigin: "https://10.64.0.6", controllerTlsCertificateSha256: prepared.controllerTlsCertificateSha256,
    replay, originalDrainage: drainage.approvalBinding, claimFence, stockConfigurationSha256: hex("6"), upstreamPort: 43211,
  }, keys.approval);
  const sourceReaders = Object.fromEntries(sources.map(source => [source, {
    publicKey: pem(keys[source]), signal,
    async read({ scope, armed, replay }, active) {
      if (mode === "cancel-completion") {
        try { await delay(5000, undefined, { signal: active }); }
        finally { events.push("source-settled"); }
      }
      const effects = {
        ca: { caSubmissions: mode === "ca-effect" ? 1 : 0, caRetrievals: 0 }, cng: { keyCreations: 0 },
        store: { certificateAccepts: 0, storeMutations: 0, bindingMutations: 0 },
      };
      const digest = { attemptIdentitySha256: replay.attemptSha256,
        evidenceBatchSha256: replay.evidencePayloadSha256, resultSha256: replay.resultPayloadSha256 };
      const facts = source === "store" ? { inspection } : source === "transport" ? {
        wire: { action: "adcs-installation-proof", jobId: replay.jobId, claimId: replay.claimId, attempt: 1,
          agentId: expectedIdentity.agentId, principalSid: "S-1-5-18", expectedIdentity },
        transport: { committed: { ...digest, observedAt: replay.completedAt },
          acknowledgementLostAt: new Date(Date.parse(replay.completedAt) + 1).toISOString(),
          replayed: { ...digest, observedAt: new Date(Date.parse(replay.completedAt) + 2).toISOString() },
          evidenceDuplicate: true, resultDuplicate: true },
      } : {};
      const evidence = json({ source, rawEvents: [] });
      const receipt = envelope({ schema: "certops-adcs-proof-only-source-v1", source, scope,
        observationSha256: hash(json(armed)), replaySha256: hash(json(replay)), evidenceSha256: hash(evidence),
        lostRecords: mode === "etw-gap" && source === "etw" ? 1 : 0, continuous: true,
        from: armed.armedAt, to: now(), facts, mutations: effects[source] ?? {},
      }, keys[mode === "wrong-source-key" && source === "security" ? "etw" : source]);
      return { ...receipt, evidenceBase64: evidence.toString("base64") };
    },
  }]));
  const role = bindProofOnlyWitness({ original, prepared, replay, claimFence, approval, approvalPublicKey, nativePublicKey,
    signer: keys.native.privateKey, sourceReaders: original.replayRanges ? undefined : sourceReaders,
    observationRetention, drainageRetention, expectedArm, signal });
  const { approvalSha256 } = role.scope;
  const nonce = hex("0");
  const fenceReceipt = { schema: "certops-adcs-store-proof-only-admission-fence-v1",
    approvalSha256, nonce, workspaceId: replay.workspaceId, databaseSha256: claimFence.databaseSha256, actorUserId: 42,
    auditId: "12", revision: "2" };
  const cut = { approvalSha256, prepared, replay, nonce, fenceReceipt, claimFenceSha256: proofOnlyFenceSha256(fenceReceipt) };
  const dispatch = (route, input, scope = role.scope) => role.dispatch(route, { scope, input }, signal);
  async function arm() {
    const { armedReceiptId } = await dispatch("/arm", binding);
    return readSignedReview({ ...JSON.parse(records.get(armedReceiptId)), publicKey: nativePublicKey });
  }
  async function completionInput(armed) {
    const completedAt = new Date(Date.parse(armed.armedAt) + 1).toISOString();
    await delay(8);
    return { challenge: binding.challenge, jobId: id("9"), replay: { jobId: id("9"), claimId: id("a"),
      attemptSha256: hex("e"), completedAt, evidencePayloadSha256: hex("c"), resultPayloadSha256: hex("b"),
      originalResultBodySha256: hex("a") } };
  }
  return { arm, completionInput, dispatch, cut, records, events, nativePublicKey, drainage, scope: role.scope };
}

test("publishes distinct independently reopened receipt bytes and gates drainage on the bound fence", async () => {
  const f = setup();
  const armed = await f.arm();
  assert.equal(armed.phase, "armed");
  await assert.rejects(f.arm());
  const { envelopeReceiptId, sourceReceiptIds } = await f.dispatch("/complete", await f.completionInput(armed));
  const complete = readSignedReview({ ...JSON.parse(f.records.get(envelopeReceiptId)), publicKey: f.nativePublicKey });
  assert.equal(complete.phase, "complete");
  assert.deepEqual(complete.readbackSha256, Object.fromEntries(sources.map(name => [name, hash(f.records.get(sourceReceiptIds[name]))])));
  await assert.rejects(f.dispatch("/drain", { ...f.cut, claimFenceSha256: hex("a") }));
  assert.ok(!f.events.includes("stop"));
  const quiescence = verifyProofOnlyQuiescence(await f.dispatch("/drain", f.cut), {
    ...f.cut, preparation: f.cut.prepared, nativePublicKey: f.nativePublicKey,
  });
  assert.deepEqual(f.events.slice(-2), ["stop", "drain-flush"]);
  await f.drainage.readQuiesced(quiescence, f.cut.replay.candidateArchiveSha256, AbortSignal.timeout(1000));
  assert.equal(f.events.at(-1), "drain-reopen");
  await assert.rejects(f.dispatch("/drain", f.cut));
});

for (const [mode, code] of [
  ["range-partial", "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE"],
  ["range-ca", "CERTOPS_PROOF_ONLY_CA_ACTIVITY_OBSERVED"],
  ["range-missing", "CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE"],
]) {
  test(`retains measured ranges without issuing a qualifying completion: ${mode}`, async () => {
    const f = setup(mode);
    const input = await f.completionInput(await f.arm());
    const reply = await f.dispatch("/complete", input);
    assert.deepEqual(Object.keys(reply), ["incomplete"]);
    const partial = readSignedReview({ ...reply.incomplete, publicKey: f.nativePublicKey });
    assert.equal(partial.code, code);
    assert.equal(partial.replaySha256, hash(json(input.replay)));
    const expected = mode === "range-missing" ? [] : ["ca", "cng", "etw", "security"];
    assert.deepEqual(Object.keys(partial.rangeReceiptIds), expected);
    for (const source of expected) {
      assert.equal(hash(f.records.get(partial.rangeReceiptIds[source])), partial.rangeSha256[source]);
    }
    assert.deepEqual(f.events.slice(0, 3), ["scm-check", "range-arm", "range-close"]);
    await f.dispatch("/drain", f.cut);
    assert.ok(f.events.includes("drain-flush"));
  });
}

for (const mode of ["wrong-source-key", "ca-effect", "etw-gap", "store-changed"]) {
  test(`refuses completion without original continuous zero-effect evidence: ${mode}`, async () => {
    const f = setup(mode);
    const input = await f.completionInput(await f.arm());
    await assert.rejects(f.dispatch("/complete", input));
    await assert.rejects(f.dispatch("/complete", input));
    await f.dispatch("/drain", f.cut);
    assert.ok(f.events.includes("drain-flush"));
  });
}

test("drains without arm or after cancellation, but never signs untrusted process custody", async () => {
  const idle = setup("wrong-drain-key");
  await assert.rejects(idle.dispatch("/drain", idle.cut, { ...idle.scope, captureId: "f".repeat(32) }));
  assert.deepEqual(idle.events, []);
  const quiescence = verifyProofOnlyQuiescence(await idle.dispatch("/drain", idle.cut), {
    ...idle.cut, preparation: idle.cut.prepared, nativePublicKey: idle.nativePublicKey,
  });
  await assert.rejects(idle.drainage.readQuiesced(quiescence, idle.cut.replay.candidateArchiveSha256,
    AbortSignal.timeout(1000)), /signature is invalid/);
  const busy = setup("cancel-completion");
  const input = await busy.completionInput(await busy.arm());
  const pending = assert.rejects(busy.dispatch("/complete", input));
  await busy.dispatch("/drain", busy.cut);
  await pending;
  assert.deepEqual(busy.events.slice(1, 7), Array(6).fill("source-settled"));
  assert.deepEqual(busy.events.slice(-2), ["stop", "drain-flush"]);
});

test("process pair staging requires a paused original backend with a stable revision and no live jobs", async () => {
  const key = generateKeyPairSync("ed25519");
  const row = { read_only: true, certops_paused: true, no_live_jobs: true, revision: "31",
    backend_database: "proof_only", backend_address: "127.0.0.1", backend_port: 5432, backend_started: "1712345678901234" };
  const scope = { binding: { archiveSha256: hex("1"), collectorSha256: hex("2"), preparationSha256: hex("3"),
    captureId: "a".repeat(32), observationRunId: "b".repeat(32), expiresUnixMs: Date.now() + 60000 },
  workspaceId: id("1"), databaseSha256: storeCalibrationDatabaseSha256(row) };
  const readEvidence = openProofOnlyStagingFenceSource({ ...scope, signer: key.privateKey,
    readOnlyPool: { async query(query) {
      assert.deepEqual(query.values, [scope.workspaceId]);
      return { rows: [{ ...row }] };
    } } });
  const fence = openProofOnlyStagingFence({ ...scope, publicKey: pem(key), readEvidence });
  const signal = AbortSignal.timeout(1000);
  await fence.check(signal);
  row.revision = "32";
  await assert.rejects(fence.check(signal), /staging admission changed/);
  row.revision = "31";
  row.no_live_jobs = false;
  await assert.rejects(fence.check(signal));
  row.no_live_jobs = true;
  row.certops_paused = false;
  await assert.rejects(fence.check(signal));
});
