"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { setTimeout: delay } = require("node:timers/promises");
const test = require("node:test");
const { bindProofOnlyWitness, sealProofOnlyReceipt } = require("../infra/certops-adcs/store-proof-only-witness.cjs");
const { proofOnlyForbiddenEffectsAbsent } = require("../infra/certops-adcs/store-proof-only-replay-ranges.cjs");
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
function envelope(value, key) {
  const raw = json(value);
  return { receiptBase64: raw.toString("base64"), signatureBase64: sign(null, raw, key.privateKey).toString("base64") };
}

const portableBinding = {
  ipPort: "127.0.0.1:443", keyedBy: "ipport", thumbprint: "AB".repeat(20),
  storeName: "My", appId: "{11111111-1111-1111-1111-111111111111}", settings: { sslFlags: 1, note: "kept" },
};

function setup(mode, { platform = "win32", readHttpSysBindings } = {}) {
  const keys = Object.fromEntries(["approval", "native", "observation", "drainage"]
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
  const original = { host, worker, trace, signal, workspaceId: replay.workspaceId, databaseSha256: hex("5"),
    binding: { archiveSha256: replay.candidateArchiveSha256,
    preparationSha256: prepared.preparationDigest, captureId, observationRunId: trace.observationRunId,
    collectorSha256: binding.collectorSha256, expiresUnixMs },
  async check() { events.push("scm-check"); },
  async drain() { events.push("stop"); return { bytes, evidenceSha256: hash(bytes) }; } };
  const authenticated = mode === "range-authenticated" || mode === "range-forged" || mode === "range-unknown-effect";
  const sourceKeys = authenticated ? Object.fromEntries(["ca", "cng", "etw", "security"].map(name =>
    [name, generateKeyPairSync("ed25519")])) : null;
  if (mode !== "opaque-source") original.replayRanges = {
    custodyPublicKey: pem(keys[mode === "wrong-range-custody" ? "native" : "observation"]),
    ...(sourceKeys && { sourcePublicKeys: Object.fromEntries(Object.entries(sourceKeys).map(([name, key]) => [name, pem(key)])) }),
    async arm() { events.push("range-arm"); },
    async close(request, signal) {
      events.push("range-close");
      if (authenticated) return signedOperationRanges(request, sourceKeys, {
        forged: mode === "range-forged",
        unknownEffect: mode === "range-unknown-effect",
      });
      if (mode === "cancel-completion") {
        try { await delay(5000, undefined, { signal }); }
        finally { events.push("source-settled"); }
      }
      if (mode === "range-missing") throw new Error("No closing native cut");
      return Object.fromEntries(["ca", "cng", "etw", "security"].map(source => [source, {
        source, coverage: { requestEvents: mode === "range-ca" && source === "ca" ? 1 : 0 },
        checkpoints: [{ sequence: 1, challenge: hex("0") },
          { sequence: 2, challenge: (mode === "range-guarded" ? "05" : "02") + "1".repeat(62) }],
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
    read: () => assert.fail("Opaque source port must never be called"),
  }]));
  const role = bindProofOnlyWitness({ original, prepared, replay, claimFence, approval, approvalPublicKey, nativePublicKey,
    signer: keys.native.privateKey, sourceReaders,
    observationRetention, drainageRetention, expectedArm, signal, platform,
    readHttpSysBindings: readHttpSysBindings ?? (async () => ({ ok: true, bindings: [{ ...portableBinding }] })),
  });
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

function signedOperationRanges(challenges, sourceKeys, { forged = false, unknownEffect = false } = {}) {
  const { scope, armed, replay } = challenges;
  const observationSha256 = hash(json(armed));
  const replaySha256 = hash(json(replay));
  const armedMs = Date.parse(armed.armedAt);
  const completedMs = Date.parse(replay.completedAt);
  const cuts = [
    { sequence: 1, challenge: "00" + "1".repeat(62), operation: "health",
      observedAt: new Date(armedMs - 5).toISOString() },
    // Deliberately use challenge prefix 05 (ca-retrieve) with actual observed operation "native"
    // to prove operation identity comes from retained observations rather than challenge prefixes.
    { sequence: 2, challenge: "05" + "3".repeat(62), operation: "native",
      observedAt: new Date(armedMs).toISOString() },
    { sequence: 3, challenge: "00" + "4".repeat(62), operation: "health",
      observedAt: new Date(completedMs + 5).toISOString() },
  ];
  const effects = {
    caRetrievals: { disposition: "absent", count: 0 },
    keyCreations: { disposition: "absent", count: 0 },
    certificateAccepts: { disposition: "absent", count: 0 },
    storeMutations: { disposition: "absent", count: 0 },
    bindingMutations: unknownEffect ? { disposition: "unknown", count: null } : { disposition: "absent", count: 0 },
  };
  return Object.fromEntries(["ca", "cng", "etw", "security"].map(source => {
    const checkpoints = cuts.map(cut => {
      const retainedSha256 = hash(json({ source, sequence: cut.sequence }));
      return {
        sequence: cut.sequence, challenge: cut.challenge, retainedSha256, receiptId: hash(json({ source, cut: cut.sequence })),
        native: { source, sequence: cut.sequence },
        cutReview: envelope({ schema: "certops-adcs-store-source-cut-v1", source, sequence: cut.sequence,
          challenge: cut.challenge, host: armed.host, lostRecords: 0 }, sourceKeys[source]),
        ...(source === "ca" && { originalCutBase64: "e30", custodyReview: { present: true } }),
      };
    });
    const operationBinding = envelope({
      schema: "certops-adcs-proof-only-operation-binding-v1", source,
      armedAt: armed.armedAt, completedAt: replay.completedAt, observationSha256, replaySha256, effects,
      operations: checkpoints.map((cut, index) => ({
        sequence: cut.sequence, challenge: cut.challenge, retainedSha256: cut.retainedSha256,
        operation: cuts[index].operation, observedAt: cuts[index].observedAt,
      })),
    }, sourceKeys[source]);
    if (forged && source === "ca") operationBinding.signatureBase64 = envelope({ forged: true }, sourceKeys.cng).signatureBase64;
    return [source, {
      schema: "certops-adcs-proof-only-native-range-v2", source, scope, binding: { captured: true },
      host: armed.host, observationSha256, replaySha256, replayCoverage: "proven", coverage: { kind: "test" },
      operationBinding, checkpoints,
    }];
  }));
}

test("signs authenticated coverage when source bindings match the replay window", async () => {
  const f = setup("range-authenticated");
  const armed = await f.arm();
  const reply = await f.dispatch("/complete", await f.completionInput(armed));
  const partial = readSignedReview({ ...reply.incomplete, publicKey: f.nativePublicKey });
  assert.equal(partial.code, "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED");
  assert.equal(partial.hostAdmission.operationCoverage, "authenticated");
  assert.equal(partial.hostAdmission.kind, "source-signed-operation-window");
  assert.deepEqual(partial.hostAdmission.effects.caRetrievals, { disposition: "absent", count: 0 });
  assert.deepEqual(partial.hostAdmission.effects.keyCreations, { disposition: "absent", count: 0 });
  assert.deepEqual(partial.hostAdmission.effects.certificateAccepts, { disposition: "absent", count: 0 });
  assert.deepEqual(partial.hostAdmission.effects.storeMutations, { disposition: "absent", count: 0 });
  assert.deepEqual(partial.hostAdmission.effects.bindingMutations, { disposition: "absent", count: 0 });
  assert.deepEqual(Object.keys(partial.sourcePublicKeys).sort(), ["ca", "cng", "etw", "security"]);
  assert.equal(partial.hostAdmission.requests.health, 2);
  assert.equal(partial.hostAdmission.requests.native, 1);
  assert.equal(partial.hostAdmission.requests["ca-retrieve"], 0);
});

test("keeps coverage incomplete when a signed source binding reports an unknown effect", async () => {
  const f = setup("range-unknown-effect");
  const armed = await f.arm();
  const reply = await f.dispatch("/complete", await f.completionInput(armed));
  const partial = readSignedReview({ ...reply.incomplete, publicKey: f.nativePublicKey });
  assert.equal(partial.code, "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
  assert.equal(partial.hostAdmission.operationCoverage, "incomplete");
  assert.deepEqual(partial.hostAdmission.effects.bindingMutations, { disposition: "unknown", count: null });
  assert.deepEqual(Object.keys(partial.sourcePublicKeys).sort(), ["ca", "cng", "etw", "security"]);
});

test("refuses a forged source operation binding instead of an authenticated coverage code", async () => {
  const f = setup("range-forged");
  const armed = await f.arm();
  await assert.rejects(f.dispatch("/complete", await f.completionInput(armed)), /Untrusted Store review receipt/);
});

test("gates drainage on the bound fence even when qualification is incomplete", async () => {
  const f = setup();
  const armed = await f.arm();
  assert.equal(armed.phase, "armed");
  const armedRead = JSON.parse(f.records.get(armed.httpSysBindings.receiptId).toString("utf8"));
  assert.equal(armedRead.phase, "armed");
  assert.equal(armedRead.read.ok, true);
  assert.equal(armedRead.read.bindings[0].settings.note, "kept");
  assert.deepEqual(armed.httpSysBindings.campaign, f.scope);
  await assert.rejects(f.arm());
  const reply = await f.dispatch("/complete", await f.completionInput(armed));
  assert.deepEqual(Object.keys(reply).sort(), ["completed", "incomplete"]);
  const partial = readSignedReview({ ...reply.incomplete, publicKey: f.nativePublicKey });
  const completed = readSignedReview({ ...reply.completed, publicKey: f.nativePublicKey });
  assert.equal(partial.code, "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
  assert.equal(completed.phase, "complete");
  assert.deepEqual(completed.host, armed.host);
  assert.deepEqual(completed.worker, armed.worker);
  assert.deepEqual(completed.httpSysBindings, partial.httpSysBindings);
  assert.equal(completed.mutations, undefined);
  assert.equal(completed.inspection, undefined);
  assert.equal(Object.hasOwn(completed, "operationRestriction"), true);
  const completeRead = JSON.parse(f.records.get(partial.httpSysBindings.complete.receiptId).toString("utf8"));
  assert.equal(completeRead.phase, "complete");
  assert.deepEqual(completeRead.read, armedRead.read);
  assert.deepEqual(partial.httpSysBindings.armed, armed.httpSysBindings);
  assert.notEqual(partial.httpSysBindings.complete.receiptId, armed.httpSysBindings.receiptId);
  for (const bytes of f.records.values()) {
    const parsed = JSON.parse(bytes.toString("utf8"));
    if (parsed.receiptBase64) assert.ok(bytes.length <= 8192);
  }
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
  ["range-ca", "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE"],
  ["range-guarded", "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE"],
  ["range-missing", "CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE"],
]) {
  test(`retains measured ranges without issuing a qualifying completion: ${mode}`, async () => {
    const f = setup(mode);
    const armed = await f.arm();
    const input = await f.completionInput(armed);
    const reply = await f.dispatch("/complete", input);
    assert.deepEqual(Object.keys(reply).sort(), ["completed", "incomplete"]);
    const partial = readSignedReview({ ...reply.incomplete, publicKey: f.nativePublicKey });
    const completed = readSignedReview({ ...reply.completed, publicKey: f.nativePublicKey });
    assert.equal(partial.code, code);
    assert.equal(completed.phase, "complete");
    assert.deepEqual(completed.httpSysBindings, partial.httpSysBindings);
    assert.equal(completed.mutations, undefined);
    assert.equal(completed.inspection, undefined);
    assert.equal(partial.replaySha256, hash(json(input.replay)));
    const expected = mode === "range-missing" ? [] : ["ca", "cng", "etw", "security"];
    if (!expected.length) assert.equal(partial.hostAdmission, null);
    else {
      // Challenge prefixes (including range-guarded 05/ca-retrieve) never become named counts.
      assert.equal(partial.hostAdmission.kind, "unobserved-operation-window");
      assert.equal(partial.hostAdmission.requests["ca-retrieve"], null);
      assert.deepEqual(partial.hostAdmission.effects.caRetrievals, { disposition: "unknown", count: null });
      assert.equal(partial.hostAdmission.operationCoverage, "incomplete");
      assert.equal(proofOnlyForbiddenEffectsAbsent(partial.hostAdmission), false);
    }
    const retainedArmed = JSON.parse(f.records.get(armed.httpSysBindings.receiptId).toString("utf8"));
    const retainedComplete = JSON.parse(f.records.get(partial.httpSysBindings.complete.receiptId).toString("utf8"));
    assert.equal(retainedArmed.read.ok, true);
    assert.equal(retainedComplete.read.ok, true);
    assert.deepEqual(retainedComplete.read.bindings, retainedArmed.read.bindings);
    assert.deepEqual(partial.httpSysBindings.armed, armed.httpSysBindings);
    assert.equal(Object.hasOwn(partial.httpSysBindings.complete, "bindings"), false);
    assert.deepEqual(Object.keys(partial.rangeReceiptIds), expected);
    for (const source of expected) {
      assert.equal(hash(f.records.get(partial.rangeReceiptIds[source])), partial.rangeSha256[source]);
    }
    assert.deepEqual(f.events.slice(0, 3), ["scm-check", "range-arm", "range-close"]);
    await f.dispatch("/drain", f.cut);
    assert.ok(f.events.includes("drain-flush"));
  });
}

test("cannot use opaque source ports in place of native ranges", () => {
  assert.throws(() => setup("opaque-source"), /Original proof-only native range capture required/);
  assert.throws(() => setup("wrong-range-custody"), /Original CA cut custody must match approved observation custody/);
});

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
  assert.ok(busy.events.includes("range-close"));
  await busy.dispatch("/drain", busy.cut);
  await pending;
  assert.deepEqual(busy.events.slice(-3), ["source-settled", "stop", "drain-flush"]);
});

test("a non-windows http.sys read stays unavailable and is not zero mutations", async () => {
  let called = false;
  const f = setup("range-partial", {
    platform: "linux",
    readHttpSysBindings: async () => {
      called = true;
      throw new Error("Windows reader must not be called");
    },
  });
  const armed = await f.arm();
  const retained = JSON.parse(f.records.get(armed.httpSysBindings.receiptId).toString("utf8"));
  assert.equal(called, false);
  assert.equal(retained.read.ok, false);
  assert.equal(retained.read.reason, "non-windows");
  assert.equal(retained.read.platform, "linux");
  assert.equal(Object.hasOwn(retained.read, "bindings"), false);
  const reply = await f.dispatch("/complete", await f.completionInput(armed));
  const completed = readSignedReview({ ...reply.completed, publicKey: f.nativePublicKey });
  assert.equal(completed.mutations, undefined);
  const completeRetained = JSON.parse(f.records.get(completed.httpSysBindings.complete.receiptId).toString("utf8"));
  assert.equal(completeRetained.read.reason, "non-windows");
  assert.equal(Object.hasOwn(completeRetained.read, "bindings"), false);
  assert.notEqual(completeRetained.read.ok === true && completeRetained.read.bindings?.length === 0, true);
});

test("an oversized http.sys snapshot stays in retention and the signed receipt still arms", async () => {
  const bindings = Array.from({ length: 180 }, (_, index) => ({
    ipPort: `10.${index % 200}.${Math.floor(index / 200)}.${index % 250}:443`,
    keyedBy: "ipport", thumbprint: "AB".repeat(20), storeName: "My",
    settings: { sslFlags: index, note: "x".repeat(40) },
  }));
  const f = setup("range-partial", { readHttpSysBindings: async () => ({ ok: true, bindings }) });
  const armed = await f.arm();
  const snapshot = f.records.get(armed.httpSysBindings.receiptId);
  assert.ok(snapshot.length > 8192);
  const retained = JSON.parse(snapshot.toString("utf8"));
  assert.equal(retained.read.bindings.length, 180);
  assert.equal(retained.read.bindings[0].settings.note.length, 40);
  const reply = await f.dispatch("/complete", await f.completionInput(armed));
  const completed = readSignedReview({ ...reply.completed, publicKey: f.nativePublicKey });
  assert.equal(completed.mutations, undefined);
  for (const bytes of f.records.values()) {
    const parsed = JSON.parse(bytes.toString("utf8"));
    if (parsed.receiptBase64) {
      const payload = Buffer.from(parsed.receiptBase64, "base64");
      assert.ok(payload.length <= 8192);
      assert.ok(Buffer.byteLength(parsed.receiptBase64) <= 8192);
      assert.ok(bytes.length <= 8192);
    }
  }
});

test("sealProofOnlyReceipt checks the payload, its base64 form, and the signed envelope", () => {
  const { privateKey } = generateKeyPairSync("ed25519");
  const sealed = sealProofOnlyReceipt({ ok: true }, privateKey);
  const payload = Buffer.from(sealed.receiptBase64, "base64");
  const envelope = Buffer.from(JSON.stringify(sealed));
  assert.ok(payload.length <= 8192);
  assert.ok(Buffer.byteLength(sealed.receiptBase64) <= 8192);
  assert.ok(envelope.length <= 8192);
  assert.throws(() => sealProofOnlyReceipt({ pad: "x".repeat(9000) }, privateKey), /payload exceeds 8192/);
  assert.throws(() => sealProofOnlyReceipt({ pad: "x".repeat(7000) }, privateKey), /base64 exceeds 8192/);
  assert.throws(() => sealProofOnlyReceipt({ pad: "x".repeat(6100) }, privateKey), /envelope exceeds 8192/);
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
