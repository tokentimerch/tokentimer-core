"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { createHash, generateKeyPairSync, sign, X509Certificate } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { CANDIDATE_SHA256, nativeCounts } = require("./certops-adcs-store-native-cng.fixture");
const { verifyAcmeOriginalCutDrainage, checkAcmeCapturedCounts, verifyAcmeFaultBoundary } =
  require("./certops-acme-store-capture-join");
const { qualifyCrashRecovery } = require("./certops-acme-store-native-qualification");
const { verifyAcmeInterruptionAdmission } = require("../../../infra/certops-adcs/store-acme-original-interruption.cjs");
const { openAcmeIssuedCommitReader, readAcmeRestart, verifyAcmeRestartRoles } =
  require("../../../infra/certops-adcs/store-acme-restart-readbacks.cjs");

const sha = value => createHash("sha256").update(value).digest("hex");
const vm = "11111111-1111-4111-8111-111111111111";
const caVm = "22222222-2222-4222-8222-222222222222";
const runId = "1".repeat(32);
const captureId = "a".repeat(32);
const now = Date.parse("2026-12-04T12:00:00Z");
const acmeBinding = {
  scope: "certops-acme-retention-binding-v1", archiveSha256: CANDIDATE_SHA256, preparationSha256: sha("preparation"),
  requestSha256: sha("approved request"), workflowCommit: "2".repeat(40), receiverRunId: "120", receiverAttempt: "1",
  subscriptionId: "33333333-3333-4333-8333-333333333333", resourceGroup: "tt-certops-100-1",
  memberVmId: vm, controllerVmId: caVm, createdUnixMs: now - 60000, expiresUnixMs: now + 60000,
};
const processBinding = {
  archiveSha256: acmeBinding.archiveSha256, preparationSha256: acmeBinding.preparationSha256,
  collectorSha256: sha("collector fixture"), observationRunId: runId, captureId, expiresUnixMs: acmeBinding.expiresUnixMs,
};
const host = { image: "C:\\TokenTimer\\agent.exe", pid: 51, createdFileTime: "01dbffffffffffff", sid: "S-1-5-18" };
const worker = { image: "C:\\TokenTimer\\node.exe", pid: 52, createdFileTime: "01dc000000000000", sid: "S-1-5-18" };
const measured = (hostLifetime, workerLifetime) => ({
  scope: "acme-store-signed-installed-readback", memberVmId: vm, archiveSha256: CANDIDATE_SHA256,
  service: { hostLifetime, workerLifetime },
});
const original = measured(host, worker);
const recovered = measured({ ...host, pid: 53, createdFileTime: "01dc000000000006" },
  { ...worker, pid: 54, createdFileTime: "01dc000000000007" });
const checkpoint = (orders, keygens, accepts) => ({ ...nativeCounts({ captureId, keygens, accepts }), orders });

test("raw CNG capture is cumulative and belongs to the measured Windows lifetimes", () => {
  const input = {
    acmeBinding, original, recovered, before: checkpoint(0, 0, 0), atFault: checkpoint(1, 1, 0), after: checkpoint(1, 1, 1),
    drained: { captureId, memberVmId: vm, archiveSha256: CANDIDATE_SHA256,
      expiresUnixMs: acmeBinding.expiresUnixMs, latestExitFileTime: "01dc000000000004" },
  };
  assert.doesNotThrow(() => checkAcmeCapturedCounts(input));
  assert.throws(() => checkAcmeCapturedCounts({ ...input, after: { ...input.after, cngEvidence: undefined } }), /Raw CNG evidence/);
  assert.throws(() => checkAcmeCapturedCounts({ ...input, recovered: { ...recovered, memberVmId: caVm } }), /member VM changed/);
  assert.throws(() => checkAcmeCapturedCounts({ ...input, drained: { ...input.drained, latestExitFileTime: "01dc000000000009" } }),
    /cannot begin before drainage/);
  const foreign = structuredClone(input);
  for (const snapshot of [foreign.atFault, foreign.after]) {
    for (const event of snapshot.cngEvidence.events) {
      if (event.evidence?.pid === worker.pid) event.evidence.createdFileTime = "01dc000000000002";
    }
  }
  assert.throws(() => checkAcmeCapturedCounts(foreign), /measured SCM lifetime/);
});

test("same member and lease are required before an original signed ETW cut can be reopened", async () => {
  const spki = Buffer.from("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex");
  const pem = "-----BEGIN PUBLIC KEY-----\n" + spki.toString("base64") + "\n-----END PUBLIC KEY-----\n";
  const separate = generateKeyPairSync("ed25519").publicKey;
  const input = {
    acmeBinding, processBinding, installed: original, etwAnchor: { observationRunId: runId,
      computer: "fixture", afterOrdinal: "0", sessionGuid: vm },
    etwPublicKey: pem, drainagePublicKey: separate.export({ format: "pem", type: "spki" }),
    etwSpkiSha256: sha(spki), drainageSpkiSha256: sha(separate.export({ format: "der", type: "spki" })),
    signal: new AbortController().signal, now,
  };
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input, processBinding: { ...processBinding, expiresUnixMs: now } }),
    /another ACME preparation or lease/);
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input, drainagePublicKey: pem, drainageSpkiSha256: sha(spki) }),
    /independent signers/);
  assert.throws(() => verifyAcmeOriginalCutDrainage(input), /Exact original ETW bytes/);
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input, etwFinal: { windowBytes: Buffer.from("{}"),
    signedReceipt: { receiptBase64: Buffer.from("{}").toString("base64"), signatureBase64: Buffer.alloc(64).toString("base64") } } }),
  /Untrusted Store review receipt/);
  await assert.rejects(qualifyCrashRecovery(), /real observation and action drainage are not qualified/);
});

test("a protected interruption review binds one ACME cut, independent signers and the original Security reader", () => {
  const keys = () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    return { pem: publicKey.export({ format: "pem", type: "spki" }),
      pin: sha(publicKey.export({ format: "der", type: "spki" })), privateKey };
  };
  const reviewer = keys(), etw = keys(), drainage = keys();
  const sourceLifetimeId = "f".repeat(32);
  const phase = "after-finalization-before-save";
  const receipt = Buffer.from(JSON.stringify({ scope: "certops-acme-store-original-interruption-v1",
    acmeBinding, processBinding, phase, source: "security", sourceLifetimeId, etwSpkiSha256: etw.pin,
    drainageSpkiSha256: drainage.pin }));
  const input = { review: { receiptBase64: receipt.toString("base64"),
    signatureBase64: sign(null, receipt, reviewer.privateKey).toString("base64") },
  reviewerPublicKey: reviewer.pem, reviewerSpkiSha256: reviewer.pin, acmeBinding, processBinding,
  etwPublicKey: etw.pem, drainagePublicKey: drainage.pem, sourceLifetimeId, phase, now };
  assert.deepEqual(verifyAcmeInterruptionAdmission(input), { etwSpkiSha256: etw.pin, drainageSpkiSha256: drainage.pin });
  assert.throws(() => verifyAcmeInterruptionAdmission({ ...input, phase: "after-save-upload-lost" }), /separately admitted/);
  assert.throws(() => verifyAcmeInterruptionAdmission({ ...input, drainagePublicKey: etw.pem }), /must be independent/);
  assert.throws(() => verifyAcmeInterruptionAdmission({ ...input, sourceLifetimeId: runId }), /separately admitted/);
  assert.throws(() => verifyAcmeInterruptionAdmission({ ...input, now: acmeBinding.expiresUnixMs }));
  assert.throws(() => verifyAcmeInterruptionAdmission({ ...input, restartQuiescence: true }), /separately admitted/);
  const fresh = Buffer.from(JSON.stringify({ ...JSON.parse(receipt),
    scope: "certops-acme-store-restart-quiescence-v1", sourceLifetimeId: runId }));
  const restart = { ...input, sourceLifetimeId: runId, restartQuiescence: true,
    review: { receiptBase64: fresh.toString("base64"), signatureBase64: sign(null, fresh, reviewer.privateKey).toString("base64") } };
  assert.deepEqual(verifyAcmeInterruptionAdmission(restart), { etwSpkiSha256: etw.pin, drainageSpkiSha256: drainage.pin });
  assert.throws(() => verifyAcmeInterruptionAdmission({ ...restart, restartQuiescence: false }), /separately admitted/);
});

test("the original signed ETW window and separately reopened process bytes prove the same interruption", () => {
  const etw = generateKeyPairSync("ed25519"), custody = generateKeyPairSync("ed25519");
  const pem = key => key.export({ format: "pem", type: "spki" });
  const pin = key => sha(key.export({ format: "der", type: "spki" }));
  const t = offset => ((BigInt(now + offset) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");
  const { sid, ...service } = { ...host, createdFileTime: t(-3000) };
  const { sid: workerSid, ...node } = { ...worker, createdFileTime: t(-2000) };
  const etwAnchor = { observationRunId: runId, computer: "fixture", afterOrdinal: "0", sessionGuid: vm };
  const event = (id, ordinal, process, sequence, parentPid = 0, parentProcessSequence = "0") => ({
    provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: etwAnchor.computer, id, recordId: String(ordinal),
    fields: { ...process, processSequence: sequence, parentPid, parentProcessSequence },
  });
  const window = { sessionGuid: vm, computer: "fixture", afterOrdinal: "0", throughOrdinal: "4",
    finalDrainProven: true, loss: { events: 0, logBuffers: 0, realtimeBuffers: 0 },
    events: [event(1, 1, service, "1"), event(1, 2, node, "2", service.pid, "1"),
      event(2, 3, node, "2"), event(2, 4, service, "1")] };
  const windowBytes = Buffer.from(JSON.stringify(window)), expectedNonce = sha("nonce"), lossFileTime = t(-1000);
  const signed = Buffer.from(JSON.stringify({ scope: "certops-adcs-store-native-process-trace-v1",
    kind: "final", binding: processBinding, anchor: etwAnchor, nonce: expectedNonce, lossFileTime, windowSha256: sha(windowBytes) }));
  const proof = { schema: "certops-adcs-store-original-process-drainage-v1", captureId, observationRunId: runId,
    candidateArchiveSha256: acmeBinding.archiveSha256, interruptionFileTime: lossFileTime,
    handles: { host: { ...service, exitedFileTime: t(-500) }, worker: { ...node, exitedFileTime: t(-600) } }, etw: window };
  const raw = Buffer.from(JSON.stringify(proof));
  const receiptId = sha("receipt"), nonce = sha("fresh custody challenge");
  const storeId = pin(custody.publicKey), evidenceSha256 = sha(raw);
  const challenge = Buffer.from(JSON.stringify({ receiptId, storeId, nonce, contentSha256: evidenceSha256 }));
  const input = { acmeBinding, processBinding, installed: measured({ ...service, sid }, { ...node, sid: workerSid }),
    etwAnchor, etwFinal: { windowBytes, expectedNonce, signedReceipt: {
      receiptBase64: signed.toString("base64"), signatureBase64: sign(null, signed, etw.privateKey).toString("base64"),
    } }, drainage: { raw, signature: sign(null, challenge, custody.privateKey), evidenceSha256, receiptId, nonce },
    etwPublicKey: pem(etw.publicKey), etwSpkiSha256: pin(etw.publicKey),
    drainagePublicKey: pem(custody.publicKey), drainageSpkiSha256: storeId, signal: new AbortController().signal, now };
  assert.equal(verifyAcmeOriginalCutDrainage(input).latestExitFileTime, t(-500));
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input,
    etwFinal: { ...input.etwFinal, expectedNonce: sha("replay") } }), /challenge differs/);
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input,
    drainage: { ...input.drainage, signature: sign(null, challenge, etw.privateKey) } }), /signature is invalid/);
  for (const field of ["nonce", "receiptId"]) {
    assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input,
      drainage: { ...input.drainage, [field]: sha("wrong " + field) } }), /signature is invalid/);
  }
  assert.throws(() => verifyAcmeOriginalCutDrainage({ ...input,
    drainage: { ...input.drainage, signature: sign(null, raw, custody.privateKey) } }), /signature is invalid/);
});

test("the two fault boundaries distinguish refused delivery from durable-leaf evidence", () => {
  const publicLeaf = fs.readFileSync(path.join(__dirname, "../../../packages/agent/src/verify/fixtures/leaf.crt.pem"), "utf8");
  const fingerprintSha256 = sha(new X509Certificate(publicLeaf).raw);
  const dnsName = "tt-acme-" + "a".repeat(24) + ".lab.test";
  const expectedJobId = vm, expectedRequestSha256 = sha("request fixture"), claimId = caVm;
  const filetime = milliseconds => ((BigInt(milliseconds) + 11644473600000n) * 10000n).toString(16).padStart(16, "0");
  const order = { source: "isolated-ca-proxy", dnsName, coverageComplete: true, ordersForDns: 1,
    finalizedOrdersForDns: 1, orderId: sha("order"), fingerprintSha256 };
  const drained = { memberVmId: vm, archiveSha256: CANDIDATE_SHA256, expiresUnixMs: acmeBinding.expiresUnixMs,
    interruptionFileTime: filetime(now + 1000) };
  const common = { acmeBinding, drained, dnsName, order, expectedJobId, expectedRequestSha256,
    store: { status: "absent", fingerprintSha256 } };
  const before = { ...common, phase: "after-finalization-before-save",
    journal: { jobId: expectedJobId, requestSha256: expectedRequestSha256, state: "submitting" },
    transport: { certificateDeliveryRestored: false, fingerprintSha256, orderId: order.orderId, refusedAtUnixMs: now,
      refusedIssuedCertificate: 1, deliveredIssuedCertificate: 0 } };
  const after = { ...common, phase: "after-save-upload-lost",
    journal: { ...before.journal, state: "issued", certificatePem: publicLeaf },
    originalClaim: { jobId: expectedJobId, claimId, requestSha256: expectedRequestSha256 },
    transport: { deliveryRestored: false, fingerprintSha256, evidenceSha256: sha("refusal fixture"), refusedAtUnixMs: now,
      jobId: expectedJobId, claimId, refusedEvidence: 1, forwardedEvidence: 0, mismatchedResults: 0 } };
  assert.doesNotThrow(() => verifyAcmeFaultBoundary(before));
  assert.doesNotThrow(() => verifyAcmeFaultBoundary(after));
  assert.throws(() => verifyAcmeFaultBoundary({ ...before, journal: after.journal }));
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, store: { ...after.store, status: "complete" } }), /be absent before acceptance/);
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, transport: { ...after.transport, evidenceSha256: undefined } }), /interrupted evidence digest/);
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, transport: { ...after.transport, claimId: vm } }));
  assert.throws(() => verifyAcmeFaultBoundary({ ...after, transport: { ...after.transport, refusedAtUnixMs: now + 1001 } }),
    /before its native interruption/);
  const containerName = "tokentimer-enr-" + vm;
  const committed = { ...after, originalClaim: { ...after.originalClaim, enrollmentId: caVm, containerName },
    transport: { ...after.transport, faultMode: "committed-ack-loss", refusedAtUnixMs: undefined, refusedEvidence: 0,
      forwardedEvidence: 1, enrollmentId: caVm, requestSha256: expectedRequestSha256, containerName, receiptId: vm,
      clientEvidenceId: sha("client evidence"), acknowledgementLostAtUnixMs: now + 100, commitObservedAtUnixMs: now } };
  assert.doesNotThrow(() => verifyAcmeFaultBoundary(committed));
  assert.throws(() => verifyAcmeFaultBoundary({ ...committed,
    transport: { ...committed.transport, commitObservedAtUnixMs: now + 101 } }), /before the owned ACK cut/);
  assert.throws(() => verifyAcmeFaultBoundary({ ...committed, transport: { ...committed.transport, forwardedEvidence: 0 } }));
});

test("issued commit readback requires one independently persisted receipt for the exact claim", async () => {
  const identity = { workspaceId: vm, agentRowId: caVm, jobId: vm, claimId: caVm, enrollmentId: vm, receiptId: caVm,
    requestSha256: sha("request"), containerName: "tokentimer-enr-" + vm, clientEvidenceId: sha("client"),
    fingerprintSha256: sha("leaf"), evidenceSha256: sha("wire") };
  const { evidenceSha256: _wireDigest, ...persisted } = identity;
  const signal = new AbortController().signal;
  const { storeCalibrationDatabaseSha256 } = require("../../../infra/certops-adcs/store-calibration-issuance-check.cjs");
  const backend = { read_only: true, backend_database: "tokentimer", backend_address: "127.0.0.1",
    backend_port: 5432, backend_started: "123456" };
  let rows = [backend];
  const read = openAcmeIssuedCommitReader({ async query({ text, values, query_timeout }) {
    assert.match(text, /current_setting\('transaction_read_only'\)/);
    assert.equal(query_timeout, 5000);
    assert.match(text, /ev\.claim_id = \$4/);
    assert.match(text, /r\.resulting_state = 'issued'/);
    assert.equal(values[3], identity.claimId);
    assert.equal(JSON.parse(values[10]).receiptId, identity.receiptId);
    return { rows };
  } }, storeCalibrationDatabaseSha256(backend));
  const { commitObservedAtUnixMs, ...proof } = await read(identity, signal);
  assert.deepEqual(proof, { ...persisted, state: "issued" });
  assert.ok(commitObservedAtUnixMs <= Date.now());
  rows = [];
  await assert.rejects(read(identity, signal), /independently committed/);
  rows = [backend, backend];
  await assert.rejects(read(identity, signal), /independently committed/);
  rows = [{ ...backend, read_only: false }];
  await assert.rejects(read(identity, signal), /must be read-only/);
  rows = [{ ...backend, backend_started: "123457" }];
  await assert.rejects(read(identity, signal), /backend changed/);
  await assert.rejects(read(identity, AbortSignal.abort(new Error("lease lost"))), /lease lost/);
});

async function historicalProtectedRestartTest() {
  const signal = new AbortController().signal;
  const phase = "after-save-upload-lost";
  const publicLeaf = fs.readFileSync(path.join(__dirname, "../../../packages/agent/src/verify/fixtures/leaf.crt.pem"), "utf8");
  const leaf = new X509Certificate(publicLeaf);
  const fingerprintSha256 = sha(leaf.raw);
  const journal = { jobId: vm, requestSha256: sha("frozen"), state: "issued", containerName: "tokentimer-enr-" + vm,
    csrSpkiSha256: sha(leaf.publicKey.export({ type: "spki", format: "der" })), certificatePem: publicLeaf };
  const selected = { jobId: caVm, claimId: caVm, originalJobId: vm, enrollmentId: vm,
    requestSha256: journal.requestSha256, containerName: journal.containerName };
  const service = { command: "prepared" };
  const stopped = { ...service, state: "Stopped", startType: "Disabled", pid: 0, createdFileTime: null };
  const restartedHost = recovered.service.hostLifetime;
  let current = stopped, selectedClaim = false, restored = false, finish;
  const closeOf = child => new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal, pid: child.pid }));
  });
  const openExit = () => {
    const child = spawn(process.execPath, ["-e", "process.exit(0)"], { stdio: "ignore", windowsHide: true });
    return { child, exited: closeOf(child) };
  };
  const reader = openExit();
  const nativeHandle = openExit();
  const compensationProcess = openExit();
  const controller = openExit();
  const [readerExit, handleExit, compensation, controllerExit] = await Promise.all([
    reader.exited, nativeHandle.exited, compensationProcess.exited, controller.exited,
  ]);
  assert.equal(readerExit.code, 0);
  assert.equal(handleExit.code, 0);
  assert.equal(compensation.code, 0);
  assert.equal(controllerExit.code, 0);
  const scm = { exited: controller.exited, async readService() { return current; }, async enableAndStart() {
    assert.equal(restored, true);
    current = { ...service, state: "Running", startType: "Manual", pid: restartedHost.pid, createdFileTime: restartedHost.createdFileTime };
  } };
  const results = { expectContinuation({ jobId }) { assert.equal(jobId, selected.jobId); selectedClaim = true; },
    restoreDelivery() { assert.equal(selectedClaim, true); restored = true; }, readContinuationClaim: () => selected };
  const capture = { signal: new AbortController().signal, async read() { throw new Error("unexpected"); } };
  const recovery = { capture, async selectContinuation() { return { jobId: selected.jobId }; },
    async readHeldCheckpoint() { return { journal: { ...journal, state: "installed" },
      store: { fingerprintSha256, status: "complete" } }; },
    async readController() { return { memberVmId: vm, captureId, originalJobId: vm, jobId: selected.jobId,
      claimId: selected.claimId, enrollmentId: selected.enrollmentId, requestSha256: journal.requestSha256,
      containerName: journal.containerName, state: "installed", provisioningRegistrations: 1, promotions: 1,
      fingerprintSha256, serviceVerified: false }; },
    async quiesceAndReadFinalCapture() { current = stopped; finish = true; return checkpoint(1, 1, 1); } };
  const observer = { async checkAfterRestart() { return { fingerprintSha256 }; } };
  const drained = { captureId, memberVmId: vm, archiveSha256: CANDIDATE_SHA256,
    expiresUnixMs: acmeBinding.expiresUnixMs, latestExitFileTime: "01dc000000000004" };
  const actors = { readers: [reader.child], handles: [nativeHandle.child], compensation: compensationProcess.exited };
  const input = { recovery, signal: verifyAcmeRestartRoles(recovery, signal), readInstalled: () => recovered, scm,
    service, binding: processBinding, acmeBinding, observer, results, phase, originalInstalled: original,
    original: { expectedJobId: vm, expectedRequestSha256: journal.requestSha256, journal,
      originalClaim: { claimId: vm, enrollmentId: vm } },
    before: checkpoint(0, 0, 0), atFault: checkpoint(1, 1, 0), drained, ...actors };
  const live = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore", windowsHide: true });
  const earlyLease = new AbortController();
  let selectedEarly = false;
  const early = readAcmeRestart({ ...input, signal: earlyLease.signal, readers: [live], handles: [live],
    compensation: new Promise(() => {}), scm: { ...scm, exited: new Promise(() => {}) },
    recovery: { ...recovery, selectContinuation() { selectedEarly = true; return { jobId: selected.jobId }; } } });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(live.exitCode, null);
  earlyLease.abort();
  await assert.rejects(early, error => error.code === "ACME_TERMINATION_UNPROVEN" && selectedEarly === false);
  assert.equal(live.exitCode, null);
  live.kill();
  await once(live, "close");
  assert.deepEqual(await readAcmeRestart(input), { jobId: caVm, claimId: caVm, state: "installed", captureId });
  assert.equal(finish, true);
  await assert.rejects(readAcmeRestart({ ...input, readInstalled: () => original }), /new service lifetime/);
  assert.throws(() => verifyAcmeRestartRoles({ ...recovery, readController: undefined }, signal), /readController/);

  const originalCut = { ...drained, sessionGuid: vm, receiptId: sha("first receipt"), etwSha256: sha("first ETW"),
    processDrainSha256: sha("first drainage") };
  const freshCut = { ...originalCut, sessionGuid: caVm, receiptId: sha("second receipt"), etwSha256: sha("second ETW"),
    processDrainSha256: sha("second drainage"), interruptionFileTime: "01dc000000000008", latestExitFileTime: "01dc000000000009" };
  const sequence = [];
  const nativeRead = recovery.readHeldCheckpoint;
  const protectedRecovery = { ...recovery, readHeldCheckpoint: undefined, quiesceAndReadFinalCapture: undefined,
    capture: { ...capture, read() { sequence.push("final capture"); return checkpoint(1, 1, 1); } } };
  const restartWitness = cut => ({ async run({ startOriginalService, readRefusal }) {
    sequence.push("arm");
    await startOriginalService(signal);
    await readRefusal(signal);
    current = stopped;
    sequence.push("reopened drainage");
    return cut;
  } });
  const nativeInput = { ...input, recovery: protectedRecovery, drained: originalCut,
    signal: verifyAcmeRestartRoles(protectedRecovery, signal, false, nativeRead), readHeldCheckpoint: nativeRead };
  current = stopped;
  assert.deepEqual((await readAcmeRestart({ ...nativeInput, restartWitness: restartWitness(freshCut) })).quiescence, freshCut);
  assert.deepEqual(sequence, ["arm", "reopened drainage", "final capture"]);
  sequence.length = 0;
  await assert.rejects(readAcmeRestart({ ...nativeInput, restartWitness: restartWitness({ ...freshCut, sessionGuid: vm }) }),
    /cannot reuse original process drainage/);
  assert.deepEqual(sequence, ["arm", "reopened drainage"]);
}

module.exports = { historicalProtectedRestartTest };
