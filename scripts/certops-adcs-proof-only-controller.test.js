"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const { bindProofOnlyController, runStoreProofOnlyController } =
  require("../infra/certops-adcs/run-store-proof-only-controller.cjs");
const { proofOnlyFenceSha256 } = require("../infra/certops-adcs/store-proof-only-admission-fence.cjs");
const { storeCalibrationDatabaseSha256 } = require("../infra/certops-adcs/store-calibration-issuance-check.cjs");
const { openConfigurationTransaction, renderProofOnlyIngress } =
  require("../tests/e2e/helpers/certops-adcs-proof-only-nginx-controller");
const { openOriginalProofDrainage } = require("../tests/e2e/helpers/certops-adcs-proof-only-drainage");
const { prepareOriginalStoreDrainage } = require("../tests/e2e/helpers/certops-adcs-store-process-drainage");

const hash = value => createHash("sha256").update(value).digest("hex");
const hex = digit => digit.repeat(64);
const guid = digit => `${digit.repeat(8)}-${digit.repeat(4)}-${digit.repeat(4)}-${digit.repeat(4)}-${digit.repeat(12)}`;
const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
const stockScript = readFileSync(join(__dirname, "../infra/certops-adcs/control-plane.sh"), "utf8").replace(/\r\n/g, "\n");
const stock = Buffer.from(/<<'NGINX'\n([\s\S]*?)\nNGINX/.exec(stockScript)[1] + "\n");

function fixture(mode) {
  const events = [];
  const workspaceId = guid("a");
  const prepared = { memberVmId: guid("b"), preparationDigest: hex("a") };
  const replay = { workspaceId, candidateArchiveSha256: hex("b") };
  const row = { read_only: true, certops_paused: false, no_live_jobs: mode !== "unrelated-work",
    backend_database: "proof_only", backend_address: "127.0.0.1", backend_port: 5432, backend_started: "1712345678901234",
    audit_id: "11", revision: "13" };
  const keys = Object.fromEntries(["approval", "native", "custody", "drainage"].map(name => [name, generateKeyPairSync("ed25519")]));
  const ingress = { enabled: true, signal: new AbortController().signal, prepared, replay,
    nativePublicKey: pem(keys.native), approvalPublicKey: pem(keys.approval) };
  const signal = AbortSignal.timeout(5_000);
  const readOnlyPool = { async query({ text, values }) {
    assert.match(text, /certops_distribution_authorization_revision/);
    assert.match(text, /CERTOPS_WORKSPACE_PAUSED/);
    assert.deepEqual(values, [workspaceId]);
    events.push(row.certops_paused ? "read-pause" : "read-open");
    return { rows: [{ ...row }] };
  } };
  const operator = { workspaceId, pool: {}, async request(url, method, body, options) {
    assert.equal(url, `/api/v1/workspaces/${workspaceId}/certops/settings`);
    assert.equal(method, "PUT");
    assert.equal(body.certOpsPaused, true);
    assert.equal(options.signal, signal);
    events.push("pause");
    Object.assign(row, { certops_paused: true, audit_id: "12", revision: "14", action: "CERTOPS_WORKSPACE_PAUSED",
      actor_user_id: mode === "wrong-actor" ? 43 : 42, metadata: { workspaceId, reason: body.reason,
        previousCertOpsPaused: false, certOpsPaused: true, certOpsActive: false } });
    return { status: 200, body: { workspaceId, certOpsPaused: true, certOpsActive: false, changed: true } };
  } };
  const trace = { observationRunId: "c".repeat(32), sessionGuid: guid("c"), computer: "owned-member", afterOrdinal: "10" };
  const captureId = "d".repeat(32);
  const created = new Date(Date.now() - 5_000).toISOString();
  const ticks = (BigInt(Date.parse(created)) + 11644473600000n) * 10000n;
  const time = delta => (ticks + BigInt(delta)).toString(16).padStart(16, "0");
  const host = { pid: 300, createdFileTime: time(0) };
  const worker = { pid: 400, createdFileTime: time(1) };
  const hostImage = { ...host, image: "C:\\proof-only\\host.exe" };
  const workerImage = { ...worker, image: "C:\\proof-only\\node.exe" };
  const etwEvent = (id, ordinal, process, sequence, parentPid = 0, parentProcessSequence = "0") => ({
    provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: trace.computer, id, recordId: String(ordinal),
    fields: { ...process, processSequence: sequence, parentPid, parentProcessSequence },
  });
  const bytes = prepareOriginalStoreDrainage({ trace, captureId, candidateArchiveSha256: replay.candidateArchiveSha256,
    serviceProcess: { pid: host.pid, created },
    witness: { type: "exits", captureId, observationRunId: trace.observationRunId,
      candidateArchiveSha256: replay.candidateArchiveSha256, interruptionFileTime: time(2),
      handles: { host: { ...hostImage, exitedFileTime: time(5) }, worker: { ...workerImage, exitedFileTime: time(4) } } },
    etw: { ...trace, throughOrdinal: "14", finalDrainProven: true, loss: { events: 0, realtimeBuffers: 0, logBuffers: 0 },
      events: [etwEvent(1, 11, hostImage, "1"), etwEvent(1, 12, workerImage, "2", host.pid, "1"),
        etwEvent(2, 13, workerImage, "2"), etwEvent(2, 14, hostImage, "1")] },
  });
  const processDrainageReceiptId = hex("e");
  const originalDrainage = { trace, captureId, host, worker, retention: {
    publicKey: pem(keys.drainage),
    async readBack(id) {
      assert.equal(id, processDrainageReceiptId);
      events.push("drainage");
      if (mode === "concurrent-resume") row.certops_paused = false;
      return { bytes, signature: sign(null, bytes, keys[mode === "wrong-drainage-key" ? "native" : "drainage"].privateKey) };
    },
  } };
  const approvalSha256 = hex("f");
  const expectedCert = { raw: Buffer.from("public certificate fixture"), checkIP: () => "10.64.0.6" };
  ingress.claimFence = { databaseSha256: storeCalibrationDatabaseSha256(row), actorUserId: 42,
    installedMediaReceiptSha256: hex("1"), controlledCaManifestSha256: hex("2"),
    observationCustodySpkiSha256: hash(keys.custody.publicKey.export({ type: "spki", format: "der" })) };
  const input = { ingress, fixture: operator, readOnlyPool, originalDrainage, nativeRetention: { publicKey: keys.custody.publicKey },
    campaign: { prepared, nativePublicKey: ingress.nativePublicKey, installedMediaReceiptSha256: hex("1") },
    controlledCa: { approvedManifestSha256: hex("2") },
    async drainOriginal(challenge, active) {
      assert.equal(active, signal);
      events.push("native-stop");
      assert.equal(challenge.fenceReceipt.auditId, "12");
      assert.equal(challenge.claimFenceSha256, proofOnlyFenceSha256(challenge.fenceReceipt));
      const receipt = Buffer.from(JSON.stringify({ schema: "certops-adcs-store-proof-only-ingress-quiescence-v1",
        approvalSha256, nonce: challenge.nonce, workspaceId, memberVmId: prepared.memberVmId,
        claimFenceVerified: true, originalServiceAndDescendantsDrained: true, outstandingProtectedOperations: 0,
        claimFenceSha256: mode === "wrong-fence" ? hex("0") : challenge.claimFenceSha256,
        processDrainageSha256: hash(bytes), processDrainageReceiptId }));
      return { receiptBase64: receipt.toString("base64"), signatureBase64: sign(null, receipt, keys.native.privateKey).toString("base64") };
    },
  };
  let disk = stock;
  const rendering = { gatewayPort: 43211, upstreamPort: 43212, approvalSha256 };
  const active = renderProofOnlyIngress(stock, rendering);
  const drainage = openOriginalProofDrainage(originalDrainage, ingress);
  drainage.verifyArmed({ observationRunId: trace.observationRunId, host, worker });
  const approved = { apiOrigin: "https://10.64.0.6", controllerTlsCertificateSha256: hash(expectedCert.raw),
    stockConfigurationSha256: hash(stock), upstreamPort: rendering.upstreamPort, memberVmId: prepared.memberVmId,
    preparationSha256: prepared.preparationDigest, replay, originalDrainage: drainage.approvalBinding, claimFence: ingress.claimFence };
  const operations = {
    async read() { return disk; },
    async replace(before, after) { assert.equal(disk, before); disk = after; events.push(after === stock ? "restore" : "install"); },
    async test() {},
    async reload() { events.push("reload"); },
    async probe({ port, route }) {
      if (route === "/health") return { status: 200, marker: undefined };
      if (port === rendering.upstreamPort) throw Object.assign(new Error("closed"), { code: "ECONNREFUSED" });
      return { status: 404, marker: undefined };
    },
    async release() { events.push("release"); },
  };
  return { input, events, row, signal, prepared, replay, approvalSha256, expectedCert,
    rendering, active, drainage, approved, operations };
}

for (const [mode, failure, lastEvent] of [
  ["valid", null],
  ["wrong-actor", /another operator/, "read-pause"],
  ["wrong-fence", /does not bind the committed/, "native-stop"],
  ["wrong-drainage-key", /signature is invalid/, "drainage"],
  ["concurrent-resume", /workspace is not paused/, "read-open"],
]) {
  test(`proof-only admission and original drainage: ${mode}`, async () => {
    const f = fixture(mode);
    const bound = bindProofOnlyController(f.input);
    await bound.verifyAdmissionOpen(f.signal);
    const tx = openConfigurationTransaction({ ...f, stock, deadline: Date.now() + 5_000, originalDrainage: f.drainage,
      nativePublicKey: bound.ingress.nativePublicKey, quiesceOriginal: bound.ingress.quiesceOriginal,
      verifyClaimFence: bound.ingress.verifyClaimFence });
    await tx.replace(stock, f.active, f.signal, f.rendering);
    const quiesce = tx.quiesce({ ...f, nonce: hex("9") }, f.signal);
    if (failure) {
      await assert.rejects(quiesce, failure);
      await assert.rejects(tx.replace(f.active, stock, f.signal), /missing original quiescence/);
      await tx.close();
      assert.equal(await tx.read(f.signal), f.active);
      assert.equal(f.events.at(-1), lastEvent);
      assert.ok(!f.events.includes("release"));
      return;
    }
    await quiesce;
    await tx.replace(f.active, stock, f.signal);
    await tx.validateAndReload(f.signal);
    await tx.verifyStock({ ...f.approved, configurationSha256: hash(stock) }, f.signal);
    await tx.close();
    assert.equal(f.row.certops_paused, true);
    assert.match(bound.readCleanupEvidence().processDrainageSha256, /^[a-f0-9]{64}$/);
    assert.deepEqual(f.events, ["read-open", "install", "pause", "read-pause", "native-stop",
      "drainage", "read-pause", "read-pause", "restore", "reload", "read-pause", "release"]);
  });
}

test("protected proof-only entry refuses alternate controller and unrelated live work", async () => {
  const { input, events, signal } = fixture("unrelated-work");
  assert.throws(() => bindProofOnlyController({ ...input, ingress: { ...input.ingress, controllerConfig: {} } }), /original nginx/);
  assert.throws(() => bindProofOnlyController({ ...input, controlledCa: { approvedManifestSha256: hex("3") } }), /bind the original fence and custody/);
  await assert.rejects(bindProofOnlyController(input).verifyAdmissionOpen(signal), /Unrelated live work/);
  assert.deepEqual(events, ["read-open"]);
});

test("concrete controller entry refuses an unmarked host", async t => {
  const prior = process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
  delete process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
  t.after(() => { if (prior !== undefined) process.env.CERTOPS_ADCS_DISPOSABLE_LAB = prior; });
  await assert.rejects(runStoreProofOnlyController({}), /Original protected disposable Linux controller required/);
});
