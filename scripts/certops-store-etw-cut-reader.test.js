"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { PassThrough } = require("node:stream");
const { setTimeout: pause } = require("node:timers/promises");
const { openProtectedStoreEtwCutSource, createStoreEtwCutReader } = require("../infra/certops-adcs/store-etw-cut-reader.cjs");
const { createStoreCollectorCheckpointRelay } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");

const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));
const pem = key => key.export({ type: "spki", format: "pem" });
const pin = key => sha256(key.export({ type: "spki", format: "der" }));
const sessionGuid = "fe1d79b6-708a-463e-ad06-baee896572d8";
const memberVmId = "be4cbaf0-ce6d-44bc-8dc7-e9d2bd46cb19";
const installedImage = "C:\\Program Files\\TokenTimerAgent\\app\\bin\\tokentimer-agent-host-amd64.exe";
const FILETIME = "01deadbeef123456";
const birth = BigInt("0x" + FILETIME);
const sid = "S-1-5-18";

// Disposable keys use the exact Go witness and startup wire structures.
// The protected native readers and off-host retention are fixture inputs.
function fixture(overrides = {}) {
  const binding = {
    archiveSha256: sha256("archive"), collectorSha256: sha256("collector"), preparationSha256: sha256("preparation"),
    observationRunId: "1".repeat(32), captureId: "2".repeat(32), expiresUnixMs: Date.now() + 60000,
  };
  const nativeBinding = { VMID: memberVmId, RunID: binding.observationRunId, CaptureID: binding.captureId,
    LifetimeID: "3".repeat(32), CandidateSHA256: binding.archiveSha256, ControllerIdentitySHA256: sha256("controller") };
  const [native, reader, retention, runtime] = Array.from({ length: 4 }, () => generateKeyPairSync("ed25519"));
  const controller = new AbortController();
  const options = {
    binding, memberVmId, nativeBinding, sessionGuid, baselineSha256: sha256("original baseline"),
    nativePublicKey: pem(native.publicKey), nativeSpkiSha256: pin(native.publicKey), readerPublicKey: pem(reader.publicKey),
    signal: controller.signal,
  };
  const host = { pid: 241, createdFileTime: FILETIME };
  const request = { binding, host, challenge: sha256("current collector challenge"), sequence: 1, source: "etw",
    lifetimeId: nativeBinding.LifetimeID, previousSha256: options.baselineSha256 };
  const nativePackets = [];
  function readNativeCheckpoint(nativeRequest) {
    if (overrides.replay && nativePackets.length) return nativePackets[0];
    const bytes = wire({ Scope: "native-etw-window-v1", ...nativeRequest,
      Sample: {
        RunID: binding.observationRunId, SessionName: "TokenTimer-NamedADCS-" + binding.observationRunId,
        SessionGUID: "{" + sessionGuid.toUpperCase() + "}", TraceHandle: 10, Mode: 0x10000100,
        EventsLost: overrides.loss ? 1 : 0, LogBuffersLost: 0, RealTimeBuffersLost: 0, BuffersWritten: 12,
        QueryStarted: "2026-11-25T19:18:34.312345Z", QueryCompleted: "2026-11-25T19:18:34.312999Z",
      },
    });
    const packet = { bytes, signature: sign(null, bytes, native.privateKey) };
    nativePackets.push(packet);
    return packet;
  }
  const checkpointInput = new PassThrough();
  const checkpointOutput = new PassThrough();
  checkpointInput.on("data", frame => {
    const { bytes, signature } = readNativeCheckpoint(JSON.parse(frame.toString("utf8")));
    checkpointOutput.write(JSON.stringify({ bytes: bytes.toString("base64"), signature: signature.toString("base64") }) + "\n");
  });
  const source = openProtectedStoreEtwCutSource({
    ...options, checkpointInput, checkpointOutput, signCut: raw => sign(null, raw, reader.privateKey),
  });
  const saved = new Map();
  let startupOriginal;
  const calls = [];
  const scmProcess = { Pid: 75, CreatedFiletime: (birth - 1000n).toString(), Sid: sid, ImageSha256: sha256("services") };
  const window = {
    computer: "owned-member", approvedImagePath: installedImage, approvedImageSha256: sha256("installed host"),
    expectedEtwImage: installedImage, sessionGuid, launchIntentSha256: sha256("launch"),
    controllerSha256: nativeBinding.ControllerIdentitySHA256, armedFiletime: (birth - 200n).toString(),
    finalStartupFiletime: (birth + 10000n).toString(), afterOrdinal: "8", scmProcess,
  };
  const startup = {
    window,
    store: {
      publicKey: retention.publicKey,
      readBack({ receiptId, nonce }) {
        calls.push("reopen startup");
        const original = saved.get(receiptId);
        const bytes = overrides.changedReadback ? Buffer.concat([original, Buffer.from(" ")]) : original;
        const proof = wire({ receiptId, storeId: pin(retention.publicKey), nonce, contentSha256: sha256(bytes) });
        return { bytes, signature: overrides.wrongReadback ? Buffer.alloc(64) : sign(null, proof, retention.privateKey) };
      },
    },
    readOriginalHandles(original) {
      calls.push("original handles");
      return { scm: scmProcess, host: overrides.movedHost ? { ...original, CreatedFiletime: (birth - 1n).toString() } : original };
    },
    readStartupEvent(challenge) {
      calls.push("native startup");
      if (overrides.noStartup) throw new Error("Original ETW startup is unavailable");
      const event = { provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: window.computer,
        id: 1, recordId: "9", fields: { pid: host.pid, createdFileTime: FILETIME, parentPid: scmProcess.Pid,
          processSequence: "80", parentProcessSequence: "55", image: installedImage } };
      const bytes = wire({ ...challenge, event, matchedStarts: 1, lostEvents: 0, lostLogBuffers: 0, lostRealtimeBuffers: 0 });
      const signature = sign(null, bytes, native.privateKey);
      const envelope = wire({ bytes: bytes.toString("base64"), signature: signature.toString("base64") });
      const contentSha256 = sha256(envelope);
      const retainedReceiptId = overrides.wrongReceiptId ? sha256("unrelated native receipt") :
        sha256(wire({ stream: "native", binding, storeId: pin(retention.publicKey), contentSha256 }));
      startupOriginal = { receiptId: retainedReceiptId, contentSha256 };
      saved.set(retainedReceiptId, envelope);
      return { bytes, signature, retainedReceiptId };
    },
  };
  const clientOptions = { ...options, startup, reviewerPublicKey: pem(runtime.publicKey),
    post: (route, request, context) => source.handlers[route](request, context) };
  const client = createStoreEtwCutReader(clientOptions);
  const context = { signal: new AbortController().signal };
  return { request, client, clientOptions, calls, nativePackets, context, controller, source, retention, runtime,
    get startupOriginal() { return startupOriginal; } };
}

test("the ETW cut preserves the original signed bytes and producer pin after the startup witness reopens", async () => {
  const run = fixture();
  const { request, client, calls, nativePackets, context, clientOptions } = run;
  assert.equal(client.startupReceipt, undefined);
  const { bytes, review } = await client.read(request, context);
  const evidence = JSON.parse(bytes);
  assert.equal(evidence.nativeSpkiSha256, clientOptions.nativeSpkiSha256);
  assert.ok(Buffer.from(evidence.nativeBytes, "base64").equals(nativePackets[0].bytes));
  assert.ok(Buffer.from(evidence.nativeSignature, "base64").equals(nativePackets[0].signature));
  assert.notEqual(JSON.parse(nativePackets[0].bytes).Nonce, request.challenge);
  assert.deepEqual(readSignedReview({ ...review, publicKey: client.key }), {
    schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256: sha256(bytes), lostRecords: 0,
  });
  assert.deepEqual(calls, ["original handles", "native startup", "reopen startup", "original handles"]);
  assert.equal(client.verifyEvidence(bytes, request, context), true);
  assert.deepEqual(client.startupReceipt, run.startupOriginal);
});

test("a valid custody signature for an unrelated ID or altered bytes supplies no startup coordinates", async () => {
  for (const [overrides, message] of [
    [{ wrongReceiptId: true }, /receipt ID differs/],
    [{ changedReadback: true }, /did not independently reopen/],
  ]) {
    const { client, request, context } = fixture(overrides);
    await assert.rejects(client.read(request, context), message);
    assert.equal(client.startupReceipt, undefined);
  }
});

test("the actual checkpoint relay retains the ETW evidence on two successive cuts", async () => {
  const { request, client, calls, nativePackets, clientOptions, retention, runtime } = fixture();
  const { binding, host } = request;
  const retained = new Map();
  const readers = { etw: client };
  for (const [index, source] of ["ca", "cng", "security"].entries()) {
    const keys = generateKeyPairSync("ed25519");
    readers[source] = { key: pem(keys.publicKey), signal: new AbortController().signal,
      lifetimeId: String(index + 4).repeat(32), baselineSha256: sha256(source + " baseline"),
      read(cut) {
        const bytes = wire({ source, challenge: cut.challenge });
        const receipt = wire({ schema: "certops-adcs-store-source-cut-v1", ...cut, evidenceSha256: sha256(bytes), lostRecords: 0 });
        return { bytes, review: { receiptBase64: receipt.toString("base64"),
          signatureBase64: sign(null, receipt, keys.privateKey).toString("base64") } };
      },
      verifyEvidence(bytes, cut) { return bytes.equals(wire({ source, challenge: cut.challenge })); },
    };
  }
  const custody = {
    publicKey: pem(retention.publicKey),
    writeAndFlush(bytes) {
      const receiptId = sha256(bytes);
      retained.set(receiptId, bytes);
      return receiptId;
    },
    readBack(receiptId) {
      const bytes = retained.get(receiptId);
      const { claim: { source, sequence, challenge } } = JSON.parse(bytes);
      const receipt = wire({ schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256: sha256(bytes),
        binding, source, sequence, challenge });
      return { bytes, review: { receiptBase64: receipt.toString("base64"),
        signatureBase64: sign(null, receipt, retention.privateKey).toString("base64") } };
    },
  };
  const relay = createStoreCollectorCheckpointRelay({ binding, readers, custody,
    reviewerPublicKey: clientOptions.reviewerPublicKey, signal: new AbortController().signal,
    signCheckpoint: bytes => sign(null, bytes, runtime.privateKey) });
  const checkpoints = [];
  for (const label of ["first", "second"]) {
    await pause(2);
    const { receipt } = await relay.respond({ type: "checkpoint", binding, host, challenge: sha256(label) });
    checkpoints.push(JSON.parse(Buffer.from(receipt, "base64")).sources.find(source => source.source === "etw"));
  }
  assert.equal(checkpoints[1].previousSha256, checkpoints[0].retainedSha256);
  assert.equal(calls.filter(call => call === "native startup").length, 1);
  for (const [index, checkpoint] of checkpoints.entries()) {
    const { evidenceBase64 } = JSON.parse(retained.get(checkpoint.retainedSha256));
    const evidence = JSON.parse(Buffer.from(evidenceBase64, "base64"));
    assert.equal(evidence.nativeSpkiSha256, clientOptions.nativeSpkiSha256);
    assert.ok(nativePackets[index].bytes.equals(Buffer.from(evidence.nativeBytes, "base64")));
    assert.ok(nativePackets[index].signature.equals(Buffer.from(evidence.nativeSignature, "base64")));
  }
});

test("a fresh outer cut cannot rebind a native proof to another original request or retained predecessor", async () => {
  const { request, client, context, source } = fixture({ replay: true });
  const first = await client.read(request, context);
  assert.equal(client.verifyEvidence(first.bytes, request, context), true);
  await assert.rejects(client.read({ ...request, sequence: 2, previousSha256: sha256("retained first cut"),
    challenge: sha256("next challenge") }, context), /Nonce|Sequence/);
  assert.equal(client.signal.aborted, true);
  assert.equal(source.signal.aborted, true);
});

test("loss, unavailable or changed startup, and invalid storage proof all withdraw the ETW reader", async () => {
  for (const [overrides, expected] of [
    [{ loss: true }, /reported loss/],
    [{ noStartup: true }, /startup is unavailable/],
    [{ movedHost: true }, /service handle differs/],
    [{ wrongReadback: true }, /receipt did not independently reopen/],
  ]) {
    const { request, client, context } = fixture(overrides);
    await assert.rejects(client.read(request, context), expected);
    assert.equal(client.signal.aborted, true);
    assert.throws(() => client.verifyEvidence(Buffer.alloc(1), request, context), expected);
  }
});

test("substituted signer and unverified startup inputs cannot admit evidence", () => {
  const { request, client, clientOptions, context, controller } = fixture();
  assert.throws(() => createStoreEtwCutReader({ ...clientOptions, nativeSpkiSha256: sha256("different native signer") }), /approved pin/);
  assert.throws(() => createStoreEtwCutReader({ ...clientOptions, startup: undefined }), TypeError);
  assert.throws(() => createStoreEtwCutReader({ ...clientOptions, reviewerPublicKey: clientOptions.readerPublicKey }), /roles must differ/);
  assert.throws(() => client.verifyEvidence(Buffer.alloc(1), request, context), /startup verification.*unavailable/);
  assert.equal(client.signal.aborted, true);
  const fresh = createStoreEtwCutReader(clientOptions);
  controller.abort(new Error("Original ETW process ended"));
  assert.equal(fresh.signal.reason.message, "Original ETW process ended");
});
