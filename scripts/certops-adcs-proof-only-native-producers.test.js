"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { EventEmitter } = require("node:events");
const { PassThrough } = require("node:stream");
const test = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");
const { createStoreCngCutSource, createStoreCngCutReader, createStoreSecurityCutSource, createStoreSecurityCutReader } =
  require("../infra/certops-adcs/store-security-cut-reader.cjs");
const { machineCngOpenProbe } = require("../infra/certops-adcs/store-cng-checkpoint-probe.cjs");
const { createStoreEtwCutSource, createStoreEtwCutReader } = require("../infra/certops-adcs/store-etw-cut-reader.cjs");
const { openStoreCalibrationCaReader } = require("../infra/certops-adcs/store-ca-audit-cut-process.cjs");
const { openStoreCaRoleWire } = require("../infra/certops-adcs/run-store-calibration-ca-role.cjs");
const { createStoreCollectorCheckpointRelay } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const {
  openProofOnlyReplayRanges, summarizeProofOnlyHostRequests, proofOnlyCoverageCode, proofOnlyForbiddenEffectsAbsent,
  PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED,
} = require("../infra/certops-adcs/store-proof-only-replay-ranges.cjs");

const json = value => Buffer.from(JSON.stringify(value));
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const hex = (n, size = 64) => n.toString(16).padStart(size, "0");
const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
const spki = key => hash(key.publicKey.export({ type: "spki", format: "der" }));

async function openAuditPair(source, { binding, reviewerPublicKey, signal }) {
  const sourceKey = generateKeyPairSync("ed25519");
  const storeKey = generateKeyPairSync("ed25519");
  const lifetimeId = hex(source === "cng" ? 11 : 12, 32);
  const logIdentitySha256 = hex(21);
  const startingBookmarkSha256 = hex(22);
  const startupNonce = hex(23, 32);
  const nativeBinding = {
    runId: binding.observationRunId,
    captureId: binding.captureId,
    candidateSha256: binding.archiveSha256,
    calibrationSha256: hex(24),
  };
  const endingSecurityCursor = {
    recordId: "100",
    bookmarkSha256: hex(25),
  };
  const retained = new Map();
  let nextRecord = 101;
  const probeReader = {
    signal: AbortSignal.any([signal]),
    lifetimeId, logIdentitySha256, startingBookmarkSha256,
    ...(source === "cng" && { cngStartupNonce: startupNonce }),
    async requireCurrentCursor(cursor) {
      assert.deepEqual(cursor, endingSecurityCursor);
      return true;
    },
    async readApprovedProbe({ challenge: { nonce }, afterRecordId }) {
      const recordId = String(nextRecord++);
      const bookmarkSha256 = hash(Buffer.from(`${source}:${recordId}`));
      const eventSha256 = hash(Buffer.from(`${source}:event:${recordId}:${nonce}`));
      const scope = source === "cng" ? "cng-positive-machine-open-v1" : "security-positive-idle-v1";
      const eventId = source === "cng" ? 5061 : 4688;
      const originalProbe = {
        scope, ...nativeBinding, lifetimeId, nonce, logIdentitySha256,
        afterRecordId, recordId, eventId, bookmarkSha256, eventSha256,
        ...(source === "cng" && { cng: machineCngOpenProbe(startupNonce, nonce) }),
      };
      const retainedBytes = json(originalProbe);
      const receiptId = hash(retainedBytes);
      retained.set(receiptId, retainedBytes);
      return { ...originalProbe, receiptId };
    },
  };
  const opts = {
    binding, lifetimeId, nativeBinding, logIdentitySha256, startingBookmarkSha256, endingSecurityCursor,
    readerPublicKey: pem(sourceKey), startupNonce, signal,
  };
  const startSource = source === "cng" ? createStoreCngCutSource : createStoreSecurityCutSource;
  const startReader = source === "cng" ? createStoreCngCutReader : createStoreSecurityCutReader;
  const cutSource = await startSource({
    ...opts,
    reader: probeReader,
    verifyStartup: async () => ({ endingSecurityCursor }),
    signCut: bytes => sign(null, bytes, sourceKey.privateKey),
  });
  const storeId = spki(storeKey);
  const store = {
    publicKey: storeKey.publicKey,
    async readBack({ receiptId, nonce }) {
      const bytes = retained.get(receiptId);
      const receipt = json({ receiptId, storeId, nonce, contentSha256: hash(bytes) });
      return { bytes, signature: sign(null, receipt, storeKey.privateKey) };
    },
  };
  return startReader({
    ...opts,
    reviewerPublicKey,
    store,
    post(route, body, req) {
      assert.ok(Object.hasOwn(cutSource.handlers, route));
      return cutSource.handlers[route](body, req);
    },
  });
}

function openEtwPair({ binding, reviewerPublicKey, host, signal }) {
  const nativeKey = generateKeyPairSync("ed25519");
  const readerKey = generateKeyPairSync("ed25519");
  const storeKey = generateKeyPairSync("ed25519");
  const lifetimeId = hex(13, 32);
  const sessionGuid = "11111111-2222-3333-4444-555555555555";
  const baselineSha256 = hex(31);
  const memberVmId = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
  const controllerSha256 = hex(32);
  const nativeBinding = {
    VMID: memberVmId, RunID: binding.observationRunId, CaptureID: binding.captureId,
    LifetimeID: lifetimeId, CandidateSHA256: binding.archiveSha256, ControllerIdentitySHA256: controllerSha256,
  };
  const storeId = spki(storeKey);
  const retained = new Map();
  const approvedImagePath = "C:\\Program Files\\TokenTimerAgent\\app\\bin\\tokentimer-agent-host-amd64.exe";
  const approvedImageSha256 = hex(33);
  const launchIntentSha256 = hex(34);
  const birth = BigInt("0x" + host.createdFileTime);
  const scmProcess = { Pid: 75, CreatedFiletime: (birth - 1000n).toString(), Sid: "S-1-5-18", ImageSha256: hex(35) };
  const opts = {
    binding, memberVmId, nativeBinding, sessionGuid, baselineSha256,
    nativePublicKey: pem(nativeKey), nativeSpkiSha256: spki(nativeKey),
    readerPublicKey: pem(readerKey), signal,
  };
  const cutSource = createStoreEtwCutSource({
    ...opts,
    signCut: bytes => sign(null, bytes, readerKey.privateKey),
    async readNativeCheckpoint(nativeRequest) {
      const bytes = json({
        Scope: "native-etw-window-v1", ...nativeRequest,
        Sample: {
          RunID: binding.observationRunId, SessionName: "TokenTimer-NamedADCS-" + binding.observationRunId,
          SessionGUID: "{" + sessionGuid.toUpperCase() + "}", TraceHandle: 10, Mode: 0x10000100,
          EventsLost: 0, LogBuffersLost: 0, RealTimeBuffersLost: 0, BuffersWritten: 12,
          QueryStarted: "2026-12-08T19:00:00.000000Z", QueryCompleted: "2026-12-08T19:00:00.001000Z",
        },
      });
      return { bytes, signature: sign(null, bytes, nativeKey.privateKey) };
    },
  });
  const window = {
    computer: "tt-agent.lab.certops.test", approvedImagePath, approvedImageSha256,
    expectedEtwImage: approvedImagePath, sessionGuid, launchIntentSha256, controllerSha256,
    armedFiletime: (birth - 200n).toString(), finalStartupFiletime: (birth + 10000n).toString(),
    afterOrdinal: "8", scmProcess,
  };
  return createStoreEtwCutReader({
    ...opts,
    reviewerPublicKey,
    post(route, body, attempt) {
      assert.ok(Object.hasOwn(cutSource.handlers, route));
      return cutSource.handlers[route](body, attempt);
    },
    startup: {
      window,
      store: {
        publicKey: storeKey.publicKey,
        async readBack({ receiptId, nonce }) {
          const bytes = retained.get(receiptId);
          const receipt = json({ receiptId, storeId, nonce, contentSha256: hash(bytes) });
          return { bytes, signature: sign(null, receipt, storeKey.privateKey) };
        },
      },
      async readOriginalHandles(original) {
        return { scm: scmProcess, host: original };
      },
      async readStartupEvent(challenge) {
        const event = {
          provider: "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}", computer: window.computer,
          id: 1, recordId: "9", fields: {
            pid: host.pid, createdFileTime: host.createdFileTime, parentPid: scmProcess.Pid,
            processSequence: "80", parentProcessSequence: "55", image: approvedImagePath,
          },
        };
        const bytes = json({ ...challenge, event, matchedStarts: 1, lostEvents: 0, lostLogBuffers: 0, lostRealtimeBuffers: 0 });
        const signature = sign(null, bytes, nativeKey.privateKey);
        const envelope = json({ bytes: bytes.toString("base64"), signature: signature.toString("base64") });
        const contentSha256 = hash(envelope);
        const retainedReceiptId = hash(json({ stream: "native", binding, storeId, contentSha256 }));
        retained.set(retainedReceiptId, envelope);
        return { bytes, signature, retainedReceiptId };
      },
    },
  });
}

function openCaPair({ binding, signal }) {
  const caKey = generateKeyPairSync("ed25519");
  const auditBinding = {
    lifetimeId: hex(14, 32), floor: "50", pid: 444, creationFileTime: "133500000000000000",
    fileIdentitySha256: hex(41), logCreationUtcTicks: "638600000000000000",
  };
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const child = Object.assign(new EventEmitter(), { pid: 444, exitCode: null, signalCode: null, kill() {}, stdin, stdout, stderr });
  let floor = 50n;
  let buf = "";
  stdin.on("data", chunk => {
    buf += chunk.toString("utf8");
    const lines = buf.split("\n");
    buf = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      const req = JSON.parse(line);
      const next = floor + 1n;
      const reply = {
        scope: "native-ca-audit-cut-response-v1", lifetimeId: auditBinding.lifetimeId,
        nonce: req.nonce, sequence: req.sequence, afterRecordId: String(floor),
        throughRecordId: String(next), oldestRecordId: "1",
        logCreationUtcTicks: auditBinding.logCreationUtcTicks,
        originalPid: auditBinding.pid, originalCreationFileTime: auditBinding.creationFileTime,
        fileIdentitySha256: auditBinding.fileIdentitySha256, auditMask: 3, filter: 127,
        records: [{ recordId: String(next), eventId: 4688 }], nativeAdmission: false,
      };
      floor = next;
      stdout.write(JSON.stringify(reply) + "\n");
    }
  });
  queueMicrotask(() => {
    stdout.write(JSON.stringify({
      scope: "native-ca-audit-cut-ready-v1", lifetimeId: auditBinding.lifetimeId,
      last: auditBinding.floor, auditMask: 3, filter: 127, nativeAdmission: false,
    }) + "\n");
  });
  const signCut = bytes => sign(null, bytes, caKey.privateKey);
  const reader = openStoreCalibrationCaReader({
    child, auditBinding, binding, signal, publicKey: pem(caKey), signCut,
  });
  return { reader, caKey, auditBinding, signCut };
}

test("all four real native source producers sign operation windows from their own recorded cuts and refuse unrecorded checkpoints", async () => {
  const signal = AbortSignal.timeout(10000);
  const binding = {
    archiveSha256: hex(1), collectorSha256: hex(2), preparationSha256: hex(3),
    observationRunId: hex(4, 32), captureId: hex(5, 32), expiresUnixMs: Date.now() + 60000,
  };
  const host = { pid: 901, createdFileTime: "01da000000000100" };
  const custodyKey = generateKeyPairSync("ed25519");
  const reviewerKey = generateKeyPairSync("ed25519");
  const reviewerPublicKey = pem(reviewerKey);

  const cng = await openAuditPair("cng", { binding, reviewerPublicKey, signal });
  const security = await openAuditPair("security", { binding, reviewerPublicKey, signal });
  const etw = openEtwPair({ binding, reviewerPublicKey, host, signal });
  const ca = openCaPair({ binding, signal });
  await ca.reader.ready;
  const caWire = await openStoreCaRoleWire({
    config: {}, reader: ca.reader, binding, signCut: ca.signCut, signal,
  });

  const readers = { ca: ca.reader, cng, etw, security };
  for (const source of Object.keys(readers)) {
    assert.equal(typeof readers[source].attestOperationWindow, "function", `${source} must expose attestOperationWindow`);
  }

  const retained = new Map();
  const ranges = openProofOnlyReplayRanges({
    signal, binding, readers,
    reviewerPublicKey,
    signCheckpoint: bytes => sign(null, bytes, reviewerKey.privateKey),
    custody: {
      publicKey: pem(custodyKey),
      async writeAndFlush(bytes) {
        const id = hash(bytes);
        retained.set(id, bytes);
        return id;
      },
      async readBack(receiptId) {
        const bytes = retained.get(receiptId);
        const { claim: { source, sequence, challenge } } = JSON.parse(bytes);
        const reviewBytes = json({
          schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256: hash(bytes),
          binding, source, sequence, challenge,
        });
        return {
          bytes,
          review: {
            receiptBase64: reviewBytes.toString("base64"),
            signatureBase64: sign(null, reviewBytes, custodyKey.privateKey).toString("base64"),
          },
        };
      },
    },
  });

  const relay = createStoreCollectorCheckpointRelay(ranges.relayOptions);
  const heartbeat = (seq, op = 0) => relay.respond({
    type: "checkpoint", binding, host, challenge: hex(op, 2) + hex(200 + seq, 62),
  });

  const arming = ranges.arm(host, signal);
  await heartbeat(1, 0);
  await arming;
  const armed = { host, armedAt: new Date().toISOString() };
  await delay(5);
  await heartbeat(2, 2);
  await delay(5);
  const replay = { completedAt: new Date().toISOString() };
  await delay(5);
  const closing = ranges.close({ scope: { captureId: binding.captureId }, armed, replay }, signal);
  await delay(5);
  await heartbeat(3, 0);
  const measured = await closing;

  const options = { sourceKeys: ranges.sourcePublicKeys, armed, replay };
  const summary = summarizeProofOnlyHostRequests(measured, options);
  assert.equal(summary.operationCoverage, "authenticated");
  assert.equal(summary.kind, "source-signed-operation-window");
  assert.equal(summary.requests.health, 2);
  assert.equal(summary.requests.native, 1);
  assert.equal(proofOnlyCoverageCode(measured, summary, options), PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED);
  assert.equal(proofOnlyForbiddenEffectsAbsent(summary), true);

  // Also verify the CA role wire serves attest-window frames directly.
  const caAttestReq = {
    source: "ca", armedAt: armed.armedAt, completedAt: replay.completedAt,
    observationSha256: hash(json(armed)), replaySha256: hash(json(replay)),
    checkpoints: measured.ca.checkpoints.map(c => ({ sequence: c.sequence, challenge: c.challenge, retainedSha256: c.retainedSha256 })),
  };
  const wireReply = JSON.parse(await caWire(JSON.stringify({ type: "attest-window", request: caAttestReq })));
  assert.equal(wireReply.type, "attest-window");
  assert.ok(wireReply.envelope.receiptBase64 && wireReply.envelope.signatureBase64);

  // Every native producer refuses to attest an unrecorded checkpoint or altered challenge.
  for (const source of Object.keys(readers)) {
    const forged = {
      source, armedAt: armed.armedAt, completedAt: replay.completedAt,
      observationSha256: hash(json(armed)), replaySha256: hash(json(replay)),
      checkpoints: [
        { sequence: 99, challenge: hex(0, 2) + hex(999, 62), retainedSha256: hex(77) },
        { sequence: 100, challenge: hex(0, 2) + hex(1000, 62), retainedSha256: hex(78) },
      ],
    };
    await assert.rejects(readers[source].attestOperationWindow(forged, { signal }), /was not produced by this native source/);
  }
});
