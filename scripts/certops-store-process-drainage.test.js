"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { execFileSync } = require("node:child_process");
const path = require("node:path");
const { verifyOwnedServiceDrainage } = require("../tests/e2e/helpers/certops-adcs-store-native-driver");
const { bindOriginalStoreReadback } = require("../tests/e2e/helpers/certops-adcs-store-process-drainage");

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const provider = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}";
const trace = { observationRunId: "a".repeat(32), sessionGuid: "11111111-1111-1111-1111-111111111111",
  afterOrdinal: "40", computer: "owned-fixture" };
const created = "2026-11-30T16:00:00.000Z";
const ticks = (BigInt(Date.parse(created)) + 11644473600000n) * 10000n;
const filetime = offset => (ticks + BigInt(offset)).toString(16).padStart(16, "0");
const host = { pid: 300, createdFileTime: filetime(1), image: "C:\\fixture\\host.exe" };
const worker = { pid: 400, createdFileTime: filetime(10000), image: "C:\\fixture\\node.exe" };
const child = { pid: 500, createdFileTime: filetime(20000), image: "C:\\Windows\\System32\\certreq.exe" };
const captureId = "b".repeat(32);
const candidateArchiveSha256 = "c".repeat(64);
const serviceProcess = { pid: host.pid, created };
const bind = (expected = trace, key = publicKey) => bindOriginalStoreReadback({
  trace: expected, observationRunId: trace.observationRunId, publicKey: key.export({ format: "pem", type: "spki" }),
});

function event(id, ordinal, process, sequence, parentPid = 0, parentProcessSequence = "0") {
  return { provider, computer: trace.computer, id, recordId: String(ordinal),
    fields: { ...process, processSequence: sequence, parentPid, parentProcessSequence } };
}

function receipt() {
  return {
    schema: "certops-adcs-store-original-process-drainage-v1", captureId,
    observationRunId: trace.observationRunId, candidateArchiveSha256,
    interruptionFileTime: filetime(40000),
    handles: { host: { ...host, exitedFileTime: filetime(70000) }, worker: { ...worker, exitedFileTime: filetime(60000) } },
    etw: {
      sessionGuid: trace.sessionGuid, afterOrdinal: trace.afterOrdinal, throughOrdinal: "46", computer: trace.computer,
      loss: { events: 0, logBuffers: 0, realtimeBuffers: 0 }, finalDrainProven: true,
      events: [event(1, 41, host, "1"), event(1, 42, worker, "2", host.pid, "1"),
        event(1, 43, child, "3", worker.pid, "2"), event(2, 44, child, "3"),
        event(2, 45, worker, "2"), event(2, 46, host, "1")],
    },
  };
}

function fixture(proof = receipt(), change = {}) {
  const raw = Buffer.from(JSON.stringify(proof));
  const evidenceSha256 = createHash("sha256").update(raw).digest("hex");
  return {
    evidenceSha256,
    arguments: {
      candidateArchiveSha256, captureId, serviceProcess,
      originalReadback: bind(),
      async stopAndVerifyOwnedService(target) {
        return { ...target, evidenceSha256, independentReader: true, serviceStopped: true, activeDescendants: [],
          originalReadback: { raw, signature: sign(null, raw, privateKey) }, ...change };
      },
    },
  };
}

test("named Store drainage joins the original process handles and all ETW descendants to signed readback", async () => {
  const proof = fixture();
  assert.equal(await verifyOwnedServiceDrainage(proof.arguments), proof.evidenceSha256);
});

test("a stopped service without independently signed bytes cannot satisfy named Store drainage", async () => {
  await assert.rejects(verifyOwnedServiceDrainage(fixture(receipt(), { originalReadback: undefined }).arguments));
  const proof = fixture();
  proof.arguments.originalReadback = bind(trace, generateKeyPairSync("ed25519").publicKey);
  await assert.rejects(verifyOwnedServiceDrainage(proof.arguments), /signature is invalid/);
  await assert.rejects(verifyOwnedServiceDrainage(fixture(receipt(), { evidenceSha256: "0".repeat(64) }).arguments));
});

test("original observation arming refuses a missing or unrelated trace and unsuitable public key", () => {
  assert.throws(() => bind(null));
  assert.throws(() => bind({ ...trace, observationRunId: "b".repeat(32) }));
  assert.throws(() => bind({ ...trace, afterOrdinal: "001" }));
  assert.throws(() => bind(trace, generateKeyPairSync("ec", { namedCurve: "prime256v1" }).publicKey));
  const mutable = { ...trace };
  const bound = bind(mutable);
  mutable.afterOrdinal = "99";
  assert.equal(bound.trace.afterOrdinal, trace.afterOrdinal);
});

test("rejects another run's proof, lost ETW records and an unproven final cut", async () => {
  for (const change of [
    value => { value.observationRunId = "0".repeat(32); },
    value => { value.captureId = "0".repeat(32); },
    value => { value.etw.sessionGuid = "22222222-2222-2222-2222-222222222222"; },
    value => { value.etw.loss.events = 1; },
    value => { value.etw.finalDrainProven = false; },
    value => { value.etw.throughOrdinal = "47"; },
    value => { value.etw.events[3].recordId = "43"; },
  ]) {
    const value = receipt();
    change(value);
    await assert.rejects(verifyOwnedServiceDrainage(fixture(value).arguments));
  }
});

test("rejects an original process or descendant without a matching observed exit", async () => {
  for (const change of [
    value => { value.handles.worker.exitedFileTime = filetime(30000); },
    value => { value.etw.events.splice(3, 1); },
    value => { value.etw.events[3].fields.createdFileTime = filetime(30000); },
    value => { value.etw.events[3].fields.processSequence = "10"; },
    value => { value.etw.events[2].fields.parentProcessSequence = "10"; },
    value => { value.etw.events[1].fields.parentPid = 333; },
  ]) {
    const value = receipt();
    change(value);
    await assert.rejects(verifyOwnedServiceDrainage(fixture(value).arguments));
  }
});

test("Windows query-only handles witness the exact original stock processes through natural exit",
  { skip: process.platform !== "win32" }, () => {
    execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "certops-store-process-drainage.test.ps1")],
      { timeout: 30000, windowsHide: true });
  });
