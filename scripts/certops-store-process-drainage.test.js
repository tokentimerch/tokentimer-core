"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const { execFileSync } = require("node:child_process");
const { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync } = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { verifyOwnedServiceDrainage } = require("../tests/e2e/helpers/certops-adcs-store-native-driver");
const { bindOriginalStoreReadback, prepareOriginalStoreDrainage, verifyOriginalStoreDrainage } =
  require("../tests/e2e/helpers/certops-adcs-store-process-drainage");

const WITNESS_BUILD_TIMEOUT_MS = 30_000;
const WITNESS_RUN_TIMEOUT_MS = 35_000;
// Allow for two sequential builds, the witness run, and fixture bookkeeping.
const WITNESS_TEST_TIMEOUT_MS = 2 * WITNESS_BUILD_TIMEOUT_MS + WITNESS_RUN_TIMEOUT_MS + 10_000;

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
    ...bind(), raw, signature: sign(null, raw, privateKey),
    evidenceSha256, candidateArchiveSha256, captureId, serviceProcess, ...change,
  };
}

test("the named Store driver requires signed process drainage even after SCM reports stopped", async () => {
  const { raw, signature, evidenceSha256 } = fixture();
  const input = { candidateArchiveSha256, captureId, serviceProcess, originalReadback: bind() };
  const stopped = target => ({
    ...target, evidenceSha256, independentReader: true, serviceStopped: true, activeDescendants: [],
  });
  assert.equal(await verifyOwnedServiceDrainage({
    ...input, async stopAndVerifyOwnedService(target) {
      return { ...stopped(target), originalReadback: { raw, signature } };
    },
  }), evidenceSha256);
  await assert.rejects(verifyOwnedServiceDrainage({
    ...input, async stopAndVerifyOwnedService(target) { return stopped(target); },
  }));
});

test("named Store drainage joins the original process handles and all ETW descendants to signed readback", () => {
  const proof = fixture();
  assert.equal(verifyOriginalStoreDrainage(proof), proof.evidenceSha256);
});

test("named Store drainage requires independently signed original bytes", () => {
  assert.throws(() => verifyOriginalStoreDrainage(fixture(receipt(), { raw: undefined, signature: undefined })));
  const other = bind(trace, generateKeyPairSync("ed25519").publicKey);
  assert.throws(() => verifyOriginalStoreDrainage({ ...fixture(), ...other }), /signature is invalid/);
  assert.throws(() => verifyOriginalStoreDrainage(fixture(receipt(), { evidenceSha256: "0".repeat(64) })));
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

test("rejects another run's proof, lost ETW records and an unproven final cut", () => {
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
    assert.throws(() => verifyOriginalStoreDrainage(fixture(value)));
  }
});

test("rejects an original process or descendant without a matching observed exit", () => {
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
    assert.throws(() => verifyOriginalStoreDrainage(fixture(value)));
  }
});

test("Windows query-only handles witness the exact original stock processes through natural exit",
  { skip: process.platform !== "win32" }, () => {
    execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "certops-store-process-drainage.test.ps1")],
      { timeout: 30000, windowsHide: true });
  });

test("Windows witness builds reproducibly and supplies native stock exits to the signed readback contract",
  { skip: process.platform !== "win32", timeout: WITNESS_TEST_TIMEOUT_MS }, t => {
    const scratch = mkdtempSync(path.join(tmpdir(), "store-native-witness-"));
    const directories = ["first", "second"].map(name => path.join(scratch, name));
    const images = directories.map(directory => path.join(directory, "store-process-witness.exe"));
    t.after(() => {
      for (const image of images) if (existsSync(image)) unlinkSync(image);
      for (const directory of directories) if (existsSync(directory)) rmdirSync(directory);
      rmdirSync(scratch);
    });
    for (const directory of directories) mkdirSync(directory);
    const powershell = ["-NoProfile", "-NonInteractive", "-File"];
    const buildReports = images.map(image => JSON.parse(execFileSync("pwsh", [...powershell,
      path.join(__dirname, "build-store-process-witness.ps1"), "-Output", image], {
      timeout: WITNESS_BUILD_TIMEOUT_MS, windowsHide: true,
      env: { ...process.env, DOTNET_NOLOGO: "1", DOTNET_CLI_TELEMETRY_OPTOUT: "1" },
    })));
    assert.deepEqual(buildReports[0], buildReports[1]);
    assert.equal(buildReports[0].scope, "unsigned-store-process-witness-build");
    for (const image of images) {
      assert.equal(createHash("sha256").update(readFileSync(image)).digest("hex"), buildReports[0].executable.sha256);
    }
    const { witness, serviceProcess: exactService } = JSON.parse(execFileSync("pwsh", [...powershell,
      path.join(__dirname, "certops-store-process-witness.test.ps1"), "-Executable", images[0]],
    { timeout: WITNESS_RUN_TIMEOUT_MS, windowsHide: true }));

    // Only the process handles here are native. This ETW input exercises the
    // join without activating a privileged trace session or the signed agent.
    const original = { ...receipt().etw, throughOrdinal: "44" };
    const { host: observedHost, worker: observedWorker } = witness.handles;
    original.events = [event(1, 41, observedHost, "1"), event(1, 42, observedWorker, "2", observedHost.pid, "1"),
      event(2, 43, observedWorker, "2"), event(2, 44, observedHost, "1")];
    const binding = { witness, etw: original, trace, candidateArchiveSha256, captureId, serviceProcess: exactService };
    const raw = prepareOriginalStoreDrainage(binding);
    const evidenceSha256 = createHash("sha256").update(raw).digest("hex");
    assert.equal(verifyOriginalStoreDrainage({ ...bind(), raw, signature: sign(null, raw, privateKey),
      evidenceSha256, candidateArchiveSha256, captureId, serviceProcess: exactService }), evidenceSha256);
    assert.throws(() => prepareOriginalStoreDrainage({ ...binding, witness: { ...witness, captureId: "d".repeat(32) } }));
    assert.throws(() => prepareOriginalStoreDrainage({ ...binding, etw: { ...original, events: original.events.slice(0, 3) } }));
  });
