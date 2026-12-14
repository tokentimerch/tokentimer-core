"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { createStoreAcceptanceSource } = require("../packages/agent/src/store-acceptance-source");
const { formatAgentLogMessage } = require("../packages/agent/src/logging");
const { armHeldStoreAcceptance, readWorkerAcceptanceSource } = require("../infra/certops-adcs/store-adcs-held-acceptance.cjs");

const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const host = { pid: 40, createdFileTime: "01abcd0000000001" };
const worker = { pid: 41, createdFileTime: "01abcd0000000002" };
const target = { jobId: "a0000000-0000-0000-0000-000000000001", enrollmentId: "b0000000-0000-0000-0000-000000000001",
  containerName: "tokentimer-enr-b0000000-0000-0000-0000-000000000001", snapshotSha256: "a".repeat(64) };
const originalCaIdentity = { requestId: 17, spkiSha256: "b".repeat(64), certificateSha256: "c".repeat(64) };
const makeSource = () => createStoreAcceptanceSource({ ...target, attempt: 1, workerPid: worker.pid,
  requestId: originalCaIdentity.requestId, csrSpkiSha256: originalCaIdentity.spkiSha256,
  fingerprintSha256: originalCaIdentity.certificateSha256, claimId: "c0000000-0000-0000-0000-000000000001",
  certreqPid: 50, certreqArgvSha256: "d".repeat(64) });
const stdout = "2026-12-06T18:01:00Z tokentimer-agent (stdout): ";
const workerLine = bytes => formatAgentLogMessage("adcs-store-acceptance-source-v1", { checkpointBase64: bytes.toString("base64") });

function fixture(t) {
  const parent = fs.realpathSync.native(os.tmpdir());
  const configDir = fs.mkdtempSync(path.join(parent, "tt-store-held-test-"));
  t.after(() => fs.rmSync(configDir, { recursive: true }));
  const binding = { archiveSha256: sha256("archive"), collectorSha256: sha256("collector"), preparationSha256: sha256("stage"),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + 60000 };
  const { publicKey } = generateKeyPairSync("ed25519");
  const storeId = sha256(publicKey.export({ type: "spki", format: "der" }));
  const signal = AbortSignal.timeout(10000);
  const writes = [];
  const retention = { signal, storeId, native: { publicKey, readBack() { assert.fail("Driver owns independent readback"); },
    async writeAndFlush({ bytes, contentSha256 }) {
      assert.equal(sha256(bytes), contentSha256);
      writes.push(Buffer.from(bytes));
      return { receiptId: sha256(String(writes.length)), contentSha256, storeId, flushCompleted: true };
    } } };
  const log = path.join(configDir, "host.log");
  const journal = path.join(configDir, `observation-admission-${binding.observationRunId}.jsonl`);
  const arm = () => armHeldStoreAcceptance({ binding, configDir, originalIssue: target, originalCaIdentity, retention });
  const pair = { hostPid: host.pid, hostCreatedFileTime: host.createdFileTime, workerPid: worker.pid, workerCreatedFileTime: worker.createdFileTime };
  const checkpoint = { binding, target, host, worker, signal };
  const admission = nonce => Buffer.from(JSON.stringify({ run: binding.observationRunId, hostPid: host.pid, workerPid: worker.pid,
    sequence: 1, operation: "store-receipt", decision: "eligible", request: nonce.toString("hex"), utc: "2026-12-06T18:01:00Z" }) + "\n");
  return { log, journal, writes, arm, pair, checkpoint, admission, signal };
}

test("acceptance source reader handles Windows host stdout coalescing but rejects replays and stderr", () => {
  const { bytes } = makeSource();
  const source = workerLine(bytes);
  const identity = { ...target, workerPid: worker.pid };
  assert.ok(readWorkerAcceptanceSource(Buffer.from(`${stdout}prior output\n${source}\n`), identity).bytes.equals(bytes));
  assert.equal(readWorkerAcceptanceSource(Buffer.from(`${stdout.replace("stdout", "stderr")}${source}\n`), identity), undefined);
  assert.equal(readWorkerAcceptanceSource(Buffer.from(`${stdout}${source}`), identity), undefined);
  assert.throws(() => readWorkerAcceptanceSource(Buffer.from(`${stdout}${source}\n${source}\n`), identity), /replayed/);
});

test("held acceptance retains separate original byte streams and rechecks both after CA readback", async t => {
  const f = fixture(t);
  const { bytes, nonce } = makeSource();
  fs.writeFileSync(f.log, `${stdout}${workerLine(makeSource().bytes)}\n`);
  const adapter = f.arm();
  fs.appendFileSync(f.log, `${stdout}${workerLine(bytes)}\n`);
  const witness = { holdReceipt: async () => f.pair, confirmReceiptHold: async () => f.pair };
  await adapter.hold({ host, signal: f.signal }, witness, Promise.resolve(f.pair));
  fs.writeFileSync(f.journal, f.admission(nonce));
  const held = await adapter.readHeldStoreAcceptance(f.checkpoint);
  assert.notEqual(held.sourceReceiptId, held.originalAdmissionJournalReceiptId);
  assert.deepEqual(f.writes, [bytes, f.admission(nonce)]);
  await adapter.confirmHeldStoreAcceptance({ ...f.checkpoint, held });
  fs.appendFileSync(f.log, `${stdout}${workerLine(bytes)}\n`);
  await assert.rejects(adapter.confirmHeldStoreAcceptance({ ...f.checkpoint, held }), /replayed/);
});

test("foreign or pre-existing admission cannot authorize held acceptance", async t => {
  const f = fixture(t);
  const { bytes, nonce } = makeSource();
  fs.writeFileSync(f.journal, f.admission(nonce), { flag: "wx" });
  assert.throws(f.arm, /already present/);
  fs.unlinkSync(f.journal);
  const adapter = f.arm();
  fs.writeFileSync(f.log, `${stdout}${workerLine(bytes)}\n`);
  await adapter.hold({ host, signal: f.signal }, { holdReceipt: async () => f.pair }, Promise.resolve(f.pair));
  fs.writeFileSync(f.journal, f.admission(makeSource().nonce));
  await assert.rejects(adapter.readHeldStoreAcceptance({ ...f.checkpoint, signal: AbortSignal.timeout(50) }), /abort/i);
  assert.equal(f.writes.length, 0);
});
