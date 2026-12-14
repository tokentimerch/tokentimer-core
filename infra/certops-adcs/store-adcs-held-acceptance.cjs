"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { createHash } = require("node:crypto");
const { setTimeout: delay } = require("node:timers/promises");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readStoreAcceptanceSource } = require("../../packages/agent/src/store-acceptance-source");
const { MAX_ADMISSION_JOURNAL_BYTES, readStoreReceiptGrant, requireNamedStorePhaseRetention } =
  require("../../tests/e2e/helpers/certops-adcs-store-phase-evidence");

const MAX_LOG_SUFFIX = 1024 * 1024;
const UTC = "\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d";
const HOST_LOG = new RegExp(`^${UTC}Z tokentimer-agent(?:-host: | \\((stdout|stderr)\\): )(.*)$`);
const LOG_SOURCE = new RegExp(`^${UTC}\\.\\d{3}Z tokentimer-agent: ` +
  'adcs-store-acceptance-source-v1 \\{"checkpointBase64":"([A-Za-z0-9+/]+={0,2})"\\}$');
const digest = bytes => createHash("sha256").update(bytes).digest("hex");

function readWorkerAcceptanceSource(log, { jobId, enrollmentId, workerPid }) {
  const records = [];
  let stream;
  // Only complete stdout records emitted by the installed worker are usable.
  for (const line of log.toString("utf8").split("\n").slice(0, -1)) {
    const prefix = HOST_LOG.exec(line);
    if (prefix) stream = prefix[1];
    const match = stream === "stdout" && LOG_SOURCE.exec(prefix?.[2] ?? line);
    if (!match) continue;
    assert.ok(match[1].length <= 1368, "Store worker source exceeds its bound");
    const bytes = Buffer.from(match[1], "base64");
    assert.equal(bytes.toString("base64"), match[1], "Noncanonical Store worker source encoding");
    const { source, nonce } = readStoreAcceptanceSource(bytes);
    if (source.jobId === jobId && source.enrollmentId === enrollmentId && source.workerPid === workerPid) {
      records.push({ bytes, source, nonce });
    }
  }
  assert.ok(records.length <= 1, "Original worker Store acceptance source was replayed");
  return records[0];
}

function optionalFile(file) {
  try {
    const stat = fs.lstatSync(file);
    assert.ok(stat.isFile() && stat.nlink === 1 && stat.ino !== 0, "Original single-link Store evidence file required");
    assert.equal(fs.realpathSync.native(file).toLowerCase(), file.toLowerCase(), "Linked Store evidence path refused");
    return stat;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

function openSnapshot(file, limit, baseline) {
  let identity = baseline;
  const offset = baseline?.size ?? 0;
  return () => {
    const seen = optionalFile(file);
    if (!seen && !identity) return;
    assert.ok(seen, "Original Store evidence file disappeared");
    identity ??= seen;
    const fd = fs.openSync(file, "r");
    try {
      const stat = fs.fstatSync(fd);
      assert.ok(stat.isFile() && stat.nlink === 1);
      for (const row of [seen, stat]) {
        assert.ok(row.dev === identity.dev && row.ino === identity.ino && row.birthtimeMs === identity.birthtimeMs,
          "Original Store evidence file identity changed");
      }
      const size = stat.size - offset;
      assert.ok(size >= 0 && size <= limit, "Original Store evidence snapshot exceeds its bound");
      const bytes = Buffer.alloc(size);
      assert.equal(fs.readSync(fd, bytes, 0, size, offset), size, "Original Store evidence changed during read");
      return bytes;
    } finally {
      fs.closeSync(fd);
    }
  };
}

function armHeldStoreAcceptance({ binding, configDir, originalIssue, originalCaIdentity, retention }) {
  binding = normalizeBinding(binding);
  assert.ok(path.isAbsolute(configDir));
  assert.equal(fs.realpathSync.native(configDir).toLowerCase(), configDir.toLowerCase());
  const { native, storeId } = requireNamedStorePhaseRetention(retention);
  const { observationRunId } = binding;
  const logPath = path.join(configDir, "host.log");
  const journalPath = path.join(configDir, `observation-admission-${observationRunId}.jsonl`);
  assert.equal(optionalFile(journalPath), undefined, "Original Store admission journal was already present");
  const logSnapshot = openSnapshot(logPath, MAX_LOG_SUFFIX, optionalFile(logPath));
  const journalSnapshot = openSnapshot(journalPath, MAX_ADMISSION_JOURNAL_BYTES);
  const held = Promise.withResolvers();
  void held.promise.catch(() => {});
  let holding = false, reading = false, original, witness, sourceAtHold;

  function readPair(checkpoint, pair) {
    assert.deepEqual(checkpoint.binding, binding);
    assert.deepEqual([checkpoint.host.pid, checkpoint.host.createdFileTime, checkpoint.worker.pid, checkpoint.worker.createdFileTime],
      [pair.hostPid, pair.hostCreatedFileTime, pair.workerPid, pair.workerCreatedFileTime]);
    assert.equal(checkpoint.target.jobId, originalIssue.jobId);
    assert.equal(checkpoint.target.enrollmentId, originalIssue.enrollmentId);
  }

  function readOriginalSource(workerPid) {
    const sourceRecord = readWorkerAcceptanceSource(logSnapshot() ?? Buffer.alloc(0),
      { ...originalIssue, workerPid });
    if (!sourceRecord) return;
    const { source } = sourceRecord;
    assert.equal(source.requestId, originalCaIdentity.requestId);
    assert.equal(source.csrSpkiSha256, originalCaIdentity.spkiSha256);
    assert.equal(source.fingerprintSha256, originalCaIdentity.certificateSha256);
    return sourceRecord;
  }

  function readEvidence(checkpoint) {
    const { source, bytes, nonce } = readOriginalSource(checkpoint.worker.pid) ?? {};
    assert.ok(bytes?.equals(sourceAtHold), "Original worker output changed after the receipt hold");
    for (const field of ["containerName", "snapshotSha256"]) assert.equal(source[field], checkpoint.target[field]);
    const journalBytes = journalSnapshot();
    if (!journalBytes?.length || journalBytes.at(-1) !== 10) return;
    const grant = readStoreReceiptGrant(journalBytes, { observationRunId, originalHostPid: checkpoint.host.pid,
      originalWorkerPid: checkpoint.worker.pid }, nonce);
    if (grant) return { bytes, journalBytes };
  }

  async function retain(bytes, signal) {
    const contentSha256 = digest(bytes);
    const receipt = await native.writeAndFlush({ bytes, contentSha256, signal });
    signal.throwIfAborted();
    assert.match(receipt.receiptId, /^[a-f0-9]{64}$/);
    assert.deepEqual(receipt, { receiptId: receipt.receiptId, contentSha256, storeId, flushCompleted: true });
    return receipt.receiptId;
  }

  return Object.freeze({
    async hold({ host, signal }, media, boundPair) {
      assert.equal(holding, false, "Original Store receipt admission is single-use");
      holding = true;
      try {
        const pair = await beforeAbort(signal, () => boundPair);
        signal.throwIfAborted();
        assert.deepEqual(host, { pid: pair.hostPid, createdFileTime: pair.hostCreatedFileTime });
        while (!sourceAtHold) {
          signal.throwIfAborted();
          sourceAtHold = readOriginalSource(pair.workerPid)?.bytes;
          if (!sourceAtHold) await delay(5, undefined, { signal });
        }
        assert.deepEqual(await media.holdReceipt(), pair);
        signal.throwIfAborted();
        witness = media;
        held.resolve(pair);
      } catch (error) {
        held.reject(error);
        throw error;
      }
    },
    async readHeldStoreAcceptance(checkpoint) {
      assert.equal(reading, false, "Original Store acceptance readback is single-use");
      reading = true;
      const { signal } = checkpoint;
      const pair = await beforeAbort(AbortSignal.any([signal, AbortSignal.timeout(180000)]), () => held.promise);
      signal.throwIfAborted();
      readPair(checkpoint, pair);
      const readSignal = AbortSignal.any([signal, AbortSignal.timeout(5000)]);
      let evidence;
      while (!evidence) {
        readSignal.throwIfAborted();
        evidence = readEvidence(checkpoint);
        if (!evidence) await delay(20, undefined, { signal: readSignal });
      }
      const sourceReceiptId = await retain(evidence.bytes, signal);
      const originalAdmissionJournalReceiptId = await retain(evidence.journalBytes, signal);
      assert.notEqual(sourceReceiptId, originalAdmissionJournalReceiptId);
      const receipt = Object.freeze({ sourceReceiptId, originalAdmissionJournalReceiptId });
      original = { pair, evidence, receipt };
      return receipt;
    },
    async confirmHeldStoreAcceptance(checkpoint) {
      assert.ok(original && original.receipt === checkpoint.held, "Original Store readback receipt required");
      checkpoint.signal.throwIfAborted();
      readPair(checkpoint, original.pair);
      assert.deepEqual(await witness.confirmReceiptHold(), original.pair);
      checkpoint.signal.throwIfAborted();
      assert.deepEqual(readEvidence(checkpoint), original.evidence, "Held worker source or admission journal changed");
    },
  });
}

module.exports = { armHeldStoreAcceptance, readWorkerAcceptanceSource };
