"use strict";

const assert = require("node:assert/strict");
const path = require("node:path").win32;
const { createHash, KeyObject, randomBytes } = require("node:crypto");
const { verifyRetainedNativeBytes } = require("./certops-adcs-store-ca-exports");
const { readStoreAcceptanceSource } = require("../../../packages/agent/src/store-acceptance-source");

const MAX_PHASE_EVIDENCE_BYTES = 8192;
const MAX_ADMISSION_JOURNAL_BYTES = 400 * 1024;
const PHASE_RECEIPT_ID = /^[a-f0-9]{64}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const RECORD_ID = /^[1-9][0-9]{0,19}$/;
const FILE_TIME = /^[a-f0-9]{16}$/;

function digest(value) {
  return createHash("sha256").update(value).digest("hex");
}

function requireNamedStorePhaseRetention(retention) {
  assert.equal(typeof retention?.native?.readBack, "function", "Independent phase readback is required before issuance");
  assert.ok(retention.signal instanceof AbortSignal, "The original private retention lifetime is required");
  retention.signal.throwIfAborted();
  const { native, storeId } = retention;
  assert.match(storeId, SHA256);
  const key = native.publicKey;
  assert.ok(key instanceof KeyObject && key.type === "public" && key.asymmetricKeyType === "ed25519",
    "The original private retention public key is required");
  assert.equal(digest(key.export({ type: "spki", format: "der" })), storeId, "The private retention key pin differs");
  return { native, signal: retention.signal, storeId, key };
}

async function readOriginalRetainedBytes(retention, receiptId, maxBytes) {
  const { native, signal, storeId, key } = requireNamedStorePhaseRetention(retention);
  assert.match(receiptId, PHASE_RECEIPT_ID);
  const nonce = randomBytes(32).toString("hex");
  try {
    const { bytes, signature } = await native.readBack({ receiptId, nonce, maxBytes, signal });
    signal.throwIfAborted();
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= maxBytes);
    const raw = Buffer.from(bytes);
    verifyRetainedNativeBytes({ bytes: raw, signature, receiptId, nonce }, { storeId, publicKey: key });
    return raw;
  } catch {
    throw new Error("The retained original Store phase could not be authenticated");
  }
}

function readNamedStorePhaseEvidence(retention, receiptId) {
  return readOriginalRetainedBytes(retention, receiptId, MAX_PHASE_EVIDENCE_BYTES);
}

// These receipts must come from the independently acquired original host
// journal and worker output. Custody readback alone establishes neither origin.
async function readOriginalStoreAcceptanceCheckpoint({ retention, sourceReceiptId, originalAdmissionJournalReceiptId,
  target, observation, namedEvidence }) {
  assert.notEqual(sourceReceiptId, originalAdmissionJournalReceiptId, "Separate source and admission evidence are required");
  const sourceBytes = await readNamedStorePhaseEvidence(retention, sourceReceiptId);
  const journalBytes = await readOriginalRetainedBytes(retention, originalAdmissionJournalReceiptId, MAX_ADMISSION_JOURNAL_BYTES);
  return verifyOriginalStoreAcceptanceCheckpoint({ sourceBytes, journalBytes, target, observation, namedEvidence });
}

function readStoreReceiptGrant(journalBytes, { observationRunId, originalHostPid, originalWorkerPid }, nonce) {
  assert.ok(Buffer.isBuffer(journalBytes) && journalBytes.length > 0 && journalBytes.length <= MAX_ADMISSION_JOURNAL_BYTES);
  const journal = new TextDecoder("utf-8", { fatal: true }).decode(journalBytes);
  assert.ok(journal.endsWith("\n"), "Complete original admission journal required");
  const request = nonce.toString("hex");
  let eligible;
  for (const [index, line] of journal.slice(0, -1).split("\n").entries()) {
    assert.ok(line.length > 0 && line.length <= 1024);
    const row = JSON.parse(line);
    assert.deepEqual(Object.keys(row), ["run", "hostPid", "workerPid", "sequence", "operation", "decision", "request", "utc"]);
    assert.equal(JSON.stringify(row), line, "Exact original admission journal row required");
    assert.equal(row.run, observationRunId);
    assert.equal(row.hostPid, originalHostPid);
    assert.equal(row.workerPid, originalWorkerPid);
    assert.equal(row.sequence, index + 1, "The original admission journal lost its sequence");
    if (row.request !== request) continue;
    assert.equal(eligible, undefined, "Original Store acceptance admission was replayed");
    assert.equal(row.operation, "store-receipt");
    assert.equal(row.decision, "eligible");
    eligible = row;
  }
  return eligible;
}

function verifyOriginalStoreAcceptanceCheckpoint({ sourceBytes, journalBytes, target, observation, namedEvidence }) {
  const { source, nonce } = readStoreAcceptanceSource(sourceBytes);
  for (const field of ["jobId", "claimId", "enrollmentId", "attempt", "containerName", "snapshotSha256", "csrSpkiSha256", "fingerprintSha256"]) {
    assert.equal(source[field], target[field], "Original Store acceptance target differs: " + field);
  }
  assert.equal(source.requestId, target.requestId ?? null, "Original Store acceptance RequestId differs");
  const { originalHostPid, originalWorkerPid, originalWorkerCreatedFileTime, observationRunId, captureId, candidateSha256 } = observation;
  assert.match(observationRunId, /^[a-f0-9]{32}$/);
  assert.match(originalWorkerCreatedFileTime, FILE_TIME);
  assert.notEqual(originalWorkerCreatedFileTime, "0000000000000000");
  assert.ok(Number.isInteger(originalHostPid) && originalHostPid > 0 && originalHostPid <= 0xffffffff);
  assert.notEqual(originalHostPid, originalWorkerPid);
  assert.equal(source.workerPid, originalWorkerPid, "Original Store worker differs");
  const eligible = readStoreReceiptGrant(journalBytes, observation, nonce);
  assert.ok(eligible, "Expected the original Store receipt grant bound to these source bytes");

  assert.equal(namedEvidence.captureId, captureId);
  assert.equal(namedEvidence.candidateSha256, candidateSha256);
  assert.deepEqual(namedEvidence.sourceLoss, { ca: 0, key: 0, process: 0 });
  const starts = namedEvidence.events.filter(event => event.kind === "certreq-accept-start" && event.pid === source.certreqPid &&
    event.parentPid === originalWorkerPid && event.parentCreatedFileTime === originalWorkerCreatedFileTime &&
    event.argvSha256 === source.certreqArgvSha256 && event.certificateSha256 === source.fingerprintSha256);
  assert.equal(starts.length, 1, "Original certreq launch does not match the retained Store acceptance source");
  const [start] = starts;
  assert.match(start.createdFileTime, FILE_TIME);
  assert.ok(BigInt("0x" + start.createdFileTime) >= BigInt("0x" + originalWorkerCreatedFileTime));
  const exits = namedEvidence.events.filter(event => event.kind === "certreq-accept-exit" &&
    event.pid === source.certreqPid && event.createdFileTime === start.createdFileTime);
  assert.equal(exits.length, 1, "Expected one exit from the original certreq lifetime");
  const [exit] = exits;
  assert.ok(exit.sequence > start.sequence && exit.exitCode === 0, "The original certreq process did not complete acceptance");
  return Object.freeze({ sourceSha256: digest(sourceBytes), admissionJournalSha256: digest(journalBytes),
    admissionSequence: eligible.sequence, certreqPid: source.certreqPid, certreqCreatedFileTime: start.createdFileTime });
}

// The independent reader returns the canonical receipt bytes. The input hash
// and argv digest come from the observed accept file and Windows launch record.
function verifyNamedStorePhaseEvidence({ raw, expectedSha256, counts, target, observation, fault,
  candidateArchiveSha256, launcherSha256, serviceDrainageSha256, configDir }) {
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= MAX_PHASE_EVIDENCE_BYTES,
    "Named Store phase evidence must be a bounded UTF-8 receipt");
  const actualSha256 = digest(raw);
  assert.equal(actualSha256, expectedSha256, "Independent phase readback digest mismatch");
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const observed = JSON.parse(text);

  assert.equal(counts.accepts, 1, "Expected one certreq acceptance attempt in the named phase");
  for (const value of [candidateArchiveSha256, launcherSha256, serviceDrainageSha256, target.snapshotSha256]) {
    assert.match(value, SHA256);
  }
  const events = counts.namedEvidence.events;
  const start = events.find((event) => event.kind === "certreq-accept-start");
  const exit = events.find((event) => event.kind === "certreq-accept-exit");
  assert.ok(start && exit, "Native certreq launch and exit receipts are required");
  assert.equal(exit.pid, start.pid, "certreq exit identifies another process");
  assert.equal(exit.createdFileTime, start.createdFileTime, "certreq exit identifies another process lifetime");
  assert.equal(exit.exitCode, 0, "The observed certreq acceptance failed");
  assert.ok(Number.isSafeInteger(start.parentPid) && start.parentPid > 0 && start.parentPid !== start.pid);
  assert.match(start.parentCreatedFileTime, FILE_TIME);
  assert.match(start.parentProcessSequence, RECORD_ID);
  assert.match(start.auditRecordId, RECORD_ID);
  assert.match(start.argvSha256, SHA256);
  assert.match(fault.fingerprintSha256, SHA256);
  assert.equal(start.certificateSha256, fault.fingerprintSha256, "The certreq input differs from the enrolled certificate");

  const argv = observed?.certreq?.argv;
  assert.ok(Array.isArray(argv) && argv.length === 5 && argv.every((part) => typeof part === "string"));
  assert.match(argv[0], /^(?:[a-z]:\\windows\\system32\\)?certreq\.exe$/i);
  assert.deepEqual(argv.slice(1, 4), ["-q", "-machine", "-accept"]);
  assert.ok(path.isAbsolute(argv[4]));
  assert.equal(path.dirname(argv[4]).toLowerCase(), path.join(configDir, "windows-cert-store-work").toLowerCase(),
    "certreq did not receive a certificate from the owned Windows Store work directory");
  assert.match(path.basename(argv[4]), /^accept-[a-f0-9]{8}\.cer$/i);
  assert.equal(digest(JSON.stringify(argv)), start.argvSha256, "certreq argv differs from the independent launch record");

  const expected = {
    schema: 1,
    candidateArchiveSha256,
    launcherSha256,
    captureId: observation.captureId,
    observationRunId: observation.observationRunId,
    serviceProcess: observation.serviceProcess,
    serviceDrainageSha256,
    target: {
      jobId: target.jobId,
      enrollmentId: target.enrollmentId,
      containerName: target.containerName,
      snapshotSha256: target.snapshotSha256,
      domain: target.domain,
      certificateSha256: fault.fingerprintSha256,
    },
    certreq: {
      pid: start.pid,
      createdFileTime: start.createdFileTime,
      parentPid: start.parentPid,
      parentCreatedFileTime: start.parentCreatedFileTime,
      parentProcessSequence: start.parentProcessSequence,
      auditRecordId: start.auditRecordId,
      startRecordId: start.recordId,
      exitRecordId: exit.recordId,
      argv,
    },
  };
  assert.ok(text === JSON.stringify(expected),
    "Independent phase receipt does not match the service, certreq child and enrolled target");
  return actualSha256;
}

module.exports = { MAX_PHASE_EVIDENCE_BYTES, MAX_ADMISSION_JOURNAL_BYTES, PHASE_RECEIPT_ID, readNamedStorePhaseEvidence, readOriginalStoreAcceptanceCheckpoint, readStoreReceiptGrant,
  requireNamedStorePhaseRetention, verifyNamedStorePhaseEvidence, verifyOriginalStoreAcceptanceCheckpoint };
