"use strict";

const assert = require("node:assert/strict");
const { createHash, createPublicKey, verify } = require("node:crypto");

const PROVIDER = "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}";
const MAX_BYTES = 4 * 1024 * 1024;
const DIGEST = /^[a-f0-9]{64}$/;
const ORDINAL = /^(?:0|[1-9][0-9]{0,19})$/;
const FILETIME = /^[0-7][a-f0-9]{15}$/;
const SESSION = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const EPOCH_FILETIME_MS = 11644473600000n;

function filetime(value) {
  assert.match(value, FILETIME);
  return BigInt("0x" + value);
}

function processIdentity({ pid, createdFileTime, image }) {
  assert.ok(Number.isInteger(pid) && pid > 0 && pid <= 0xffffffff);
  assert.ok(filetime(createdFileTime) > 0n);
  assert.ok(typeof image === "string" && image.length > 0 && image.length <= 32768);
  return { pid, createdFileTime, image: image.toLowerCase() };
}

function sameProcess(left, right) {
  return left.pid === right.pid && left.createdFileTime === right.createdFileTime && left.image === right.image;
}

function bindOriginalStoreReadback({ trace, observationRunId, publicKey }) {
  assert.match(observationRunId, /^[a-f0-9]{32}$/);
  assert.equal(trace?.observationRunId, observationRunId);
  assert.match(trace.sessionGuid, SESSION);
  assert.match(trace.afterOrdinal, ORDINAL);
  assert.ok(typeof trace.computer === "string" && trace.computer.length > 0 && trace.computer.length <= 255);
  assert.ok(typeof publicKey === "string", "Pinned process drainage readback key is required");
  const key = createPublicKey(publicKey);
  assert.equal(key.asymmetricKeyType, "ed25519");
  return { trace: Object.freeze({ ...trace }), key };
}

function verifyDescendantExits(window, expected, host, worker) {
  assert.equal(window.sessionGuid, expected.sessionGuid);
  assert.equal(window.afterOrdinal, expected.afterOrdinal);
  assert.equal(window.computer, expected.computer);
  assert.deepEqual(window.loss, { events: 0, logBuffers: 0, realtimeBuffers: 0 });
  assert.equal(window.finalDrainProven, true);
  assert.match(window.afterOrdinal, ORDINAL);
  assert.match(window.throughOrdinal, ORDINAL);
  assert.ok(Array.isArray(window.events) && window.events.length <= 65536);

  let position = BigInt(window.afterOrdinal);
  const final = BigInt(window.throughOrdinal);
  assert.ok(final > position);
  const owned = new Map();
  const livePids = new Set();
  const starts = new Set();
  let hostSequence;
  let workerSequence;
  for (const event of window.events) {
    assert.equal(event.provider, PROVIDER);
    assert.equal(event.computer, expected.computer);
    assert.ok(event.id === 1 || event.id === 2);
    assert.match(event.recordId, ORDINAL);
    const ordinal = BigInt(event.recordId);
    assert.ok(ordinal > position && ordinal <= final, "ETW records are reordered or outside the final cut");
    position = ordinal;

    const record = processIdentity(event.fields);
    const { processSequence: sequence, parentProcessSequence: parentSequence, parentPid } = event.fields;
    assert.match(sequence, ORDINAL);
    assert.notEqual(sequence, "0");
    if (event.id === 2) {
      const original = owned.get(sequence);
      if (!original) {
        assert.ok(!livePids.has(record.pid), "Exit for live owned PID has the wrong process sequence");
        continue;
      }
      assert.ok(!original.exited && sameProcess(record, original), "Owned exit did not match its original lifetime");
      original.exited = true;
      livePids.delete(record.pid);
      continue;
    }

    assert.ok(!starts.has(sequence), "Repeated ETW process-start sequence");
    assert.ok(!livePids.has(record.pid), "Owned process reused a still-live PID");
    starts.add(sequence);
    assert.match(parentSequence, ORDINAL);
    assert.ok(Number.isInteger(parentPid) && parentPid >= 0 && parentPid <= 0xffffffff);
    if (sameProcess(record, host)) {
      assert.equal(hostSequence, undefined, "Original service host appeared twice");
      hostSequence = sequence;
    } else {
      const parent = owned.get(parentSequence);
      if (!parent) {
        assert.ok(!livePids.has(parentPid) && !sameProcess(record, worker), "Owned child has no exact parent sequence");
        continue;
      }
      assert.ok(!parent.exited && parent.pid === parentPid, "Owned child did not start under its exact live parent");
      assert.ok(filetime(record.createdFileTime) >= filetime(parent.createdFileTime), "Owned child predates its parent");
      if (sameProcess(record, worker)) {
        assert.equal(workerSequence, undefined, "Original worker appeared twice");
        assert.equal(parentSequence, hostSequence, "Original worker was not a direct child of the observed host");
        workerSequence = sequence;
      }
    }
    livePids.add(record.pid);
    owned.set(sequence, { ...record, exited: false });
  }

  assert.equal(position, final, "ETW readback did not reach the exact final cut");
  assert.ok(hostSequence && workerSequence, "The original host and worker must both appear in the ETW window");
  assert.equal(livePids.size, 0, "Original service descendants remain active");
}

// The signer is pinned by the protected adapter that reopens the original
// native records off-host. The original ETW session binding comes from arming,
// before either process starts, and cannot be supplied by the exit receipt.
function readVerifiedOriginalStoreDrainage({ raw, signature, key, trace, evidenceSha256,
  candidateArchiveSha256, captureId, serviceProcess }) {
  assert.ok(Buffer.isBuffer(raw) && raw.length > 0 && raw.length <= MAX_BYTES);
  assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
  assert.match(evidenceSha256, DIGEST);
  assert.equal(createHash("sha256").update(raw).digest("hex"), evidenceSha256);
  assert.ok(verify(null, raw, key, signature), "Original process drainage readback signature is invalid");
  const proof = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  checkOriginalStoreDrainage(proof, { trace, candidateArchiveSha256, captureId, serviceProcess });
  const lifetime = ({ pid, createdFileTime, exitedFileTime }) => Object.freeze({ pid, createdFileTime, exitedFileTime });
  return Object.freeze({ sha256: evidenceSha256, observationRunId: proof.observationRunId,
    host: lifetime(proof.handles.host), worker: lifetime(proof.handles.worker) });
}

function verifyOriginalStoreDrainage(options) {
  return readVerifiedOriginalStoreDrainage(options).sha256;
}

function checkOriginalStoreDrainage(proof, { trace, candidateArchiveSha256, captureId, serviceProcess }) {
  assert.equal(proof.schema, "certops-adcs-store-original-process-drainage-v1");
  assert.equal(proof.captureId, captureId);
  assert.equal(proof.observationRunId, trace.observationRunId);
  assert.match(candidateArchiveSha256, DIGEST);
  assert.equal(proof.candidateArchiveSha256, candidateArchiveSha256);

  assert.deepEqual(Object.keys(proof.handles).sort(), ["host", "worker"]);
  for (const entry of [proof.handles.host, proof.handles.worker]) {
    assert.deepEqual(Object.keys(entry).sort(), ["createdFileTime", "exitedFileTime", "image", "pid"]);
  }
  const host = processIdentity(proof.handles.host);
  const worker = processIdentity(proof.handles.worker);
  assert.equal(host.pid, serviceProcess.pid);
  assert.equal(Number(filetime(host.createdFileTime) / 10000n - EPOCH_FILETIME_MS), Date.parse(serviceProcess.created));
  assert.notEqual(host.pid, worker.pid);
  assert.ok(filetime(worker.createdFileTime) >= filetime(host.createdFileTime));
  const interrupted = filetime(proof.interruptionFileTime);
  assert.ok(interrupted > filetime(worker.createdFileTime));
  assert.ok(filetime(proof.handles.host.exitedFileTime) >= interrupted &&
    filetime(proof.handles.worker.exitedFileTime) >= interrupted, "Both original handles must report exits after interruption");
  verifyDescendantExits(proof.etw, trace, host, worker);
}

// The protected adapter supplies measured process witness output and the
// authenticated original ETW stream. It signs only after durable retention.
function prepareOriginalStoreDrainage({ witness, etw, ...binding }) {
  assert.deepEqual(Object.keys(witness).sort(), ["candidateArchiveSha256", "captureId", "handles",
    "interruptionFileTime", "observationRunId", "type"]);
  assert.equal(witness.type, "exits");
  const { type, ...facts } = witness;
  const proof = { schema: "certops-adcs-store-original-process-drainage-v1", ...facts, etw };
  checkOriginalStoreDrainage(proof, binding);
  const raw = Buffer.from(JSON.stringify(proof), "utf8");
  assert.ok(raw.length <= MAX_BYTES);
  return raw;
}

module.exports = { bindOriginalStoreReadback, prepareOriginalStoreDrainage, readVerifiedOriginalStoreDrainage,
  verifyOriginalStoreDrainage };
