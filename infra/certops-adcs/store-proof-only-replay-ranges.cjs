"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { beforeAbort, checkpointHost, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readSignedReview } = require("./store-native-proof-review.cjs");

const SOURCES = ["ca", "cng", "etw", "security"];
const MAX_CHECKPOINTS = 240;
const MAX_CA_CUT_BYTES = 200 * 1024;
const MAX_RANGE_BYTES = 400 * 1024;
const CA_REQUESTS = new Set([4868, 4869, 4886, 4887, 4888, 4889]);
const CA_INVALIDATING = new Set([1100, 1101, 1102, 1104, 1108, 4719, 4875, 4878, 4879,
  4880, 4881, 4882, 4884, 4885, 4891, 4892, 4896]);
const SHA = /^[a-f0-9]{64}$/;
const RECORD = /^[1-9][0-9]{0,19}$/;
// Operation byte from the installed Windows observation host. Zero is not a permit request.
const HOST_OPERATIONS = Object.freeze(["health", "claim", "native", "cng-create", "ca-submit",
  "ca-retrieve", "store-accept", "store-cleanup", "store-receipt"]);
const json = value => Buffer.from(JSON.stringify(value));
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const parse = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

function summarizeProofOnlyHostRequests(ranges) {
  assert.deepEqual(Object.keys(ranges).sort(), [...SOURCES].sort());
  const checkpoints = ranges.ca.checkpoints;
  assert.ok(Array.isArray(checkpoints) && checkpoints.length >= 2 && checkpoints.length <= MAX_CHECKPOINTS);
  for (const source of SOURCES) assert.equal(ranges[source].checkpoints.length, checkpoints.length);
  const requests = Object.fromEntries(HOST_OPERATIONS.map(operation => [operation, 0]));
  const seen = new Set();
  for (const [index, { sequence, challenge }] of checkpoints.entries()) {
    assert.ok(Number.isSafeInteger(sequence) && sequence > 0);
    if (index) assert.equal(sequence, checkpoints[index - 1].sequence + 1);
    assert.match(challenge, SHA);
    assert.ok(!seen.has(challenge), "Proof-only host challenge repeated");
    seen.add(challenge);
    for (const source of SOURCES) {
      const peer = ranges[source].checkpoints[index];
      assert.equal(peer.sequence, sequence);
      assert.equal(peer.challenge, challenge, "Proof-only sources observed different host challenges");
    }
    const operation = HOST_OPERATIONS[Number.parseInt(challenge.slice(0, 2), 16)];
    assert.ok(operation, "Unsupported proof-only Windows host operation");
    requests[operation]++;
  }
  // A source-signed challenge does not independently authenticate its origin.
  return { kind: "source-cut-challenge-operations", requests, operationCoverage: "incomplete" };
}

function proofOnlyCoverageCode() {
  // Source cuts are not authenticated to the replay boundaries.
  return "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE";
}

function verifyProofOnlyRangeMetadata(range, source) {
  assert.ok(SOURCES.includes(source));
  assert.deepEqual(Object.keys(range).sort(), ["binding", "checkpoints", "coverage", "host",
    "observationSha256", "replayCoverage", "replaySha256", "schema", "scope", "source"]);
  assert.equal(range.schema, "certops-adcs-proof-only-native-range-v2");
  assert.equal(range.source, source);
  assert.equal(range.replayCoverage, "unproven");
  assert.ok(Array.isArray(range.checkpoints) && range.checkpoints.length >= 2 &&
    range.checkpoints.length <= MAX_CHECKPOINTS);
  const fields = ["challenge", "native", "receiptId", "retainedSha256", "sequence"];
  if (source === "ca") fields.push("custodyReview", "originalCutBase64");
  fields.sort();
  for (const checkpoint of range.checkpoints) assert.deepEqual(Object.keys(checkpoint).sort(), fields);
}

function originalEvidence(source, raw, claim) {
  const value = parse(raw);
  if (source === "etw") {
    const { Sample } = parse(Buffer.from(value.nativeBytes, "base64"));
    for (const name of ["EventsLost", "LogBuffersLost", "RealTimeBuffersLost"]) assert.equal(Sample[name], 0);
    assert.equal(Sample.RunID, claim.binding.observationRunId);
    assert.ok(typeof Sample.SessionGUID === "string" && Sample.SessionGUID.length > 0);
    return { sessionGuid: Sample.SessionGUID.toLowerCase() };
  }
  const { lifetimeId, nonce, afterRecordId: from } = value;
  assert.equal(lifetimeId, claim.lifetimeId);
  assert.match(from, RECORD);
  if (source === "ca") {
    const to = value.throughRecordId;
    assert.equal(value.scope, "native-ca-audit-cut-response-v1");
    assert.equal(nonce, claim.challenge);
    assert.equal(value.sequence, claim.sequence);
    assert.equal(value.auditMask, 3);
    assert.equal(value.filter, 127);
    assert.equal(value.nativeAdmission, false);
    assert.match(to, RECORD);
    assert.match(value.oldestRecordId, RECORD);
    assert.ok(BigInt(value.oldestRecordId) <= BigInt(from));
    assert.ok(Array.isArray(value.records) && value.records.length <= 256 &&
      BigInt(to) - BigInt(from) === BigInt(value.records.length));
    for (const [index, row] of value.records.entries()) {
      assert.deepEqual(Object.keys(row).sort(), ["eventId", "recordId"]);
      assert.equal(row.recordId, String(BigInt(from) + BigInt(index + 1)));
      assert.ok(Number.isInteger(row.eventId) && row.eventId > 0 && row.eventId <= 65535 &&
        !CA_INVALIDATING.has(row.eventId), "CA audit continuity was invalidated");
    }
    assert.match(value.fileIdentitySha256, SHA);
    assert.match(value.logCreationUtcTicks, RECORD);
    return { from, to, identity: [value.originalPid, value.originalCreationFileTime,
      value.fileIdentitySha256, value.logCreationUtcTicks], requestEvents: value.records.filter(row => CA_REQUESTS.has(row.eventId)).length };
  }
  assert.equal(value.scope, source === "cng" ? "cng-positive-machine-open-v1" : "security-positive-idle-v1");
  assert.equal(value.eventId, source === "cng" ? 5061 : 4688);
  assert.match(value.recordId, RECORD);
  assert.ok(BigInt(value.recordId) > BigInt(from));
  for (const key of ["logIdentitySha256", "bookmarkSha256", "receiptId"]) assert.match(value[key], SHA);
  return { from, to: value.recordId, identity: value.logIdentitySha256, probeReceiptId: value.receiptId };
}

function coverage(source, entries) {
  if (source === "ca") {
    const requestEvents = entries.reduce((sum, entry) => sum + entry.native.requestEvents, 0);
    return { kind: "contiguous-ca-audit-records", requestEvents,
      requestActivity: requestEvents === 0 ? "not-observed-in-retained-cuts" : "observed-in-retained-cuts",
      retrievalActivity: "not-captured" };
  }
  if (source === "etw") return { kind: "etw-session-health", loss: 0, processRecords: "not-captured-by-health-reader" };
  if (source === "cng") return { kind: "positive-cng-open-probes", keyCreations: "not-captured-by-probe-reader" };
  return { kind: "positive-security-process-probes", processRecords: "not-captured-by-probe-reader" };
}

// Verify retained CA cuts only; neither replay boundaries nor retrieval are proven.
function verifyProofOnlyCaRange(range, { caPublicKey, custodyPublicKey }) {
  verifyProofOnlyRangeMetadata(range, "ca");
  const binding = normalizeBinding(range.binding);
  const host = checkpointHost(range.host);
  let previous, totalBytes = 0;
  const entries = range.checkpoints.map(checkpoint => {
    const { sequence, challenge, receiptId, retainedSha256, native, originalCutBase64, custodyReview } = checkpoint;
    assert.match(challenge, SHA);
    assert.match(receiptId, SHA);
    assert.match(retainedSha256, SHA);
    assert.ok(Number.isSafeInteger(sequence) && sequence > 0);
    if (previous) {
      assert.equal(sequence, previous.sequence + 1, "CA checkpoint sequence has a gap");
    }
    assert.ok(typeof originalCutBase64 === "string" && originalCutBase64.length <= Math.ceil(MAX_CA_CUT_BYTES / 3) * 4);
    const bytes = Buffer.from(originalCutBase64, "base64");
    totalBytes += bytes.length;
    assert.ok(bytes.length > 0 && totalBytes <= MAX_CA_CUT_BYTES && bytes.toString("base64") === originalCutBase64,
      "Bounded original CA cuts required");
    assert.equal(hash(bytes), retainedSha256, "Original CA cut bytes changed");
    const packet = parse(bytes);
    assert.deepEqual(Object.keys(packet).sort(), ["claim", "evidenceBase64", "receiptBase64", "signatureBase64"]);
    const { claim, receiptBase64, signatureBase64, evidenceBase64 } = packet;
    const raw = Buffer.from(evidenceBase64, "base64");
    assert.ok(raw.length > 0 && raw.toString("base64") === evidenceBase64);
    assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey: caPublicKey }), claim);
    assert.deepEqual(claim, { schema: "certops-adcs-store-source-cut-v1", binding, host, challenge, sequence,
      source: "ca", lifetimeId: claim.lifetimeId, previousSha256: claim.previousSha256,
      evidenceSha256: hash(raw), lostRecords: 0 });
    assert.match(claim.lifetimeId, /^[a-f0-9]{32}$/);
    assert.match(claim.previousSha256, SHA);
    assert.deepEqual(readSignedReview({ ...custodyReview, publicKey: custodyPublicKey }), {
      schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256, binding, source: "ca", sequence, challenge,
    });
    const observed = originalEvidence("ca", raw, claim);
    assert.deepEqual(observed, native, "CA summary differs from original audit bytes");
    if (previous) {
      assert.equal(claim.lifetimeId, previous.lifetimeId, "Original CA reader changed");
      assert.equal(claim.previousSha256, previous.retainedSha256, "Original CA custody chain has a gap");
      assert.equal(observed.from, previous.native.to, "Original CA audit cursor has a gap");
      assert.deepEqual(observed.identity, previous.native.identity, "Original CA audit identity changed");
    }
    previous = { sequence, retainedSha256, lifetimeId: claim.lifetimeId, native: observed };
    return { native: observed };
  });
  assert.deepEqual(range.coverage, coverage("ca", entries), "CA coverage differs from original audit cuts");
  return range.coverage;
}

// Tap the service's existing checkpoint chain. A second requester would
// consume the same reader cursors and break the installed host's sequence.
function openProofOnlyReplayRanges(relayOptions) {
  const { readers, custody } = relayOptions;
  const binding = normalizeBinding(relayOptions.binding);
  const signal = AbortSignal.any([relayOptions.signal, ...SOURCES.map(source => readers[source].signal)]);
  const samples = new Map();
  const pending = new Map();
  let phase = "idle", anchor, sequence, captureFailure, caBytes = 0, next = Promise.withResolvers();

  function stopCapture(error) {
    phase = "closed";
    captureFailure = error;
    samples.clear();
    pending.clear();
    next.resolve();
  }

  function record(entry) {
    if (phase !== "collecting") return;
    const ordinal = entry.claim.sequence;
    let batch = samples.get(ordinal);
    if (!batch) {
      assert.ok(samples.size < MAX_CHECKPOINTS, "Proof-only native range exceeds its checkpoint bound");
      if (sequence !== undefined) assert.equal(ordinal, sequence + 1, "Proof-only capture skipped a native checkpoint");
      sequence = ordinal;
      samples.set(ordinal, batch = {});
    }
    assert.ok(!Object.hasOwn(batch, entry.claim.source), "Proof-only capture repeated a native cut");
    batch[entry.claim.source] = entry;
    if (Object.keys(batch).length === SOURCES.length) {
      next.resolve();
      next = Promise.withResolvers();
    }
  }

  const wrappedReaders = Object.fromEntries(SOURCES.map(source => {
    const reader = readers[source];
    return [source, { ...reader,
      async read(request, options) {
        const capture = phase === "collecting";
        const startedAt = Date.now();
        const result = await reader.read(request, options);
        const capturedAt = Date.now();
        if (capture && phase === "collecting") {
          assert.ok(startedAt <= capturedAt && !pending.has(source));
          pending.set(source, { request, startedAt, capturedAt });
        }
        return result;
      },
    }];
  }));

  const port = {
    ...custody,
    async readBack(receiptId, options) {
      const reopened = await custody.readBack(receiptId, options);
      if (phase !== "collecting") return reopened;
      try {
        const { claim, receiptBase64, signatureBase64, evidenceBase64 } = parse(reopened.bytes);
        const { source } = claim;
        assert.ok(SOURCES.includes(source));
        const measured = pending.get(source);
        // Arm can start while the previous heartbeat is still in flight.
        if (!measured) return reopened;
        pending.delete(source);
        const retainedSha256 = hash(reopened.bytes);
        const raw = Buffer.from(evidenceBase64, "base64");
        assert.equal(raw.toString("base64"), evidenceBase64);
        assert.deepEqual(claim, { schema: "certops-adcs-store-source-cut-v1", ...measured.request,
          evidenceSha256: hash(raw), lostRecords: 0 });
        assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey: readers[source].key }), claim);
        assert.deepEqual(readSignedReview({ ...reopened.review, publicKey: custody.publicKey }), {
          schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256, binding,
          source, sequence: claim.sequence, challenge: claim.challenge,
        });
        if (source === "ca") {
          caBytes += reopened.bytes.length;
          assert.ok(caBytes <= MAX_CA_CUT_BYTES, "Original CA cuts exceed the bounded replay range");
        }
        record({ claim, receiptId, retainedSha256, startedAt: measured.startedAt, capturedAt: measured.capturedAt,
          native: originalEvidence(source, raw, claim),
          ...(source === "ca" && { originalCutBase64: reopened.bytes.toString("base64"), custodyReview: reopened.review }) });
      } catch (error) {
        // The relay still applies its own fail-closed admission checks.
        stopCapture(error);
      }
      return reopened;
    },
  };

  async function waitFor(select, attempt) {
    const active = AbortSignal.any([signal, attempt, AbortSignal.timeout(7000)]);
    for (;;) {
      active.throwIfAborted();
      if (captureFailure) throw captureFailure;
      for (const [ordinal, batch] of samples) {
        if (Object.keys(batch).length === SOURCES.length && select(batch)) return ordinal;
      }
      const changed = next.promise;
      await beforeAbort(active, () => changed);
    }
  }

  return Object.freeze({
    custodyPublicKey: custody.publicKey,
    relayOptions: { ...relayOptions, readers: wrappedReaders, custody: port },
    async arm(host, attempt) {
      assert.equal(phase, "idle");
      host = checkpointHost(host);
      phase = "collecting";
      try {
        anchor = await waitFor(() => true, attempt);
        for (const source of SOURCES) assert.deepEqual(samples.get(anchor)[source].claim.host, host);
      } catch (error) {
        stopCapture(error);
        throw error;
      }
    },
    async close({ scope, armed, replay }, attempt) {
      if (captureFailure) throw captureFailure;
      assert.ok(phase === "collecting" && anchor !== undefined);
      const after = Date.now();
      assert.ok(after >= Date.parse(replay.completedAt));
      try {
        const end = await waitFor(batch => SOURCES.every(source => batch[source].startedAt > after), attempt);
        return Object.fromEntries(SOURCES.map(source => {
          const entries = [];
          for (let ordinal = anchor; ordinal <= end; ordinal++) {
            const entry = samples.get(ordinal)?.[source];
            assert.ok(entry, "Proof-only native range omitted a checkpoint");
            assert.deepEqual(entry.claim.host, armed.host);
            const prior = entries.at(-1);
            if (prior) {
              assert.equal(entry.claim.previousSha256, prior.retainedSha256, "Native range custody chain differs");
              assert.ok(prior.capturedAt <= entry.startedAt, "Native range time regressed");
              assert.deepEqual(entry.native.identity, prior.native.identity);
              assert.equal(entry.native.sessionGuid, prior.native.sessionGuid);
              assert.equal(entry.native.from, prior.native.to, "Native source cursor has a gap");
            }
            entries.push(entry);
          }
          // Local scheduling only; these times are not source-authenticated.
          assert.ok(entries.length >= 2 && entries[0].capturedAt <= Date.parse(armed.armedAt) && entries.at(-1).startedAt > after,
            "Local checkpoint sampling did not bracket the replay");
          const range = { schema: "certops-adcs-proof-only-native-range-v2", source, scope, binding,
            host: armed.host, observationSha256: hash(json(armed)), replaySha256: hash(json(replay)),
            replayCoverage: "unproven", coverage: coverage(source, entries),
            checkpoints: entries.map(({ claim, receiptId, retainedSha256, native, originalCutBase64, custodyReview }) =>
              ({ sequence: claim.sequence, challenge: claim.challenge, receiptId, retainedSha256, native,
                ...(source === "ca" && { originalCutBase64, custodyReview }) })) };
          assert.ok(json(range).length <= MAX_RANGE_BYTES, "Proof-only native range exceeds retention bound");
          return [source, range];
        }));
      } finally {
        phase = "closed";
        samples.clear();
        pending.clear();
      }
    },
  });
}

module.exports = { openProofOnlyReplayRanges, PROOF_ONLY_RANGE_SOURCES: Object.freeze(SOURCES),
  summarizeProofOnlyHostRequests, proofOnlyCoverageCode, verifyProofOnlyCaRange, verifyProofOnlyRangeMetadata };
