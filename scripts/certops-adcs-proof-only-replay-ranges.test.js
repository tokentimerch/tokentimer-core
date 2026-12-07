"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const test = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");
const { createStoreCollectorCheckpointRelay } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { openProofOnlyReplayRanges, PROOF_ONLY_RANGE_SOURCES: sources, summarizeProofOnlyHostRequests,
  proofOnlyCoverageCode, verifyProofOnlyCaRange, verifyProofOnlyRangeMetadata } =
  require("../infra/certops-adcs/store-proof-only-replay-ranges.cjs");

const json = value => Buffer.from(JSON.stringify(value));
const hash = value => createHash("sha256").update(value).digest("hex");
const hex = (n, size = 64) => n.toString(16).padStart(size, "0");
const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
function signed(value, key) {
  const bytes = json(value);
  return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, key.privateKey).toString("base64") };
}

function setup({ changedCursor, badReadback, caEvent, caEventAt = caEvent ? 2 : 0, invalidCaEvent } = {}) {
  const signal = AbortSignal.timeout(5000);
  const binding = { archiveSha256: hex(1), collectorSha256: hex(2), preparationSha256: hex(3),
    observationRunId: hex(4, 32), captureId: hex(5, 32), expiresUnixMs: Date.now() + 10000 };
  const host = { pid: 1, createdFileTime: hex(2, 16) };
  const custodyKey = generateKeyPairSync("ed25519");
  const reviewerKey = generateKeyPairSync("ed25519");
  const retained = new Map();
  const readers = Object.fromEntries(sources.map((source, index) => {
    const key = generateKeyPairSync("ed25519");
    return [source, { lifetimeId: hex(index + 1, 32), baselineSha256: hex(index + 1),
      signal: AbortSignal.any([signal]), key: pem(key), verifyEvidence: () => true,
      async read(request) {
        const { sequence, lifetimeId, challenge: nonce } = request;
        const afterRecordId = String(10 + sequence - (changedCursor && sequence === 2 && source === "security" ? 2 : 0));
        const recordId = String(11 + sequence);
        const bytes = json(source === "ca" ? {
          scope: "native-ca-audit-cut-response-v1", lifetimeId, nonce, sequence, auditMask: 3, filter: 127,
          afterRecordId, throughRecordId: recordId, oldestRecordId: "1", originalPid: 37, originalCreationFileTime: "1234",
          fileIdentitySha256: hex(9), logCreationUtcTicks: "1234", nativeAdmission: false,
          records: [{ recordId, eventId: invalidCaEvent && sequence === 2 ? 1102 : sequence === caEventAt ? 4886 : 4688 }],
        } : source === "etw" ? {
          nativeBytes: json({ Sample: { RunID: binding.observationRunId, SessionGUID: "session",
            EventsLost: 0, LogBuffersLost: 0, RealTimeBuffersLost: 0 }, sequence }).toString("base64"),
        } : {
          scope: source === "cng" ? "cng-positive-machine-open-v1" : "security-positive-idle-v1",
          eventId: source === "cng" ? 5061 : 4688, lifetimeId, nonce, afterRecordId, recordId,
          logIdentitySha256: hex(9), bookmarkSha256: hex(sequence), receiptId: hash(json(request)),
        });
        const review = signed({ schema: "certops-adcs-store-source-cut-v1", ...request, evidenceSha256: hash(bytes), lostRecords: 0 }, key);
        return { bytes, review };
      } }];
  }));
  const ranges = openProofOnlyReplayRanges({ signal, binding, readers,
    reviewerPublicKey: pem(reviewerKey), signCheckpoint: bytes => sign(null, bytes, reviewerKey.privateKey),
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
        const review = signed({ schema: "certops-adcs-store-cut-readback-v1", receiptId, retainedSha256: hash(bytes),
          binding, source, sequence, challenge }, badReadback && source === "cng" ? reviewerKey : custodyKey);
        return { bytes, review };
      },
    },
  });
  const relay = createStoreCollectorCheckpointRelay(ranges.relayOptions);
  const heartbeat = (sequence, operation = 0) => relay.respond({ type: "checkpoint", binding, host,
    challenge: hex(operation, 2) + hex(100 + sequence, 62) });
  async function arm() {
    const opening = ranges.arm(host, signal);
    await heartbeat(1);
    await opening;
    return { scope: { captureId: binding.captureId }, armed: { host, armedAt: new Date().toISOString() },
      replay: { completedAt: new Date().toISOString() } };
  }
  return { ranges, retained, heartbeat, arm, host, signal,
    caPublicKey: readers.ca.key, custodyPublicKey: pem(custodyKey) };
}

for (const caEvent of [false, true]) test(`reopens four source chains without inferring operation absence (CA event: ${caEvent})`, async () => {
  const { ranges, retained, heartbeat, arm, signal, caPublicKey, custodyPublicKey } = setup({ caEvent });
  const request = await arm();
  await heartbeat(2);
  const closing = ranges.close(request, signal);
  await delay(5);
  await heartbeat(3);
  const result = await closing;
  assert.deepEqual(Object.keys(result), sources);
  for (const range of Object.values(result)) {
    verifyProofOnlyRangeMetadata(range, range.source);
    assert.deepEqual(range.checkpoints.map(cut => cut.sequence), [1, 2, 3]);
    assert.equal(range.replaySha256, hash(json(request.replay)));
    for (const cut of range.checkpoints) assert.equal(hash(retained.get(cut.receiptId)), cut.retainedSha256);
  }
  assert.equal(result.ca.coverage.requestEvents, Number(caEvent));
  assert.deepEqual(verifyProofOnlyCaRange(result.ca, { caPublicKey, custodyPublicKey }), result.ca.coverage);
  assert.equal(result.ca.replayCoverage, "unproven");
  assert.equal(result.ca.coverage.requestActivity, caEvent ? "observed-in-retained-cuts" : "not-observed-in-retained-cuts");
  assert.equal(proofOnlyCoverageCode(result, summarizeProofOnlyHostRequests(result)),
    "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
  assert.equal(result.ca.coverage.retrievalActivity, "not-captured");
  assert.equal(result.cng.coverage.keyCreations, "not-captured-by-probe-reader");
  assert.equal(result.security.coverage.processRecords, "not-captured-by-probe-reader");
  assert.equal(result.etw.coverage.processRecords, "not-captured-by-health-reader");
});

test("refuses forged temporal boundaries even when original CA signatures remain valid", async () => {
  const { ranges, heartbeat, arm, signal, caPublicKey, custodyPublicKey } = setup();
  const request = await arm();
  await heartbeat(2);
  const closing = ranges.close(request, signal);
  await delay(5);
  await heartbeat(3);
  const range = (await closing).ca;
  const verify = candidate => verifyProofOnlyCaRange(candidate, { caPublicKey, custodyPublicKey });
  assert.deepEqual(verify(range), range.coverage);
  for (const mutate of [
    copy => { copy.checkpoints[0].capturedAt = Date.parse(request.armed.armedAt) - 3600000; },
    copy => { copy.checkpoints.at(-1).startedAt = Date.parse(request.replay.completedAt) + 3600000; },
    copy => { copy.observedThrough = new Date(Date.parse(request.replay.completedAt) + 1000).toISOString(); },
    copy => { copy.replayCoverage = "proven"; },
    copy => { copy.schema = "certops-adcs-proof-only-native-range-v1"; },
    copy => { copy.coverage.requestActivity = "not-observed-in-audited-range"; },
    copy => {
      copy.schema = "certops-adcs-proof-only-native-range-v1";
      delete copy.replayCoverage;
      copy.observedThrough = new Date(Date.parse(request.replay.completedAt) + 1000).toISOString();
      copy.coverage.requestActivity = "not-observed-in-audited-range";
      copy.checkpoints.forEach((cut, index) => {
        cut.startedAt = index === copy.checkpoints.length - 1
          ? Date.parse(request.replay.completedAt) + 3600000
          : Date.parse(request.armed.armedAt) - 3600000 + index;
        cut.capturedAt = cut.startedAt;
      });
    },
  ]) {
    const copy = structuredClone(range);
    mutate(copy);
    assert.equal(copy.checkpoints[0].originalCutBase64, range.checkpoints[0].originalCutBase64);
    assert.deepEqual(copy.checkpoints[0].custodyReview, range.checkpoints[0].custodyReview);
    assert.throws(() => verify(copy));
  }
});

test("an opening-cut CA event is reported only as a retained record", async () => {
  const { ranges, heartbeat, arm, signal, caPublicKey, custodyPublicKey } = setup({ caEventAt: 1 });
  const request = await arm();
  const closing = ranges.close(request, signal);
  await delay(5);
  await heartbeat(2);
  const measured = await closing;
  const coverage = verifyProofOnlyCaRange(measured.ca, { caPublicKey, custodyPublicKey });
  assert.equal(coverage.requestEvents, 1);
  assert.equal(coverage.requestActivity, "observed-in-retained-cuts");
  assert.equal(measured.ca.replayCoverage, "unproven");
  assert.equal(proofOnlyCoverageCode(measured, summarizeProofOnlyHostRequests(measured)),
    "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
  for (const source of sources) {
    const changed = structuredClone(measured[source]);
    changed.checkpoints[0].capturedAt = 0;
    assert.throws(() => verifyProofOnlyRangeMetadata(changed, source));
  }
});

test("rejects altered CA cuts, summaries, signatures and missing checkpoints", async () => {
  const { ranges, heartbeat, arm, signal, caPublicKey, custodyPublicKey } = setup();
  const request = await arm();
  await heartbeat(2);
  const closing = ranges.close(request, signal);
  await delay(5);
  await heartbeat(3);
  const range = (await closing).ca;
  const verify = candidate => verifyProofOnlyCaRange(candidate, { caPublicKey, custodyPublicKey });
  const mutations = [
    copy => { copy.checkpoints[1].originalCutBase64 = Buffer.from("changed").toString("base64"); },
    copy => { copy.checkpoints[1].native.requestEvents = 1; },
    copy => { copy.coverage.requestEvents = 1; },
    copy => { copy.checkpoints[1].custodyReview.signatureBase64 = copy.checkpoints[0].custodyReview.signatureBase64; },
    copy => { copy.checkpoints.splice(1, 1); },
  ];
  for (const mutate of mutations) {
    const copy = structuredClone(range);
    mutate(copy);
    assert.throws(() => verify(copy));
  }
  assert.throws(() => verifyProofOnlyCaRange(range, { caPublicKey: pem(generateKeyPairSync("ed25519")), custodyPublicKey }),
    /Untrusted Store review receipt/);
  assert.throws(() => verifyProofOnlyCaRange(range, { caPublicKey, custodyPublicKey: pem(generateKeyPairSync("ed25519")) }),
    /Untrusted Store review receipt/);
});

test("rejects a CA audit invalidation in the retained cuts", async () => {
  const { ranges, heartbeat, arm, signal } = setup({ invalidCaEvent: true });
  const request = await arm();
  await heartbeat(2);
  await assert.rejects(ranges.close(request, signal), /CA audit continuity was invalidated/);
});

test("rejects a signed but discontinuous native cursor", async () => {
  const { ranges, heartbeat, arm, signal } = setup({ changedCursor: true });
  const request = await arm();
  const outcome = assert.rejects(ranges.close(request, signal), /cursor has a gap/);
  await delay(5);
  await heartbeat(2);
  await outcome;
});

test("summarizes common source-signed challenges, never native effect counts", async () => {
  const { ranges, heartbeat, arm, signal } = setup();
  const request = await arm();
  await heartbeat(2, 5);
  await heartbeat(3, 6);
  await heartbeat(4, 7);
  await heartbeat(5, 2);
  const closing = ranges.close(request, signal);
  await delay(5);
  await heartbeat(6);
  const measured = await closing;
  const summary = summarizeProofOnlyHostRequests(measured);
  assert.deepEqual(summary, { kind: "source-cut-challenge-operations", requests: {
    health: 2, claim: 0, native: 1, "cng-create": 0, "ca-submit": 0, "ca-retrieve": 1,
    "store-accept": 1, "store-cleanup": 1, "store-receipt": 0,
  }, operationCoverage: "incomplete" });
  assert.equal(proofOnlyCoverageCode(measured, summary), "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");

  const disagree = structuredClone(measured);
  disagree.cng.checkpoints[1].challenge = hex(1);
  assert.throws(() => summarizeProofOnlyHostRequests(disagree), /different host challenges/);
  const unsupported = structuredClone(measured);
  for (const source of sources) unsupported[source].checkpoints[1].challenge = "09" + "0".repeat(62);
  assert.throws(() => summarizeProofOnlyHostRequests(unsupported), /Unsupported proof-only Windows host operation/);
  const gap = structuredClone(measured);
  for (const source of sources) gap[source].checkpoints.splice(1, 1);
  assert.throws(() => summarizeProofOnlyHostRequests(gap));
});

test("cannot arm from a custody reply signed by the wrong authority", async () => {
  const { ranges, heartbeat, host } = setup({ badReadback: true });
  const attempt = new AbortController();
  const opening = assert.rejects(ranges.arm(host, attempt.signal));
  await assert.rejects(heartbeat(1), /Untrusted Store review receipt/);
  attempt.abort();
  await opening;
});

test("does not close from an opening cut and a pre-completion heartbeat", async () => {
  const { ranges, heartbeat, arm } = setup();
  const request = await arm();
  await heartbeat(2);
  const attempt = new AbortController();
  const outcome = assert.rejects(ranges.close(request, attempt.signal), /missing closing cut/);
  attempt.abort(new Error("missing closing cut"));
  await outcome;
});
