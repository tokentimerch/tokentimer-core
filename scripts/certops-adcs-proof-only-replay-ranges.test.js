"use strict";

const assert = require("node:assert/strict");
const { createHash, generateKeyPairSync, sign } = require("node:crypto");
const test = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");
const { createStoreCollectorCheckpointRelay } = require("../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { openProofOnlyRunnerPorts } = require("../infra/certops-adcs/store-proof-only-runner-ports.cjs");
const { openProofOnlyReplayRanges, PROOF_ONLY_RANGE_SOURCES: sources, summarizeProofOnlyHostRequests,
  proofOnlyCoverageCode, proofOnlyForbiddenEffectsAbsent, verifyProofOnlyCaRange, verifyProofOnlyRangeMetadata,
  PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE, PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED,
  PROOF_ONLY_FORBIDDEN_OPERATION_OBSERVED, PROOF_ONLY_HOST_OPERATIONS } =
  require("../infra/certops-adcs/store-proof-only-replay-ranges.cjs");
const { readSignedReview } = require("../infra/certops-adcs/store-native-proof-review.cjs");

const json = value => Buffer.from(JSON.stringify(value));
const hash = value => createHash("sha256").update(value).digest("hex");
const hex = (n, size = 64) => n.toString(16).padStart(size, "0");
const pem = key => key.publicKey.export({ type: "spki", format: "pem" });
function signed(value, key) {
  const bytes = json(value);
  return { receiptBase64: bytes.toString("base64"), signatureBase64: sign(null, bytes, key.privateKey).toString("base64") };
}

function operationEffects(operations, bindingMutations = { disposition: "absent", count: 0 }) {
  const statement = names => {
    const count = operations.filter(item => names.includes(item.operation)).length;
    return { disposition: count === 0 ? "absent" : "observed", count };
  };
  return {
    caRetrievals: statement(["ca-retrieve"]),
    keyCreations: statement(["cng-create"]),
    certificateAccepts: statement(["store-accept"]),
    storeMutations: statement(["store-cleanup", "store-receipt"]),
    bindingMutations,
  };
}

function setup({ changedCursor, badReadback, caEvent, caEventAt = caEvent ? 2 : 0, invalidCaEvent, attest, fault,
  unknownEffects = [], unknownOperationAt } = {}) {
  const signal = AbortSignal.timeout(5000);
  const binding = { archiveSha256: hex(1), collectorSha256: hex(2), preparationSha256: hex(3),
    observationRunId: hex(4, 32), captureId: hex(5, 32), expiresUnixMs: Date.now() + 10000 };
  const host = { pid: 1, createdFileTime: hex(2, 16) };
  const custodyKey = generateKeyPairSync("ed25519");
  const reviewerKey = generateKeyPairSync("ed25519");
  const forgedKey = generateKeyPairSync("ed25519");
  const retained = new Map();
  const observedBySequence = new Map();
  const readers = Object.fromEntries(sources.map((source, index) => {
    const key = generateKeyPairSync("ed25519");
    const recordedCuts = new Map();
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
        const observation = observedBySequence.get(sequence) ?? {};
        recordedCuts.set(sequence, {
          observedAt: new Date().toISOString(),
          operation: unknownOperationAt === sequence ? "unknown" : (observation.operation ?? "health"),
        });
        return { bytes, review };
      },
      ...(attest && (fault !== "partial" || source === "ca" || source === "cng") && {
        async attestOperationWindow(draft) {
          const operations = draft.checkpoints.map((cut, cutIndex) => {
            const recorded = recordedCuts.get(cut.sequence);
            let observedAt = recorded.observedAt;
            if (fault === "outside" && cutIndex > 0 && cutIndex < draft.checkpoints.length - 1) {
              observedAt = new Date(Date.parse(draft.armedAt) - 1000).toISOString();
            } else if (fault === "outside-after" && cutIndex > 0 && cutIndex < draft.checkpoints.length - 1) {
              observedAt = new Date(Date.parse(draft.completedAt) + 1000).toISOString();
            } else if (fault === "opening-after" && cutIndex === 0) {
              observedAt = new Date(Date.parse(draft.armedAt) + 1000).toISOString();
            } else if (fault === "closing-before" && cutIndex === draft.checkpoints.length - 1) {
              observedAt = draft.armedAt;
            } else if (fault === "missing-timestamp" && cutIndex === 1) {
              observedAt = undefined;
            }
            const operation = fault === "disagree-operation" && source === "ca" && cutIndex === 1
              ? "health" : recorded.operation;
            return {
              sequence: cut.sequence, challenge: cut.challenge, retainedSha256: cut.retainedSha256,
              operation, ...(observedAt !== undefined && { observedAt }),
            };
          });
          const bindingStatement = fault === "binding-observed" || (fault === "disagree-effect" && source === "ca")
            ? { disposition: "observed", count: 1 } : { disposition: "absent", count: 0 };
          const effects = operationEffects(operations, bindingStatement);
          for (const name of unknownEffects) effects[name] = { disposition: "unknown", count: null };
          if (fault === "effect") effects.caRetrievals = { disposition: "absent", count: 0 };
          if (fault === "unknown-effect-count") effects.bindingMutations = { disposition: "unknown", count: 0 };
          if (fault === "omit-effect") delete effects.bindingMutations;
          return signed({
            schema: "certops-adcs-proof-only-operation-binding-v1", source,
            armedAt: draft.armedAt,
            completedAt: fault === "window" ? new Date(Date.parse(draft.completedAt) + 3600000).toISOString() : draft.completedAt,
            observationSha256: draft.observationSha256, replaySha256: draft.replaySha256, operations, effects,
          }, fault === "signature" && source === "ca" ? forgedKey : key);
        },
      }),
    }];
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
  const heartbeat = (sequence, operation = 0, { observedOperation } = {}) => {
    observedBySequence.set(sequence, {
      operation: observedOperation ?? PROOF_ONLY_HOST_OPERATIONS[operation] ?? "unknown",
    });
    return relay.respond({ type: "checkpoint", binding, host,
      challenge: hex(operation, 2) + hex(100 + sequence, 62) });
  };
  async function arm() {
    const opening = ranges.arm(host, signal);
    await heartbeat(1);
    await opening;
    await delay(5);
    return { scope: { captureId: binding.captureId }, armed: { host, armedAt: new Date().toISOString() },
      replay: { completedAt: new Date().toISOString() } };
  }
  return { ranges, retained, heartbeat, arm, host, signal, binding,
    caPublicKey: readers.ca.key, custodyPublicKey: pem(custodyKey), custodyKey };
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

test("treats unsigned aligned challenges as unobserved coverage, never as named operations or zero effects", async () => {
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
  assert.deepEqual(summary, {
    kind: "unobserved-operation-window",
    requests: {
      health: null, claim: null, native: null, "cng-create": null, "ca-submit": null, "ca-retrieve": null,
      "store-accept": null, "store-cleanup": null, "store-receipt": null,
    },
    unknownOperations: 6,
    operationCoverage: "incomplete",
    effects: {
      caRetrievals: { disposition: "unknown", count: null },
      keyCreations: { disposition: "unknown", count: null },
      certificateAccepts: { disposition: "unknown", count: null },
      storeMutations: { disposition: "unknown", count: null },
      bindingMutations: { disposition: "unknown", count: null },
    },
  });
  assert.equal(proofOnlyCoverageCode(measured, summary), "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
  assert.equal(proofOnlyForbiddenEffectsAbsent(summary), false);

  const disagree = structuredClone(measured);
  disagree.cng.checkpoints[1].challenge = hex(1);
  assert.throws(() => summarizeProofOnlyHostRequests(disagree), /different host challenges/);
  // Challenge prefixes are opaque host nonces after alignment; they do not name operations.
  const opaque = structuredClone(measured);
  for (const source of sources) opaque[source].checkpoints[1].challenge = "09" + "0".repeat(62);
  const opaqueSummary = summarizeProofOnlyHostRequests(opaque);
  assert.equal(opaqueSummary.kind, "unobserved-operation-window");
  assert.equal(opaqueSummary.requests["ca-retrieve"], null);
  assert.deepEqual(opaqueSummary.effects.caRetrievals, { disposition: "unknown", count: null });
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

async function captureAuthenticated(opts = {}) {
  const normalized = typeof opts === "string" ? { fault: opts } : opts;
  const opened = setup({ attest: true, ...normalized });
  const request = await opened.arm();
  await delay(5);
  await opened.heartbeat(2, normalized.prefix2 ?? 5, { observedOperation: normalized.op2 ?? "ca-retrieve" });
  await opened.heartbeat(3, normalized.prefix3 ?? 3, { observedOperation: normalized.op3 ?? "cng-create" });
  await delay(5);
  request.replay.completedAt = new Date().toISOString();
  await delay(5);
  const closing = opened.ranges.close(request, opened.signal);
  await delay(5);
  await opened.heartbeat(4);
  return { ...opened, request, measured: await closing };
}

test("authenticates coverage only when every source signs each operation into the replay window", async () => {
  const { ranges, request, measured, caPublicKey, custodyPublicKey } = await captureAuthenticated();
  assert.equal(measured.ca.replayCoverage, "proven");
  const options = { sourceKeys: ranges.sourcePublicKeys, armed: request.armed, replay: request.replay };
  const summary = summarizeProofOnlyHostRequests(measured, options);
  assert.deepEqual(summary, {
    kind: "source-signed-operation-window",
    requests: { health: 2, claim: 0, native: 0, "cng-create": 1, "ca-submit": 0, "ca-retrieve": 1,
      "store-accept": 0, "store-cleanup": 0, "store-receipt": 0 },
    operationCoverage: "authenticated",
    effects: {
      caRetrievals: { disposition: "observed", count: 1 },
      keyCreations: { disposition: "observed", count: 1 },
      certificateAccepts: { disposition: "absent", count: 0 },
      storeMutations: { disposition: "absent", count: 0 },
      bindingMutations: { disposition: "absent", count: 0 },
    },
  });
  assert.equal(proofOnlyCoverageCode(measured, summary, options), PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED);
  assert.deepEqual(verifyProofOnlyCaRange(measured.ca, { caPublicKey, custodyPublicKey }), measured.ca.coverage);
  // Real unclamped timestamps are preserved for opening (< armedAt) and closing (> completedAt) cuts.
  const caPayload = readSignedReview({ ...measured.ca.operationBinding, publicKey: ranges.sourcePublicKeys.ca });
  assert.ok(Date.parse(caPayload.operations[0].observedAt) < Date.parse(request.armed.armedAt));
  assert.ok(Date.parse(caPayload.operations.at(-1).observedAt) > Date.parse(request.replay.completedAt));

  // Operation identity comes from actual retained observations, not challenge prefixes:
  // challenge prefix 05 (ca-retrieve) with observed operation "native" reports native, not ca-retrieve.
  const prefixIndependent = await captureAuthenticated({
    prefix2: 5, op2: "native", prefix3: 0, op3: "native",
  });
  const piOptions = {
    sourceKeys: prefixIndependent.ranges.sourcePublicKeys,
    armed: prefixIndependent.request.armed,
    replay: prefixIndependent.request.replay,
  };
  const piSummary = summarizeProofOnlyHostRequests(prefixIndependent.measured, piOptions);
  assert.equal(piSummary.operationCoverage, "authenticated");
  assert.equal(piSummary.requests.native, 2);
  assert.equal(piSummary.requests["ca-retrieve"], 0);
  assert.equal(proofOnlyForbiddenEffectsAbsent(piSummary), true);

  // Missing effect observations remain explicitly unknown/incomplete and fail closed.
  const missingEffect = await captureAuthenticated({
    prefix2: 2, op2: "native", prefix3: 2, op3: "native", unknownEffects: ["bindingMutations"],
  });
  const meOptions = {
    sourceKeys: missingEffect.ranges.sourcePublicKeys,
    armed: missingEffect.request.armed,
    replay: missingEffect.request.replay,
  };
  const meSummary = summarizeProofOnlyHostRequests(missingEffect.measured, meOptions);
  assert.equal(meSummary.operationCoverage, "incomplete");
  assert.deepEqual(meSummary.effects.bindingMutations, { disposition: "unknown", count: null });
  assert.equal(proofOnlyCoverageCode(missingEffect.measured, meSummary, meOptions), PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE);
  assert.equal(proofOnlyForbiddenEffectsAbsent(meSummary), false);

  // Unknown operation observations remain explicitly incomplete and fail closed.
  const unknownOp = await captureAuthenticated({
    prefix2: 2, op2: "native", prefix3: 2, op3: "native", unknownOperationAt: 2,
  });
  const uoOptions = {
    sourceKeys: unknownOp.ranges.sourcePublicKeys,
    armed: unknownOp.request.armed,
    replay: unknownOp.request.replay,
  };
  const uoSummary = summarizeProofOnlyHostRequests(unknownOp.measured, uoOptions);
  assert.equal(uoSummary.operationCoverage, "incomplete");
  assert.equal(uoSummary.unknownOperations, 1);
  assert.ok(uoSummary.requests.native >= 1);
  assert.equal(uoSummary.requests["ca-retrieve"], null);
  assert.equal(uoSummary.requests["cng-create"], null);
  assert.equal(proofOnlyCoverageCode(unknownOp.measured, uoSummary, uoOptions), PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE);
  assert.equal(proofOnlyForbiddenEffectsAbsent(uoSummary), false);

  const observed = await captureAuthenticated("binding-observed");
  const observedOptions = { sourceKeys: observed.ranges.sourcePublicKeys, armed: observed.request.armed, replay: observed.request.replay };
  const observedSummary = summarizeProofOnlyHostRequests(observed.measured, observedOptions);
  assert.deepEqual(observedSummary.effects.bindingMutations, { disposition: "observed", count: 1 });
  assert.equal(proofOnlyCoverageCode(observed.measured, observedSummary, observedOptions), PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED);

  const unsigned = structuredClone(measured);
  for (const source of sources) {
    delete unsigned[source].operationBinding;
    unsigned[source].replayCoverage = "unproven";
    for (const cut of unsigned[source].checkpoints) delete cut.cutReview;
  }
  unsigned.ca.coverage = { ...unsigned.ca.coverage, requestEvents: 0, retrievalActivity: "not-captured",
    requestActivity: "not-observed-in-retained-cuts" };
  unsigned.cng.coverage = { ...unsigned.cng.coverage, keyCreations: 0 };
  const prefixSummary = summarizeProofOnlyHostRequests(unsigned);
  assert.equal(prefixSummary.operationCoverage, "incomplete");
  assert.equal(prefixSummary.kind, "unobserved-operation-window");
  assert.equal(prefixSummary.unknownOperations, measured.ca.checkpoints.length);
  assert.equal(prefixSummary.requests["ca-retrieve"], null);
  assert.deepEqual(prefixSummary.effects.caRetrievals, { disposition: "unknown", count: null });
  assert.equal(proofOnlyCoverageCode(unsigned, prefixSummary), "CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE");
  assert.equal(proofOnlyForbiddenEffectsAbsent(prefixSummary), false);
  const shifted = { ...options, replay: { ...request.replay, completedAt: new Date(Date.parse(request.replay.completedAt) + 1000).toISOString() } };
  assert.throws(() => proofOnlyCoverageCode(measured, summary, shifted), /not authenticated to the replay window/);
  const forged = structuredClone(measured);
  forged.ca.operationBinding.signatureBase64 = measured.cng.operationBinding.signatureBase64;
  assert.throws(() => proofOnlyCoverageCode(forged, summary, options), /Untrusted Store review receipt/);
});

for (const [fault, message] of [
  ["signature", /Untrusted Store review receipt/],
  ["window", /not authenticated to the replay window/],
  ["outside", /outside the replay window/],
  ["outside-after", /outside the replay window/],
  ["opening-after", /did not bracket the replay start/],
  ["closing-before", /did not bracket the replay end/],
  ["missing-timestamp", /observedAt/],
  ["effect", /contradicts the signed operations/],
  ["unknown-effect-count", /must not carry a numeric count/],
  ["disagree-operation", /sources disagree on a signed operation/],
  ["disagree-effect", /sources disagree on forbidden effects/],
  ["partial", /operation binding is missing for a source/],
  ["omit-effect", /forbidden effect is not authenticated/],
]) {
  test(`refuses a proof-only operation binding that is ${fault}`, async () => {
    const opened = setup({ attest: true, fault });
    const request = await opened.arm();
    await delay(5);
    await opened.heartbeat(2, 5, { observedOperation: "ca-retrieve" });
    await delay(5);
    request.replay.completedAt = new Date().toISOString();
    await delay(5);
    const closing = assert.rejects(opened.ranges.close(request, opened.signal), message);
    await delay(5);
    await opened.heartbeat(3);
    await closing;
  });
}

test("the runner accepts a source-signed window without forbidden effects and refuses observed forbidden operations, incomplete effects, or forged signatures", async () => {
  async function run({ tamper = false, operation = 2, observedOperation, unknownEffects = [] } = {}) {
    const opened = setup({ attest: true, unknownEffects });
    const opening = opened.ranges.arm(opened.host, opened.signal);
    await opened.heartbeat(1);
    await opening;
    await delay(5);
    const native = generateKeyPairSync("ed25519");
    const approval = generateKeyPairSync("ed25519");
    const drainage = generateKeyPairSync("ed25519");
    const approvalBytes = Buffer.from("approved proof-only window");
    const scope = {
      approvalSha256: hash(approvalBytes),
      preparationSha256: opened.binding.preparationSha256,
      candidateArchiveSha256: opened.binding.archiveSha256,
      observationRunId: opened.binding.observationRunId,
      captureId: opened.binding.captureId,
    };
    const records = new Map();
    const storeId = hash(opened.custodyKey.publicKey.export({ type: "spki", format: "der" }));
    function retain(body) {
      const bytes = Buffer.from(body);
      const contentSha256 = hash(bytes);
      const receiptId = hash(json({ storeId, contentSha256 }));
      records.set(receiptId, bytes);
      return { receiptId, contentSha256 };
    }
    const httpRead = { ok: true, platform: "win32", bindings: [{ ipPort: "127.0.0.1:443", keyedBy: "ipport",
      thumbprint: "ab".repeat(20), storeName: "My", settings: { sslFlags: 1 } }] };
    const armedLink = { ...retain(json({ phase: "armed", read: httpRead })), campaign: scope };
    const completeLink = { ...retain(json({ phase: "complete", read: httpRead })), campaign: scope };
    const armedAt = new Date().toISOString();
    const armed = { host: opened.host, armedAt, binding: { collectorSha256: opened.binding.collectorSha256 },
      httpSysBindings: armedLink };
    const jobId = "dddddddd-dddd-dddd-dddd-dddddddddddd";
    await delay(5);
    await opened.heartbeat(2, operation, { observedOperation });
    await delay(5);
    const replay = { jobId, completedAt: new Date().toISOString() };
    await delay(5);
    const closing = opened.ranges.close({ scope, armed, replay }, opened.signal);
    await delay(5);
    await opened.heartbeat(3);
    const measured = await closing;
    if (tamper) measured.ca.operationBinding.signatureBase64 = measured.cng.operationBinding.signatureBase64;
    const rangeReceiptIds = {};
    const rangeSha256 = {};
    for (const source of sources) {
      const retained = retain(json(measured[source]));
      rangeReceiptIds[source] = retained.receiptId;
      rangeSha256[source] = retained.contentSha256;
    }
    const armedReceipt = retain(json(signed(armed, native)));
    const options = { sourceKeys: opened.ranges.sourcePublicKeys, armed, replay };
    const hostAdmission = tamper ? { kind: "source-signed-operation-window", operationCoverage: "authenticated",
      requests: {}, effects: {} } : summarizeProofOnlyHostRequests(measured, options);
    const code = tamper ? PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED : proofOnlyCoverageCode(measured, hostAdmission, options);
    const packet = {
      incomplete: signed({
        schema: "certops-adcs-proof-only-native-coverage-v2", scope,
        observationSha256: hash(json(armed)), replaySha256: hash(json(replay)),
        rangeReceiptIds, rangeSha256, code, hostAdmission,
        httpSysBindings: { armed: armedLink, complete: completeLink },
        sourcePublicKeys: opened.ranges.sourcePublicKeys,
      }, native),
      completed: signed({
        schema: "certops-adcs-proof-only-observation-v1", phase: "complete",
        httpSysBindings: { armed: armedLink, complete: completeLink },
      }, native),
    };
    const workspaceId = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
    const memberVmId = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    const ports = openProofOnlyRunnerPorts({
      roleDirectory: "proof-only-role", lifetime: opened.signal, observationCustodyPublicKey: opened.custodyPublicKey,
      ingress: {
        nativePublicKey: pem(native), approvalPublicKey: pem(approval),
        approval: { receiptBase64: approvalBytes.toString("base64") },
        prepared: { preparationDigest: scope.preparationSha256, memberVmId, expiresAt: new Date(opened.binding.expiresUnixMs).toISOString() },
        replay: { candidateArchiveSha256: scope.candidateArchiveSha256, workspaceId },
        claimFence: { observationCustodySpkiSha256: storeId },
      },
      drainage: { publicKey: pem(drainage), trace: { observationRunId: scope.observationRunId }, captureId: scope.captureId },
      caExport: {
        publicKey: opened.caPublicKey, binding: opened.binding, auditBinding: { lifetimeId: "f".repeat(32) },
        campaign: { manifestSha256: hex(1), caCertificateSha256: hex(2), caVmId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
          subject: "certops-adcs-0123456789abcdef-store.example.test", notBeforeUnixMs: opened.binding.expiresUnixMs - 60000,
          expiresUnixMs: opened.binding.expiresUnixMs },
      },
      async roleRequest({ socketPath, path, input }) {
        if (socketPath.endsWith("/witness.sock") || socketPath.endsWith("\\witness.sock")) {
          if (path === "/arm") return { armedReceiptId: armedReceipt.receiptId };
          return packet;
        }
        const body = records.get(input.receiptId);
        const signature = sign(null, json({ receiptId: input.receiptId, storeId, nonce: input.nonce,
          contentSha256: hash(body) }), opened.custodyKey.privateKey);
        return { bytes: body.toString("base64"), signature: signature.toString("base64") };
      },
    });
    return ports.withOriginalObserver({
      candidateArchiveSha256: scope.candidateArchiveSha256, workspaceId, memberVmId, challenge: "a".repeat(32),
    }, ({ waitForCompleteReceipt }) => waitForCompleteReceipt(jobId, replay), opened.signal);
  }
  const accepted = await run({ operation: 2 });
  assert.equal(accepted.code, PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED);
  assert.equal(accepted.forbiddenEffectsAbsent, true);
  assert.equal(accepted.hostAdmission.operationCoverage, "authenticated");
  assert.equal(accepted.hostAdmission.requests.native, 1);
  assert.equal(proofOnlyForbiddenEffectsAbsent(accepted.hostAdmission), true);
  assert.deepEqual(accepted.hostAdmission.effects.bindingMutations, { disposition: "absent", count: 0 });
  assert.deepEqual(accepted.hostAdmission.effects.caRetrievals, { disposition: "absent", count: 0 });
  // Challenge prefix 00 (health) does not hide an observed forbidden ca-retrieve operation.
  await assert.rejects(run({ operation: 0, observedOperation: "ca-retrieve" }), error => {
    assert.equal(error.code, PROOF_ONLY_FORBIDDEN_OPERATION_OBSERVED);
    assert.equal(error.hostAdmission.operationCoverage, "authenticated");
    assert.equal(proofOnlyForbiddenEffectsAbsent(error.hostAdmission), false);
    assert.deepEqual(error.hostAdmission.effects.caRetrievals, { disposition: "observed", count: 1 });
    return true;
  });
  // Missing effect coverage stays incomplete and fails closed at the runner.
  await assert.rejects(run({ operation: 2, unknownEffects: ["bindingMutations"] }), error => {
    assert.equal(error.code, PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE);
    assert.equal(error.hostAdmission.operationCoverage, "incomplete");
    assert.deepEqual(error.hostAdmission.effects.bindingMutations, { disposition: "unknown", count: null });
    assert.equal(proofOnlyForbiddenEffectsAbsent(error.hostAdmission), false);
    return true;
  });
  await assert.rejects(run({ tamper: true }), /Untrusted Store review receipt/);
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
