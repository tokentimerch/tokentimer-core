"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");
const { request } = require("node:http");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { openStoreCaProductExportCapture } = require("./store-controlled-ca-recovery-port.cjs");
const { proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");
const { PROOF_ONLY_RANGE_SOURCES, summarizeProofOnlyHostRequests, proofOnlyCoverageCode, proofOnlyForbiddenEffectsAbsent,
  verifyProofOnlyCaRange, verifyProofOnlyRangeMetadata, PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED,
  PROOF_ONLY_FORBIDDEN_OPERATION_OBSERVED } =
  require("./store-proof-only-replay-ranges.cjs");
const { verifyRetainedNativeBytes } = require("../../tests/e2e/helpers/certops-adcs-store-ca-exports");

const SHA = /^[a-f0-9]{64}$/;
const NATIVE_LIMIT = 400 * 1024;
const DRAIN_LIMIT = 4 * 1024 * 1024;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = key => sha(key.export({ type: "spki", format: "der" }));
const wireLimit = size => Math.ceil(size / 3) * 4 + 2048;
const parse = bytes => JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));

class ProofOnlyCoverageError extends Error {
  constructor(code, rangeReceiptIds, hostAdmission) {
    super(code);
    this.code = code;
    this.rangeReceiptIds = rangeReceiptIds;
    this.hostAdmission = hostAdmission;
  }
}

function fields(value, names) {
  assert.deepEqual(Object.keys(value).sort(), names);
}

function decode(value, limit) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(limit / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= limit && bytes.toString("base64") === value);
  return bytes;
}

async function jsonRequest(send, options, input, limit) {
  const { signal, headers, ...route } = options;
  signal.throwIfAborted();
  const body = Buffer.from(JSON.stringify(input));
  return new Promise((resolve, reject) => {
    const outgoing = send({ ...route, signal, agent: false, headers: { ...headers,
      "content-type": "application/json", "content-length": body.length,
    } }, async response => {
      try {
        assert.match(response.headers["content-type"] ?? "", /^application\/json(?:;|$)/i);
        let size = 0;
        const chunks = [];
        for await (const chunk of response) {
          size += chunk.length;
          assert.ok(size <= limit, "Proof-only response is oversized");
          chunks.push(chunk);
        }
        signal.throwIfAborted();
        const body = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, size)));
        resolve({ status: response.statusCode, body });
      } catch (error) {
        response.destroy();
        reject(error);
      }
    });
    outgoing.once("error", reject);
    outgoing.end(body);
  });
}

function rolePort(socketPath, scope, lifetime) {
  return async (path, input, signal, limit = 16384) => {
    const { status, body } = await jsonRequest(request, { socketPath, path, method: "POST",
      signal: AbortSignal.any([signal, lifetime, AbortSignal.timeout(28000)]) }, { scope, input }, limit);
    assert.equal(status, 200, "Original proof-only role refused " + path);
    return body;
  };
}

function openProofOnlyRunnerPorts({ roleDirectory, ingress, drainage, observationCustodyPublicKey,
  caExport, lifetime, roleRequest }) {
  const nativeKey = readReviewKey(ingress.nativePublicKey);
  const approvalKey = readReviewKey(ingress.approvalPublicKey);
  const observationKey = readReviewKey(observationCustodyPublicKey);
  const drainageKey = readReviewKey(drainage.publicKey);
  const caKey = readReviewKey(caExport.publicKey);
  const keys = [nativeKey, approvalKey, observationKey, drainageKey, caKey];
  assert.equal(new Set(keys.map(spki)).size, keys.length, "Proof-only review, observation, CA and drainage authorities must be distinct");
  const storeId = spki(observationKey);
  assert.equal(storeId, ingress.claimFence.observationCustodySpkiSha256);
  const scope = Object.freeze({
    approvalSha256: sha(decode(ingress.approval.receiptBase64, 8192)),
    preparationSha256: ingress.prepared.preparationDigest,
    candidateArchiveSha256: ingress.replay.candidateArchiveSha256,
    observationRunId: drainage.trace.observationRunId,
    captureId: drainage.captureId,
  });
  const caBinding = normalizeBinding(caExport.binding);
  assert.deepEqual([caBinding.preparationSha256, caBinding.archiveSha256, caBinding.observationRunId, caBinding.captureId],
    [scope.preparationSha256, scope.candidateArchiveSha256, scope.observationRunId, scope.captureId],
    "Original CA and proof-only witness bind different runs");
  const post = roleRequest
    ? (socketPath, boundScope) => (path, input, signal) => roleRequest({
      socketPath, path, scope: boundScope, input, signal,
    })
    : (socketPath, boundScope, boundLifetime) => rolePort(socketPath, boundScope, boundLifetime);
  const witness = post(roleDirectory + "/witness.sock", scope, lifetime);
  const custody = post(roleDirectory + "/observation.sock", scope, lifetime);
  const drainageCustody = post(roleDirectory + "/drainage.sock", scope, lifetime);
  const ca = post(roleDirectory + "/ca.sock", scope, lifetime);
  function readBack(post, path, input, maxBytes, signal) {
    assert.match(input.receiptId, SHA);
    return post(path, input, signal, wireLimit(maxBytes)).then(reply => {
      fields(reply, ["bytes", "signature"]);
      const signature = decode(reply.signature, 64);
      assert.equal(signature.length, 64);
      return { bytes: decode(reply.bytes, maxBytes), signature };
    });
  }
  const nativeRetention = Object.freeze({
    publicKey: observationKey,
    readBack({ receiptId, nonce, maxBytes, signal }) {
      assert.match(nonce, SHA);
      assert.ok(Number.isInteger(maxBytes) && maxBytes > 0 && maxBytes <= NATIVE_LIMIT);
      return readBack(custody, "/reopen", { receiptId, nonce, maxBytes }, maxBytes, signal);
    },
    async writeAndFlush({ bytes, contentSha256, signal }) {
      assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= NATIVE_LIMIT);
      assert.equal(sha(bytes), contentSha256);
      return custody("/retain-ca-export", { bytes: bytes.toString("base64"), contentSha256 }, signal);
    },
  });

  async function rejectIncomplete(packet, armedReceiptId, replay, signal) {
    assert.deepEqual(Object.keys(packet).sort(), packet.completed ? ["completed", "incomplete"] : ["incomplete"]);
    const partial = readSignedReview({ ...packet.incomplete, publicKey: ingress.nativePublicKey });
    const { code, observationSha256, rangeReceiptIds, rangeSha256, hostAdmission, httpSysBindings } = partial;
    const positive = code === PROOF_ONLY_OPERATION_CAPTURE_AUTHENTICATED;
    assert.ok(positive || ["CERTOPS_PROOF_ONLY_OPERATION_CAPTURE_INCOMPLETE",
      "CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE"].includes(code));
    const sources = code === "CERTOPS_PROOF_ONLY_NATIVE_RANGE_UNAVAILABLE" ? [] : PROOF_ONLY_RANGE_SOURCES;
    fields(rangeReceiptIds, sources);
    fields(rangeSha256, sources);
    function httpSysLink(link) {
      fields(link, ["campaign", "contentSha256", "receiptId"]);
      assert.match(link.receiptId, SHA);
      assert.match(link.contentSha256, SHA);
      assert.deepEqual(link.campaign, scope);
    }
    httpSysLink(httpSysBindings?.armed);
    httpSysLink(httpSysBindings?.complete);
    assert.equal(new Set([armedReceiptId, ...Object.values(rangeReceiptIds),
      httpSysBindings.armed.receiptId, httpSysBindings.complete.receiptId]).size, sources.length + 3);
    async function reopen(receiptId, maxBytes) {
      const nonce = randomBytes(32).toString("hex");
      const record = await nativeRetention.readBack({ receiptId, nonce, maxBytes, signal });
      const readback = { ...record, receiptId, nonce };
      verifyRetainedNativeBytes(readback, { storeId, publicKey: observationKey });
      return readback;
    }
    const armedReadback = await reopen(armedReceiptId, 8192);
    const armed = readSignedReview({ ...parse(armedReadback.bytes), publicKey: ingress.nativePublicKey });
    assert.equal(sha(JSON.stringify(armed)), observationSha256);
    const hasSourceKeys = Object.hasOwn(partial, "sourcePublicKeys");
    if (positive || hasSourceKeys) {
      fields(partial.sourcePublicKeys, PROOF_ONLY_RANGE_SOURCES);
      assert.ok(readReviewKey(partial.sourcePublicKeys.ca).equals(caKey),
        "Proof-only CA operation binding is not signed by the approved CA reader");
    }
    assert.deepEqual(partial, { schema: "certops-adcs-proof-only-native-coverage-v2", scope, observationSha256,
      replaySha256: sha(JSON.stringify(replay)), rangeReceiptIds, rangeSha256, code, hostAdmission,
      httpSysBindings: { armed: armed.httpSysBindings, complete: httpSysBindings.complete },
      ...(hasSourceKeys && { sourcePublicKeys: partial.sourcePublicKeys }) });
    const httpSysReadbacks = { storeId, publicKey: observationKey };
    for (const phase of ["armed", "complete"]) {
      const link = phase === "armed" ? armed.httpSysBindings : httpSysBindings.complete;
      const readback = await reopen(link.receiptId, NATIVE_LIMIT);
      assert.equal(sha(readback.bytes), link.contentSha256, "Retained HTTP.sys bytes do not match the signed link");
      const retained = parse(readback.bytes);
      assert.equal(retained.phase, phase, "Retained HTTP.sys snapshot is from another phase");
      httpSysReadbacks[phase] = readback;
    }
    const ranges = Object.fromEntries(await Promise.all(sources.map(async source => {
      const readback = await reopen(rangeReceiptIds[source], NATIVE_LIMIT);
      const bytes = readback.bytes;
      assert.equal(sha(bytes), rangeSha256[source], "Off-host proof-only range manifest changed");
      const range = parse(bytes);
      verifyProofOnlyRangeMetadata(range, source);
      assert.deepEqual(range.scope, scope);
      assert.deepEqual(range.host, armed.host);
      assert.equal(range.observationSha256, observationSha256);
      assert.equal(range.replaySha256, partial.replaySha256);
      assert.deepEqual(normalizeBinding(range.binding), normalizeBinding({
        archiveSha256: scope.candidateArchiveSha256, collectorSha256: armed.binding.collectorSha256,
        preparationSha256: scope.preparationSha256, observationRunId: scope.observationRunId,
        captureId: scope.captureId, expiresUnixMs: Date.parse(ingress.prepared.expiresAt),
      }));
      return [source, range];
    })));
    const coverageOptions = hasSourceKeys ? { sourceKeys: partial.sourcePublicKeys, armed, replay } : undefined;
    if (!sources.length) {
      assert.equal(positive, false, "Authenticated coverage requires the retained source ranges");
      assert.equal(hostAdmission, null);
    } else {
      verifyProofOnlyCaRange(ranges.ca, { caPublicKey: caExport.publicKey, custodyPublicKey: observationCustodyPublicKey });
      const observed = summarizeProofOnlyHostRequests(ranges, coverageOptions);
      assert.deepEqual(hostAdmission, observed, "Retained host admission coverage differs from the signed summary");
      assert.equal(code, proofOnlyCoverageCode(ranges, observed, coverageOptions));
    }
    if (positive) {
      let completed;
      if (packet.completed) {
        const observed = readSignedReview({ ...packet.completed, publicKey: ingress.nativePublicKey });
        assert.equal(observed.schema, "certops-adcs-proof-only-observation-v1");
        assert.equal(observed.phase, "complete");
        assert.deepEqual(observed.httpSysBindings, {
          armed: armed.httpSysBindings, complete: httpSysBindings.complete,
        });
        completed = packet.completed;
      }
      // Authenticated coverage proves what ran; qualification still refuses if
      // any forbidden operation was observed inside the replay window.
      if (!proofOnlyForbiddenEffectsAbsent(hostAdmission)) {
        const failure = new ProofOnlyCoverageError(PROOF_ONLY_FORBIDDEN_OPERATION_OBSERVED, rangeReceiptIds, hostAdmission);
        failure.coverage = packet.incomplete;
        failure.httpSysReadbacks = httpSysReadbacks;
        if (completed) failure.completed = completed;
        throw failure;
      }
      // HTTP.sys snapshots stay attached for the caller. They are not the coverage proof.
      return { code, forbiddenEffectsAbsent: true, coverage: packet.incomplete, completed, hostAdmission, rangeReceiptIds, httpSysReadbacks };
    }
    // An incomplete range code stays a refusal. Keep both signed envelopes reachable.
    const failure = new ProofOnlyCoverageError(code, rangeReceiptIds, hostAdmission);
    failure.coverage = packet.incomplete;
    failure.httpSysReadbacks = httpSysReadbacks;
    if (packet.completed) {
      const observed = readSignedReview({ ...packet.completed, publicKey: ingress.nativePublicKey });
      assert.equal(observed.schema, "certops-adcs-proof-only-observation-v1");
      assert.equal(observed.phase, "complete");
      assert.deepEqual(observed.httpSysBindings, {
        armed: armed.httpSysBindings, complete: httpSysBindings.complete,
      });
      failure.completed = packet.completed;
    }
    throw failure;
  }

  let observerStarted = false, completionStarted = false, drainStarted = false;
  return Object.freeze({
    nativeRetention,
    caRetention: { publicKey: observationKey, storeId, retention: nativeRetention },
    captureOriginal: openStoreCaProductExportCapture({ binding: caBinding, campaign: caExport.campaign,
      lifetimeId: caExport.auditBinding.lifetimeId, signal: lifetime, scenario: "recover-issued",
      async exchange(frame, { signal }) {
        const reply = await ca("/exchange", { frame }, signal, 65536);
        fields(reply, ["frame"]);
        return reply.frame;
      },
    }),
    originalDrainage: {
      trace: drainage.trace, captureId: drainage.captureId, host: drainage.host, worker: drainage.worker,
      retention: { publicKey: drainage.publicKey,
        readBack(receiptId, { signal }) {
          return readBack(drainageCustody, "/reopen", { receiptId }, DRAIN_LIMIT, signal);
        },
      },
    },
    async withOriginalObserver(binding, perform, signal) {
      assert.ok(!observerStarted && !drainStarted, "Original proof-only witness is single-use");
      observerStarted = true;
      assert.equal(binding.candidateArchiveSha256, scope.candidateArchiveSha256);
      assert.equal(binding.workspaceId, ingress.replay.workspaceId);
      assert.equal(binding.memberVmId, ingress.prepared.memberVmId);
      const armed = await witness("/arm", binding, signal);
      fields(armed, ["armedReceiptId"]);
      assert.match(armed.armedReceiptId, SHA);
      return perform({ ...armed, async waitForCompleteReceipt(jobId, replay) {
        assert.ok(!completionStarted && !drainStarted, "Original proof-only completion is single-use");
        completionStarted = true;
        assert.equal(replay.jobId, jobId);
        const completed = await witness("/complete", { challenge: binding.challenge, jobId, replay }, signal);
        return rejectIncomplete(completed, armed.armedReceiptId, replay, signal);
      } });
    },
    async drainOriginal(challenge, signal) {
      assert.ok(!drainStarted, "Original proof-only service drainage is single-use");
      drainStarted = true;
      assert.equal(challenge.approvalSha256, scope.approvalSha256);
      const { fenceReceipt } = challenge;
      assert.equal(fenceReceipt.approvalSha256, scope.approvalSha256);
      assert.equal(fenceReceipt.nonce, challenge.nonce);
      assert.equal(fenceReceipt.workspaceId, ingress.replay.workspaceId);
      assert.equal(proofOnlyFenceSha256(fenceReceipt), challenge.claimFenceSha256);
      // Drain must work even if the witness never armed or the active run was cancelled.
      return witness("/drain", challenge, signal);
    },
  });
}

module.exports = { jsonRequest, openProofOnlyRunnerPorts, ProofOnlyCoverageError };
