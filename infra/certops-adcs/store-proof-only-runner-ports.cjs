"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { request } = require("node:http");
const { readReviewKey } = require("./store-native-proof-review.cjs");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { openStoreCaProductExportCapture } = require("./store-controlled-ca-recovery-port.cjs");
const { proofOnlyFenceSha256 } = require("./store-proof-only-admission-fence.cjs");

const SHA = /^[a-f0-9]{64}$/;
const NATIVE_LIMIT = 400 * 1024;
const DRAIN_LIMIT = 4 * 1024 * 1024;
const SOURCES = ["ca", "cng", "etw", "security", "store", "transport"];
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const spki = key => sha(key.export({ type: "spki", format: "der" }));
const wireLimit = size => Math.ceil(size / 3) * 4 + 2048;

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
  caExport, lifetime }) {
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
  const witness = rolePort(roleDirectory + "/witness.sock", scope, lifetime);
  const custody = rolePort(roleDirectory + "/observation.sock", scope, lifetime);
  const drainageCustody = rolePort(roleDirectory + "/drainage.sock", scope, lifetime);
  const ca = rolePort(roleDirectory + "/ca.sock", scope, lifetime);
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
        fields(completed, ["envelopeReceiptId", "sourceReceiptIds"]);
        fields(completed.sourceReceiptIds, SOURCES);
        for (const id of [completed.envelopeReceiptId, ...Object.values(completed.sourceReceiptIds)]) assert.match(id, SHA);
        return completed;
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

module.exports = { jsonRequest, openProofOnlyRunnerPorts };
