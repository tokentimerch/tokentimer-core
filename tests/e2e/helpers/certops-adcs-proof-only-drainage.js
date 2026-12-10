"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { checkpointHost, beforeAbort } = require("../../../infra/certops-adcs/store-collector-checkpoint-relay.cjs");
const { readReviewKey } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");
const { bindOriginalStoreReadback, readVerifiedOriginalStoreDrainage } = require("./certops-adcs-store-process-drainage");

const SHA256 = /^[a-f0-9]{64}$/;
const FILETIME_EPOCH_MS = 11644473600000n;

function openOriginalProofDrainage({ trace, captureId, host, worker, retention }, { approvalPublicKey, nativePublicKey }) {
  assert.match(captureId, /^[a-f0-9]{32}$/);
  assert.equal(typeof retention?.readBack, "function", "Original off-host drainage readback required");
  const observationRunId = trace?.observationRunId;
  const binding = bindOriginalStoreReadback({ trace, observationRunId, publicKey: retention.publicKey });
  for (const key of [approvalPublicKey, nativePublicKey]) {
    assert.ok(!binding.key.equals(readReviewKey(key)), "Drainage requires a separate off-host signer");
  }
  host = checkpointHost(host);
  worker = checkpointHost(worker);
  assert.notEqual(host.pid, worker.pid);
  const serviceProcess = Object.freeze({ pid: host.pid,
    created: new Date(Number(BigInt("0x" + host.createdFileTime) / 10000n - FILETIME_EPOCH_MS)).toISOString() });
  const approvalBinding = Object.freeze({
    captureId, observationRunId, host, worker,
    traceSha256: createHash("sha256").update(JSON.stringify(binding.trace)).digest("hex"),
    custodySpkiSha256: createHash("sha256").update(binding.key.export({ type: "spki", format: "der" })).digest("hex"),
  });
  return Object.freeze({
    approvalBinding,
    verifyArmed(armed) {
      assert.equal(armed.observationRunId, observationRunId, "Proof-only observer armed another process trace");
      assert.deepEqual(checkpointHost(armed.host), host);
      assert.deepEqual(checkpointHost(armed.worker), worker);
    },
    async readQuiesced(quiesced, candidateArchiveSha256, signal) {
      const { processDrainageReceiptId, processDrainageSha256 } = quiesced;
      assert.match(processDrainageReceiptId, SHA256, "Original drainage custody handle required");
      const { bytes: raw, signature } = await beforeAbort(signal, () => retention.readBack(processDrainageReceiptId, { signal }));
      signal.throwIfAborted();
      const result = readVerifiedOriginalStoreDrainage({ ...binding, raw, signature, captureId, serviceProcess,
        candidateArchiveSha256, evidenceSha256: processDrainageSha256 });
      for (const [observed, expected] of [[result.host, host], [result.worker, worker]]) {
        const { exitedFileTime, ...identity } = observed;
        assert.deepEqual(identity, expected, "Drainage identifies a different proof-only process lifetime");
      }
      return result.sha256;
    },
  });
}

module.exports = { openOriginalProofDrainage };
