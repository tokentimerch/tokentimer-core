"use strict";

const assert = require("node:assert/strict");
const {
  persistAgentJobEvidenceBatch: persistEvidence,
  _test: { metadataMapFromItem },
} = require("../../apps/api/services/certops/agentObservations");

const UUID = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const READ_ISSUED = `SELECT e.state, e.csr_spki_sha256, e.fingerprint_sha256, r.resulting_state
  FROM certops_acme_store_enrollments e
  JOIN certificate_jobs j ON j.workspace_id = e.workspace_id AND j.id = e.current_job_id
  LEFT JOIN certops_acme_store_receipts r ON r.workspace_id = e.workspace_id
    AND r.enrollment_id = e.id AND r.receipt_id = $6
  WHERE e.workspace_id = $1 AND e.agent_id = $2 AND e.id = $3 AND e.current_job_id = $4
    AND j.claimed_by_agent_id = $2 AND j.claim_id = $5
    AND e.request_sha256 = $7
    AND (convert_from(e.request_bytes, 'UTF8')::jsonb -> 'dnsNames') @> jsonb_build_array($8::text)`;

function scopeError() {
  const error = new Error("ACME issued observation is outside the owned campaign");
  error.code = "CERTOPS_AGENT_MESSAGE_INVALID";
  return error;
}

// Decorate the normal disposable controller's evidence route. The stock
// ingestion still verifies the credential, claim and sequence and commits the
// ACME receipt. Returning from onIssued allows the route to send its real ACK.
function createAcmeStoreIssuedCheckpoint({ fixture, readOnlyPool, observeCa, onIssued, windowMs }) {
  const { workspaceId, agentId, enrollmentId, jobId, claimId, requestSha256, dnsName, coverageId } = fixture;
  for (const id of [workspaceId, agentId, enrollmentId, jobId, claimId]) assert.match(id, UUID);
  assert.match(requestSha256, SHA256);
  assert.match(coverageId, /^[a-f0-9]{32}$/);
  assert.equal(typeof dnsName, "string");
  assert.ok(dnsName.length > 0);
  assert.equal(typeof readOnlyPool?.query, "function");
  assert.equal(typeof observeCa, "function");
  assert.equal(typeof onIssued, "function");
  assert.ok(Number.isSafeInteger(windowMs) && windowMs > 0 && windowMs <= 120_000);

  const controller = new AbortController();
  const { signal } = controller;
  const expired = new Promise((_, reject) => {
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
  // An operator can close an armed checkpoint before its first request.
  expired.catch(() => {});
  const timer = setTimeout(() => controller.abort(new Error("ACME issued observation window expired")), windowMs);
  let inFlight = false;
  let committedReceipt = null;

  function close() {
    clearTimeout(timer);
    controller.abort(new Error("ACME issued observation closed"));
  }

  function bounded(operation) {
    signal.throwIfAborted();
    return Promise.race([expired, operation()]);
  }

  async function readReceipt(receiptId) {
    const result = await bounded(() => readOnlyPool.query({
      text: READ_ISSUED,
      values: [workspaceId, agentId, enrollmentId, jobId, claimId, receiptId, requestSha256, dnsName],
      query_timeout: Math.min(windowMs, 5_000),
    }));
    assert.equal(result.rows.length, 1, "The owned ACME job and frozen request must still match");
    return result.rows[0];
  }

  return {
    async persistAgentJobEvidenceBatch(input) {
      const issued = input.evidenceItems.map(item => ({ item, metadata: metadataMapFromItem(item) }))
        .find(({ metadata }) => metadata.step === "acme-store-receipt" && metadata.state === "issued");
      if (!issued) return persistEvidence(input);

      const { item, metadata } = issued;
      if (input.evidenceItems.length !== 1 || input.agent.workspaceId !== workspaceId || input.agent.id !== agentId ||
          input.jobId !== jobId || input.claimId !== claimId || metadata.enrollmentId !== enrollmentId ||
          metadata.requestSha256 !== requestSha256 || item.eventType !== "validation.passed" ||
          !UUID.test(metadata.receiptId) || !SHA256.test(item.fingerprintSha256) ||
          !SHA256.test(metadata.csrSpkiSha256) || metadata.leafSpkiSha256 !== metadata.csrSpkiSha256) {
        throw scopeError();
      }
      if (inFlight) throw new Error("ACME issued observation is already pending");
      if (committedReceipt) {
        if (metadata.receiptId !== committedReceipt.receiptId || item.evidenceId !== committedReceipt.evidenceId ||
            item.fingerprintSha256 !== committedReceipt.fingerprintSha256 ||
            metadata.csrSpkiSha256 !== committedReceipt.csrSpkiSha256) throw scopeError();
        return persistEvidence(input);
      }
      signal.throwIfAborted();
      inFlight = true;
      try {
        const before = await readReceipt(metadata.receiptId);
        assert.equal(before.state, "submitting");
        assert.equal(before.resulting_state, null, "An already committed receipt cannot arm the checkpoint");
        assert.equal(before.csr_spki_sha256, metadata.csrSpkiSha256);
        signal.throwIfAborted();

        const result = await persistEvidence(input);
        assert.equal(result.ok, true);
        assert.equal(result.evidenceCount, 1);
        assert.equal(result.duplicate, undefined);

        const committed = await readReceipt(metadata.receiptId);
        assert.equal(committed.state, "issued");
        assert.equal(committed.resulting_state, "issued");
        assert.equal(committed.csr_spki_sha256, metadata.csrSpkiSha256);
        assert.equal(committed.fingerprint_sha256, item.fingerprintSha256);
        committedReceipt = {
          receiptId: metadata.receiptId,
          evidenceId: item.evidenceId,
          fingerprintSha256: item.fingerprintSha256,
          csrSpkiSha256: metadata.csrSpkiSha256,
        };

        const ca = await bounded(() => observeCa({ dnsName, signal }));
        assert.ok(["independent-ca", "isolated-ca-proxy"].includes(ca.source));
        assert.equal(ca.coverageId, coverageId);
        assert.equal(ca.coverageComplete, true);
        assert.equal(ca.dnsName, dnsName);
        assert.equal(ca.ordersForDns, 1);
        assert.equal(ca.finalizedOrdersForDns, 1);
        assert.match(ca.orderId, SHA256);
        assert.equal(ca.fingerprintSha256, item.fingerprintSha256);

        await bounded(() => onIssued(Object.freeze({
          coverageId, dnsName, workspaceId, agentId, enrollmentId, jobId, claimId,
          receiptId: metadata.receiptId,
          orderId: ca.orderId,
          fingerprintSha256: item.fingerprintSha256,
          csrSpkiSha256: metadata.csrSpkiSha256,
        }), signal));
        signal.throwIfAborted();
        clearTimeout(timer);
        return result;
      } catch (error) {
        if (committedReceipt) close();
        throw error;
      } finally {
        inFlight = false;
      }
    },
    close,
  };
}

module.exports = { createAcmeStoreIssuedCheckpoint };
