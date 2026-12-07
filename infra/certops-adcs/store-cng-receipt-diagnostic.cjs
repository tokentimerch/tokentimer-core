"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");

const LIMIT = 512;
const MAX_DIAGNOSTIC_BYTES = 96 * 1024;
const DIAGNOSTIC_ROUTE = "/v1/store-calibration/cng-failure";
const SCHEMA = "store-cng-receipt-diagnostic-v1";
const ID = /^[a-f0-9]{32}$/;
const SHA = /^[a-f0-9]{64}$/;
const RECORD_ID = /^[1-9][0-9]{0,19}$/;
const FAILURE_PHASES = new Set([
  "pre-admission", "github-receiver", "controller-tls", "media", "issuance", "ca-reader",
  "audit-readers", "etw", "checkpoint-relay", "installation", "drainage", "cleanup",
]);
const isFailurePhase = phase => FAILURE_PHASES.has(phase);
const STEPS = new Set([
  "delivery-validated", "write-start", "write-verified", "reopen-start", "reopen-verified",
  "ack-issued", "ack-pipe-written", "ack-pipe-error", "reader-next-delivery", "reader-startup-reply",
  "flush-failed", "readback-failed", "retention-window", "retention-cancelled",
  "post-start", "tls-ready", "request-finished", "response-headers", "response-refused",
  "response-decoded", "response-proof-verified", "post-failed", "post-window", "post-cancelled",
  "request-envelope-validated", "store-reply-validated", "response-sign-start", "response-signed",
  "response-end", "response-finished", "response-closed", "server-failed", "server-window", "server-cancelled",
  "file-open", "file-opened", "file-written", "file-sync-start", "file-synced", "file-closed",
  "directory-open", "directory-opened", "directory-sync-start", "directory-synced", "directory-closed",
  "durable", "reopen-file-open", "reopen-file-opened", "reopen-file-read", "reopen-file-closed",
  "reopen-sign-start", "reopen-signed",
]);

function createCngReceiptDiagnostic(side, runId) {
  if ((side !== "member" && side !== "controller") || typeof runId !== "string" || !ID.test(runId)) return;
  const start = process.hrtime.bigint();
  const rows = new Array(LIMIT);
  let count = 0;
  function track(kind, hash, sequence, recordId) {
    if ((kind !== "write" && kind !== "reopen") || typeof hash !== "string" || !SHA.test(hash)) return;
    if (sequence !== undefined && (!Number.isSafeInteger(sequence) || sequence <= 0)) return;
    const id = createHash("sha256").update(`store-cng-diagnostic-v1:${runId}:${kind}:${hash}`).digest("hex").slice(0, 32);
    return step => {
      if (!STEPS.has(step)) return;
      const row = { us: Number((process.hrtime.bigint() - start) / 1000n), kind, id, step };
      if (sequence !== undefined) row.sequence = sequence;
      if (typeof recordId === "string" && RECORD_ID.test(recordId)) row.recordId = recordId;
      rows[count++ % LIMIT] = row;
    };
  }
  return Object.freeze({ track, snapshot() {
    const dropped = Math.max(0, count - LIMIT);
    const events = Array.from({ length: count - dropped }, (_, index) => rows[(index + dropped) % LIMIT]);
    return { schema: SCHEMA, side, dropped, events };
  } });
}

function validateFailureDiagnostic(value, side) {
  assert.deepEqual(Object.keys(value).sort(), ["dropped", "events", "phase", "schema", "side"]);
  assert.equal(value.schema, SCHEMA);
  assert.equal(value.side, side);
  assert.ok(isFailurePhase(value.phase) || (side === "controller" && value.phase === "unavailable"));
  assert.ok(Array.isArray(value.events) && value.events.length <= LIMIT);
  assert.ok(Number.isSafeInteger(value.dropped) && value.dropped >= 0 &&
    (value.dropped === 0 || value.events.length === LIMIT));
  let elapsed = 0;
  for (const event of value.events) {
    const fields = ["id", "kind", "step", "us"];
    if (Object.hasOwn(event, "sequence")) {
      fields.push("sequence");
      assert.ok(Number.isSafeInteger(event.sequence) && event.sequence > 0);
    }
    if (Object.hasOwn(event, "recordId")) {
      fields.push("recordId");
      assert.ok(typeof event.recordId === "string" && RECORD_ID.test(event.recordId));
    }
    assert.deepEqual(Object.keys(event).sort(), fields.sort());
    assert.ok(Number.isSafeInteger(event.us) && event.us >= elapsed);
    assert.ok(event.kind === "write" || event.kind === "reopen");
    assert.ok(typeof event.id === "string" && ID.test(event.id));
    assert.ok(STEPS.has(event.step));
    elapsed = event.us;
  }
}

module.exports = { DIAGNOSTIC_ROUTE, MAX_DIAGNOSTIC_BYTES, createCngReceiptDiagnostic, isFailurePhase, validateFailureDiagnostic };
