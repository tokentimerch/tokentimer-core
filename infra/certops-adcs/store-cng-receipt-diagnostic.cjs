"use strict";

const { createHash } = require("node:crypto");

const FLAG = "--cng-receipt-diagnostic";
const LIMIT = 512;
const ID = /^[a-f0-9]{32}$/;
const SHA = /^[a-f0-9]{64}$/;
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
      if (typeof recordId === "string" && /^[1-9][0-9]{0,19}$/.test(recordId)) row.recordId = recordId;
      rows[count++ % LIMIT] = row;
    };
  }
  return Object.freeze({ track, snapshot() {
    const dropped = Math.max(0, count - LIMIT);
    const events = Array.from({ length: count - dropped }, (_, index) => rows[(index + dropped) % LIMIT]);
    return { schema: "store-cng-receipt-diagnostic-v1", side, dropped, events };
  } });
}

function emitCngReceiptDiagnostic(diagnostic, sink = process.stderr) {
  if (!diagnostic) return;
  const ignore = () => {};
  sink.once("error", ignore);
  try {
    sink.write(JSON.stringify(diagnostic.snapshot()) + "\n", error => {
      if (!error) sink.removeListener("error", ignore);
    });
  } catch {
    sink.removeListener("error", ignore);
  }
}

module.exports = { FLAG, createCngReceiptDiagnostic, emitCngReceiptDiagnostic };
