"use strict";

const SCOPES = new Set([
  "acme-continuation",
  "acme-held-readback",
  "acme-held-checkpoint",
  "acme-original-interruption",
  "acme-restart",
  "acme-staged-pebble",
]);

const UNPROVEN = "ACME interruption disabled: native termination and isolation are not proven";

function unprovenError(detail) {
  const err = new Error(detail ? UNPROVEN + ": " + detail : UNPROVEN);
  err.code = "ACME_TERMINATION_UNPROVEN";
  return err;
}

function requireObservedTime(value, label) {
  if (!Number.isFinite(value) || value <= 0) throw unprovenError(label);
}

// A termination witness proves a predecessor actor truly ended before the barrier
// admits a successor or reuses an identity. It must carry:
//   scope:       campaign actor identifier (one of SCOPES)
//   lease:       AbortSignal that is still alive (identity, never the termination source)
//   reader:      { signal: aborted AbortSignal, terminationKind: "observed-exit",
//                  exitedAtUnixMs: number }
//                reader.signal.aborted means the reader actually ended; terminationKind
//                distinguishes an observed exit from a bare AbortSignal/timeout.
//   handles:     array of { pid, exitedAtUnixMs } for every native process whose exit
//                must be observed before resume. May be empty when the layer owns no
//                native handles.
//   scm:         { stoppedAtUnixMs, compensationAtUnixMs } for the SCM actor; both the
//                stop and the compensation (disable-after-loss / restore-after-failure)
//                must have been observed.
//   compensation: optional { completedAtUnixMs } for successor-specific cleanup.
//
// Returns a frozen receipt that downstream callers may attach to their own witnesses
// to document the end-to-end chain.
function requireAcmeTerminationContract(witness) {
  if (!witness || typeof witness !== "object" || Array.isArray(witness)) throw unprovenError();
  const { scope, lease, reader, handles, scm, compensation } = witness;
  if (!SCOPES.has(scope)) throw unprovenError("unknown scope");
  if (!(lease instanceof AbortSignal)) throw unprovenError(scope + ": lease signal required");
  if (!reader || typeof reader !== "object") throw unprovenError(scope + ": reader required");
  if (!(reader.signal instanceof AbortSignal) || !reader.signal.aborted) {
    throw unprovenError(scope + ": reader is still live");
  }
  if (reader.terminationKind !== "observed-exit") {
    throw unprovenError(scope + ": reader termination must be observed, not timed out");
  }
  requireObservedTime(reader.exitedAtUnixMs, scope + ": reader exit time required");
  if (!Array.isArray(handles)) throw unprovenError(scope + ": handles must be an array");
  for (const h of handles) {
    if (!h || !Number.isInteger(h.pid) || h.pid <= 0) throw unprovenError(scope + ": handle.pid invalid");
    requireObservedTime(h.exitedAtUnixMs, scope + ": handle " + h.pid + " exit time required");
  }
  if (!scm || typeof scm !== "object") throw unprovenError(scope + ": scm barrier required");
  requireObservedTime(scm.stoppedAtUnixMs, scope + ": scm stopped time required");
  requireObservedTime(scm.compensationAtUnixMs, scope + ": scm compensation time required");
  if (scm.compensationAtUnixMs < scm.stoppedAtUnixMs) {
    throw unprovenError(scope + ": compensation cannot precede stop");
  }
  if (compensation !== undefined) {
    if (!compensation || typeof compensation !== "object") throw unprovenError(scope + ": compensation invalid");
    requireObservedTime(compensation.completedAtUnixMs, scope + ": compensation completion time required");
  }
  // The lease signal must still be live. A lost lease means the successor identity is
  // itself uncertain; the barrier refuses to admit a reuse over an unknown lease.
  if (lease.aborted) throw unprovenError(scope + ": lease lost before resume");
  return Object.freeze({
    scope,
    acknowledgedAtUnixMs: Date.now(),
    reader: Object.freeze({
      exitedAtUnixMs: reader.exitedAtUnixMs,
      terminationKind: reader.terminationKind,
    }),
    handles: Object.freeze(handles.map(h => Object.freeze({ pid: h.pid, exitedAtUnixMs: h.exitedAtUnixMs }))),
    scm: Object.freeze({
      stoppedAtUnixMs: scm.stoppedAtUnixMs,
      compensationAtUnixMs: scm.compensationAtUnixMs,
    }),
    ...(compensation && { compensation: Object.freeze({ completedAtUnixMs: compensation.completedAtUnixMs }) }),
  });
}

module.exports = { requireAcmeTerminationContract };
