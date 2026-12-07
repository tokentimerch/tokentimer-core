"use strict";

const UNKNOWN = "ACME_CONTINUATION_OUTCOME_UNKNOWN";

function preserveAcmeContinuationOutcome(failure) {
  const pending = [failure];
  const visited = new Set();
  while (pending.length) {
    const current = pending.pop();
    if (!current || (typeof current !== "object" && typeof current !== "function") || visited.has(current)) continue;
    visited.add(current);
    if (current.code === UNKNOWN) {
      if (current === failure) return failure;
      const classified = new Error("ACME continuation outcome remains unknown; cleanup details are retained in the cause", {
        cause: failure,
      });
      classified.code = UNKNOWN;
      return classified;
    }
    if (Array.isArray(current.errors)) pending.push(...current.errors);
    pending.push(current.cause, current.error, current.suppressed);
  }
  return failure;
}

module.exports = { preserveAcmeContinuationOutcome };
