"use strict";

// Fixed vocabulary only: never serialize job payloads, identities or messages.
const statuses = new Set(["pending_approval", "approved", "rejected", "pending", "claimed", "running", "succeeded", "failed", "blocked", "cancelled"]);
const codes = new Set(["material_staging_invalid", "material_staging_unavailable", "material_staging_policy_denied", "material_stale_generation", "material_binding_uncertain", "material_reconciliation_mismatch", "material_maintenance_window_closed", "material_activation_authorization_expired", "material_execution_failed", "effects_unknown"]);
function encode(row) {
  const status = statuses.has(row?.status) ? row.status : "unknown";
  const code = codes.has(row?.error_code) ? row.error_code : row?.error_code ? "other" : "none";
  const claimed = row?.claimed_by_agent_id ? "yes" : "no";
  const completed = row?.completed_at ? "yes" : "no";
  const attempts = Number.isInteger(row?.attempt_count) && row.attempt_count >= 0 && row.attempt_count <= 99 ? String(row.attempt_count) : "unknown";
  return `STAGING_DIAGNOSTIC:${status}:${code}:${claimed}:${completed}:${attempts}`;
}
function decode(message) {
  const match = /^STAGING_DIAGNOSTIC:([a-z_]+):([a-z_]+):(yes|no):(yes|no):(\d{1,2}|unknown)$/.exec(String(message || ""));
  if (!match || !(statuses.has(match[1]) || match[1] === "unknown") || !(codes.has(match[2]) || ["none", "other"].includes(match[2]))) return null;
  return { status: match[1], errorCode: match[2], claimed: match[3] === "yes", completed: match[4] === "yes", attempts: match[5] === "unknown" ? null : Number(match[5]) };
}
module.exports = { encode, decode };
