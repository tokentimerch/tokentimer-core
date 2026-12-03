"use strict";

const { createHash } = require("node:crypto");
const { serializeCanonical } = require("../../../../packages/contracts/certops/canonical-json.cjs");
const { writeAudit } = require("../audit");
const { logger } = require("../../utils/logger");

const OUTBOX_PASS_HEADER = "x-certops-outbox-pass-id";
const AUDIT_ACTION = "CERTOPS_ADCS_STORE_OUTBOX_RECEIPT";
const STORE_EVIDENCE_STEPS = new Map([
  ["issue", "store-verify"],
  ["renew", "store-verify"],
  ["continue-enrollment", "store-verify"],
  ["adcs-installation-proof", "adcs-proof-only"],
]);
const MAX_DUPLICATE_RECEIPTS = 8;

function readOutboxPassId(value) {
  return typeof value === "string" && value.length === 32 && /^[a-f0-9]{32}$/.test(value) ? value : null;
}

function getAdcsStoreOutboxEvidenceStep(job) {
  if (!(
    job.enrollment_id && (job.mode || "real") === "real" &&
    job.payload?.target?.type === "windows-cert-store" && job.payload.target.store === "My"
  )) return null;
  if (job.operation === "adcs-installation-proof" && job.payload.keyMode !== "os-store-managed") return null;
  return STORE_EVIDENCE_STEPS.get(job.operation) ?? null;
}

function isAdcsStoreOutboxJob(job) {
  return getAdcsStoreOutboxEvidenceStep(job) !== null;
}

function canonicalDigest(body) {
  return createHash("sha256").update(serializeCanonical(body, "$"), "utf8").digest("hex");
}

function resultPayload(body) {
  const { jobId: _jobId, claimId: _claimId, attemptId: _attemptId, nonce: _nonce, ...result } = body;
  return result;
}

// The job lock already serializes these reads and writes for one attempt.
// Keep optional proof recording independent of admission and business writes.
async function recordStoreOutboxReceipt({
  client, agent, jobId, claimId, attemptCount, passId, kind, payload, duplicate,
}) {
  if (!readOutboxPassId(passId) || !claimId || !Number.isSafeInteger(attemptCount)) return;

  await client.query("SAVEPOINT certops_store_outbox_receipt");
  try {
    const version = 1;
    const attemptSha256 = canonicalDigest({
      version, workspaceId: agent.workspaceId, agentId: String(agent.id),
      jobId: String(jobId), claimId: String(claimId), attemptCount,
    });
    const payloadSha256 = canonicalDigest({ version, kind, payload });
    const binding = { version, kind, jobId: String(jobId), attemptSha256 };
    const { rows } = await client.query(
      `SELECT id, metadata->>'passId' AS "passId", metadata->>'duplicate' AS duplicate,
              metadata->>'payloadSha256' AS "payloadSha256"
         FROM audit_events
        WHERE workspace_id = $1 AND action = $2 AND target_type = 'certificate_job'
          AND metadata @> $3::jsonb
        ORDER BY id
        LIMIT $4`,
      [agent.workspaceId, AUDIT_ACTION, JSON.stringify(binding), MAX_DUPLICATE_RECEIPTS + 1],
    );
    const original = rows.find(row => row.duplicate === "false");
    if (duplicate) {
      // A transport acknowledgement is not evidence of an exact prior payload.
      if (!original || original.payloadSha256 !== payloadSha256 || original.passId === passId ||
          rows.length > MAX_DUPLICATE_RECEIPTS || rows.some(row => row.passId === passId)) return;
    } else if (original) {
      return;
    }
    await writeAudit({
      client, workspaceId: agent.workspaceId, subjectUserId: null, action: AUDIT_ACTION,
      targetType: "certificate_job",
      metadata: {
        ...binding, payloadSha256, passId, duplicate,
        ...(duplicate ? { samePayload: true, originalAuditId: String(original.id) } : {}),
      },
    });
  } catch {
    await client.query("ROLLBACK TO SAVEPOINT certops_store_outbox_receipt");
    logger.warn("CertOps AD CS Store outbox receipt unavailable");
  } finally {
    await client.query("RELEASE SAVEPOINT certops_store_outbox_receipt");
  }
}

module.exports = {
  OUTBOX_PASS_HEADER,
  getAdcsStoreOutboxEvidenceStep,
  isAdcsStoreOutboxJob,
  readOutboxPassId,
  recordStoreOutboxReceipt,
  resultPayload,
};
