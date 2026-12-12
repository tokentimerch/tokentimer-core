"use strict";

const crypto = require("crypto");

const { pool } = require("../../db/database");
const {
  assertNoPrivateKeyMaterial,
  containsPrivateKeyMaterial,
  redactGenericSecretsWithReport,
} = require("../../utils/secretMaterial");
const {
  CERTOPS_JOB_INVALID,
  CERTOPS_JOB_NOT_FOUND,
  PRIVATE_KEY_MATERIAL_REJECTED,
  SUBJECT_TYPES,
  assertSafePublicValue,
  dateToIso,
  getCertificateJobById,
  normalizeLimit,
  normalizeOffset,
  normalizePublicObject,
  normalizeRequiredId,
  normalizeWorkspaceId,
  serviceError,
} = require("./jobs");

const CERTOPS_EVIDENCE_INVALID = "CERTOPS_EVIDENCE_INVALID";
const CERTOPS_EVIDENCE_NOT_FOUND = "CERTOPS_EVIDENCE_NOT_FOUND";
const CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE =
  "CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE";
const CERTOPS_EVIDENCE_TYPE_INVALID = "CERTOPS_EVIDENCE_TYPE_INVALID";

const EVIDENCE_TYPES = Object.freeze([
  "certificate.observed",
  "deployment.checked",
  "deployment.updated",
  "validation.passed",
  "validation.failed",
  "policy.checked",
  // Trust-anchor distribution/revocation evidence (ADR-0012 decision 15),
  // following the existing <domain>.<verb> naming convention. Paired with
  // subject_type 'trust_anchor' (SUBJECT_TYPES, imported from jobs.js).
  "trust.distributed",
  "trust.revoked",
  "adcs-template-verdict",
  "adcs-submitted",
  "adcs-pending",
  "adcs-issued",
  "adcs-denied",
  "adcs-uncertain",
  "adcs-validation-deferred",
  "adcs-rejected-invalid",
]);
const EVIDENCE_TYPE_SET = new Set(EVIDENCE_TYPES);
const SUBJECT_TYPE_SET = new Set(SUBJECT_TYPES);
const MAX_REDACTED_OUTPUT_BYTES = 64 * 1024;

const SAFE_EVIDENCE_SELECT_FIELDS = `
  id,
  workspace_id,
  job_id,
  evidence_type,
  subject_type,
  subject_id,
  metadata,
  redacted_output,
  output_truncated,
  output_sha256,
  output_size_bytes,
  observed_at,
  created_by_user_id,
  created_by_api_token_id,
  created_by_agent_id,
  client_evidence_id,
  created_at
`;

function parseJsonb(value) {
  if (value === null || value === undefined) return {};
  if (typeof value === "string") {
    try {
      return JSON.parse(value);
    } catch (_error) {
      return {};
    }
  }
  return value;
}

function normalizeEnum(value, allowedSet, code, fieldName) {
  if (typeof value !== "string") {
    throw serviceError(`${fieldName} is invalid`, code);
  }
  const trimmed = value.trim();
  if (!allowedSet.has(trimmed)) {
    throw serviceError(`${fieldName} is invalid`, code);
  }
  return trimmed;
}

function normalizeOptionalEnum(value, allowedSet, code, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  return normalizeEnum(value, allowedSet, code, fieldName);
}

function normalizeOptionalShortText(value, fieldName) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_EVIDENCE_INVALID);
  }
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length > 128) {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_EVIDENCE_INVALID);
  }
  assertSafePublicValue(trimmed);
  return trimmed;
}

function normalizeOptionalDate(value, fieldName) {
  if (value === undefined || value === null || value === "") return null;
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw serviceError(`${fieldName} is invalid`, CERTOPS_EVIDENCE_INVALID);
  }
  return date;
}

function sha256Hex(value) {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function normalizeRedactedOutput(value) {
  if (value === undefined || value === null || value === "") {
    return {
      redactedOutput: null,
      outputTruncated: false,
      outputSha256: null,
      outputSizeBytes: null,
      redactionApplied: false,
      redactionCount: 0,
    };
  }

  if (typeof value !== "string") {
    throw serviceError("evidence output is invalid", CERTOPS_EVIDENCE_INVALID);
  }
  const rawOutputSizeBytes = Buffer.byteLength(value, "utf8");
  if (rawOutputSizeBytes > MAX_REDACTED_OUTPUT_BYTES) {
    throw serviceError(
      "CertOps evidence output is too large",
      CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE,
    );
  }
  if (containsPrivateKeyMaterial(value)) {
    throw serviceError(
      "Private key material is not accepted in CertOps evidence output",
      PRIVATE_KEY_MATERIAL_REJECTED,
    );
  }

  const report = redactGenericSecretsWithReport(value);
  if (typeof report.value !== "string") {
    throw serviceError("evidence output is invalid", CERTOPS_EVIDENCE_INVALID);
  }
  const outputSizeBytes = Buffer.byteLength(report.value, "utf8");
  if (outputSizeBytes > MAX_REDACTED_OUTPUT_BYTES) {
    throw serviceError(
      "CertOps evidence output is too large",
      CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE,
    );
  }

  return {
    redactedOutput: report.value,
    outputTruncated: false,
    outputSha256: sha256Hex(report.value),
    outputSizeBytes,
    redactionApplied: report.redactionApplied,
    redactionCount: report.redactionCount || 0,
  };
}

function normalizeSubject(options) {
  const subjectType = normalizeOptionalEnum(
    options.subjectType,
    SUBJECT_TYPE_SET,
    CERTOPS_EVIDENCE_INVALID,
    "subjectType",
  );
  const subjectId = normalizeOptionalShortText(options.subjectId, "subjectId");
  if (!subjectType && subjectId) {
    throw serviceError(
      "subjectType is required with subjectId",
      CERTOPS_EVIDENCE_INVALID,
    );
  }
  if (subjectType && !subjectId) {
    throw serviceError(
      "subjectId is required with subjectType",
      CERTOPS_EVIDENCE_INVALID,
    );
  }
  return { subjectType, subjectId };
}

function buildPersistedEvidenceMetadata(clientMetadata, output, serverOwned = {}) {
  // Security-relevant invariant (B18): assemble client metadata first, then
  // overlay server-owned fields so a client can never spoof agentId, summary,
  // fingerprint attribution, or other control-plane identity fields.
  const metadata = { ...clientMetadata };
  delete metadata.redaction;
  delete metadata.agentId;
  delete metadata.created_by_agent_id;
  delete metadata.createdByAgentId;
  if (output.redactionApplied) {
    metadata.redaction = {
      applied: true,
      count: output.redactionCount,
    };
  }
  for (const [key, value] of Object.entries(serverOwned || {})) {
    if (value !== undefined) metadata[key] = value;
  }
  return metadata;
}

function normalizeOptionalClientEvidenceId(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") {
    throw serviceError("clientEvidenceId is invalid", CERTOPS_EVIDENCE_INVALID);
  }
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 128 || !/^[A-Za-z0-9_.:-]+$/.test(trimmed)) {
    throw serviceError("clientEvidenceId is invalid", CERTOPS_EVIDENCE_INVALID);
  }
  return trimmed;
}

function evidenceFromRow(row) {
  if (!row) return null;
  const metadata = parseJsonb(row.metadata);
  const evidence = {
    id: row.id,
    workspaceId: row.workspace_id,
    jobId: row.job_id,
    evidenceType: row.evidence_type,
    subjectType: row.subject_type,
    subjectId: row.subject_id,
    metadata,
    redactedOutput: row.redacted_output,
    outputTruncated: row.output_truncated,
    outputSha256: row.output_sha256,
    outputSizeBytes: row.output_size_bytes,
    observedAt: dateToIso(row.observed_at),
    createdByUserId: row.created_by_user_id,
    createdByApiTokenId: row.created_by_api_token_id,
    createdByAgentId: row.created_by_agent_id ?? null,
    clientEvidenceId: row.client_evidence_id ?? null,
    createdAt: dateToIso(row.created_at),
  };

  const redaction =
    metadata && typeof metadata === "object" && !Array.isArray(metadata)
      ? metadata.redaction
      : null;
  if (redaction && redaction.applied === true) {
    evidence.outputRedactionApplied = true;
    evidence.outputRedactionCount = Number.isInteger(redaction.count)
      ? redaction.count
      : 0;
  }

  return evidence;
}

async function ensureJobExists(db, workspaceId, jobId) {
  const job = await getCertificateJobById({
    client: db,
    workspaceId,
    jobId,
  });
  if (!job) {
    throw serviceError("Certificate job not found", CERTOPS_JOB_NOT_FOUND);
  }
}

async function createCertificateEvidence(options) {
  assertNoPrivateKeyMaterial(options.evidenceType);
  assertNoPrivateKeyMaterial(options.subjectId);
  assertNoPrivateKeyMaterial(options.metadata);
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const jobId = normalizeRequiredId(options.jobId, CERTOPS_JOB_INVALID);
  await ensureJobExists(db, workspaceId, jobId);

  const evidenceType = normalizeEnum(
    options.evidenceType,
    EVIDENCE_TYPE_SET,
    CERTOPS_EVIDENCE_TYPE_INVALID,
    "evidenceType",
  );
  const { subjectType, subjectId } = normalizeSubject(options);
  const output = normalizeRedactedOutput(options.output);
  const clientMetadata = normalizePublicObject(options.metadata, "metadata");
  const metadata = buildPersistedEvidenceMetadata(clientMetadata, output, {
    // Server-owned overlays (B18). Options may supply authenticated agentId.
    ...(options.serverOwnedMetadata &&
    typeof options.serverOwnedMetadata === "object"
      ? options.serverOwnedMetadata
      : {}),
  });
  const observedAt = normalizeOptionalDate(options.observedAt, "observedAt");
  const clientEvidenceId = normalizeOptionalClientEvidenceId(
    options.clientEvidenceId,
  );

  const result = await db.query(
    `INSERT INTO certificate_evidence (
       workspace_id,
       job_id,
       evidence_type,
       subject_type,
       subject_id,
       metadata,
       redacted_output,
       output_truncated,
       output_sha256,
       output_size_bytes,
       observed_at,
       created_by_user_id,
       created_by_api_token_id,
       created_by_agent_id,
       client_evidence_id,
       claim_id,
       attempt_count
     )
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12, $13, $14, $15,
             $16::uuid, $17)
     ON CONFLICT (workspace_id, created_by_agent_id, client_evidence_id)
       WHERE created_by_agent_id IS NOT NULL AND client_evidence_id IS NOT NULL
     DO NOTHING
     RETURNING ${SAFE_EVIDENCE_SELECT_FIELDS}`,
    [
      workspaceId,
      jobId,
      evidenceType,
      subjectType,
      subjectId,
      JSON.stringify(metadata),
      output.redactedOutput,
      output.outputTruncated,
      output.outputSha256,
      output.outputSizeBytes,
      observedAt,
      options.createdByUserId || null,
      options.createdByApiTokenId || null,
      options.createdByAgentId || null,
      clientEvidenceId,
      options.claimId || null,
      Number.isSafeInteger(options.attemptCount) ? options.attemptCount : null,
    ],
  );

  if (result.rows[0] && typeof options.onInsert === "function") options.onInsert();
  if (!result.rows[0] && options.createdByAgentId && clientEvidenceId) {
    const existing = await db.query(
      `SELECT ${SAFE_EVIDENCE_SELECT_FIELDS}
         FROM certificate_evidence
        WHERE workspace_id = $1
          AND created_by_agent_id = $2
          AND client_evidence_id = $3
        LIMIT 1`,
      [workspaceId, options.createdByAgentId, clientEvidenceId],
    );
    return evidenceFromRow(existing.rows[0] || null);
  }

  return evidenceFromRow(result.rows[0]);
}

// This is deliberately narrower than createCertificateEvidence(): controller
// observations and agent discovery reports have no certificate job, but still
// need one bounded, detector-scanned, transaction-owned evidence record. It
// only accepts certificate.observed, so it cannot be used for arbitrary
// jobless evidence; callers are the controller ingestion path and the
// credential-authenticated agent evidence route (discovery scans).
async function createControllerObservationEvidence(options) {
  assertNoPrivateKeyMaterial(options.evidenceType);
  assertNoPrivateKeyMaterial(options.subjectId);
  assertNoPrivateKeyMaterial(options.metadata);
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const evidenceType = normalizeEnum(
    options.evidenceType,
    EVIDENCE_TYPE_SET,
    CERTOPS_EVIDENCE_TYPE_INVALID,
    "evidenceType",
  );
  if (evidenceType !== "certificate.observed") {
    throw serviceError(
      "Controller observation evidence type is invalid",
      CERTOPS_EVIDENCE_TYPE_INVALID,
    );
  }
  const { subjectType, subjectId } = normalizeSubject(options);
  const output = normalizeRedactedOutput(options.output);
  const clientMetadata = normalizePublicObject(options.metadata, "metadata");
  const metadata = buildPersistedEvidenceMetadata(clientMetadata, output, {
    ...(options.serverOwnedMetadata &&
    typeof options.serverOwnedMetadata === "object"
      ? options.serverOwnedMetadata
      : {}),
  });
  const observedAt = normalizeOptionalDate(options.observedAt, "observedAt");
  const clientEvidenceId = normalizeOptionalClientEvidenceId(
    options.clientEvidenceId,
  );

  const result = await db.query(
    `INSERT INTO certificate_evidence (
       workspace_id,
       job_id,
       evidence_type,
       subject_type,
       subject_id,
       metadata,
       redacted_output,
       output_truncated,
       output_sha256,
       output_size_bytes,
       observed_at,
       created_by_user_id,
       created_by_api_token_id,
       created_by_agent_id,
       client_evidence_id
     )
     VALUES ($1, NULL, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, NULL, $11, $12, $13)
     ON CONFLICT (workspace_id, created_by_agent_id, client_evidence_id)
       WHERE created_by_agent_id IS NOT NULL AND client_evidence_id IS NOT NULL
     DO NOTHING
     RETURNING ${SAFE_EVIDENCE_SELECT_FIELDS}`,
    [
      workspaceId,
      evidenceType,
      subjectType,
      subjectId,
      JSON.stringify(metadata),
      output.redactedOutput,
      output.outputTruncated,
      output.outputSha256,
      output.outputSizeBytes,
      observedAt,
      options.createdByApiTokenId || null,
      options.createdByAgentId || null,
      clientEvidenceId,
    ],
  );

  if (!result.rows[0] && options.createdByAgentId && clientEvidenceId) {
    const existing = await db.query(
      `SELECT ${SAFE_EVIDENCE_SELECT_FIELDS}
         FROM certificate_evidence
        WHERE workspace_id = $1
          AND created_by_agent_id = $2
          AND client_evidence_id = $3
        LIMIT 1`,
      [workspaceId, options.createdByAgentId, clientEvidenceId],
    );
    return evidenceFromRow(existing.rows[0] || null);
  }

  return evidenceFromRow(result.rows[0]);
}

async function getCertificateEvidenceById(options) {
  const db = options.client || pool;
  const result = await db.query(
    `SELECT ${SAFE_EVIDENCE_SELECT_FIELDS}
       FROM certificate_evidence
      WHERE workspace_id = $1
        AND id = $2
      LIMIT 1`,
    [
      normalizeWorkspaceId(options.workspaceId),
      normalizeRequiredId(options.evidenceId, CERTOPS_EVIDENCE_INVALID),
    ],
  );
  return evidenceFromRow(result.rows[0] || null);
}

async function listCertificateEvidence(options) {
  const db = options.client || pool;
  const workspaceId = normalizeWorkspaceId(options.workspaceId);
  const limit = normalizeLimit(options.limit);
  const offset = normalizeOffset(options.offset);
  const params = [workspaceId];
  const conditions = ["workspace_id = $1"];
  const sortExpressions = {
    source: ["lower(coalesce(nullif(metadata->>'agentId', ''), nullif(metadata->>'source', ''), 'Unavailable'))"],
    observedAt: ["coalesce(observed_at, created_at)"],
    location: ["lower(coalesce(nullif(metadata->>'targetHost', ''), ''))", "lower(coalesce(nullif(metadata->>'locationSlot', ''), nullif(metadata->>'filePath', ''), ''))"],
  };
  let orderBy = "created_at DESC, id ASC";
  if (options.sortBy !== undefined || options.sortDirection !== undefined) {
    if (typeof options.sortBy !== "string" || !Object.hasOwn(sortExpressions, options.sortBy) || !["asc", "desc"].includes(options.sortDirection)) {
      throw serviceError("observation sort is invalid", CERTOPS_EVIDENCE_INVALID);
    }
    const direction = options.sortDirection === "asc" ? "ASC" : "DESC";
    orderBy = `${sortExpressions[options.sortBy].map((expression) => `${expression} ${direction}`).join(", ")}, id ASC`;
  }

  if (options.jobId !== undefined && options.jobId !== null && options.jobId !== "") {
    const jobId = normalizeRequiredId(options.jobId, CERTOPS_JOB_INVALID);
    await ensureJobExists(db, workspaceId, jobId);
    params.push(jobId);
    conditions.push(`job_id = $${params.length}`);
  }

  if (options.subjectType !== undefined && options.subjectType !== null && options.subjectType !== "") {
    const subjectType = normalizeEnum(
      options.subjectType,
      SUBJECT_TYPE_SET,
      CERTOPS_EVIDENCE_INVALID,
      "subjectType",
    );
    params.push(subjectType);
    conditions.push(`subject_type = $${params.length}`);
  }

  if (options.subjectId !== undefined && options.subjectId !== null && options.subjectId !== "") {
    const subjectId = normalizeOptionalShortText(options.subjectId, "subjectId");
    params.push(subjectId);
    conditions.push(`subject_id = $${params.length}`);
  }

  if (options.observationsOnly === true) {
    conditions.push("job_id IS NULL", "evidence_type = 'certificate.observed'");
  }
  // Subject association alone can include historical mis-associations. Only
  // display observations for the current public certificate fingerprint.
  if (options.currentCertificateFingerprintOnly === true) {
    conditions.push(`EXISTS (SELECT 1 FROM managed_certificates mc
      WHERE mc.workspace_id = certificate_evidence.workspace_id
        AND mc.id::text = certificate_evidence.subject_id
        AND mc.fingerprint_sha256 IS NOT NULL
        AND lower(mc.fingerprint_sha256) = lower(certificate_evidence.metadata->>'fingerprintSha256'))`);
  }
  if (options.expectedFingerprint) {
    params.push(options.expectedFingerprint);
    conditions.push(`lower(metadata->>'fingerprintSha256') = lower($${params.length})`);
  }

  if (options.revocationStatus) {
    if (options.revocationStatus === "unavailable") {
      conditions.push("coalesce(nullif(metadata->>'observedRevocationVerdict', ''), nullif(metadata->>'observedRevocationState', '')) IS NULL");
    } else {
      params.push(options.revocationStatus);
      conditions.push(`coalesce(nullif(metadata->>'observedRevocationVerdict', ''), nullif(metadata->>'observedRevocationState', '')) = $${params.length}`);
    }
  }
  if (options.location) {
    params.push(`%${options.location.replace(/[%_\\]/g, "\\$&")}%`);
    conditions.push(`(metadata->>'targetHost' ILIKE $${params.length} OR metadata->>'locationSlot' ILIKE $${params.length} OR metadata->>'filePath' ILIKE $${params.length})`);
  }
  for (const [key, operator] of [["since", ">="], ["until", "<="]]) {
    if (options[key]) {
      params.push(options[key]);
      conditions.push(`coalesce(observed_at, created_at) ${operator} $${params.length}::timestamptz`);
    }
  }

  params.push(limit, offset);
  const result = await db.query(
    `SELECT ${SAFE_EVIDENCE_SELECT_FIELDS}
       FROM certificate_evidence
      WHERE ${conditions.join(" AND ")}
      ORDER BY ${orderBy}
      LIMIT $${params.length - 1} OFFSET $${params.length}`,
    params,
  );

  return {
    items: result.rows.map(evidenceFromRow),
    pagination: { limit, offset },
  };
}

module.exports = {
  OBSERVATION_HISTORY_QUERY_VERSION: 2,
  CERTOPS_EVIDENCE_INVALID,
  CERTOPS_EVIDENCE_NOT_FOUND,
  CERTOPS_EVIDENCE_OUTPUT_TOO_LARGE,
  CERTOPS_EVIDENCE_TYPE_INVALID,
  EVIDENCE_TYPES,
  MAX_REDACTED_OUTPUT_BYTES,
  PRIVATE_KEY_MATERIAL_REJECTED,
  createCertificateEvidence,
  createControllerObservationEvidence,
  evidenceFromRow,
  getCertificateEvidenceById,
  listCertificateEvidence,
  normalizeRedactedOutput,
  _test: {
    evidenceFromRow,
    normalizeRedactedOutput,
    normalizeSubject,
  },
};
