"use strict";

const crypto = require("node:crypto");
const Ajv = require("ajv");
const snapshotSchema = require("../../../../packages/contracts/certops/enrollment-snapshot.schema.json");

// First error only. Collecting every error is unbounded work on caller-supplied input.
const ajv = new Ajv({ strict: false });
const validateSnapshot = ajv.compile(snapshotSchema);

const ISSUER_KINDS = Object.freeze(["acme", "adcs"]);
const ADCS_METADATA_MAX_BYTES = 4096;
const DEFAULT_POLL_INTERVAL_SECONDS = 900;
const DEFAULT_PENDING_TIMEOUT_SECONDS = 14 * 24 * 60 * 60;
const PREFLIGHT_PER_HOUR = 20;
const UNREACHABLE_ERROR = "ADCS_CA_UNREACHABLE";

const ENROLLMENT_STATES = Object.freeze([
  "requested",
  "prepared",
  "submitting",
  "pending_issuance",
  "submission_uncertain",
  "issued",
  "validation_deferred",
  "validated",
  "installing",
  "installed",
  "install_failed",
  "denied",
  "rejected_invalid",
  "validation_expired",
  "refused",
  "abandoned",
  "expired",
  "cancelled",
]);

const FORWARD = Object.freeze({
  requested: ["prepared", "refused", "cancelled"],
  prepared: ["submitting", "refused", "cancelled"],
  submitting: ["pending_issuance", "issued", "denied", "submission_uncertain", "refused", "cancelled"],
  submission_uncertain: ["pending_issuance", "issued", "abandoned", "refused", "cancelled"],
  pending_issuance: ["issued", "denied", "expired", "cancelled", "refused"],
  issued: ["validated", "rejected_invalid", "validation_deferred", "refused"],
  validation_deferred: ["validated", "rejected_invalid", "validation_expired", "refused"],
  validated: ["installing", "refused"],
  installing: ["installed", "install_failed"],
  // Agent install recovery can finish after a recorded failure.
  install_failed: ["installed"],
});

const TERMINAL = new Set([
  "refused",
  "denied",
  "abandoned",
  "expired",
  "cancelled",
  "rejected_invalid",
  "validation_expired",
  "installed",
]);

const CONTINUATION_STATES = new Set([
  "installing",
  "pending_issuance",
  "submitting",
  "submission_uncertain",
  "validation_deferred",
  "cancelled",
  "expired",
  "abandoned",
]);

function serviceError(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function assertIssuerKind(kind) {
  if (!ISSUER_KINDS.includes(kind)) {
    throw serviceError(
      `issuer kind ${JSON.stringify(kind)} is not registered`,
      "CERTOPS_ISSUER_KIND_INVALID",
    );
  }
  return kind;
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = canonicalize(value[key]);
    return out;
  }
  return value;
}

function freezeSnapshot(input) {
  const snapshot = {
    schemaVersion: 1,
    kind: "adcs",
    issuerId: input.issuerId,
    issuerVersion: input.issuerVersion,
    caConfig: input.caConfig,
    caKeySha256: input.caKeySha256,
    template: input.template,
    transport: input.transport || "dcom",
    authorizedDnsNames: input.authorizedDnsNames,
    keyAlgorithm: input.keyAlgorithm,
    keySize: input.keySize,
    policyVersion: input.policyVersion || 1,
    pollInterval: input.pollInterval === undefined ? DEFAULT_POLL_INTERVAL_SECONDS : input.pollInterval,
    pendingTimeout: input.pendingTimeout === undefined ? DEFAULT_PENDING_TIMEOUT_SECONDS : input.pendingTimeout,
    minimumRemainingValidity: input.minimumRemainingValidity === undefined ? 0 : input.minimumRemainingValidity,
    requireLaterNotAfter: input.requireLaterNotAfter === undefined ? false : input.requireLaterNotAfter,
    ...(input.destinationType === undefined ? {} : {
      destinationType: input.destinationType,
      destinationSha256: input.destinationSha256,
      predecessorFingerprintSha256: input.predecessorFingerprintSha256,
      ...(input.iisConsumers?.length ? { iisConsumers: input.iisConsumers } : {}),
    }),
  };
  if (snapshot.transport !== "dcom") {
    throw serviceError("AD CS transport must be dcom", "CERTOPS_SNAPSHOT_INVALID");
  }
  if (!Array.isArray(snapshot.authorizedDnsNames) || snapshot.authorizedDnsNames.length === 0) {
    throw serviceError("snapshot authorizedDnsNames is required", "CERTOPS_SNAPSHOT_INVALID");
  }
  const bytes = Buffer.from(JSON.stringify(canonicalize(snapshot)), "utf8");
  if (bytes.length > 28 * 1024) {
    throw serviceError("enrollment snapshot exceeds 28 KiB", "CERTOPS_SNAPSHOT_INVALID");
  }
  const frozen = JSON.parse(bytes.toString("utf8"));
  for (const item of frozen.iisConsumers || []) {
    const address = item?.binding?.address;
    if (address !== "*" && require("node:net").isIP(String(address || "")) === 0) {
      throw serviceError("enrollment snapshot does not match its contract", "CERTOPS_SNAPSHOT_INVALID");
    }
  }
  if (!validateSnapshot(frozen)) {
    throw serviceError(
      "enrollment snapshot does not match its contract",
      "CERTOPS_SNAPSHOT_INVALID",
    );
  }
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  return {
    snapshot,
    bytes,
    sha256,
    b64: bytes.toString("base64"),
  };
}

function canReachEnrollmentState(from, to) {
  if (from === to) return true;
  const seen = new Set([from]);
  const queue = [from];
  while (queue.length > 0) {
    const current = queue.shift();
    for (const next of FORWARD[current] || []) {
      if (next === to) return true;
      if (!seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return false;
}

function assertForwardTransition(from, to) {
  if (canReachEnrollmentState(from, to)) return;
  throw serviceError(
    `enrollment cannot move from ${from} to ${to}`,
    "CERTOPS_ENROLLMENT_TRANSITION_INVALID",
  );
}

function assertDirectTransition(from, to) {
  if ((FORWARD[from] || []).includes(to)) return;
  throw serviceError(
    `enrollment cannot move from ${from} to ${to}`,
    "CERTOPS_ENROLLMENT_TRANSITION_INVALID",
  );
}

const REQUEST_ID_MAX = 2147483647;

function parseRequestId(value) {
  if (typeof value === "bigint") {
    if (value < 1n || value > BigInt(REQUEST_ID_MAX)) return null;
    return Number(value);
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value) || value < 1 || value > REQUEST_ID_MAX) return null;
    return value;
  }
  if (typeof value === "string" && /^[0-9]+$/.test(value)) {
    const parsed = Number(value);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > REQUEST_ID_MAX) return null;
    return parsed;
  }
  return null;
}

function nextPollAt(now, seconds) {
  return new Date(now.getTime() + seconds * 1000);
}

function decideContinuation(enrollment, snapshot, now) {
  if (!CONTINUATION_STATES.has(enrollment.state)) return null;
  if (enrollment.activeJob) return null;
  if (enrollment.state === "pending_issuance" && enrollment.pendingSince) {
    const deadline = enrollment.pendingSince.getTime() + snapshot.pendingTimeout * 1000;
    if (now.getTime() >= deadline) {
      // Unclassified retrieval is not proof that the CA can no longer issue.
      // Stop polling at the frozen deadline without dispatching key destruction.
      if (enrollment.lastErrorCode === "ADCS_DISPOSITION_UNKNOWN") {
        return { state: "submission_uncertain", reason: "retrieve_reconciliation" };
      }
      return { state: "expired", reason: "pending_timeout" };
    }
  }
  if (enrollment.nextPollAt && enrollment.nextPollAt.getTime() > now.getTime()) return null;
  if (enrollment.state === "installing") return { dispatch: true, reason: "resume_installation" };
  if (enrollment.state === "submitting" && enrollment.lastErrorCode === UNREACHABLE_ERROR) {
    return { dispatch: true, reason: UNREACHABLE_ERROR };
  }
  if (enrollment.state === "submission_uncertain") {
    if (parseRequestId(enrollment.operatorRequestId) == null) return null;
    return { dispatch: true, reason: "reconcile" };
  }
  if (
    enrollment.state === "cancelled" ||
    enrollment.state === "expired" ||
    enrollment.state === "abandoned"
  ) {
    return { dispatch: true, reason: "free_key" };
  }
  if (enrollment.state === "pending_issuance" || enrollment.state === "validation_deferred") {
    return { dispatch: true, reason: "poll" };
  }
  return null;
}

function storedAdcsPayload({ certificateId, target, metadata }) {
  const payload = {
    schemaVersion: 1,
    certificateId,
    keyMode: "os-store-managed",
    target,
  };
  if (metadata != null) {
    const encoded = JSON.stringify(metadata);
    if (Buffer.byteLength(encoded) > ADCS_METADATA_MAX_BYTES) {
      throw serviceError(
        "AD CS job metadata exceeds 4096 bytes",
        "CERTOPS_SIGNING_PAYLOAD_TOO_LARGE",
      );
    }
    payload.metadata = metadata;
  }
  if (payload.issuerKind || payload.enrollment) {
    throw serviceError(
      "issuerKind and enrollment are attached at signed dispatch",
      "CERTOPS_ENROLLMENT_DISPATCH_ONLY",
    );
  }
  return payload;
}

function attachEnrollmentDispatch(stored, enrollment) {
  if (stored && (stored.issuerKind || stored.enrollment)) {
    throw serviceError(
      "issuerKind and enrollment must not be stored on the job",
      "CERTOPS_ENROLLMENT_DISPATCH_ONLY",
    );
  }
  // Public metadata is not an operator directive. Replace any stale hint
  // with the durable row's current proposal so the signed fields agree.
  const metadata = Array.isArray(stored.metadata)
    ? stored.metadata.filter((entry) => !entry || entry.name !== "adcs.reconcileRequestId") : [];
  const requestId = parseRequestId(enrollment.operatorRequestId);
  if (requestId != null) {
    metadata.push({
      name: "adcs.reconcileRequestId",
      value: requestId,
    });
  }
  return {
    ...stored,
    issuerKind: "adcs",
    enrollment: {
      enrollmentId: enrollment.id,
      attempt: enrollment.attempt,
      snapshotB64: enrollment.snapshotB64,
      snapshotSha256: enrollment.snapshotSha256,
      ...(enrollment.state === "submission_uncertain" && requestId != null
        ? { reconcileRequestId: requestId } : {}),
      ...(["expired", "cancelled", "abandoned"].includes(enrollment.state)
        ? { terminalState: enrollment.state } : {}),
    },
    ...(metadata.length ? { metadata } : {}),
  };
}

function assertPayloadHasNoEnrollmentFields(payload) {
  if (!payload || typeof payload !== "object") return;
  if (Object.prototype.hasOwnProperty.call(payload, "issuerKind")
    || Object.prototype.hasOwnProperty.call(payload, "enrollment")) {
    throw serviceError(
      "issuerKind and enrollment are attached at signed dispatch",
      "CERTOPS_ENROLLMENT_DISPATCH_ONLY",
    );
  }
}

function confirmedKeyAllowed(preflight, caKeySha256) {
  if (!preflight || preflight.templateCheck?.verdict !== "safe") return false;
  if (preflight.caCheck?.verdict !== "safe") return false;
  const certs = Array.isArray(preflight.caCertificates) ? preflight.caCertificates : [];
  return certs.some((cert) => cert && cert.keySha256 === caKeySha256);
}

module.exports = {
  ADCS_METADATA_MAX_BYTES,
  CONTINUATION_STATES,
  DEFAULT_PENDING_TIMEOUT_SECONDS,
  DEFAULT_POLL_INTERVAL_SECONDS,
  ENROLLMENT_STATES,
  ISSUER_KINDS,
  PREFLIGHT_PER_HOUR,
  TERMINAL,
  UNREACHABLE_ERROR,
  assertDirectTransition,
  assertForwardTransition,
  canReachEnrollmentState,
  assertIssuerKind,
  assertPayloadHasNoEnrollmentFields,
  attachEnrollmentDispatch,
  canonicalize,
  confirmedKeyAllowed,
  decideContinuation,
  freezeSnapshot,
  parseRequestId,
  nextPollAt,
  serviceError,
  storedAdcsPayload,
};
