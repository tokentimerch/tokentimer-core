"use strict";

/**
 * Outbound-only CertOps agent protocol client.
 *
 * This is the final agent-side wire boundary: every envelope is deep-scanned
 * for prohibited key material, generic secrets in allowed text fields are
 * redacted, and the complete schema shape is checked immediately before the
 * bytes are handed to transport. No agent job execution lives here.
 */

const https = require("node:https");
const crypto = require("node:crypto");
const { addAbortListener } = require("node:events");
const { URL } = require("node:url");
const { types } = require("node:util");
const {
  assertNoPrivateKeyMaterial,
  redactGenericSecrets,
} = require("../../vendor/log-scrub/secret-material.js");
const { defaultAgentLogger } = require("../logging");
const { validateAgentProtocolMessage } = require("./schemaValidation");

const SCHEMA_VERSION = 1;
const REQUEST_TIMEOUT_MS = 15_000;
/** Log drain must finish inside job-log SHUTDOWN_DRAIN_MS (5000). */
const JOB_LOG_POST_TIMEOUT_MS = 4000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_OUTBOUND_ENVELOPE_BYTES = 512 * 1024;

const ROUTES = Object.freeze({
  REGISTER: "/api/v1/certops/agent/register",
  HEARTBEAT: "/api/v1/certops/agent/heartbeat",
  ROTATION_PREPARE: "/api/v1/certops/agent/credential-rotation/prepare",
  ROTATION_CONFIRM: "/api/v1/certops/agent/credential-rotation/confirm",
  ROTATION_IDENTITY: "/api/v1/certops/agent/credential-rotation/identity",
  ROTATION_ACKNOWLEDGE: "/api/v1/certops/agent/credential-rotation/acknowledge",
  CLAIM: "/api/v1/certops/agent/jobs/claim",
  RESULTS: "/api/v1/certops/agent/jobs/results",
  // B6: plain POST (no message envelope). Path is jobs/:jobId/lease.
  LEASE: "/api/v1/certops/agent/jobs",
  LOGS: "/api/v1/certops/agent/jobs/{jobId}/logs",
});

const MESSAGE_TYPES = Object.freeze({
  REGISTER: "register",
  HEARTBEAT: "heartbeat",
  CLAIM: "claim",
  RESULT: "result",
  EVIDENCE: "evidence",
  LOG: "log",
  IIS_ABSENCE_PROOF: "iis-absence-proof",
});

const logStreamByJob = new WeakMap();

function rememberClaimLogStream(job, offer) {
  if (!job || typeof job !== "object" || !offer || typeof offer !== "object") return;
  logStreamByJob.set(job, {
    enabled: offer.enabled === true,
    maxBatchBytes: Number.isInteger(offer.maxBatchBytes) ? offer.maxBatchBytes : 64 * 1024,
  });
}

function readClaimLogStream(job) {
  return logStreamByJob.get(job) || null;
}

class AgentProtocolError extends Error {
  constructor(message, code, options = {}) {
    super(message);
    this.name = "AgentProtocolError";
    this.code = code;
    if (options.status !== undefined) this.status = options.status;
    if (options.retryAfterMs !== undefined) this.retryAfterMs = options.retryAfterMs;
    if (options.cause !== undefined) this.cause = options.cause;
  }
}

const AGENT_PROTOCOL_ERROR_CODES = Object.freeze({
  NETWORK_ERROR: "network_error",
  HTTP_ERROR: "http_error",
  RETIRED: "retired",
  INVALID_MESSAGE: "invalid_message",
  INVALID_RESPONSE: "invalid_response",
  DESTINATION_VALIDATION_RECEIPT_UNAUTHORIZED: "destination_validation_receipt_unauthorized",
  // B6: lease renew rejected because this agent/claim no longer owns the job.
  CLAIM_OWNERSHIP_MISMATCH: "claim_ownership_mismatch",
});

const PROTOCOL_VERSION_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const AGENT_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;
const CREDENTIAL_PATTERN = /^ttagent_([A-Za-z0-9_.:-]{1,128})_([A-Za-z0-9._~+\/-]{16,1024})$/;

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Creates a candidate but does not persist or activate it. A caller must use
// a protected, power-loss-safe preparation store before any rotation request.
function createCredentialRotationCandidate() {
  const operationId = crypto.randomBytes(16).toString("hex");
  const candidatePrefix = `ttagent_${crypto.randomBytes(8).toString("hex")}`;
  const candidateCredential = `${candidatePrefix}_${crypto.randomBytes(32).toString("hex")}`;
  const candidate = { operationId, candidatePrefix,
    candidateHash: crypto.createHash("sha256").update(candidateCredential).digest("hex") };
  // Avoid putting the bearer into default JSON serialization or inspection.
  Object.defineProperty(candidate, "candidateCredential", { value: candidateCredential, enumerable: false });
  return candidate;
}

/**
 * Shape/enum/type validation for outbound envelopes. Delegates to the
 * AJV-compiled agent-protocol schema (single source of truth).
 *
 * @param {*} message
 * @returns {string[]} human-readable problems (empty when valid)
 */
function validateEnvelopeShape(message) {
  const { valid, errors } = validateAgentProtocolMessage(message);
  return valid ? [] : errors;
}

// B18: evidence items require a client-generated idempotency key so retried
// submissions (e.g. after a transport failure) are safely no-op'd by the
// control plane instead of creating duplicate evidence rows. The key is a
// stable hash of the bounded, non-secret fields that identify the same
// logical observation, so the same observation retried later reproduces the
// same id. Callers that already supply evidenceId (e.g. replaying a batch)
// are left untouched.
function computeEvidenceId(jobId, item) {
  const stable = {
    jobId: jobId ?? null,
    eventType: item?.eventType ?? null,
    observedAt: item?.observedAt ?? null,
    fingerprintSha256: item?.fingerprintSha256 ?? null,
    summary: item?.summary ?? null,
  };
  return crypto.createHash("sha256").update(JSON.stringify(stable)).digest("hex");
}

function prepareOutboundEnvelope(envelope) {
  assertNoPrivateKeyMaterial(envelope);
  const sanitized = redactGenericSecrets(envelope);
  const problems = validateEnvelopeShape(sanitized);
  if (problems.length > 0) {
    throw new AgentProtocolError(
      `refusing to send malformed envelope: ${problems.join("; ")}`,
      AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE,
    );
  }
  const serialized = JSON.stringify(sanitized);
  if (Buffer.byteLength(serialized, "utf8") > MAX_OUTBOUND_ENVELOPE_BYTES) {
    throw new AgentProtocolError(
      `refusing to send oversized envelope (max ${MAX_OUTBOUND_ENVELOPE_BYTES} bytes)`,
      AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE,
    );
  }
  return { envelope: sanitized, serialized };
}

function buildEnvelope({ agentId, protocolVersion, messageType, body = null, workspaceId = null, clockOffsetMs = null, sequence = null }) {
  const envelope = {
    schemaVersion: SCHEMA_VERSION,
    protocolVersion,
    messageType,
    agentId,
    workspaceId,
    sentAt: new Date().toISOString(),
    clockOffsetMs,
    // Optional in the schema (plain integer, not nullable): carried only
    // when the caller provides a valid counter value.
    ...(Number.isInteger(sequence) && sequence >= 1 ? { sequence } : {}),
    body,
  };
  return prepareOutboundEnvelope(envelope).envelope;
}

function jitteredDelay(baseMs, jitterRatio = 0.2) {
  const safeBase = Number.isFinite(baseMs) && baseMs > 0 ? baseMs : 0;
  const ratio = Number.isFinite(jitterRatio) && jitterRatio >= 0 ? jitterRatio : 0;
  return Math.max(0, Math.round(safeBase + (Math.random() * 2 - 1) * safeBase * ratio));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function withRetry(fn, options = {}) {
  const maxAttempts = options.maxAttempts ?? 5;
  const baseDelayMs = options.baseDelayMs ?? 250;
  const maxDelayMs = options.maxDelayMs ?? 30_000;
  const shouldRetry = options.shouldRetry ?? (() => true);
  let lastError;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastError = err;
      if (attempt >= maxAttempts || !shouldRetry(err, attempt)) throw err;
      await sleep(Math.min(maxDelayMs, jitteredDelay(Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1)), 1)));
    }
  }
  throw lastError;
}

async function startPollLoop({ intervalMs, jitterRatio = 0.2, signal, onTick, onError = (err) => defaultAgentLogger.error("poll loop tick failed", err), startImmediately = true }) {
  if (!signal) {
    throw new AgentProtocolError("startPollLoop requires an AbortSignal", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  const waitJittered = () => abortableSleep(jitteredDelay(intervalMs, jitterRatio), signal);
  // Correct semantics: true means tick now; false means wait one interval.
  if (!startImmediately) await waitJittered();
  while (!signal.aborted) {
    try {
      await onTick();
    } catch (err) {
      onError(err);
    }
    if (!signal.aborted) await waitJittered();
  }
}

function abortableSleep(ms, signal) {
  return new Promise((resolve) => {
    if (signal.aborted) return resolve();
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

function isLocalHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127(?:\.\d{1,3}){3}$/.test(host);
}

function parseServerUrl(serverUrl, { allowInsecureLocalHttp = false } = {}) {
  if (typeof serverUrl !== "string" || serverUrl.length === 0 || serverUrl.trim() !== serverUrl) {
    throw new AgentProtocolError("serverUrl must be a non-empty, unpadded URL", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  let parsed;
  try {
    parsed = new URL(serverUrl);
  } catch {
    throw new AgentProtocolError("serverUrl must be an absolute URL", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  if (parsed.username || parsed.password || parsed.hash || parsed.search || (parsed.pathname !== "/" && parsed.pathname !== "")) {
    throw new AgentProtocolError("serverUrl must not contain credentials, a query, fragment, or path", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  if (parsed.protocol === "https:") return parsed.origin;
  if (parsed.protocol === "http:" && allowInsecureLocalHttp === true && isLocalHost(parsed.hostname)) {
    return parsed.origin;
  }
  throw new AgentProtocolError("serverUrl must use HTTPS (HTTP is allowed only for explicit local development)", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
}

/**
 * Runs one request under a deadline and the caller's shutdown signal.
 *
 * Not AbortSignal.any: `signal` lives as long as the process, and Node 22
 * keeps a record of every signal ever derived from it, so an agent polling
 * for months would grow without bound. The listener and timer end here.
 */
async function withRequestDeadline(signal, timeoutMs, performRequest) {
  const controller = new AbortController();
  const onAbort = () => controller.abort(signal.reason);
  const timer = setTimeout(
    () => controller.abort(new DOMException("The request timed out", "TimeoutError")),
    timeoutMs,
  );
  timer.unref();
  if (signal?.aborted) onAbort();
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    return await performRequest(controller.signal);
  } catch (error) {
    // Closes the connection behind a response rejected before it was read.
    controller.abort();
    throw error;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
}

function createCaAwareFetch({ caBundlePem, baseFetch = fetch, maxResponseBytes = MAX_RESPONSE_BYTES } = {}) {
  if (typeof caBundlePem !== "string" || caBundlePem.length === 0) {
    throw new AgentProtocolError("createCaAwareFetch requires a non-empty CA bundle", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  return (url, init = {}) => {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") return baseFetch(url, init);
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (fn, value) => {
        if (settled) return;
        settled = true;
        init.signal?.removeEventListener("abort", onAbort);
        fn(value);
      };
      const onAbort = () => request.destroy(new Error("request aborted"));
      const request = https.request({
        protocol: "https:",
        hostname: parsed.hostname,
        port: parsed.port || 443,
        path: parsed.pathname,
        method: init.method || "GET",
        headers: init.headers || {},
        ca: caBundlePem,
        rejectUnauthorized: true,
      }, (response) => {
        const chunks = [];
        let total = 0;
        response.on("data", (chunk) => {
          total += chunk.length;
          if (total > maxResponseBytes) {
            response.destroy(new Error("response body exceeds limit"));
            return;
          }
          chunks.push(chunk);
        });
        response.on("error", (err) => finish(reject, err));
        response.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          finish(resolve, {
            ok: response.statusCode >= 200 && response.statusCode < 300,
            status: response.statusCode || 0,
            headers: { get: (name) => response.headers[String(name).toLowerCase()] || null },
            __readBoundedJson: () => parseJsonText(text),
          });
        });
      });
      request.on("error", (err) => finish(reject, err));
      if (init.signal?.aborted) return onAbort();
      init.signal?.addEventListener("abort", onAbort, { once: true });
      if (init.body !== undefined && init.body !== null) request.write(init.body);
      request.end();
    });
  };
}

function parseJsonText(text) {
  if (text.length === 0) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function readBoundedResponseJson(response) {
  const declaredLength = Number(response.headers?.get?.("content-length"));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    throw new AgentProtocolError("control-plane response exceeds the size limit", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  if (typeof response.__readBoundedJson === "function") return response.__readBoundedJson();
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_RESPONSE_BYTES) {
          await reader.cancel();
          throw new AgentProtocolError("control-plane response exceeds the size limit", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      reader.releaseLock?.();
    }
    return parseJsonText(Buffer.concat(chunks).toString("utf8"));
  }
  // Test doubles without a body stream are intentionally supported; real
  // Node fetch responses always take the bounded reader path above.
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function postJson(url, { signal, requestTimeoutMs = REQUEST_TIMEOUT_MS, ...options }) {
  return withRequestDeadline(signal, requestTimeoutMs, (requestSignal) => sendEnvelope(url, { ...options, requestSignal }));
}

async function sendEnvelope(url, { token, envelope, requestSignal, fetchImpl = fetch, onServerDate = null, outboxPassId }) {
  const { envelope: safeEnvelope, serialized } = prepareOutboundEnvelope(envelope);
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  if (typeof outboxPassId === "string" && /^[a-f0-9]{32}$/.test(outboxPassId)) {
    headers["x-certops-outbox-pass-id"] = outboxPassId;
  }
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers,
      body: serialized,
      signal: requestSignal,
      redirect: "error",
    });
  } catch (err) {
    throw new AgentProtocolError("network request to control plane failed", AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR, { cause: err });
  }
  if (response.status >= 300 && response.status < 400) {
    throw new AgentProtocolError("control-plane redirect was refused", AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status: response.status });
  }
  if (response.ok && typeof onServerDate === "function") {
    const dateHeaderValue = response.headers?.get?.("date");
    if (dateHeaderValue) {
      try {
        onServerDate(dateHeaderValue, Date.now());
      } catch (_err) {
        // A clock-sampling callback failure must never fail the protocol
        // request itself; the sample is simply lost.
      }
    }
  }
  const json = await readBoundedResponseJson(response);
  const retryAfterHeader = response.headers?.get?.("retry-after");
  const retryAfterSeconds = Number(retryAfterHeader);
  const retryAfterMs = Number.isFinite(retryAfterSeconds) && retryAfterSeconds >= 0
    ? Math.round(retryAfterSeconds * 1000)
    : null;
  return { status: response.status, ok: response.ok, json, envelope: safeEnvelope, retryAfterMs };
}

/**
 * Plain JSON POST for routes that do NOT use the agent-protocol message
 * envelope (B6 lease renew). Same transport hardening as postJson
 * (timeout, redirect refuse, bounded response, auth header) without the
 * envelope schema gate.
 */
function postPlainJson(url, { signal, requestTimeoutMs = REQUEST_TIMEOUT_MS, ...options }) {
  return withRequestDeadline(signal, requestTimeoutMs, (requestSignal) => sendPlainBody(url, { ...options, requestSignal }));
}

async function sendPlainBody(url, { token, body, requestSignal, fetchImpl = fetch, onServerDate = null }) {
  if (!isPlainObject(body)) {
    throw new AgentProtocolError("plain POST body must be an object", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  assertNoPrivateKeyMaterial(body);
  const sanitized = redactGenericSecrets(body);
  const serialized = JSON.stringify(sanitized);
  if (Buffer.byteLength(serialized, "utf8") > MAX_OUTBOUND_ENVELOPE_BYTES) {
    throw new AgentProtocolError(
      `refusing to send oversized plain body (max ${MAX_OUTBOUND_ENVELOPE_BYTES} bytes)`,
      AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE,
    );
  }
  const headers = { "content-type": "application/json" };
  if (token) headers.authorization = `Bearer ${token}`;
  let response;
  try {
    response = await fetchImpl(url, {
      method: "POST",
      headers,
      body: serialized,
      signal: requestSignal,
      redirect: "error",
    });
  } catch (err) {
    throw new AgentProtocolError("network request to control plane failed", AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR, { cause: err });
  }
  if (response.status >= 300 && response.status < 400) {
    throw new AgentProtocolError("control-plane redirect was refused", AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status: response.status });
  }
  if (response.ok && typeof onServerDate === "function") {
    const dateHeaderValue = response.headers?.get?.("date");
    if (dateHeaderValue) {
      try {
        onServerDate(dateHeaderValue, Date.now());
      } catch (_err) {
        // Clock sample must never fail the protocol request.
      }
    }
  }
  const json = await readBoundedResponseJson(response);
  const retryAfterHeader = response.headers?.get?.("retry-after");
  const retryAfterMs = typeof retryAfterHeader === "string" && /^\d+$/.test(retryAfterHeader)
    ? Number(retryAfterHeader) * 1000 : null;
  return { status: response.status, ok: response.ok, json, body: sanitized, retryAfterMs };
}

function validateRegistrationResponse(json, expectedProtocolVersion) {
  if (!isPlainObject(json)) {
    throw new AgentProtocolError("registration response must be an object", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  // signingKeyId/signingPublicKeyPem carry the control plane's job-signing
  // key pin (ADR-0003 trust-on-first-use); optional so a server that does
  // not sign dispatch yet still registers cleanly.
  const requiredKeys = new Set(["agentId", "credential", "protocolVersion"]);
  const optionalKeys = new Set(["signingKeyId", "signingPublicKeyPem"]);
  const keys = Object.keys(json);
  if (keys.some((key) => !requiredKeys.has(key) && !optionalKeys.has(key)) || [...requiredKeys].some((key) => !keys.includes(key))) {
    throw new AgentProtocolError("registration response contains unknown or missing fields", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  if (typeof json.agentId !== "string" || !AGENT_ID_PATTERN.test(json.agentId)) {
    throw new AgentProtocolError("registration response contains an invalid agentId", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  // The credential's embedded id is an independent, server-minted secret
  // identifier (see apps/api/services/certops/agentCredentials.js); it is
  // never expected to equal the agent-declared agentId, so only the shape
  // (ttagent_<id>_<secret>) is validated here.
  const credentialMatch = typeof json.credential === "string" ? CREDENTIAL_PATTERN.exec(json.credential) : null;
  if (!credentialMatch) {
    throw new AgentProtocolError("registration response contains an invalid credential", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  if (typeof json.protocolVersion !== "string" || !PROTOCOL_VERSION_PATTERN.test(json.protocolVersion) || json.protocolVersion !== expectedProtocolVersion) {
    throw new AgentProtocolError("registration response contains an unsupported protocolVersion", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  let signingKeyId = null;
  let signingPublicKeyPem = null;
  if (json.signingKeyId !== undefined && json.signingKeyId !== null) {
    if (typeof json.signingKeyId !== "string" || !AGENT_ID_PATTERN.test(json.signingKeyId)) {
      throw new AgentProtocolError("registration response contains an invalid signingKeyId", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    }
    signingKeyId = json.signingKeyId;
  }
  if (json.signingPublicKeyPem !== undefined && json.signingPublicKeyPem !== null) {
    if (
      typeof json.signingPublicKeyPem !== "string" ||
      json.signingPublicKeyPem.length === 0 ||
      json.signingPublicKeyPem.length > 8192 ||
      !json.signingPublicKeyPem.includes("BEGIN PUBLIC KEY") ||
      json.signingPublicKeyPem.includes("PRIVATE KEY")
    ) {
      throw new AgentProtocolError("registration response contains an invalid signingPublicKeyPem", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    }
    signingPublicKeyPem = json.signingPublicKeyPem;
  }
  if ((signingKeyId === null) !== (signingPublicKeyPem === null)) {
    throw new AgentProtocolError("registration response must provide signingKeyId and signingPublicKeyPem together", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
  }
  return { agentId: json.agentId, credential: json.credential, protocolVersion: json.protocolVersion, signingKeyId, signingPublicKeyPem };
}

/**
 * H3: normalize an optional heartbeat.signingKeyRotation notice. Malformed
 * notices become null (never adopted) rather than failing the whole
 * heartbeat — a bad rotation payload must not stop last_seen_at updates.
 *
 * @param {*} rotation
 * @returns {object|null}
 */
function normalizeSigningKeyRotation(rotation) {
  if (rotation === null || rotation === undefined) return null;
  if (!isPlainObject(rotation)) return null;
  const pendingSigningKeyId = rotation.pendingSigningKeyId;
  const pendingPublicKeyPem = rotation.pendingPublicKeyPem;
  if (
    typeof pendingSigningKeyId !== "string" ||
    !AGENT_ID_PATTERN.test(pendingSigningKeyId) ||
    typeof pendingPublicKeyPem !== "string" ||
    pendingPublicKeyPem.length === 0 ||
    pendingPublicKeyPem.length > 8192 ||
    !pendingPublicKeyPem.includes("BEGIN PUBLIC KEY") ||
    pendingPublicKeyPem.includes("PRIVATE KEY")
  ) {
    return null;
  }
  const normalized = {
    pendingSigningKeyId,
    pendingPublicKeyPem,
  };
  if (rotation.supersedesSigningKeyId !== undefined && rotation.supersedesSigningKeyId !== null) {
    if (
      typeof rotation.supersedesSigningKeyId !== "string" ||
      !AGENT_ID_PATTERN.test(rotation.supersedesSigningKeyId)
    ) {
      return null;
    }
    normalized.supersedesSigningKeyId = rotation.supersedesSigningKeyId;
  }
  if (rotation.status !== undefined && rotation.status !== null) {
    if (typeof rotation.status !== "string" || rotation.status.length === 0 || rotation.status.length > 64) {
      return null;
    }
    normalized.status = rotation.status;
  }
  return normalized;
}

/**
 * Light validation for heartbeat responses. Unlike registration, the
 * control plane may add fleet-ops fields over time; unknown keys are
 * preserved. signingKeyRotation is shape-checked (H3) before the runtime
 * may adopt it.
 *
 * @param {*} json
 * @returns {object}
 */
function validateHeartbeatResponse(json) {
  if (json === null || json === undefined) return {};
  if (!isPlainObject(json)) {
    throw new AgentProtocolError(
      "heartbeat response must be an object",
      AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE,
    );
  }
  if (!Object.prototype.hasOwnProperty.call(json, "signingKeyRotation")) {
    return json;
  }
  return {
    ...json,
    signingKeyRotation: normalizeSigningKeyRotation(json.signingKeyRotation),
  };
}

async function resolveCredential(getCredential) {
  return typeof getCredential === "function" ? await getCredential() : null;
}

function validationReceiptUnauthorized() {
  return new AgentProtocolError("Destination validation receipt authorization is unavailable",
    AGENT_PROTOCOL_ERROR_CODES.DESTINATION_VALIDATION_RECEIPT_UNAUTHORIZED);
}

async function prepareValidationReceiptAuthority(envelope, authorize, signal) {
  const { jobId, attemptId, claimId, nonce, status, deploymentDestinationValidation: receipt } = envelope.body;
  if (claimId !== attemptId || signal.aborted) throw validationReceiptUnauthorized();
  const { validation } = receipt;
  const context = Object.freeze({
    agentId: envelope.agentId, jobId, attemptId, claimId, nonce, status, signal,
    receipt: Object.freeze({ ...receipt, validation: Object.freeze({
      ...validation,
      affectedServiceRefs: Object.freeze([...validation.affectedServiceRefs]),
      permittedEffects: Object.freeze([...validation.permittedEffects]),
    }) }),
  });
  let listener;
  let assertCurrent;
  try {
    const aborted = new Promise((resolve) => { listener = addAbortListener(signal, () => resolve(false)); });
    assertCurrent = await Promise.race([aborted, authorize(context)]);
  } catch {
    // The trusted callback can encounter local policy or provisioning errors.
  } finally {
    listener?.[Symbol.dispose]();
  }
  if (typeof assertCurrent !== "function" || signal.aborted) throw validationReceiptUnauthorized();
  return () => {
    try {
      if (!signal.aborted) {
        const current = assertCurrent();
        if (current === true && !signal.aborted) return;
        // Observe rejection from a misconfigured async checker without waiting.
        if (types.isPromise(current)) void Promise.resolve(current).catch(() => {});
      }
    } catch {
      // Refuse without exposing policy details.
    }
    throw validationReceiptUnauthorized();
  };
}

function createProtocolClient({ serverUrl, agentId, protocolVersion, getCredential, signal, requestTimeoutMs = REQUEST_TIMEOUT_MS, fetchImpl = fetch, allowInsecureLocalHttp = false, onServerDate = null, sequenceAllocator = null, authorizeDestinationValidationReceipt = null, beforeClaim = null } = {}) {
  const baseUrl = parseServerUrl(serverUrl, { allowInsecureLocalHttp });
  if (!Number.isInteger(requestTimeoutMs) || requestTimeoutMs < 1 || requestTimeoutMs > 120_000) {
    throw new AgentProtocolError("requestTimeoutMs must be an integer between 1 and 120000", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  if (sequenceAllocator !== null && typeof sequenceAllocator?.next !== "function") {
    throw new AgentProtocolError("sequenceAllocator must expose a next() function when provided", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  const routeUrl = (route) => `${baseUrl}${route}`;
  if (authorizeDestinationValidationReceipt !== null && typeof authorizeDestinationValidationReceipt !== "function") {
    throw new AgentProtocolError("Destination validation receipt authorizer must be a function",
      AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
  }
  const send = (route, token, envelope, outboxPassId) =>
    postJson(routeUrl(route), { token, envelope, signal, requestTimeoutMs, fetchImpl, onServerDate, outboxPassId });
  const sendPlain = (route, token, body) => postPlainJson(routeUrl(route), { token, body, signal, requestTimeoutMs, fetchImpl, onServerDate });
  // Shutdown aborts the run-loop signal before log drain; log posts use timeout only.
  const sendJobLogs = (route, token, envelope) => postJson(routeUrl(route), {
    token,
    envelope,
    signal: undefined,
    requestTimeoutMs: JOB_LOG_POST_TIMEOUT_MS,
    fetchImpl,
    onServerDate,
  });

  // Per-agent monotonically increasing message counter, included as the
  // envelope's `sequence` field on every outbound message (register,
  // heartbeat, claim, result, evidence) and as the plain-body `sequence`
  // on lease renew (B6). The runtime injects a shared,
  // crash-safe persisted allocator (config.createSequenceAllocator) so
  // registration and steady-state clients draw from ONE stream and a
  // process restart NEVER reuses a value (the control plane hard-rejects
  // regressions). The in-memory fallback exists only for isolated
  // unit-test clients.
  let inMemorySequence = 0;
  function nextSequence() {
    if (sequenceAllocator) return sequenceAllocator.next();
    inMemorySequence += 1;
    return inMemorySequence;
  }

  // Sequence-bearing requests are strictly serialized: the sequence value
  // is allocated inside the queue immediately before its request is sent,
  // and the next request cannot allocate until the current one settled.
  // Without this, concurrent heartbeat/claim/discovery loops could deliver
  // a higher sequence before a lower one and get the lower one rejected as
  // a regression.
  let sendQueue = Promise.resolve();
  function enqueueSequencedSend(performSend, prepareSend = null) {
    const run = sendQueue.then(prepareSend === null ? () => performSend(nextSequence()) : async () => {
      const assertCurrent = await prepareSend();
      // Keep the last generation check in the same turn as sequence and send.
      assertCurrent?.();
      return performSend(nextSequence());
    });
    // Keep the chain alive whether the send succeeds or fails; failures
    // propagate to the caller through `run` itself.
    sendQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async function register({
    bootstrapToken,
    bootstrapTokenId,
    agentVersion,
    hostname = null,
    platform = null,
    nodeVersion = null,
    declaredTargetSelectors = [],
    declaredCommandProfileNames = [],
    declaredCapabilities = [],
    registrationId = null,
    supportedDnsProviders = undefined,
  } = {}) {
    if (typeof bootstrapToken !== "string" || bootstrapToken.length === 0) {
      throw new AgentProtocolError("register requires a bootstrapToken", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    const { status, ok, json } = await enqueueSequencedSend((sequence) =>
      send(ROUTES.REGISTER, bootstrapToken, buildEnvelope({
        agentId,
        protocolVersion,
        messageType: MESSAGE_TYPES.REGISTER,
        sequence,
        body: {
          bootstrapTokenId,
          agentVersion,
          hostname,
          platform,
          nodeVersion,
          declaredTargetSelectors,
          declaredCommandProfileNames,
          declaredCapabilities,
          ...(registrationId !== null && registrationId !== undefined
            ? { registrationId }
            : {}),
          ...(Array.isArray(supportedDnsProviders)
            ? { supportedDnsProviders }
            : {}),
        },
      })),
    );
    if (!ok) throw new AgentProtocolError(`agent registration failed with HTTP ${status}`, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status });
    return validateRegistrationResponse(json, protocolVersion);
  }

  // Transport only: callers must durably prepare the candidate and coordinate
  // with in-flight heartbeats, claims, and effects before making either request.
  // These calls do not join the sequenced send queue and do not isolate other
  // processes with equal OS rights. No runtime path invokes them yet.
  async function prepareCredentialRotation({ operationId, candidatePrefix, candidateHash } = {}) {
    if (typeof operationId !== "string" || !/^[a-f0-9]{32}$/.test(operationId) ||
        typeof candidatePrefix !== "string" || !/^ttagent_[a-f0-9]{16}$/.test(candidatePrefix) ||
        typeof candidateHash !== "string" || !/^[a-f0-9]{64}$/.test(candidateHash)) {
      throw new AgentProtocolError("invalid credential rotation preparation", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    let response;
    try {
      const token = await resolveCredential(getCredential);
      response = await sendPlain(ROUTES.ROTATION_PREPARE, token, { operationId, candidatePrefix, candidateHash });
    } catch (error) {
      throw new AgentProtocolError("credential rotation preparation request failed",
        error instanceof AgentProtocolError && error.code === AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR
          ? AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR : AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR,
        { status: Number.isInteger(error?.status) ? error.status : undefined });
    }
    if (!response.ok) throw new AgentProtocolError("credential rotation preparation was rejected", AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status: response.status });
    if (!isPlainObject(response.json) || Object.keys(response.json).length !== 1 || !["pending", "committed"].includes(response.json.state)) {
      throw new AgentProtocolError("invalid credential rotation preparation response", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    }
    return { state: response.json.state };
  }

  // Transport only: consumers must independently bind this response to an
  // enrolled workspace, agent row, origin, and authenticated TLS context.
  async function readCredentialRotationIdentity() {
    let response;
    try {
      const token = await resolveCredential(getCredential);
      if (!token) throw new Error("credential unavailable");
      response = await sendPlain(ROUTES.ROTATION_IDENTITY, token, {});
    } catch (_error) {
      throw new AgentProtocolError("agent identity request failed", AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR);
    }
    if (!response.ok || (response.status >= 300 && response.status < 400)) {
      throw new AgentProtocolError("agent identity request rejected", AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status: response.status });
    }
    const identity = response.json;
    const uuid = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
    if (!isPlainObject(identity) || Object.keys(identity).sort().join(",") !== "agentId,id,workspaceId" ||
        typeof identity.id !== "string" || !uuid.test(identity.id) || typeof identity.workspaceId !== "string" || !uuid.test(identity.workspaceId) ||
        typeof identity.agentId !== "string" || !AGENT_ID_PATTERN.test(identity.agentId)) {
      throw new AgentProtocolError("invalid agent identity response", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    }
    return identity;
  }

  async function confirmCredentialRotation({ operationId, candidateCredential } = {}) {
    if (typeof operationId !== "string" || !/^[a-f0-9]{32}$/.test(operationId) ||
        typeof candidateCredential !== "string" || !/^ttagent_[a-f0-9]{16}_[a-f0-9]{64}$/.test(candidateCredential)) {
      throw new AgentProtocolError("invalid credential rotation confirmation", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    let response;
    try { response = await sendPlain(ROUTES.ROTATION_CONFIRM, candidateCredential, { operationId }); }
    catch (error) { throw new AgentProtocolError("credential rotation confirmation request failed",
      error instanceof AgentProtocolError && error.code === AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR
        ? AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR : AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR,
      { status: Number.isInteger(error?.status) ? error.status : undefined }); }
    if (!response.ok) throw new AgentProtocolError("credential rotation confirmation was rejected", AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status: response.status });
    if (!isPlainObject(response.json) || Object.keys(response.json).length !== 1 || response.json.state !== "committed") {
      throw new AgentProtocolError("invalid credential rotation confirmation response", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    }
    return { state: "committed" };
  }

  // Explicit transport only. ACK must be called only after a qualified store
  // has verified durable persistence and local execution is coordinated.
  async function acknowledgeCredentialRotation({ operationId, candidateCredential } = {}) {
    if (typeof operationId !== "string" || !/^[a-f0-9]{32}$/.test(operationId) ||
        typeof candidateCredential !== "string" || !/^ttagent_[a-f0-9]{16}_[a-f0-9]{64}$/.test(candidateCredential)) {
      throw new AgentProtocolError("invalid credential rotation acknowledgement", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    let response;
    try { response = await sendPlain(ROUTES.ROTATION_ACKNOWLEDGE, candidateCredential, { operationId }); }
    catch (error) { throw new AgentProtocolError("credential rotation acknowledgement request failed",
      error instanceof AgentProtocolError && error.code === AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR
        ? AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR : AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR,
      { status: Number.isInteger(error?.status) ? error.status : undefined }); }
    if (!response.ok) throw new AgentProtocolError("credential rotation acknowledgement was rejected", AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status: response.status });
    if (!isPlainObject(response.json) || Object.keys(response.json).length !== 1 || response.json.state !== "acknowledged") {
      throw new AgentProtocolError("invalid credential rotation acknowledgement response", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    }
    return { state: "acknowledged" };
  }

  async function heartbeat({
    agentVersion,
    supportedOperations = undefined,
    ntpSynced = null,
    uptimeSeconds = null,
    pinnedSigningKeyId = null,
    clockOffsetMs = null,
    supportedDnsProviders = undefined,
    declaredCapabilities = undefined,
    declaredTargetSelectors = undefined,
    declaredCommandProfileNames = undefined,
  } = {}) {
    const token = await resolveCredential(getCredential);
    const { status, ok, json } = await enqueueSequencedSend((sequence) =>
      send(ROUTES.HEARTBEAT, token, buildEnvelope({
        agentId,
        protocolVersion,
        messageType: MESSAGE_TYPES.HEARTBEAT,
        clockOffsetMs,
        sequence,
        body: {
          agentVersion,
          ...(Array.isArray(supportedOperations) ? { supportedOperations } : {}),
          ntpSynced,
          uptimeSeconds,
          pinnedSigningKeyId,
          ...(Array.isArray(supportedDnsProviders)
            ? { supportedDnsProviders }
            : {}),
          ...(Array.isArray(declaredCapabilities)
            ? { declaredCapabilities }
            : {}),
          ...(Array.isArray(declaredCommandProfileNames) ? { declaredCommandProfileNames } : {}),
          // A non-empty list replaces the stored selectors. Omitting an
          // empty list leaves them unchanged, matching the server rule.
          ...(Array.isArray(declaredTargetSelectors) && declaredTargetSelectors.length > 0
            ? { declaredTargetSelectors }
            : {}),
        },
      })),
    );
    if (status === 410) return { retired: true };
    if (!ok) throw new AgentProtocolError(`heartbeat failed with HTTP ${status}`, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status });
    return validateHeartbeatResponse(json ?? {});
  }

  async function claim({ maxJobs = 1, supportedActions = [], supportedDnsProviders = undefined } = {}) {
    const token = await resolveCredential(getCredential);
    const { status, ok, json } = await enqueueSequencedSend((sequence) =>
      send(ROUTES.CLAIM, token, buildEnvelope({
        agentId,
        protocolVersion,
        messageType: MESSAGE_TYPES.CLAIM,
        sequence,
        body: {
          maxJobs,
          supportedActions,
          ...(Array.isArray(supportedDnsProviders)
            ? { supportedDnsProviders }
            : {}),
        },
      })),
      beforeClaim ? async () => {
        await beforeClaim();
        return () => {
          if (signal?.aborted) {
            throw new AgentProtocolError("claim canceled before dispatch", AGENT_PROTOCOL_ERROR_CODES.NETWORK_ERROR,
              { cause: signal.reason });
          }
        };
      } : null,
    );
    if (!ok) throw new AgentProtocolError(`claim failed with HTTP ${status}`, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status });
    if (json !== null && !isPlainObject(json)) throw new AgentProtocolError("claim response must be an object", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    if (json?.jobs !== undefined && !Array.isArray(json.jobs)) throw new AgentProtocolError("claim response jobs must be an array", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    if (Array.isArray(json?.jobs) && json.jobs.length > 16) throw new AgentProtocolError("claim response contains too many jobs", AGENT_PROTOCOL_ERROR_CODES.INVALID_RESPONSE);
    const jobs = json?.jobs ?? [];
    const offers = Array.isArray(json?.logStreams) ? json.logStreams : [];
    jobs.forEach((job, index) => {
      if (offers[index]) rememberClaimLogStream(job, offers[index]);
    });
    return jobs;
  }

  /**
   * Execution-console batch. Not sequenced: it must not share the control
   * channel queue, or a slow log post would delay heartbeats, leases, and
   * results. HTTP errors are returned so the sender can split, back off, or stop.
   */
  async function postJobLogs({ jobId, body } = {}) {
    if (typeof jobId !== "string" || jobId.length === 0 || !AGENT_ID_PATTERN.test(jobId)) {
      throw new AgentProtocolError("postJobLogs requires a valid jobId", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    const token = await resolveCredential(getCredential);
    const route = ROUTES.LOGS.replace("{jobId}", encodeURIComponent(jobId));
    const { status, ok, json, retryAfterMs } = await sendJobLogs(route, token, buildEnvelope({
      agentId,
      protocolVersion,
      messageType: MESSAGE_TYPES.LOG,
      body,
    }));
    return { status, ok, json, retryAfterMs };
  }

  /**
   * B6: renew the job lease (and transition claimed→running on first call).
   * This route does NOT use the message envelope; body is { claimId, sequence }.
   * Sequence is always allocated from the shared counter (once any sequenced
   * message has been sent, omitting it is rejected server-side).
   *
   * 409 (ownership / sequence) and 410 (retired) return a distinguishable
   * `{ ok: false, status, code }` so the runtime can abort the job cleanly
   * without treating them as uncaught transport errors. Other non-2xx still
   * throw AgentProtocolError.
   *
   * @param {{ jobId: string, claimId: string }} params
   * @returns {Promise<object|{ ok: false, status: number, code: string|null }>}
   */
  async function renewLease({ jobId, claimId } = {}) {
    if (typeof jobId !== "string" || jobId.length === 0 || !AGENT_ID_PATTERN.test(jobId)) {
      throw new AgentProtocolError("renewLease requires a valid jobId", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    if (typeof claimId !== "string" || claimId.length === 0 || !AGENT_ID_PATTERN.test(claimId)) {
      throw new AgentProtocolError("renewLease requires a valid claimId", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    const token = await resolveCredential(getCredential);
    const leasePath = `${ROUTES.LEASE}/${encodeURIComponent(jobId)}/lease`;
    const { status, ok, json, retryAfterMs } = await enqueueSequencedSend((sequence) =>
      sendPlain(leasePath, token, { claimId, sequence }),
    );
    if (status === 409 || status === 410) {
      return {
        ok: false,
        status,
        code: isPlainObject(json) && typeof json.code === "string" ? json.code : null,
      };
    }
    if (!ok) {
      throw new AgentProtocolError(
        `lease renew failed with HTTP ${status}`,
        AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR,
        { status, ...(status === 429 && retryAfterMs !== null ? { retryAfterMs } : {}) },
      );
    }
    return json ?? {};
  }

  async function authorizeIisConsumer({ jobId, claimId, consumerId, authorizationRevision } = {}) {
    if (typeof jobId !== "string" || !AGENT_ID_PATTERN.test(jobId) || jobId.length > 128 ||
        typeof claimId !== "string" || !AGENT_ID_PATTERN.test(claimId) || claimId.length > 128 ||
        typeof consumerId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(consumerId) ||
        !Number.isSafeInteger(authorizationRevision) || authorizationRevision < 1) {
      throw new AgentProtocolError("invalid IIS consumer authorization", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    const token = await resolveCredential(getCredential);
    const path = `${ROUTES.LEASE}/${encodeURIComponent(jobId)}/iis-consent`;
    const { ok, json } = await enqueueSequencedSend((sequence) =>
      sendPlain(path, token, { claimId, consumerId, authorizationRevision, sequence }));
    return ok === true && isPlainObject(json) && json.allowed === true;
  }
  /**
   * Reports the terminal outcome of a job attempt.
   *
   * claimId is the server-assigned claim id from the signed dispatch payload;
   * the control plane re-proves claim ownership with it (ADR-0003). nonce is
   * the single-use dispatch nonce consumed server-side by the replay ledger.
   * Both are included in the body only when non-null so a bootstrap-mode
   * report stays schema-minimal (the results route falls back to attemptId
   * when claimId is absent).
   */
  async function reportResult({ jobId, attemptId, status: jobStatus, rejectionReason = null, keyRotated = null, errorMessage = null, claimId = null, nonce = null, clockOffsetMs = null, trustResult = null, enrollmentResult = null, preflightResult = null, publicationReceipt = null, publicationCertificatePem = null, deploymentReceipt = null, cleanupReceipt = null, reconciliationReceipt = null, deploymentDestinationValidation = null, deploymentDestinationObservationReceipt = null, deploymentDestinationExecutionReceipt = null, fileAcmeIssuanceReceipt = null, issuerRevocationResult = null, issuerRevocationStatus = null } = {}, options) {
    if (deploymentDestinationExecutionReceipt !== null && claimId !== attemptId) {
      throw new AgentProtocolError("Execution receipt claim must match its attempt", AGENT_PROTOCOL_ERROR_CODES.INVALID_MESSAGE);
    }
    const body = {
      jobId,
      attemptId,
      status: jobStatus,
      rejectionReason,
      keyRotated,
      errorMessage,
      ...(claimId !== null ? { claimId } : {}),
      ...(nonce !== null ? { nonce } : {}),
      // Only the job family that produced each object sets it. Other result
      // bodies stay byte-identical: the property is omitted, not sent as null.
      ...(trustResult !== null ? { trustResult } : {}),
      ...(fileAcmeIssuanceReceipt !== null ? { fileAcmeIssuanceReceipt } : {}),
      ...(issuerRevocationResult !== null ? { issuerRevocationResult } : {}),
      ...(issuerRevocationStatus !== null ? { issuerRevocationStatus } : {}),
      ...(publicationReceipt !== null ? { publicationReceipt, publicationCertificatePem } : {}),
      ...(deploymentReceipt !== null ? { deploymentReceipt } : {}),
      ...(cleanupReceipt !== null ? { cleanupReceipt } : {}),
      ...(reconciliationReceipt !== null ? { reconciliationReceipt } : {}),
      ...(deploymentDestinationValidation !== null ? { deploymentDestinationValidation } : {}),
      ...(deploymentDestinationObservationReceipt !== null ? { deploymentDestinationObservationReceipt } : {}),
      ...(deploymentDestinationExecutionReceipt !== null ? { deploymentDestinationExecutionReceipt } : {}),
      ...(enrollmentResult !== null ? { enrollmentResult } : {}),
      ...(preflightResult !== null ? { preflightResult } : {}),
    };
    const envelopeOptions = { agentId, protocolVersion, messageType: MESSAGE_TYPES.RESULT, clockOffsetMs, body };
    // Snapshot the exact checked receipt before any credential or queue wait.
    const guarded = deploymentDestinationValidation !== null && authorizeDestinationValidationReceipt !== null
      ? buildEnvelope(envelopeOptions) : null;
    const token = await resolveCredential(getCredential);
    const { status, ok, json } = await enqueueSequencedSend((sequence) => {
      if (guarded && signal?.aborted) throw validationReceiptUnauthorized();
      return send(ROUTES.RESULTS, token, guarded
        ? { ...guarded, sentAt: new Date().toISOString(), sequence }
        : buildEnvelope({ ...envelopeOptions, sequence }), options?.outboxPassId);
    }, guarded ? () => withRequestDeadline(signal, requestTimeoutMs, (deadline) =>
      prepareValidationReceiptAuthority(guarded, authorizeDestinationValidationReceipt, deadline)) : null);
    if (!ok) throw new AgentProtocolError(`reportResult failed with HTTP ${status}`, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status });
    return json ?? {};
  }

  /**
   * claimId (or its attemptId alias) binds this evidence to the claim/attempt
   * that produced it, per evidenceBody in the agent-protocol schema. Both are
   * forwarded only when non-null so jobless/unclaimed evidence (e.g.
   * discovery observations) stays schema-minimal. This is the wire half of
   * the evidence-claim-binding-v1 capability declared at registration; see
   * buildEvidenceBody (packages/agent/src/evidence) for the body-builder half.
   */
  async function reportEvidence({ jobId = null, evidenceItems, claimId = null, attemptId = null } = {}, options) {
    const itemsWithIds = Array.isArray(evidenceItems)
      ? evidenceItems.map((item) =>
          item && typeof item.evidenceId === "string" && item.evidenceId.length > 0
            ? item
            : { ...item, evidenceId: computeEvidenceId(jobId, item) },
        )
      : evidenceItems;
    const body = {
      jobId,
      evidenceItems: itemsWithIds,
      ...(claimId !== null ? { claimId } : {}),
      ...(attemptId !== null ? { attemptId } : {}),
    };
    const token = await resolveCredential(getCredential);
    const { status, ok, json } = await enqueueSequencedSend((sequence) =>
      send(ROUTES.RESULTS, token,
        buildEnvelope({ agentId, protocolVersion, messageType: MESSAGE_TYPES.EVIDENCE, sequence, body }),
        options?.outboxPassId),
    );
    if (!ok) throw new AgentProtocolError(`reportEvidence failed with HTTP ${status}`, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status });
    return json ?? {};
  }

  async function reportIisAbsenceProof(proofs) {
    const token = await resolveCredential(getCredential);
    const { status, ok, json } = await enqueueSequencedSend((sequence) =>
      send(ROUTES.RESULTS, token, buildEnvelope({ agentId, protocolVersion, messageType: MESSAGE_TYPES.IIS_ABSENCE_PROOF, sequence, body: { proofs } })),
    );
    if (!ok) throw new AgentProtocolError(`IIS absence proof failed with HTTP ${status}`, AGENT_PROTOCOL_ERROR_CODES.HTTP_ERROR, { status });
    return json ?? {};
  }

  return { register, heartbeat, claim, renewLease, authorizeIisConsumer, reportResult, reportEvidence, reportIisAbsenceProof, postJobLogs, prepareCredentialRotation, confirmCredentialRotation, acknowledgeCredentialRotation, readCredentialRotationIdentity };
}

module.exports = {
  ROUTES,
  MESSAGE_TYPES,
  AGENT_PROTOCOL_ERROR_CODES,
  AgentProtocolError,
  REQUEST_TIMEOUT_MS,
  MAX_RESPONSE_BYTES,
  MAX_OUTBOUND_ENVELOPE_BYTES,
  validateEnvelopeShape,
  prepareOutboundEnvelope,
  validateRegistrationResponse,
  validateHeartbeatResponse,
  parseServerUrl,
  createCaAwareFetch,
  jitteredDelay,
  withRetry,
  startPollLoop,
  createProtocolClient,
  createCredentialRotationCandidate,
  readClaimLogStream,
};
