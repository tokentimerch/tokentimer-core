"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify } = require("node:crypto");
const { addAbortListener } = require("node:events");
const https = require("node:https");
const tls = require("node:tls");
const { beforeAbort, checkpointHost, normalizeBinding, MAX_RETAINED_BYTES } =
  require("./store-collector-checkpoint-relay.cjs");
const { createStoreCutCustodyClient, createStoreCutCustodyRoutes } = require("./store-collector-cut-custody.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { NATIVE_WRITE, NATIVE_READ, FINAL_WRITE, FINAL_READ, FINAL_LIMIT, StoreAuditWriteError,
  createStoreCalibrationRetentionRoutes, openStoreCalibrationRetention } = require("./store-calibration-retention.cjs");
const { DIAGNOSTIC_ROUTE, MAX_DIAGNOSTIC_BYTES, validateFailureDiagnostic } = require("./store-cng-receipt-diagnostic.cjs");

const WRITE = "/v1/store-cut/write";
const REOPEN = "/v1/store-cut/reopen";
const ARM = "/v1/store-cut/arm";
const SCOPE = "certops-adcs-store-cut-transport-v1";
const SOURCES = ["ca", "cng", "etw", "security"];
const SHA = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const MAX_WIRE = Math.ceil(MAX_RETAINED_BYTES / 3) * 4 + 8192;
const MAX_CALIBRATION_WIRE = Math.ceil(FINAL_LIMIT / 3) * 4 + 8192;
const BUDGET_MS = 320;
const wire = value => Buffer.from(JSON.stringify(value));
const hash = value => createHash("sha256").update(value).digest("hex");
const fingerprint = key => hash(key.export({ format: "der", type: "spki" }));

function cngTrace(diagnostic, route, body) {
  if (!diagnostic || body?.auditSource !== "cng") return;
  if (route === NATIVE_WRITE) return diagnostic.track("write", body.contentSha256);
  if (route === NATIVE_READ) return diagnostic.track("reopen", body.receiptId);
}

function fields(value, expected) {
  assert.deepEqual(Object.keys(value).sort(), expected);
}

function parse(bytes) {
  const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.ok(wire(value).equals(bytes), "Custody request or response has ambiguous encoding");
  return value;
}

function rawCut(value) {
  assert.ok(typeof value === "string" && value.length <= Math.ceil(MAX_RETAINED_BYTES / 3) * 4);
  const bytes = Buffer.from(value, "base64");
  assert.ok(bytes.length > 0 && bytes.length <= MAX_RETAINED_BYTES && bytes.toString("base64") === value,
    "Exact original retained cut bytes required");
  return bytes;
}

function signatureKey(publicKey, approvedSha256, otherKeys) {
  const key = readReviewKey(publicKey);
  assert.match(approvedSha256, SHA);
  assert.equal(fingerprint(key), approvedSha256, "Custody signer differs from the reviewed pin");
  assert.ok(otherKeys.length > 0 && otherKeys.every(pem => !key.equals(readReviewKey(pem))),
    "Custody signer must be distinct from the runtime reviewer and source signers");
  return key;
}

function openLease(binding, signal) {
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  binding = normalizeBinding(binding);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000, "Original Store custody lease required");
  const stop = new AbortController();
  const lifetime = AbortSignal.any([signal, AbortSignal.timeout(remaining), stop.signal]);
  const leaseEnd = performance.now() + remaining;
  return { binding, lifetime, stop, deadline(attempt, budget = BUDGET_MS) {
    const deadline = Math.min(leaseEnd, performance.now() + budget);
    const active = AbortSignal.any([lifetime, attempt, AbortSignal.timeout(budget)]);
    return { active, current() {
      active.throwIfAborted();
      assert.ok(performance.now() < deadline && Date.now() < binding.expiresUnixMs, "Store custody challenge expired");
    } };
  } };
}

function transportClaim(binding, route, nonce, body, reply, host) {
  return { schema: SCOPE, binding, route, nonce, host, requestSha256: hash(wire(body)), responseSha256: hash(wire(reply)) };
}

function tlsOptions(identity) {
  assert.ok(identity?.ca && identity?.cert && identity?.key, "Original mutual TLS identity required");
  const { ca, cert, key } = identity;
  return { ca, cert, key, minVersion: "TLSv1.3", rejectUnauthorized: true };
}

async function readJson(message, limit = MAX_WIRE) {
  const { headers } = message;
  assert.equal(headers["content-type"], "application/json");
  assert.equal(headers["content-encoding"], undefined);
  assert.equal(headers["transfer-encoding"], undefined);
  assert.match(headers["content-length"] ?? "", /^[1-9][0-9]{0,6}$/);
  const length = Number(headers["content-length"]);
  assert.ok(length <= limit, "Off-host custody frame exceeds its byte bound");
  let received = 0;
  const chunks = [];
  for await (const chunk of message) {
    received += chunk.length;
    assert.ok(received <= length, "Off-host custody frame exceeded its declared length");
    chunks.push(chunk);
  }
  assert.equal(received, length);
  return parse(Buffer.concat(chunks, received));
}

// The custody process holds its private signer and the original append/reopen
// store. The caller owns the listener and selects its protected bind address.
function createStoreCutCustodyHttpsServer({ binding, signal, tlsIdentity, approvedRelayLeafSha256, publicKey,
  approvedSignerSha256, reviewerPublicKey, readers, retainedStore, signReadback, calibrationStorage, diagnostic,
  retainControllerDiagnostic }) {
  const lease = openLease(binding, signal);
  binding = lease.binding;
  assert.match(approvedRelayLeafSha256, SHA);
  fields(readers, SOURCES);
  const roleKeys = SOURCES.map(source => readers[source].key);
  const key = signatureKey(publicKey, approvedSignerSha256, [reviewerPublicKey, ...roleKeys]);
  assert.equal(new Set([reviewerPublicKey, ...roleKeys].map(pem => fingerprint(readReviewKey(pem)))).size, 5,
    "The runtime reviewer and native readers must have distinct keys");
  function armReaders(cursors) {
    fields(cursors, SOURCES);
    const states = Object.fromEntries(SOURCES.map(source => {
      const { lifetimeId, baselineSha256 } = cursors[source];
      assert.match(lifetimeId, ID);
      assert.match(baselineSha256, SHA);
      return [source, { lifetimeId, previousSha256: baselineSha256, pem: readers[source].key, sequence: 0, outstanding: false }];
    }));
    for (const field of ["lifetimeId", "previousSha256"]) {
      assert.equal(new Set(Object.values(states).map(state => state[field])).size, SOURCES.length,
        "Original readers require distinct lifetimes and baselines");
    }
    return states;
  }
  let states = calibrationStorage ? undefined : armReaders(readers);
  const routes = createStoreCutCustodyRoutes({ binding, retainedStore, publicKey, signReadback });
  const pending = new Map();
  let originalHost;
  let cutFailed = false;
  let failureSubmitted = false;
  const auxiliary = calibrationStorage && createStoreCalibrationRetentionRoutes({ binding, storage: calibrationStorage,
    key, storeId: approvedSignerSha256, signReadback, readOriginalHost() {
      assert.ok(states && Object.values(states).every(state => state.sequence > 0),
        "Terminal proof requires a prior verified checkpoint from every original reader");
      return originalHost;
    } });

  async function move(route, body, active, trace) {
    if (route === DIAGNOSTIC_ROUTE) {
      fields(body, ["binding", "snapshot"]);
      assert.deepEqual(body.binding, binding);
      const { snapshot } = body;
      validateFailureDiagnostic(snapshot, "member");
      assert.equal(failureSubmitted, false);
      failureSubmitted = true;
      await Promise.all([
        calibrationStorage.retainCngDiagnostic("member", snapshot, active),
        retainControllerDiagnostic(snapshot.phase, active),
      ]);
      return { reply: {}, host: null };
    }
    if (auxiliary && Object.hasOwn(auxiliary, route)) return auxiliary[route](body, active, trace);
    assert.equal(cutFailed, false, "Original checkpoint custody failed");
    if (route === ARM) {
      assert.equal(states, undefined, "Original cut lifetimes are already armed");
      for (const source of SOURCES) fields(body[source], ["baselineSha256", "lifetimeId"]);
      states = armReaders(body);
      return { reply: {}, host: null };
    }
    assert.ok(states, "Original checkpoint custody has not armed");
    if (route === WRITE) {
      fields(body, ["bytes"]);
      const bytes = rawCut(body.bytes);
      const cut = parse(bytes);
      fields(cut, ["claim", "evidenceBase64", "receiptBase64", "signatureBase64"]);
      const { claim, receiptBase64, signatureBase64, evidenceBase64 } = cut;
      fields(claim, ["binding", "challenge", "evidenceSha256", "host", "lifetimeId", "lostRecords",
        "previousSha256", "schema", "sequence", "source"]);
      assert.equal(claim.schema, "certops-adcs-store-source-cut-v1");
      assert.deepEqual(claim.binding, binding);
      const host = checkpointHost(claim.host);
      if (originalHost) assert.deepEqual(host, originalHost, "Original Windows service lifetime changed");
      assert.ok(SOURCES.includes(claim.source), "Original reader role required");
      const state = states[claim.source];
      assert.ok(!state.outstanding, "Overlapping custody writes for one original source");
      assert.equal(claim.lifetimeId, state.lifetimeId);
      assert.equal(claim.sequence, state.sequence + 1);
      assert.equal(claim.previousSha256, state.previousSha256);
      assert.equal(claim.lostRecords, 0);
      assert.match(claim.challenge, SHA);
      const evidence = rawCut(evidenceBase64);
      assert.equal(hash(evidence), claim.evidenceSha256);
      assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey: state.pem }), claim);
      originalHost = host;
      state.outstanding = true;
      const reply = await beforeAbort(active, () => routes[WRITE](body, { signal: active }));
      active.throwIfAborted();
      assert.ok(!pending.has(reply.receiptId), "Original custody receipt ID was reused");
      pending.set(reply.receiptId, { host, state, retainedSha256: hash(bytes) });
      return { reply, host };
    }
    fields(body, ["receiptId"]);
    const written = pending.get(body.receiptId);
    assert.ok(written, "Reopen requires an outstanding original cut");
    pending.delete(body.receiptId);
    const reply = await beforeAbort(active, () => routes[REOPEN](body, { signal: active }));
    active.throwIfAborted();
    assert.equal(hash(rawCut(reply.bytes)), written.retainedSha256, "Off-host reopen changed the original bytes");
    written.state.sequence++;
    written.state.previousSha256 = written.retainedSha256;
    written.state.outstanding = false;
    return { reply, host: written.host };
  }

  const server = https.createServer({ ...tlsOptions(tlsIdentity), requestCert: true }, async (request, response) => {
    const peer = request.socket.getPeerCertificate().raw;
    const diagnosticRoute = request.url === DIAGNOSTIC_ROUTE;
    const extraRoute = auxiliary && (Object.hasOwn(auxiliary, request.url) ||
      (diagnosticRoute && typeof calibrationStorage.retainCngDiagnostic === "function" && typeof retainControllerDiagnostic === "function"));
    const arm = Boolean(auxiliary && request.url === ARM);
    if (!request.socket.authorized || !Buffer.isBuffer(peer) || hash(peer) !== approvedRelayLeafSha256 ||
        request.method !== "POST" || (!Object.hasOwn(routes, request.url) && !extraRoute && !arm) || lease.lifetime.aborted) {
      request.destroy();
      return;
    }
    const connection = new AbortController();
    response.once("close", () => {
      if (!response.writableFinished) connection.abort(new Error("Original custody connection closed"));
    });
    const final = request.url === FINAL_WRITE || request.url === FINAL_READ;
    const { active, current } = lease.deadline(connection.signal, diagnosticRoute ? 1500 : final ? 10000 : BUDGET_MS);
    const limit = diagnosticRoute ? MAX_DIAGNOSTIC_BYTES : extraRoute ? MAX_CALIBRATION_WIRE : MAX_WIRE;
    let trace;
    try {
      const packet = await beforeAbort(active, () => readJson(request, limit));
      current();
      fields(packet, ["body", "nonce"]);
      assert.match(packet.nonce, SHA);
      trace = cngTrace(diagnostic, request.url, packet.body);
      if (trace) {
        trace("request-envelope-validated");
        response.once("finish", () => trace("response-finished"));
        response.once("close", () => { if (!response.writableFinished) trace("response-closed"); });
      }
      const { reply, host } = await move(request.url, packet.body, active, trace);
      current();
      const receipt = wire(transportClaim(binding, request.url, packet.nonce, packet.body, reply, host));
      trace?.("response-sign-start");
      const signature = await beforeAbort(active, () => signReadback(Buffer.from(receipt), { signal: active }));
      current();
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, receipt, key, signature),
        "Independent custody signer changed");
      trace?.("response-signed");
      const envelope = wire({ reply, receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") });
      assert.ok(envelope.length <= limit);
      response.writeHead(200, { "content-type": "application/json", "content-length": envelope.length, "cache-control": "no-store" });
      trace?.("response-end");
      response.end(envelope);
    } catch (error) {
      trace?.(connection.signal.aborted || lease.lifetime.aborted ? "server-cancelled" :
        active.aborted ? "server-window" : "server-failed");
      if (!auxiliary) lease.stop.abort(error);
      else if (!extraRoute) {
        cutFailed = true;
        pending.clear();
      }
      request.destroy();
      response.destroy();
    }
  });
  addAbortListener(lease.lifetime, () => {
    pending.clear();
    if (server.listening) server.close();
    server.closeAllConnections();
  });
  return Object.freeze({ server, signal: lease.lifetime, close: () => lease.stop.abort(new Error("Original custody server closed")) });
}

function send(endpoint, route, packet, options, signal, limit, responseStep, trace) {
  return new Promise((resolve, reject) => {
    const body = wire(packet);
    assert.ok(body.length <= limit, "Off-host custody frame exceeds its byte bound");
    const request = https.request(new URL(route, endpoint), {
      ...options, method: "POST", agent: false, signal,
      headers: { "content-type": "application/json", "content-length": body.length },
    }, response => {
      trace?.("response-headers");
      if (response.statusCode !== 200) {
        trace?.("response-refused");
        responseStep?.("http-status");
        response.destroy();
        reject(new Error("Off-host custody refused the bounded request"));
        return;
      }
      responseStep?.("response-format");
      readJson(response, limit).then(value => {
        trace?.("response-decoded");
        resolve(value);
      }, reject);
    });
    if (trace) {
      request.once("socket", socket => {
        socket.once("secureConnect", () => { if (socket.authorized) trace("tls-ready"); });
      });
      request.once("finish", () => trace("request-finished"));
    }
    request.once("error", reject);
    request.end(body);
  });
}

// This returns the stock relay custody interface with an owned lifetime. It
// never loads a custody private key or retries a cut on another peer.
function openStoreCutCustodyHttpsClient({ binding, signal, origin, tlsIdentity, approvedCustodyLeafSha256,
  publicKey, approvedSignerSha256, reviewerPublicKey, readerPublicKeys, calibration = false, diagnostic }) {
  const lease = openLease(binding, signal);
  binding = lease.binding;
  const endpoint = new URL(origin);
  assert.ok(endpoint.protocol === "https:" && endpoint.origin === origin, "Exact protected HTTPS custody origin required");
  assert.match(approvedCustodyLeafSha256, SHA);
  assert.ok(Array.isArray(readerPublicKeys) && readerPublicKeys.length === SOURCES.length, "Original native reader keys required");
  const key = signatureKey(publicKey, approvedSignerSha256, [reviewerPublicKey, ...readerPublicKeys]);
  const options = { ...tlsOptions(tlsIdentity), checkServerIdentity(hostname, certificate) {
    const error = tls.checkServerIdentity(hostname, certificate);
    if (error) return error;
    if (hash(certificate.raw) !== approvedCustodyLeafSha256) return new Error("Custody TLS peer differs from the reviewed pin");
  } };
  const pending = new Map();
  const cutStop = new AbortController();
  const cutLifetime = AbortSignal.any([lease.lifetime, cutStop.signal]);
  addAbortListener(cutLifetime, () => pending.clear());
  async function postRequest(route, body, host, attempt, isExtra = false) {
    const final = route === FINAL_WRITE || route === FINAL_READ;
    const diagnosticRoute = route === DIAGNOSTIC_ROUTE;
    const { active, current } = lease.deadline(attempt, diagnosticRoute ? 1500 : final ? 10000 : BUDGET_MS);
    const trace = cngTrace(diagnostic, route, body);
    const auditWrite = trace && route === NATIVE_WRITE;
    let step = "window";
    try {
      current();
      step = "no-response";
      const nonce = randomBytes(32).toString("hex");
      trace?.("post-start");
      const envelope = await beforeAbort(active, () => send(endpoint, route, { nonce, body }, options, active,
        diagnosticRoute ? MAX_DIAGNOSTIC_BYTES : isExtra ? MAX_CALIBRATION_WIRE : MAX_WIRE,
        auditWrite ? observed => { step = observed; } : undefined, trace));
      step = "window";
      current();
      step = "response-format";
      fields(envelope, ["receiptBase64", "reply", "signatureBase64"]);
      const { reply, receiptBase64, signatureBase64 } = envelope;
      step = "response-proof";
      assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey }),
        transportClaim(binding, route, nonce, body, reply, host), "Off-host custody response is not bound to the fresh challenge");
      trace?.("response-proof-verified");
      return reply;
    } catch (error) {
      trace?.(attempt.aborted || lease.lifetime.aborted ? "post-cancelled" :
        active.aborted || step === "window" ? "post-window" : "post-failed");
      // A closed socket does not attest whether the peer received or refused the POST.
      if (auditWrite) throw new StoreAuditWriteError(active.aborted ? "window" : step, error);
      throw error;
    }
  }

  const custody = createStoreCutCustodyClient({ publicKey, async post(route, body, { signal: attempt }) {
    try {
      attempt = AbortSignal.any([attempt, cutLifetime]);
      attempt.throwIfAborted();
      let written;
      if (route === WRITE) {
        assert.ok(pending.size < SOURCES.length, "Too many outstanding Store cuts");
        const bytes = rawCut(body.bytes);
        written = { host: checkpointHost(parse(bytes).claim.host), retainedSha256: hash(bytes) };
      } else {
        assert.equal(route, REOPEN);
        written = pending.get(body.receiptId);
        assert.ok(written, "Reopen requires an outstanding original cut");
        pending.delete(body.receiptId);
      }
      const reply = await postRequest(route, body, written.host, attempt);
      if (route === WRITE) {
        assert.match(reply.receiptId, SHA);
        assert.ok(!pending.has(reply.receiptId), "Remote custody receipt ID was reused");
        pending.set(reply.receiptId, written);
      } else {
        assert.equal(hash(rawCut(reply.bytes)), written.retainedSha256, "Off-host readback differs from the written original cut");
      }
      return reply;
    } catch (error) {
      (calibration ? cutStop : lease.stop).abort(error);
      throw error;
    }
  } });
  const base = { ...custody, signal: cutLifetime, close: () => lease.stop.abort(new Error("Original custody client closed")) };
  if (!calibration) return Object.freeze(base);
  const extra = openStoreCalibrationRetention({ binding, publicKey, key, storeId: approvedSignerSha256, diagnostic,
    post: (route, body, host, signal) => postRequest(route, body, host, signal, true) });
  return Object.freeze({ ...base, ...extra, async retainCngFailure(value, attempt) {
    validateFailureDiagnostic(value, "member");
    assert.deepEqual(await postRequest(DIAGNOSTIC_ROUTE, { binding, snapshot: value }, null, attempt, true), {});
  }, async armReaders(readers, { signal: attempt }) {
    try {
      fields(readers, SOURCES);
      const cursors = Object.fromEntries(SOURCES.map((source, index) => {
        const { lifetimeId, baselineSha256, key } = readers[source];
        assert.equal(readReviewKey(key).equals(readReviewKey(readerPublicKeys[index])), true);
        return [source, { lifetimeId, baselineSha256 }];
      }));
      assert.deepEqual(await postRequest(ARM, cursors, null, AbortSignal.any([attempt, cutLifetime])), {});
    } catch (error) {
      cutStop.abort(error);
      throw error;
    }
  } });
}

module.exports = { createStoreCutCustodyHttpsServer, openStoreCutCustodyHttpsClient };
