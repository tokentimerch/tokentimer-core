"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes, verify, X509Certificate } = require("node:crypto");
const { addAbortListener, once } = require("node:events");
const https = require("node:https");
const tls = require("node:tls");
const { beforeAbort, checkpointHost, normalizeBinding, MAX_RETAINED_BYTES } =
  require("./store-collector-checkpoint-relay.cjs");
const { createStoreCutCustodyClient, createStoreCutCustodyRoutes } = require("./store-collector-cut-custody.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { NATIVE_WRITE, NATIVE_READ, FINAL_WRITE, FINAL_READ, FINAL_LIMIT, StoreAuditWriteError,
  createStoreCalibrationRetentionRoutes, openStoreCalibrationRetention } =
  require("./store-calibration-retention.cjs");
const { normalizeAcmeRetentionBinding, verifyAcmeRetentionAdmission } = require("./store-acme-retention-admission.cjs");
const { DIAGNOSTIC_ROUTE, MAX_DIAGNOSTIC_BYTES, validateFailureDiagnostic } = require("./store-cng-receipt-diagnostic.cjs");

function cngTrace(diagnostic, route, body) {
  if (!diagnostic || body?.auditSource !== "cng") return;
  if (route === NATIVE_WRITE) return diagnostic.track("write", body.contentSha256);
  if (route === NATIVE_READ) return diagnostic.track("reopen", body.receiptId);
}

const WRITE = "/v1/store-cut/write";
const REOPEN = "/v1/store-cut/reopen";
const ARM = "/v1/store-cut/arm";
const SCOPE = "certops-adcs-store-cut-transport-v1";
const SOURCES = ["ca", "cng", "etw", "security"];
const SHA = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const MAX_WIRE = Math.ceil(MAX_RETAINED_BYTES / 3) * 4 + 8192;
const MAX_CALIBRATION_WIRE = Math.ceil(FINAL_LIMIT / 3) * 4 + 8192;
const ACME_NATIVE_LIMIT = 16 << 10;
const ACME_WIRE_LIMIT = Math.ceil(ACME_NATIVE_LIMIT / 3) * 4 + 8192;
const BUDGET_MS = 320;
const wire = value => Buffer.from(JSON.stringify(value));
const hash = value => createHash("sha256").update(value).digest("hex");
const fingerprint = key => hash(key.export({ format: "der", type: "spki" }));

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

function openLease(binding, signal, normalize = normalizeBinding) {
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  binding = normalize(binding);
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

function createCustodyListener({ lease, tlsIdentity, approvedRelayLeafSha256, key, signReadback,
  routeOptions, move, onFailure, cleanup, trace, diagnostic }) {
  const server = https.createServer({ ...tlsOptions(tlsIdentity), requestCert: true }, async (request, response) => {
    const started = performance.now();
    const audit = trace && (request.url === NATIVE_WRITE || request.url === NATIVE_READ);
    let nonce, step = "admission", mark;
    const record = (event, data) => {
      if (audit) trace({ event, step, nonce, route: request.url, elapsedMs: performance.now() - started, ...data });
    };
    const peer = request.socket.getPeerCertificate().raw;
    const policy = routeOptions(request.url);
    if (!request.socket.authorized || !Buffer.isBuffer(peer) || hash(peer) !== approvedRelayLeafSha256 ||
        request.method !== "POST" || !policy || lease.lifetime.aborted) {
      record("refused", { authorized: request.socket.authorized });
      request.destroy();
      return;
    }
    const connection = new AbortController();
    response.once("close", () => {
      if (!response.writableFinished) connection.abort(new Error("Original custody connection closed"));
    });
    const { budget, limit } = policy;
    const { active, current } = lease.deadline(connection.signal, budget);
    try {
      record("received");
      step = "decode";
      const packet = await beforeAbort(active, () => readJson(request, limit));
      current();
      fields(packet, ["body", "nonce"]);
      assert.match(packet.nonce, SHA);
      nonce = packet.nonce;
      mark = cngTrace(diagnostic, request.url, packet.body);
      mark?.("request-envelope-validated");
      response.once("finish", () => mark?.("response-finished"));
      response.once("close", () => { if (!response.writableFinished) mark?.("response-closed"); });
      if (audit) record("decoded", { requestSha256: hash(wire(packet.body)) });
      step = "validate-retain";
      const { reply, host } = await move(request.url, packet.body, active);
      current();
      mark?.("store-reply-validated");
      record("retained", { receiptId: reply.receiptId });
      step = "sign";
      const receipt = wire(transportClaim(lease.binding, request.url, packet.nonce, packet.body, reply, host));
      mark?.("response-sign-start");
      const signature = await beforeAbort(active, () => signReadback(Buffer.from(receipt), { signal: active }));
      current();
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, receipt, key, signature),
        "Independent custody signer changed");
      const envelope = wire({ reply, receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") });
      assert.ok(envelope.length <= limit);
      record("signed");
      mark?.("response-signed");
      step = "send";
      response.writeHead(200, { "content-type": "application/json", "content-length": envelope.length, "cache-control": "no-store" });
      mark?.("response-end");
      response.end(envelope);
      record("response-ended");
    } catch (error) {
      mark?.(connection.signal.aborted || lease.lifetime.aborted ? "server-cancelled" :
        active.aborted ? "server-window" : "server-failed");
      record("failed", { code: error.code, kind: error.name, aborted: active.aborted });
      onFailure(error, policy);
      request.destroy();
      response.destroy();
    }
  });
  addAbortListener(lease.lifetime, () => {
    cleanup?.();
    if (server.listening) server.close();
    server.closeAllConnections();
  });
  return Object.freeze({ server, signal: lease.lifetime, close: () => lease.stop.abort(new Error("Original custody server closed")) });
}

// The custody process holds its private signer and the original append/reopen
// store. The caller owns the listener and selects its protected bind address.
function createStoreCutCustodyHttpsServer({ binding, signal, tlsIdentity, approvedRelayLeafSha256, publicKey,
  approvedSignerSha256, reviewerPublicKey, readers, retainedStore, signReadback, calibrationStorage, trace,
  diagnostic, retainControllerDiagnostic }) {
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
  const auxiliary = calibrationStorage && createStoreCalibrationRetentionRoutes({ binding, storage: calibrationStorage,
    key, storeId: approvedSignerSha256, signReadback, readOriginalHost() {
      assert.ok(states && Object.values(states).every(state => state.sequence > 0),
        "Terminal proof requires a prior verified checkpoint from every original reader");
      return originalHost;
    } });

  let failureSubmitted = false;
  async function move(route, body, active) {
    if (route === DIAGNOSTIC_ROUTE) {
      fields(body, ["binding", "snapshot"]);
      assert.deepEqual(body.binding, binding);
      validateFailureDiagnostic(body.snapshot, "member");
      assert.equal(failureSubmitted, false);
      failureSubmitted = true;
      await Promise.all([
        calibrationStorage.retainCngDiagnostic("member", body.snapshot, active),
        retainControllerDiagnostic(body.snapshot.phase, active),
      ]);
      return { reply: {}, host: null };
    }
    if (auxiliary && Object.hasOwn(auxiliary, route)) return auxiliary[route](body, active);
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

  return createCustodyListener({ lease, tlsIdentity, approvedRelayLeafSha256, key, signReadback, move, trace, diagnostic,
    routeOptions(route) {
      if (route === DIAGNOSTIC_ROUTE && typeof calibrationStorage?.retainCngDiagnostic === "function" &&
          typeof retainControllerDiagnostic === "function") {
        return { extraRoute: true, limit: MAX_DIAGNOSTIC_BYTES, budget: 1500 };
      }
      const extraRoute = auxiliary && Object.hasOwn(auxiliary, route);
      const arm = Boolean(auxiliary && route === ARM);
      if (!Object.hasOwn(routes, route) && !extraRoute && !arm) return;
      return { extraRoute, limit: extraRoute ? MAX_CALIBRATION_WIRE : MAX_WIRE,
        budget: route === FINAL_WRITE || route === FINAL_READ ? 10000 : BUDGET_MS };
    },
    onFailure(error, { extraRoute }) {
      if (!auxiliary) lease.stop.abort(error);
      else if (!extraRoute) {
        cutFailed = true;
        pending.clear();
      }
    },
    cleanup: () => pending.clear(),
  });
}

function validateAcmeNativeRoute(route, body) {
  if (route === NATIVE_WRITE) {
    fields(body, ["bytes", "contentSha256"]);
    assert.ok(typeof body.bytes === "string" && body.bytes.length <= Math.ceil(ACME_NATIVE_LIMIT / 3) * 4,
      "Bounded private ACME native write required");
    const bytes = Buffer.from(body.bytes, "base64");
    assert.ok(bytes.length > 0 && bytes.length <= ACME_NATIVE_LIMIT && bytes.toString("base64") === body.bytes,
      "Bounded private ACME native write required");
    return;
  }
  assert.equal(route, NATIVE_READ, "Only original ACME native retention routes are admitted");
  fields(body, ["maxBytes", "nonce", "receiptId"]);
  assert.ok(Number.isInteger(body.maxBytes) && body.maxBytes > 0 && body.maxBytes <= ACME_NATIVE_LIMIT,
    "Bounded private ACME native readback required");
}

function createAcmeStoreRetentionHttpsServer(options) {
  const { admission } = options;
  const approved = verifyAcmeRetentionAdmission(admission);
  const { signal, tlsIdentity, publicKey, retainedStore, signReadback } = options;
  const lease = openLease(approved.binding, signal, normalizeAcmeRetentionBinding);
  const key = readReviewKey(publicKey);
  assert.equal(fingerprint(key), approved.signerSpkiSha256, "Original ACME retention signer differs from ARM readback");
  assert.ok(tlsIdentity?.cert && typeof signReadback === "function", "Original ACME server identity and signer required");
  assert.equal(hash(new X509Certificate(tlsIdentity.cert).raw), approved.serverLeafSha256,
    "Original ACME retention server leaf differs");
  const native = retainedStore?.native;
  assert.ok(typeof native?.writeAndFlush === "function" && typeof native.readBack === "function",
    "Original ACME private native storage required");
  const routes = createStoreCalibrationRetentionRoutes({ binding: lease.binding, storage: { native },
    key, storeId: approved.signerSpkiSha256, signReadback });
  const { server, close } = createCustodyListener({ lease, tlsIdentity, approvedRelayLeafSha256: approved.relayLeafSha256,
    key, signReadback,
    routeOptions(route) {
      if (route === NATIVE_WRITE || route === NATIVE_READ) return { limit: ACME_WIRE_LIMIT, budget: BUDGET_MS };
    },
    move(route, body, active) {
      validateAcmeNativeRoute(route, body);
      return routes[route](body, active);
    },
    onFailure(error) { lease.stop.abort(error); },
  });
  const { hostname, port } = new URL(approved.origin);
  return Object.freeze({ signal: lease.lifetime, close, async listen() {
    lease.lifetime.throwIfAborted();
    const ready = once(server, "listening", { signal: lease.lifetime });
    server.listen(Number(port), hostname);
    await ready;
    return server;
  } });
}

function send(endpoint, route, packet, options, signal, limit, responseStep) {
  return new Promise((resolve, reject) => {
    const body = wire(packet);
    assert.ok(body.length <= limit, "Off-host custody frame exceeds its byte bound");
    const request = https.request(new URL(route, endpoint), {
      ...options, method: "POST", agent: false, signal,
      headers: { "content-type": "application/json", "content-length": body.length },
    }, response => {
      if (response.statusCode !== 200) {
        responseStep?.("http-status");
        response.destroy();
        reject(new Error("Off-host custody refused the bounded request"));
        return;
      }
      responseStep?.("response-format");
      readJson(response, limit).then(resolve, reject);
    });
    request.once("error", reject);
    request.end(body);
  });
}

// This returns the stock relay custody interface with an owned lifetime. It
// never loads a custody private key or retries a cut on another peer.
function openStoreCutCustodyHttpsClient({ binding, signal, origin, tlsIdentity, approvedCustodyLeafSha256,
  publicKey, approvedSignerSha256, reviewerPublicKey, readerPublicKeys, calibration = false, trace, diagnostic }) {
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
    const started = performance.now();
    const final = route === FINAL_WRITE || route === FINAL_READ;
    const diagnosticRoute = route === DIAGNOSTIC_ROUTE;
    const { active, current } = lease.deadline(attempt, diagnosticRoute ? 1500 : final ? 10000 : BUDGET_MS);
    const auditWrite = route === NATIVE_WRITE && body.auditSource !== undefined;
    const audit = trace && (auditWrite || (route === NATIVE_READ && body.auditSource !== undefined));
    const mark = cngTrace(diagnostic, route, body);
    let step = "window", nonce;
    const record = (event, data) => {
      if (audit) trace({ event, step, nonce, route, elapsedMs: performance.now() - started, ...data });
    };
    try {
      current();
      step = "no-response";
      nonce = randomBytes(32).toString("hex");
      mark?.("post-start");
      record("sending", { requestSha256: audit && hash(wire(body)), contentSha256: body.contentSha256, receiptId: body.receiptId });
      const envelope = await beforeAbort(active, () => send(endpoint, route, { nonce, body }, options, active,
        diagnosticRoute ? MAX_DIAGNOSTIC_BYTES : isExtra ? MAX_CALIBRATION_WIRE : MAX_WIRE,
        (auditWrite || audit || mark) ? observed => {
          step = observed;
          mark?.(observed === "http-status" ? "response-refused" : "response-headers");
          record("response-headers");
        } : undefined));
      step = "window";
      current();
      step = "response-format";
      fields(envelope, ["receiptBase64", "reply", "signatureBase64"]);
      mark?.("response-decoded");
      const { reply, receiptBase64, signatureBase64 } = envelope;
      step = "response-proof";
      assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey }),
        transportClaim(binding, route, nonce, body, reply, host), "Off-host custody response is not bound to the fresh challenge");
      mark?.("response-proof-verified");
      record("response-verified", { receiptId: reply.receiptId });
      return reply;
    } catch (error) {
      mark?.(lease.lifetime.aborted ? "post-cancelled" : active.aborted ? "post-window" : "post-failed");
      record("failed", { code: error.code, kind: error.name, aborted: active.aborted });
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
  const extra = openStoreCalibrationRetention({ binding, publicKey, key, storeId: approvedSignerSha256,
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

function openAcmeStoreRetentionHttpsClient(config) {
  const { admission } = config;
  const approved = verifyAcmeRetentionAdmission(admission);
  const { signal, tlsIdentity, publicKey } = config;
  const lease = openLease(approved.binding, signal, normalizeAcmeRetentionBinding);
  const key = readReviewKey(publicKey);
  assert.equal(fingerprint(key), approved.signerSpkiSha256, "Original ACME retention signer differs from ARM readback");
  const endpoint = new URL(approved.origin);
  assert.ok(tlsIdentity?.cert, "Original ACME relay identity required");
  assert.equal(hash(new X509Certificate(tlsIdentity.cert).raw), approved.relayLeafSha256,
    "Original ACME retention relay leaf differs");
  const options = { ...tlsOptions(tlsIdentity), checkServerIdentity(hostname, certificate) {
    const error = tls.checkServerIdentity(hostname, certificate);
    if (error) return error;
    if (hash(certificate.raw) !== approved.serverLeafSha256) return new Error("ACME retention TLS peer differs from the reviewed pin");
  } };
  const { native } = openStoreCalibrationRetention({ binding: lease.binding, publicKey, key, storeId: approved.signerSpkiSha256,
    async post(route, body, host, attempt) {
      try {
        assert.equal(host, null);
        validateAcmeNativeRoute(route, body);
        const { active, current } = lease.deadline(attempt);
        current();
        const nonce = randomBytes(32).toString("hex");
        const envelope = await beforeAbort(active, () => send(endpoint, route, { nonce, body }, options, active, ACME_WIRE_LIMIT));
        current();
        fields(envelope, ["receiptBase64", "reply", "signatureBase64"]);
        const { reply, receiptBase64, signatureBase64 } = envelope;
        assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey }),
          transportClaim(lease.binding, route, nonce, body, reply, null), "Off-host ACME custody response is not bound to the fresh challenge");
        return reply;
      } catch (error) {
        lease.stop.abort(error);
        throw error;
      }
    },
  });
  return Object.freeze({ native, binding: lease.binding, signal: lease.lifetime,
    close: () => lease.stop.abort(new Error("Original ACME retention client closed")) });
}

module.exports = { createStoreCutCustodyHttpsServer, openStoreCutCustodyHttpsClient,
  createAcmeStoreRetentionHttpsServer, openAcmeStoreRetentionHttpsClient };
