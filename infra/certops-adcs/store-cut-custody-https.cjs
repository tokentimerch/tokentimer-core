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

const WRITE = "/v1/store-cut/write";
const REOPEN = "/v1/store-cut/reopen";
const SCOPE = "certops-adcs-store-cut-transport-v1";
const SOURCES = ["ca", "cng", "etw", "security"];
const SHA = /^[a-f0-9]{64}$/;
const ID = /^[a-f0-9]{32}$/;
const MAX_WIRE = Math.ceil(MAX_RETAINED_BYTES / 3) * 4 + 8192;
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

function openLease(binding, signal) {
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  binding = normalizeBinding(binding);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 4 * 60 * 60 * 1000, "Original Store custody lease required");
  const stop = new AbortController();
  const lifetime = AbortSignal.any([signal, AbortSignal.timeout(remaining), stop.signal]);
  const leaseEnd = performance.now() + remaining;
  return { binding, lifetime, stop, deadline(attempt) {
    const deadline = Math.min(leaseEnd, performance.now() + BUDGET_MS);
    const active = AbortSignal.any([lifetime, attempt, AbortSignal.timeout(BUDGET_MS)]);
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

async function readJson(message) {
  const { headers } = message;
  assert.equal(headers["content-type"], "application/json");
  assert.equal(headers["content-encoding"], undefined);
  assert.equal(headers["transfer-encoding"], undefined);
  assert.match(headers["content-length"] ?? "", /^[1-9][0-9]{0,6}$/);
  const length = Number(headers["content-length"]);
  assert.ok(length <= MAX_WIRE, "Off-host custody frame exceeds its byte bound");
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
  approvedSignerSha256, reviewerPublicKey, readers, retainedStore, signReadback }) {
  const lease = openLease(binding, signal);
  binding = lease.binding;
  assert.match(approvedRelayLeafSha256, SHA);
  fields(readers, SOURCES);
  const roleKeys = SOURCES.map(source => readers[source].key);
  const key = signatureKey(publicKey, approvedSignerSha256, [reviewerPublicKey, ...roleKeys]);
  assert.equal(new Set([reviewerPublicKey, ...roleKeys].map(pem => fingerprint(readReviewKey(pem)))).size, 5,
    "The runtime reviewer and native readers must have distinct keys");
  const states = Object.fromEntries(SOURCES.map(source => {
    const { lifetimeId, baselineSha256, key: pem } = readers[source];
    assert.match(lifetimeId, ID);
    assert.match(baselineSha256, SHA);
    return [source, { lifetimeId, previousSha256: baselineSha256, pem, sequence: 0, outstanding: false }];
  }));
  for (const field of ["lifetimeId", "previousSha256"]) {
    assert.equal(new Set(Object.values(states).map(state => state[field])).size, SOURCES.length,
      "Original readers require distinct lifetimes and baselines");
  }
  const routes = createStoreCutCustodyRoutes({ binding, retainedStore, publicKey, signReadback });
  const pending = new Map();
  let originalHost;

  async function move(route, body, active) {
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
    if (!request.socket.authorized || !Buffer.isBuffer(peer) || hash(peer) !== approvedRelayLeafSha256 ||
        request.method !== "POST" || !Object.hasOwn(routes, request.url) || lease.lifetime.aborted) {
      request.destroy();
      return;
    }
    const connection = new AbortController();
    response.once("close", () => {
      if (!response.writableFinished) connection.abort(new Error("Original custody connection closed"));
    });
    const { active, current } = lease.deadline(connection.signal);
    try {
      const packet = await beforeAbort(active, () => readJson(request));
      current();
      fields(packet, ["body", "nonce"]);
      assert.match(packet.nonce, SHA);
      const { reply, host } = await move(request.url, packet.body, active);
      current();
      const receipt = wire(transportClaim(binding, request.url, packet.nonce, packet.body, reply, host));
      const signature = await beforeAbort(active, () => signReadback(Buffer.from(receipt), { signal: active }));
      current();
      assert.ok(Buffer.isBuffer(signature) && signature.length === 64 && verify(null, receipt, key, signature),
        "Independent custody signer changed");
      const envelope = wire({ reply, receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") });
      assert.ok(envelope.length <= MAX_WIRE);
      response.writeHead(200, { "content-type": "application/json", "content-length": envelope.length, "cache-control": "no-store" });
      response.end(envelope);
    } catch (error) {
      lease.stop.abort(error);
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

function send(endpoint, route, packet, options, signal) {
  return new Promise((resolve, reject) => {
    const body = wire(packet);
    assert.ok(body.length <= MAX_WIRE, "Off-host custody frame exceeds its byte bound");
    const request = https.request(new URL(route, endpoint), {
      ...options, method: "POST", agent: false, signal,
      headers: { "content-type": "application/json", "content-length": body.length },
    }, response => {
      if (response.statusCode !== 200) {
        response.destroy();
        reject(new Error("Off-host custody refused the bounded request"));
        return;
      }
      readJson(response).then(resolve, reject);
    });
    request.once("error", reject);
    request.end(body);
  });
}

// This returns the stock relay custody interface with an owned lifetime. It
// never loads a custody private key or retries a cut on another peer.
function openStoreCutCustodyHttpsClient({ binding, signal, origin, tlsIdentity, approvedCustodyLeafSha256,
  publicKey, approvedSignerSha256, reviewerPublicKey, readerPublicKeys }) {
  const lease = openLease(binding, signal);
  binding = lease.binding;
  const endpoint = new URL(origin);
  assert.ok(endpoint.protocol === "https:" && endpoint.origin === origin, "Exact protected HTTPS custody origin required");
  assert.match(approvedCustodyLeafSha256, SHA);
  assert.ok(Array.isArray(readerPublicKeys) && readerPublicKeys.length === SOURCES.length, "Original native reader keys required");
  signatureKey(publicKey, approvedSignerSha256, [reviewerPublicKey, ...readerPublicKeys]);
  const options = { ...tlsOptions(tlsIdentity), checkServerIdentity(hostname, certificate) {
    const error = tls.checkServerIdentity(hostname, certificate);
    if (error) return error;
    if (hash(certificate.raw) !== approvedCustodyLeafSha256) return new Error("Custody TLS peer differs from the reviewed pin");
  } };
  const pending = new Map();
  addAbortListener(lease.lifetime, () => pending.clear());
  const custody = createStoreCutCustodyClient({ publicKey, async post(route, body, { signal: attempt }) {
    try {
      const { active, current } = lease.deadline(attempt);
      current();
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
      const nonce = randomBytes(32).toString("hex");
      const envelope = await beforeAbort(active, () => send(endpoint, route, { nonce, body }, options, active));
      current();
      fields(envelope, ["receiptBase64", "reply", "signatureBase64"]);
      const { reply, receiptBase64, signatureBase64 } = envelope;
      assert.deepEqual(readSignedReview({ receiptBase64, signatureBase64, publicKey }),
        transportClaim(binding, route, nonce, body, reply, written.host), "Off-host custody response is not bound to the fresh challenge");
      if (route === WRITE) {
        assert.match(reply.receiptId, SHA);
        assert.ok(!pending.has(reply.receiptId), "Remote custody receipt ID was reused");
        pending.set(reply.receiptId, written);
      } else {
        assert.equal(hash(rawCut(reply.bytes)), written.retainedSha256, "Off-host readback differs from the written original cut");
      }
      current();
      return reply;
    } catch (error) {
      lease.stop.abort(error);
      throw error;
    }
  } });
  return Object.freeze({ ...custody, signal: lease.lifetime, close: () => lease.stop.abort(new Error("Original custody client closed")) });
}

module.exports = { createStoreCutCustodyHttpsServer, openStoreCutCustodyHttpsClient };
