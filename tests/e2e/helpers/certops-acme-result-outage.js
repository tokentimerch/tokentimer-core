"use strict";
/** Owned loopback transport fault, not a replacement API or result producer.
 * The caller must independently bind an actual native job/claim before arming.
 * No request bodies, credentials or signed envelopes are retained in receipts. */
const assert = require("node:assert/strict");
const http = require("node:http");
const https = require("node:https");
const { checkServerIdentity } = require("node:tls");
const { createHash, X509Certificate } = require("node:crypto");
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const SHA256 = /^[a-f0-9]{64}$/;
const MAX_BYTES = 1048576;
const CLAIM_PATH = "/api/v1/certops/agent/jobs/claim";
const PATH =
  /^\/api\/v1\/certops\/agent\/(?:register|heartbeat|jobs\/(?:claim|results|[a-f0-9-]{36}\/(?:lease|logs)))$/;

function upstream(value) {
  const parsed = new URL(value);
  assert.ok(parsed.protocol === "http:" && parsed.hostname === "127.0.0.1");
  assert.ok(parsed.pathname === "/" && !parsed.search && !parsed.hash);
  assert.ok(!parsed.username && !parsed.password);
  const port = Number(parsed.port);
  assert.ok(Number.isInteger(port) && port > 0 && port <= 65535);
  return { hostname: "127.0.0.1", port };
}

function pinnedControllerUpstream(value, { preparedBytes, preparedSha256, memberVmId, controllerCertificatePem }, ingress) {
  const origin = new URL(value);
  assert.ok(origin.protocol === "https:" && origin.pathname === "/" && !origin.username && !origin.password && !origin.search && !origin.hash);
  const { hostname } = origin;
  const managed = ingress?.nginx === true;
  assert.ok((hostname === "10.64.0.6" && (managed ? origin.port : !origin.port)) || (!managed && hostname === "127.0.0.1" && origin.port),
    "Expected the original private controller HTTPS endpoint or the owned loopback test endpoint");
  assert.match(preparedSha256, SHA256);
  assert.match(memberVmId, UUID);
  assert.ok(Buffer.isBuffer(preparedBytes) && preparedBytes.length > 0 && preparedBytes.length <= 16384);
  const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
  assert.equal(sha256(preparedBytes), preparedSha256, "Prepared member context bytes changed");
  const prepared = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(preparedBytes));
  assert.equal(prepared.scope, "store-preparation-inputs-only");
  assert.equal(prepared.memberVmId, memberVmId, "Expected the original admitted member");
  assert.match(prepared.preparationDigest, SHA256);
  assert.match(prepared.prepareRunId, /^[1-9][0-9]+$/);
  assert.match(prepared.prepareAttempt, /^[1-9][0-9]*$/);
  assert.equal(prepared.resourceGroup, `tt-certops-${prepared.prepareRunId}-${prepared.prepareAttempt}`);
  const starts = Date.parse(prepared.leaseCreatedAt), expires = Date.parse(prepared.expiresAt), now = Date.now();
  assert.ok(starts <= now && now < expires && expires - starts <= 8 * 60 * 60 * 1000,
    "Original Store preparation lease is not active");
  const certificate = new X509Certificate(controllerCertificatePem);
  const leafSha256 = sha256(certificate.raw);
  assert.equal(leafSha256, prepared.controllerTlsCertificateSha256, "Original controller TLS certificate changed");
  assert.equal(certificate.checkIP(hostname), hostname, "Original controller IP SAN is missing");
  let listener;
  if (ingress) {
    if (managed) assert.match(ingress.approvalSha256, SHA256);
    const endpoint = new URL(ingress.origin);
    assert.equal(endpoint.origin, ingress.origin, "Exact prepared HTTPS origin required");
    assert.equal(endpoint.protocol, "https:");
    assert.equal(endpoint.hostname, hostname, "Prepared HTTPS origin changed controller address");
    assert.ok(managed ? ingress.origin === "https://10.64.0.6" : hostname === "127.0.0.1" ? endpoint.port && endpoint.port !== origin.port : ingress.origin === origin.origin,
      "Prepared ingress and controller backend must use distinct sockets");
    assert.ok(hostname === "127.0.0.1" ? ingress.memberAddress === hostname :
      typeof ingress.memberAddress === "string" && /^10\.64\.0\.(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(ingress.memberAddress) &&
      ingress.memberAddress !== hostname, "Original member ingress address required");
    const leaf = new X509Certificate(ingress.certificatePem);
    assert.equal(sha256(leaf.raw), leafSha256, "Prepared ingress TLS certificate changed");
    assert.ok(ingress.signal instanceof AbortSignal, "Prepared ingress lifetime required");
    ingress.signal.throwIfAborted();
    if (!managed) listener = { host: hostname, port: Number(endpoint.port || 443), key: ingress.privateKeyPem,
      cert: leaf.toString(), minVersion: "TLSv1.2", maxHeaderSize: 16384 };
  }
  const signal = AbortSignal.timeout(expires - now);
  return {
    listener, identity: { origin: ingress?.origin, memberVmId, preparationSha256: prepared.preparationDigest,
      controllerTlsCertificateSha256: leafSha256, expiresUnixMs: expires }, target: {
      hostname: ingress ? "127.0.0.1" : hostname, port: Number(origin.port || 443), ca: certificate.toString(),
      rejectUnauthorized: true, minVersion: "TLSv1.2", signal,
      checkServerIdentity(_name, peer) {
        return checkServerIdentity(hostname, peer) || (sha256(peer.raw) === leafSha256 ? undefined : new Error("Original controller peer certificate changed"));
      },
    },
  };
}

async function readBoundedResponse(incoming) {
  assert.ok([undefined, "identity"].includes(incoming.headers["content-encoding"]));
  const chunks = [];
  let length = 0;
  for await (const chunk of incoming) {
    length += chunk.length;
    assert.ok(length <= MAX_BYTES, "Owned response exceeds its bound");
    chunks.push(chunk);
  }
  assert.ok(incoming.complete, "Original controller response was truncated");
  return Buffer.concat(chunks, length);
}

async function startResultOutageGateway({ upstreamUrl, upstreamTls, ingress, messageType = "result",
  selectEvidence, inspectClaim, admitRequest, readCommittedEvidence }) {
  assert.ok(messageType === "result" || messageType === "evidence");
  const evidenceOnly = messageType === "evidence";
  assert.ok(selectEvidence === undefined || (evidenceOnly && typeof selectEvidence === "function"));
  assert.ok(inspectClaim === undefined || (evidenceOnly && typeof inspectClaim === "function"));
  assert.ok(upstreamTls === undefined || (evidenceOnly && inspectClaim), "Controller TLS belongs to the protected claim route");
  assert.ok(!ingress || (upstreamTls && inspectClaim && typeof admitRequest === "function"),
    "Prepared ingress requires pinned controller TLS and signed claim admission");
  assert.ok(readCommittedEvidence === undefined || (ingress && typeof readCommittedEvidence === "function"),
    "Committed ACK loss requires protected ingress and independent readback");
  const { target, listener, identity } = upstreamTls ? pinnedControllerUpstream(upstreamUrl, upstreamTls, ingress) :
    { target: upstream(upstreamUrl) };
  const requestUpstream = upstreamTls ? https.request : http.request;
  const authority = new URL(upstreamUrl).host;
  const managed = ingress?.nginx === true;
  const memberAuthority = ingress && new URL(ingress.origin).host;
  const claimFailure = inspectClaim && new AbortController();
  const claimSignal = target.signal ? AbortSignal.any([claimFailure.signal, target.signal, ...(ingress ? [ingress.signal] : [])]) : claimFailure?.signal;
  const sockets = new Set(),
    requests = new Set();
  let armed = null,
    available = false,
    closed = false,
    closing = null;
  let refusedMessages = 0,
    forwardedMessages = 0,
    mismatchedResults = 0, firstIssuedRefusal, firstAcknowledgementLoss, commitInFlight = false, claimInFlight = false;
  const handle = (request, response) => {
    const timeout = setTimeout(() => response.destroy(), 15000);
    response.once("close", () => clearTimeout(timeout));
    if (closing || (upstreamTls && claimSignal.aborted)) { response.writeHead(502).end(); return; }
    // Restrict the original relative request path before URL parsing, which
    // otherwise normalizes dot segments and could widen the proxy authority.
    if (request.method !== "POST" || !PATH.test(request.url) ||
      (managed && ![CLAIM_PATH, "/api/v1/certops/agent/jobs/results"].includes(request.url)) ||
      (ingress && (request.headers.host !== memberAuthority || (managed ?
        request.socket.remoteAddress !== "127.0.0.1" || request.headers["x-tokentimer-acme-ingress"] !== ingress.approvalSha256 :
        request.socket.remoteAddress !== ingress.memberAddress)))) {
      response.writeHead(404).end();
      return;
    }
    if (
      !evidenceOnly &&
      armed &&
      !available &&
      request.url === CLAIM_PATH
    ) {
      response.writeHead(503).end();
      return;
    }
    const chunks = [];
    let size = 0,
      exceeded = false;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BYTES) exceeded = true;
      else chunks.push(chunk);
    });
    request.on("error", () => response.destroy());
    request.on("end", () => {
      if (response.destroyed) return;
      if (upstreamTls && claimSignal.aborted) { response.writeHead(502).end(); return; }
      if (exceeded) {
        response.writeHead(413).end();
        return;
      }
      const bytes = Buffer.concat(chunks);
      if (ingress) {
        try { assert.equal(admitRequest(request.url, bytes), true); }
        catch { response.writeHead(409).end(); return; }
      }
      let matching = false;
      let holdAcknowledgement;
      if (request.url === "/api/v1/certops/agent/jobs/results" && armed) {
        let envelope;
        try {
          envelope = JSON.parse(bytes.toString("utf8"));
          assert.equal(typeof envelope?.messageType, "string");
          if (ingress && !available && envelope.messageType === "result" &&
            envelope.body?.jobId === armed.jobId && (envelope.body?.claimId ?? envelope.body?.attemptId) === armed.claimId) {
            response.writeHead(503).end();
            return;
          }
          matching =
            envelope.messageType === messageType &&
            envelope.body?.jobId === armed.jobId &&
            (envelope.body?.claimId ?? envelope.body?.attemptId) === armed.claimId;
          if (matching && selectEvidence) {
            const selected = selectEvidence(envelope.body);
            matching = Boolean(selected);
            if (matching && readCommittedEvidence && !available && !commitInFlight && !firstAcknowledgementLoss) {
              assert.ok(selected && typeof selected === "object", "Issued evidence identity required");
              holdAcknowledgement = { ...selected, jobId: armed.jobId, claimId: armed.claimId,
                evidenceSha256: createHash("sha256").update(bytes).digest("hex") };
              commitInFlight = true;
            }
          }
        } catch {
          mismatchedResults++;
          response.writeHead(409).end();
          return;
        }
        if (!evidenceOnly && envelope.messageType !== "evidence" && !matching) {
          mismatchedResults++;
          response.writeHead(409).end();
          return;
        }
        if (matching && !available && !holdAcknowledgement) {
          const refusedLeaf = envelope.body?.evidenceItems?.[0]?.fingerprintSha256;
          if (!readCommittedEvidence && selectEvidence && !firstIssuedRefusal && typeof refusedLeaf === "string" && SHA256.test(refusedLeaf)) {
            const receipt = { jobId: armed.jobId, claimId: armed.claimId,
              fingerprintSha256: refusedLeaf,
              evidenceSha256: createHash("sha256").update(bytes).digest("hex") };
            response.once("finish", () => {
              firstIssuedRefusal ??= Object.freeze({ ...receipt, refusedAtUnixMs: Date.now() });
            });
          }
          if (!readCommittedEvidence) refusedMessages++;
          // A real transient HTTP refusal forces the production durable
          // outbox path; no upstream result or successful ACK is invented.
          response.writeHead(503, { "content-type": "application/json" });
          response.end('{"error":"owned qualification transport unavailable"}');
          return;
        }
      }
      const headers = { ...request.headers, host: authority };
      delete headers.connection;
      delete headers["transfer-encoding"];
      delete headers["x-tokentimer-acme-ingress"];
      headers["content-length"] = String(bytes.length);
      const inspectOriginalClaim = inspectClaim && request.url === CLAIM_PATH;
      if (ingress && inspectOriginalClaim && claimInFlight) { response.writeHead(503).end(); return; }
      if (inspectOriginalClaim) claimInFlight = true;
      if (inspectOriginalClaim || holdAcknowledgement) headers["accept-encoding"] = "identity";
      const outgoing = requestUpstream(
        { ...target, method: "POST", path: request.url, headers, agent: false, ...(upstreamTls && { signal: claimSignal }) },
        async (incoming) => {
          if (upstreamTls && incoming.statusCode >= 300 && incoming.statusCode < 400) {
            incoming.resume();
            if (!response.destroyed && !response.headersSent) response.writeHead(502).end();
            claimFailure.abort(new Error("Original controller redirect refused"));
            return;
          }
          if (inspectOriginalClaim && incoming.statusCode !== 200) {
            claimFailure.abort(new Error("Original ACME claim response was unavailable"));
          }
          if (inspectOriginalClaim && incoming.statusCode === 200) {
            try {
              claimFailure.signal.throwIfAborted();
              const body = await readBoundedResponse(incoming);
              assert.ok(!response.destroyed && !response.headersSent, "Agent disconnected before claim delivery");
              // The controller verifies the original signed job before any
              // claim bytes reach the agent. The exact upstream bytes follow.
              inspectClaim(body);
              response.writeHead(200, { "content-type": "application/json", "content-length": body.length,
                ...(incoming.headers.date && { date: incoming.headers.date }) });
              response.end(body);
            } catch {
              claimFailure.abort(new Error("Original ACME claim readback was refused"));
              if (!response.destroyed && !response.headersSent) response.writeHead(502).end();
            }
            return;
          }
          if (holdAcknowledgement) {
            try {
              assert.equal(incoming.statusCode, 200);
              assert.deepEqual(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await readBoundedResponse(incoming))),
                { ok: true, evidenceCount: 1 });
              const readSignal = AbortSignal.any([claimSignal, AbortSignal.timeout(8000)]);
              const receipt = await readCommittedEvidence(Object.freeze({ ...holdAcknowledgement }), readSignal);
              readSignal.throwIfAborted();
              assert.ok(!response.destroyed && !response.headersSent, "Agent disconnected before the owned ACK cut");
              firstAcknowledgementLoss = Object.freeze({ ...holdAcknowledgement, ...receipt, acknowledgementLostAtUnixMs: Date.now() });
              response.destroy();
            } catch {
              incoming.destroy();
              claimFailure.abort(new Error("Original ACME commit or owned ACK loss was not proved"));
              response.destroy();
            }
            return;
          }
          if (matching) forwardedMessages++;
          response.writeHead(incoming.statusCode, {
            "content-type":
              incoming.headers["content-type"] || "application/json",
          });
          incoming.pipe(response);
          incoming.on("error", () => response.destroy());
        },
      );
      requests.add(outgoing);
      outgoing.once("close", () => requests.delete(outgoing));
      response.once("close", () => {
        if (inspectOriginalClaim) claimInFlight = false;
        if (holdAcknowledgement && !firstAcknowledgementLoss)
          claimFailure.abort(new Error("Original ACME acknowledgement exchange ended before proof"));
        if (!outgoing.destroyed) outgoing.destroy();
      });
      outgoing.setTimeout(30000, () => outgoing.destroy());
      outgoing.on("error", () => {
        if (upstreamTls || inspectOriginalClaim) claimFailure.abort(new Error("Original ACME controller transport failed"));
        if (!response.headersSent && !response.destroyed)
          response.writeHead(502).end();
        else response.destroy();
      });
      // Original signed bytes are forwarded exactly, never parsed/re-signed.
      if (holdAcknowledgement) forwardedMessages++;
      outgoing.end(bytes);
    });
  };
  const server = listener ? https.createServer(listener, handle) : http.createServer(handle);
  server.maxConnections = 64;
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  await new Promise((resolve, reject) => {
    const failed = error => reject(error);
    server.once("error", failed);
    server.listen({ host: listener?.host ?? "127.0.0.1", port: listener?.port ?? 0, exclusive: true }, () => {
      server.removeListener("error", failed);
      resolve();
    });
  });
  server.on("error", () => claimFailure?.abort(new Error("Owned ACME listener failed")));
  const closeOnLoss = () => {
    for (const item of requests) item.destroy();
    for (const socket of sockets) socket.destroy();
  };
  if (ingress) claimSignal.addEventListener("abort", closeOnLoss, { once: true });
  return {
    agentUrl: ingress?.origin ?? `http://127.0.0.1:${server.address().port}`,
    ...(managed && { gatewayPort: server.address().port }),
    ...(ingress && { preparedIdentity: Object.freeze({ ...identity }) }),
    ...(claimSignal && { claimSignal }),
    arm(jobId, claimId) {
      claimSignal?.throwIfAborted();
      assert.equal(armed, null);
      assert.match(jobId, UUID);
      assert.match(claimId, UUID);
      assert.equal(closed, false);
      armed = { jobId, claimId };
    },
    restoreDelivery() {
      claimSignal?.throwIfAborted();
      assert.ok(armed && (refusedMessages > 0 || firstAcknowledgementLoss) && !closing && !closed);
      available = true;
    },
    disarm() {
      claimSignal?.throwIfAborted();
      assert.ok(armed && available && forwardedMessages > 0 && !closed);
      armed = null;
    },
    observation() {
      const counts = evidenceOnly
        ? { refusedEvidence: refusedMessages, forwardedEvidence: forwardedMessages }
        : { refusedResults: refusedMessages, forwardedResults: forwardedMessages };
      return {
        ...counts,
        mismatchedResults,
        deliveryRestored: available,
      };
    },
    readFirstIssuedRefusal() {
      claimSignal?.throwIfAborted();
      assert.ok(firstIssuedRefusal && !closed, "Original rejected ACME evidence is unavailable");
      return firstIssuedRefusal;
    },
    readFirstAcknowledgementLoss() {
      claimSignal?.throwIfAborted();
      assert.ok(firstAcknowledgementLoss && !closing, "Committed ACME acknowledgement loss is unavailable");
      return firstAcknowledgementLoss;
    },
    hasLiveResource: () => !closed || sockets.size > 0 || requests.size > 0,
    async close() {
      if (closing) return await closing;
      closing = (async () => {
        claimSignal?.removeEventListener("abort", closeOnLoss);
        for (const item of requests) item.destroy();
        for (const socket of sockets) socket.destroy();
        await new Promise((resolve, reject) =>
          server.close((error) =>
            error
              ? reject(new Error("Owned result gateway close failed"))
              : resolve(),
          ),
        );
        const end = performance.now() + 5000;
        while ((requests.size || sockets.size) && performance.now() < end)
          await new Promise((resolve) => setTimeout(resolve, 10));
        assert.equal(
          requests.size + sockets.size,
          0,
          "Owned result gateway remains live",
        );
        closed = true;
      })();
      return await closing;
    },
  };
}
module.exports = { startResultOutageGateway, upstream };
