"use strict";

// A transport-only fault for the existing disposable AD CS member. The actual
// API still verifies original signed bytes. No result/claim/ACK is fabricated,
// and neither credentials nor request bodies enter the public observations.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const https = require("node:https");
const tls = require("node:tls");
const { setTimeout: delay } = require("node:timers/promises");
const {
  serializeCanonical,
} = require("../../../packages/contracts/certops/canonical-json.cjs");
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const ROUTE =
  /^\/api\/v1\/certops\/agent\/(?:register|heartbeat|jobs\/(?:claim|results|[a-f0-9-]{36}\/(?:lease|logs)))$/;
const RESULT = "/api/v1/certops/agent/jobs/results";
const CLAIM = "/api/v1/certops/agent/jobs/claim";
const MAX_BYTES = 1048576;
const ORIGINAL_CONTROLLER_IP = "10.64.0.6";
const AGENT = /^[A-Za-z0-9_.:-]{1,128}$/;

function upstreamIdentity(value, certificateBytes) {
  const url = new URL(value);
  assert.equal(url.protocol, "https:");
  assert.ok(["10.64.0.6", "127.0.0.1"].includes(url.hostname));
  assert.equal(url.pathname, "/");
  assert.ok(!url.username && !url.password && !url.search && !url.hash);
  const port = Number(url.port || "443");
  assert.ok(Number.isInteger(port) && port >= 1 && port <= 65535);
  assert.ok(
    Buffer.isBuffer(certificateBytes) && certificateBytes.length <= 65536,
  );
  const certificate = new crypto.X509Certificate(certificateBytes);
  assert.ok(
    Date.parse(certificate.validFrom) <= Date.now() &&
      Date.now() < Date.parse(certificate.validTo),
  );
  return { hostname: url.hostname, port, certificate };
}

function readSelectedClaim(bytes, selectedJobId) {
  const { jobs } = JSON.parse(bytes.toString("utf8"));
  assert.ok(Array.isArray(jobs) && jobs.length <= 1);
  if (jobs.length === 0) return null;

  const envelope = jobs[0];
  let job = envelope;
  if (envelope?.envelopeVersion === 2) {
    assert.ok(typeof envelope.signatureB64 === "string" && envelope.signatureB64);
    assert.equal(typeof envelope.payloadB64, "string");
    const payload = Buffer.from(envelope.payloadB64, "base64");
    assert.equal(payload.toString("base64"), envelope.payloadB64);
    job = JSON.parse(payload.toString("utf8"));
  } else {
    assert.ok(envelope?.envelopeVersion === undefined || envelope.envelopeVersion === 1);
    assert.ok(typeof envelope?.signature === "string" && envelope.signature);
  }
  // The gateway reads the identity from the pinned API. The member still
  // verifies the signature and receives the untouched response below.
  assert.equal(job?.jobId, selectedJobId);
  assert.match(job.claimId, UUID);
  return job;
}

function readCommittedResultTime(bytes, jobId) {
  const result = JSON.parse(bytes.toString("utf8"));
  assert.equal(result.ok, true);
  assert.equal(result.jobId, jobId);
  assert.equal(result.status, "succeeded");
  assert.equal(result.duplicate, undefined);
  assert.ok(Number.isFinite(Date.parse(result.completedAt)));
  return result.completedAt;
}

async function startOwnedResultGateway({
  upstreamUrl,
  upstreamCertificate,
  proofIngress,
  onCreated,
}) {
  const target = upstreamIdentity(upstreamUrl, upstreamCertificate);
  if (proofIngress !== undefined) {
    assert.equal(target.hostname, ORIGINAL_CONTROLLER_IP, "Exact original controller identity is required");
    assert.equal(target.certificate.checkIP(ORIGINAL_CONTROLLER_IP), ORIGINAL_CONTROLLER_IP, "Original controller IP SAN is required");
    assert.match(proofIngress.workspace, UUID);
    assert.match(proofIngress.wireAgentId, AGENT);
    assert.ok(proofIngress.signal instanceof AbortSignal);
    proofIngress.signal.throwIfAborted();
  }
  assert.equal(
    typeof onCreated,
    "function",
    "Ownership must register before listen",
  );
  const sockets = new Set(),
    requests = new Set();
  let selected = null,
    claimId = null,
    seenClaimId = null,
    delivery = false;
  let verifyClaim = null,
    claimInFlight = false;
  let listening = false,
    closed = false,
    closing,
    failed = false;
  let refusedResults = 0,
    forwardedResults = 0,
    mismatchedResults = 0;
  let postCommit = null;
  const server = http.createServer(
    { maxHeaderSize: 16384 },
    (request, response) => {
      request.setTimeout(10000, () => {
        request.destroy();
        response.destroy();
      });
      const deadline = setTimeout(() => {
        request.destroy();
        response.destroy();
      }, 15000);
      // IncomingMessage close can mean the POST body finished while its
      // upstream response is still pending. Bound the complete exchange.
      response.once("close", () => clearTimeout(deadline));
      response.once("finish", () => clearTimeout(deadline));
      request.once("aborted", () => clearTimeout(deadline));
      if (
        closed ||
        failed ||
        requests.size >= 64 ||
        request.method !== "POST" ||
        !ROUTE.test(request.url) ||
        (proofIngress && (proofIngress.signal.aborted || (request.url !== CLAIM && request.url !== RESULT)))
      ) {
        response.writeHead(404).end();
        return;
      }
      // Hold all native admission until the parent has registered the actual
      // public enrollment's job ID. This removes a fast-certreq arming race.
      if (request.url === CLAIM && (!selected || (!delivery && seenClaimId))) {
        response.writeHead(503).end();
        return;
      }
      const chunks = [];
      let length = 0,
        oversized = false;
      request.on("data", (chunk) => {
        length += chunk.length;
        if (length > MAX_BYTES) oversized = true;
        else chunks.push(chunk);
      });
      request.once("error", () => response.destroy());
      request.once("end", () => {
        if (response.destroyed) return;
        if (oversized) {
          response.writeHead(413).end();
          return;
        }
        const bytes = Buffer.concat(chunks);
        if (proofIngress) {
          try {
            proofIngress.signal.throwIfAborted();
            const envelope = JSON.parse(bytes.toString("utf8"));
            assert.equal(envelope.workspaceId, proofIngress.workspace);
            assert.equal(envelope.agentId, proofIngress.wireAgentId);
            assert.ok(request.url === CLAIM ? envelope.messageType === "claim" :
              envelope.messageType === "evidence" || envelope.messageType === "result");
            if (request.url === RESULT) {
              assert.ok(selected && claimId);
              assert.equal(envelope.body?.jobId, selected);
              assert.equal(envelope.body?.claimId, claimId);
            }
          } catch {
            response.writeHead(409).end();
            return;
          }
        }
        const holdClaim = request.url === CLAIM && verifyClaim !== null;
        if (holdClaim) {
          if (claimInFlight || claimId || closed || failed) {
            response.writeHead(503).end();
            return;
          }
          try {
            const envelope = JSON.parse(bytes.toString("utf8"));
            assert.equal(envelope.messageType, "claim");
            assert.equal(envelope.body?.maxJobs ?? 1, 1);
          } catch {
            response.writeHead(409).end();
            return;
          }
          claimInFlight = true;
        }
        let matching = false;
        let holdAcknowledgement = false;
        let outboxPassId = null;
        if (request.url === RESULT) {
          if (verifyClaim && !postCommit) {
            response.writeHead(503).end();
            return;
          }
          let envelope;
          try {
            envelope = JSON.parse(bytes.toString("utf8"));
          } catch {
            /* Fail closed below. */
          }
          // Evidence uses this same API route and must continue to reach the
          // genuine API; refusing evidence would test a different failure.
          if (envelope?.messageType !== "evidence") {
            matching = Boolean(
              selected &&
              envelope?.messageType === "result" &&
              envelope.body?.jobId === selected &&
              UUID.test(envelope.body?.claimId),
            );
            if (
              !matching ||
              (claimId && envelope.body.claimId !== claimId) ||
              (seenClaimId && envelope.body.claimId !== seenClaimId)
            ) {
              mismatchedResults++;
              response.writeHead(409).end();
              return;
            }
            seenClaimId = envelope.body.claimId;
            if (postCommit) {
              if (verifyClaim) {
                const { OUTBOX_PASS_HEADER, readOutboxPassId } = require("../../../apps/api/services/certops/storeOutboxReceipts");
                outboxPassId = readOutboxPassId(request.headers[OUTBOX_PASS_HEADER]);
                if (!outboxPassId) {
                  response.writeHead(409).end();
                  return;
                }
              }
              if (envelope.body.status !== "succeeded") {
                mismatchedResults++;
                response.writeHead(409).end();
                return;
              }
              let resultSha256;
              try {
                resultSha256 = crypto
                  .createHash("sha256")
                  .update(serializeCanonical(envelope.body))
                  .digest("hex");
              } catch {
                response.writeHead(409).end();
                return;
              }
              if (
                postCommit.resultSha256 &&
                resultSha256 !== postCommit.resultSha256
              ) {
                mismatchedResults++;
                response.writeHead(409).end();
                return;
              }
              if (!postCommit.resultSha256) {
                postCommit.resultSha256 = resultSha256;
                holdAcknowledgement = true;
              }
            }
            if (!delivery && !holdAcknowledgement) {
              refusedResults++;
              response
                .writeHead(503, { "content-type": "application/json" })
                .end(
                  '{"error":"owned qualification result transport unavailable"}',
                );
              return;
            }
          }
        }
        const headers = {
          ...request.headers,
          host: `${target.hostname}:${target.port}`,
          "content-length": String(bytes.length),
          "accept-encoding": "identity",
        };
        delete headers.connection;
        delete headers["transfer-encoding"];
        const outgoing = https.request(
          {
            hostname: proofIngress ? "127.0.0.1" : target.hostname,
            port: target.port,
            path: request.url,
            method: "POST",
            headers,
            agent: false,
            ca: upstreamCertificate,
            rejectUnauthorized: true,
            checkServerIdentity(host, certificate) {
              const error = tls.checkServerIdentity(proofIngress ? ORIGINAL_CONTROLLER_IP : host, certificate);
              if (error) return error;
              if (!certificate.raw?.equals(target.certificate.raw))
                return new Error("Owned API certificate identity mismatch");
            },
          },
          (incoming) => {
            let received = 0;
            const heldChunks = [];
            if (
              incoming.headers["content-encoding"] &&
              incoming.headers["content-encoding"] !== "identity"
            ) {
              if (holdClaim) failed = true;
              incoming.destroy();
              response.writeHead(502).end();
              return;
            }
            const responseHeaders = {
              "content-type": incoming.headers["content-type"] || "application/json",
              ...(incoming.headers.date ? { date: incoming.headers.date } : {}),
            };
            if (!holdAcknowledgement && !holdClaim) {
              if (matching && incoming.statusCode === 200) forwardedResults++;
              response.writeHead(incoming.statusCode, responseHeaders);
            }
            incoming.on("data", (chunk) => {
              received += chunk.length;
              if (received > MAX_BYTES) {
                incoming.destroy();
                response.destroy();
              } else if (holdClaim || (holdAcknowledgement && outboxPassId)) heldChunks.push(chunk);
              else if (!holdAcknowledgement) response.write(chunk);
            });
            incoming.once("end", async () => {
              if (holdClaim) {
                try {
                  assert.equal(incoming.statusCode, 200);
                  const reply = Buffer.concat(heldChunks);
                  const job = readSelectedClaim(reply, selected);
                  if (job) await verifyClaim(job);
                  proofIngress?.signal.throwIfAborted();
                  assert.ok(incoming.complete && !response.destroyed && !closed && !failed);
                  if (job) {
                    resource.bindClaim(job.claimId);
                    resource.armPostCommitAcknowledgementLoss();
                  }
                  response.writeHead(incoming.statusCode, responseHeaders).end(reply);
                  claimInFlight = false;
                } catch {
                  failed = true;
                  if (!response.destroyed) response.writeHead(409).end();
                }
                return;
              }
              if (!holdAcknowledgement) {
                response.end();
                return;
              }
              if (
                incoming.statusCode !== 200 ||
                !incoming.complete ||
                response.destroyed
              ) {
                response.destroy();
                return;
              }
              let completedAt;
              if (outboxPassId) {
                try {
                  completedAt = readCommittedResultTime(Buffer.concat(heldChunks), selected);
                } catch {
                  response.destroy();
                  return;
                }
              }
              postCommit.receipt = Object.freeze({
                jobId: selected,
                claimId,
                resultSha256: postCommit.resultSha256,
                upstreamStatus: incoming.statusCode,
                ...(outboxPassId && { outboxPassId, completedAt }),
              });
              postCommit.response = response;
            });
            incoming.once("error", () => response.destroy());
          },
        );
        requests.add(outgoing);
        outgoing.once("close", () => requests.delete(outgoing));
        outgoing.setTimeout(15000, () => outgoing.destroy());
        outgoing.once("error", () => {
          if (holdClaim) failed = true;
          if (!response.headersSent && !response.destroyed)
            response.writeHead(502).end();
          else response.destroy();
        });
        response.once("close", () => {
          if (holdClaim && !response.writableFinished) failed = true;
          if (holdAcknowledgement && !postCommit.acknowledgementLost) {
            failed = true;
          }
          if (!outgoing.destroyed) outgoing.destroy();
        });
        outgoing.end(bytes); // Exact original signed transport bytes.
      });
    },
  );
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    if (sockets.size > 64) socket.destroy();
  });
  server.on("error", () => {
    failed = true;
  });
  function select(jobId) {
    proofIngress?.signal.throwIfAborted();
    assert.match(jobId, UUID);
    assert.equal(selected, null);
    assert.equal(closed, false);
    selected = jobId;
  }
  const resource = {
    get agentUrl() {
      assert.equal(listening, true);
      return `http://127.0.0.1:${server.address().port}`;
    },
    selectJob(jobId) {
      assert.equal(proofIngress, undefined, "Protected ingress requires the post-commit claim checkpoint");
      select(jobId);
    },
    selectPostCommitJob(jobId, verifyCommittedClaim) {
      assert.equal(typeof verifyCommittedClaim, "function");
      select(jobId);
      verifyClaim = verifyCommittedClaim;
    },
    bindClaim(value) {
      assert.match(value, UUID);
      assert.ok(selected && !delivery && !closed);
      assert.equal(claimId, null);
      if (seenClaimId) assert.equal(value, seenClaimId);
      claimId = value;
    },
    armPostCommitAcknowledgementLoss() {
      assert.ok(
        selected && claimId && !seenClaimId && !delivery && !closed && !failed,
      );
      assert.equal(postCommit, null);
      postCommit = {
        resultSha256: null,
        receipt: null,
        response: null,
        acknowledgementLost: false,
      };
    },
    postCommitResponse() {
      return !failed && !closed ? postCommit?.receipt ?? null : null;
    },
    losePostCommitAcknowledgement(receipt) {
      // The caller reads the original database commit before dropping its response.
      assert.ok(
        postCommit?.response &&
          !postCommit.response.destroyed &&
          !postCommit.acknowledgementLost &&
          !closed &&
          !failed,
      );
      assert.equal(receipt, postCommit.receipt);
      postCommit.acknowledgementLost = true;
      postCommit.response.destroy();
    },
    restoreDelivery() {
      assert.ok(
        selected &&
          claimId &&
          seenClaimId === claimId &&
          (postCommit ? postCommit.acknowledgementLost : refusedResults > 0) &&
          !closed &&
          !failed,
      );
      delivery = true;
    },
    observation() {
      return {
        refusedResults,
        forwardedResults,
        mismatchedResults,
        deliveryRestored: delivery,
        gatewayHealthy: !failed,
      };
    },
    hasLiveResource() {
      return !closed || sockets.size > 0 || requests.size > 0;
    },
    async close() {
      if (closing) return await closing;
      closing = (async () => {
        for (const request of requests) request.destroy();
        for (const socket of sockets) socket.destroy();
        await new Promise((resolve, reject) =>
          server.close((error) =>
            error && error.code !== "ERR_SERVER_NOT_RUNNING"
              ? reject(new Error("Owned result gateway close failed"))
              : resolve(),
          ),
        );
        const end = performance.now() + 5000;
        while (sockets.size || requests.size) {
          assert.ok(
            performance.now() < end,
            "Owned result gateway did not drain",
          );
          await delay(10);
        }
        listening = false;
        closed = true;
      })();
      return await closing;
    },
  };
  onCreated(resource);
  try {
    await new Promise((resolve, reject) => {
      const failed = () =>
        reject(new Error("Owned result gateway listen failed"));
      server.once("error", failed);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", failed);
        listening = true;
        resolve();
      });
    });
    return resource;
  } catch {
    await resource.close();
    throw new Error("Owned result gateway did not start");
  }
}

module.exports = { upstreamIdentity, startOwnedResultGateway };
