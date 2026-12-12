"use strict";

const assert = require("node:assert/strict");
const { createHash, timingSafeEqual, X509Certificate } = require("node:crypto");
const { createServer, request } = require("node:https");
const { beforeAbort } = require("./store-collector-checkpoint-relay.cjs");

const ROUTE = "/store-calibration/issuance-evidence";
const PORT = 3443;
const ADDRESS = "10.64.0.6";
const DIGEST = /^[a-f0-9]{64}$/;
const LIMIT = 4096;

function expectedAuthorization(nonce) {
  assert.match(nonce, DIGEST);
  return Buffer.from("Bearer " + nonce);
}

async function readJson(stream) {
  const chunks = [];
  let length = 0;
  for await (const chunk of stream) {
    length += chunk.length;
    assert.ok(length <= LIMIT, "Issuance evidence transport exceeded its bound");
    chunks.push(chunk);
  }
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
}

function createStoreCalibrationIssuanceHttpsServer({ tls, nonce, readEvidence, signal }) {
  const expected = expectedAuthorization(nonce);
  signal.throwIfAborted();
  return createServer({ ...tls, minVersion: "TLSv1.2", requestTimeout: 5000, headersTimeout: 5000 }, async (req, res) => {
    const supplied = Buffer.from(req.headers.authorization || "");
    if (req.method !== "POST" || req.url !== ROUTE || supplied.length !== expected.length ||
        !timingSafeEqual(supplied, expected) || req.headers["content-type"] !== "application/json") {
      res.writeHead(403).end();
      return;
    }
    const active = AbortSignal.any([signal, AbortSignal.timeout(5000)]);
    try {
      const challenge = await beforeAbort(active, () => readJson(req));
      const evidence = await beforeAbort(active, () => readEvidence(challenge, { signal: active }));
      const response = Buffer.from(JSON.stringify(evidence));
      assert.ok(response.length <= LIMIT);
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": String(response.length),
        "Cache-Control": "no-store" }).end(response);
    } catch {
      res.writeHead(409).end();
    }
  });
}

function openStoreCalibrationIssuanceHttpsClient({ apiOrigin, nonce, controllerCertificatePem, controllerTlsCertificateSha256 }) {
  const origin = new URL(apiOrigin);
  assert.ok(origin.protocol === "https:" && [ADDRESS, "tt-control.lab.certops.test"].includes(origin.hostname) &&
    !origin.port && origin.origin === apiOrigin, "Expected the original private controller origin");
  const certificate = new X509Certificate(controllerCertificatePem);
  const sha256 = createHash("sha256").update(certificate.raw).digest("hex");
  assert.equal(sha256, controllerTlsCertificateSha256, "Controller issuance TLS certificate changed");
  const auth = expectedAuthorization(nonce).toString("ascii");
  const endpoint = new URL(ROUTE, origin);
  endpoint.port = String(PORT);
  return function readEvidence(value, { signal }) {
    signal.throwIfAborted();
    const body = Buffer.from(JSON.stringify(value));
    assert.ok(body.length <= LIMIT);
    return new Promise((resolve, reject) => {
      const outgoing = request(endpoint, {
        method: "POST", ca: controllerCertificatePem, rejectUnauthorized: true, minVersion: "TLSv1.2", agent: false,
        signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]),
        headers: { Authorization: auth, "Content-Type": "application/json", "Content-Length": String(body.length) },
      }, response => {
        if (response.statusCode !== 200 || response.headers["content-type"] !== "application/json") {
          response.resume();
          reject(new Error("Original controller did not provide issuance evidence"));
          return;
        }
        readJson(response).then(resolve, reject);
      });
      outgoing.once("error", reject);
      outgoing.end(body);
    });
  };
}

module.exports = { ADDRESS, PORT, createStoreCalibrationIssuanceHttpsServer, openStoreCalibrationIssuanceHttpsClient };
