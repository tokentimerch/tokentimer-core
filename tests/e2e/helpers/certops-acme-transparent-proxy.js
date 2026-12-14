"use strict";
/** Qualification-only transparent HTTPS proxy for pinned Pebble v2.8.0.
 * Pebble derives advertised endpoints and expected protected JWS.url from Host.
 * Forwarding the original Host/path/body over pinned upstream TLS preserves that
 * protocol. No directory rewrite, signature mutation or substitute CA exists.
 * Fault modes refuse a stage BEFORE forwarding, so they qualify owned transport
 * refusal rather than a failure response emitted by the real CA. */
const assert = require("node:assert/strict");
const https = require("node:https");
const crypto = require("node:crypto");
const LIMIT = 262144;
const POST_EXACT = new Set([
  "/sign-me-up",
  "/order-plz",
  "/revoke-cert",
  "/rollover-account-key",
]);
const POST_PREFIX =
  /^\/(?:my-account|my-order|finalize-order|authZ|chalZ|certZ|list-orderz)\/[A-Za-z0-9_-]{1,256}$/;
const CERT_ALTERNATE = /^\/certZ\/[A-Za-z0-9_-]{1,256}\/alternate\/[0-9]{1,3}$/;
function endpoint(value) {
  const url = new URL(value);
  assert.equal(url.protocol, "https:");
  assert.equal(url.hostname, "127.0.0.1");
  assert.equal(url.port, "14000");
  assert.equal(url.pathname, "/dir");
  assert.ok(!url.username && !url.password && !url.search && !url.hash);
  return url;
}
function route({
  authority,
  expectedAuthority,
  method,
  rawPath,
  upstreamDirectory,
}) {
  const upstream = endpoint(upstreamDirectory);
  assert.match(expectedAuthority, /^127\.0\.0\.1:[1-9][0-9]{0,4}$/);
  assert.ok(Number(expectedAuthority.split(":")[1]) <= 65535);
  assert.equal(authority, expectedAuthority);
  assert.ok(
    typeof rawPath === "string" &&
      rawPath.length <= 512 &&
      !/[\\%?#\u0000-\u0020]/.test(rawPath),
  );
  assert.ok(!rawPath.includes("..") && !rawPath.includes("//"));
  const canonical = new URL(rawPath, `https://${expectedAuthority}`);
  assert.equal(canonical.origin, `https://${expectedAuthority}`);
  assert.equal(canonical.pathname, rawPath);
  const readEndpoint =
    rawPath === "/dir" ||
    rawPath === "/nonce-plz" ||
    /^\/draft-ietf-acme-ari-03\/renewalInfo\/[A-Za-z0-9_.-]{1,256}$/.test(
      rawPath,
    );
  assert.ok(
    (readEndpoint && ["GET", "HEAD", "POST"].includes(method)) ||
      (method === "POST" &&
        (POST_EXACT.has(rawPath) ||
          POST_PREFIX.test(rawPath) ||
          CERT_ALTERNATE.test(rawPath))),
  );
  const stage =
    rawPath === "/dir"
      ? "directory"
      : rawPath === "/order-plz"
        ? "new-order"
        : rawPath.startsWith("/finalize-order/")
          ? "finalize"
          : rawPath === "/sign-me-up"
            ? "account"
            : rawPath.startsWith("/authZ/")
              ? "authorization"
              : rawPath.startsWith("/my-order/")
                ? "order-observation"
                : "other";
  return {
    upstreamOrigin: upstream.origin,
    path: rawPath,
    host: expectedAuthority,
    stage,
  };
}
async function readBounded(stream) {
  const chunks = [];
  let size = 0;
  for await (const chunk of stream) {
    const bytes = Buffer.from(chunk);
    size += bytes.length;
    assert.ok(size <= LIMIT, "Owned ACME transport payload exceeds bound");
    chunks.push(bytes);
  }
  return Buffer.concat(chunks);
}
function identifiersDigest(identifiers) {
  assert.ok(
    Array.isArray(identifiers) &&
      identifiers.length >= 1 &&
      identifiers.length <= 16,
  );
  const rows = identifiers
    .map((item) => {
      assert.equal(item.type, "dns");
      assert.ok(typeof item.value === "string" && item.value.length <= 253);
      return { type: "dns", value: item.value };
    })
    .sort((a, b) => a.value.localeCompare(b.value));
  assert.equal(new Set(rows.map((item) => item.value)).size, rows.length);
  return crypto.createHash("sha256").update(JSON.stringify(rows)).digest("hex");
}
function createOrderObserver({ authority, upstreamDirectory }) {
  const orders = new Map();
  const orderPaths = new Map();
  const certificatePaths = new Map();
  const nativePath = (value) => {
    const url = new URL(value);
    assert.equal(url.origin, `https://${authority}`);
    assert.ok(!url.username && !url.password && !url.search && !url.hash);
    route({
      authority,
      expectedAuthority: authority,
      method: "POST",
      rawPath: url.pathname,
      upstreamDirectory,
    });
    return url.pathname;
  };
  return {
    observe(selected, status, parsed, { location, bytes } = {}) {
      // A forwarded new-order response other than 201 cannot prove that the
      // CA created no order. Fail the observation instead of undercounting.
      if (selected.stage === "new-order")
        assert.equal(status, 201, "Forwarded new-order outcome is uncertain");
      if (selected.stage === "new-order" && status === 201) {
        assert.ok(orders.size < 64);
        const finalize = nativePath(parsed.finalize);
        assert.ok(finalize.startsWith("/finalize-order/"));
        assert.ok(
          Array.isArray(parsed.authorizations) &&
            parsed.authorizations.length >= 1 &&
            parsed.authorizations.length <= 16,
        );
        const paths = parsed.authorizations.map(nativePath);
        assert.ok(
          paths.every((item) => item.startsWith("/authZ/")) &&
            new Set(paths).size === paths.length,
        );
        assert.ok(!orders.has(finalize));
        const orderPath = location ? nativePath(location) : null;
        if (orderPath) {
          assert.ok(orderPath.startsWith("/my-order/"));
          assert.ok(!orderPaths.has(orderPath));
          orderPaths.set(orderPath, finalize);
        }
        orders.set(finalize, {
          authorizations: new Set(paths),
          valid: new Set(),
          identifiersSha256: identifiersDigest(parsed.identifiers),
          identifiers: new Set(parsed.identifiers.map((item) => item.value.toLowerCase())),
          orderPath,
          certificatePath: null,
          fingerprintSha256: null,
        });
      }
      if (
        selected.stage === "authorization" &&
        status === 200 &&
        parsed?.status === "valid"
      )
        for (const order of orders.values())
          if (order.authorizations.has(selected.path))
            order.valid.add(selected.path);
      if (status === 200 && parsed?.status === "valid" && parsed.certificate) {
        const finalize = selected.stage === "finalize" ? selected.path : orderPaths.get(selected.path);
        if (finalize) {
          const certificatePath = nativePath(parsed.certificate);
          assert.ok(certificatePath.startsWith("/certZ/"));
          const order = orders.get(finalize);
          assert.ok(!certificatePaths.has(certificatePath) || certificatePaths.get(certificatePath) === finalize);
          assert.ok(!order.certificatePath || order.certificatePath === certificatePath);
          order.certificatePath = certificatePath;
          certificatePaths.set(certificatePath, finalize);
        }
      }
      if (status === 200 && selected.path.startsWith("/certZ/") && certificatePaths.has(selected.path)) {
        assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0);
        const leaf = new crypto.X509Certificate(bytes);
        const fingerprintSha256 = crypto.createHash("sha256").update(leaf.raw).digest("hex");
        const finalize = certificatePaths.get(selected.path);
        const order = orders.get(finalize);
        assert.ok(!order.fingerprintSha256 || order.fingerprintSha256 === fingerprintSha256);
        order.fingerprintSha256 = fingerprintSha256;
        order.leaf = leaf;
        return { orderId: crypto.createHash("sha256").update(finalize).digest("hex"),
          identifiers: [...order.identifiers], fingerprintSha256 };
      }
    },
    // This counts orders containing the DNS name even if they contain extra
    // SANs. It is exhaustive only when the caller independently proves the
    // candidate can reach the CA solely through this continuously live proxy.
    ordersForDns(dnsName) {
      assert.match(dnsName, /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/);
      return [...orders.entries()].filter(([, order]) => order.identifiers.has(dnsName)).map(([finalize, order]) => ({
        orderId: crypto.createHash("sha256").update(finalize).digest("hex"),
        finalized: Boolean(order.certificatePath && order.fingerprintSha256),
        fingerprintSha256: order.fingerprintSha256,
      }));
    },
    readIssuedLeaf({ dnsName, orderId, fingerprintSha256 }) {
      const matches = [...orders.entries()].filter(([, order]) => order.identifiers.has(dnsName));
      assert.equal(matches.length, 1, "Expected one original ACME order");
      const [[finalize, order]] = matches;
      assert.equal(order.identifiers.size, 1, "Expected one owned ACME DNS identifier");
      assert.equal(orderId, crypto.createHash("sha256").update(finalize).digest("hex"));
      assert.equal(fingerprintSha256, order.fingerprintSha256);
      assert.equal(order.leaf?.checkHost(dnsName, { subject: "never", wildcards: false }), dnsName);
      return order.leaf.toString();
    },
    refusal(finalizePath) {
      const order = orders.get(finalizePath);
      return order
        ? {
            knownOrder: true,
            authorizationCount: order.authorizations.size,
            validAuthorizationCount: order.valid.size,
            allAuthorizationsValid:
              order.valid.size === order.authorizations.size,
            identifiersSha256: order.identifiersSha256,
          }
        : { knownOrder: false };
    },
  };
}
// Expose only fixed response categories, never CA-provided detail or identifiers.
function pebbleProblemCategory(status, parsed) {
  if (!Number.isInteger(status) || status < 400 || status > 599 || !parsed || typeof parsed !== "object") return null;
  const known = new Map([
    ["urn:ietf:params:acme:error:badNonce", "badNonce"],
    ["urn:ietf:params:acme:error:dns", "dns"],
    ["urn:ietf:params:acme:error:unauthorized", "unauthorized"],
    ["urn:ietf:params:acme:error:rateLimited", "rateLimited"],
  ]);
  return known.get(parsed.type) || null;
}
function publicCounters() {
  return {
    received: 0,
    forwarded: 0,
    refused: 0,
    acceptedAccounts: 0,
    acceptedOrders: 0,
    controlledBadNonceResponses: 0,
    badNonceResponses: 0,
    dnsProblemResponses: 0,
    unauthorizedResponses: 0,
    rateLimitedResponses: 0,
    invalidAuthorizations: 0,
    validAuthorizations: 0,
    readyOrders: 0,
    forwardedFinalizations: 0,
    issuedResponses: 0,
    unchangedBodies: 0,
  };
}
async function startOwnedAcmeProxy({
  certificatePem,
  privateKeyPem,
  upstreamDirectory,
  upstreamCaPem,
  fixtureSignal,
  issuedCertificateOutageFor,
  port = 0,
}) {
  fixtureSignal?.throwIfAborted();
  assert.ok(Number.isInteger(port) && port >= 0 && port <= 65535);
  if (issuedCertificateOutageFor !== undefined) {
    assert.match(issuedCertificateOutageFor, /^tt-acme-[a-f0-9]{24}(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.test$/);
  }
  endpoint(upstreamDirectory);
  const leaf = new crypto.X509Certificate(certificatePem);
  assert.ok(leaf.checkPrivateKey(crypto.createPrivateKey(privateKeyPem)));
  assert.equal(leaf.checkIP("127.0.0.1"), "127.0.0.1");
  const upstreamCa = new crypto.X509Certificate(upstreamCaPem);
  assert.equal(upstreamCa.checkIP("127.0.0.1"), "127.0.0.1");
  assert.ok(
    upstreamCa.verify(upstreamCa.publicKey),
    "Owned HTTPS trust pin must be self-signed",
  );
  const sockets = new Set(),
    upstreamRequests = new Set(),
    counters = publicCounters();
  const perStage = Object.fromEntries(
    [
      "directory",
      "new-order",
      "finalize",
      "account",
      "authorization",
      "order-observation",
      "other",
    ].map((stage) => [stage, { received: 0, forwarded: 0, refused: 0 }]),
  );
  let authority,
    orderObserver,
    lastRefusedFinalize = null,
    failure = null,
    badNonceArmed = false,
    closed = false,
    failed = false,
    activeRequests = 0;
  let issuedCertificate = null, certificateDeliveryRestored = false, refusedAtUnixMs;
  let refusedIssuedCertificate = 0, deliveredIssuedCertificate = 0;
  const server = https.createServer(
    { cert: certificatePem, key: privateKeyPem },
    (request, response) => {
      activeRequests++;
      handle(request, response)
        .catch(() => {
          failed = true;
          if (!response.headersSent) response.writeHead(502);
          response.end();
        })
        .finally(() => { activeRequests--; });
    },
  );
  server.on("connection", (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  server.on("tlsClientError", () => {});
  server.on("error", () => {
    failed = true;
  });
  async function handle(request, response) {
    fixtureSignal?.throwIfAborted();
    const selected = route({
      authority: request.headers.host,
      expectedAuthority: authority,
      method: request.method,
      rawPath: request.url,
      upstreamDirectory,
    });
    const body = await readBounded(request);
    fixtureSignal?.throwIfAborted();
    counters.received++;
    perStage[selected.stage].received++;
    if (badNonceArmed && selected.stage === "new-order") {
      badNonceArmed = false;
      // Retrieve a fresh nonce from the same pinned local CA; never record it.
      const nonce = await new Promise((resolve, reject) => {
        const upstream = https.request(new URL(selected.upstreamOrigin), {
          path: "/nonce-plz", method: "HEAD", headers: { host: selected.host },
          ca: upstreamCaPem, rejectUnauthorized: true, timeout: 15000, agent: false,
          signal: fixtureSignal,
        }, reply => {
          reply.resume();
          if (reply.statusCode !== 200 && reply.statusCode !== 204) return reject(new Error("Owned nonce retrieval failed"));
          resolve(reply.headers["replay-nonce"]);
        });
        upstreamRequests.add(upstream);
        upstream.once("close", () => upstreamRequests.delete(upstream));
        upstream.once("error", reject);
        upstream.once("timeout", () => upstream.destroy(new Error("Owned nonce retrieval timed out")));
        upstream.end();
      });
      fixtureSignal?.throwIfAborted();
      assert.ok(typeof nonce === "string" && /^[A-Za-z0-9_-]{1,256}$/.test(nonce));
      counters.controlledBadNonceResponses++;
      response.writeHead(400, { "content-type": "application/problem+json", "replay-nonce": nonce })
        .end(JSON.stringify({ type: "urn:ietf:params:acme:error:badNonce", detail: "JWS has an invalid anti-replay nonce" }));
      return;
    }
    if (
      failure &&
      (failure === selected.stage ||
        (selected.stage === "directory" &&
          ["unavailable", "rate-limited", "malformed"].includes(failure)))
    ) {
      if (selected.stage === "finalize")
        lastRefusedFinalize = orderObserver.refusal(selected.path);
      counters.refused++;
      perStage[selected.stage].refused++;
      if (failure === "malformed")
        response
          .writeHead(200, { "content-type": "application/json" })
          .end("{owned-invalid-directory");
      else if (failure === "rate-limited")
        response
          .writeHead(429, {
            "content-type": "application/problem+json",
            "retry-after": "0",
          })
          .end(
            JSON.stringify({
              type: "urn:ietf:params:acme:error:rateLimited",
              detail: "Owned qualification proxy transport refusal",
            }),
          );
      else
        response
          .writeHead(503, {
            "content-type": "application/problem+json",
            "retry-after": "0",
          })
          .end(
            JSON.stringify({
              type: "urn:ietf:params:acme:error:serverInternal",
              detail: "Owned qualification proxy transport refusal",
            }),
          );
      return;
    }
    const before = crypto.createHash("sha256").update(body).digest("hex");
    const headers = {
      host: selected.host,
      "x-forwarded-proto": "https",
      "content-length": String(body.length),
    };
    if (typeof request.headers["content-type"] === "string")
      headers["content-type"] = request.headers["content-type"];
    if (typeof request.headers.accept === "string")
      headers.accept = request.headers.accept;
    counters.forwarded++;
    perStage[selected.stage].forwarded++;
    if (selected.stage === "finalize") counters.forwardedFinalizations++;
    await new Promise((resolve, reject) => {
      const upstream = https.request(
        new URL(selected.upstreamOrigin),
        {
          path: selected.path,
          method: request.method,
          headers,
          ca: upstreamCaPem,
          rejectUnauthorized: true,
          timeout: 15000,
          agent: false,
          signal: fixtureSignal,
        },
        (reply) => {
          readBounded(reply)
            .then((bytes) => {
              fixtureSignal?.throwIfAborted();
              const status = reply.statusCode;
              assert.ok(
                Number.isInteger(status) && status >= 200 && status <= 599,
              );
              let parsed;
              try {
                parsed = JSON.parse(bytes.toString("utf8"));
              } catch {
                /* Certificate responses need not be JSON. */
              }
              const problem = pebbleProblemCategory(status, parsed);
              if (problem === "badNonce") counters.badNonceResponses++;
              if (problem === "dns") counters.dnsProblemResponses++;
              if (problem === "unauthorized") counters.unauthorizedResponses++;
              if (problem === "rateLimited") counters.rateLimitedResponses++;
              if (selected.stage === "authorization" && status === 200 && parsed?.status === "invalid") counters.invalidAuthorizations++;
              if (selected.stage === "account" && [200, 201].includes(status))
                counters.acceptedAccounts++;
              if (selected.stage === "new-order" && status === 201)
                counters.acceptedOrders++;
              if (
                selected.stage === "authorization" &&
                status === 200 &&
                parsed?.status === "valid"
              )
                counters.validAuthorizations++;
              if (
                selected.stage === "order-observation" &&
                status === 200 &&
                parsed?.status === "ready"
              )
                counters.readyOrders++;
              if (status === 200 && selected.path.startsWith("/certZ/"))
                counters.issuedResponses++;
              const issued = orderObserver.observe(selected, status, parsed, { location: reply.headers.location, bytes });
              if (issued?.identifiers.includes(issuedCertificateOutageFor)) {
                assert.equal(issued.identifiers.length, 1, "Certificate cut requires the single owned DNS identifier");
                const certificate = new crypto.X509Certificate(bytes);
                assert.equal(certificate.checkHost(issuedCertificateOutageFor, { subject: "never", wildcards: false }),
                  issuedCertificateOutageFor, "Issued certificate does not match the owned DNS identifier");
                const identity = { orderId: issued.orderId, fingerprintSha256: issued.fingerprintSha256 };
                if (issuedCertificate) assert.deepEqual(identity, issuedCertificate, "Issued certificate identity changed");
                else issuedCertificate = identity;
                if (!certificateDeliveryRestored) {
                  response.once("finish", () => {
                    refusedIssuedCertificate++;
                    refusedAtUnixMs ??= Date.now();
                  });
                  response.writeHead(503, { "content-type": "application/problem+json", "retry-after": "0",
                    ...(reply.headers["replay-nonce"] ? { "replay-nonce": reply.headers["replay-nonce"] } : {}) });
                  response.end('{"type":"urn:ietf:params:acme:error:serverInternal","detail":"Owned certificate delivery unavailable"}');
                  resolve();
                  return;
                }
                response.once("finish", () => { deliveredIssuedCertificate++; });
              }
              if (
                selected.stage === "directory" &&
                status === 200 &&
                request.method !== "HEAD"
              ) {
                for (const name of ["newNonce", "newAccount", "newOrder"]) {
                  const advertised = new URL(parsed?.[name]);
                  assert.equal(advertised.origin, `https://${authority}`);
                  route({
                    authority,
                    expectedAuthority: authority,
                    method: name === "newNonce" ? "HEAD" : "POST",
                    rawPath: advertised.pathname,
                    upstreamDirectory,
                  });
                }
              }
              const publicHeaders = {};
              for (const name of [
                "content-type",
                "replay-nonce",
                "location",
                "link",
                "retry-after",
              ])
                if (reply.headers[name] !== undefined)
                  publicHeaders[name] = reply.headers[name];
              assert.ok(
                crypto.createHash("sha256").update(body).digest("hex") ===
                  before,
                "Original ACME signed request bytes changed",
              );
              counters.unchangedBodies++;
              response.writeHead(status, publicHeaders);
              response.end(bytes);
              resolve();
            })
            .catch(reject);
        },
      );
      upstreamRequests.add(upstream);
      upstream.once("close", () => upstreamRequests.delete(upstream));
      upstream.once("error", reject);
      upstream.once("timeout", () =>
        upstream.destroy(new Error("Owned ACME upstream deadline")),
      );
      // This exact original Buffer is forwarded; no JWS parse, rewrite or signing.
      upstream.end(body);
    });
  }
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen({ port, host: "127.0.0.1", exclusive: true }, () => {
      server.removeListener("error", reject);
      authority = `127.0.0.1:${server.address().port}`;
      orderObserver = createOrderObserver({ authority, upstreamDirectory });
      resolve();
    });
  });
  return {
    directory: `https://${authority}/dir`,
    restoreIssuedCertificateDelivery() {
      assert.ok(issuedCertificateOutageFor && !closed && !failed && !certificateDeliveryRestored && refusedIssuedCertificate > 0,
        "A verified certificate delivery refusal is required");
      fixtureSignal?.throwIfAborted();
      certificateDeliveryRestored = true;
    },
    issuedCertificateDelivery() {
      assert.ok(issuedCertificateOutageFor && !closed && !failed, "Owned certificate delivery evidence is unavailable");
      fixtureSignal?.throwIfAborted();
      return { ...issuedCertificate, refusedIssuedCertificate, deliveredIssuedCertificate, certificateDeliveryRestored, refusedAtUnixMs };
    },
    armBadNonceOnce() {
      assert.equal(closed, false);
      assert.equal(failure, null);
      assert.equal(badNonceArmed, false);
      badNonceArmed = true;
    },
    setFailure(value) {
      assert.ok(
        [
          null,
          "unavailable",
          "rate-limited",
          "malformed",
          "new-order",
          "finalize",
        ].includes(value),
      );
      assert.equal(closed, false);
      failure = value;
    },
    snapshot() {
      return JSON.parse(
        JSON.stringify({
          ...counters,
          perStage,
          lastRefusedFinalize,
          transportFailed: failed || Boolean(fixtureSignal?.aborted),
          activeRequests,
          activeConnections: sockets.size,
          activeUpstreamRequests: upstreamRequests.size,
        }),
      );
    },
    ordersForDns(dnsName) {
      assert.equal(closed, false);
      assert.ok(!failed && !fixtureSignal?.aborted, "ACME proxy transport failed");
      return orderObserver.ordersForDns(dnsName);
    },
    readIssuedLeaf(identity) {
      assert.ok(!closed && !failed && !fixtureSignal?.aborted, "Original ACME leaf observation ended");
      return orderObserver.readIssuedLeaf(identity);
    },
    async close() {
      assert.equal(closed, false);
      closed = true;
      const drained = [...sockets, ...upstreamRequests].map(
        (resource) =>
          new Promise((resolve) => {
            // Tracked resources leave the sets only when their close event fires.
            resource.once("close", resolve);
            if (resource.closed !== true) resource.destroy();
          }),
      );
      drained.push(
        new Promise((resolve, reject) =>
          server.close((error) => (error ? reject(error) : resolve())),
        ),
      );
      let timer;
      try {
        await Promise.race([
          Promise.all(drained),
          new Promise((_, reject) => {
            timer = setTimeout(
              () => reject(new Error("Owned ACME proxy drain unconfirmed")),
              10000,
            );
          }),
        ]);
      } finally {
        clearTimeout(timer);
      }
      assert.equal(sockets.size, 0);
      assert.equal(upstreamRequests.size, 0);
      assert.equal(server.listening, false);
    },
  };
}
module.exports = {
  LIMIT,
  route,
  endpoint,
  readBounded,
  identifiersDigest,
  createOrderObserver,
  pebbleProblemCategory,
  startOwnedAcmeProxy,
};
