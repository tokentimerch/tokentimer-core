"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const { checkServerIdentity } = require("node:tls");
const { once } = require("node:events");
const { jsonRequest } = require("./store-proof-only-runner-ports.cjs");
const { bindProofOnlyWitness } = require("./store-proof-only-witness.cjs");
const { requireStagedProofOnlyProcess } = require("./store-proof-only-process.cjs");

const ROLE = "/run/store-proof-only";
const SOCKET = ROLE + "/witness.sock";
const LIMIT = 32 * 1024;
const ROUTES = new Set(["/arm", "/complete", "/drain"]);
const SHA = /^[a-f0-9]{64}$/;
const fingerprint = raw => createHash("sha256").update(raw).digest("hex");
const disposable = () => assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");

function serve(lifetime, dispatch, authenticate = () => {}) {
  return async (req, res) => {
    const operation = new AbortController();
    const signal = AbortSignal.any([lifetime, operation.signal, AbortSignal.timeout(27000)]);
    res.once("close", () => operation.abort());
    try {
      authenticate(req);
      assert.ok(req.method === "POST" && ROUTES.has(req.url));
      assert.match(req.headers["content-type"], /^application\/json(?:;|$)/i);
      assert.ok(!req.headers["transfer-encoding"] && /^[1-9]\d{0,4}$/.test(req.headers["content-length"] ?? ""));
      const length = Number(req.headers["content-length"]);
      assert.ok(length <= LIMIT);
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        signal.throwIfAborted();
        size += chunk.length;
        assert.ok(size <= length);
        chunks.push(chunk);
      }
      assert.equal(size, length);
      const frame = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, size)));
      signal.throwIfAborted();
      const result = await dispatch(req.url, frame, signal);
      signal.throwIfAborted();
      const bytes = Buffer.from(JSON.stringify(result));
      assert.ok(bytes.length <= LIMIT);
      res.writeHead(200, { "content-type": "application/json", "content-length": bytes.length }).end(bytes);
    } catch {
      if (!res.destroyed) res.writeHead(409, { "content-type": "application/json", connection: "close" }).end("{}");
    }
  };
}

async function listen(server, lifetime, options) {
  lifetime.throwIfAborted();
  const sockets = new Set();
  server.maxConnections = 8;
  server.on("connection", socket => {
    sockets.add(socket);
    socket.setTimeout(28000, () => socket.destroy());
    socket.on("close", () => sockets.delete(socket));
  });
  server.maxRequestsPerSocket = 1;
  let closing;
  const close = () => closing ??= new Promise((resolve, reject) => {
    lifetime.removeEventListener("abort", autoClose);
    for (const socket of sockets) socket.destroy();
    server.close(error => error ? reject(error) : resolve());
  });
  const autoClose = () => { void close().catch(() => {}); };
  server.listen(options);
  await once(server, "listening", { signal: lifetime }).catch(async failure => {
    await close().catch(() => {});
    throw failure;
  });
  lifetime.addEventListener("abort", autoClose, { once: true });
  if (lifetime.aborted) {
    await close();
    lifetime.throwIfAborted();
  }
  return close;
}

// Called in-process by the Windows member owner with held programs/readers
// and the separately issued ingress approval for the staged native pair.
async function openOriginalWindowsProofOnlyWitness({ original, witness, address, port, tlsIdentity, controllerLeafSha256 }) {
  disposable();
  assert.ok(process.platform === "win32" && process.arch === "x64");
  assert.match(address, /^10\.64\.0\.(?:[1-9]|[1-9]\d|1\d\d|2[0-4]\d|25[0-4])$/);
  assert.notEqual(address, "10.64.0.6");
  assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535);
  assert.match(controllerLeafSha256, SHA);
  assert.ok(tlsIdentity.ca && tlsIdentity.key && tlsIdentity.cert);
  requireStagedProofOnlyProcess(original);
  assert.ok(original.replayRanges, "Original proof-only native range capture required");
  let closeServer;
  try {
    const role = bindProofOnlyWitness({ ...witness, original });
    const server = https.createServer({ ...tlsIdentity, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.2" },
      serve(witness.signal, role.dispatch, ({ socket }) => {
        assert.equal(socket.authorized, true);
        assert.equal(fingerprint(socket.getPeerCertificate().raw), controllerLeafSha256);
        assert.equal(socket.remoteAddress, "10.64.0.6");
      }));
    closeServer = await listen(server, witness.signal, { host: address, port, exclusive: true });
    return Object.freeze({ scope: role.scope, async close() {
      try { await closeServer(); }
      finally { await original.abort(); }
    } });
  } catch (failure) {
    try { await original.abort(); }
    catch (cleanup) { throw new AggregateError([failure, cleanup], "Witness startup and native cleanup failed"); }
    throw failure;
  }
}

// The Linux owner creates the exact socket expected by the protected runner.
// Only admitted root role files can supply TLS material to this process.
async function openProofOnlyWitnessRelay({ origin, tlsIdentity, memberLeafSha256, scope, lifetime }) {
  disposable();
  assert.ok(process.platform === "linux" && process.geteuid() === 0);
  const dir = fs.lstatSync(ROLE);
  assert.ok(dir.isDirectory() && dir.uid === 0 && (dir.mode & 0o777) === 0o700 && fs.realpathSync(ROLE) === ROLE);
  const endpoint = new URL(origin);
  assert.match(endpoint.hostname, /^10\.64\.0\.\d{1,3}$/);
  assert.notEqual(endpoint.hostname, "10.64.0.6");
  assert.ok(endpoint.origin === origin && endpoint.protocol === "https:" && Number(endpoint.port) >= 1024);
  assert.ok(tlsIdentity.ca && tlsIdentity.cert && tlsIdentity.key);
  assert.match(memberLeafSha256, SHA);
  const { umask } = process;
  assert.ok((umask() & 0o077) === 0o077, "Private proof-only relay socket umask required");
  const server = http.createServer(serve(lifetime, async (path, frame, signal) => {
    assert.deepEqual(frame.scope, scope);
    const result = await jsonRequest(https.request, {
      ...tlsIdentity, path, method: "POST", hostname: endpoint.hostname, port: endpoint.port, signal,
      localAddress: "10.64.0.6", rejectUnauthorized: true, minVersion: "TLSv1.2",
      checkServerIdentity(host, peer) {
        return checkServerIdentity(host, peer) ??
          (fingerprint(peer.raw) === memberLeafSha256 ? undefined : new Error("Original member TLS leaf changed"));
      },
    }, frame, LIMIT);
    assert.equal(result.status, 200);
    return result.body;
  }));
  const close = await listen(server, lifetime, { path: SOCKET, exclusive: true });
  try { fs.chmodSync(SOCKET, 0o700); }
  catch (error) { await close(); throw error; }
  return close;
}

module.exports = { openOriginalWindowsProofOnlyWitness, openProofOnlyWitnessRelay };
