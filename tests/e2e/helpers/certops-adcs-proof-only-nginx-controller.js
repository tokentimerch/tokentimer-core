"use strict";

const assert = require("node:assert/strict");
const { createHash, randomUUID, X509Certificate } = require("node:crypto");
const { execFile } = require("node:child_process");
const { constants, promises: fs } = require("node:fs");
const https = require("node:https");
const path = require("node:path");
const { checkServerIdentity } = require("node:tls");
const { setTimeout: delay } = require("node:timers/promises");
const { promisify } = require("node:util");
const { readSignedReview } = require("../../../infra/certops-adcs/store-native-proof-review.cjs");
const { beforeAbort } = require("../../../infra/certops-adcs/store-collector-checkpoint-relay.cjs");

const CONFIG = "/etc/nginx/conf.d/ttqualification.conf";
const CERTIFICATE = "/etc/ttqualification/api.pem";
const LOCK = "/run/ttqualification-proof-only-ingress";
const IP = "10.64.0.6";
const ORIGIN = "https://" + IP;
const MARKER = "x-tokentimer-proof-only-ingress";
const ROUTES = ["/api/v1/certops/agent/jobs/claim", "/api/v1/certops/agent/jobs/results"];
const SHA = /^[a-f0-9]{64}$/;
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const execute = promisify(execFile);

function route(path, destination, approvalSha256, acmeMemberAddress) {
  return [
    "  location = " + path + " {",
    "    add_header X-TokenTimer-Proof-Only-Ingress " + approvalSha256 + " always;",
    "    if ($request_method != POST) { return 405; }",
    "    if ($request_uri != " + path + ") { return 400; }",
    ...(acmeMemberAddress ? [
      "    if ($remote_addr != " + acmeMemberAddress + ") { return 403; }",
      "    if ($http_host != " + IP + ") { return 400; }",
      "    proxy_set_header X-TokenTimer-Acme-Ingress " + approvalSha256 + ";",
      "    proxy_next_upstream off;",
    ] : []),
    "    proxy_pass " + destination + ";",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Forwarded-Proto https;",
    "    proxy_http_version 1.1;",
    "    proxy_buffering off;",
    "  }",
  ].join("\n");
}

function requirePort(port) {
  assert.ok(Number.isInteger(port) && port >= 1024 && port <= 65535 && port !== 4000, "A dedicated loopback port is required");
}

function renderProofOnlyIngress(stock, { gatewayPort, upstreamPort, approvalSha256, acmeMemberAddress }) {
  assert.match(approvalSha256, SHA);
  requirePort(gatewayPort);
  requirePort(upstreamPort);
  assert.notEqual(gatewayPort, upstreamPort);
  if (acmeMemberAddress !== undefined) {
    assert.match(acmeMemberAddress, /^10\.64\.0\.(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/);
    assert.notEqual(acmeMemberAddress, IP);
  }
  assert.ok(Buffer.isBuffer(stock) && stock.length > 0 && stock.length <= 16384);
  const text = new TextDecoder("utf-8", { fatal: true }).decode(stock);
  const marker = "  location / {\n";
  const identity = "  ssl_certificate /etc/ttqualification/api.pem;\n" +
    "  ssl_certificate_key /etc/ttqualification/api.key;\n";
  assert.ok(text.startsWith("server {\n  listen " + IP + ":443 ssl;\n" + identity), "Stock controller TLS ingress changed");
  assert.equal(text.split(marker).length, 2, "Stock controller routing changed");
  assert.ok(text.includes(marker + "    proxy_pass http://127.0.0.1:4000;\n"));
  assert.equal(text.includes("/api/v1/certops/agent/jobs/"), false, "A proof-only route is already present");
  assert.equal((text.match(/^server \{$/gm) ?? []).length, 1);
  const destination = "http://127.0.0.1:" + gatewayPort;
  const scoped = ROUTES.map(item => route(item, destination, approvalSha256, acmeMemberAddress)).join("\n");
  const privateListener = [
    "",
    "server {",
    "  listen 127.0.0.1:" + upstreamPort + " ssl;",
    identity.trimEnd(),
    route(ROUTES[0], "http://127.0.0.1:4000", approvalSha256),
    route(ROUTES[1], "http://127.0.0.1:4000", approvalSha256),
    "  location / { return 404; }",
    "}",
    "",
  ].join("\n");
  return Buffer.from(text.replace(marker, () => scoped + "\n" + marker) + privateListener);
}

async function readRootFile(filename) {
  const parent = path.dirname(filename);
  assert.equal(await fs.realpath(parent), parent, "Original controller directory changed");
  const directory = await fs.lstat(parent);
  assert.ok(directory.isDirectory() && directory.uid === 0 && (directory.mode & 0o022) === 0);
  const file = await fs.open(filename, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    assert.ok(stat.isFile() && stat.uid === 0 && stat.nlink === 1 && stat.size > 0 &&
      stat.size <= 64 * 1024 && (stat.mode & 0o022) === 0, "Untrusted original controller file");
    const bytes = await file.readFile();
    assert.equal(bytes.length, stat.size);
    const current = await fs.lstat(filename);
    assert.equal(current.ino, stat.ino);
    assert.equal(current.dev, stat.dev);
    return { bytes, mode: stat.mode & 0o777, gid: stat.gid };
  } finally { await file.close(); }
}

async function replaceOwnedConfig(before, after, signal) {
  signal.throwIfAborted();
  const original = await readRootFile(CONFIG);
  assert.ok(original.bytes.equals(before), "Controller config changed before atomic replacement");
  const temporary = path.join(path.dirname(CONFIG), ".ttqualification-proof-" + randomUUID() + ".tmp");
  const file = await fs.open(temporary, "wx", 0o600);
  try {
    try {
      await file.writeFile(after);
      await file.chown(0, original.gid);
      await file.chmod(original.mode);
      await file.sync();
    } finally { await file.close(); }
    signal.throwIfAborted();
    const stillOriginal = await readRootFile(CONFIG);
    assert.ok(stillOriginal.bytes.equals(before) && stillOriginal.mode === original.mode &&
      stillOriginal.gid === original.gid, "Controller config changed during staging");
    await fs.rename(temporary, CONFIG);
    const staged = await readRootFile(CONFIG);
    assert.ok(staged.bytes.equals(after) && staged.mode === original.mode && staged.gid === original.gid);
  } finally {
    await fs.unlink(temporary).catch(error => { if (error.code !== "ENOENT") throw error; });
  }
}

function tlsProbe({ port, route, expectedCert, signal }) {
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const request = https.request({
      hostname: port === 443 ? IP : "127.0.0.1", port, path: route, method: "GET",
      agent: false, ca: expectedCert.toString(), rejectUnauthorized: true,
      signal: AbortSignal.any([signal, AbortSignal.timeout(1_500)]),
      checkServerIdentity(_hostname, peer) {
        return checkServerIdentity(IP, peer) ||
          (!peer.raw?.equals(expectedCert.raw) ? new Error("Original controller TLS pin changed") : undefined);
      },
    }, response => {
      response.resume();
      response.once("end", () => resolve({ status: response.statusCode, marker: response.headers[MARKER] }));
      response.once("error", reject);
    });
    request.once("error", reject);
    request.end();
  });
}

function verifyProofOnlyQuiescence(proof, { nativePublicKey, approvalSha256, preparation, replay, nonce, acmeMemberAddress }) {
  assert.match(nonce, SHA);
  const quiesced = readSignedReview({ receiptBase64: proof?.receiptBase64,
    signatureBase64: proof?.signatureBase64, publicKey: nativePublicKey });
  assert.deepEqual(quiesced, {
    schema: acmeMemberAddress ? "certops-acme-store-ingress-quiescence-v1" : "certops-adcs-store-proof-only-ingress-quiescence-v1",
    approvalSha256, nonce,
    workspaceId: replay.workspaceId, memberVmId: preparation.memberVmId,
    claimFenceVerified: true, originalServiceAndDescendantsDrained: true,
    outstandingProtectedOperations: 0, claimFenceSha256: quiesced.claimFenceSha256,
    processDrainageSha256: quiesced.processDrainageSha256,
    ...(Object.hasOwn(quiesced, "processDrainageReceiptId") &&
      { processDrainageReceiptId: quiesced.processDrainageReceiptId }),
  }, "Proof-only ingress cannot be restored until the original claim fence and service drainage are verified");
  assert.match(quiesced.claimFenceSha256, SHA);
  assert.match(quiesced.processDrainageSha256, SHA);
  assert.notEqual(quiesced.claimFenceSha256, quiesced.processDrainageSha256);
  if (Object.hasOwn(quiesced, "processDrainageReceiptId")) assert.match(quiesced.processDrainageReceiptId, SHA);
  return quiesced;
}

function requireAuthorizedOperation(signal, deadline, restoring) {
  signal.throwIfAborted();
  if (!restoring) assert.ok(Date.now() < deadline, "Original controller ingress lease expired");
}

// These transaction operations are supplied by the restricted original
// controller role. The native binding below uses only the stock nginx file.
function openConfigurationTransaction({ approved, approvalSha256, deadline, expectedCert,
  stock, operations, quiesceOriginal, nativePublicKey, originalDrainage, verifyClaimFence }) {
  assert.equal(approved.apiOrigin, ORIGIN);
  assert.match(approvalSha256, SHA);
  assert.equal(hash(stock), approved.stockConfigurationSha256);
  assert.equal(hash(expectedCert.raw), approved.controllerTlsCertificateSha256);
  assert.equal(expectedCert.checkIP(IP), IP);
  assert.equal(typeof quiesceOriginal, "function", "Original signed claim fence and drainage reader required");
  assert.equal(typeof originalDrainage?.readQuiesced, "function", "Independent original drainage readback required");
  assert.ok(approved.originalDrainage, "The ingress approval must bind the original drainage");
  assert.deepEqual(originalDrainage.approvalBinding, approved.originalDrainage,
    "Original drainage does not match the approved ingress");
  if (approved.claimFence) assert.equal(typeof verifyClaimFence, "function", "Committed admission fence readback required");
  let expected = stock, active, wrote = false, quiesced = false, restored = false;
  const probe = (port, route, signal) => operations.probe({ port, route, expectedCert, signal });
  async function read(signal) {
    signal.throwIfAborted();
    const current = await operations.read();
    signal.throwIfAborted();
    assert.ok(current.equals(stock) || (active && current.equals(active)), "Foreign controller ingress config");
    return current;
  }
  return {
    read,
    async replace(before, after, signal, { gatewayPort } = {}) {
      const isRestoring = active && before.equals(active) && after.equals(stock);
      requireAuthorizedOperation(signal, deadline, isRestoring);
      assert.ok((!wrote && before.equals(stock) && !after.equals(stock)) || (isRestoring && quiesced),
        "Invalid controller config transition or missing original quiescence");
      assert.ok(before.equals(expected) || (isRestoring && (await read(signal)).equals(before)),
        "Controller config transition does not match the original transaction");
      if (!isRestoring) {
        assert.ok(after.equals(renderProofOnlyIngress(stock, { gatewayPort, acmeMemberAddress: approved.acmeMemberAddress,
          upstreamPort: approved.upstreamPort, approvalSha256 })), "Controller replacement differs from the approved route");
        active = after;
      } else if (approved.claimFence) {
        await verifyClaimFence(signal);
      }
      wrote = true;
      await operations.replace(before, after, signal);
      expected = after;
    },
    async validateAndReload(signal) {
      requireAuthorizedOperation(signal, deadline, expected.equals(stock));
      const current = await read(signal);
      assert.ok(current.equals(expected));
      await operations.test(signal);
      assert.ok((await read(signal)).equals(current), "Controller config changed after nginx validation");
      await operations.reload(signal);
    },
    async verifyActive({ apiOrigin, controllerTlsCertificateSha256, configurationSha256, upstreamPort }, signal) {
      requireAuthorizedOperation(signal, deadline, false);
      assert.equal(apiOrigin, ORIGIN);
      assert.equal(controllerTlsCertificateSha256, approved.controllerTlsCertificateSha256);
      assert.equal(upstreamPort, approved.upstreamPort);
      assert.ok(expected === active && hash(await read(signal)) === configurationSha256);
      assert.deepEqual(await probe(443, "/health", signal), { status: 200, marker: undefined });
      for (const route of ROUTES) {
        for (const port of [443, upstreamPort]) {
          assert.deepEqual(await probe(port, route, signal), { status: 405, marker: approvalSha256 },
            "Reloaded controller did not expose the exact protected route and TLS pin");
        }
      }
    },
    async quiesce({ approvalSha256: requested, prepared, replay, nonce }, signal) {
      signal.throwIfAborted();
      assert.equal(requested, approvalSha256);
      assert.equal(prepared.memberVmId, approved.memberVmId);
      assert.equal(prepared.preparationDigest, approved.preparationSha256);
      assert.deepEqual(replay, approved.replay);
      quiesced = false;
      const proof = await beforeAbort(signal, () => quiesceOriginal({ approvalSha256, prepared, replay, nonce }, signal));
      const quiescence = verifyProofOnlyQuiescence(proof, { nativePublicKey, approvalSha256, preparation: prepared, replay, nonce,
        acmeMemberAddress: approved.acmeMemberAddress });
      assert.match(quiescence.processDrainageReceiptId, SHA, "Original drainage custody handle required");
      await beforeAbort(signal, () => originalDrainage.readQuiesced(quiescence, replay.candidateArchiveSha256, signal));
      if (approved.claimFence) await verifyClaimFence(signal);
      signal.throwIfAborted();
      quiesced = true;
    },
    async verifyStock({ apiOrigin, controllerTlsCertificateSha256, configurationSha256 }, signal) {
      assert.equal(apiOrigin, ORIGIN);
      assert.equal(controllerTlsCertificateSha256, approved.controllerTlsCertificateSha256);
      assert.equal(configurationSha256, approved.stockConfigurationSha256);
      assert.ok(expected.equals(stock) && (await read(signal)).equals(stock));
      assert.deepEqual(await probe(443, "/health", signal), { status: 200, marker: undefined });
      for (const route of ROUTES) {
        assert.equal((await probe(443, route, signal)).marker, undefined, "Protected route still served by original ingress");
      }
      for (;;) {
        signal.throwIfAborted();
        try { await probe(approved.upstreamPort, "/", signal); }
        catch (error) { if (error.code === "ECONNREFUSED") break; throw error; }
        await delay(100, undefined, { signal });
      }
      if (approved.claimFence) await verifyClaimFence(signal);
      restored = true;
    },
    async close() {
      // A failed native fence or readback keeps the exclusive marker and
      // backup for owned recovery. The caller still closes the gateway.
      if (!wrote || restored) await operations.release();
    },
  };
}

async function openOriginalProofOnlyNginx({ approved, approvalSha256, deadline,
  controllerCertificate, quiesceOriginal, nativePublicKey, originalDrainage, verifyClaimFence, signal }) {
  assert.equal(process.platform, "linux");
  assert.equal(process.geteuid(), 0, "Original nginx owner is required");
  assert.ok(process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Disposable controller required");
  assert.ok(approved.claimFence, "The original controller requires the approved workspace admission fence");
  assert.equal(typeof quiesceOriginal, "function", "Original signed claim fence and drainage reader required");
  requireAuthorizedOperation(signal, deadline, false);
  const cert = new X509Certificate(controllerCertificate);
  assert.equal(hash(cert.raw), approved.controllerTlsCertificateSha256);
  assert.equal(cert.checkIP(IP), IP);
  async function verifyCertificateFile() {
    const nativeCertificate = new X509Certificate((await readRootFile(CERTIFICATE)).bytes);
    assert.ok(cert.raw.equals(nativeCertificate.raw), "The original controller TLS file changed");
  }
  await verifyCertificateFile();
  const lockParent = await fs.lstat(path.dirname(LOCK));
  assert.ok(lockParent.isDirectory() && lockParent.uid === 0 && (lockParent.mode & 0o022) === 0);
  assert.equal(await fs.realpath(path.dirname(LOCK)), path.dirname(LOCK));
  await fs.mkdir(LOCK, { mode: 0o700 });
  const backup = path.join(LOCK, "stock.conf");
  async function release() {
    await fs.unlink(backup).catch(error => { if (error.code !== "ENOENT") throw error; });
    await fs.rmdir(LOCK);
  }
  try {
    const { bytes: stock } = await readRootFile(CONFIG);
    assert.equal(hash(stock), approved.stockConfigurationSha256);
    const status = await tlsProbe({ port: 443, route: "/health", expectedCert: cert, signal });
    assert.deepEqual(status, { status: 200, marker: undefined });
    for (const route of ROUTES) {
      assert.equal((await tlsProbe({ port: 443, route, expectedCert: cert, signal })).marker, undefined);
    }
    await assert.rejects(tlsProbe({ port: approved.upstreamPort, route: "/", expectedCert: cert, signal }),
      error => error.code === "ECONNREFUSED", "The protected loopback port is already bound");
    await fs.writeFile(backup, stock, { flag: "wx", mode: 0o600 });
    return openConfigurationTransaction({ approved, approvalSha256, deadline, expectedCert: cert, stock,
      quiesceOriginal, nativePublicKey, originalDrainage, verifyClaimFence,
      operations: {
        async read() { return (await readRootFile(CONFIG)).bytes; },
        replace: replaceOwnedConfig,
        async test(signal) {
          await verifyCertificateFile();
          await execute("/usr/sbin/nginx", ["-t", "-q"], { signal, timeout: 8_000 });
        },
        async reload(signal) {
          await verifyCertificateFile();
          await execute("/usr/bin/systemctl", ["reload", "nginx"], { signal, timeout: 8_000 });
        },
        probe: tlsProbe,
        release,
      } });
  } catch (error) {
    await release();
    throw error;
  }
}

module.exports = { openOriginalProofOnlyNginx, openConfigurationTransaction, renderProofOnlyIngress, requirePort, verifyProofOnlyQuiescence };
