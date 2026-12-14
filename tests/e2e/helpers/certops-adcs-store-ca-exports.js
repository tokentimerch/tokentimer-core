"use strict";

// Offline comparison of two retained CA exports. The protected operator must
// obtain the original CertView exports and independently bind them to the CA.
const assert = require("node:assert/strict");
const { createHash, createPublicKey, KeyObject, randomBytes, verify, X509Certificate } = require("node:crypto");
const path = require("node:path");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { spawnSync } = require("node:child_process");
const SHA = /^[a-f0-9]{64}$/;
const ID = /^[1-9][0-9]{0,9}$/;
const MAX_NATIVE_EXPORT = 400 * 1024;
const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const json = value => Buffer.from(JSON.stringify(value));

function readRetentionPublicKey(publicKey) {
  const key = publicKey instanceof KeyObject ? publicKey : createPublicKey(publicKey);
  assert.ok(key.type === "public" && key.asymmetricKeyType === "ed25519");
  return key;
}

function verifyRetainedNativeBytes(readback, { storeId, publicKey }) {
  const { bytes, signature, receiptId, nonce } = readback;
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_NATIVE_EXPORT);
  assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
  for (const value of [receiptId, nonce, storeId]) assert.match(value, SHA);
  const key = readRetentionPublicKey(publicKey);
  assert.ok(verify(null, json({ receiptId, storeId, nonce, contentSha256: sha(bytes) }), key, signature), "Invalid retained export readback");
}

function parseExport(bytes) {
  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  assert.deepEqual(Object.keys(parsed).sort(), ["caConfig", "observedAt", "rowCount", "rows", "scope", "targetCommonNameSha256"]);
  assert.equal(parsed.scope, "isolated-ca-request-export-v1");
  assert.equal(parsed.caConfig, "tt-ca.lab.certops.test\\TTQualificationRoot");
  assert.ok(Number.isFinite(Date.parse(parsed.observedAt)));
  assert.match(parsed.targetCommonNameSha256, SHA);
  assert.ok(Array.isArray(parsed.rows) && parsed.rows.length <= 2048 && parsed.rowCount === parsed.rows.length);
  const ids = new Set();
  for (const row of parsed.rows) {
    assert.deepEqual(Object.keys(row).sort(), ["certificateSha256", "commonNameSha256", "csrSha256", "disposition", "requestId", "requesterSha256"]);
    assert.ok(Number.isSafeInteger(row.requestId) && row.requestId > 0 && row.requestId <= 2147483647 && !ids.has(row.requestId));
    ids.add(row.requestId);
    assert.ok(Number.isInteger(row.disposition));
    for (const k of ["commonNameSha256", "csrSha256", "requesterSha256"]) assert.match(row[k], SHA);
    if (row.certificateSha256 !== null) assert.match(row.certificateSha256, SHA);
    if (row.disposition === 20) assert.match(row.certificateSha256 || "", SHA);
  }
  return parsed;
}

function readRetainedExport(readback, authority) {
  verifyRetainedNativeBytes(readback, authority);
  return parseExport(readback.bytes);
}

async function retainCaExportBytes({ bytes, retention, storeId, publicKey, signal }) {
  assert.ok(signal instanceof AbortSignal);
  assert.match(storeId, SHA);
  signal.throwIfAborted();
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= MAX_NATIVE_EXPORT,
    "CA export exceeds the native retention bound");
  const key = readRetentionPublicKey(publicKey);
  const original = Buffer.from(bytes);
  const contentSha256 = sha(bytes);
  const written = await retention.writeAndFlush({ bytes, contentSha256, signal });
  assert.deepEqual(written, { receiptId: written.receiptId, contentSha256, storeId, flushCompleted: true });
  assert.match(written.receiptId, SHA);
  signal.throwIfAborted();
  const nonce = randomBytes(32).toString("hex");
  const reopened = await retention.readBack({ receiptId: written.receiptId, nonce, maxBytes: MAX_NATIVE_EXPORT, signal });
  signal.throwIfAborted();
  assert.ok(Buffer.isBuffer(reopened.bytes) && reopened.bytes.equals(original), "Original export readback changed");
  const readback = { bytes: Buffer.from(reopened.bytes), signature: reopened.signature, receiptId: written.receiptId, nonce };
  verifyRetainedNativeBytes(readback, { storeId, publicKey: key });
  return readback;
}

async function captureRetainedCaExport({ dnsName, retention, storeId, publicKey, signal, execFileImpl = promisify(execFile) }) {
  assert.match(dnsName, /^certops-adcs-[a-f0-9]{16,32}-store\.example\.test$/);
  assert.ok(signal instanceof AbortSignal);
  assert.match(storeId, SHA);
  signal.throwIfAborted();
  const script = path.resolve(__dirname, "../../../infra/certops-adcs/owned-ca-request-export.ps1");
  const result = await execFileImpl("powershell.exe", ["-NoProfile", "-NonInteractive", "-File", script,
    "-CommonName", dnsName], { windowsHide: true, timeout: 60000, maxBuffer: MAX_NATIVE_EXPORT, signal });
  signal.throwIfAborted();
  assert.equal(typeof result.stdout, "string");
  const readback = await retainCaExportBytes({ bytes: Buffer.from(result.stdout, "utf8"), retention, storeId, publicKey, signal });
  const exported = parseExport(readback.bytes);
  assert.equal(exported.targetCommonNameSha256, sha(Buffer.from(dnsName)));
  return readback;
}

function verifyCaRecoveryExports({ before, after, retention, expected, csrDer, certificateDer, caCertificateDer, keySpkiDer, opensslPath }) {
  const old = readRetainedExport(before, retention), current = readRetainedExport(after, retention);
  assert.notEqual(before.receiptId, after.receiptId, "Different original CA observations required");
  assert.ok(Date.parse(old.observedAt) < Date.parse(current.observedAt), "CA exports must be ordered");
  assert.match(expected.dnsName, /^certops-adcs-[a-f0-9]{16,32}-store\.example\.test$/);
  assert.match(String(expected.requestId), ID);
  assert.match(expected.caCertificateSha256, SHA);
  const targetName = sha(Buffer.from(expected.dnsName));
  assert.equal(old.targetCommonNameSha256, targetName);
  assert.equal(current.targetCommonNameSha256, targetName);
  const previous = new Map(old.rows.map(row => [row.requestId, row]));
  assert.equal(current.rows.length, previous.size, "A CA request is missing or was added");
  for (const row of current.rows) assert.deepEqual(row, previous.get(row.requestId), "CA request population changed");
  for (const bytes of [csrDer, certificateDer, caCertificateDer, keySpkiDer]) assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 65536);
  const requestHash = sha(csrDer), certificateHash = sha(certificateDer);
  const target = current.rows.filter(row => row.requestId === Number(expected.requestId));
  assert.equal(target.length, 1, "Original CA RequestId absent");
  assert.equal(target[0].commonNameSha256, targetName);
  assert.equal(target[0].requesterSha256, sha(Buffer.from("ttqual\\tt-agent$")));
  assert.equal(target[0].disposition, 20);
  assert.equal(target[0].csrSha256, requestHash);
  assert.equal(target[0].certificateSha256, certificateHash);
  assert.equal(current.rows.filter(row => row.commonNameSha256 === targetName).length, 1, "Duplicate subject request");
  assert.equal(current.rows.filter(row => row.csrSha256 === requestHash).length, 1, "Duplicate CSR request");
  assert.equal(current.rows.filter(row => row.certificateSha256 === certificateHash).length, 1, "Duplicate issued certificate");
  assert.equal(sha(caCertificateDer), expected.caCertificateSha256, "CA certificate identity changed");
  const ca = new X509Certificate(caCertificateDer), leaf = new X509Certificate(certificateDer);
  assert.ok(leaf.checkIssued(ca) && leaf.verify(ca.publicKey), "Leaf is not signed by the pinned CA");
  assert.equal(typeof opensslPath, "string");
  assert.ok(opensslPath.length > 0);
  const command = spawnSync(opensslPath, ["req", "-inform", "DER", "-noout", "-verify", "-pubkey"],
    { input: csrDer, encoding: "utf8", windowsHide: true, timeout: 30000, maxBuffer: 65536 });
  assert.equal(command.status, 0, "Original CSR signature verification failed");
  const csrKey = createPublicKey(command.stdout).export({ format: "der", type: "spki" });
  const key = createPublicKey({ key: keySpkiDer, format: "der", type: "spki" }).export({ format: "der", type: "spki" });
  assert.ok(csrKey.equals(key) && leaf.publicKey.export({ format: "der", type: "spki" }).equals(key), "CSR, certificate and retained key differ");
  return { requestId: String(expected.requestId), csrSha256: requestHash, certificateSha256: certificateHash,
    caCertificateSha256: expected.caCertificateSha256, spkiSha256: sha(key), beforeSha256: sha(before.bytes), afterSha256: sha(after.bytes) };
}
module.exports = { captureRetainedCaExport, readRetainedExport, retainCaExportBytes, verifyCaRecoveryExports,
  verifyRetainedNativeBytes };
