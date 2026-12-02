"use strict";

const assert = require("node:assert/strict");
const { createHash, createPrivateKey, createPublicKey, sign } = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { createInterface } = require("node:readline");
const { startStoreCaAuditReader } = require("./store-native-reader-process.cjs");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");

const ROLE_ROOT = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\ca";
const SHA = /^[a-f0-9]{64}$/;

function readRoleFile(name, max) {
  const file = path.join(ROLE_ROOT, name);
  const info = fs.lstatSync(file);
  assert.ok(info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= max);
  assert.equal(fs.realpathSync(file).toLowerCase(), file.toLowerCase());
  return fs.readFileSync(file);
}

async function main() {
  assert.equal(process.platform, "win32");
  const config = JSON.parse(readRoleFile("channel.json", 32768));
  const binding = normalizeBinding(config.binding);
  assert.match(config.signerSpkiSha256, SHA);
  const signer = createPrivateKey(readRoleFile("cut-ed25519.pem", 4096));
  assert.equal(signer.asymmetricKeyType, "ed25519");
  const key = createPublicKey(signer);
  assert.equal(createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex"), config.signerSpkiSha256);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 4 * 60 * 60 * 1000);
  const stop = new AbortController();
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(remaining)]);
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  let release;
  try {
    const original = await startStoreCaAuditReader({
      scriptPath: path.join(ROLE_ROOT, "Read-NativeCaContinuousAuditCut.ps1"), scriptSha256: config.readerScriptSha256,
      manifestPath: path.join(ROLE_ROOT, "audit-role.json"), manifestSha256: config.auditRoleManifestSha256,
      auditBinding: config.auditBinding, binding, signal, publicKey: key.export({ type: "spki", format: "pem" }),
      signCut: bytes => sign(null, bytes, signer),
    });
    const { reader } = original;
    release = original.release;
    reader.signal.addEventListener("abort", () => { input.close(); process.stdin.pause(); }, { once: true });
    await reader.ready;
    process.stdout.write(JSON.stringify({ type: "ready", lifetimeId: reader.lifetimeId,
      baselineSha256: reader.baselineSha256, signerSpkiSha256: config.signerSpkiSha256 }) + "\n");
    for await (const line of input) {
      assert.ok(line.length > 0 && line.length < 4096);
      const request = Object.freeze(JSON.parse(line));
      const result = await reader.read(request, { signal });
      assert.equal(reader.verifyEvidence(result.bytes, request, { signal }), true);
      process.stdout.write(JSON.stringify({ type: "cut", challenge: request.challenge,
        evidenceBase64: result.bytes.toString("base64"), review: result.review }) + "\n");
    }
    reader.signal.throwIfAborted();
  } finally {
    input.close();
    process.stdin.pause();
    stop.abort();
    await release?.();
  }
}

if (require.main === module) {
  main().catch(() => {
    process.stderr.write("CERTOPS_STORE_CA_ROLE_FAILED\n");
    process.exitCode = 1;
  });
}
