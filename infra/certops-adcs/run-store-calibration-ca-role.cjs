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
const PRODUCT_SCOPE = "certops-adcs-store-ca-product-export-port-v1";

function readRoleFile(name, max) {
  const file = path.join(ROLE_ROOT, name);
  const info = fs.lstatSync(file);
  assert.ok(info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= max);
  assert.equal(fs.realpathSync(file).toLowerCase(), file.toLowerCase());
  return fs.readFileSync(file);
}

// The protected CA endpoint holds the staged channel and entrypoint. Product
// identity belongs to that approved local channel. Remote calls carry only a
// challenge for an already selected attempt, never a CertView selector.
async function openStoreCaRoleWire({ config, reader, binding, signCut, signal, openProduct }) {
  let productCommand;
  if (Object.hasOwn(config, "productRecovery")) {
    const { productRecovery: product } = config;
    const scenario = product.scenario ?? "recover-issued";
    assert.ok(scenario === "recover-issued" || scenario === "approve-pending", "Unknown original CA product scenario");
    assert.deepEqual(Object.keys(product).sort(), ["campaign", "expected", "manifestSha256",
      ...(Object.hasOwn(product, "scenario") ? ["scenario"] : []), "scope", "snapshotSha256"]);
    assert.equal(product.scope, PRODUCT_SCOPE);
    assert.equal(product.manifestSha256, product.campaign.manifestSha256);
    assert.deepEqual(Object.keys(product.campaign).sort(), [
      "caCertificateSha256", "caVmId", "expiresUnixMs", "manifestSha256", "notBeforeUnixMs", "subject",
    ]);
    assert.deepEqual(Object.keys(product.expected).sort(), [
      ...(scenario === "recover-issued" || Object.hasOwn(product.expected, "certificateSha256") ? ["certificateSha256"] : []),
      "csrSha256", "requestId", "spkiSha256",
    ]);
    const open = openProduct ?? require("./store-controlled-ca-recovery-port.cjs").openOriginalCaProductExportCommand;
    productCommand = await open({ binding, reader, signal, signCut,
      auditBinding: config.auditBinding, baselineSha256: reader.baselineSha256,
      publicKey: reader.key, signerSpkiSha256: config.signerSpkiSha256,
      campaign: product.campaign, expected: product.expected, snapshotSha256: product.snapshotSha256, scenario,
    });
  }
  return async function respond(line) {
    signal.throwIfAborted();
    assert.ok(typeof line === "string" && line.length > 0 && line.length < 45000);
    const request = Object.freeze(JSON.parse(line));
    if (request.type === "attest-window") {
      assert.equal(typeof reader.attestOperationWindow, "function", "Original CA operation window attestation is unavailable");
      const envelope = await reader.attestOperationWindow(request.request, { signal });
      return JSON.stringify({ type: "attest-window", envelope });
    }
    assert.ok(line.length < 4096);
    if (request.scope === PRODUCT_SCOPE) {
      assert.equal(typeof productCommand, "function", "Original CA product export was not admitted");
      return productCommand(line);
    }
    const result = await reader.read(request, { signal });
    assert.equal(reader.verifyEvidence(result.bytes, request, { signal }), true);
    return JSON.stringify({ type: "cut", challenge: request.challenge,
      evidenceBase64: result.bytes.toString("base64"), review: result.review });
  };
}

async function main() {
  assert.equal(process.platform, "win32");
  const config = JSON.parse(readRoleFile("channel.json", 32768));
  const binding = normalizeBinding(config.binding);
  assert.match(config.signerSpkiSha256, SHA);
  const signer = createPrivateKey(readRoleFile("cut-ed25519.pem", 4096));
  assert.equal(signer.asymmetricKeyType, "ed25519");
  const key = createPublicKey(signer);
  const signCut = bytes => sign(null, bytes, signer);
  assert.equal(createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex"), config.signerSpkiSha256);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000);
  const stop = new AbortController();
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(remaining)]);
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity });
  let release;
  try {
    const original = await startStoreCaAuditReader({
      scriptPath: path.join(ROLE_ROOT, "Read-NativeCaContinuousAuditCut.ps1"), scriptSha256: config.readerScriptSha256,
      manifestPath: path.join(ROLE_ROOT, "audit-role.json"), manifestSha256: config.auditRoleManifestSha256,
      auditBinding: config.auditBinding, binding, signal, publicKey: key.export({ type: "spki", format: "pem" }),
      signCut,
    });
    const { reader } = original;
    release = original.release;
    reader.signal.addEventListener("abort", () => { input.close(); process.stdin.pause(); }, { once: true });
    await reader.ready;
    const respond = await openStoreCaRoleWire({ config, reader, binding, signCut, signal });
    process.stdout.write(JSON.stringify({ type: "ready", lifetimeId: reader.lifetimeId,
      baselineSha256: reader.baselineSha256, signerSpkiSha256: config.signerSpkiSha256 }) + "\n");
    for await (const line of input) {
      process.stdout.write(await respond(line) + "\n");
    }
    reader.signal.throwIfAborted();
  } finally {
    input.close();
    process.stdin.pause();
    stop.abort();
    await release?.();
  }
}

module.exports = { openStoreCaRoleWire };

if (require.main === module) {
  main().catch(() => {
    process.stderr.write("CERTOPS_STORE_CA_ROLE_FAILED\n");
    process.exitCode = 1;
  });
}
