"use strict";

const assert = require("node:assert/strict");
const { createHash, createPrivateKey, createPublicKey, sign, X509Certificate } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const { isDeepStrictEqual } = require("node:util");
const { verifyAcmeRetentionAdmission } = require("./store-acme-retention-admission.cjs");
const { createAcmeStoreRetentionHttpsServer } = require("./store-cut-custody-https.cjs");
const { openAcmeStoreRetainedFiles } = require("./store-calibration-retained-files.cjs");

const ROLE = "/run/store-role";

function requireAcmeControllerWorker(preflight, serverLeafSha256) {
  const controller = preflight.prepared.controller;
  assert.ok(controller && preflight.prepared.mediaSource === controller.sourceCommit &&
    /^[a-f0-9]{64}$/.test(controller.apiContainerId) && /^sha256:[a-f0-9]{64}$/.test(controller.apiImageId),
  "Original ACME controller worker must be measured in the approved preparation");
  assert.match(preflight.prepared.controllerTlsCertificateSha256, /^[a-f0-9]{64}$/);
  assert.equal(serverLeafSha256, preflight.prepared.controllerTlsCertificateSha256,
    "Original ACME controller certificate differs from the approved preparation");
  return { apiContainerId: controller.apiContainerId, apiImageId: controller.apiImageId };
}

function readRoleFile(filename, limit, privateFile = true) {
  assert.equal(fs.realpathSync(filename), filename, "Original ACME controller role path required");
  const file = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const info = fs.fstatSync(file);
    assert.ok(info.isFile() && info.uid === 0 && info.nlink === 1 && info.size > 0 && info.size <= limit &&
      (privateFile ? (info.mode & 0o777) === 0o600 : (info.mode & 0o022) === 0),
    "Original bounded ACME controller role file required");
    return fs.readFileSync(file);
  } finally {
    fs.closeSync(file);
  }
}

async function main() {
  assert.equal(process.platform, "linux");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  const admission = JSON.parse(readRoleFile(ROLE + "/acme-admission.json", 98304));
  const approved = verifyAcmeRetentionAdmission(admission);
  requireAcmeControllerWorker(admission.preflight, approved.serverLeafSha256);
  const config = JSON.parse(readRoleFile(ROLE + "/controller.json", 16384));
  assert.ok(isDeepStrictEqual(config.binding, approved.binding), "Original ACME controller role binds another lease");
  const tlsIdentity = { ca: readRoleFile(ROLE + "/custody-relay-ca.pem", 16384),
    cert: readRoleFile("/etc/ttqualification/api.pem", 16384, false), key: readRoleFile("/etc/ttqualification/api.key", 16384) };
  assert.equal(createHash("sha256").update(new X509Certificate(tlsIdentity.ca).raw).digest("hex"), approved.relayLeafSha256,
    "Original ACME member relay trust differs from the ARM readback");
  const custodyKey = createPrivateKey(readRoleFile(ROLE + "/custody-ed25519.pem", 4096));
  assert.equal(custodyKey.asymmetricKeyType, "ed25519");
  assert.ok(createPublicKey(custodyKey).equals(createPublicKey(approved.signerPublicKey)),
    "Original ACME retention signer differs from the ARM readback");
  const signReadback = bytes => sign(null, bytes, custodyKey);
  const retainedStore = await openAcmeStoreRetainedFiles({ directory: "/run/store-evidence",
    binding: approved.binding, storeId: approved.signerSpkiSha256, signReadback });
  const stop = new AbortController();
  for (const event of ["SIGTERM", "SIGINT"]) process.once(event, () => stop.abort());
  const durable = createAcmeStoreRetentionHttpsServer({ admission, signal: stop.signal, tlsIdentity,
    publicKey: approved.signerPublicKey, retainedStore, signReadback });
  try {
    const server = await durable.listen();
    durable.signal.throwIfAborted();
    process.stdout.write("CERTOPS_ACME_RETENTION_SOURCE_READY\n");
    await once(server, "close");
  } finally {
    durable.close();
    stop.abort();
  }
}

if (require.main === module) main().catch(() => {
  process.stderr.write("CERTOPS_ACME_RETENTION_SOURCE_FAILED\n");
  process.exitCode = 1;
});

module.exports = { requireAcmeControllerWorker };
