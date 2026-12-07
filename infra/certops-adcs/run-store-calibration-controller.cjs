"use strict";

const assert = require("node:assert/strict");
const { createHash, createPrivateKey, createPublicKey, sign } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const { createStoreCalibrationIssuanceCheck, createStoreCalibrationIssuanceSource } = require("./store-calibration-issuance-check.cjs");
const { ADDRESS, PORT, createStoreCalibrationIssuanceHttpsServer } = require("./store-calibration-issuance-https.cjs");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { createStoreCutCustodyHttpsServer } = require("./store-cut-custody-https.cjs");
const { openStoreCalibrationRetainedFiles } = require("./store-calibration-retained-files.cjs");
const { createCngReceiptDiagnostic } = require("./store-cng-receipt-diagnostic.cjs");

const CUSTODY_PORT = 3444;
const hash = raw => createHash("sha256").update(raw).digest("hex");

function readRoleFile(filename, limit) {
  const expected = path.resolve(filename);
  assert.equal(fs.realpathSync(expected), expected, "Original controller role files must be regular paths");
  const stat = fs.lstatSync(expected);
  assert.ok(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= limit && (stat.mode & 0o077) === 0);
  return fs.readFileSync(expected);
}

async function main([filename, ...extra]) {
  assert.equal(extra.length, 0);
  assert.equal(process.platform, "linux");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  assert.ok(path.isAbsolute(filename));
  const config = JSON.parse(readRoleFile(filename, 16384));
  const binding = normalizeBinding(config.binding);
  const diagnostic = createCngReceiptDiagnostic("controller", binding.observationRunId);
  const roleDirectory = path.dirname(filename);
  const nativeBytes = readRoleFile(path.join(roleDirectory, "native-role.json"), 65536);
  assert.equal(hash(nativeBytes), config.nativeRoleSha256);
  const nativeRole = JSON.parse(nativeBytes);
  assert.equal(nativeRole.schema, "certops-adcs-store-native-role-v1");
  assert.deepEqual(nativeRole.binding, binding);
  const { custody, readerPublicKeys, reviewerPublicKey } = nativeRole;
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 8 * 60 * 60 * 1000);
  const privateKey = createPrivateKey(readRoleFile(path.join(roleDirectory, "issuance-ed25519.pem"), 4096));
  assert.equal(privateKey.asymmetricKeyType, "ed25519");
  const issuancePublicKey = createPublicKey(privateKey);
  const spki = issuancePublicKey.export({ format: "der", type: "spki" });
  assert.equal(hash(spki), config.issuanceSignerSpkiSha256);
  const tls = { key: readRoleFile("/etc/ttqualification/api.key", 16384), cert: fs.readFileSync("/etc/ttqualification/api.pem") };
  const custodyKey = createPrivateKey(readRoleFile(path.join(roleDirectory, "custody-ed25519.pem"), 4096));
  assert.equal(custodyKey.asymmetricKeyType, "ed25519");
  assert.equal(hash(createPublicKey(custodyKey).export({ format: "der", type: "spki" })), custody.signerSpkiSha256);
  assert.notEqual(custody.signerSpkiSha256, config.issuanceSignerSpkiSha256);
  const signReadback = bytes => sign(null, bytes, custodyKey);
  const storage = await openStoreCalibrationRetainedFiles({ directory: "/run/store-evidence",
    binding, storeId: custody.signerSpkiSha256, signReadback, diagnostic });
  const { Pool } = createRequire(path.resolve(__dirname, "../../apps/api/package.json"))("pg");
  assert.equal(process.env.DB_HOST, "127.0.0.1");
  assert.equal(process.env.DB_PORT, "5432");
  assert.equal(process.env.DB_NAME, "tokentimer");
  assert.match(process.env.DB_USER, /^[a-z][a-z0-9_]{0,62}$/);
  assert.ok(process.env.DB_PASSWORD);
  const pool = new Pool({ host: process.env.DB_HOST, port: process.env.DB_PORT, database: process.env.DB_NAME,
    user: process.env.DB_USER, password: process.env.DB_PASSWORD, options: "-c default_transaction_read_only=on",
    max: 1, connectionTimeoutMillis: 3000, statement_timeout: 3000 });
  const stop = new AbortController();
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(remaining)]);
  for (const event of ["SIGTERM", "SIGINT"]) process.once(event, () => stop.abort());
  let failed = false;
  const stopAfterFailure = () => {
    failed = true;
    stop.abort();
  };
  process.once("SIGUSR2", stopAfterFailure);
  let retainedDiagnostic;
  const retainControllerDiagnostic = (phase, attempt) => retainedDiagnostic ??=
    storage.retainCngDiagnostic("controller", { ...diagnostic.snapshot(), phase }, attempt);
  let durable;
  try {
    const issuance = { binding, workspaceId: config.workspaceId, databaseSha256: config.databaseSha256 };
    const readEvidence = createStoreCalibrationIssuanceSource({
      ...issuance, readOnlyPool: pool, signEvidence: bytes => sign(null, bytes, privateKey),
    });
    await createStoreCalibrationIssuanceCheck({ ...issuance,
      issuanceSignerSpkiSha256: config.issuanceSignerSpkiSha256,
      issuancePublicKey: issuancePublicKey.export({ format: "pem", type: "spki" }), readEvidence,
    }).beforeInstall({ signal });
    signal.throwIfAborted();
    const server = createStoreCalibrationIssuanceHttpsServer({ tls, nonce: config.nonce, signal, readEvidence });
    durable = createStoreCutCustodyHttpsServer({ binding, signal,
      tlsIdentity: { ...tls, ca: readRoleFile(path.join(roleDirectory, "custody-relay-ca.pem"), 16384) },
      approvedRelayLeafSha256: custody.relayLeafSha256, publicKey: custody.publicKey,
      approvedSignerSha256: custody.signerSpkiSha256, reviewerPublicKey,
      readers: Object.fromEntries(Object.entries(readerPublicKeys).map(([source, key]) => [source, { key }])),
      retainedStore: storage.cuts, calibrationStorage: storage, signReadback, diagnostic, retainControllerDiagnostic });
    signal.addEventListener("abort", () => { server.close(); server.closeAllConnections(); }, { once: true });
    const closed = [once(server, "close"), once(durable.server, "close")];
    for (const pending of closed) void pending.catch(() => {});
    const listening = [once(server, "listening"), once(durable.server, "listening")];
    server.listen(PORT, ADDRESS);
    durable.server.listen(CUSTODY_PORT, ADDRESS);
    await Promise.all(listening);
    process.stdout.write("CERTOPS_STORE_ISSUANCE_SOURCE_READY\n");
    await Promise.race(closed);
  } catch (error) {
    failed = true;
    throw error;
  } finally {
    stop.abort();
    durable?.close();
    process.removeListener("SIGUSR2", stopAfterFailure);
    try {
      if (failed) await retainControllerDiagnostic("unavailable", AbortSignal.timeout(1500));
    } catch { /* A diagnostic must not replace the original failure. */ }
    await pool.end();
  }
}

if (require.main === module) {
  main(process.argv.slice(2)).catch(() => {
    process.stderr.write("CERTOPS_STORE_ISSUANCE_SOURCE_FAILED\n");
    process.exitCode = 1;
  });
}
