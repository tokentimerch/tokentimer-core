"use strict";

const assert = require("node:assert/strict");
const { createHash, createPrivateKey, createPublicKey, sign } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { createRequire } = require("node:module");
const { createStoreCalibrationIssuanceSource } = require("./store-calibration-issuance-check.cjs");
const { ADDRESS, PORT, createStoreCalibrationIssuanceHttpsServer } = require("./store-calibration-issuance-https.cjs");
const { normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");

function readRoleFile(filename, limit) {
  const expected = path.resolve(filename);
  assert.equal(fs.realpathSync(expected), expected, "Original controller role files must be regular paths");
  const stat = fs.lstatSync(expected);
  assert.ok(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= limit && (stat.mode & 0o077) === 0);
  return fs.readFileSync(expected);
}

async function main([filename]) {
  assert.equal(process.platform, "linux");
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  assert.ok(path.isAbsolute(filename));
  const config = JSON.parse(readRoleFile(filename, 16384));
  const binding = normalizeBinding(config.binding);
  const remaining = binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0 && remaining <= 4 * 60 * 60 * 1000);
  const privateKey = createPrivateKey(readRoleFile(path.join(path.dirname(filename), "issuance-ed25519.pem"), 4096));
  assert.equal(privateKey.asymmetricKeyType, "ed25519");
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  assert.equal(createHash("sha256").update(spki).digest("hex"), config.issuanceSignerSpkiSha256);
  const tls = { key: readRoleFile("/etc/ttqualification/api.key", 16384), cert: fs.readFileSync("/etc/ttqualification/api.pem") };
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
  try {
    const readEvidence = createStoreCalibrationIssuanceSource({ binding, workspaceId: config.workspaceId,
      databaseSha256: config.databaseSha256, readOnlyPool: pool, signEvidence: bytes => sign(null, bytes, privateKey) });
    const server = createStoreCalibrationIssuanceHttpsServer({ tls, nonce: config.nonce, signal, readEvidence });
    const closed = once(server, "close");
    void closed.catch(() => {});
    signal.addEventListener("abort", () => { server.close(); server.closeAllConnections(); }, { once: true });
    server.listen(PORT, ADDRESS);
    await once(server, "listening");
    process.stdout.write("CERTOPS_STORE_ISSUANCE_SOURCE_READY\n");
    await closed;
  } finally { await pool.end(); }
}

if (require.main === module) {
  main(process.argv.slice(2)).catch(() => {
    process.stderr.write("CERTOPS_STORE_ISSUANCE_SOURCE_FAILED\n");
    process.exitCode = 1;
  });
}
