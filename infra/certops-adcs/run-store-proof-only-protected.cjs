"use strict";

const assert = require("node:assert/strict");
const { createHash, X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const { request } = require("node:https");
const { createRequire } = require("node:module");
const { checkServerIdentity } = require("node:tls");
const path = require("node:path");
const { runStoreProofOnlyController } = require("./run-store-proof-only-controller.cjs");
const { jsonRequest, openProofOnlyRunnerPorts, ProofOnlyCoverageError } = require("./store-proof-only-runner-ports.cjs");
const { openProofOnlyWitnessRelay } = require("./store-proof-only-witness-transport.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");

const ROLE = "/run/store-proof-only";
const API_HOST = "10.64.0.6";
const CLEANUP_RESERVE_MS = 45000;
const UUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;

function readRoleFile(filename, limit) {
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    assert.ok(stat.isFile() && stat.uid === 0 && stat.nlink === 1 && (stat.mode & 0o777) === 0o600 &&
      stat.size > 0 && stat.size <= limit, "Original bounded proof-only role file required");
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const count = fs.readSync(fd, bytes, offset, bytes.length - offset, null);
      assert.ok(count > 0, "Proof-only role file changed while being read");
      offset += count;
    }
    assert.equal(fs.readSync(fd, Buffer.alloc(1), 0, 1, null), 0, "Proof-only role file changed while being read");
    return bytes;
  } finally {
    fs.closeSync(fd);
  }
}

function requireOwnedPath(filename, test) {
  assert.equal(fs.realpathSync(filename), filename);
  const stat = fs.lstatSync(filename);
  assert.ok(test(stat) && stat.uid === 0 && (stat.mode & 0o777) === 0o700, "Protected proof-only role path required");
}

function openOriginalOperator({ workspaceId, cohortIds, operator, controllerCertificate }) {
  assert.match(workspaceId, UUID);
  assert.ok(cohortIds.every(id => UUID.test(id)) && new Set(cohortIds).size === 2 && cohortIds.length === 2);
  const root = `/api/v1/workspaces/${workspaceId}/certops`;
  const proofRoutes = new Set(cohortIds.map(id => `${root}/enrollments/${id}/recover-installation-proof`));
  const { cookie, csrfToken } = operator;
  assert.ok(typeof cookie === "string" && /^[\x20-\x7e]{1,8192}$/.test(cookie), "Original operator cookie required");
  assert.ok(typeof csrfToken === "string" && /^[\x21-\x7e]{1,1024}$/.test(csrfToken), "Original operator CSRF token required");
  const cert = new X509Certificate(controllerCertificate);
  assert.equal(cert.checkIP(API_HOST), API_HOST);
  return (path, method, body, { signal }) => {
    assert.ok((method === "POST" && proofRoutes.has(path)) || (method === "PUT" && path === `${root}/settings` &&
      body.certOpsPaused === true), "Proof-only operator route is outside the approved workspace");
    return jsonRequest(request, { hostname: API_HOST, port: 443, path, method,
      ca: cert.toString(), rejectUnauthorized: true, checkServerIdentity(host, peer) {
        return checkServerIdentity(host, peer) ??
          (peer.raw?.equals(cert.raw) ? undefined : new Error("Original proof-only controller TLS pin changed"));
      },
      signal: AbortSignal.any([signal, AbortSignal.timeout(8000)]),
      headers: { origin: `https://${API_HOST}`, cookie, "x-csrf-token": csrfToken },
    }, body, 32768);
  };
}

async function main() {
  assert.ok(process.platform === "linux" && process.geteuid() === 0 &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original protected disposable Linux runner required");
  assert.equal(process.argv.length, 2, "Proof-only role takes no command line inputs");
  requireOwnedPath(ROLE, stat => stat.isDirectory());
  requireOwnedPath(ROLE + "/journal", stat => stat.isDirectory());
  for (const name of ["observation", "drainage", "ca"]) {
    requireOwnedPath(`${ROLE}/${name}.sock`, stat => stat.isSocket());
  }
  const read = (file, limit) => readRoleFile(`${ROLE}/${file}`, limit);
  const config = JSON.parse(read("runner.json", 192 * 1024));
  assert.equal(config.schema, "certops-adcs-store-proof-only-protected-runner-v1");
  const { ingress: approvedIngress, campaign, ca, drainage, database, operator, owned, missingIdentity } = config;
  if (!config.witnessRelay) requireOwnedPath(ROLE + "/witness.sock", stat => stat.isSocket());
  assert.ok(approvedIngress.enabled === true, "Original proof-only runner must be explicitly enabled");
  assert.deepEqual(approvedIngress.prepared, campaign.prepared);
  assert.equal(approvedIngress.replay.candidateArchiveSha256, campaign.candidateArchiveSha256);
  const controllerCertificate = read("controller.pem", 16384);
  const manifest = read("controlled-ca.json", 8192);
  const expiry = Date.parse(approvedIngress.prepared.expiresAt);
  const remaining = storeOperationDeadline(expiry) - Date.now();
  assert.ok(remaining > CLEANUP_RESERVE_MS, "Original proof-only lease must leave room for service drainage");
  assert.equal(ca.export.binding.expiresUnixMs, expiry, "Original proof-only CA lease differs");
  assert.equal(ca.export.binding.archiveSha256, campaign.candidateArchiveSha256);
  assert.equal(ca.export.binding.preparationSha256, approvedIngress.prepared.preparationDigest);
  assert.equal(ca.export.campaign.manifestSha256, ca.approvedManifestSha256);
  const stop = new AbortController();
  const cancel = () => stop.abort(new Error("Original proof-only runner cancelled"));
  const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(remaining - CLEANUP_RESERVE_MS)]);
  const lifetime = AbortSignal.timeout(remaining);
  const ingress = { ...approvedIngress, controllerCertificate, signal };
  const ports = openProofOnlyRunnerPorts({ roleDirectory: ROLE, ingress, drainage,
    observationCustodyPublicKey: config.observationCustodyPublicKey, caExport: ca.export,
    lifetime });

  assert.equal(database.name, "tokentimer");
  assert.match(database.user, /^[a-z][a-z0-9_]{0,62}$/);
  assert.ok(typeof database.password === "string" && database.password.length > 0);
  const workspaceId = ingress.replay.workspaceId;
  const operatorRequest = openOriginalOperator({ workspaceId, cohortIds: [owned.enrollmentId, missingIdentity.enrollmentId],
    operator, controllerCertificate });
  const { Pool } = createRequire(path.resolve(__dirname, "../../apps/api/package.json"))("pg");
  const newPool = () => new Pool({ host: "127.0.0.1", port: 5432, database: database.name, user: database.user,
    password: database.password, options: "-c default_transaction_read_only=on", max: 1,
    connectionTimeoutMillis: 3000, statement_timeout: 3000, query_timeout: 5000 });
  const pool = newPool();
  const readOnlyPool = newPool();
  let closeWitnessRelay;
  for (const event of ["SIGTERM", "SIGINT"]) process.on(event, cancel);
  try {
    if (config.witnessRelay) {
      const { origin, memberLeafSha256 } = config.witnessRelay;
      assert.deepEqual(config.witnessRelay, { origin, memberLeafSha256 });
      closeWitnessRelay = await openProofOnlyWitnessRelay({ origin, memberLeafSha256, lifetime,
        tlsIdentity: { ca: read("witness-member-ca.pem", 16384), cert: read("witness-controller.pem", 16384),
          key: read("witness-controller-key.pem", 16384) },
        scope: {
          approvalSha256: createHash("sha256").update(Buffer.from(ingress.approval.receiptBase64, "base64")).digest("hex"),
          preparationSha256: ingress.prepared.preparationDigest, candidateArchiveSha256: ingress.replay.candidateArchiveSha256,
          observationRunId: drainage.trace.observationRunId, captureId: drainage.captureId,
        } });
      requireOwnedPath(ROLE + "/witness.sock", stat => stat.isSocket());
    }
    return await runStoreProofOnlyController({
      ingress, campaign, controlledCa: { approvedManifestSha256: ca.approvedManifestSha256, manifest, signal,
        configDir: ROLE + "/journal", originalCaExport: { ...ca.export, captureOriginal: ports.captureOriginal },
        nativeRetention: ports.caRetention }, fixture: { workspaceId, pool, request: operatorRequest }, readOnlyPool,
      nativeRetention: ports.nativeRetention, withOriginalObserver: ports.withOriginalObserver,
      originalDrainage: ports.originalDrainage, drainOriginal: ports.drainOriginal, owned, missingIdentity,
    });
  } finally {
    for (const event of ["SIGTERM", "SIGINT"]) process.removeListener(event, cancel);
    await Promise.all([pool.end(), readOnlyPool.end(), closeWitnessRelay?.()]);
  }
}

if (require.main === module) {
  main().then(result => process.stdout.write(JSON.stringify(result) + "\n"), error => {
    const coverage = error instanceof ProofOnlyCoverageError ? error :
      (error instanceof AggregateError && error.errors.find(cause => cause instanceof ProofOnlyCoverageError));
    if (coverage) process.stderr.write(JSON.stringify({
      code: coverage.code, rangeReceiptIds: coverage.rangeReceiptIds, hostAdmission: coverage.hostAdmission,
    }) + "\n");
    if (coverage !== error) process.stderr.write("CERTOPS_STORE_PROOF_ONLY_PROTECTED_FAILED\n");
    process.exitCode = 1;
  });
}

module.exports = { main, openOriginalOperator };
