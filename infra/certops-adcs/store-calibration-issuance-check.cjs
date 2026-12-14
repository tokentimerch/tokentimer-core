"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");

const SCHEMA = "certops-adcs-store-calibration-issuance-fence-v1";
const DIGEST = /^[a-f0-9]{64}$/;
const GUID = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const REVISION = /^(0|[1-9][0-9]*)$/;
const PHASES = ["pre-install", "before", "after"];
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

const SQL = `
  SELECT current_setting('transaction_read_only')::boolean AS read_only,
    current_database() AS backend_database, inet_server_addr()::text AS backend_address,
    inet_server_port() AS backend_port,
    (EXTRACT(EPOCH FROM pg_postmaster_start_time()) * 1000000)::bigint::text AS backend_started,
    certops_paused, certops_distribution_authorization_revision::text AS revision,
    NOT EXISTS (SELECT 1 FROM certificate_jobs WHERE workspace_id = workspaces.id) AS no_jobs,
    NOT EXISTS (SELECT 1 FROM certificate_enrollments WHERE workspace_id = workspaces.id) AS no_enrollments
  FROM workspaces WHERE id = $1
`;

function storeCalibrationDatabaseSha256(row) {
  const { backend_database: database, backend_address: address, backend_port: port, backend_started: started } = row;
  assert.ok(typeof database === "string" && database.length > 0 && database.length <= 128);
  assert.ok(address === null || typeof address === "string" && address.length > 0 && address.length <= 64);
  assert.ok(port === null || Number.isInteger(port) && port > 0 && port <= 65535);
  assert.match(started, /^[1-9][0-9]*$/);
  return sha256(JSON.stringify({ schema: "certops-adcs-store-calibration-database-v1", database, address, port, started }));
}

// This source is owned by the protected controller role. It uses the reviewed
// original API backend and the separately admitted issuer-fence signing key.
function createStoreCalibrationIssuanceSource({ binding, workspaceId, databaseSha256, readOnlyPool, signEvidence }) {
  binding = normalizeBinding(binding);
  assert.match(workspaceId, GUID);
  assert.match(databaseSha256, DIGEST);
  assert.equal(typeof readOnlyPool.query, "function");
  assert.equal(typeof signEvidence, "function");
  return async function readEvidence(request, { signal }) {
    assert.deepEqual(request, { schema: SCHEMA, binding, workspaceId, databaseSha256,
      phase: request.phase, nonce: request.nonce });
    assert.ok(PHASES.includes(request.phase));
    assert.match(request.nonce, DIGEST);
    assert.ok(Date.now() < binding.expiresUnixMs, "The issuance evidence lease expired");
    const { rows } = await beforeAbort(signal, () => readOnlyPool.query(SQL, [workspaceId]));
    assert.equal(rows.length, 1, "Original calibration workspace required");
    const row = rows[0];
    assert.equal(storeCalibrationDatabaseSha256(row), databaseSha256,
      "The observed PostgreSQL backend differs from the approved controller backend");
    const { read_only: readOnly, certops_paused: paused, no_jobs: noJobs, no_enrollments: noEnrollments, revision } = row;
    assert.match(revision, REVISION);
    for (const value of [readOnly, paused, noJobs, noEnrollments]) assert.equal(typeof value, "boolean");
    const receipt = Buffer.from(JSON.stringify({ ...request, readOnly, paused, noJobs, noEnrollments, revision }));
    const signature = await beforeAbort(signal, () => signEvidence(Buffer.from(receipt), { signal }));
    assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
    assert.ok(Date.now() < binding.expiresUnixMs, "The issuance evidence lease expired");
    return { receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") };
  };
}

function createStoreCalibrationIssuanceCheck({ workspaceId, binding, databaseSha256,
  issuanceSignerSpkiSha256, issuancePublicKey, readEvidence }) {
  binding = normalizeBinding(binding);
  assert.match(workspaceId, GUID);
  assert.match(databaseSha256, DIGEST);
  assert.match(issuanceSignerSpkiSha256, DIGEST);
  assert.equal(typeof readEvidence, "function");
  const key = readReviewKey(issuancePublicKey);
  assert.equal(sha256(key.export({ format: "der", type: "spki" })), issuanceSignerSpkiSha256,
    "The protected controller issuance signing key differs from the admitted key");
  let original;

  async function read(phase, scope, signal) {
    assert.deepEqual(scope, binding);
    assert.ok(Date.now() < binding.expiresUnixMs, "The issuance evidence lease expired");
    const request = Object.freeze({ schema: SCHEMA, binding, workspaceId, databaseSha256,
      phase, nonce: randomBytes(32).toString("hex") });
    const evidence = await beforeAbort(signal, () => readEvidence(request, { signal }));
    assert.ok(Date.now() < binding.expiresUnixMs, "The issuance evidence lease expired");
    const { readOnly, paused, noJobs, noEnrollments, revision, ...echo } =
      readSignedReview({ ...evidence, publicKey: issuancePublicKey });
    assert.deepEqual(echo, request, "Issuance evidence differs from the original challenge");
    assert.equal(readOnly, true, "The calibration database connection must be read-only");
    assert.deepEqual({ paused, noJobs, noEnrollments }, { paused: true, noJobs: true, noEnrollments: true },
      "Calibration requires a paused, empty workspace on the original lab controller");
    assert.match(revision, REVISION);
    if (original === undefined) original = revision;
    assert.equal(revision, original, "The original calibration workspace authorization changed");
    return true;
  }

  return {
    beforeInstall: ({ signal }) => read("pre-install", binding, signal),
    verifyIssuanceDisabled({ phase, binding: scope, signal }) {
      assert.ok(phase === "before" || phase === "after");
      assert.notEqual(original, undefined, "Original pause must be verified before installation");
      return read(phase, scope, signal);
    },
  };
}

module.exports = { createStoreCalibrationIssuanceCheck, createStoreCalibrationIssuanceSource, storeCalibrationDatabaseSha256 };
