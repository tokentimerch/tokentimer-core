"use strict";

const assert = require("node:assert/strict");
const { X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { installStoreOnlyCertificate } = require("../packages/agent/src/windows-cert-store/store-only");
const {
  buildEnrollmentContainerName, markIssuedContainerAccepted, readIssuedContainerRecord, recordIssuedContainer,
} = require("../packages/agent/src/windows-cert-store");

test("Store recovery persists the original ownership after cooperative cancellation before the receipt", { timeout: 5_000 }, async t => {
  const root = fs.realpathSync.native(os.tmpdir());
  const stateDir = fs.mkdtempSync(path.join(root, "tt-store-receipt-test-"));
  t.after(() => {
    const resolved = fs.realpathSync.native(stateDir);
    assert.equal(path.dirname(resolved), root);
    fs.rmSync(resolved, { recursive: true });
  });
  const containerName = buildEnrollmentContainerName("11111111-1111-4111-8111-111111111111");
  const ownership = { stateDir, containerName, jobId: "fixture-original-job", certificateId: "fixture-certificate" };
  recordIssuedContainer(ownership);
  const original = readIssuedContainerRecord(ownership);
  assert.equal(original.status, "generated");

  const certificatePem = fs.readFileSync(path.join(__dirname, "../packages/agent/src/verify/fixtures/leaf.crt.pem"), "utf8");
  const certificate = new X509Certificate(certificatePem);
  const thumbprint = certificate.fingerprint.replaceAll(":", "");
  const fingerprintSha256 = certificate.fingerprint256.replaceAll(":", "").toLowerCase();
  const complete = { status: "complete", thumbprint, fingerprintSha256 };
  let accepts = 0;
  let verifiedAcceptance = false;
  const cancellation = new AbortController();
  const checkpoint = Promise.withResolvers();
  let receiptWrites = 0;
  const options = {
    stateDir, workDir: stateDir, containerName, certificatePem, certificateValidated: true,
    onBeforeMutation() {},
    onInstallStep(step) { assert.equal(step, "accept"); },
    acquireLockImpl: () => ({ assertHeld() {}, run: fn => fn(new AbortController().signal), release() {} }),
    inspectImpl: async () => accepts === 1 ? complete : { status: "absent" },
    async acceptImpl() {
      assert.equal(++accepts, 1);
      return { ok: true, thumbprint };
    },
  };
  const interrupted = installStoreOnlyCertificate({
    ...options,
    mode: "initial",
    signal: cancellation.signal,
    onAcceptanceVerified(fingerprint) {
      assert.equal(fingerprint, fingerprintSha256);
      verifiedAcceptance = true;
    },
    beforeReceiptWriteImpl(signal) {
      assert.equal(verifiedAcceptance, true);
      assert.equal(signal.aborted, false);
      checkpoint.resolve(signal);
      return new Promise(() => {});
    },
    markReceiptImpl() { receiptWrites++; return false; },
  });
  const checkpointSignal = await Promise.race([checkpoint.promise, interrupted.then(() => assert.fail("checkpoint was not reached"))]);
  assert.deepEqual(readIssuedContainerRecord(ownership), original);
  cancellation.abort();
  const incomplete = await interrupted;
  assert.equal(checkpointSignal.aborted, true);
  assert.equal(receiptWrites, 0);
  assert.equal(incomplete.status, "failed");
  assert.equal(incomplete.retryableInterrupt, true);
  assert.deepEqual(readIssuedContainerRecord(ownership), original);

  const recovered = await installStoreOnlyCertificate({
    ...options, mode: "recovery",
    acceptImpl() { assert.fail("recovery must not accept the leaf again"); },
    markReceiptImpl: markIssuedContainerAccepted,
  });
  assert.equal(recovered.status, "succeeded");
  assert.equal(accepts, 1);
  assert.deepEqual(recovered.storeProof, complete);
  const persisted = readIssuedContainerRecord(ownership);
  assert.ok(Number.isFinite(Date.parse(persisted.acceptedAt)));
  assert.deepEqual(persisted, {
    ...original,
    status: "enrolled_by_agent",
    acceptedThumbprint: thumbprint,
    acceptedStore: "My",
    acceptedAt: persisted.acceptedAt,
  });
});
