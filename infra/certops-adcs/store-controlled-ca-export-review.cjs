"use strict";

const assert = require("node:assert/strict");
const { createHash, randomBytes } = require("node:crypto");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");
const { readReviewKey, readSignedReview } = require("./store-native-proof-review.cjs");
const { readStoreControlledCaIssuedCut, validateStoreControlledCaCampaign } = require("./store-controlled-ca-evidence.cjs");

const SCHEMA = "certops-adcs-store-ca-recovery-export-v1";
const HASH = /^[a-f0-9]{64}$/;
const CA_LIFETIME = /^[a-f0-9]{32}$/;
const FILE_TIME = /^[1-9][0-9]{0,18}$/;
const CHALLENGE_MS = 60000;
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const wire = value => Buffer.from(JSON.stringify(value));

function openSession({ binding, campaign, auditBinding, baselineSha256, publicKey, signerSpkiSha256, expected, signal,
  now = Date.now }) {
  binding = normalizeBinding(binding);
  campaign = Object.freeze({ ...campaign });
  auditBinding = Object.freeze({ ...auditBinding });
  expected = Object.freeze({ ...expected });
  validateStoreControlledCaCampaign(campaign, "recover-issued");
  assert.equal(campaign.expiresUnixMs, binding.expiresUnixMs, "Expected the original CA export lease");
  assert.match(auditBinding.lifetimeId, CA_LIFETIME);
  assert.match(auditBinding.creationFileTime, FILE_TIME);
  assert.ok(Number.isInteger(auditBinding.pid) && auditBinding.pid > 0 && auditBinding.pid <= 0xffffffff);
  assert.equal(baselineSha256, sha256(wire({ scope: "controlled-store-calibration-ca-v1", binding, auditBinding })),
    "Expected the original CA audit binding");
  const key = readReviewKey(publicKey);
  assert.equal(sha256(key.export({ type: "spki", format: "der" })), signerSpkiSha256, "Expected the approved CA role key");
  assert.ok(Number.isInteger(expected.requestId) && expected.requestId > 0 && expected.requestId <= 2147483647,
    "Expected the RequestId from the original product checkpoint");
  for (const digest of [expected.csrSha256, expected.spkiSha256, expected.certificateSha256]) assert.match(digest, HASH);
  assert.ok(signal instanceof AbortSignal && typeof now === "function");

  function live() {
    signal.throwIfAborted();
    const current = now();
    assert.ok(Number.isSafeInteger(current) && campaign.notBeforeUnixMs <= current && current < binding.expiresUnixMs,
      "Original CA export lease is inactive");
    return current;
  }

  function claim(bytes, challenge, previous) {
    const current = live();
    assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= (400 << 10), "Bounded CA recovery export required");
    assert.deepEqual(Object.keys(challenge).sort(), ["challenge", "issuedUnixMs", "phase"]);
    const phase = previous ? "after" : "before";
    assert.equal(challenge.phase, phase, "Unexpected CA recovery export phase");
    assert.match(challenge.challenge, HASH);
    assert.ok(Number.isSafeInteger(challenge.issuedUnixMs) && campaign.notBeforeUnixMs <= challenge.issuedUnixMs &&
      challenge.issuedUnixMs <= current && current - challenge.issuedUnixMs <= CHALLENGE_MS, "Expected a fresh CA recovery challenge");
    if (previous) assert.notEqual(challenge.challenge, previous.challenge, "CA recovery challenge was reused");
    const cut = readStoreControlledCaIssuedCut({ raw: bytes, campaign, phase, expected });
    assert.equal(cut.ca.pid, auditBinding.pid, "Original CertSvc PID changed");
    assert.equal(cut.ca.creationFileTime, auditBinding.creationFileTime, "Original CertSvc FILETIME changed");
    assert.ok(challenge.issuedUnixMs <= cut.startedUnixMs && cut.observedUnixMs <= current,
      "CA export was outside its fresh challenge window");
    if (previous) {
      assert.ok(previous.observedUnixMs <= challenge.issuedUnixMs, "CA recovery export order changed");
      assert.equal(cut.audit.afterRecordId, previous.throughRecordId, "CA export lost its original Security cursor");
      assert.equal(cut.audit.logCreatedFileTime, previous.logCreatedFileTime, "CA Security log identity changed");
    }
    return {
      schema: SCHEMA, source: "ca", binding, lifetimeId: auditBinding.lifetimeId, baselineSha256,
      manifestSha256: campaign.manifestSha256, caVmId: campaign.caVmId, caCertificateSha256: campaign.caCertificateSha256,
      phase, challenge: challenge.challenge, issuedUnixMs: challenge.issuedUnixMs,
      startedUnixMs: cut.startedUnixMs, observedUnixMs: cut.observedUnixMs,
      caPid: auditBinding.pid, caCreationFileTime: auditBinding.creationFileTime,
      requestId: expected.requestId, contentSha256: sha256(bytes),
      logCreatedFileTime: cut.audit.logCreatedFileTime, throughRecordId: cut.audit.throughRecordId,
      previousExportSha256: previous?.contentSha256 ?? null,
    };
  }

  function verifyEnvelope(envelope, expectedClaim) {
    assert.deepEqual(Object.keys(envelope).sort(), ["receiptBase64", "signatureBase64"]);
    const verified = readSignedReview({ ...envelope, publicKey });
    assert.ok(envelope.receiptBase64 === wire(expectedClaim).toString("base64") &&
      wire(verified).equals(wire(expectedClaim)), "The signed CA receipt differs from this recovery export");
  }

  live();
  return { claim, live, verifyEnvelope };
}

// The owning CA role supplies its existing signer and the raw output of the
// original CertView process after authenticating the requesting checkpoint.
function openStoreCaRecoveryExportSigner({ signCut, ...options }) {
  assert.equal(typeof signCut, "function");
  const { claim, live, verifyEnvelope } = openSession(options);
  let previous, busy = false, closed = false;
  return Object.freeze({
    async sign({ bytes, challenge }) {
      assert.ok(!busy && !closed, "The original CA export signer is unavailable");
      busy = true;
      try {
        const candidate = claim(bytes, challenge, previous);
        const receipt = wire(candidate);
        const signature = await beforeAbort(options.signal, () => signCut(Buffer.from(receipt), { signal: options.signal }));
        assert.ok(Buffer.isBuffer(signature) && signature.length === 64);
        const envelope = Object.freeze({ receiptBase64: receipt.toString("base64"), signatureBase64: signature.toString("base64") });
        verifyEnvelope(envelope, candidate);
        assert.ok(live() - candidate.issuedUnixMs <= CHALLENGE_MS, "CA recovery challenge expired while signing");
        previous = candidate;
        closed = candidate.phase === "after";
        return envelope;
      } catch (error) {
        closed = true;
        throw error;
      } finally {
        busy = false;
      }
    },
  });
}

function openStoreCaRecoveryExportVerifier(options) {
  const { claim, live, verifyEnvelope } = openSession(options);
  let pending, previous, closed = false;
  return Object.freeze({
    nextChallenge() {
      assert.ok(!pending && !closed, "Expected one outstanding CA recovery challenge");
      pending = Object.freeze({ phase: previous ? "after" : "before", challenge: randomBytes(32).toString("hex"), issuedUnixMs: live() });
      return pending;
    },
    verify({ bytes, envelope }) {
      assert.ok(pending && !closed, "Expected an outstanding CA recovery challenge");
      try {
        const candidate = claim(bytes, pending, previous);
        verifyEnvelope(envelope, candidate);
        previous = candidate;
        closed = candidate.phase === "after";
        return Object.freeze(candidate);
      } catch (error) {
        closed = true;
        throw error;
      } finally {
        pending = undefined;
      }
    },
  });
}

module.exports = { openStoreCaRecoveryExportSigner, openStoreCaRecoveryExportVerifier };
