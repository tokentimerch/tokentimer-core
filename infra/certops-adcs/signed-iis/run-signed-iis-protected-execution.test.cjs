"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const { runSignedIisContinuation } = require("./prepare-signed-iis-continuation.cjs");
const {
  publishSignedIisExecution, requiredIisExecutionMedia, runSignedIisProtectedExecution, signedIisTlsVerdict,
} = require("./run-signed-iis-protected-execution.cjs");
const provenance = require("./iis-provenance.json");

const digest = value => value.repeat(64);

function qualifiedContinuation() {
  const binding = (selector, thumb) => ({ countAtPort: 1, siteBindingCount: 1, selector, sslFlags: 1,
    store: "My", iisThumbprint: thumb, httpSysThumbprint: thumb });
  const tls = (fingerprint, name, applicationSha256 = digest("9")) => ({ peerFingerprintSha256: fingerprint,
    ownedIisContent: true, applicationSha256, verifiedServername: name });
  const consented = "certops-adcs-aaaaaaaaaa-rsa2048.example.test";
  const witness = "certops-adcs-bbbbbbbbbb-rsa2048.example.test";
  const snap = (fingerprint, thumb) => ({ scope: "windows-iis-admitted-media-readback-v1", hostPid: 31, workerPid: 32,
    hostFileTime: "0000000000000010", workerFileTime: "0000000000000011", packageSha256: digest("a"),
    binding: binding("*:41443:" + consented, thumb), tls: tls(fingerprint, consented),
    control: { binding: binding("*:42443:" + witness, "B".repeat(40)), tls: tls(digest("2"), witness, digest("8")) } });
  const before = snap(digest("1"), "A".repeat(40));
  const after = snap(digest("3"), "C".repeat(40));
  after.control = structuredClone(before.control);
  const recovery = { scope: "signed-iis-recovery-snapshots-v1", before, after };
  return {
    scope: "signed-iis-protected-continuation-v1",
    qualificationStatus: "qualified",
    status: "qualified",
    administrativeSuccess: true,
    nativeBridge: {
      scope: "signed-iis-protected-native-bridge-v1",
      cleanupVerified: true,
      qualificationStatus: "qualified",
      recovery,
      collector: {
        before: { observationRunId: "a".repeat(32) },
        after: { observationRunId: "b".repeat(32) },
      },
    },
  };
}

function honestRefusal(mutate) {
  const continuation = qualifiedContinuation();
  mutate(continuation.nativeBridge.recovery);
  continuation.qualificationStatus = "not-qualified";
  continuation.status = "not-qualified";
  continuation.administrativeSuccess = false;
  continuation.nativeBridge.qualificationStatus = "not-qualified";
  return continuation;
}

test("the protected execution entry follows the signed collector and the original continuation", () => {
  assert.equal(require("./run-signed-iis-protected-execution.cjs").runSignedIisContinuation, runSignedIisContinuation);
  assert.equal(requiredIisExecutionMedia.artifactId, "16207152403");
  assert.notEqual(requiredIisExecutionMedia.artifactId, "15844306767");
  assert.equal(requiredIisExecutionMedia.nativeAdmission, false);
  assert.equal(requiredIisExecutionMedia.mediaSource, provenance.pinnedIisCollector.mediaSource);
  assert.equal(requiredIisExecutionMedia.archiveSha256, provenance.pinnedIisCollector.archiveSha256);
  assert.equal(requiredIisExecutionMedia.binarySha256, provenance.pinnedIisCollector.binarySha256);
  assert.equal(requiredIisExecutionMedia.binarySha256, "06c50022f4a332bb919ba4e0805a90430aa0b0df80f2ad29a271c0d5f0fda723");
  assert.equal(requiredIisExecutionMedia.publisherLeafSha256, provenance.pinnedIisCollector.publisherLeafSha256);
  assert.equal(requiredIisExecutionMedia.productPublisherLeafSha256, provenance.pinnedIisCollector.productPublisherLeafSha256);
  assert.notEqual(requiredIisExecutionMedia.publisherLeafSha256, requiredIisExecutionMedia.productPublisherLeafSha256);
  const source = fs.readFileSync(require.resolve("./run-signed-iis-protected-execution.cjs"), "utf8");
  const bridge = fs.readFileSync(require.resolve("./run-signed-iis-native-bridge.cjs"), "utf8");
  assert.match(source, /require\("\.\/prepare-signed-iis-continuation\.cjs"\)/);
  assert.match(source, /runSignedIisContinuation\(inputs\)/);
  assert.doesNotMatch(source, /function runSignedIisContinuation/);
  assert.match(bridge, new RegExp("MEDIA_SOURCE = \"" + requiredIisExecutionMedia.mediaSource + "\""));
  assert.match(fs.readFileSync(require.resolve("./verify-signed-iis-observer-collector.cjs"), "utf8"), /nativeAdmission: false/);
});

test("issuance and renewal emit the served certificate, application, consented binding, and witness", () => {
  const continuation = qualifiedContinuation();
  const verdict = signedIisTlsVerdict(continuation);
  const published = publishSignedIisExecution(continuation);
  assert.equal(published.scope, "signed-iis-protected-execution-v1");
  assert.equal(published.requiredMedia, requiredIisExecutionMedia);
  assert.equal(published.qualificationStatus, "qualified");
  assert.equal(published.administrativeSuccess, true);
  assert.deepEqual(published.verdict, verdict);
  assert.equal(verdict.issuance, true);
  assert.equal(verdict.renewal, true);
  assert.equal(verdict.servedCertificate, true);
  assert.equal(verdict.applicationResponse, true);
  assert.equal(verdict.consentedBindingUpdated, true);
  assert.equal(verdict.witnessBindingUnchanged, true);
  assert.equal(verdict.issuanceCertificateSha256, digest("1"));
  assert.equal(verdict.renewalCertificateSha256, digest("3"));
  assert.notEqual(verdict.issuanceCertificateSha256, verdict.renewalCertificateSha256);
  assert.equal(verdict.applicationSha256, digest("9"));
  assert.equal(verdict.consentedBinding, continuation.nativeBridge.recovery.before.binding.selector);
  assert.equal(verdict.consentedBinding, continuation.nativeBridge.recovery.after.binding.selector);
  assert.notEqual(continuation.nativeBridge.recovery.before.binding.iisThumbprint,
    continuation.nativeBridge.recovery.after.binding.iisThumbprint);
  assert.equal(verdict.witnessBinding, continuation.nativeBridge.recovery.before.control.binding.selector);
  assert.deepEqual(continuation.nativeBridge.recovery.after.control, continuation.nativeBridge.recovery.before.control);
});

test("a missing served certificate stays not-qualified", () => {
  const forged = qualifiedContinuation();
  delete forged.nativeBridge.recovery.after.tls.peerFingerprintSha256;
  const denied = signedIisTlsVerdict(forged);
  assert.equal(denied.qualificationStatus, "not-qualified");
  assert.equal(denied.servedCertificate, false);
  assert.equal(denied.administrativeSuccess, false);
  const published = publishSignedIisExecution(honestRefusal(joined => {
    delete joined.after.tls.peerFingerprintSha256;
  }));
  assert.equal(published.qualificationStatus, "not-qualified");
  assert.equal(published.administrativeSuccess, false);
  assert.equal(published.verdict.issuance, false);
  assert.equal(published.verdict.renewal, false);
});

test("a changed witness binding stays not-qualified", () => {
  const forged = qualifiedContinuation();
  const witness = forged.nativeBridge.recovery.after.control;
  witness.tls = { ...witness.tls, peerFingerprintSha256: digest("4") };
  const denied = signedIisTlsVerdict(forged);
  assert.equal(denied.qualificationStatus, "not-qualified");
  assert.equal(denied.witnessBindingUnchanged, false);
  const published = publishSignedIisExecution(honestRefusal(joined => {
    joined.after.control.tls = { ...joined.after.control.tls, peerFingerprintSha256: digest("4") };
  }));
  assert.equal(published.qualificationStatus, "not-qualified");
  assert.equal(published.administrativeSuccess, false);
});

test("a second unconsented binding stays not-qualified", () => {
  const forged = qualifiedContinuation();
  forged.nativeBridge.recovery.after.binding.siteBindingCount = 2;
  const denied = signedIisTlsVerdict(forged);
  assert.equal(denied.qualificationStatus, "not-qualified");
  assert.equal(denied.consentedBindingUpdated, false);
  assert.equal(denied.administrativeSuccess, false);
  const published = publishSignedIisExecution(honestRefusal(joined => {
    joined.after.binding.siteBindingCount = 2;
    joined.after.binding.countAtPort = 2;
  }));
  assert.equal(published.qualificationStatus, "not-qualified");
  assert.equal(published.verdict.servedCertificate, false);
});

test("the protected entry refuses to run without the original disposable member", async () => {
  const previous = process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
  delete process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
  try {
    await assert.rejects(runSignedIisProtectedExecution({ signal: AbortSignal.abort() }),
      /Original protected disposable Windows member required/);
  } finally {
    if (previous === undefined) delete process.env.CERTOPS_ADCS_DISPOSABLE_LAB;
    else process.env.CERTOPS_ADCS_DISPOSABLE_LAB = previous;
  }
});
