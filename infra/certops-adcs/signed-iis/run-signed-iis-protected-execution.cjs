"use strict";

const assert = require("node:assert/strict");
const { runSignedIisContinuation } = require("./prepare-signed-iis-continuation.cjs");
const { iisNativeQualificationStatus } = require("./run-signed-iis-native-bridge.cjs");
const { IIS_OBSERVER_ARTIFACT_ID } = require("./verify-signed-iis-observer-collector.cjs");
const provenance = require("./iis-provenance.json");

const SHA = /^[a-f0-9]{64}$/;
const RUN = /^[a-f0-9]{32}$/;
const collector = provenance.pinnedIisCollector;

// Names the signed collector the continuation already measures. This does not
// admit that collector and it does not replace a hash the pin does not carry.
const requiredIisExecutionMedia = Object.freeze({
  artifactId: IIS_OBSERVER_ARTIFACT_ID,
  runId: collector.runId,
  mediaSource: collector.mediaSource,
  archiveSha256: collector.archiveSha256,
  binarySha256: collector.binarySha256,
  publisherLeafSha256: collector.publisherLeafSha256,
  publisherIssuerSha256: collector.publisherIssuerSha256,
  productPublisherLeafSha256: collector.productPublisherLeafSha256,
  productPublisherIssuerSha256: collector.productPublisherIssuerSha256,
  nativeAdmission: false,
});

function same(left, right) {
  try {
    assert.deepEqual(left, right);
    return true;
  } catch {
    return false;
  }
}

function served(snapshot) {
  const binding = snapshot?.binding;
  const tls = snapshot?.tls;
  const certificate = tls?.peerFingerprintSha256;
  const application = tls?.applicationSha256;
  return {
    certificate: typeof certificate === "string" && SHA.test(certificate) ? certificate : "",
    application: typeof application === "string" && SHA.test(application) ? application : "",
    served: tls?.ownedIisContent === true,
    selector: typeof binding?.selector === "string" ? binding.selector : "",
    servername: typeof tls?.verifiedServername === "string" ? tls.verifiedServername : "",
    thumbprint: typeof binding?.iisThumbprint === "string" ? binding.iisThumbprint.toLowerCase() : "",
    siteBindingCount: binding?.siteBindingCount,
    countAtPort: binding?.countAtPort,
  };
}

// Issuance is the first served binding. Renewal is the later served binding.
// A second site or port binding is unconsented. The witness must stay put.
function observationsQualify(joined) {
  if (joined?.scope !== "signed-iis-recovery-snapshots-v1") return false;
  const issued = served(joined.before);
  const renewed = served(joined.after);
  const witness = served(joined.before?.control);
  if (!issued.served || !renewed.served || !witness.served) return false;
  if (!issued.certificate || !renewed.certificate || issued.certificate === renewed.certificate) return false;
  if (!issued.application || issued.application !== renewed.application) return false;
  if (!issued.selector || issued.selector !== renewed.selector || !issued.selector.endsWith(":" + issued.servername)) return false;
  if (!issued.thumbprint || issued.thumbprint === renewed.thumbprint) return false;
  if (issued.siteBindingCount !== 1 || renewed.siteBindingCount !== 1) return false;
  if (issued.countAtPort !== 1 || renewed.countAtPort !== 1) return false;
  if (witness.siteBindingCount !== 1 || witness.countAtPort !== 1) return false;
  if (!witness.certificate || !witness.selector || witness.selector === issued.selector) return false;
  if (witness.certificate === issued.certificate) return false;
  if (!same(joined.after?.control, joined.before?.control)) return false;
  return true;
}

function phasesRan(native) {
  const before = native?.collector?.before?.observationRunId;
  const after = native?.collector?.after?.observationRunId;
  return RUN.test(before ?? "") && RUN.test(after ?? "") && before !== after;
}

function refusedVerdict() {
  return Object.freeze({
    scope: "signed-iis-tls-verdict-v1",
    qualificationStatus: "not-qualified",
    administrativeSuccess: false,
    issuance: false,
    renewal: false,
    servedCertificate: false,
    applicationResponse: false,
    consentedBindingUpdated: false,
    witnessBindingUnchanged: false,
  });
}

function signedIisTlsVerdict(continuation) {
  assert.equal(continuation?.scope, "signed-iis-protected-continuation-v1", "Original IIS continuation required");
  const native = continuation.nativeBridge;
  const joined = native?.recovery?.scope === "signed-iis-recovery-snapshots-v1" ? native.recovery : null;
  const observed = iisNativeQualificationStatus(joined, native?.cleanupVerified === true);
  const qualified = observed === "qualified" && continuation.qualificationStatus === "qualified" &&
    continuation.status === "qualified" && continuation.administrativeSuccess === true &&
    phasesRan(native) && observationsQualify(joined);
  if (!qualified) return refusedVerdict();
  const issued = served(joined.before);
  const renewed = served(joined.after);
  return Object.freeze({
    scope: "signed-iis-tls-verdict-v1",
    qualificationStatus: "qualified",
    administrativeSuccess: true,
    issuance: true,
    renewal: true,
    servedCertificate: true,
    applicationResponse: true,
    consentedBindingUpdated: true,
    witnessBindingUnchanged: true,
    issuanceCertificateSha256: issued.certificate,
    renewalCertificateSha256: renewed.certificate,
    applicationSha256: issued.application,
    consentedBinding: renewed.selector,
    witnessBinding: served(joined.before.control).selector,
  });
}

function publishSignedIisExecution(continuation) {
  const verdict = signedIisTlsVerdict(continuation);
  assert.equal(verdict.qualificationStatus, continuation.qualificationStatus,
    "IIS execution can only emit the continuation verdict");
  return Object.freeze({
    scope: "signed-iis-protected-execution-v1",
    requiredMedia: requiredIisExecutionMedia,
    qualificationStatus: verdict.qualificationStatus,
    administrativeSuccess: verdict.administrativeSuccess,
    verdict,
  });
}

async function runSignedIisProtectedExecution(inputs) {
  return publishSignedIisExecution(await runSignedIisContinuation(inputs));
}

module.exports = {
  requiredIisExecutionMedia,
  signedIisTlsVerdict,
  publishSignedIisExecution,
  runSignedIisProtectedExecution,
  runSignedIisContinuation,
};
