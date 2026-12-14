"use strict";

// Maps the signed IIS acceptance steps onto the owned recovery driver.
// Qualification is recomputed from the recovery snapshots. A cleanup result,
// a forged status, or an administrative flag cannot turn a not-qualified
// journey into a success. The witness binding is an observation, not a flag.

const assert = require("node:assert/strict");
const { iisNativeQualificationStatus } = require("./run-signed-iis-native-bridge.cjs");
const { openIisContinuationPhaseReaders } = require("./open-signed-iis-phase-readers.cjs");

const OWNED = ["prepareBaseline", "startBaseline", "prepareRecovery", "recover", "cleanup"];
const JOURNEY = ["signedInstall", "issue", "readServiceIdentity", "prepareRenewal", "renew",
  "updateConsentedSni", "readRecoveredEndpoint", "cleanup"];

function recoverySnapshots(native) {
  if (native?.recovery?.scope === "signed-iis-recovery-snapshots-v1") return native.recovery;
  if (native?.scope === "signed-iis-recovery-snapshots-v1") return native;
  if (native?.before && native?.after) {
    return { scope: "signed-iis-recovery-snapshots-v1", before: native.before, after: native.after };
  }
  return native;
}

function publishSignedIisAcceptance(native) {
  const cleanupVerified = native?.cleanupVerified === true;
  const qualificationStatus = iisNativeQualificationStatus(recoverySnapshots(native), cleanupVerified);
  return Object.freeze({
    qualificationStatus,
    cleanupVerified,
    administrativeSuccess: qualificationStatus === "qualified",
    status: qualificationStatus,
  });
}

function createSignedIisAcceptanceDriver(port) {
  assert.ok(port && typeof port === "object", "Original owned IIS recovery driver required");
  if (typeof port.signedInstall !== "function") {
    for (const method of OWNED) {
      assert.equal(typeof port[method], "function", "Original owned IIS recovery driver method " + method + " required");
    }
    return port;
  }
  for (const method of JOURNEY) {
    assert.equal(typeof port[method], "function", "Signed IIS acceptance step " + method + " required");
  }
  return {
    async prepareBaseline(ctx) {
      await port.signedInstall(ctx);
      await port.issue(ctx);
    },
    async startBaseline(ctx) {
      const identity = await port.readServiceIdentity(ctx);
      assert.ok(identity && Number.isInteger(identity.hostPid) && identity.hostPid > 0,
        "Signed IIS service identity required");
      return identity;
    },
    async prepareRecovery(ctx) {
      await port.prepareRenewal(ctx);
    },
    async recover(ctx) {
      assert.equal(typeof ctx?.before?.tls?.peerFingerprintSha256, "string", "Original consented IIS leaf required");
      await port.renew(ctx);
      await port.updateConsentedSni(ctx);
      const observed = await port.readRecoveredEndpoint(ctx);
      assert.ok(observed?.original && typeof observed.original === "object", "Recovered IIS service identity required");
      assert.equal(typeof observed.tls?.trustPem, "string", "The recovered IIS leaf must chain to the original CA");
      assert.notEqual(observed.tls.expectedFingerprint, ctx.before.tls.peerFingerprintSha256,
        "consented IIS leaf did not change");
      return observed;
    },
    async cleanup(ctx) {
      const result = await port.cleanup(ctx);
      assert.equal(result?.verified, true, "IIS cleanup was not verified");
      assert.notEqual(result.qualificationStatus, "qualified", "Cleanup cannot grant IIS qualification");
      assert.notEqual(result.status, "passed", "Cleanup cannot grant IIS qualification");
      assert.notEqual(result.administrativeSuccess, true, "Cleanup cannot grant IIS qualification");
      return result;
    },
  };
}

function connectSignedIisAcceptance({ checkpoint, owned }) {
  let next = checkpoint;
  if (checkpoint && typeof checkpoint === "object" && typeof checkpoint.openPhaseReaders !== "function" &&
      typeof checkpoint.startPhaseReader === "function") {
    next = { ...checkpoint, openPhaseReaders: openIisContinuationPhaseReaders(checkpoint) };
  }
  return { checkpoint: next, owned: createSignedIisAcceptanceDriver(owned) };
}

module.exports = { createSignedIisAcceptanceDriver, publishSignedIisAcceptance, connectSignedIisAcceptance };
