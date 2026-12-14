"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const { measureRegularFile } = require("../../scripts/certops-adcs-store-media-preflight");
const { readAcmeStoreMemberHandoff } = require("../../scripts/certops-acme-store-member-intake.cjs");
const { holdStoreLocalSystemProcess } = require("./store-calibration-collector-runtime.cjs");
const { probeAcmeStorePrivateRetention, retainAcmeStorePebbleStartup } = require("./store-acme-receiver-private-readback.cjs");

const CA = "pebble.exe";
const CHALLENGE = "pebble-challtestsrv.exe";
// Entry read from the stock bootstrap's pinned PowerShell 7.6.9 archive.
const PWSH_SHA = "2a6769a3330dc1084d0154bfde7d164ab750ca7f700f313f9d417c1be78b2233";
const NODE_SHA = "86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6";

// The owning LocalSystem entry point must hold the checked stage using the
// stock file guard before this call and until the two children have exited.
async function prepareAcmePebbleStartup({ stage, handoffBytes, handoffSha256, assertProgramsHeld,
  reviewed, privateRetention, signal }) {
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original disposable Windows ACME member required");
  assert.equal(typeof assertProgramsHeld, "function", "Original native Pebble image guards required");
  signal.throwIfAborted();
  assert.match(stage, /^C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-[a-f0-9]{32}\\acme-media$/);
  const { plan } = readAcmeStoreMemberHandoff(handoffBytes, handoffSha256);
  assert.deepEqual(plan.entries, reviewed.request.entries, "Original sealed ACME inventory differs from the approved request");
  for (const key of ["memberVmId", "preparationSha256", "expiresAt"]) {
    assert.equal(plan.receiver[key], reviewed.receiver[key], "Pebble startup belongs to another ACME receiver");
  }
  assert.equal(plan.receiver.receiverRunId, reviewed.approval.runId);
  assert.equal(plan.receiver.receiverAttempt, reviewed.approval.attempt);
  const remaining = Date.parse(plan.receiver.expiresAt) - Date.now();
  assert.ok(remaining > 0, "Original ACME lease expired");
  const lease = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
  const paths = Object.freeze({ [CA]: path.join(stage, CA), [CHALLENGE]: path.join(stage, CHALLENGE) });
  const privateRunDirectory = path.dirname(stage);
  const pwshPath = path.join(privateRunDirectory, "pwsh", "pwsh.exe");
  const nodePath = path.join(privateRunDirectory, "tools", "node-v24.22.3-win-x64", "node.exe");
  assert.equal(process.execPath.toLowerCase(), nodePath.toLowerCase(), "Original stock ACME Node must own the Pebble runtime");
  const guarded = Object.freeze({ ...paths, "pwsh.exe": pwshPath, "node.exe": nodePath });
  function assertHeld() {
    lease.throwIfAborted();
    assertProgramsHeld(guarded);
  }
  assertHeld();
  for (const [name, image] of Object.entries(paths)) {
    assert.equal(measureRegularFile(image, plan.limits[name]).sha256, plan.entries[name], "Original Pebble image bytes differ");
  }
  assert.equal(measureRegularFile(pwshPath, 1 << 20).sha256, PWSH_SHA, "Original stock PowerShell image differs");
  assert.equal(reviewed.request.runtime.node.executableSha256, NODE_SHA, "Original stock ACME Node pin differs");
  assert.equal(measureRegularFile(nodePath, 256 << 20).sha256, NODE_SHA, "Original stock ACME Node image differs");
  assertHeld();
  await probeAcmeStorePrivateRetention({ ...privateRetention, reviewed, signal: lease });
  assertHeld();

  return Object.freeze({
    caImage: paths[CA], challengeImage: paths[CHALLENGE], privateRunDirectory,
    expiresUnixMs: Date.parse(plan.receiver.expiresAt), signal: lease, assertHeld,
    async hold({ caPid, challengePid, childLifetime }) {
      assert.notEqual(caPid, challengePid, "Two original Pebble processes required");
      const scope = AbortSignal.any([lease, childLifetime]);
      const ca = await holdStoreLocalSystemProcess({ pid: caPid, image: paths[CA], signal: scope,
        assertProgramsHeld: assertHeld, pwshPath });
      let challenge;
      try {
        challenge = await holdStoreLocalSystemProcess({ pid: challengePid, image: paths[CHALLENGE], signal: scope,
          assertProgramsHeld: assertHeld, pwshPath });
      } catch (error) {
        try { await ca.release(); }
        catch (releaseError) { throw new AggregateError([error, releaseError], "Pebble process guard setup and release failed"); }
        throw error;
      }
      const active = AbortSignal.any([scope, ca.signal, challenge.signal]);
      return Object.freeze({
        signal: active,
        async verifyBeforeCallback() {
          active.throwIfAborted();
          const [originalCa, originalChallenge] = await Promise.all([ca.confirm(), challenge.confirm()]);
          const receipt = await retainAcmeStorePebbleStartup({ ...privateRetention, reviewed, signal: active,
            manifestSha256: plan.manifestSha256, ca: { ...originalCa, imageSha256: plan.entries[CA] },
            challenge: { ...originalChallenge, imageSha256: plan.entries[CHALLENGE] } });
          assertHeld();
          active.throwIfAborted();
          return receipt;
        },
        async release() {
          const settled = await Promise.allSettled([ca.release(), challenge.release()]);
          const failures = settled.filter(result => result.status === "rejected").map(result => result.reason);
          if (failures.length) throw new AggregateError(failures, "Pebble process handle release failed");
        },
      });
    },
  });
}

module.exports = { prepareAcmePebbleStartup, PWSH_SHA };
