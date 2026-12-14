"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const path = require("node:path");
const { withPebble } = require("../../scripts/certops-real-acme");
const { measureRegularFile } = require("../../scripts/certops-adcs-store-media-preflight");
const { verifyAcmeStoreWindowsReadback } = require("../../scripts/certops-acme-store-media-intake.cjs");
const { readAcmeStoreMemberHandoff } = require("../../scripts/certops-acme-store-member-intake.cjs");
const { PWSH_SHA } = require("./store-acme-pebble-startup.cjs");
const { beforeAbort, readStoreCollectorFrames } = require("./store-collector-checkpoint-relay.cjs");
const { observeAcmeCampaignTermination } = require("./store-acme-termination-contract.cjs");
const { preserveAcmeContinuationOutcome } = require("./store-acme-outcome.cjs");
const { readOriginalMemberRetention, openOriginalMemberRetention } = require("./store-acme-retention-arm-readback.cjs");
const { buildAcmeStoreReceiverManifest } = require("./store-acme-receiver-request.cjs");
const { verifyAcmeStorePebbleStartupPrivateReadback } = require("./store-acme-receiver-private-readback.cjs");
const { createAcmeNativeHeldCheckpoint } = require("./store-acme-held-checkpoint.cjs");

const HASH = /^[a-f0-9]{64}$/;
const RUN = /^C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-[a-f0-9]{32}$/;

function readAcmeStagedPebblePlan({ handoffBytes, handoffSha256, admission, now = Date.now() }) {
  const { approved, reviewed } = readOriginalMemberRetention(admission, now);
  const { plan, data, input } = readAcmeStoreMemberHandoff(handoffBytes, handoffSha256, now);
  const { binding } = approved;
  const originalMember = "/subscriptions/" + binding.subscriptionId + "/resourceGroups/" + binding.resourceGroup +
    "/providers/Microsoft.Compute/virtualMachines/windows-agent";
  assert.equal(plan.memberResourceId, originalMember, "ACME stager belongs to another Windows member");
  assert.deepEqual(data.custody, reviewed.request.custody, "ACME stager belongs to another media custody");
  assert.equal(data.publisherProfileEku, reviewed.request.publisherProfileEku, "ACME stager belongs to another publisher profile");
  const manifest = buildAcmeStoreReceiverManifest(reviewed.request, {
    runId: binding.receiverRunId, attempt: binding.receiverAttempt, recipientSha256: plan.receiver.recipientSha256,
  }, now);
  assert.deepEqual(plan.receiver, manifest.expectedReceiver, "ACME stager belongs to another receiver or lease");
  assert.equal(plan.manifestSha256, manifest.manifestSha256, "ACME stager differs from the original approved inventory");
  return { plan, binding, input, publisherProfileEku: data.publisherProfileEku,
    node: reviewed.request.runtime.node, python: reviewed.request.runtime.python };
}

function verifyHeldAcmeStagedReadback(proof, { plan, binding }) {
  assert.match(proof?.publisherLeafSha256, HASH);
  assert.deepEqual(proof, {
    scope: "acme-store-member-staged-readback-v1", memberVmId: binding.memberVmId,
    preparationSha256: binding.preparationSha256, receiverRunId: binding.receiverRunId, receiverAttempt: binding.receiverAttempt,
    manifestSha256: plan.manifestSha256, ciphertextSha256: plan.ciphertextSha256,
    toolsReceiptSha256: plan.entries["pebble-build-receipt.json"], packageSha256: binding.archiveSha256,
    launcherSha256: plan.entries["tokentimer-agent-launcher.exe"], publisherLeafSha256: proof.publisherLeafSha256,
    qualificationPassed: false,
  }, "Held ACME stage readback differs from the exact member, lease or incoming media");
}

function bindHeldAcmeInstalledReadback(installed, held) {
  assert.equal(installed.scope, "acme-store-signed-installed-readback");
  for (const key of ["packageSha256", "launcherSha256", "publisherLeafSha256"]) {
    assert.match(held[key], HASH);
    assert.equal(installed[key], held[key], "Installed ACME readback differs from held " + key);
  }
  return { ...installed, memberVmId: held.memberVmId, archiveSha256: held.packageSha256 };
}

async function holdStage({ pwsh, stage, handoffPath, handoffSha256, ciphertext, nodePath, pythonPath, join, signal }) {
  const child = spawn(pwsh, ["-NoProfile", "-NonInteractive", "-File",
    path.join(__dirname, "stage-acme-store-private-member.ps1"), "-HandoffPath", handoffPath,
    "-ApprovedHandoffSha256", handoffSha256, "-CiphertextPath", ciphertext,
    "-NodePath", nodePath, "-NodeSha256", join.node.executableSha256,
    "-PythonPath", pythonPath, "-PythonSha256", join.python.executableSha256, "-HoldForRuntime"],
  { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
  const terminal = new AbortController();
  const { promise: ready, resolve: publish } = Promise.withResolvers();
  const { promise: closed, resolve: onClose } = Promise.withResolvers();
  let proof, releasing;
  const loss = () => { if (!releasing) terminal.abort(new Error("Original ACME native stage custody ended or was refused")); };
  child.once("error", loss);
  child.once("exit", loss);
  child.once("close", (code, signal) => onClose({ code, signal }));
  for (const stream of [child.stdin, child.stdout, child.stderr]) stream.on("error", loss);
  child.stderr.on("data", loss);
  void (async () => {
    for await (const frame of readStoreCollectorFrames(child.stdout)) {
      assert.equal(proof, undefined, "Unexpected second ACME staged readback");
      verifyHeldAcmeStagedReadback(frame, join);
      proof = frame;
      publish();
    }
    loss();
  })().catch(loss);

  const lifetime = AbortSignal.any([signal, terminal.signal]);
  const paths = { "pebble.exe": path.join(stage, "pebble.exe"), "pebble-challtestsrv.exe": path.join(stage, "pebble-challtestsrv.exe"),
    "pwsh.exe": pwsh, "node.exe": nodePath };
  function assertProgramsHeld(requested) {
    lifetime.throwIfAborted();
    assert.ok(Date.now() < join.binding.expiresUnixMs, "Original ACME stage custody lease expired");
    assert.deepEqual(requested, paths, "The original Windows stage guard must hold the exact Pebble runtime paths");
    assert.ok(proof && !releasing && child.exitCode === null && child.signalCode === null,
      "The original Windows stage handles must still be held");
  }
  const waitForClose = () => beforeAbort(AbortSignal.timeout(10000), () => closed);
  function release() {
    releasing ??= Promise.resolve().then(async () => {
      child.stdin.end();
      try {
        assert.deepEqual(await waitForClose(), { code: 0, signal: null }, "ACME stage custody cleanup did not complete");
      } catch (error) {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill();
          await waitForClose();
        }
        throw error;
      }
    });
    return releasing;
  }
  try {
    await beforeAbort(AbortSignal.any([lifetime, AbortSignal.timeout(180000)]), () => ready);
    assertProgramsHeld(paths);
    return Object.freeze({
      signal: lifetime, assertProgramsHeld,
      readHeldCheckpoint: createAcmeNativeHeldCheckpoint({ acmeBinding: join.binding, pwsh,
        assertProgramsHeld: () => assertProgramsHeld(paths) }),
      readInstalled(installed) {
        assertProgramsHeld(paths);
        assert.ok(installed?.prepared, "Original prepared ACME service identity required");
        const { input, publisherProfileEku } = join;
        const observed = verifyAcmeStoreWindowsReadback(input.custodyBytes, { ...input.custody, pythonPath, packageStage: stage,
          packageReceiptPath: path.join(stage, "package-receipt.json"), launcherReceiptPath: path.join(stage, "launcher-receipt.json"),
          launcherPath: path.join(stage, "tokentimer-agent-launcher.exe") }, { installed, publisherProfileEku, pwshPath: pwsh });
        assertProgramsHeld(paths);
        return bindHeldAcmeInstalledReadback(observed, proof);
      },
      [Symbol.asyncDispose]: release,
    });
  } catch (error) {
    try { await release(); }
    catch (cleanupError) { throw new AggregateError([error, cleanupError], "ACME stage custody setup and cleanup failed"); }
    throw error;
  }
}

// The protected product caller owns the independent continuous observers and
// must finish their original drainage within this single local runtime scope.
async function runAcmeStagedMemberPebble({ runDirectory, handoffPath, handoffSha256, admission, signal, readers, handles,
  scm, compensation, readContext, terminationKind, reader, terminationWitness }, run) {
  await observeAcmeCampaignTermination({
    scope: "acme-staged-pebble", lease: signal, readers, handles, scm, compensation, readContext,
    terminationKind, reader, terminationWitness,
  });
  assert.ok(process.platform === "win32" && process.arch === "x64" &&
    process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1", "Original disposable Windows ACME member required");
  assert.equal(typeof run, "function");
  signal.throwIfAborted();
  assert.match(runDirectory, RUN);
  assert.equal(handoffPath, path.join(runDirectory, path.basename(handoffPath)));
  const { bytes: handoffBytes, sha256 } = measureRegularFile(handoffPath, 49152, true);
  assert.equal(sha256, handoffSha256, "Original protected ACME handoff bytes differ");
  const join = readAcmeStagedPebblePlan({ handoffBytes, handoffSha256, admission });
  const remaining = join.binding.expiresUnixMs - Date.now();
  assert.ok(remaining > 0, "Original ACME runtime lease expired");
  const lease = AbortSignal.any([signal, AbortSignal.timeout(remaining)]);
  const stage = path.join(runDirectory, "acme-media");
  const pwsh = path.join(runDirectory, "pwsh", "pwsh.exe");
  const nodePath = path.join(runDirectory, "tools", "node-v24.22.3-win-x64", "node.exe");
  const pythonPath = path.join(runDirectory, "tools", "python", "python.exe");
  const ciphertext = path.join(runDirectory, "store-calibration-" + join.plan.ciphertextSha256 + ".age");
  assert.equal(measureRegularFile(pwsh, 1 << 20).sha256, PWSH_SHA, "Original stock PowerShell image differs");
  await using held = await holdStage({ pwsh, stage, handoffPath, handoffSha256, ciphertext, nodePath, pythonPath, join, signal: lease });
  using custody = openOriginalMemberRetention(admission, held.signal);
  assert.deepEqual(custody.privateRetention.retentionBinding, join.binding, "Original ACME retention binding changed during staging");
  const runtimeStartedUnixMs = Date.now();
  return await withPebble(async (fixture, lifetime, { startupReceipt }) => {
    const startup = await verifyAcmeStorePebbleStartupPrivateReadback({ ...custody.privateRetention, reviewed: custody.reviewed,
      manifestSha256: join.plan.manifestSha256, startupReceipt, runtimeStartedUnixMs, signal: lifetime });
    lifetime.throwIfAborted();
    return run(fixture, lifetime, Object.freeze({ startupReceipt, startup }),
      Object.freeze({ native: custody.privateRetention.native, signal: custody.signal }), installed => {
        lifetime.throwIfAborted();
        return held.readInstalled(installed);
      }, held.readHeldCheckpoint);
  }, { protectedWindowsStartup: { stage, handoffBytes, handoffSha256,
    assertProgramsHeld: held.assertProgramsHeld, reviewed: custody.reviewed, privateRetention: custody.privateRetention,
    signal: custody.signal } });
}

async function withAcmeStagedMemberPebble(staging, run) {
  try {
    return await runAcmeStagedMemberPebble(staging, run);
  } catch (failure) {
    throw preserveAcmeContinuationOutcome(failure);
  }
}

module.exports = { readAcmeStagedPebblePlan, verifyHeldAcmeStagedReadback, bindHeldAcmeInstalledReadback, withAcmeStagedMemberPebble };
