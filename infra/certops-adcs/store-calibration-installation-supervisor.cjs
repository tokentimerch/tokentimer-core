"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const path = require("node:path");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");

const SCRIPT = path.join(__dirname, "install-store-calibration-agent.ps1");
const HASH = /^[a-f0-9]{64}$/u;
const FLAGS = [
  "-Launcher", "-Archive", "-Manifest", "-Sbom", "-MediaSha256", "-LauncherSha256",
  "-ManifestSha256", "-SbomSha256", "-PublisherLeafSha256", "-ApiOrigin", "-WorkspaceId",
  "-ObservationRunId", "-ExpiresAt",
];

function preparationDigest(request, binding) {
  assert.ok(Object.isFrozen(request) && Object.isFrozen(request.binding) &&
    Array.isArray(request.args) && Object.isFrozen(request.args),
    "The original immutable Store preparation command is required");
  assert.equal(request.command, "pwsh.exe");
  assert.deepEqual(request.binding, binding);
  assert.deepEqual(request.args.slice(0, 4), ["-NoProfile", "-NonInteractive", "-File", SCRIPT]);
  const args = request.args.slice(4);
  assert.equal(args.length, 2 * FLAGS.length);
  assert.deepEqual(args.filter((_, index) => index % 2 === 0), FLAGS);
  const values = args.filter((_, index) => index % 2 !== 0);
  for (const file of values.slice(0, 4)) {
    assert.match(file, /^[A-Za-z]:\\[^\r\n\x00]+$/u);
    assert.equal(path.win32.normalize(file), file);
  }
  for (const digest of values.slice(4, 9)) assert.match(digest, HASH);
  assert.equal(values[4], binding.archiveSha256);
  const origin = new URL(values[9]);
  assert.equal(origin.protocol, "https:");
  assert.equal(values[9], origin.origin);
  assert.match(values[10], /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/iu);
  assert.equal(values[11], binding.observationRunId);
  assert.equal(Date.parse(values[12]), binding.expiresUnixMs);
  return createHash("sha256").update(JSON.stringify({ command: request.command, args: request.args, binding })).digest("hex");
}

// The admitted native owner must acquire its transaction before invoking the
// script and handle withdrawal independently of the PowerShell transport.
// The separately admitted reader must verify native drainage and state.
function createStoreCalibrationInstallationSupervisor({ binding, installation, rollbackReader, signal, reportStep = () => {} }) {
  binding = normalizeBinding(binding);
  assert.ok(signal instanceof AbortSignal);
  signal.throwIfAborted();
  assert.equal(typeof installation?.claim, "function", "Original cancellable Store installation transaction required");
  assert.equal(typeof rollbackReader?.readBefore, "function", "Original member state reader required");
  assert.equal(typeof rollbackReader.readVerifiedAfter, "function", "Original Store rollback readback required");
  assert.notEqual(installation, rollbackReader, "Store rollback needs a separate original state reader");
  const claim = installation.claim.bind(installation);
  const readBefore = rollbackReader.readBefore.bind(rollbackReader);
  const readVerifiedAfter = rollbackReader.readVerifiedAfter.bind(rollbackReader);
  let owned;

  async function prepareWithinLease(request, { signal: attempt }) {
    assert.equal(owned, undefined, "The original Store installation was already attempted");
    assert.ok(attempt instanceof AbortSignal);
    const requestSha256 = preparationDigest(request, binding);
    const stop = new AbortController();
    owned = { request, requestSha256, stop };
    const remaining = binding.expiresUnixMs - Date.now();
    assert.ok(remaining > 0 && remaining <= 0x7fffffff, "The Store installation lease elapsed or is out of range");
    const live = AbortSignal.any([signal, attempt, stop.signal, AbortSignal.timeout(remaining)]);
    const beforeSha256 = await beforeAbort(live, () => readBefore(request, { requestSha256, signal: live }));
    assert.match(beforeSha256, HASH, "An original fresh member state digest is required");
    await beforeAbort(live, () => {
      // claim is synchronous and has no installer side effects. Once invoke
      // has been entered, its original transaction must always be drained.
      const transaction = claim(request, { requestSha256, beforeSha256 });
      const { transactionSha256, invoke, cancelAndDrain } = transaction;
      assert.match(transactionSha256, HASH);
      assert.equal(typeof invoke, "function");
      assert.equal(typeof cancelAndDrain, "function");
      live.throwIfAborted();
      assert.ok(Date.now() < binding.expiresUnixMs, "The Store installation lease elapsed");
      owned.cancelAndDrain = cancelAndDrain.bind(transaction);
      owned.transactionSha256 = transactionSha256;
      owned.beforeSha256 = beforeSha256;
      return invoke.call(transaction, { signal: live });
    });
    live.throwIfAborted();
    assert.ok(Date.now() < binding.expiresUnixMs, "The Store installation lease elapsed");
  }

  function cancelAndVerifyRollback(request) {
    assert.strictEqual(owned?.request, request, "Only the original Store installation can be rolled back");
    owned.stop.abort();
    owned.rollback ??= Promise.resolve().then(async () => {
      const { cancelAndDrain, transactionSha256, requestSha256, beforeSha256 } = owned;
      // Before invoke, this supervisor has authorized no installer action.
      if (!cancelAndDrain) return;
      const cleanup = new AbortController();
      const timer = setTimeout(() => cleanup.abort(new Error("Original Store rollback deadline elapsed")), 45000);
      let rollbackStep = "drain";
      try {
        const drainageSha256 = await beforeAbort(cleanup.signal, () => cancelAndDrain({ signal: cleanup.signal }));
        assert.match(drainageSha256, HASH, "Verified original Store installation drainage required");
        rollbackStep = "read-after";
        const expected = Object.freeze({ transactionSha256, requestSha256, stateSha256: beforeSha256, drainageSha256 });
        const observed = await beforeAbort(cleanup.signal, () => readVerifiedAfter(request, {
          expected, signal: cleanup.signal,
        }));
        cleanup.signal.throwIfAborted();
        assert.deepEqual(observed, expected, "Original Store transaction drainage and fresh state were not verified");
      } catch (error) {
        reportStep(rollbackStep, "rollback");
        throw error;
      } finally {
        clearTimeout(timer);
      }
    });
    return owned.rollback;
  }

  return Object.freeze({ prepareWithinLease, cancelAndVerifyRollback });
}

module.exports = { createStoreCalibrationInstallationSupervisor };
