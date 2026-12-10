"use strict";

const assert = require("node:assert/strict");
const { ChildProcess, spawn } = require("node:child_process");
const { addAbortListener } = require("node:events");
const { beforeAbort, normalizeBinding, readStoreCollectorFrames, writeFrame } = require("./store-collector-checkpoint-relay.cjs");
const { createStoreCalibrationInstallationSupervisor } = require("./store-calibration-installation-supervisor.cjs");
const { storeOperationDeadline } = require("./store-lease.cjs");

const HASH = /^[a-f0-9]{64}$/u;

function launchMediaGuard(request) {
  assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
  return spawn(request.command, request.args, {
    shell: false, windowsHide: true, stdio: ["pipe", "pipe", "ignore"],
  });
}

function ownPeer(child) {
  assert.ok(child instanceof ChildProcess && child.stdin && child.stdout, "Original Store child streams are required");
  const frames = readStoreCollectorFrames(child.stdout);
  const closed = Promise.withResolvers();
  const lost = new AbortController();
  child.once("close", (code, signal) => {
    closed.resolve({ code, signal });
    lost.abort();
  });
  for (const peer of [child, child.stdin, child.stdout]) peer.on("error", error => lost.abort(error));
  return {
    pid: child.pid, signal: lost.signal, closed: closed.promise,
    end: () => { if (!child.stdin.destroyed) child.stdin.end(); },
    send: frame => writeFrame(child.stdin, Buffer.from(JSON.stringify(frame))),
    async next() {
      const result = await frames.next();
      assert.equal(result.done, false, "The original Store child sent no terminal disposition");
      return result.value;
    },
  };
}

function nativeSelection(request, requestSha256) {
  const [launcher, archive, manifest, sbom, archiveSha256, launcherSha256, manifestSha256, sbomSha256, ,
    origin, workspace, run] = request.args.slice(5).filter((_, index) => index % 2 === 0);
  return { type: "open", requestSha256, launcher, archive, manifest, sbom, archiveSha256, launcherSha256, manifestSha256,
    sbomSha256, args: ["--api-url", origin, "--workspace-id", workspace.toLowerCase(), "--prepare-for-observation", run],
    expiresUnixMs: storeOperationDeadline(request.binding.expiresUnixMs) };
}

function openStoreCalibrationInstallationPort({ binding, launchInstallation, signal, launchGuard = launchMediaGuard,
  reportStep = () => {} }) {
  binding = normalizeBinding(binding);
  assert.ok(signal instanceof AbortSignal);
  assert.equal(typeof launchInstallation, "function");
  let guard, native, original, requestSha256, transactionSha256, beforeSha256, terminal, tree, withdrawn, cleanup;

  function checkFrame(frame, type) {
    assert.equal(frame.type, type);
    assert.equal(frame.requestSha256, requestSha256);
    assert.equal(frame.transactionSha256, transactionSha256);
  }
  const action = type => native.send({ type, transactionSha256 });
  const withdraw = () => { withdrawn ??= action("cancel").catch(() => {}); return withdrawn; };

  async function readBefore(request, { requestSha256: expected, signal: active }) {
    assert.equal(original, undefined);
    original = request;
    requestSha256 = expected;
    reportStep("guard-held");
    guard = ownPeer(launchGuard(request));
    try {
      assert.deepEqual(await beforeAbort(active, () => guard.next()), { type: "held" });
      guard.signal.throwIfAborted();
      active.throwIfAborted();
      reportStep("scm-before");
      native = ownPeer(launchInstallation());
      await beforeAbort(active, () => native.send(nativeSelection(request, expected)));
      const frame = await beforeAbort(active, () => native.next());
      assert.match(frame.transactionSha256, HASH);
      transactionSha256 = frame.transactionSha256;
      checkFrame(frame, "before");
      assert.match(frame.stateSha256, HASH);
      beforeSha256 = frame.stateSha256;
      return beforeSha256;
    } catch (error) {
      native?.end();
      guard.end();
      throw error;
    }
  }

  const installation = {
    claim(request, evidence) {
      assert.strictEqual(request, original);
      assert.deepEqual(evidence, { requestSha256, beforeSha256 });
      return {
        transactionSha256,
        async invoke({ signal: attempt }) {
          reportStep("invoke");
          const active = AbortSignal.any([attempt, guard.signal]);
          active.throwIfAborted();
          terminal = action("invoke").then(() => {
            if (!active.aborted) reportStep("prepared");
            return native.next();
          });
          void terminal.catch(() => {});
          const cancel = addAbortListener(active, () => { void withdraw(); });
          try {
            const frame = await beforeAbort(active, () => terminal);
            checkFrame(frame, "prepared");
            reportStep("publication");
            const { prepared, tree: published } = frame.publication;
            assert.equal(prepared.archiveSha256, binding.archiveSha256);
            assert.equal(prepared.observationRunId, binding.observationRunId);
            assert.equal(published.rootIdentity, prepared.rootIdentity);
            assert.ok(published.serviceCommand && published.activePath && published.appIdentity);
            assert.equal(published.markers.length, 2);
            tree = Object.freeze({ ...published, markers: Object.freeze(published.markers.map(marker => Object.freeze(marker))) });
          } finally {
            cancel[Symbol.dispose]();
          }
        },
        async cancelAndDrain({ signal: active }) {
          assert.ok(terminal, "Original Store invocation was not drained");
          await beforeAbort(active, () => withdraw());
          const frame = await beforeAbort(active, () => terminal);
          checkFrame(frame, "drained");
          assert.match(frame.drainageSha256, HASH);
          const { launcherPid, prepared, restored } = frame.publication;
          assert.equal(prepared, undefined);
          if (launcherPid === 0) {
            assert.deepEqual(frame.publication, { launcherPid: 0 });
          } else {
            assert.ok(Number.isInteger(launcherPid) && launcherPid > 0);
            assert.equal(restored.type, "restored");
            assert.equal(restored.archiveSha256, binding.archiveSha256);
            assert.equal(restored.observationRunId, binding.observationRunId);
          }
          return frame.drainageSha256;
        },
      };
    },
  };
  const rollbackReader = {
    readBefore,
    async readVerifiedAfter(request, { expected, signal: active }) {
      assert.strictEqual(request, original);
      await beforeAbort(active, () => action("read-after"));
      const after = await beforeAbort(active, () => native.next());
      checkFrame(after, "after");
      assert.deepEqual(await beforeAbort(active, () => native.closed), { code: 0, signal: null });
      assert.equal(after.stateSha256, beforeSha256);
      assert.equal(after.drainageSha256, expected.drainageSha256);
      return { requestSha256, transactionSha256, stateSha256: after.stateSha256, drainageSha256: after.drainageSha256 };
    },
  };

  return Object.freeze({
    installationSupervisor: createStoreCalibrationInstallationSupervisor({ binding, installation, rollbackReader, signal, reportStep }),
    readPublishedTree() {
      assert.ok(tree, "Original disabled Store publication was not verified");
      return tree;
    },
    cleanupPublished({ signal: active }) {
      assert.ok(tree, "No original Store tree was published");
      cleanup ??= (async () => {
        await beforeAbort(active, () => action("cleanup"));
        const frame = await beforeAbort(active, () => native.next());
        checkFrame(frame, "cleaned");
        assert.equal(frame.stateSha256, beforeSha256);
        assert.deepEqual(await beforeAbort(active, () => native.closed), { code: 0, signal: null });
      })();
      return cleanup;
    },
    async release() {
      native?.end();
      const active = AbortSignal.timeout(65000);
      try {
        if (native) await beforeAbort(active, () => native.closed);
      } finally {
        guard?.end();
        if (guard) assert.deepEqual(await beforeAbort(active, () => guard.closed), { code: 0, signal: null });
      }
    },
  });
}

module.exports = { openStoreCalibrationInstallationPort };
