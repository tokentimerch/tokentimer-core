"use strict";

const assert = require("node:assert/strict");
const { copyFile, mkdtemp, rm } = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const { setImmediate: yieldTurn } = require("node:timers/promises");
const { test } = require("node:test");
const { openStoreCalibrationLaunchers } = require("../../infra/certops-adcs/store-calibration-launchers.cjs");
const { createStoreCalibrationInstallationSupervisor } =
  require("../../infra/certops-adcs/store-calibration-installation-supervisor.cjs");
const { prepareStoreCalibrationInstallation } = require("../../infra/certops-adcs/store-calibration-member.cjs");

function makeBinding() {
  return Object.freeze({
    archiveSha256: "a".repeat(64), collectorSha256: "b".repeat(64), preparationSha256: "c".repeat(64),
    observationRunId: "d".repeat(32), captureId: "e".repeat(32), expiresUnixMs: Date.now() + 30000,
  });
}

function preparation(binding) {
  const script = path.resolve(__dirname, "../../infra/certops-adcs/install-store-calibration-agent.ps1");
  return Object.freeze({ command: "pwsh.exe", binding, args: Object.freeze([
    "-NoProfile", "-NonInteractive", "-File", script,
    "-Launcher", "C:\\Staged Store\\launcher.exe", "-Archive", "C:\\Staged Store\\agent.tgz",
    "-Manifest", "C:\\Staged Store\\agent.inventory.json.p7", "-Sbom", "C:\\Staged Store\\agent.cdx.json",
    "-MediaSha256", binding.archiveSha256, "-LauncherSha256", "1".repeat(64),
    "-ManifestSha256", "2".repeat(64), "-SbomSha256", "3".repeat(64), "-PublisherLeafSha256", "4".repeat(64),
    "-ApiOrigin", "https://10.64.0.6", "-WorkspaceId", "11111111-1111-4111-8111-111111111111",
    "-ObservationRunId", binding.observationRunId, "-ExpiresAt", new Date(binding.expiresUnixMs).toISOString(),
  ]) });
}

function fixture(options = {}) {
  const binding = makeBinding();
  const controller = new AbortController();
  const request = preparation(binding);
  const beforeSha256 = "5".repeat(64);
  const transactionSha256 = "6".repeat(64);
  const drainageSha256 = "7".repeat(64);
  const invoked = Promise.withResolvers();
  const calls = [];
  let original;
  let requestSha256;

  // These are contract fixtures. They do not claim Windows installation or rollback evidence.
  const installation = {
    claim(request, evidence) {
      assert.strictEqual(request, original);
      assert.deepEqual(evidence, { requestSha256, beforeSha256 });
      calls.push("claim");
      return {
        transactionSha256,
        invoke({ signal }) {
          signal.throwIfAborted();
          calls.push("invoke");
          invoked.resolve();
          return options.invoke?.();
        },
        cancelAndDrain({ signal }) {
          signal.throwIfAborted();
          calls.push("drain");
          return options.drain ? options.drain(signal) : drainageSha256;
        },
      };
    },
  };
  const rollbackReader = {
    async readBefore(request, { requestSha256: digest, signal }) {
      signal.throwIfAborted();
      assert.match(digest, /^[a-f0-9]{64}$/);
      original = request;
      requestSha256 = digest;
      calls.push("before");
      await options.before?.();
      return beforeSha256;
    },
    readVerifiedAfter(request, { expected, signal }) {
      signal.throwIfAborted();
      assert.strictEqual(request, original);
      assert.deepEqual(expected, { requestSha256, transactionSha256, stateSha256: beforeSha256, drainageSha256 });
      calls.push("readback");
      return options.observed ? options.observed(expected) : { ...expected };
    },
  };
  const supervisor = createStoreCalibrationInstallationSupervisor({ binding, installation, rollbackReader, signal: controller.signal });
  return { binding, controller, supervisor, request, invoked: invoked.promise, calls };
}

test("the Store installation supervisor rejects missing native ownership and altered preparation before invoke", async () => {
  const { binding, controller, request, supervisor, calls } = fixture();
  assert.throws(() => createStoreCalibrationInstallationSupervisor({ binding, signal: controller.signal }),
    /Original cancellable Store installation transaction required/);
  for (const index of [3, 13, request.args.length - 1]) {
    const args = [...request.args];
    args[index] = "wrong";
    const altered = Object.freeze({ ...request, args: Object.freeze(args) });
    await assert.rejects(supervisor.prepareWithinLease(altered, { signal: controller.signal }), { name: "AssertionError" });
  }
  assert.deepEqual(calls, []);
});

test("withdrawal before the Store transaction starts prevents late installer invocation", async () => {
  const ready = Promise.withResolvers();
  const baseline = Promise.withResolvers();
  const { controller, supervisor, request, calls } = fixture({
    before() {
      ready.resolve();
      return baseline.promise;
    },
  });
  const preparing = prepareStoreCalibrationInstallation(supervisor, { ...request, signal: controller.signal });
  await ready.promise;
  controller.abort();
  await assert.rejects(preparing, /supervisor verified rollback/);
  baseline.resolve();
  await yieldTurn();
  assert.deepEqual(calls, ["before"]);
});

test("withdrawal during preparation drains the exact original Store transaction and checks its readback once", async () => {
  const installationExit = Promise.withResolvers();
  const { controller, supervisor, request, invoked, calls } = fixture({ invoke: () => installationExit.promise });
  const preparing = supervisor.prepareWithinLease(request, { signal: controller.signal });
  await invoked;
  controller.abort();
  await assert.rejects(preparing, { name: "AbortError" });
  assert.throws(() => supervisor.cancelAndVerifyRollback({ ...request }), /Only the original Store installation/);
  const rollback = supervisor.cancelAndVerifyRollback(request);
  assert.strictEqual(supervisor.cancelAndVerifyRollback(request), rollback);
  await rollback;
  installationExit.resolve();
  assert.deepEqual(calls, ["before", "claim", "invoke", "drain", "readback"]);
});

test("the member fails closed when the original Store rollback readback differs", async () => {
  const { controller, supervisor, request, calls } = fixture({
    invoke() { throw new Error("fixture installer failed"); },
    observed(expected) { return { ...expected, stateSha256: "8".repeat(64) }; },
  });
  await assert.rejects(prepareStoreCalibrationInstallation(supervisor, { ...request, signal: controller.signal }),
    /original member rollback could not be verified/);
  assert.deepEqual(calls, ["before", "claim", "invoke", "drain", "readback"]);
});

test("missing native drainage prevents a rollback readback claim", async () => {
  const { controller, supervisor, request, calls } = fixture({
    invoke() { throw new Error("fixture installer failed"); },
    drain: () => undefined,
  });
  await assert.rejects(prepareStoreCalibrationInstallation(supervisor, { ...request, signal: controller.signal }),
    /original member rollback could not be verified/);
  assert.deepEqual(calls, ["before", "claim", "invoke", "drain"]);
});

test("the Store rollback has its own deadline and cannot admit a late original drainage", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const draining = Promise.withResolvers();
  const drainage = Promise.withResolvers();
  const { controller, supervisor, request, calls } = fixture({
    invoke() { throw new Error("fixture installer failed"); },
    drain(signal) {
      draining.resolve(signal);
      return drainage.promise;
    },
  });
  const preparing = prepareStoreCalibrationInstallation(supervisor, { ...request, signal: controller.signal });
  const failed = assert.rejects(preparing, /original member rollback could not be verified/);
  const cleanupSignal = await draining.promise;
  assert.equal(cleanupSignal.aborted, false);
  t.mock.timers.tick(45000);
  await failed;
  assert.equal(cleanupSignal.aborted, true);
  drainage.resolve("7".repeat(64));
  await yieldTurn();
  assert.deepEqual(calls, ["before", "claim", "invoke", "drain"]);
});

test("successful Store preparation keeps the installed observation slot and disallows another invocation", async () => {
  const { controller, supervisor, request, calls } = fixture();
  await prepareStoreCalibrationInstallation(supervisor, { ...request, signal: controller.signal });
  await assert.rejects(supervisor.prepareWithinLease(request, { signal: controller.signal }), /already attempted/);
  assert.deepEqual(calls, ["before", "claim", "invoke"]);
});

test("Windows Store launchers use only the original role paths and wait for their real child handles to close", {
  skip: process.platform !== "win32" || process.arch !== "x64",
}, async t => {
  // Harmless ordinary-user PE fixtures exercise argument, pipe, and process lifetime plumbing.
  const directory = await mkdtemp(path.join(os.tmpdir(), "tt-store launch "));
  let launchers;
  t.after(async () => {
    await launchers?.release();
    await rm(directory, { recursive: true });
  });
  const paths = Object.fromEntries(["collector", "processWitness", "scmController"].map(role =>
    [role, path.join(directory, role + ".exe")]));
  await Promise.all(Object.values(paths).map(file => copyFile(process.execPath, file)));
  const binding = makeBinding();
  const controller = new AbortController();
  let custody = true;
  const options = { binding, programPaths: paths, signal: controller.signal,
    assertProgramsHeld: () => assert.ok(custody, "fixture custody lost") };
  assert.throws(() => openStoreCalibrationLaunchers({ ...options,
    programPaths: { ...paths, scmController: paths.collector.toUpperCase() } }), /programs must be distinct/);
  assert.throws(() => openStoreCalibrationLaunchers({ ...options, binding: { ...binding, expiresUnixMs: 1 } }),
    /lease elapsed/);
  launchers = openStoreCalibrationLaunchers(options);
  custody = false;
  assert.throws(() => launchers.launchScmController(), /fixture custody lost/);
  custody = true;
  const expected = {
    collector: paths.collector, installedMediaWitness: paths.collector,
    processWitness: paths.processWitness, scmController: paths.scmController,
  };
  const children = {
    collector: launchers.launchCollector(), installedMediaWitness: launchers.launchWitness(),
    processWitness: launchers.launchProcessWitness(), scmController: launchers.launchScmController(),
  };
  const childIds = Object.values(children).map(child => child.pid);
  assert.equal(new Set(childIds).size, 4);
  assert.ok(childIds.every(Number.isInteger));
  assert.throws(() => launchers.launchCollector(), /already launched/);
  const outputs = new Map(Object.entries(children).map(([role, child]) => {
    const bytes = [];
    child.stdout.on("data", chunk => bytes.push(chunk));
    child.stdin.write("console.log(JSON.stringify({ exe: process.execPath, argv: process.argv.slice(1), path: process.env.PATH }));");
    return [role, bytes];
  }));
  controller.abort();
  assert.throws(() => launchers.launchWitness(), { name: "AbortError" });
  const release = launchers.release();
  assert.strictEqual(launchers.release(), release);
  const exits = await release;
  for (const [role, exe] of Object.entries(expected)) {
    assert.deepEqual(exits[role], { code: 0, signal: null, spawnFailed: false });
    assert.deepEqual(JSON.parse(Buffer.concat(outputs.get(role))), { exe, argv: [],
      path: path.join(process.env.SystemRoot ?? process.env.WINDIR, "System32") });
  }
});
