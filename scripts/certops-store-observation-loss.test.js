"use strict";

const assert = require("node:assert/strict");
const { execFile, execFileSync, spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const { tmpdir } = require("node:os");
const path = require("node:path");
const { createInterface } = require("node:readline");
const test = require("node:test");
const { setTimeout: pause } = require("node:timers/promises");
const { promisify } = require("node:util");
const { startCaProcessWatch } = require("../tests/e2e/helpers/certops-acme-ca-watch");
const { runObservedAction } = require("../tests/e2e/helpers/certops-acme-store-native-qualification");
const { assertCleanupSafe, startContainedNativeProcess } = require("../tests/e2e/helpers/certops-windows-contained-process");

const stockTree = `
const { spawn } = require('node:child_process');
const { writeFileSync, renameSync } = require('node:fs');
const [depth, ready] = process.argv.slice(2);
if (depth !== '2') spawn(process.execPath, [__filename, String(Number(depth) + 1), ready], { stdio: 'ignore', windowsHide: true });
const file = ready + depth;
writeFileSync(file + '.tmp', String(process.pid), { flag: 'wx' });
renameSync(file + '.tmp', file);
setInterval(() => {}, 1000);
`;

const runNative = promisify(execFile);

async function nativeRead(command, env) {
  const { stdout } = await runNative("pwsh", ["-NoProfile", "-NonInteractive", "-Command", command], {
    encoding: "utf8", timeout: 12000, windowsHide: true, env: { ...process.env, ...env },
  });
  return stdout.trim();
}

async function readOwnedTree(readyFiles) {
  const deadline = performance.now() + 10000;
  while (!readyFiles.every(file => fs.existsSync(file))) {
    assert.ok(performance.now() < deadline, "The benign owned tree did not start");
    await pause(20);
  }
  const pids = readyFiles.map(file => Number(fs.readFileSync(file, "utf8")));
  assert.ok(pids.every(pid => Number.isSafeInteger(pid) && pid > 0 && pid <= 0x7fffffff));
  assert.equal(new Set(pids).size, 3);
  return JSON.parse(await nativeRead(`$ErrorActionPreference = 'Stop'
$results = foreach ($id in ($env:TT_STORE_STOCK_PIDS -split ',')) {
  $process = Get-Process -Id ([int]$id)
  $parent = Get-CimInstance Win32_Process -Filter ('ProcessId=' + [int]$id)
  @{ pid = $process.Id; createdFileTime = $process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString('x16');
     image = $process.Path; parentPid = $parent.ParentProcessId }
}
ConvertTo-Json -InputObject @($results) -Compress`, { TT_STORE_STOCK_PIDS: pids.join(",") }));
}

function startWitness(executable, host, worker) {
  const binding = { candidateArchiveSha256: "c".repeat(64), captureId: "b".repeat(32), observationRunId: "a".repeat(32) };
  const child = spawn(executable, [], { stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
  child.stdin.on("error", () => {});
  const closed = once(child, "close");
  closed.catch(() => {});
  const input = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const write = value => child.stdin.write(JSON.stringify(value) + "\n");
  const read = async () => {
    const frame = await input.next();
    assert.equal(frame.done, false, "No original process witness frame");
    return JSON.parse(frame.value);
  };
  write({ type: "bind", ...binding, host, worker });
  return {
    async arm() {
      const { armedFileTime, ...armed } = await read();
      assert.deepEqual(armed, { type: "armed", ...binding });
      assert.match(armedFileTime, /^[0-7][a-f0-9]{15}$/);
      return armedFileTime;
    },
    async proveExit(interruptionFileTime) {
      write({ type: "wait", interruptionFileTime, timeoutMs: 15000 });
      child.stdin.end();
      const { handles, ...facts } = await read();
      assert.deepEqual(facts, { type: "exits", ...binding, interruptionFileTime });
      assert.deepEqual(await closed, [0, null]);
      assert.equal((await input.next()).done, true);
      for (const [role, original] of [["host", host], ["worker", worker]]) {
        const { exitedFileTime, ...actual } = handles[role];
        assert.deepEqual({ ...actual, image: actual.image.toLowerCase() }, { ...original, image: original.image.toLowerCase() });
        assert.ok(exitedFileTime >= interruptionFileTime, "Original process exited before the loss test");
      }
    },
    async close() {
      child.stdin.end();
      if (child.exitCode === null && child.signalCode === null) child.kill();
      await closed;
    },
  };
}

test("Windows observation loss drains the original contained host, worker and descendant",
  // skip-reason: platform - uses original native process handles and a Windows Job Object.
  { skip: process.platform !== "win32", timeout: 120000 }, async () => {
    const directory = fs.mkdtempSync(path.join(fs.realpathSync.native(tmpdir()), "store-stock-loss-"));
    const script = path.join(directory, "owned-tree.js");
    const executable = path.join(directory, "store-process-witness.exe");
    const ready = path.join(directory, "ready-");
    const files = Array.from({ length: 3 }, (_, index) => ready + index);
    let owned, observer, observerExit, watch, action;
    const witnesses = [];
    try {
      fs.writeFileSync(script, stockTree, { flag: "wx" });
      // The cold compiler runs before the native observation lifetime starts.
      execFileSync("pwsh", ["-NoProfile", "-NonInteractive", "-File", path.join(__dirname, "build-store-process-witness.ps1"),
        "-Output", executable], { timeout: 60_000, windowsHide: true });
      owned = await startContainedNativeProcess({ executable: process.execPath, args: [script, "0", ready],
        workDir: directory, maxLifetimeMs: 90000, onCreated: resource => { owned = resource; } });
      const [host, worker, descendant] = await readOwnedTree(files);
      assert.equal(host.pid, owned.rootIdentity.pid);
      assert.equal(worker.parentPid, host.pid);
      assert.equal(descendant.parentPid, worker.pid);
      const witnessIdentity = ({ parentPid, ...identity }) => identity;
      witnesses.push(startWitness(executable, witnessIdentity(host), witnessIdentity(worker)),
        startWitness(executable, witnessIdentity(worker), witnessIdentity(descendant)));
      const armed = await Promise.all(witnesses.map(witness => witness.arm()));

      const controller = new AbortController();
      observer = spawn(process.execPath, ["-e", "process.stdin.resume()"], { stdio: ["pipe", "ignore", "ignore"], windowsHide: true });
      observerExit = once(observer, "exit");
      observerExit.catch(() => {});
      await once(observer, "spawn");
      const binarySha256 = createHash("sha256").update(fs.readFileSync(process.execPath)).digest("hex");
      watch = await startCaProcessWatch({ expectedPid: observer.pid, executable: process.execPath, binarySha256,
        abortController: controller, timeoutMs: 18000 });
      assert.equal(watch.inspect().processContinuity, true);

      const started = Promise.withResolvers();
      const finished = Promise.withResolvers();
      let drainage;
      action = assert.rejects(runObservedAction({
        async abortAndDrainAction() {
          drainage = await owned.stopAndDrain();
          finished.resolve();
          return { drained: drainage.activeNativeProcesses === 0 && drainage.nativeHandlesClosed && !owned.hasLiveChild() };
        },
      }, controller.signal, () => {
        started.resolve();
        return finished.promise;
      }), error => error.message === "Observation coverage lost during action" && error.preserveObservers === false);
      action.catch(() => {});
      await started.promise;
      assert.equal(owned.hasLiveChild(), true);
      assert.equal(controller.signal.aborted, false);
      const cut = await nativeRead("[DateTime]::UtcNow.ToFileTimeUtc().ToString('x16')");
      assert.ok(armed.every(time => time <= cut));
      assert.equal(controller.signal.aborted, false);
      observer.stdin.end();
      assert.deepEqual(await observerExit, [0, null]);
      await action;
      assert.match(controller.signal.reason.message, /^watcher-(ended|process-exited|stream-closed)$/);
      assert.equal(drainage.activeNativeProcesses, 0);
      assert.equal(drainage.nativeHandlesClosed, true);
      await Promise.all(witnesses.map(witness => witness.proveExit(cut)));
    } finally {
      try {
        if (owned) await owned.stopAndDrain();
        assertCleanupSafe(directory);
        for (const file of [script, ...files, ...files.map(name => name + ".tmp")]) {
          if (fs.existsSync(file)) fs.unlinkSync(file);
        }
      } finally {
        if (observer && observer.exitCode === null && observer.signalCode === null) observer.kill();
        await Promise.allSettled([observerExit, action, watch?.stop(), ...witnesses.map(witness => witness.close())]);
      }
      if (fs.existsSync(executable)) fs.unlinkSync(executable);
      fs.rmdirSync(directory);
    }
  });
