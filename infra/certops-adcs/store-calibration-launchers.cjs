"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { beforeAbort, normalizeBinding } = require("./store-collector-checkpoint-relay.cjs");

const PROGRAMS = ["collector", "processWitness", "scmController"];
const LAUNCHES = {
  collector: "collector",
  installedMediaWitness: "collector",
  processWitness: "processWitness",
  scmController: "scmController",
  cngProbe: "scmController",
  securityProbe: "scmController",
  installation: "scmController",
};
const SCOPED_WIRES = { cngProbe: "--cng-probe-wire", securityProbe: "--cng-probe-wire", installation: "--store-installation-wire" };

function openStoreCalibrationLaunchers({ binding, programPaths, assertProgramsHeld, signal }) {
  assert.equal(process.platform, "win32");
  assert.equal(process.arch, "x64");
  binding = normalizeBinding(binding);
  assert.ok(signal instanceof AbortSignal);
  assert.equal(typeof assertProgramsHeld, "function", "Original Store program custody required");
  assert.deepEqual(Object.keys(programPaths).sort(), PROGRAMS);
  const paths = Object.freeze({ ...programPaths });
  for (const file of Object.values(paths)) {
    assert.match(file, /^[A-Za-z]:\\[^<>:"|?*\x00-\x1f/]+$/u, "An absolute local Store executable is required");
    assert.equal(path.win32.normalize(file), file, "Store executable paths must be unambiguous");
    assert.equal(path.win32.extname(file).toLowerCase(), ".exe");
  }
  assert.equal(new Set(Object.values(paths).map(file => file.toLowerCase())).size, PROGRAMS.length,
    "The three staged Store programs must be distinct");
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  assert.ok(path.win32.isAbsolute(systemRoot ?? ""), "Windows system directory unavailable");
  const env = { SystemRoot: systemRoot, WINDIR: systemRoot, PATH: path.win32.join(systemRoot, "System32") };
  const children = new Map();
  let releasing;

  function checkActive() {
    assert.equal(releasing, undefined, "Store role launchers are closing");
    signal.throwIfAborted();
    assertProgramsHeld();
    signal.throwIfAborted();
    assert.ok(Date.now() < binding.expiresUnixMs, "The Store calibration lease elapsed");
  }

  function launch(role, receiptHold = false) {
    checkActive();
    assert.equal(children.has(role), false, "The original Store process was already launched");
    const exe = paths[LAUNCHES[role]];
    const wire = SCOPED_WIRES[role];
    if (receiptHold) assert.equal(role, "installedMediaWitness");
    if (wire || receiptHold) assert.equal(process.env.CERTOPS_ADCS_DISPOSABLE_LAB, "1");
    const child = spawn(exe, wire ? [wire] : [], {
      cwd: path.win32.dirname(exe), env: wire || receiptHold ? { ...env, CERTOPS_ADCS_DISPOSABLE_LAB: "1" } : env,
      shell: false, windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
    });
    const closed = Promise.withResolvers();
    let spawnFailed = false;
    child.on("error", () => { spawnFailed = true; });
    // The protocol owners also listen for pipe errors. A peer may exit before they attach.
    for (const stream of [child.stdin, child.stdout, child.stderr]) stream.on("error", () => {});
    // Disposable labs keep the refused stderr so a failed arming/listening step is attributable.
    if (child.stderr && process.env.CERTOPS_ADCS_DISPOSABLE_LAB === "1") {
      const chunks = [];
      child.stderr.on("data", chunk => {
        if (Buffer.isBuffer(chunk) && chunks.reduce((n, part) => n + part.length, 0) < 16384) chunks.push(chunk);
      });
      child.once("close", () => {
        if (!chunks.length) return;
        try {
          fs.writeFileSync(path.win32.join(path.win32.dirname(exe), `${role}.stderr.log`),
            Buffer.concat(chunks), { encoding: "utf8", flag: "w" });
        } catch { /* best-effort disposable diagnostic only */ }
      });
    } else {
      child.stderr?.resume();
    }
    child.once("close", (code, signal) => closed.resolve(Object.freeze({ code, signal, spawnFailed })));
    children.set(role, { child, closed: closed.promise });
    return child;
  }

  function release() {
    releasing ??= Promise.resolve().then(async () => {
      // The SCM actor compensates on EOF. Its own protocol proves restoration.
      // Keep the handles if termination cannot be observed within the bound.
      for (const { child } of children.values()) {
        if (!child.stdin.destroyed) child.stdin.end();
        if (!child.stdout.destroyed) child.stdout.resume();
      }
      // An in-flight SCM restore and the deferred native compensation each
      // have their own 30-second bound.
      const cleanup = AbortSignal.timeout(65000);
      const exits = await beforeAbort(cleanup, () => Promise.all(
        [...children].map(async ([role, { closed }]) => [role, await closed])));
      assert.ok(exits.every(([, exit]) => !exit.spawnFailed), "An original Store process failed to start");
      return Object.freeze(Object.fromEntries(exits));
    });
    return releasing;
  }

  checkActive();
  return Object.freeze({
    launchCollector: () => launch("collector"),
    launchWitness: receiptHold => launch("installedMediaWitness", receiptHold),
    launchProcessWitness: () => launch("processWitness"),
    launchScmController: () => launch("scmController"),
    launchCngProbe(source = "cng") {
      assert.ok(source === "cng" || source === "security");
      return launch(source === "cng" ? "cngProbe" : "securityProbe");
    },
    launchInstallation: () => launch("installation"),
    release,
  });
}

module.exports = { openStoreCalibrationLaunchers };
