"use strict";

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const { Readable } = require("node:stream");
const { rootCertificates } = require("node:tls");
const test = require("node:test");
const vm = require("node:vm");

const staged = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-" + "1".repeat(32) + "\\acme-media";
const caImage = staged + "\\pebble.exe";
const challengeImage = staged + "\\pebble-challtestsrv.exe";

function fixture({ failReadback = false } = {}) {
  const calls = [];
  const children = [];
  const signal = new AbortController().signal;
  const testOnlyReceipt = Object.freeze({ receiptId: "local test record" });
  const options = { protectedWindowsStartup: { staged } };
  const ports = { listen(_port, _address, ready) { ready(); }, bind(_port, _address, ready) { ready(); },
    once() {}, close(done) { done?.(); } };
  const dependencies = {
    "node:fs": { mkdtempSync: directory => directory, writeFileSync() {}, readFileSync: () => Buffer.from(rootCertificates[0]),
      rmSync() { calls.push("scratch closed"); } },
    "node:net": { createServer: () => ports },
    "node:dgram": { createSocket: () => ports },
    "node:https": { get(url, _options, read) {
      const request = new EventEmitter();
      const bytes = String(url).endsWith("/roots/0") ? rootCertificates[0] : JSON.stringify({ meta: {} });
      queueMicrotask(() => read(Object.assign(Readable.from([Buffer.from(bytes)]), { statusCode: 200 })));
      return request;
    } },
    "node:child_process": { spawnSync: () => ({ status: 0 }), spawn(image) {
      calls.push(image);
      const child = Object.assign(new EventEmitter(), { pid: 101 + children.length, exitCode: null, signalCode: null,
        kill() {
          calls.push("stopped " + this.pid);
          this.exitCode = 0;
          this.emit("exit", 0);
        } });
      children.push(child);
      return child;
    } },
    "../infra/certops-adcs/store-acme-pebble-startup.cjs": { async prepareAcmePebbleStartup(input) {
      assert.equal(input, options.protectedWindowsStartup);
      calls.push("approved original images");
      return { caImage, challengeImage, signal, assertHeld() { calls.push("images still held"); },
        async hold({ caPid, challengePid, childLifetime }) {
          assert.equal(caPid, 102);
          assert.equal(challengePid, 101);
          return { signal: childLifetime, async verifyBeforeCallback() {
            calls.push("private readback");
            if (failReadback) throw new Error("private readback refused");
            return testOnlyReceipt;
          }, async release() { calls.push("process handles closed"); } };
        } };
    } },
  };
  const file = require.resolve("./certops-real-acme");
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(file, "utf8"), {
    module, process: { env: {} }, Buffer, URL, AbortSignal, AbortController, setTimeout, clearTimeout,
    require: name => dependencies[name] ?? require(name),
  }, { filename: file });
  return { calls, options, testOnlyReceipt, withPebble: module.exports.withPebble };
}

test("stock Pebble launcher uses the two guarded paths and waits for the private readback", async () => {
  const f = fixture();
  await f.withPebble((_configuration, signal, { startupReceipt }) => {
    signal.throwIfAborted();
    assert.equal(startupReceipt, f.testOnlyReceipt);
    f.calls.push("callback");
  }, f.options);
  assert.deepEqual(f.calls, ["approved original images", "images still held", challengeImage, "images still held",
    caImage, "private readback", "callback", "stopped 101", "stopped 102", "process handles closed", "scratch closed"]);
});

test("a refused private Pebble readback closes the original processes before releasing the handles", async () => {
  const f = fixture({ failReadback: true });
  await assert.rejects(f.withPebble(() => assert.fail("startup refused"), f.options), /private readback refused/);
  assert.deepEqual(f.calls.slice(-5), ["private readback", "stopped 101", "stopped 102", "process handles closed", "scratch closed"]);
});

test("protected Pebble startup refuses unapproved inputs before creating a local fixture", async () => {
  const { withPebble } = require("./certops-real-acme");
  await assert.rejects(withPebble(() => assert.fail("no approved role"), { protectedWindowsStartup: {} }),
    /Original disposable Windows ACME member required|Original native Pebble image guards required/);
});
