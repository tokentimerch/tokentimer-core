"use strict";

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { Readable } = require("node:stream");
const { rootCertificates } = require("node:tls");
const test = require("node:test");
const vm = require("node:vm");

const privateRunDirectory = "C:\\ProgramData\\TokenTimer\\CertOpsStoreCalibration\\run-" + "1".repeat(32);
const staged = privateRunDirectory + "\\acme-media";
const caImage = staged + "\\pebble.exe";
const challengeImage = staged + "\\pebble-challtestsrv.exe";

function fixture({ failReadback = false, wrongLoopback = false, legacy = false, failRelease = false } = {}) {
  const calls = [];
  const fileWrites = [];
  const openssl = [];
  const children = [];
  const signal = new AbortController().signal;
  const testOnlyReceipt = Object.freeze({ receiptId: "local test record" });
  const options = legacy ? {} : { protectedWindowsStartup: { staged } };
  const expiresUnixMs = Date.now() + 3600000;
  const ports = { listen(_port, _address, ready) { ready(); }, bind(_port, _address, ready) { ready(); },
    once() {}, close(done) { done?.(); } };
  const dependencies = {
    "node:fs": { mkdtempSync: directory => directory, writeFileSync(...args) { fileWrites.push(args); },
      readFileSync: () => Buffer.from(rootCertificates[0]),
      rmSync() { calls.push("scratch closed"); } },
    "node:crypto": { ...crypto, createPrivateKey: () => "test-only key handle", X509Certificate: class {
      constructor(raw) {
        if (raw !== "test-only TLS PEM") return new crypto.X509Certificate(raw);
        this.ca = false;
        this.subjectAltName = wrongLoopback ? "DNS:outside.example" : "DNS:localhost, IP Address:127.0.0.1";
        this.validTo = new Date(expiresUnixMs).toISOString();
      }
      verify() { return true; }
      checkPrivateKey(key) { return key === "test-only key handle"; }
    } },
    "node:net": { createServer: () => ports },
    "node:dgram": { createSocket: () => ports },
    "node:https": { get(url, _options, read) {
      const request = new EventEmitter();
      const bytes = String(url).endsWith("/roots/0") ? rootCertificates[0] : JSON.stringify({ meta: {} });
      queueMicrotask(() => read(Object.assign(Readable.from([Buffer.from(bytes)]), { statusCode: 200 })));
      return request;
    } },
    "node:child_process": { spawnSync(cmd, args) {
      assert.equal(legacy, true, "Protected Pebble must not search PATH for OpenSSL");
      openssl.push([cmd, args[0]]);
      return { status: 0 };
    }, spawn(image) {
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
      return { caImage, challengeImage, privateRunDirectory, expiresUnixMs, signal, assertHeld() { calls.push("images still held"); },
        async hold({ caPid, challengePid, childLifetime }) {
          assert.equal(caPid, 102);
          assert.equal(challengePid, 101);
          return { signal: childLifetime, async verifyBeforeCallback() {
            calls.push("private readback");
            if (failReadback) throw new Error("private readback refused");
            return testOnlyReceipt;
          }, async release() {
            calls.push("process handles closed");
            if (failRelease) throw new Error("fixture release failed");
          } };
        } };
    } },
    "./proxy-smoke/cert-gen": { generateSelfSignedCert(profile) {
      assert.equal(profile.expiresUnixMs, expiresUnixMs);
      return { certPem: "test-only TLS PEM", keyPem: "test-only key PEM" };
    } },
  };
  const file = require.resolve("./certops-real-acme");
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(file, "utf8"), {
    module, process: { env: {} }, Buffer, URL, AbortSignal, AbortController, setTimeout, clearTimeout,
    require: name => dependencies[name] ?? require(name),
  }, { filename: file });
  return { calls, fileWrites, openssl, options, testOnlyReceipt, withPebble: module.exports.withPebble };
}

test("stock Pebble launcher uses the two guarded paths and waits for the private readback", async () => {
  const f = fixture();
  await f.withPebble((_configuration, signal, { startupReceipt }) => {
    signal.throwIfAborted();
    assert.equal(startupReceipt, f.testOnlyReceipt);
    f.calls.push("callback");
  }, f.options);
  assert.deepEqual(f.calls, ["approved original images", "images still held", "images still held", "images still held",
    "images still held", challengeImage, "images still held",
    caImage, "private readback", "callback", "stopped 101", "stopped 102", "process handles closed", "scratch closed"]);
  const directory = path.join(privateRunDirectory, "certops-pebble-");
  assert.deepEqual(f.fileWrites.slice(0, 2).map(([filename, , options]) => [filename, options.flag, options.mode]), [
    [path.join(directory, "localhost.pem"), "wx", 0o600], [path.join(directory, "localhost.key"), "wx", 0o600],
  ]);
});

test("a refused private Pebble readback closes the original processes before releasing the handles", async () => {
  const f = fixture({ failReadback: true });
  await assert.rejects(f.withPebble(() => assert.fail("startup refused"), f.options), /private readback refused/);
  assert.deepEqual(f.calls.slice(-5), ["private readback", "stopped 101", "stopped 102", "process handles closed", "scratch closed"]);
});

test("Pebble cleanup retains an uncertain continuation and the release failure", async () => {
  const f = fixture({ failRelease: true });
  const unknown = Object.assign(new Error("POST may commit"), { code: "ACME_CONTINUATION_OUTCOME_UNKNOWN" });
  const disposal = new Error("phase disposal failed");
  const failure = new SuppressedError(disposal, unknown);
  await assert.rejects(f.withPebble(() => { throw failure; }, f.options), error =>
    error.code === unknown.code && error.cause.errors[0].cause === failure &&
    error.cause.errors[1].message === "fixture release failed");
});

test("protected Pebble startup refuses unapproved inputs before creating a local fixture", async () => {
  const { withPebble } = require("./certops-real-acme");
  await assert.rejects(withPebble(() => assert.fail("no approved role"), { protectedWindowsStartup: {} }),
    /Original disposable Windows ACME member required|Original native Pebble image guards required/);
});

test("protected Pebble rejects an off-loopback TLS fixture before creating children", async () => {
  const f = fixture({ wrongLoopback: true });
  await assert.rejects(f.withPebble(() => assert.fail("TLS fixture refused"), f.options), /DNS:outside\.example/);
  assert.equal(f.fileWrites.length, 0);
  assert.ok(!f.calls.includes(caImage) && !f.calls.includes(challengeImage));
  assert.equal(f.calls.at(-1), "scratch closed");
});

test("the historical fixture still uses the external OpenSSL command", async () => {
  const f = fixture({ legacy: true });
  await f.withPebble(() => {}, f.options);
  assert.deepEqual(f.openssl, [["openssl", "version"], ["openssl", "req"]]);
  assert.ok(f.calls.includes("pebble-challtestsrv") && f.calls.includes("pebble"));
});

test("stock PEM encoding uses the exact lease deadline and loopback SANs", () => {
  // Inspect the actual DER profile without generating a key or signing it.
  const publicKey = new crypto.X509Certificate(rootCertificates[0]).publicKey;
  const file = require.resolve("./proxy-smoke/cert-gen");
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(file, "utf8"), { module, Buffer,
    require: name => {
      assert.equal(name, "node:crypto");
      return { generateKeyPairSync: () => ({ publicKey, privateKey: { export: () => "test only" } }),
        randomBytes: () => Buffer.alloc(8, 1), sign: () => Buffer.alloc(256) };
    } }, { filename: file });
  const expiresUnixMs = Date.now() + 3600000;
  const { certPem } = module.exports.generateSelfSignedCert({ expiresUnixMs });
  const certificate = new crypto.X509Certificate(certPem);
  assert.equal(Date.parse(certificate.validTo), Math.floor(expiresUnixMs / 1000) * 1000);
  assert.equal(certificate.subjectAltName, "DNS:localhost, IP Address:127.0.0.1");
  assert.equal(certificate.ca, false);
  assert.throws(() => module.exports.generateSelfSignedCert({ expiresUnixMs: Date.now() - 1 }), /future expiry/);
});
