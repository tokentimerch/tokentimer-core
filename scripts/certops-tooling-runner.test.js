"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { concurrency, discover, run } = require("./run-certops-tooling-tests");

test("tooling discovers JS, CJS and the protected restart test", t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "certops-tooling-discovery-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, "scripts"));
  for (const file of ["certops-a.test.js", "certops-b.test.cjs", "other.test.cjs", "certops-c.test.mjs"])
    fs.writeFileSync(path.join(root, "scripts", file), "");
  assert.deepEqual(discover(root), ["packages/agent/scripts/host-gate.test.js",
    "scripts/certops-a.test.js", "scripts/certops-b.test.cjs",
    "tests/e2e/helpers/certops-acme-store-capture-join.test.js"]);
  for (const file of ["scripts/certops-acme-continuation-controller.test.cjs",
    "scripts/certops-acme-held-checkpoint.test.cjs", "scripts/certops-acme-store-media-intake.test.cjs",
    "tests/e2e/helpers/certops-acme-store-capture-join.test.js"]) assert.ok(discover().includes(file), file);
});

test("tooling rejects invalid worker overrides instead of changing test selection", () => {
  for (const value of ["0", "-1", "1.5", "17", "4 --test-name-pattern=skip", "NaN"]) assert.throws(() => concurrency(value));
  assert.equal(concurrency("4"), 4);
  assert.throws(() => run({ files: [] }), /Empty tooling/);
});

test("tooling subprocess propagates assertion failure and timeout as failures", { timeout: 15000 }, () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "certops-tooling-runner-"));
  const file = path.join(root, "fixture.test.cjs");
  try {
    fs.writeFileSync(file, 'require("node:test")("fixture", () => {});');
    assert.equal(run({ files: [file], workers: 1, stdio: "pipe", timeoutMs: 5000 }).exitCode, 0);
    fs.writeFileSync(file, 'require("node:test")("fixture", () => { throw new Error("deliberate fixture failure"); });');
    assert.equal(run({ files: [file], workers: 1, stdio: "pipe", timeoutMs: 5000 }).exitCode, 1);
    fs.writeFileSync(file, 'require("node:test")("fixture", () => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2000); });');
    const timed = run({ files: [file], workers: 1, stdio: "pipe", timeoutMs: 100 });
    assert.equal(timed.error?.code, "ETIMEDOUT");
    assert.equal(timed.exitCode, 1);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
