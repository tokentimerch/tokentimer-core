"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { createNativeCheckpoint } = require("../e2e/helpers/certops-windows-native-checkpoint");

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-native-checkpoint-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const directory = path.join(root, "qualification-results");
  const file = path.join(directory, "windows-native-stage.json");
  return {
    checkpoint: createNativeCheckpoint(root),
    directory,
    readText: () => fs.readFileSync(file, "utf8"),
    read: () => JSON.parse(fs.readFileSync(file, "utf8")),
  };
}

test("native qualification records entered and completed stages and finishes after cleanup", (t) => {
  const { checkpoint, directory, read } = fixture(t);
  assert.deepEqual(read(), {
    schemaVersion: 1,
    stage: "setup",
    lastCompletedStage: null,
    outcome: "running",
    failure: null,
  });
  assert.throws(() => checkpoint.finish(), /^Error: Native qualification cannot finish before cleanup$/);
  const stages = [
    "setup", "candidate-pack", "scm-install", "scm-activation", "enrollment",
    "scm-identity", "bootstrap-scrub", "adoption", "journey", "cleanup",
  ];
  for (const [index, stage] of stages.entries()) {
    if (index === 0) continue;
    checkpoint.advance(stage);
    assert.deepEqual(read(), {
      schemaVersion: 1,
      stage,
      lastCompletedStage: stages[index - 1],
      outcome: "running",
      failure: null,
    });
  }
  checkpoint.finish();
  assert.deepEqual(read(), {
    schemaVersion: 1,
    stage: "cleanup",
    lastCompletedStage: "cleanup",
    outcome: "passed",
    failure: null,
  });
  assert.deepEqual(fs.readdirSync(directory), ["windows-native-stage.json"]);
});

test("assertion values, messages, stacks and unknown error codes cannot appear in the receipt", (t) => {
  const { checkpoint, read, readText } = fixture(t);
  const raw = "ttboot_synthetic-checkpoint-sentinel C:\\private\\fixture.txt";
  assert.throws(() => checkpoint.advance(raw), /^Error: Invalid native qualification checkpoint transition$/);
  checkpoint.advance("candidate-pack");
  checkpoint.advance("scm-install");
  const failure = new assert.AssertionError({
    message: raw, actual: { bootstrapToken: raw }, expected: { secret: raw },
  });
  failure.stack = raw;
  failure.code = raw;
  checkpoint.fail(failure);
  checkpoint.fail(new AggregateError([new Error(raw)], raw));
  assert.deepEqual(read(), {
    schemaVersion: 1,
    stage: "scm-install",
    lastCompletedStage: "candidate-pack",
    outcome: "failed",
    failure: { errorClass: "AssertionError", errorCode: null },
  });
  assert.ok(!readText().includes(raw));
});

test("native qualification retains only recognized public error codes", (t) => {
  const { checkpoint, read } = fixture(t);
  const failure = new Error("unserialized diagnostics");
  failure.code = "ETIMEDOUT";
  checkpoint.fail(failure);
  assert.deepEqual(read().failure, { errorClass: "Error", errorCode: "ETIMEDOUT" });
});

test("installer preflight exposes only recognized categories, never native stderr", (t) => {
  const { installerFailureCode } = require("../e2e/windows-real-journey");
  const sensitive = "ttboot_synthetic C:\\private\\fixture";
  const cases = [
    ["use a verified package extracted into a protected directory (" + sensitive + ")", "ERR_WINDOWS_INSTALL_SOURCE_PREFLIGHT"],
    ["packaged Node runtime validation failed (" + sensitive + ")", "ERR_WINDOWS_INSTALL_RUNTIME_PREFLIGHT"],
    ["installation preflight refused; " + sensitive, "ERR_WINDOWS_INSTALL_ROOT_PREFLIGHT"],
    ["other " + sensitive, "ERR_WINDOWS_INSTALL_FAILED"],
  ];
  for (const [message, code] of cases) {
    const { checkpoint, read, readText } = fixture(t);
    checkpoint.advance("candidate-pack");
    checkpoint.advance("scm-install");
    const failure = new Error(sensitive);
    failure.code = installerFailureCode("install-agent: ERROR: " + message + "\r\n");
    checkpoint.fail(failure);
    assert.deepEqual(read().failure, { errorClass: "Error", errorCode: code });
    assert.ok(!readText().includes("ttboot_synthetic"));
    assert.ok(!readText().includes("private"));
  }
});

test("the failure recorder never evaluates an injected error-code getter", (t) => {
  const { checkpoint, read } = fixture(t);
  const failure = new Error("unserialized diagnostics");
  Object.defineProperty(failure, "code", { get() { assert.fail("code getter must not run"); } });
  checkpoint.fail(failure);
  assert.deepEqual(read().failure, { errorClass: "Error", errorCode: null });
});
