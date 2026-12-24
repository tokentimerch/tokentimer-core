"use strict";

const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { compareShadow } = require("../../scripts/report-integration-shadow");

const reporter = path.resolve(__dirname, "../../scripts/integration-impact/mocha-file-reporter.js");
const mocha = path.join(path.dirname(require.resolve("mocha/package.json")), "bin", "mocha.js");

describe("integration result reporter", () => {
  let tempRoot;

  before(() => {
    tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "tt-impact-reporter-"));
  });

  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  function run(name, sources) {
    const dir = path.join(tempRoot, name);
    fs.mkdirSync(dir);
    const files = sources.map((source, index) => {
      const file = path.join(dir, index + ".test.js");
      fs.writeFileSync(file, source);
      return file;
    });
    const output = path.join(dir, "results.json");
    const result = spawnSync(
      process.execPath,
      [mocha, "--no-config", "--no-package", "--exit", "--reporter", reporter, ...files],
      { encoding: "utf8", shell: false, env: { ...process.env, TT_INTEGRATION_RESULT_JSON: output } },
    );
    assert.ok(fs.existsSync(output), result.stderr || result.stdout);
    return { exitCode: result.status, results: JSON.parse(fs.readFileSync(output, "utf8")) };
  }

  const partial = (suiteSize) => ({ full: false, selectedTests: [], selectedSize: 0, suiteSize });

  it("records passed, failed and pending files", () => {
    const { exitCode, results } = run("statuses", [
      'it("passes", () => {});',
      'describe("fails", () => { before(() => { throw new Error("hook"); }); it("never runs", () => {}); });',
      'it("has no body yet");',
      'it("passes", () => {}); it("has no body yet");',
    ]);
    assert.equal(exitCode, 1);
    assert.equal(results.complete, true);
    assert.deepEqual(results.files.map((file) => file.status), ["passed", "failed", "skipped", "passed"]);
    assert.equal(compareShadow(partial(4), results).status, "omitted-failure");
  });

  it("does not report a run aborted by a root-level hook as covered", () => {
    const { exitCode, results } = run("root-hook", [
      'before(() => { throw new Error("root hook"); });',
      'it("never runs", () => {});',
    ]);
    assert.equal(exitCode, 1);
    assert.equal(results.complete, false);
    assert.equal(results.unattributedFailures, 1);
    assert.equal(compareShadow(partial(2), results).status, "unknown");
  });
});
