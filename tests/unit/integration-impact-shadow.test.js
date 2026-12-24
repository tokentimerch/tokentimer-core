"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const { compareShadow } = require("../../scripts/report-integration-shadow");

describe("integration shadow comparison", () => {
  const selection = {
    full: false,
    fallbackReason: null,
    selectedTests: ["tests/integration/tokens.test.js"],
    selectedSize: 1,
    suiteSize: 2,
  };

  it("reports a failing test that the proposed selection would have omitted", () => {
    const report = compareShadow(selection, {
      complete: true,
      files: [
        { path: "tests/integration/tokens.test.js", status: "passed" },
        { path: "tests/integration/alerts.test.js", status: "failed" },
      ],
    });
    assert.equal(report.ok, false);
    assert.equal(report.status, "omitted-failure");
    assert.deepEqual(report.omittedFailures, ["tests/integration/alerts.test.js"]);
  });

  it("does not treat incomplete results as a safe selection", () => {
    const report = compareShadow(selection, { complete: false, files: [] });
    assert.equal(report.ok, false);
    assert.equal(report.status, "unknown");
    assert.equal(report.reason, "results-incomplete");
  });

  it("accepts a failure that the proposed selection already included", () => {
    const report = compareShadow(selection, {
      complete: true,
      files: [
        { path: "tests/integration/tokens.test.js", status: "failed" },
        { path: "tests/integration/alerts.test.js", status: "passed" },
      ],
    });
    assert.equal(report.ok, true);
    assert.equal(report.status, "covered");
  });

  it("accepts any failure when the selector already required the full suite", () => {
    const report = compareShadow(
      { ...selection, full: true, selectedTests: ["tests/integration/tokens.test.js", "tests/integration/alerts.test.js"] },
      {
        complete: true,
        files: [
          { path: "tests/integration/tokens.test.js", status: "passed" },
          { path: "tests/integration/alerts.test.js", status: "failed" },
        ],
      },
    );
    assert.equal(report.ok, true);
  });

  it("reports an unknown result when a suite file has no result", () => {
    const report = compareShadow(selection, {
      complete: true,
      files: [{ path: "tests/integration/tokens.test.js", status: "passed" }],
    });
    assert.equal(report.ok, false);
    assert.equal(report.status, "unknown");
    assert.equal(report.reason, "suite-files-missing");
  });
});
