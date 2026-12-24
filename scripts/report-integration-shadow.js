#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { normalizeRepoPath } = require("./integration-impact/paths");

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function compareShadow(selection, results) {
  if (!selection || !Array.isArray(selection.selectedTests)) {
    return { ok: false, status: "unknown", reason: "selection-missing", omittedFailures: [] };
  }
  if (!results || results.complete !== true || !Array.isArray(results.files)) {
    return { ok: false, status: "unknown", reason: "results-incomplete", omittedFailures: [] };
  }
  // A run that stops early leaves suite files without any result.
  const reported = new Set(results.files.map((file) => normalizeRepoPath(file.path)));
  if (!Number.isInteger(selection.suiteSize) || reported.size < selection.suiteSize) {
    return { ok: false, status: "unknown", reason: "suite-files-missing", omittedFailures: [] };
  }
  const selected = new Set(selection.selectedTests.map(normalizeRepoPath));
  const failed = results.files.filter((file) => file.status === "failed").map((file) => normalizeRepoPath(file.path));
  const omittedFailures = failed.filter((file) => !selection.full && !selected.has(file));
  return {
    ok: omittedFailures.length === 0,
    status: omittedFailures.length === 0 ? "covered" : "omitted-failure",
    reason: omittedFailures.length === 0 ? null : "failing-test-outside-selection",
    failed,
    omittedFailures,
    selectedSize: selection.selectedSize,
    suiteSize: selection.suiteSize,
    full: Boolean(selection.full),
    fallbackReason: selection.fallbackReason || null,
  };
}

function writeSummary(report) {
  if (!process.env.GITHUB_STEP_SUMMARY) return;
  const lines = [
    "## Integration shadow comparison",
    "",
    "- Status: `" + report.status + "`",
    "- Full fallback: `" + (report.full ? "yes" : "no") + "`",
    "- Fallback reason: `" + (report.fallbackReason || "none") + "`",
    "- Failed tests: " + (report.failed ? report.failed.length : 0),
    "- Failures outside the proposed selection: " + report.omittedFailures.length,
    "",
  ];
  if (report.omittedFailures.length > 0) {
    lines.push("These failing tests would have been skipped by the proposed selection:");
    lines.push("");
    for (const file of report.omittedFailures) lines.push("- `" + file + "`");
    lines.push("");
  }
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n"));
}

function main() {
  const args = process.argv.slice(2);
  let selectionPath = "test-results/integration-selection.json";
  let resultsPath = "test-results/integration-results.json";
  let jsonPath = "test-results/integration-shadow.json";
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--selection") selectionPath = args[++i];
    else if (args[i] === "--results") resultsPath = args[++i];
    else if (args[i] === "--json") jsonPath = args[++i];
  }
  let selection = null;
  let results = null;
  try {
    selection = readJson(selectionPath);
  } catch (_) {
    selection = null;
  }
  try {
    results = readJson(resultsPath);
  } catch (_) {
    results = null;
  }
  const report = compareShadow(selection, results);
  fs.mkdirSync(path.dirname(path.resolve(jsonPath)), { recursive: true });
  fs.writeFileSync(jsonPath, JSON.stringify(report, null, 2) + "\n");
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  writeSummary(report);
  if (!report.ok) process.exit(1);
}

if (require.main === module) main();

module.exports = { compareShadow };
