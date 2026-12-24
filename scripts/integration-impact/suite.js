"use strict";

const fs = require("fs");
const path = require("path");
const { normalizeRepoPath } = require("./paths");

function readSuite(repoRoot, suiteName) {
  const suiteFile = path.join(repoRoot, "tests", "integration", "suites", suiteName + ".txt");
  if (!fs.existsSync(suiteFile)) {
    const error = new Error("Unknown test suite \"" + suiteName + "\"");
    error.code = "SUITE_MISSING";
    throw error;
  }
  const files = fs
    .readFileSync(suiteFile, "utf8")
    .split(/\r?\n/)
    .map((line) => normalizeRepoPath(line.trim()))
    .filter((line) => line && !line.startsWith("#"));
  // The reporter records each file once, so a repeated line must not count twice.
  return { suiteFile: normalizeRepoPath(path.relative(repoRoot, suiteFile)), files: [...new Set(files)] };
}

module.exports = { readSuite };
