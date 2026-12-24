"use strict";

const fs = require("fs");
const path = require("path");
const Mocha = require("mocha");
const { normalizeRepoPath } = require("./paths");

class FileResultReporter extends Mocha.reporters.Spec {
  constructor(runner, options) {
    super(runner, options);
    const files = new Map();
    let unattributedFailures = 0;
    const output = process.env.TT_INTEGRATION_RESULT_JSON;
    const repoRoot = path.resolve(__dirname, "..", "..");

    function remember(test, status) {
      const file = test.file || (test.parent && test.parent.file);
      if (!file) {
        // Root-level hooks and errors raised outside a test have no file.
        if (status === "failed") unattributedFailures += 1;
        return;
      }
      const relative = normalizeRepoPath(path.relative(repoRoot, file));
      const previous = files.get(relative);
      if (previous === "failed" || (previous && status === "skipped")) return;
      files.set(relative, status);
    }

    runner.on("pass", (test) => remember(test, "passed"));
    runner.on("fail", (test) => remember(test, "failed"));
    runner.on("pending", (test) => remember(test, "skipped"));
    runner.on("end", () => {
      if (!output) return;
      const payload = {
        complete: unattributedFailures === 0,
        unattributedFailures,
        files: [...files.entries()]
          .sort((a, b) => a[0].localeCompare(b[0]))
          .map(([filePath, status]) => ({ path: filePath, status })),
      };
      fs.mkdirSync(path.dirname(path.resolve(repoRoot, output)), { recursive: true });
      fs.writeFileSync(path.resolve(repoRoot, output), JSON.stringify(payload, null, 2) + "\n");
    });
  }
}

module.exports = FileResultReporter;
