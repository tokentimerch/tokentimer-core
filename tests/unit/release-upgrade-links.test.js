"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { linkArchivedWorkspacePackages } = require("../helpers/release-upgrade-identity.cjs");
test("archived source reports missing required dependencies", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "tt-upgrade-links-"));
  try {
    const archived = path.join(root, "archived");
    fs.mkdirSync(path.join(archived, "packages", "example"), { recursive: true });
    fs.writeFileSync(path.join(archived, "packages", "example", "package.json"), JSON.stringify({ name: "example", dependencies: { "missing-package": "1" } }));
    assert.throws(() => linkArchivedWorkspacePackages(archived, path.join(root, "installed")), /Missing installed dependency missing-package.*pnpm install --frozen-lockfile/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

