"use strict";

const { describe, it } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { loadModel } = require("../../scripts/integration-impact/model");
const { selectIntegrationTests } = require("../../scripts/integration-impact/select");
const { readSuite } = require("../../scripts/integration-impact/suite");

const repoRoot = path.resolve(__dirname, "..", "..");
const routesDir = "apps/api/routes";
const read = (file) => fs.readFileSync(path.join(repoRoot, file), "utf8");

function readRoutes() {
  const routes = [];
  for (const name of fs.readdirSync(path.join(repoRoot, routesDir))) {
    if (!name.endsWith(".js")) continue;
    const file = routesDir + "/" + name;
    const declarations = read(file).matchAll(
      /\b(?:router|app)\.(get|post|put|patch|delete)\(\s*(?:\/\/[^\n]*\n\s*)*["'`]([^"'`]+)["'`]/g,
    );
    for (const [, method, route] of declarations) {
      const pattern = route.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/:[A-Za-z]+/g, "[^/]+");
      routes.push({ file, method, route, matches: new RegExp("^" + pattern + "$") });
    }
  }
  return routes;
}

// Files a test uses by a literal API path or by a literal path in the source tree.
function filesUsedBy(testFile, routes) {
  const source = read(testFile);
  const used = new Set();
  for (const [, method, url] of source.matchAll(/\.(get|post|put|patch|delete)\(\s*["'`]([^"'`]+)["'`]/g)) {
    const pathname = url.replace(/\$\{[^}]*\}/g, "x").split("?")[0];
    const candidates = routes.filter((route) => route.method === method && route.matches.test(pathname));
    const exact = candidates.find((route) => !route.route.includes(":"));
    if (candidates.length > 0) used.add((exact || candidates[0]).file);
  }
  for (const [, target] of source.matchAll(/["'`](?:\.\.\/\.\.\/)?((?:apps|packages)\/[^"'`$?*\s]+)["'`]/g)) {
    const file = [target, target + ".js", target + "/index.js"].find((candidate) => {
      const absolute = path.join(repoRoot, candidate);
      return fs.existsSync(absolute) && fs.statSync(absolute).isFile();
    });
    if (file) used.add(file);
  }
  return used;
}

describe("integration impact model", () => {
  const modelResult = loadModel(repoRoot);
  const select = (file) =>
    selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult,
      diff: { ok: true, changes: [{ status: "M", path: file }] },
    });

  it("selects each suite test when a route or source file it names changes", () => {
    const routes = readRoutes();
    const selections = new Map();
    const omitted = [];
    let checked = 0;
    for (const testFile of readSuite(repoRoot, "core").files) {
      for (const file of filesUsedBy(testFile, routes)) {
        if (!selections.has(file)) selections.set(file, new Set(select(file).selectedTests));
        checked += 1;
        if (!selections.get(file).has(testFile)) omitted.push(file + " -> " + testFile);
      }
    }
    assert.ok(checked > 200, "expected to find the files used by the suite, found " + checked);
    assert.deepEqual(omitted, []);
  });

  it("selects tests that reach a service only through the API", () => {
    for (const [file, testFile] of [
      ["apps/api/services/certops/monitorBridge.js", "tests/integration/endpoint-monitor.test.js"],
      ["apps/api/services/certops/inventory.js", "tests/integration/endpoint-check-worker.integration.test.js"],
      ["apps/api/services/certops/identitySafety.js", "tests/integration/domain-checker.integration.test.js"],
      ["apps/api/services/alertEligibility.js", "tests/integration/frontend-integration.test.js"],
      ["packages/alert-eligibility/index.js", "tests/integration/frontend-integration.test.js"],
    ]) {
      const selection = select(file);
      assert.equal(selection.full, false, file);
      assert.ok(selection.selectedTests.includes(testFile), file + " -> " + testFile);
    }
  });

  it("selects the full suite for services that most of the API uses", () => {
    for (const file of [
      "apps/api/services/audit.js",
      "apps/api/services/systemSettings.js",
      "apps/api/services/systemAdmin.js",
      "packages/log-scrub/index.js",
    ]) {
      assert.equal(select(file).fallbackReason, "cross-cutting-path", file);
    }
  });

  it("still proposes a subset for a change in one domain", () => {
    for (const file of ["apps/api/routes/tokens.js", "apps/api/routes/certops.js", "apps/api/services/alertQueue.js"]) {
      const selection = select(file);
      assert.equal(selection.full, false, file);
      assert.ok(selection.selectedSize < selection.suiteSize, file);
    }
  });
});
