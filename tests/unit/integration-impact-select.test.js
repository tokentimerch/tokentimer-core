"use strict";

const { describe, it, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const { selectIntegrationTests } = require("../../scripts/integration-impact/select");
const { loadModel } = require("../../scripts/integration-impact/model");
const { assertSafeRef, parseNameStatus } = require("../../scripts/integration-impact/git-diff");

const repoRoot = path.resolve(__dirname, "..", "..");

function git(cwd, args) {
  const result = spawnSync("git", ["-C", cwd, ...args], { encoding: "utf8", shell: false });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  return result.stdout.trim();
}

// The selector reads these from CI, where a tag ref would force the full suite.
function selectorEnv() {
  const env = { ...process.env };
  for (const name of Object.keys(env)) {
    if (/^(GITHUB_|TT_INTEGRATION_)/i.test(name)) delete env[name];
  }
  return env;
}

function write(file, contents) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, contents);
}

describe("integration impact selection", () => {
  it("loads the committed model and classifies every current suite file", () => {
    const loaded = loadModel(repoRoot);
    assert.equal(loaded.ok, true, loaded.detail);
    const selection = selectIntegrationTests({
      repoRoot,
      suite: "core",
      base: "HEAD",
      head: "HEAD",
      modelResult: loaded,
      diff: { ok: true, changes: [] },
    });
    assert.equal(selection.full, false);
    assert.equal(selection.selectedSize, 0);
    assert.equal(selection.suiteSize > 100, true);
  });

  it("selects a directly changed integration test and its dependent groups", () => {
    const loaded = loadModel(repoRoot);
    const selection = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: loaded,
      diff: { ok: true, changes: [{ status: "M", path: "tests/integration/tokens.test.js" }] },
    });
    assert.equal(selection.full, false);
    assert.equal(selection.selectedTests.includes("tests/integration/tokens.test.js"), true);
    assert.equal(selection.domains.includes("tokens"), true);
    assert.equal(selection.domains.includes("alerts"), true);
    assert.equal(selection.domains.includes("certops"), false);
    assert.equal(selection.selectedSize < selection.suiteSize, true);
  });

  it("keeps a dependency from selecting every other group that shares it", () => {
    const loaded = loadModel(repoRoot);
    const selection = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: loaded,
      diff: { ok: true, changes: [{ status: "M", path: "apps/api/services/alertQueue.js" }] },
    });
    assert.equal(selection.full, false);
    assert.equal(selection.domains.includes("alerts"), true);
    assert.equal(selection.domains.includes("auth"), true);
    assert.equal(selection.domains.includes("certops"), false);
    assert.equal(selection.selectedSize < selection.suiteSize, true);
  });

  it("forces the full suite for an unclassified path, a cross-cutting path, and a renamed test", () => {
    const loaded = loadModel(repoRoot);
    const unknown = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: loaded,
      diff: { ok: true, changes: [{ status: "M", path: "apps/api/utils/brand-new-helper.js" }] },
    });
    assert.equal(unknown.full, true);
    assert.equal(unknown.fallbackReason, "unclassified-path");

    const cross = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: loaded,
      diff: { ok: true, changes: [{ status: "M", path: "apps/api/migrations/999_example.sql" }] },
    });
    assert.equal(cross.full, true);
    assert.equal(cross.fallbackReason, "cross-cutting-path");

    const renamed = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: loaded,
      diff: {
        ok: true,
        changes: [{ status: "R", from: "tests/integration/tokens.test.js", path: "tests/integration/tokens-renamed.test.js" }],
      },
    });
    assert.equal(renamed.full, true);
    assert.equal(renamed.fallbackReason, "test-removed-or-renamed");
  });

  it("forces the full suite when the model is invalid, cyclic, or the diff is unavailable", () => {
    const invalid = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: { ok: false, reason: "model-invalid" },
      diff: { ok: true, changes: [] },
    });
    assert.equal(invalid.full, true);
    assert.equal(invalid.fallbackReason, "model-invalid");

    const missing = selectIntegrationTests({
      repoRoot,
      suite: "core",
      modelResult: loadModel(repoRoot),
      diff: { ok: false, reason: "base-or-head-unavailable", changes: [] },
    });
    assert.equal(missing.full, true);
    assert.equal(missing.fallbackReason, "base-or-head-unavailable");

    const forced = selectIntegrationTests({
      repoRoot,
      suite: "core",
      forceFull: true,
      modelResult: loadModel(repoRoot),
      diff: { ok: true, changes: [] },
    });
    assert.equal(forced.full, true);
    assert.equal(forced.selectedSize, forced.suiteSize);
  });

  it("parses rename records and paths with spaces without invoking a shell", () => {
    const parsed = parseNameStatus("R100\0tests/integration/old name.test.js\0tests/integration/new name.test.js\0");
    assert.deepEqual(parsed, [
      {
        status: "R",
        from: "tests/integration/old name.test.js",
        path: "tests/integration/new name.test.js",
      },
    ]);
  });

  it("accepts revision suffixes and refuses ranges, options and shell characters", () => {
    for (const ref of ["HEAD~1", "HEAD^", "main@", "feature/a-b", "c1af70cc"]) {
      assert.doesNotThrow(() => assertSafeRef(ref, "git"), ref);
    }
    for (const ref of ["--all", "-n1", "main..HEAD", "HEAD;id", "a b", "$(id)", ""]) {
      assert.throws(() => assertSafeRef(ref, "git"), { code: "INVALID_REF" }, ref);
    }
  });

  describe("temporary git repositories", () => {
    let tempRoot;

    before(() => {
      tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "tt-impact-"));
    });

    after(() => {
      fs.rmSync(tempRoot, { recursive: true, force: true });
    });

    it("selects from a real diff, including a non-ASCII path, and stays deterministic", () => {
      const repo = path.join(tempRoot, "repo");
      fs.mkdirSync(repo);
      git(repo, ["init"]);
      git(repo, ["config", "user.email", "dev@example.test"]);
      git(repo, ["config", "user.name", "Dev"]);
      write(
        path.join(repo, "tests/integration/suites/core.txt"),
        "tests/integration/tokens.test.js\ntests/integration/tokens.test.js\n",
      );
      write(path.join(repo, "tests/integration/tokens.test.js"), "console.log('token');\n");
      write(
        path.join(repo, "tests/integration/impact-model.json"),
        JSON.stringify({
          schemaVersion: 1,
          suite: "core",
          fullPaths: ["scripts/"],
          noImpactPaths: ["docs/"],
          sources: [{ prefix: "apps/api/routes/tokens.js", groups: ["tokens"] }],
          groups: { tokens: { dependsOn: [], tests: ["tests/integration/tokens.test.js"] } },
        }),
      );
      write(path.join(repo, "apps/api/routes/tokens.js"), "module.exports = 1;\n");
      write(path.join(repo, "docs/readme.md"), "one\n");
      git(repo, ["add", "."]);
      git(repo, ["commit", "-m", "base"]);
      const base = git(repo, ["rev-parse", "HEAD"]);
      write(path.join(repo, "apps/api/routes/tokens.js"), "module.exports = 2;\n");
      write(path.join(repo, "docs/café.md"), "note\n");
      git(repo, ["add", "."]);
      git(repo, ["commit", "-m", "change"]);
      const head = git(repo, ["rev-parse", "HEAD"]);

      const run = () =>
        spawnSync(
          process.execPath,
          [
            path.join(repoRoot, "scripts/select-integration-tests.js"),
            "--repo",
            repo,
            "--base",
            base,
            "--head",
            head,
            "--suite",
            "core",
          ],
          { encoding: "utf8", shell: false, env: selectorEnv() },
        );
      const first = run();
      const second = run();
      assert.equal(first.status, 0, first.stderr);
      assert.equal(first.stdout, second.stdout);
      const selection = JSON.parse(first.stdout);
      assert.equal(selection.full, false);
      assert.equal(selection.suiteSize, 1);
      assert.deepEqual(selection.selectedTests, ["tests/integration/tokens.test.js"]);
    });

    it("falls back to the full suite when the base commit is missing", () => {
      const repo = path.join(tempRoot, "missing-base");
      fs.mkdirSync(repo);
      git(repo, ["init"]);
      git(repo, ["config", "user.email", "dev@example.test"]);
      git(repo, ["config", "user.name", "Dev"]);
      write(path.join(repo, "tests/integration/suites/core.txt"), "tests/integration/tokens.test.js\n");
      write(
        path.join(repo, "tests/integration/impact-model.json"),
        JSON.stringify({
          schemaVersion: 1,
          fullPaths: [],
          noImpactPaths: [],
          sources: [],
          groups: { tokens: { dependsOn: [], tests: ["tests/integration/tokens.test.js"] } },
        }),
      );
      git(repo, ["add", "."]);
      git(repo, ["commit", "-m", "base"]);
      const head = git(repo, ["rev-parse", "HEAD"]);
      const result = spawnSync(
        process.execPath,
        [
          path.join(repoRoot, "scripts/select-integration-tests.js"),
          "--repo",
          repo,
          "--base",
          "does-not-exist",
          "--head",
          head,
        ],
        { encoding: "utf8", shell: false, env: selectorEnv() },
      );
      assert.equal(result.status, 0, result.stderr);
      const selection = JSON.parse(result.stdout);
      assert.equal(selection.full, true);
      assert.equal(selection.fallbackReason, "base-or-head-unavailable");
    });
  });
});
